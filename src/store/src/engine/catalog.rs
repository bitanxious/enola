//! Bit-sliced live segment catalog (`HotCatalog`, `ColdCatalog`, and `SlabPlanes`).

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::num::NonZeroU64;
use std::sync::{Arc, OnceLock};

use kernel::{InstanceName, Kind, Query, Sequence, Stream};
use parking_lot::Mutex;

use crate::index::{
    Bloom2048, FastBuildHasher, bloom2048_bits_u64, bloom4096_bits_u64, stream_bucket,
};
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, REPLICA_BIT_LOCAL, SegmentId, SegmentLease, SegmentMeta,
};
use crate::pool::{max_threads, segment_pool};
use crate::segment::{LabelFilter, SegmentFilter, TermFilter2048, TermFilter4096};

use super::filter::PruneNode;
use super::query::{IngestedWindowProbes, QueryPlan};

const PARALLEL_FILTER_DECODE_MIN: usize = 16;
const SLAB_PLANE_MIN_BLOOMS: u32 = 5;
const FAST_CATALOG_MAX_SEGMENTS: usize = 64;

pub(super) struct SmallSegSlice<'a> {
    buf: Option<[&'a SegmentEntry; FAST_CATALOG_MAX_SEGMENTS]>,
    len: usize,
}

impl<'a> SmallSegSlice<'a> {
    #[inline]
    pub(super) const fn new() -> Self {
        Self { buf: None, len: 0 }
    }

    #[inline]
    fn push(&mut self, entry: &'a SegmentEntry) -> bool {
        if self.len >= FAST_CATALOG_MAX_SEGMENTS {
            return false;
        }
        let arr = self.buf.get_or_insert([entry; FAST_CATALOG_MAX_SEGMENTS]);
        arr[self.len] = entry;
        self.len += 1;
        true
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[&'a SegmentEntry] {
        match &self.buf {
            Some(arr) => &arr[..self.len],
            None => &[],
        }
    }

    #[inline]
    fn sort_newest_first(&mut self) {
        if self.len > 1
            && let Some(arr) = &mut self.buf
        {
            arr[..self.len].sort_unstable_by(|a, b| {
                b.meta
                    .max_seq
                    .cmp(&a.meta.max_seq)
                    .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
            });
        }
    }
}

pub(super) struct SegmentEntry {
    pub(super) meta: SegmentMeta,
    pub(super) filter: OnceLock<Option<SegmentFilter>>,
    pub(super) _lease: Option<SegmentLease>,
}

pub(super) struct SlabPlanes {
    pub(super) len: usize,
    pub(super) entries: Box<[Arc<SegmentEntry>]>,
    pub(super) min_earliest_at: i64,
    pub(super) max_latest_at: i64,
    pub(super) min_earliest_ingested: i64,
    pub(super) max_latest_ingested: i64,
    pub(super) max_seq: u64,
    pub(super) earliest_at: Box<[i64]>,
    pub(super) latest_at: Box<[i64]>,
    pub(super) earliest_ingested: Box<[i64]>,
    pub(super) latest_ingested: Box<[i64]>,
    pub(super) fts_bloom_mask: u64,
    pub(super) fts_fuse_mask: u64,
    pub(super) no_fts_mask: u64,
    pub(super) fts_planes: Option<Box<[u64; 4096]>>,
    pub(super) short_text_mask: u64,
    pub(super) ascii_planes: Option<Box<[u64; 128]>>,
    pub(super) sender_bloom_mask: u64,
    pub(super) sender_fuse_mask: u64,
    pub(super) no_senders_mask: u64,
    pub(super) sender_planes: Option<Box<[u64; 2048]>>,
    pub(super) parent_bloom_mask: u64,
    pub(super) parent_fuse_mask: u64,
    pub(super) parent_unknown_mask: u64,
    pub(super) has_parents_mask: u64,
    pub(super) parent_planes: Option<Box<[u64; 2048]>>,
    pub(super) ingested_bloom_mask: u64,
    pub(super) ingested_planes: Option<Box<[u64; 4096]>>,
    pub(super) no_ingested_fine_mask: u64,
    pub(super) no_ingested_coarse_mask: u64,
    pub(super) kind_planes: HashMap<Kind, u64, FastBuildHasher>,
    pub(super) kind_fallback_mask: u64,
    pub(super) source_planes: HashMap<InstanceName, u64, FastBuildHasher>,
    pub(super) source_fallback_mask: u64,
    pub(super) stream_planes: HashMap<Stream, u64, FastBuildHasher>,
    pub(super) stream_fallback_mask: u64,
}

pub(super) struct HotCatalog {
    pub(super) slabs: Box<[Arc<SlabPlanes>]>,
    pub(super) max_seq: u64,
    pub(super) total_segments: usize,
}

pub(super) struct ColdBucket {
    pub(super) entries: Box<[Arc<SegmentEntry>]>,
    pub(super) max_seq: u64,
    pub(super) total_segments: usize,
    hydrate_mu: Mutex<()>,
    hydrated: OnceLock<Box<[Arc<SlabPlanes>]>>,
}

pub(super) struct ColdCatalog {
    pub(super) buckets: [Arc<ColdBucket>; 256],
    pub(super) non_empty_mask: [u64; 4],
    pub(super) max_seq: u64,
    pub(super) total_segments: usize,
}

pub(super) struct LiveCatalog {
    pub(super) hot: Arc<HotCatalog>,
    pub(super) cold: Arc<ColdCatalog>,
}

enum LazySource<'a> {
    UnhydratedBucket(&'a ColdBucket),
    Slabs {
        slabs: &'a [Arc<SlabPlanes>],
        slab_idx: usize,
        rem_mask: u64,
        current: Option<&'a Arc<SegmentEntry>>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LazyHeapKey {
    max_seq: u64,
    seg_id: u64,
    source_idx: u16,
}

/// Streaming max-heap over `(max_seq, seg_id, source_idx)` with on-demand `ColdBucket` hydration
/// and zero `Arc::clone` or global segment sort.
pub(super) struct LazySegmentIter<'a, 'q> {
    query: &'a Query,
    plan: &'a QueryPlan<'q>,
    manifest: Option<&'a ManifestDb>,
    sources: Vec<LazySource<'a>>,
    heap: BinaryHeap<LazyHeapKey>,
}

impl SegmentEntry {
    pub(super) fn from_item(
        meta: SegmentMeta,
        filter: Option<SegmentFilter>,
        leases: Option<&Arc<LeaseTable>>,
    ) -> Arc<Self> {
        let lease = leases.and_then(|table| {
            (meta.replicas & REPLICA_BIT_LOCAL != 0).then(|| table.acquire(meta.seg_id))
        });
        Arc::new(Self {
            meta,
            filter: OnceLock::from(filter),
            _lease: lease,
        })
    }

    fn from_boot_hydrated(
        meta: SegmentMeta,
        filter: Option<SegmentFilter>,
        lease: Option<SegmentLease>,
    ) -> Arc<Self> {
        Arc::new(Self {
            meta,
            filter: OnceLock::from(filter),
            _lease: lease,
        })
    }

    fn from_boot_lazy(meta: SegmentMeta, lease: Option<SegmentLease>) -> Arc<Self> {
        Arc::new(Self {
            meta,
            filter: OnceLock::new(),
            _lease: lease,
        })
    }

    fn from_lazy(meta: SegmentMeta, leases: Option<&Arc<LeaseTable>>) -> Arc<Self> {
        let lease = leases.and_then(|table| {
            (meta.replicas & REPLICA_BIT_LOCAL != 0).then(|| table.acquire(meta.seg_id))
        });
        Self::from_boot_lazy(meta, lease)
    }

    #[inline]
    pub(super) fn may_contain_source(&self, source: &InstanceName) -> bool {
        self.filter
            .get()
            .and_then(Option::as_ref)
            .is_none_or(|f| f.sources.might_contain(source))
    }

    #[inline]
    pub(super) fn may_contain_stream(&self, stream: &Stream) -> bool {
        self.filter
            .get()
            .and_then(Option::as_ref)
            .is_none_or(|f| f.streams.might_contain(stream))
    }

    #[inline]
    pub(super) fn may_contain_key(&self, key_bytes: &[u8]) -> bool {
        self.filter
            .get()
            .and_then(Option::as_ref)
            .is_none_or(|f| f.key_range.may_contain(key_bytes))
    }
}

impl SlabPlanes {
    #[allow(clippy::too_many_lines)]
    fn build(entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        let len = entries.len();
        let mut min_earliest_at = i64::MAX;
        let mut max_latest_at = i64::MIN;
        let mut min_earliest_ingested = i64::MAX;
        let mut max_latest_ingested = i64::MIN;
        let mut max_seq = 0u64;

        let mut earliest_at = Vec::with_capacity(len);
        let mut latest_at = Vec::with_capacity(len);
        let mut earliest_ingested = Vec::with_capacity(len);
        let mut latest_ingested = Vec::with_capacity(len);

        let mut fts_bloom_mask = 0u64;
        let mut fts_fuse_mask = 0u64;
        let mut no_fts_mask = 0u64;
        let mut short_text_mask = 0u64;
        let mut ascii_planes: Option<Box<[u64; 128]>> = None;

        let mut sender_bloom_mask = 0u64;
        let mut sender_fuse_mask = 0u64;
        let mut no_senders_mask = 0u64;

        let mut parent_bloom_mask = 0u64;
        let mut parent_fuse_mask = 0u64;
        let mut parent_unknown_mask = 0u64;
        let mut has_parents_mask = 0u64;

        let mut ingested_bloom_mask = 0u64;
        let mut no_ingested_fine_mask = 0u64;
        let mut no_ingested_coarse_mask = 0u64;

        let mut kind_planes: HashMap<Kind, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut kind_fallback_mask = 0u64;
        let mut source_planes: HashMap<InstanceName, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut source_fallback_mask = 0u64;
        let mut stream_planes: HashMap<Stream, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut stream_fallback_mask = 0u64;

        for (slot, entry) in entries.iter().enumerate() {
            let bit = 1u64 << slot;
            let meta = &entry.meta;
            let ea = meta.earliest_at.as_millis();
            let la = meta.latest_at.as_millis();
            let ei = meta.earliest_ingested_at.as_millis();
            let li = meta.latest_ingested_at.as_millis();
            min_earliest_at = min_earliest_at.min(ea);
            max_latest_at = max_latest_at.max(la);
            min_earliest_ingested = min_earliest_ingested.min(ei);
            max_latest_ingested = max_latest_ingested.max(li);
            max_seq = max_seq.max(meta.max_seq.get());
            earliest_at.push(ea);
            latest_at.push(la);
            earliest_ingested.push(ei);
            latest_ingested.push(li);

            let Some(filter) = entry.filter.get().and_then(Option::as_ref) else {
                no_fts_mask |= bit;
                no_senders_mask |= bit;
                has_parents_mask |= bit;
                parent_unknown_mask |= bit;
                no_ingested_fine_mask |= bit;
                no_ingested_coarse_mask |= bit;
                kind_fallback_mask |= bit;
                source_fallback_mask |= bit;
                stream_fallback_mask |= bit;
                continue;
            };

            if filter.has_short_text {
                short_text_mask |= bit;
                let planes = ascii_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(&filter.ascii_chars, planes.as_mut_slice(), bit);
            }
            if filter.has_fts {
                match &filter.fts {
                    TermFilter4096::Fuse(_) => fts_fuse_mask |= bit,
                    TermFilter4096::Bloom(_) => fts_bloom_mask |= bit,
                    TermFilter4096::None => no_fts_mask |= bit,
                }
            } else if !filter.has_short_text {
                no_fts_mask |= bit;
            }

            if filter.has_senders {
                match &filter.senders {
                    TermFilter2048::Fuse(_) => sender_fuse_mask |= bit,
                    TermFilter2048::Bloom(_) => sender_bloom_mask |= bit,
                    TermFilter2048::None => no_senders_mask |= bit,
                }
            } else {
                no_senders_mask |= bit;
            }

            if filter.has_parents {
                has_parents_mask |= bit;
                match &filter.parents {
                    TermFilter2048::Fuse(_) => parent_fuse_mask |= bit,
                    TermFilter2048::Bloom(_) => parent_bloom_mask |= bit,
                    TermFilter2048::None => parent_unknown_mask |= bit,
                }
            }

            if filter.ingested_bloom.is_some() {
                ingested_bloom_mask |= bit;
                if !filter.has_ingested_fine {
                    no_ingested_fine_mask |= bit;
                }
                if !filter.has_ingested_coarse {
                    no_ingested_coarse_mask |= bit;
                }
            } else {
                no_ingested_fine_mask |= bit;
                no_ingested_coarse_mask |= bit;
            }

            match &filter.kinds {
                LabelFilter::Exact(items) => {
                    for kind in items {
                        *kind_planes.entry(kind.clone()).or_insert(0) |= bit;
                    }
                }
                LabelFilter::Bloom(_) | LabelFilter::Unknown => {
                    kind_fallback_mask |= bit;
                }
            }

            match &filter.sources {
                LabelFilter::Exact(items) => {
                    for source in items {
                        *source_planes.entry(source.clone()).or_insert(0) |= bit;
                    }
                }
                LabelFilter::Bloom(_) | LabelFilter::Unknown => {
                    source_fallback_mask |= bit;
                }
            }

            match &filter.streams {
                LabelFilter::Exact(items) => {
                    for stream in items {
                        *stream_planes.entry(stream.clone()).or_insert(0) |= bit;
                    }
                }
                LabelFilter::Bloom(_) | LabelFilter::Unknown => {
                    stream_fallback_mask |= bit;
                }
            }
        }

        let fts_planes = (fts_bloom_mask.count_ones() >= SLAB_PLANE_MIN_BLOOMS)
            .then(|| build_fts_planes(&entries, fts_bloom_mask));
        let sender_planes = (sender_bloom_mask.count_ones() >= SLAB_PLANE_MIN_BLOOMS)
            .then(|| build_term2048_planes(&entries, sender_bloom_mask, |f| f.senders.as_bloom()));
        let parent_planes = (parent_bloom_mask.count_ones() >= SLAB_PLANE_MIN_BLOOMS)
            .then(|| build_term2048_planes(&entries, parent_bloom_mask, |f| f.parents.as_bloom()));
        let ingested_planes = (ingested_bloom_mask.count_ones() >= SLAB_PLANE_MIN_BLOOMS)
            .then(|| build_ingested_planes(&entries, ingested_bloom_mask));

        Arc::new(Self {
            len,
            entries: entries.into_boxed_slice(),
            min_earliest_at,
            max_latest_at,
            min_earliest_ingested,
            max_latest_ingested,
            max_seq,
            earliest_at: earliest_at.into_boxed_slice(),
            latest_at: latest_at.into_boxed_slice(),
            earliest_ingested: earliest_ingested.into_boxed_slice(),
            latest_ingested: latest_ingested.into_boxed_slice(),
            fts_bloom_mask,
            fts_fuse_mask,
            no_fts_mask,
            fts_planes,
            short_text_mask,
            ascii_planes,
            sender_bloom_mask,
            sender_fuse_mask,
            no_senders_mask,
            sender_planes,
            parent_bloom_mask,
            parent_fuse_mask,
            parent_unknown_mask,
            has_parents_mask,
            parent_planes,
            ingested_bloom_mask,
            ingested_planes,
            no_ingested_fine_mask,
            no_ingested_coarse_mask,
            kind_planes,
            kind_fallback_mask,
            source_planes,
            source_fallback_mask,
            stream_planes,
            stream_fallback_mask,
        })
    }

    fn probe_kind_mask(&self, mask: u64, kind: &Kind) -> u64 {
        let mut hit = mask & self.kind_planes.get(kind).copied().unwrap_or(0);
        let mut fallback = mask & self.kind_fallback_mask;
        while fallback != 0 {
            let slot = fallback.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fallback &= fallback - 1;
            if self.entries[slot]
                .filter
                .get()
                .and_then(Option::as_ref)
                .is_none_or(|f| f.kinds.might_contain(kind))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_source_mask(&self, mask: u64, source: &InstanceName) -> u64 {
        let mut hit = mask & self.source_planes.get(source).copied().unwrap_or(0);
        let mut fallback = mask & self.source_fallback_mask;
        while fallback != 0 {
            let slot = fallback.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fallback &= fallback - 1;
            if self.entries[slot].may_contain_source(source) {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_stream_mask(&self, mask: u64, stream: &Stream) -> u64 {
        let mut hit = mask & self.stream_planes.get(stream).copied().unwrap_or(0);
        let mut fallback = mask & self.stream_fallback_mask;
        while fallback != 0 {
            let slot = fallback.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fallback &= fallback - 1;
            if self.entries[slot].may_contain_stream(stream) {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_parent_mask(&self, mask: u64, ph: u64) -> u64 {
        let cand = mask & self.has_parents_mask;
        if cand == 0 {
            return 0;
        }
        let mut hit = cand & self.parent_unknown_mask;
        let mut bloom_cand = cand & self.parent_bloom_mask;
        if bloom_cand != 0 {
            if let Some(planes) = &self.parent_planes {
                let [b0, b1, b2] = bloom2048_bits_u64(ph);
                hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
            } else {
                while bloom_cand != 0 {
                    let slot = bloom_cand.trailing_zeros() as usize;
                    let bit = 1u64 << slot;
                    bloom_cand &= bloom_cand - 1;
                    if self.entries[slot]
                        .filter
                        .get()
                        .and_then(Option::as_ref)
                        .and_then(|f| f.parents.as_bloom())
                        .is_none_or(|b| b.might_contain_u64(ph))
                    {
                        hit |= bit;
                    }
                }
            }
        }
        let mut fuse_cand = cand & self.parent_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if self.entries[slot]
                .filter
                .get()
                .and_then(Option::as_ref)
                .and_then(|f| f.parents.as_fuse())
                .is_none_or(|fuse| fuse.might_contain(ph))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_sender_mask(&self, mask: u64, sh: u64) -> u64 {
        let mut hit = mask & self.no_senders_mask;
        let mut bloom_cand = mask & self.sender_bloom_mask;
        if bloom_cand != 0 {
            if let Some(planes) = &self.sender_planes {
                let [b0, b1, b2] = bloom2048_bits_u64(sh);
                hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
            } else {
                while bloom_cand != 0 {
                    let slot = bloom_cand.trailing_zeros() as usize;
                    let bit = 1u64 << slot;
                    bloom_cand &= bloom_cand - 1;
                    if self.entries[slot]
                        .filter
                        .get()
                        .and_then(Option::as_ref)
                        .and_then(|f| f.senders.as_bloom())
                        .is_none_or(|b| b.might_contain_u64(sh))
                    {
                        hit |= bit;
                    }
                }
            }
        }
        let mut fuse_cand = mask & self.sender_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if self.entries[slot]
                .filter
                .get()
                .and_then(Option::as_ref)
                .and_then(|f| f.senders.as_fuse())
                .is_none_or(|fuse| fuse.might_contain(sh))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_ingested(&self, mask: u64, probes: &IngestedWindowProbes) -> u64 {
        match probes {
            IngestedWindowProbes::None => mask,
            IngestedWindowProbes::FineOrCoarse {
                fine,
                fine_len,
                coarse,
                coarse_len,
            } => {
                if let Some(planes) = &self.ingested_planes {
                    let mut fine_hit = 0u64;
                    for &h in &fine[..*fine_len] {
                        let [b0, b1, b2] = bloom4096_bits_u64(h);
                        fine_hit |= planes[b0] & planes[b1] & planes[b2];
                    }
                    let mut coarse_hit = 0u64;
                    for &h in &coarse[..*coarse_len] {
                        let [b0, b1, b2] = bloom4096_bits_u64(h);
                        coarse_hit |= planes[b0] & planes[b1] & planes[b2];
                    }
                    let no_fine = self.no_ingested_fine_mask;
                    let no_coarse = self.no_ingested_coarse_mask;
                    return mask
                        & ((no_fine & no_coarse)
                            | (!no_fine & fine_hit)
                            | (no_fine & !no_coarse & coarse_hit));
                }
                let mut hit = mask & !self.ingested_bloom_mask;
                let mut cand = mask & self.ingested_bloom_mask;
                while cand != 0 {
                    let slot = cand.trailing_zeros() as usize;
                    let bit = 1u64 << slot;
                    cand &= cand - 1;
                    let Some(filter) = self.entries[slot].filter.get().and_then(Option::as_ref)
                    else {
                        hit |= bit;
                        continue;
                    };
                    let Some(bloom) = filter.ingested_bloom.as_deref() else {
                        hit |= bit;
                        continue;
                    };
                    let matched = if filter.has_ingested_fine {
                        fine[..*fine_len]
                            .iter()
                            .any(|&h| bloom.might_contain_u64(h))
                    } else if filter.has_ingested_coarse {
                        coarse[..*coarse_len]
                            .iter()
                            .any(|&h| bloom.might_contain_u64(h))
                    } else {
                        true
                    };
                    if matched {
                        hit |= bit;
                    }
                }
                hit
            }
            IngestedWindowProbes::CoarseOnly { coarse, coarse_len } => {
                if let Some(planes) = &self.ingested_planes {
                    let mut coarse_hit = 0u64;
                    for &h in &coarse[..*coarse_len] {
                        let [b0, b1, b2] = bloom4096_bits_u64(h);
                        coarse_hit |= planes[b0] & planes[b1] & planes[b2];
                    }
                    return mask & (self.no_ingested_coarse_mask | coarse_hit);
                }
                let mut hit = mask & self.no_ingested_coarse_mask;
                let mut cand = mask & self.ingested_bloom_mask & !self.no_ingested_coarse_mask;
                while cand != 0 {
                    let slot = cand.trailing_zeros() as usize;
                    let bit = 1u64 << slot;
                    cand &= cand - 1;
                    let matched = self.entries[slot]
                        .filter
                        .get()
                        .and_then(Option::as_ref)
                        .and_then(|f| f.ingested_bloom.as_deref())
                        .is_none_or(|bloom| {
                            coarse[..*coarse_len]
                                .iter()
                                .any(|&h| bloom.might_contain_u64(h))
                        });
                    if matched {
                        hit |= bit;
                    }
                }
                hit
            }
        }
    }

    fn probe_fts_mask(&self, mask: u64, terms: &[u64]) -> u64 {
        let mut hit = mask & self.no_fts_mask;
        let mut bloom_cand = mask & self.fts_bloom_mask;
        if bloom_cand != 0 {
            if let Some(planes) = &self.fts_planes {
                for &term in terms {
                    let [b0, b1, b2] = bloom4096_bits_u64(term);
                    bloom_cand &= planes[b0] & planes[b1] & planes[b2];
                    if bloom_cand == 0 {
                        break;
                    }
                }
                hit |= bloom_cand;
            } else {
                while bloom_cand != 0 {
                    let slot = bloom_cand.trailing_zeros() as usize;
                    let bit = 1u64 << slot;
                    bloom_cand &= bloom_cand - 1;
                    if self.entries[slot]
                        .filter
                        .get()
                        .and_then(Option::as_ref)
                        .and_then(|f| f.fts.as_bloom())
                        .is_none_or(|b| terms.iter().all(|&term| b.might_contain_u64(term)))
                    {
                        hit |= bit;
                    }
                }
            }
        }
        let mut fuse_cand = mask & self.fts_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if self.entries[slot]
                .filter
                .get()
                .and_then(Option::as_ref)
                .and_then(|f| f.fts.as_fuse())
                .is_none_or(|fuse| terms.iter().all(|&term| fuse.might_contain(term)))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_ascii_chars_mask(&self, mask: u64, required: [u64; 2]) -> u64 {
        let mut indexed = mask & self.short_text_mask;
        let legacy = mask & !self.short_text_mask;
        if indexed == 0 {
            return legacy;
        }
        let Some(planes) = &self.ascii_planes else {
            return mask;
        };
        for word_idx in 0..2usize {
            let mut word = required[word_idx];
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                indexed &= planes[(word_idx << 6) | bit];
                if indexed == 0 {
                    return legacy;
                }
            }
        }
        legacy | indexed
    }

    fn bounds_mask(&self, query: &Query) -> u64 {
        if let Some(since) = query.since
            && self.max_latest_at < since.as_millis()
        {
            return 0;
        }
        if let Some(until) = query.until
            && self.min_earliest_at > until.as_millis()
        {
            return 0;
        }
        if let Some(since) = query.ingested_since
            && self.max_latest_ingested < since.as_millis()
        {
            return 0;
        }
        if let Some(until) = query.ingested_until
            && self.min_earliest_ingested > until.as_millis()
        {
            return 0;
        }
        let mut mask = if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        };
        if let Some(since) = query.since {
            mask &= store_simd::mask_ge_i64(&self.latest_at, since.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        if let Some(until) = query.until {
            mask &= store_simd::mask_le_i64(&self.earliest_at, until.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        if let Some(since) = query.ingested_since {
            mask &= store_simd::mask_ge_i64(&self.latest_ingested, since.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        if let Some(until) = query.ingested_until {
            mask &= store_simd::mask_le_i64(&self.earliest_ingested, until.as_millis());
        }
        mask
    }

    pub(super) fn matching_mask(&self, query: &Query, plan: &QueryPlan<'_>) -> u64 {
        let mut mask = self.bounds_mask(query);
        if mask == 0 {
            return 0;
        }
        if let Some(kind) = &query.kind {
            mask &= self.probe_kind_mask(mask, kind);
            if mask == 0 {
                return 0;
            }
        }
        let wanted_source = query
            .source
            .as_ref()
            .or_else(|| query.stream.as_ref().map(|s| &s.source));
        if let Some(source) = wanted_source {
            mask &= self.probe_source_mask(mask, source);
            if mask == 0 {
                return 0;
            }
        }
        if let Some(stream) = &query.stream {
            mask &= self.probe_stream_mask(mask, &stream.stream);
            if mask == 0 {
                return 0;
            }
        }
        if let Some(ph) = plan.parent_hash {
            mask &= self.probe_parent_mask(mask, ph);
            if mask == 0 {
                return 0;
            }
        }
        if let Some(sh) = plan.sender_hash {
            mask &= self.probe_sender_mask(mask, sh);
            if mask == 0 {
                return 0;
            }
        }
        mask = self.probe_ingested(mask, &plan.ingested_probes);
        if mask == 0 {
            return 0;
        }
        if let Some(req_ascii) = plan.ascii_chars_mask {
            mask &= self.probe_ascii_chars_mask(mask, req_ascii);
            if mask == 0 {
                return 0;
            }
        }
        let fts_terms = plan.fts_terms();
        if !fts_terms.is_empty() {
            mask &= self.probe_fts_mask(mask, fts_terms);
            if mask == 0 {
                return 0;
            }
        } else if let Some(short_term) = plan.short_term {
            let indexed = mask & self.short_text_mask;
            let legacy = mask & !self.short_text_mask;
            let short_hit = if indexed != 0 {
                self.probe_fts_mask(indexed, &[short_term])
            } else {
                0
            };
            mask = legacy | short_hit;
            if mask == 0 {
                return 0;
            }
        }
        mask
    }

    #[inline]
    fn full_mask(&self) -> u64 {
        if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        }
    }

    fn probe_stream_prefix_mask(&self, mask: u64, prefix: &str) -> u64 {
        let mut hit = mask & self.stream_fallback_mask;
        for (stream, &plane_mask) in &self.stream_planes {
            if stream.as_ref().starts_with(prefix) {
                hit |= mask & plane_mask;
            }
        }
        hit
    }

    /// Evaluates a positive [`PruneNode`] tree across the bit-sliced planes of this slab.
    pub(super) fn matching_mask_plan(&self, plan: &PruneNode) -> u64 {
        self.eval_plan_mask(self.full_mask(), plan)
    }

    fn probe_time_range_mask(
        &self,
        mut mask: u64,
        since: Option<kernel::Timestamp>,
        until: Option<kernel::Timestamp>,
    ) -> u64 {
        if let Some(s) = since {
            if self.max_latest_at < s.as_millis() {
                return 0;
            }
            mask &= store_simd::mask_ge_i64(&self.latest_at, s.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        if let Some(u) = until {
            if self.min_earliest_at > u.as_millis() {
                return 0;
            }
            mask &= store_simd::mask_le_i64(&self.earliest_at, u.as_millis());
        }
        mask
    }

    fn probe_ingested_range_mask(
        &self,
        mut mask: u64,
        since: Option<kernel::Timestamp>,
        until: Option<kernel::Timestamp>,
        probes: &IngestedWindowProbes,
    ) -> u64 {
        if let Some(s) = since {
            if self.max_latest_ingested < s.as_millis() {
                return 0;
            }
            mask &= store_simd::mask_ge_i64(&self.latest_ingested, s.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        if let Some(u) = until {
            if self.min_earliest_ingested > u.as_millis() {
                return 0;
            }
            mask &= store_simd::mask_le_i64(&self.earliest_ingested, u.as_millis());
            if mask == 0 {
                return 0;
            }
        }
        self.probe_ingested(mask, probes)
    }

    fn probe_text_terms_mask(
        &self,
        mut mask: u64,
        fts_terms: &[u64],
        short_term: Option<u64>,
        ascii_chars_mask: Option<[u64; 2]>,
    ) -> u64 {
        if let Some(req_ascii) = ascii_chars_mask {
            mask &= self.probe_ascii_chars_mask(mask, req_ascii);
            if mask == 0 {
                return 0;
            }
        }
        if !fts_terms.is_empty() {
            mask &= self.probe_fts_mask(mask, fts_terms);
        } else if let Some(st) = short_term {
            let indexed = mask & self.short_text_mask;
            let legacy = mask & !self.short_text_mask;
            let short_hit = if indexed != 0 {
                self.probe_fts_mask(indexed, &[st])
            } else {
                0
            };
            mask = legacy | short_hit;
        }
        mask
    }

    fn eval_plan_mask(&self, active: u64, plan: &PruneNode) -> u64 {
        if active == 0 {
            return 0;
        }
        match plan {
            PruneNode::All => active,
            PruneNode::None => 0,
            PruneNode::And(items) => items
                .iter()
                .try_fold(active, |mask, item| {
                    let next = self.eval_plan_mask(mask, item);
                    if next == 0 { Err(0) } else { Ok(next) }
                })
                .unwrap_or(0),
            PruneNode::Or(items) => {
                let mut acc = 0u64;
                for item in items {
                    let rem = active & !acc;
                    if rem == 0 {
                        break;
                    }
                    acc |= self.eval_plan_mask(rem, item);
                }
                acc
            }
            PruneNode::Source(source) => self.probe_source_mask(active, source),
            PruneNode::Stream(stream) => {
                let mask = self.probe_source_mask(active, &stream.source);
                if mask == 0 {
                    0
                } else {
                    self.probe_stream_mask(mask, &stream.stream)
                }
            }
            PruneNode::StreamPrefix { source, prefix } => {
                let mask = self.probe_source_mask(active, source);
                if mask == 0 {
                    0
                } else {
                    self.probe_stream_prefix_mask(mask, prefix)
                }
            }
            PruneNode::Kind(kind) => self.probe_kind_mask(active, kind),
            PruneNode::Sender { hash } => self.probe_sender_mask(active, *hash),
            PruneNode::Parent { hash } => self.probe_parent_mask(active, *hash),
            PruneNode::TimeRange { since, until } => {
                self.probe_time_range_mask(active, *since, *until)
            }
            PruneNode::IngestedRange {
                since,
                until,
                probes,
            } => self.probe_ingested_range_mask(active, *since, *until, probes),
            PruneNode::TextTerms {
                fts_terms,
                short_term,
                ascii_chars_mask,
            } => self.probe_text_terms_mask(active, fts_terms, *short_term, *ascii_chars_mask),
        }
    }

    fn select_matching_plan(&self, plan: &PruneNode, out: &mut Vec<Arc<SegmentEntry>>) {
        let mut mask = self.matching_mask_plan(plan);
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            out.push(Arc::clone(&self.entries[slot]));
        }
    }

    fn select_matching(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) {
        let mut mask = self.matching_mask(query, plan);
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let entry = &self.entries[slot];
            if entry.meta.replicas & REPLICA_BIT_LOCAL != 0 {
                local_out.push(Arc::clone(entry));
            } else {
                remote_out.push(Arc::clone(entry));
            }
        }
    }

    fn select_matching_refs<'a>(
        &'a self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut SmallSegSlice<'a>,
        remote_out: &mut SmallSegSlice<'a>,
    ) -> bool {
        let mut mask = self.matching_mask(query, plan);
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let entry = self.entries[slot].as_ref();
            let pushed = if entry.meta.replicas & REPLICA_BIT_LOCAL != 0 {
                local_out.push(entry)
            } else {
                remote_out.push(entry)
            };
            if !pushed {
                return false;
            }
        }
        true
    }
}

impl HotCatalog {
    fn from_entries(entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        let total_segments = entries.len();
        let slabs = build_slabs(entries);
        let max_seq = slabs.iter().map(|s| s.max_seq).max().unwrap_or(0);
        Arc::new(Self {
            slabs,
            max_seq,
            total_segments,
        })
    }
}

impl ColdBucket {
    fn from_unhydrated(mut entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        sort_entries_newest_first(&mut entries);
        let total_segments = entries.len();
        let max_seq = entries.first().map_or(0, |e| e.meta.max_seq.get());
        Arc::new(Self {
            entries: entries.into_boxed_slice(),
            max_seq,
            total_segments,
            hydrate_mu: Mutex::new(()),
            hydrated: OnceLock::new(),
        })
    }

    fn from_hydrated(mut entries: Vec<Arc<SegmentEntry>>) -> Arc<Self> {
        sort_entries_newest_first(&mut entries);
        let total_segments = entries.len();
        let max_seq = entries.first().map_or(0, |e| e.meta.max_seq.get());
        let hydrated = if entries.is_empty() {
            OnceLock::new()
        } else {
            OnceLock::from(build_slabs_sorted(&entries, max_threads()))
        };
        Arc::new(Self {
            entries: entries.into_boxed_slice(),
            max_seq,
            total_segments,
            hydrate_mu: Mutex::new(()),
            hydrated,
        })
    }

    #[inline]
    pub(super) fn is_hydrated(&self) -> bool {
        self.hydrated.get().is_some()
    }

    pub(super) fn slabs(
        &self,
        manifest: Option<&ManifestDb>,
    ) -> Result<&[Arc<SlabPlanes>], ManifestError> {
        if self.entries.is_empty() {
            return Ok(&[]);
        }
        if let Some(slabs) = self.hydrated.get() {
            return Ok(slabs);
        }
        let _guard = self.hydrate_mu.lock();
        if let Some(slabs) = self.hydrated.get() {
            return Ok(slabs);
        }
        let mut missing_indices = Vec::new();
        let mut missing_ids = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.filter.get().is_none() {
                missing_indices.push(idx);
                missing_ids.push(entry.meta.seg_id);
            }
        }
        if !missing_ids.is_empty() {
            if let Some(db) = manifest {
                let mut blobs = db.filter_blobs_for(&missing_ids)?;
                let mut to_decode = Vec::new();
                for idx in missing_indices {
                    let entry = &self.entries[idx];
                    if let Some(blob) = blobs.remove(&entry.meta.seg_id) {
                        to_decode.push((idx, blob));
                    } else {
                        let _ = entry.filter.set(None);
                    }
                }
                for (idx, filter) in decode_filter_blobs(to_decode) {
                    let _ = self.entries[idx].filter.set(filter);
                }
            } else {
                for idx in missing_indices {
                    let _ = self.entries[idx].filter.set(None);
                }
            }
        }
        let slabs = build_slabs_sorted(&self.entries, max_threads());
        let _ = self.hydrated.set(slabs);
        Ok(self.hydrated.get().map_or(&[], AsRef::as_ref))
    }
}

impl ColdCatalog {
    fn build(buckets: [Arc<ColdBucket>; 256], max_seq: u64, total_segments: usize) -> Arc<Self> {
        let mut non_empty_mask = [0u64; 4];
        for (idx, bucket) in buckets.iter().enumerate() {
            if !bucket.entries.is_empty() {
                non_empty_mask[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        Arc::new(Self {
            buckets,
            non_empty_mask,
            max_seq,
            total_segments,
        })
    }

    #[inline]
    fn for_each_non_empty_bucket<'a>(
        &'a self,
        mut visit: impl FnMut(usize, &'a Arc<ColdBucket>) -> bool,
    ) {
        for (word_idx, &raw_word) in self.non_empty_mask.iter().enumerate() {
            let mut word = raw_word;
            let base = word_idx << 6;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                let bucket_idx = base | bit;
                if !visit(bucket_idx, &self.buckets[bucket_idx]) {
                    return;
                }
            }
        }
    }
}

impl LiveCatalog {
    pub(super) fn from_boot_metas(
        metas: Vec<SegmentMeta>,
        mut hot_filters: HashMap<SegmentId, Vec<u8>>,
        leases: &Arc<LeaseTable>,
    ) -> Self {
        let mut seen: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(metas.len(), FastBuildHasher);
        let mut unique_metas = Vec::with_capacity(metas.len());
        let mut local_ids = Vec::with_capacity(metas.len());
        for meta in metas {
            if !seen.insert(meta.seg_id) {
                continue;
            }
            if meta.replicas & REPLICA_BIT_LOCAL != 0 {
                local_ids.push(meta.seg_id);
            }
            unique_metas.push(meta);
        }

        let mut lease_iter = leases.acquire_batch(local_ids).into_iter();
        let mut hot_raw: Vec<(SegmentMeta, Option<SegmentLease>, Option<SegmentFilter>)> =
            Vec::new();
        let mut hot_to_decode: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut cold_buckets: [Vec<Arc<SegmentEntry>>; 256] = std::array::from_fn(|_| Vec::new());

        for meta in unique_metas {
            let lease = if meta.replicas & REPLICA_BIT_LOCAL != 0 {
                lease_iter.next()
            } else {
                None
            };
            if let Some(bucket) = meta.bucket {
                cold_buckets[usize::from(bucket)].push(SegmentEntry::from_boot_lazy(meta, lease));
            } else {
                let idx = hot_raw.len();
                if let Some(blob) = hot_filters.remove(&meta.seg_id) {
                    hot_to_decode.push((idx, blob));
                }
                hot_raw.push((meta, lease, None));
            }
        }

        for (idx, filter) in decode_filter_blobs(hot_to_decode) {
            hot_raw[idx].2 = filter;
        }
        let hot_entries: Vec<Arc<SegmentEntry>> = hot_raw
            .into_iter()
            .map(|(meta, lease, filter)| SegmentEntry::from_boot_hydrated(meta, filter, lease))
            .collect();
        let hot = HotCatalog::from_entries(hot_entries);

        let mut total_cold = 0usize;
        let mut cold_max_seq = 0u64;
        let buckets: [Arc<ColdBucket>; 256] = std::array::from_fn(|idx| {
            let list = std::mem::take(&mut cold_buckets[idx]);
            total_cold = total_cold.saturating_add(list.len());
            let built = ColdBucket::from_unhydrated(list);
            cold_max_seq = cold_max_seq.max(built.max_seq);
            built
        });
        Self {
            hot,
            cold: ColdCatalog::build(buckets, cold_max_seq, total_cold),
        }
    }

    /// Builds a fully hydrated [`LiveCatalog`] from pre-decoded `(SegmentMeta, Option<SegmentFilter>)`
    /// pairs without touching `SQLite`.
    #[cfg_attr(not(any(feature = "mesh", test)), allow(dead_code))]
    pub(super) fn from_hydrated_items(
        items: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: Option<&Arc<LeaseTable>>,
    ) -> Self {
        let mut hot_entries = Vec::new();
        let mut cold_buckets: [Vec<Arc<SegmentEntry>>; 256] = std::array::from_fn(|_| Vec::new());
        let mut seen: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(items.len(), FastBuildHasher);
        for (meta, filter) in items {
            if !seen.insert(meta.seg_id) {
                continue;
            }
            let bucket = meta.bucket;
            let entry = SegmentEntry::from_item(meta, filter, leases);
            if let Some(b) = bucket {
                cold_buckets[usize::from(b)].push(entry);
            } else {
                hot_entries.push(entry);
            }
        }
        let hot = HotCatalog::from_entries(hot_entries);
        let mut total_cold = 0usize;
        let mut cold_max_seq = 0u64;
        let buckets: [Arc<ColdBucket>; 256] = std::array::from_fn(|idx| {
            let list = std::mem::take(&mut cold_buckets[idx]);
            total_cold = total_cold.saturating_add(list.len());
            let built = ColdBucket::from_hydrated(list);
            cold_max_seq = cold_max_seq.max(built.max_seq);
            built
        });
        Self {
            hot,
            cold: ColdCatalog::build(buckets, cold_max_seq, total_cold),
        }
    }

    #[cfg(feature = "mesh")]
    pub(super) fn segment_ids(&self) -> HashSet<SegmentId, FastBuildHasher> {
        let mut ids = HashSet::with_capacity_and_hasher(self.total_segments(), FastBuildHasher);
        self.for_each_segment(|entry| {
            ids.insert(entry.meta.seg_id);
            true
        });
        ids
    }

    pub(super) fn ensure_bucket_hydrated(
        &self,
        bucket: u8,
        manifest: Option<&ManifestDb>,
    ) -> Result<(), ManifestError> {
        let _ = self.cold.buckets[usize::from(bucket)].slabs(manifest)?;
        Ok(())
    }

    pub(super) fn ensure_all_cold_hydrated(
        &self,
        manifest: Option<&ManifestDb>,
    ) -> Result<(), ManifestError> {
        let Some(db) = manifest else {
            return Ok(());
        };
        let mut err: Option<ManifestError> = None;
        self.cold.for_each_non_empty_bucket(|_, cold_bucket| {
            if !cold_bucket.is_hydrated()
                && let Err(e) = cold_bucket.slabs(Some(db))
            {
                err = Some(e);
                return false;
            }
            true
        });
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }

    pub(super) fn apply_delta(
        &self,
        retired: &[SegmentMeta],
        added: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: &Arc<LeaseTable>,
    ) -> Self {
        let was_hydrated: [bool; 256] = std::array::from_fn(|i| self.cold.buckets[i].is_hydrated());
        let mut retired_set: HashSet<SegmentId, FastBuildHasher> =
            HashSet::with_capacity_and_hasher(retired.len(), FastBuildHasher);
        let mut hot_touched = false;
        let mut cold_touched = [false; 256];
        let mut any_cold_touched = false;

        for seg in retired {
            retired_set.insert(seg.seg_id);
            if let Some(b) = seg.bucket {
                cold_touched[usize::from(b)] = true;
                any_cold_touched = true;
            } else {
                hot_touched = true;
            }
        }

        let mut added_hot: Vec<Arc<SegmentEntry>> = Vec::new();
        let mut added_cold: HashMap<u8, Vec<Arc<SegmentEntry>>, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        for (meta, filter) in added {
            let bucket = meta.bucket;
            if let Some(b) = bucket {
                cold_touched[usize::from(b)] = true;
                any_cold_touched = true;
                let entry = if was_hydrated[usize::from(b)] {
                    SegmentEntry::from_item(meta, filter, Some(leases))
                } else {
                    drop(filter);
                    SegmentEntry::from_lazy(meta, Some(leases))
                };
                added_cold.entry(b).or_default().push(entry);
            } else {
                hot_touched = true;
                added_hot.push(SegmentEntry::from_item(meta, filter, Some(leases)));
            }
        }

        let next_hot = if hot_touched {
            let merged = merge_slab_entries(&self.hot.slabs, &retired_set, added_hot);
            HotCatalog::from_entries(merged)
        } else {
            Arc::clone(&self.hot)
        };

        let next_cold = if any_cold_touched {
            let mut total_cold = self.cold.total_segments;
            let mut cold_max_seq = 0u64;
            let buckets: [Arc<ColdBucket>; 256] = std::array::from_fn(|b_idx| {
                let bucket = if cold_touched[b_idx] {
                    let old_bucket = &self.cold.buckets[b_idx];
                    total_cold = total_cold.saturating_sub(old_bucket.total_segments);
                    let key = u8::try_from(b_idx).unwrap_or(0);
                    let bucket_added = added_cold.remove(&key).unwrap_or_default();
                    let merged = merge_entries(&old_bucket.entries, &retired_set, bucket_added);
                    let rebuilt = if was_hydrated[b_idx] {
                        ColdBucket::from_hydrated(merged)
                    } else {
                        ColdBucket::from_unhydrated(merged)
                    };
                    total_cold = total_cold.saturating_add(rebuilt.total_segments);
                    rebuilt
                } else {
                    Arc::clone(&self.cold.buckets[b_idx])
                };
                cold_max_seq = cold_max_seq.max(bucket.max_seq);
                bucket
            });
            ColdCatalog::build(buckets, cold_max_seq, total_cold)
        } else {
            Arc::clone(&self.cold)
        };

        Self {
            hot: next_hot,
            cold: next_cold,
        }
    }

    #[inline]
    pub(super) fn total_segments(&self) -> usize {
        self.hot.total_segments + self.cold.total_segments
    }

    #[inline]
    pub(super) fn max_seq(&self) -> Option<Sequence> {
        let raw = self.hot.max_seq.max(self.cold.max_seq);
        NonZeroU64::new(raw).map(Sequence::new)
    }

    pub(super) fn for_each_bucket_segment(
        &self,
        bucket: u8,
        mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool,
    ) {
        for slab in &self.hot.slabs {
            for entry in &slab.entries {
                if !visit(entry) {
                    return;
                }
            }
        }
        for entry in &self.cold.buckets[usize::from(bucket)].entries {
            if !visit(entry) {
                return;
            }
        }
    }

    pub(super) fn for_each_segment(&self, mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool) {
        for slab in &self.hot.slabs {
            for entry in &slab.entries {
                if !visit(entry) {
                    return;
                }
            }
        }
        self.cold.for_each_non_empty_bucket(|_, bucket| {
            for entry in &bucket.entries {
                if !visit(entry) {
                    return false;
                }
            }
            true
        });
    }

    pub(super) fn for_each_segment_ge_seq(
        &self,
        min_seq: u64,
        mut visit: impl FnMut(&Arc<SegmentEntry>) -> bool,
    ) {
        for slab in &self.hot.slabs {
            if slab.max_seq < min_seq {
                continue;
            }
            for entry in &slab.entries {
                if entry.meta.max_seq.get() >= min_seq && !visit(entry) {
                    return;
                }
            }
        }
        self.cold.for_each_non_empty_bucket(|_, bucket| {
            if bucket.max_seq < min_seq {
                return true;
            }
            for entry in &bucket.entries {
                if entry.meta.max_seq.get() < min_seq {
                    break;
                }
                if !visit(entry) {
                    return false;
                }
            }
            true
        });
    }

    #[inline]
    pub(super) fn is_bucket_hydrated(&self, bucket: u8) -> bool {
        let cold = &self.cold.buckets[usize::from(bucket)];
        cold.entries.is_empty() || cold.is_hydrated()
    }

    #[inline]
    pub(super) fn all_cold_hydrated(&self) -> bool {
        if self.cold.total_segments == 0 {
            return true;
        }
        let mut all = true;
        self.cold.for_each_non_empty_bucket(|_, bucket| {
            if !bucket.is_hydrated() {
                all = false;
                return false;
            }
            true
        });
        all
    }

    /// Zero-allocation fast segment selection for small, already-hydrated catalogs.
    pub(super) fn try_select_segments_fast<'a>(
        &'a self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut SmallSegSlice<'a>,
        remote_out: &mut SmallSegSlice<'a>,
    ) -> bool {
        let fast_ok = match &query.stream {
            Some(stream) => {
                let bucket = &self.cold.buckets[usize::from(stream_bucket(stream))];
                self.hot.total_segments + bucket.total_segments <= FAST_CATALOG_MAX_SEGMENTS
                    && (bucket.entries.is_empty() || bucket.is_hydrated())
            }
            None => self.total_segments() <= FAST_CATALOG_MAX_SEGMENTS && self.all_cold_hydrated(),
        };
        if !fast_ok {
            return false;
        }
        for slab in &self.hot.slabs {
            if !slab.select_matching_refs(query, plan, local_out, remote_out) {
                return false;
            }
        }
        if let Some(stream) = &query.stream {
            let bucket = &self.cold.buckets[usize::from(stream_bucket(stream))];
            if let Some(slabs) = bucket.hydrated.get() {
                for slab in slabs {
                    if !slab.select_matching_refs(query, plan, local_out, remote_out) {
                        return false;
                    }
                }
            }
        } else {
            let mut ok = true;
            self.cold.for_each_non_empty_bucket(|_, bucket| {
                let Some(slabs) = bucket.hydrated.get() else {
                    ok = false;
                    return false;
                };
                for slab in slabs {
                    if !slab.select_matching_refs(query, plan, local_out, remote_out) {
                        ok = false;
                        return false;
                    }
                }
                true
            });
            if !ok {
                return false;
            }
        }
        local_out.sort_newest_first();
        remote_out.sort_newest_first();
        true
    }

    /// Selects matching local segments purely from already-hydrated in-memory catalog slabs.
    ///
    /// Returns `false` if any non-empty cold bucket is unhydrated, any remote segment matches,
    /// or candidate local segments exceed `max_segments`.
    pub(super) fn try_select_segments_warm(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        max_segments: usize,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) -> bool {
        local_out.clear();
        remote_out.clear();
        for slab in &self.hot.slabs {
            slab.select_matching(query, plan, local_out, remote_out);
            if !remote_out.is_empty() || local_out.len() > max_segments {
                return false;
            }
        }
        if let Some(stream) = &query.stream {
            let bucket = &self.cold.buckets[usize::from(stream_bucket(stream))];
            if !bucket.entries.is_empty() {
                let Some(slabs) = bucket.hydrated.get() else {
                    return false;
                };
                for slab in slabs {
                    slab.select_matching(query, plan, local_out, remote_out);
                    if !remote_out.is_empty() || local_out.len() > max_segments {
                        return false;
                    }
                }
            }
        } else {
            let mut ok = true;
            self.cold.for_each_non_empty_bucket(|_, bucket| {
                let Some(slabs) = bucket.hydrated.get() else {
                    ok = false;
                    return false;
                };
                for slab in slabs {
                    slab.select_matching(query, plan, local_out, remote_out);
                    if !remote_out.is_empty() || local_out.len() > max_segments {
                        ok = false;
                        return false;
                    }
                }
                true
            });
            if !ok {
                return false;
            }
        }
        sort_entries_newest_first(local_out);
        true
    }

    pub(super) fn iter_matching<'a, 'q>(
        &'a self,
        query: &'a Query,
        plan: &'a QueryPlan<'q>,
        manifest: Option<&'a ManifestDb>,
    ) -> LazySegmentIter<'a, 'q> {
        let mut sources = Vec::with_capacity(if query.stream.is_some() { 2 } else { 16 });
        let mut heap = BinaryHeap::new();
        if !self.hot.slabs.is_empty() {
            let source_idx = u16::try_from(sources.len()).unwrap_or(u16::MAX);
            heap.push(LazyHeapKey {
                max_seq: self.hot.slabs[0].max_seq,
                seg_id: u64::MAX,
                source_idx,
            });
            sources.push(LazySource::Slabs {
                slabs: &self.hot.slabs,
                slab_idx: 0,
                rem_mask: 0,
                current: None,
            });
        }
        let push_bucket = |sources: &mut Vec<LazySource<'a>>,
                           heap: &mut BinaryHeap<LazyHeapKey>,
                           bucket: &'a ColdBucket| {
            if bucket.entries.is_empty() {
                return;
            }
            let source_idx = u16::try_from(sources.len()).unwrap_or(u16::MAX);
            if let Some(slabs) = bucket.hydrated.get() {
                if !slabs.is_empty() {
                    heap.push(LazyHeapKey {
                        max_seq: slabs[0].max_seq,
                        seg_id: u64::MAX,
                        source_idx,
                    });
                    sources.push(LazySource::Slabs {
                        slabs,
                        slab_idx: 0,
                        rem_mask: 0,
                        current: None,
                    });
                }
            } else {
                heap.push(LazyHeapKey {
                    max_seq: bucket.max_seq,
                    seg_id: u64::MAX,
                    source_idx,
                });
                sources.push(LazySource::UnhydratedBucket(bucket));
            }
        };
        if let Some(stream) = &query.stream {
            push_bucket(
                &mut sources,
                &mut heap,
                &self.cold.buckets[usize::from(stream_bucket(stream))],
            );
        } else {
            self.cold.for_each_non_empty_bucket(|_, bucket| {
                push_bucket(&mut sources, &mut heap, bucket);
                true
            });
        }
        LazySegmentIter {
            query,
            plan,
            manifest,
            sources,
            heap,
        }
    }

    /// Selects all candidate segments matching `plan`, hydrating only required cold buckets
    /// and sorting results newest-first `(max_seq DESC, seg_id DESC)`.
    pub(super) fn select_plan_segments(
        &self,
        plan: &PruneNode,
        manifest: Option<&ManifestDb>,
    ) -> Result<Vec<Arc<SegmentEntry>>, ManifestError> {
        if matches!(plan, PruneNode::None) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for slab in &self.hot.slabs {
            slab.select_matching_plan(plan, &mut out);
        }
        if let Some(buckets) = plan.required_buckets() {
            for b in buckets {
                let cold_bucket = &self.cold.buckets[usize::from(b)];
                if cold_bucket.entries.is_empty() {
                    continue;
                }
                for slab in cold_bucket.slabs(manifest)? {
                    slab.select_matching_plan(plan, &mut out);
                }
            }
        } else {
            let mut err: Option<ManifestError> = None;
            self.cold.for_each_non_empty_bucket(|_, cold_bucket| {
                match cold_bucket.slabs(manifest) {
                    Ok(slabs) => {
                        for slab in slabs {
                            slab.select_matching_plan(plan, &mut out);
                        }
                        true
                    }
                    Err(e) => {
                        err = Some(e);
                        false
                    }
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
        }
        sort_entries_newest_first(&mut out);
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn select_segments(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        manifest: Option<&ManifestDb>,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) -> Result<(), ManifestError> {
        local_out.clear();
        remote_out.clear();
        let mut iter = self.iter_matching(query, plan, manifest);
        while let Some(entry) = iter.next_entry()? {
            if entry.meta.replicas & REPLICA_BIT_LOCAL != 0 {
                local_out.push(Arc::clone(entry));
            } else {
                remote_out.push(Arc::clone(entry));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn hydrated_cold_bucket_count(&self) -> usize {
        let mut count = 0usize;
        self.cold.for_each_non_empty_bucket(|_, bucket| {
            if bucket.is_hydrated() {
                count += 1;
            }
            true
        });
        count
    }
}

impl<'a> LazySegmentIter<'a, '_> {
    pub(super) fn next_entry(&mut self) -> Result<Option<&'a Arc<SegmentEntry>>, ManifestError> {
        while let Some(top) = self.heap.pop() {
            let src_idx = usize::from(top.source_idx);
            match &mut self.sources[src_idx] {
                LazySource::UnhydratedBucket(bucket) => {
                    let slabs = bucket.slabs(self.manifest)?;
                    if !slabs.is_empty() {
                        let key = LazyHeapKey {
                            max_seq: slabs[0].max_seq,
                            seg_id: u64::MAX,
                            source_idx: top.source_idx,
                        };
                        self.sources[src_idx] = LazySource::Slabs {
                            slabs,
                            slab_idx: 0,
                            rem_mask: 0,
                            current: None,
                        };
                        self.heap.push(key);
                    }
                }
                LazySource::Slabs {
                    slabs,
                    slab_idx,
                    rem_mask,
                    current,
                } => {
                    if let Some(entry) = current.take() {
                        if *rem_mask != 0 {
                            let slot = rem_mask.trailing_zeros() as usize;
                            *rem_mask &= *rem_mask - 1;
                            let next_e = &slabs[*slab_idx].entries[slot];
                            *current = Some(next_e);
                            self.heap.push(LazyHeapKey {
                                max_seq: next_e.meta.max_seq.get(),
                                seg_id: next_e.meta.seg_id.0,
                                source_idx: top.source_idx,
                            });
                        } else if *slab_idx + 1 < slabs.len() {
                            *slab_idx += 1;
                            self.heap.push(LazyHeapKey {
                                max_seq: slabs[*slab_idx].max_seq,
                                seg_id: u64::MAX,
                                source_idx: top.source_idx,
                            });
                        }
                        return Ok(Some(entry));
                    }
                    let mask = slabs[*slab_idx].matching_mask(self.query, self.plan);
                    if mask != 0 {
                        let slot = mask.trailing_zeros() as usize;
                        *rem_mask = mask & (mask - 1);
                        let next_e = &slabs[*slab_idx].entries[slot];
                        *current = Some(next_e);
                        self.heap.push(LazyHeapKey {
                            max_seq: next_e.meta.max_seq.get(),
                            seg_id: next_e.meta.seg_id.0,
                            source_idx: top.source_idx,
                        });
                    } else if *slab_idx + 1 < slabs.len() {
                        *slab_idx += 1;
                        self.heap.push(LazyHeapKey {
                            max_seq: slabs[*slab_idx].max_seq,
                            seg_id: u64::MAX,
                            source_idx: top.source_idx,
                        });
                    }
                }
            }
        }
        Ok(None)
    }
}

pub(super) fn sort_entries_newest_first(entries: &mut [Arc<SegmentEntry>]) {
    if entries.len() > 1 {
        entries.sort_unstable_by(|a, b| {
            b.meta
                .max_seq
                .cmp(&a.meta.max_seq)
                .then_with(|| b.meta.seg_id.cmp(&a.meta.seg_id))
        });
    }
}

fn build_fts_planes(entries: &[Arc<SegmentEntry>], mut mask: u64) -> Box<[u64; 4096]> {
    let mut planes = alloc_boxed_u64_array();
    while mask != 0 {
        let slot = mask.trailing_zeros() as usize;
        let bit = 1u64 << slot;
        mask &= mask - 1;
        if let Some(bloom) = entries[slot]
            .filter
            .get()
            .and_then(Option::as_ref)
            .and_then(|f| f.fts.as_bloom())
        {
            set_slab_planes_u64(bloom.as_words(), planes.as_mut_slice(), bit);
        }
    }
    planes
}

fn build_term2048_planes(
    entries: &[Arc<SegmentEntry>],
    mut mask: u64,
    get_bloom: fn(&SegmentFilter) -> Option<&Bloom2048>,
) -> Box<[u64; 2048]> {
    let mut planes = alloc_boxed_u64_array();
    while mask != 0 {
        let slot = mask.trailing_zeros() as usize;
        let bit = 1u64 << slot;
        mask &= mask - 1;
        if let Some(bloom) = entries[slot]
            .filter
            .get()
            .and_then(Option::as_ref)
            .and_then(get_bloom)
        {
            set_slab_planes_bytes(bloom.as_bytes(), &mut planes, bit);
        }
    }
    planes
}

fn build_ingested_planes(entries: &[Arc<SegmentEntry>], mut mask: u64) -> Box<[u64; 4096]> {
    let mut planes = alloc_boxed_u64_array();
    while mask != 0 {
        let slot = mask.trailing_zeros() as usize;
        let bit = 1u64 << slot;
        mask &= mask - 1;
        if let Some(bloom) = entries[slot]
            .filter
            .get()
            .and_then(Option::as_ref)
            .and_then(|f| f.ingested_bloom.as_deref())
        {
            set_slab_planes_u64(bloom.as_words(), planes.as_mut_slice(), bit);
        }
    }
    planes
}

fn alloc_boxed_u64_array<const N: usize>() -> Box<[u64; N]> {
    vec![0u64; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| Box::new([0u64; N]))
}

#[inline]
fn set_slab_planes_u64(words_src: &[u64], planes: &mut [u64], bit: u64) {
    for (wi, &raw) in words_src.iter().enumerate() {
        let mut word = raw;
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[base_bit + tz] |= bit;
        }
    }
}

#[inline]
fn set_slab_planes_bytes(bytes: &[u8; 256], planes: &mut [u64; 2048], bit: u64) {
    for (wi, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let base_bit = wi * 64;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            word &= word - 1;
            planes[base_bit + tz] |= bit;
        }
    }
}

fn decode_filter_blobs(to_decode: Vec<(usize, Vec<u8>)>) -> Vec<(usize, Option<SegmentFilter>)> {
    if to_decode.len() < PARALLEL_FILTER_DECODE_MIN {
        return to_decode
            .into_iter()
            .map(|(idx, blob)| (idx, SegmentFilter::decode(&blob)))
            .collect();
    }
    let count = to_decode.len();
    let work: Arc<[(usize, Vec<u8>)]> = Arc::from(to_decode);
    let work_ref = Arc::clone(&work);
    match segment_pool().run_collect(count, max_threads(), move |i| {
        let (idx, ref blob) = work_ref[i];
        (idx, SegmentFilter::decode(blob))
    }) {
        Ok(decoded) => decoded,
        Err(_) => work
            .iter()
            .map(|(idx, blob)| (*idx, SegmentFilter::decode(blob)))
            .collect(),
    }
}

fn build_slabs(mut entries: Vec<Arc<SegmentEntry>>) -> Box<[Arc<SlabPlanes>]> {
    if entries.is_empty() {
        return Box::default();
    }
    sort_entries_newest_first(&mut entries);
    build_slabs_sorted(&entries, max_threads())
}

fn build_slabs_sorted(entries: &[Arc<SegmentEntry>], max_workers: usize) -> Box<[Arc<SlabPlanes>]> {
    if entries.is_empty() {
        return Box::default();
    }
    let chunk_count = entries.len().div_ceil(64);
    if chunk_count <= 1 || max_workers <= 1 {
        return entries
            .chunks(64)
            .map(|chunk| SlabPlanes::build(chunk.to_vec()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
    }
    let shared: Arc<[Arc<SegmentEntry>]> = Arc::from(entries);
    let shared_ref = Arc::clone(&shared);
    let workers = max_workers.min(chunk_count);
    match segment_pool().run_collect(chunk_count, workers, move |idx| {
        let start = idx * 64;
        let end = (start + 64).min(shared_ref.len());
        SlabPlanes::build(shared_ref[start..end].to_vec())
    }) {
        Ok(slabs) => slabs.into_boxed_slice(),
        Err(_) => entries
            .chunks(64)
            .map(|chunk| SlabPlanes::build(chunk.to_vec()))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    }
}

fn merge_entries(
    old_entries: &[Arc<SegmentEntry>],
    retired_set: &HashSet<SegmentId, FastBuildHasher>,
    added: Vec<Arc<SegmentEntry>>,
) -> Vec<Arc<SegmentEntry>> {
    let mut seen: HashSet<SegmentId, FastBuildHasher> =
        HashSet::with_capacity_and_hasher(old_entries.len() + added.len(), FastBuildHasher);
    let mut merged = Vec::with_capacity(old_entries.len() + added.len());
    for entry in added {
        if seen.insert(entry.meta.seg_id) {
            merged.push(entry);
        }
    }
    for entry in old_entries {
        if !retired_set.contains(&entry.meta.seg_id) && seen.insert(entry.meta.seg_id) {
            merged.push(Arc::clone(entry));
        }
    }
    merged
}

fn merge_slab_entries(
    old_slabs: &[Arc<SlabPlanes>],
    retired_set: &HashSet<SegmentId, FastBuildHasher>,
    added: Vec<Arc<SegmentEntry>>,
) -> Vec<Arc<SegmentEntry>> {
    let old_count: usize = old_slabs.iter().map(|s| s.len).sum();
    let mut seen: HashSet<SegmentId, FastBuildHasher> =
        HashSet::with_capacity_and_hasher(old_count + added.len(), FastBuildHasher);
    let mut merged = Vec::with_capacity(old_count + added.len());
    for entry in added {
        if seen.insert(entry.meta.seg_id) {
            merged.push(entry);
        }
    }
    for slab in old_slabs {
        for entry in &slab.entries {
            if !retired_set.contains(&entry.meta.seg_id) && seen.insert(entry.meta.seg_id) {
                merged.push(Arc::clone(entry));
            }
        }
    }
    merged
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use kernel::Timestamp;

    use crate::manifest::SegmentLevel;
    use crate::segment::SegmentKeyRange;

    use super::*;

    fn test_segment_meta(seg_id: u64, bucket: Option<u8>, seq: u64) -> SegmentMeta {
        let seq = Sequence::new(NonZeroU64::new(seq).unwrap());
        SegmentMeta {
            seg_id: SegmentId(seg_id),
            level: if bucket.is_some() {
                SegmentLevel::L3
            } else {
                SegmentLevel::L0
            },
            bucket,
            rel_path: format!("blocks/test/{seg_id:08}.eblk"),
            epoch: 1,
            size_bytes: 1_024,
            sha256: [0u8; 32],
            event_count: 10,
            min_seq: seq,
            max_seq: seq,
            earliest_at: Timestamp::from_millis(1_000),
            latest_at: Timestamp::from_millis(2_000),
            earliest_ingested_at: Timestamp::from_millis(1_000),
            latest_ingested_at: Timestamp::from_millis(2_000),
            replicas: REPLICA_BIT_LOCAL,
        }
    }

    fn test_segment_filter(kind_name: &str) -> SegmentFilter {
        SegmentFilter {
            has_parents: false,
            has_fts: false,
            has_senders: false,
            has_ingested_fine: false,
            has_ingested_coarse: false,
            fts: TermFilter4096::None,
            senders: TermFilter2048::None,
            parents: TermFilter2048::None,
            ingested_bloom: None,
            kinds: LabelFilter::Exact(Box::from([Kind::try_from(kind_name).unwrap()])),
            sources: LabelFilter::Unknown,
            streams: LabelFilter::Unknown,
            has_short_text: false,
            ascii_chars: [0, 0],
            key_range: SegmentKeyRange::default(),
        }
    }

    #[test]
    fn apply_delta_keeps_unhydrated_cold_buckets_lazy_and_retains_hydrated_filters() {
        let leases = LeaseTable::new();
        let unhydrated_bucket = 10u8;
        let hydrated_bucket = 20u8;
        let empty_bucket = 30u8;

        let initial = LiveCatalog::from_boot_metas(
            vec![
                test_segment_meta(1, Some(unhydrated_bucket), 10),
                test_segment_meta(2, Some(hydrated_bucket), 20),
            ],
            HashMap::new(),
            &leases,
        );
        initial
            .ensure_bucket_hydrated(hydrated_bucket, None)
            .unwrap();
        assert!(!initial.cold.buckets[usize::from(unhydrated_bucket)].is_hydrated());
        assert!(initial.cold.buckets[usize::from(hydrated_bucket)].is_hydrated());
        assert!(!initial.cold.buckets[usize::from(empty_bucket)].is_hydrated());

        let next = initial.apply_delta(
            &[],
            vec![
                (
                    test_segment_meta(11, Some(unhydrated_bucket), 110),
                    Some(test_segment_filter("alpha")),
                ),
                (
                    test_segment_meta(21, Some(hydrated_bucket), 120),
                    Some(test_segment_filter("beta")),
                ),
                (
                    test_segment_meta(31, Some(empty_bucket), 130),
                    Some(test_segment_filter("gamma")),
                ),
            ],
            &leases,
        );

        // Unhydrated buckets stay unhydrated and drop the in-memory filter on newly added entries.
        let b_unhydrated = &next.cold.buckets[usize::from(unhydrated_bucket)];
        assert!(!b_unhydrated.is_hydrated());
        let added_unhydrated = b_unhydrated
            .entries
            .iter()
            .find(|e| e.meta.seg_id == SegmentId(11))
            .expect("missing seg 11 in unhydrated bucket");
        assert!(added_unhydrated.filter.get().is_none());

        let b_empty = &next.cold.buckets[usize::from(empty_bucket)];
        assert!(!b_empty.is_hydrated());
        let added_empty = b_empty
            .entries
            .iter()
            .find(|e| e.meta.seg_id == SegmentId(31))
            .expect("missing seg 31 in previously empty bucket");
        assert!(added_empty.filter.get().is_none());

        // Already-hydrated bucket stays hydrated and retains the new segment's filter in memory.
        let b_hydrated = &next.cold.buckets[usize::from(hydrated_bucket)];
        assert!(b_hydrated.is_hydrated());
        let added_hydrated = b_hydrated
            .entries
            .iter()
            .find(|e| e.meta.seg_id == SegmentId(21))
            .expect("missing seg 21 in hydrated bucket");
        assert!(
            added_hydrated
                .filter
                .get()
                .and_then(Option::as_ref)
                .is_some()
        );

        let slabs = b_hydrated.slabs(None).unwrap();
        assert_eq!(slabs.len(), 1);
        let beta = Kind::try_from("beta").unwrap();
        let other = Kind::try_from("other").unwrap();
        let beta_mask = slabs[0].probe_kind_mask(slabs[0].full_mask(), &beta);
        let other_mask = slabs[0].probe_kind_mask(slabs[0].full_mask(), &other);
        // Seg 21 (slot 0, newest) matches "beta" and is pruned for "other"; Seg 2 (slot 1, no filter)
        // stays in fallback for both.
        assert_eq!(beta_mask & 1, 1);
        assert_eq!(other_mask & 1, 0);
    }
}
