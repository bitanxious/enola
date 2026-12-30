//! Bit-sliced live segment catalog (`HotCatalog`, `ColdCatalog`, and `SlabPlanes`).

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use kernel::{InstanceName, Kind, Query, Sequence};
use parking_lot::Mutex;

use crate::index::{FastBuildHasher, bloom2048_bits_u64, bloom4096_bits_u64, stream_bucket};
use crate::manifest::{
    LeaseTable, ManifestDb, ManifestError, REPLICA_BIT_LOCAL, SegmentId, SegmentLease, SegmentMeta,
};
use crate::pool::{max_threads, segment_pool};
use crate::segment::{LabelFilter, SegmentFilter};

use super::query::{IngestedWindowProbes, QueryPlan};

const PARALLEL_FILTER_DECODE_MIN: usize = 16;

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
    pub(super) ingested_planes: Option<Box<[u64; 4096]>>,
    pub(super) no_ingested_fine_mask: u64,
    pub(super) no_ingested_coarse_mask: u64,
    pub(super) kind_planes: HashMap<Kind, u64, FastBuildHasher>,
    pub(super) kind_fallback_mask: u64,
    pub(super) source_planes: HashMap<InstanceName, u64, FastBuildHasher>,
    pub(super) source_fallback_mask: u64,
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
    pub(super) all_hydrated: AtomicBool,
    pub(super) max_seq: u64,
    pub(super) total_segments: usize,
}

pub(super) struct LiveCatalog {
    pub(super) hot: Arc<HotCatalog>,
    pub(super) cold: Arc<ColdCatalog>,
}

impl SegmentEntry {
    pub(super) fn from_item(
        meta: SegmentMeta,
        filter: Option<SegmentFilter>,
        leases: &Arc<LeaseTable>,
    ) -> Arc<Self> {
        let lease = (meta.replicas & REPLICA_BIT_LOCAL != 0).then(|| leases.acquire(meta.seg_id));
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

    #[inline]
    pub(super) fn may_contain_source(&self, source: &InstanceName) -> bool {
        self.filter
            .get()
            .and_then(Option::as_ref)
            .is_none_or(|f| f.sources.might_contain(source))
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
        let mut fts_planes: Option<Box<[u64; 4096]>> = None;
        let mut short_text_mask = 0u64;
        let mut ascii_planes: Option<Box<[u64; 128]>> = None;

        let mut sender_bloom_mask = 0u64;
        let mut sender_fuse_mask = 0u64;
        let mut no_senders_mask = 0u64;
        let mut sender_planes: Option<Box<[u64; 2048]>> = None;

        let mut parent_bloom_mask = 0u64;
        let mut parent_fuse_mask = 0u64;
        let mut parent_unknown_mask = 0u64;
        let mut has_parents_mask = 0u64;
        let mut parent_planes: Option<Box<[u64; 2048]>> = None;

        let mut ingested_planes: Option<Box<[u64; 4096]>> = None;
        let mut no_ingested_fine_mask = 0u64;
        let mut no_ingested_coarse_mask = 0u64;

        let mut kind_planes: HashMap<Kind, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut kind_fallback_mask = 0u64;
        let mut source_planes: HashMap<InstanceName, u64, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut source_fallback_mask = 0u64;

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
                continue;
            };

            if filter.has_short_text {
                short_text_mask |= bit;
                let planes = ascii_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(&filter.ascii_chars, planes.as_mut_slice(), bit);
                if filter.has_fts {
                    if filter.fts_fuse.is_some() {
                        fts_fuse_mask |= bit;
                    } else {
                        fts_bloom_mask |= bit;
                        let fts_p = fts_planes.get_or_insert_with(alloc_boxed_u64_array);
                        set_slab_planes_u64(filter.fts_bloom.as_words(), fts_p.as_mut_slice(), bit);
                    }
                }
            } else if !filter.has_fts {
                no_fts_mask |= bit;
            } else if filter.fts_fuse.is_some() {
                fts_fuse_mask |= bit;
            } else {
                fts_bloom_mask |= bit;
                let planes = fts_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(filter.fts_bloom.as_words(), planes.as_mut_slice(), bit);
            }

            if !filter.has_senders {
                no_senders_mask |= bit;
            } else if filter.sender_fuse.is_some() {
                sender_fuse_mask |= bit;
            } else {
                sender_bloom_mask |= bit;
                let planes = sender_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_bytes(filter.sender_bloom.as_bytes(), planes, bit);
            }

            if filter.has_parents {
                has_parents_mask |= bit;
                if filter.parent_fuse.is_some() {
                    parent_fuse_mask |= bit;
                } else {
                    parent_bloom_mask |= bit;
                    let planes = parent_planes.get_or_insert_with(alloc_boxed_u64_array);
                    set_slab_planes_bytes(filter.parent_bloom.as_bytes(), planes, bit);
                }
            }

            if let Some(bloom) = &filter.ingested_bloom {
                let planes = ingested_planes.get_or_insert_with(alloc_boxed_u64_array);
                set_slab_planes_u64(bloom.as_words(), planes.as_mut_slice(), bit);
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
        }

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
            ingested_planes,
            no_ingested_fine_mask,
            no_ingested_coarse_mask,
            kind_planes,
            kind_fallback_mask,
            source_planes,
            source_fallback_mask,
        })
    }

    #[inline]
    fn segment_matches_bounds(&self, slot: usize, query: &Query) -> bool {
        if let Some(since) = query.since
            && self.latest_at[slot] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.until
            && self.earliest_at[slot] > until.as_millis()
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && self.latest_ingested[slot] < since.as_millis()
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && self.earliest_ingested[slot] > until.as_millis()
        {
            return false;
        }
        true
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

    fn probe_parent_mask(&self, mask: u64, ph: u64) -> u64 {
        let cand = mask & self.has_parents_mask;
        if cand == 0 {
            return 0;
        }
        let mut hit = cand & self.parent_unknown_mask;
        let bloom_cand = cand & self.parent_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.parent_planes
        {
            let [b0, b1, b2] = bloom2048_bits_u64(ph);
            hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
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
                .and_then(|f| f.parent_fuse.as_ref())
                .is_none_or(|fuse| fuse.might_contain(ph))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_sender_mask(&self, mask: u64, sh: u64) -> u64 {
        let mut hit = mask & self.no_senders_mask;
        let bloom_cand = mask & self.sender_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.sender_planes
        {
            let [b0, b1, b2] = bloom2048_bits_u64(sh);
            hit |= bloom_cand & planes[b0] & planes[b1] & planes[b2];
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
                .and_then(|f| f.sender_fuse.as_ref())
                .is_none_or(|fuse| fuse.might_contain(sh))
            {
                hit |= bit;
            }
        }
        hit
    }

    fn probe_ingested(&self, probes: &IngestedWindowProbes) -> u64 {
        match probes {
            IngestedWindowProbes::None => u64::MAX,
            IngestedWindowProbes::FineOrCoarse {
                fine,
                fine_len,
                coarse,
                coarse_len,
            } => {
                let Some(planes) = &self.ingested_planes else {
                    return u64::MAX;
                };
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
                (no_fine & no_coarse) | (!no_fine & fine_hit) | (no_fine & !no_coarse & coarse_hit)
            }
            IngestedWindowProbes::CoarseOnly { coarse, coarse_len } => {
                let Some(planes) = &self.ingested_planes else {
                    return u64::MAX;
                };
                let mut coarse_hit = 0u64;
                for &h in &coarse[..*coarse_len] {
                    let [b0, b1, b2] = bloom4096_bits_u64(h);
                    coarse_hit |= planes[b0] & planes[b1] & planes[b2];
                }
                self.no_ingested_coarse_mask | coarse_hit
            }
        }
    }

    fn probe_fts_mask(&self, mask: u64, terms: &[u64], query: &Query) -> u64 {
        let mut hit = mask & self.no_fts_mask;
        let mut bloom_cand = mask & self.fts_bloom_mask;
        if bloom_cand != 0
            && let Some(planes) = &self.fts_planes
        {
            for &term in terms {
                let [b0, b1, b2] = bloom4096_bits_u64(term);
                bloom_cand &= planes[b0] & planes[b1] & planes[b2];
                if bloom_cand == 0 {
                    break;
                }
            }
            hit |= bloom_cand;
        }
        let mut fuse_cand = mask & self.fts_fuse_mask;
        while fuse_cand != 0 {
            let slot = fuse_cand.trailing_zeros() as usize;
            let bit = 1u64 << slot;
            fuse_cand &= fuse_cand - 1;
            if !self.segment_matches_bounds(slot, query) {
                continue;
            }
            if self.entries[slot]
                .filter
                .get()
                .and_then(Option::as_ref)
                .and_then(|f| f.fts_fuse.as_ref())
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

    fn select_matching(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) {
        if let Some(since) = query.since
            && self.max_latest_at < since.as_millis()
        {
            return;
        }
        if let Some(until) = query.until
            && self.min_earliest_at > until.as_millis()
        {
            return;
        }
        if let Some(since) = query.ingested_since
            && self.max_latest_ingested < since.as_millis()
        {
            return;
        }
        if let Some(until) = query.ingested_until
            && self.min_earliest_ingested > until.as_millis()
        {
            return;
        }
        let mut mask = if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        };
        if let Some(kind) = &query.kind {
            mask &= self.probe_kind_mask(mask, kind);
            if mask == 0 {
                return;
            }
        }
        let wanted_source = query
            .source
            .as_ref()
            .or_else(|| query.stream.as_ref().map(|s| &s.source));
        if let Some(source) = wanted_source {
            mask &= self.probe_source_mask(mask, source);
            if mask == 0 {
                return;
            }
        }
        if let Some(ph) = plan.parent_hash {
            mask &= self.probe_parent_mask(mask, ph);
            if mask == 0 {
                return;
            }
        }
        if let Some(sh) = plan.sender_hash {
            mask &= self.probe_sender_mask(mask, sh);
            if mask == 0 {
                return;
            }
        }
        mask &= self.probe_ingested(&plan.ingested_probes);
        if mask == 0 {
            return;
        }
        if let Some(req_ascii) = plan.ascii_chars_mask {
            mask &= self.probe_ascii_chars_mask(mask, req_ascii);
            if mask == 0 {
                return;
            }
        }
        let fts_terms = plan.fts_terms();
        if !fts_terms.is_empty() {
            mask &= self.probe_fts_mask(mask, fts_terms, query);
            if mask == 0 {
                return;
            }
        } else if let Some(short_term) = plan.short_term {
            let indexed = mask & self.short_text_mask;
            let legacy = mask & !self.short_text_mask;
            let short_hit = if indexed != 0 {
                self.probe_fts_mask(indexed, &[short_term], query)
            } else {
                0
            };
            mask = legacy | short_hit;
            if mask == 0 {
                return;
            }
        }
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.segment_matches_bounds(slot, query) {
                let entry = &self.entries[slot];
                if entry.meta.replicas & REPLICA_BIT_LOCAL != 0 {
                    local_out.push(Arc::clone(entry));
                } else {
                    remote_out.push(Arc::clone(entry));
                }
            }
        }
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

    pub(super) fn slabs(&self, manifest: &ManifestDb) -> Result<&[Arc<SlabPlanes>], ManifestError> {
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
            let mut blobs = manifest.filter_blobs_for(&missing_ids)?;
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
        }
        let slabs = build_slabs_sorted(&self.entries, max_threads());
        let _ = self.hydrated.set(slabs);
        Ok(self.hydrated.get().map_or(&[], AsRef::as_ref))
    }

    fn finish_hydration_with_filters_loaded(&self, slab_workers: usize) {
        if self.entries.is_empty() || self.hydrated.get().is_some() {
            return;
        }
        let _guard = self.hydrate_mu.lock();
        if self.hydrated.get().is_some() {
            return;
        }
        let slabs = build_slabs_sorted(&self.entries, slab_workers);
        let _ = self.hydrated.set(slabs);
    }
}

impl ColdCatalog {
    fn build(buckets: [Arc<ColdBucket>; 256], max_seq: u64, total_segments: usize) -> Arc<Self> {
        let mut non_empty_mask = [0u64; 4];
        let mut all_hydrated = true;
        for (idx, bucket) in buckets.iter().enumerate() {
            if !bucket.entries.is_empty() {
                non_empty_mask[idx >> 6] |= 1u64 << (idx & 63);
                if !bucket.is_hydrated() {
                    all_hydrated = false;
                }
            }
        }
        Arc::new(Self {
            buckets,
            non_empty_mask,
            all_hydrated: AtomicBool::new(all_hydrated),
            max_seq,
            total_segments,
        })
    }

    #[inline]
    fn for_each_non_empty_bucket(&self, mut visit: impl FnMut(usize, &Arc<ColdBucket>) -> bool) {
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

    #[cfg(test)]
    pub(super) fn from_manifest_items(
        items: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: &Arc<LeaseTable>,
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

    pub(super) fn ensure_bucket_hydrated(
        &self,
        bucket: u8,
        manifest: &ManifestDb,
    ) -> Result<(), ManifestError> {
        let _ = self.cold.buckets[usize::from(bucket)].slabs(manifest)?;
        Ok(())
    }

    pub(super) fn ensure_all_cold_hydrated(
        &self,
        manifest: &ManifestDb,
    ) -> Result<(), ManifestError> {
        if self.cold.all_hydrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut unhydrated_buckets = Vec::new();
        self.cold.for_each_non_empty_bucket(|b_idx, bucket| {
            if !bucket.is_hydrated() {
                unhydrated_buckets.push(b_idx);
            }
            true
        });
        if unhydrated_buckets.is_empty() {
            self.cold.all_hydrated.store(true, Ordering::Release);
            return Ok(());
        }

        let mut missing_locs = Vec::new();
        let mut missing_ids = Vec::new();
        for &b_idx in &unhydrated_buckets {
            for (e_idx, entry) in self.cold.buckets[b_idx].entries.iter().enumerate() {
                if entry.filter.get().is_none() {
                    missing_locs.push((b_idx, e_idx));
                    missing_ids.push(entry.meta.seg_id);
                }
            }
        }

        if !missing_ids.is_empty() {
            let mut blobs = manifest.filter_blobs_for(&missing_ids)?;
            let mut to_decode = Vec::new();
            for (loc_idx, &(b_idx, e_idx)) in missing_locs.iter().enumerate() {
                let entry = &self.cold.buckets[b_idx].entries[e_idx];
                if let Some(blob) = blobs.remove(&entry.meta.seg_id) {
                    to_decode.push((loc_idx, blob));
                } else {
                    let _ = entry.filter.set(None);
                }
            }
            for (loc_idx, filter) in decode_filter_blobs(to_decode) {
                let (b_idx, e_idx) = missing_locs[loc_idx];
                let _ = self.cold.buckets[b_idx].entries[e_idx].filter.set(filter);
            }
        }

        let buckets_to_build: Vec<Arc<ColdBucket>> = unhydrated_buckets
            .into_iter()
            .filter_map(|b_idx| {
                let bucket = &self.cold.buckets[b_idx];
                (!bucket.is_hydrated()).then(|| Arc::clone(bucket))
            })
            .collect();
        if buckets_to_build.is_empty() {
            self.cold.all_hydrated.store(true, Ordering::Release);
            return Ok(());
        }
        if buckets_to_build.len() == 1 {
            buckets_to_build[0].finish_hydration_with_filters_loaded(max_threads());
            self.cold.all_hydrated.store(true, Ordering::Release);
            return Ok(());
        }
        let count = buckets_to_build.len();
        let workers = max_threads().min(count);
        let shared: Arc<[Arc<ColdBucket>]> = Arc::from(buckets_to_build);
        let shared_ref = Arc::clone(&shared);
        if segment_pool()
            .run_batch(count, workers, move |i| {
                shared_ref[i].finish_hydration_with_filters_loaded(1);
            })
            .is_err()
        {
            for bucket in shared.iter() {
                bucket.finish_hydration_with_filters_loaded(1);
            }
        }
        self.cold.all_hydrated.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn apply_delta(
        &self,
        retired: &[SegmentMeta],
        added: Vec<(SegmentMeta, Option<SegmentFilter>)>,
        leases: &Arc<LeaseTable>,
    ) -> Self {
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
            let entry = SegmentEntry::from_item(meta, filter, leases);
            if let Some(b) = bucket {
                cold_touched[usize::from(b)] = true;
                any_cold_touched = true;
                added_cold.entry(b).or_default().push(entry);
            } else {
                hot_touched = true;
                added_hot.push(entry);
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
                    let rebuilt = if old_bucket.is_hydrated() {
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

    #[inline]
    pub(super) fn single_bucket_segment(&self, bucket: u8) -> Option<&Arc<SegmentEntry>> {
        let cold_bucket = &self.cold.buckets[usize::from(bucket)];
        let count = self.hot.total_segments + cold_bucket.total_segments;
        if count != 1 {
            return None;
        }
        if self.hot.total_segments == 1 {
            return self.hot.slabs.first()?.entries.first();
        }
        cold_bucket.entries.first()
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

    pub(super) fn select_segments(
        &self,
        query: &Query,
        plan: &QueryPlan<'_>,
        manifest: &ManifestDb,
        local_out: &mut Vec<Arc<SegmentEntry>>,
        remote_out: &mut Vec<Arc<SegmentEntry>>,
    ) -> Result<(), ManifestError> {
        local_out.clear();
        remote_out.clear();
        for slab in &self.hot.slabs {
            slab.select_matching(query, plan, local_out, remote_out);
        }
        if let Some(stream) = &query.stream {
            let bucket = usize::from(stream_bucket(stream));
            for slab in self.cold.buckets[bucket].slabs(manifest)? {
                slab.select_matching(query, plan, local_out, remote_out);
            }
        } else {
            self.ensure_all_cold_hydrated(manifest)?;
            let mut err: Option<ManifestError> = None;
            self.cold
                .for_each_non_empty_bucket(|_, bucket| match bucket.slabs(manifest) {
                    Ok(slabs) => {
                        for slab in slabs {
                            slab.select_matching(query, plan, local_out, remote_out);
                        }
                        true
                    }
                    Err(e) => {
                        err = Some(e);
                        false
                    }
                });
            if let Some(e) = err {
                return Err(e);
            }
        }
        sort_entries_newest_first(local_out);
        sort_entries_newest_first(remote_out);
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
