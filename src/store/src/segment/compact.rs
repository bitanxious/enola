//! Streaming wave compaction, zero-decode block passthrough, and streaming index merge.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use kernel::{CodecId, Key, NodeId, StoredEvent, StreamId};

use crate::index::{BlockBloomProbe, Bloom2048, Bloom4096, FastBuildHasher, Fuse8, decode_uvarint};
use crate::pool::segment_pool;
use crate::postings::{
    DecodedIngestedPage, DecodedPostingPage, DeltaIds, FTS_PROMOTE_ROW_MAX, INGESTED_PAGE_ROWS,
    IngestedPageMeta, MINI_GROUP_BITS, MULTIGRAN_BUDGET_DEN, MULTIGRAN_BUDGET_NUM,
    MULTIGRAN_MIN_BLOCKS, POSTING_PAGE_KEYS, PostingGranularity, PostingPageMeta,
    RawCompactPostingPage, RawPostingPageBuilder, UNIVERSAL_DF_DEN, UNIVERSAL_DF_NUM,
    assemble_ingested_parts, assemble_posting_parts, build_raw_ingested_page,
    compress_raw_ingested_pages_batch, compress_raw_posting_pages_batch, delta_uvarint_byte_len,
    ordered_u64_to_i64,
};
use crate::retention::RetentionTimeBasis;
use crate::wal::sync_dir;

use super::format::{
    BLOCK_HEADER_BYTES, BlockKeyFilter, BlockMeta, COLUMN_COUNT, ColumnDesc, ColumnKind,
    FLAG_CONSTANT_KIND, FLAG_DELTA_ORIGINS, FLAG_SPARSE_EMPTY, FTS_ROW_LEVEL_MAX,
    FUSE8_FTS_MIN_KEYS, FUSE8_PARENT_MIN_KEYS, FUSE8_SENDER_MIN_KEYS, L1_L2_PREUNION_MAX_NODES,
    PARALLEL_BLOCK_WAVE, PASSTHROUGH_CHUNK_BLOCKS, PostingSectionKind, RAW_CODEC,
    ReaderOverlaysMap, SCRATCH_TRIM_BYTES, SEGMENT_MAGIC, STREAM_MERGE_PAGE_BATCH, SegmentError,
    SegmentSummary, TRAILER_INDEX_FLAGS_MASK, WAVE_RAW_BYTES_CAP, ZSTD_CODEC,
    decode_sparse_parents, encode_sparse_parents, expected_trailer_flags, temp_path_for_boot,
};
use super::reader::{KeyFilterPageCache, SegmentReader};
use super::writer::{
    BlockRows, BuiltBlock, DictSnapshot, EncodedIngestedParts, HashedWriter, IndexBlobs,
    IngestedBloomBuilder, OwnedBlockSource, OwnedWriteOptions, PassthroughKindInfo, SegmentBounds,
    SegmentIndexAcc, SliceSlot, SortedIngestedBuckets, SortedPostingBuckets, TempPathGuard,
    WorkSpanSpec, build_block_wave, build_fresh_index_blobs, build_single_block_tl,
    compute_row_bits, empty_bounds, finish_segment_file, pack_column_into, pool_err,
    sort_fresh_index_buckets, trim_vec,
};

thread_local! {
    static COMPACT_DEC_SCRATCH: RefCell<CompactDecodeScratch> = RefCell::new(CompactDecodeScratch::new());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassthroughMode {
    Disabled,
    Full,
    TextUpgrade,
}

pub(crate) struct CompactInput {
    pub reader: Arc<SegmentReader>,
    pub stream_indices: Option<Arc<[u32]>>,
    pub passthrough: PassthroughMode,
    /// Optional `(basis, target_epoch, epoch_ms)` epoch filter (`ts.div_euclid(epoch_ms) == target_epoch`).
    pub time_epoch_filter: Option<(RetentionTimeBasis, i64, i64)>,
}

struct ReaderDictRemap {
    kind_map: Box<[u16]>,
    kind_identity: bool,
    node_map: Box<[u16]>,
    node_identity: bool,
}

struct CompactDecodeScratch {
    raw_buf: Vec<u8>,
    cols: [Vec<u8>; COLUMN_COUNT],
    events: Vec<StoredEvent>,
    sort_keys: Vec<SliceSlot>,
    col_buf: Vec<u8>,
    zstd_scratch: Vec<u8>,
    frame_buf: Vec<u8>,
}

struct PassthroughState<'a> {
    inputs: &'a [CompactInput],
    remaps: &'a [Vec<Option<u32>>],
    pt_new_bids: &'a [Vec<u32>],
    has_passthrough: &'a [bool],
}

enum WaveTask {
    PurePassthroughChunk {
        stream_idx: u32,
        base_block_id: u32,
        is_whole_stream_single_block: bool,
        is_stream_end: bool,
        blocks: Vec<(usize, BlockMeta)>,
    },
    StreamTask {
        stream_idx: u32,
        base_block_id: u32,
        is_single_block_stream: bool,
        passthrough_prefix_len: usize,
        blocks: Vec<(usize, BlockMeta)>,
    },
}

struct PassthroughBlockOutput {
    reader_idx: usize,
    orig_meta: BlockMeta,
    meta: BlockMeta,
    key_filter: BlockKeyFilter,
    raw_bytes: Vec<u8>,
    remapped_kinds: Option<(u64, Vec<u16>)>,
}

enum WaveBlockOutput {
    Passthrough(Box<PassthroughBlockOutput>),
    Built(Box<BuiltBlock>),
}

struct WaveTaskResult {
    stream_idx: u32,
    may_have_passthrough: bool,
    is_stream_end: bool,
    outputs: Vec<WaveBlockOutput>,
}

struct CompactOverlayTracker {
    reader_overlays: Vec<Option<ReaderOverlaysMap>>,
    cur_passthrough: Vec<(usize, BlockMeta, BlockKeyFilter)>,
    cur_fresh_keys: Vec<Key>,
    cur_has_passthrough: bool,
    cur_has_built: bool,
}

struct FreshPostingCursor {
    buckets: SortedPostingBuckets,
    bucket_idx: usize,
    entry_idx: usize,
}

struct PassthroughPostingCursor<'a> {
    reader: &'a SegmentReader,
    kind: PostingSectionKind,
    pages: &'a [PostingPageMeta],
    page_idx: usize,
    page: Option<DecodedPostingPage>,
    entry_idx: usize,
    remap: &'a [Option<u32>],
    pt_new_bids: &'a [u32],
}

struct FreshIngestedCursor {
    buckets: SortedIngestedBuckets,
    bucket_idx: usize,
    row_idx: usize,
}

struct PassthroughIngestedCursor<'a> {
    reader: &'a SegmentReader,
    pages: &'a [IngestedPageMeta],
    page_idx: usize,
    page: Option<DecodedIngestedPage>,
    row_idx: usize,
    remap: &'a [Option<u32>],
    row_bits: u8,
    row_mask: u32,
    current: Option<(i64, u32)>,
}

struct MergeRun {
    granularity: PostingGranularity,
    ids: Vec<u32>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CompactionStats {
    pub(super) passthrough_blocks: u32,
    pub(super) decoded_blocks: u32,
}

#[cfg(test)]
type CompactInnerOut = (SegmentSummary, CompactionStats);

#[cfg(not(test))]
type CompactInnerOut = SegmentSummary;

impl CompactDecodeScratch {
    fn new() -> Self {
        Self {
            raw_buf: Vec::new(),
            cols: std::array::from_fn(|_| Vec::new()),
            events: Vec::new(),
            sort_keys: Vec::new(),
            col_buf: Vec::new(),
            zstd_scratch: Vec::new(),
            frame_buf: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.raw_buf.clear();
        for col in &mut self.cols {
            col.clear();
        }
        self.events.clear();
        self.sort_keys.clear();
        self.col_buf.clear();
        self.frame_buf.clear();
    }

    fn trim(&mut self) {
        trim_vec(&mut self.raw_buf);
        for col in &mut self.cols {
            trim_vec(col);
        }
        if self.events.capacity() * std::mem::size_of::<StoredEvent>() > SCRATCH_TRIM_BYTES {
            self.events = Vec::new();
        }
        if self.sort_keys.capacity() * std::mem::size_of::<SliceSlot>() > SCRATCH_TRIM_BYTES {
            self.sort_keys = Vec::new();
        }
        trim_vec(&mut self.col_buf);
        trim_vec(&mut self.zstd_scratch);
        trim_vec(&mut self.frame_buf);
    }
}

impl CompactOverlayTracker {
    fn new(num_inputs: usize) -> Self {
        Self {
            reader_overlays: (0..num_inputs).map(|_| None).collect(),
            cur_passthrough: Vec::new(),
            cur_fresh_keys: Vec::new(),
            cur_has_passthrough: false,
            cur_has_built: false,
        }
    }

    fn ensure_reader_overlays(
        &mut self,
        r_idx: usize,
        reader: &SegmentReader,
    ) -> Result<(), SegmentError> {
        if self.reader_overlays[r_idx].is_none() {
            self.reader_overlays[r_idx] = Some(reader.read_all_overlays()?);
        }
        Ok(())
    }

    fn reset_stream(&mut self) {
        self.cur_passthrough.clear();
        self.cur_fresh_keys.clear();
        self.cur_has_passthrough = false;
        self.cur_has_built = false;
    }
}

impl FreshPostingCursor {
    fn new(buckets: SortedPostingBuckets) -> Self {
        let mut cursor = Self {
            buckets,
            bucket_idx: 0,
            entry_idx: 0,
        };
        cursor.skip_empty_buckets();
        cursor
    }

    fn skip_empty_buckets(&mut self) {
        if let SortedPostingBuckets::Partitioned(ref arr) = self.buckets {
            while self.bucket_idx < 256 && self.entry_idx >= arr[self.bucket_idx].keys.len() {
                self.bucket_idx += 1;
                self.entry_idx = 0;
            }
        }
    }

    fn current(&self) -> Option<(u64, PostingGranularity, &[u8])> {
        match &self.buckets {
            SortedPostingBuckets::Single(b) => {
                let &key = b.keys.get(self.entry_idx)?;
                let granularity = b.granularities[self.entry_idx];
                Some((key, granularity, b.entry_bytes(self.entry_idx)))
            }
            SortedPostingBuckets::Partitioned(arr) => {
                if self.bucket_idx >= 256 {
                    return None;
                }
                let b = &arr[self.bucket_idx];
                let &key = b.keys.get(self.entry_idx)?;
                let granularity = b.granularities[self.entry_idx];
                Some((key, granularity, b.entry_bytes(self.entry_idx)))
            }
        }
    }

    fn advance(&mut self) {
        self.entry_idx += 1;
        self.skip_empty_buckets();
    }
}

impl<'a> PassthroughPostingCursor<'a> {
    fn open(
        reader: &'a SegmentReader,
        kind: PostingSectionKind,
        remap: &'a [Option<u32>],
        pt_new_bids: &'a [u32],
    ) -> Result<Option<Self>, SegmentError> {
        let Some(dir) = reader.posting_dir(kind)? else {
            return Ok(None);
        };
        if dir.pages.is_empty() {
            return Ok(None);
        }
        let mut cursor = Self {
            reader,
            kind,
            pages: &dir.pages,
            page_idx: 0,
            page: None,
            entry_idx: 0,
            remap,
            pt_new_bids,
        };
        cursor.load_next_nonempty_page()?;
        Ok(cursor.page.is_some().then_some(cursor))
    }

    fn load_next_nonempty_page(&mut self) -> Result<(), SegmentError> {
        self.page = None;
        self.entry_idx = 0;
        while self.page_idx < self.pages.len() {
            let page_ref = self.pages[self.page_idx];
            self.page_idx += 1;
            let decoded = self.reader.read_posting_page(self.kind, page_ref)?;
            if decoded.len() > 0 {
                self.page = Some(decoded);
                return Ok(());
            }
        }
        Ok(())
    }

    fn current_key(&self) -> Option<u64> {
        let page = self.page.as_ref()?;
        page.entry(self.entry_idx).map(|e| e.key)
    }

    fn remap_current_into(
        &self,
        row_bits: u8,
        row_mask: u32,
        out: &mut Vec<u32>,
    ) -> Option<PostingGranularity> {
        out.clear();
        let entry = self.page.as_ref()?.entry(self.entry_idx)?;
        match entry.granularity {
            PostingGranularity::Row => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|doc| {
                    let old_bid = (*doc >> row_bits) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        *doc = (new_bid << row_bits) | (*doc & row_mask);
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::Row)
            }
            PostingGranularity::Block => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|bid| {
                    if let Some(Some(new_bid)) = self.remap.get(*bid as usize) {
                        *bid = *new_bid;
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::Block)
            }
            PostingGranularity::MiniGroup16 => {
                DeltaIds::new(entry.bytes).decode_into(out);
                out.retain_mut(|gid| {
                    let old_bid = (*gid >> MINI_GROUP_BITS) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        *gid = (new_bid << MINI_GROUP_BITS) | (*gid & 0xf);
                        true
                    } else {
                        false
                    }
                });
                Some(PostingGranularity::MiniGroup16)
            }
            PostingGranularity::Universal => {
                out.extend_from_slice(self.pt_new_bids);
                Some(PostingGranularity::Block)
            }
        }
    }

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.entry_idx += 1;
        if let Some(page) = &self.page
            && self.entry_idx < page.len()
        {
            return Ok(());
        }
        self.load_next_nonempty_page()
    }
}

impl FreshIngestedCursor {
    fn new(buckets: SortedIngestedBuckets) -> Self {
        let mut cursor = Self {
            buckets,
            bucket_idx: 0,
            row_idx: 0,
        };
        cursor.skip_empty_buckets();
        cursor
    }

    fn skip_empty_buckets(&mut self) {
        if let SortedIngestedBuckets::Partitioned(ref arr) = self.buckets {
            while self.bucket_idx < 256 && self.row_idx >= arr[self.bucket_idx].times_u.len() {
                self.bucket_idx += 1;
                self.row_idx = 0;
            }
        }
    }

    fn current(&self) -> Option<(i64, u32)> {
        match &self.buckets {
            SortedIngestedBuckets::Single(b) => {
                let &ts_u = b.times_u.get(self.row_idx)?;
                Some((ordered_u64_to_i64(ts_u), b.docs[self.row_idx]))
            }
            SortedIngestedBuckets::Partitioned(arr) => {
                if self.bucket_idx >= 256 {
                    return None;
                }
                let b = &arr[self.bucket_idx];
                let &ts_u = b.times_u.get(self.row_idx)?;
                Some((ordered_u64_to_i64(ts_u), b.docs[self.row_idx]))
            }
        }
    }

    fn advance(&mut self) {
        self.row_idx += 1;
        self.skip_empty_buckets();
    }
}

impl<'a> PassthroughIngestedCursor<'a> {
    fn open(
        reader: &'a SegmentReader,
        remap: &'a [Option<u32>],
        row_bits: u8,
    ) -> Result<Option<Self>, SegmentError> {
        let Some(dir) = reader.ingested_dir()? else {
            return Ok(None);
        };
        if dir.pages.is_empty() {
            return Ok(None);
        }
        let mut cursor = Self {
            reader,
            pages: &dir.pages,
            page_idx: 0,
            page: None,
            row_idx: 0,
            remap,
            row_bits,
            row_mask: (1u32 << row_bits) - 1,
            current: None,
        };
        cursor.advance()?;
        Ok(cursor.current.is_some().then_some(cursor))
    }

    fn advance(&mut self) -> Result<(), SegmentError> {
        self.current = None;
        loop {
            if let Some(page) = &self.page {
                while self.row_idx < page.len() {
                    let Some((ts_ms, old_doc)) = page.entry(self.row_idx) else {
                        break;
                    };
                    self.row_idx += 1;
                    let old_bid = (old_doc >> self.row_bits) as usize;
                    if let Some(Some(new_bid)) = self.remap.get(old_bid) {
                        let new_doc = (new_bid << self.row_bits) | (old_doc & self.row_mask);
                        self.current = Some((ts_ms, new_doc));
                        return Ok(());
                    }
                }
            }
            self.page = None;
            self.row_idx = 0;
            if self.page_idx >= self.pages.len() {
                return Ok(());
            }
            let page_ref = self.pages[self.page_idx];
            self.page_idx += 1;
            let decoded = self.reader.read_ingested_page(page_ref)?;
            if decoded.len() > 0 {
                self.page = Some(decoded);
            }
        }
    }
}

fn push_next_input_stream(
    heap: &mut BinaryHeap<Reverse<(StreamId, usize, usize)>>,
    inputs: &[CompactInput],
    r_idx: usize,
    pos: usize,
) {
    let input = &inputs[r_idx];
    let streams = input.reader.streams();
    let sid_opt = match &input.stream_indices {
        Some(indices) => indices
            .get(pos)
            .and_then(|&sidx| streams.get(sidx as usize)),
        None => streams.get(pos),
    };
    if let Some(sid) = sid_opt {
        heap.push(Reverse((sid.clone(), r_idx, pos)));
    }
}

fn pop_next_input_stream_group(
    heap: &mut BinaryHeap<Reverse<(StreamId, usize, usize)>>,
    inputs: &[CompactInput],
) -> Option<(StreamId, Vec<usize>)> {
    let Reverse((cur_stream, _, _)) = heap.peek().cloned()?;
    let mut sources = Vec::new();
    while let Some(Reverse((sid, r_idx, s_pos))) = heap.peek().cloned() {
        if sid != cur_stream {
            break;
        }
        let _ = heap.pop();
        sources.push(r_idx);
        push_next_input_stream(heap, inputs, r_idx, s_pos + 1);
    }
    Some((cur_stream, sources))
}

#[inline]
fn block_strictly_before(a: &BlockMeta, b: &BlockMeta) -> bool {
    a.latest_at < b.earliest_at || (a.latest_at == b.earliest_at && a.max_seq < b.min_seq)
}

fn preunion_compaction_dicts(
    path: &Path,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
) -> Result<(bool, Vec<ReaderDictRemap>), SegmentError> {
    let primary_idx = inputs
        .iter()
        .enumerate()
        .max_by_key(|(_, input)| (input.reader.block_count(), input.reader.event_count()))
        .map_or(0, |(idx, _)| idx);

    for kind in inputs[primary_idx].reader.kinds() {
        let _ = acc.dicts.intern_kind(kind, path)?;
    }
    for (idx, input) in inputs.iter().enumerate() {
        if idx == primary_idx {
            continue;
        }
        for kind in input.reader.kinds() {
            let _ = acc.dicts.intern_kind(kind, path)?;
        }
    }

    let is_bucket_filtered = inputs.iter().any(|input| input.stream_indices.is_some());
    let preunion_nodes = if is_bucket_filtered {
        let mut unique_nodes: HashSet<NodeId, FastBuildHasher> =
            HashSet::with_hasher(FastBuildHasher);
        let mut within_cap = true;
        for input in inputs {
            for &node in input.reader.nodes() {
                unique_nodes.insert(node);
                if unique_nodes.len() > L1_L2_PREUNION_MAX_NODES {
                    within_cap = false;
                    break;
                }
            }
            if !within_cap {
                break;
            }
        }
        within_cap
    } else {
        true
    };

    if preunion_nodes {
        for &node in inputs[primary_idx].reader.nodes() {
            let _ = acc.dicts.intern_node(node, path)?;
        }
        for (idx, input) in inputs.iter().enumerate() {
            if idx == primary_idx {
                continue;
            }
            for &node in input.reader.nodes() {
                let _ = acc.dicts.intern_node(node, path)?;
            }
        }
    }

    let remaps: Vec<ReaderDictRemap> = inputs
        .iter()
        .map(|input| {
            if !preunion_nodes {
                return ReaderDictRemap {
                    kind_map: Box::default(),
                    kind_identity: false,
                    node_map: Box::default(),
                    node_identity: false,
                };
            }
            let r_kinds = input.reader.kinds();
            let mut kind_map = Vec::with_capacity(r_kinds.len());
            let mut kind_identity = true;
            for (old_idx, kind) in r_kinds.iter().enumerate() {
                let new_id = acc.dicts.kind_ids.get(kind).copied().unwrap_or(0);
                if usize::from(new_id) != old_idx {
                    kind_identity = false;
                }
                kind_map.push(new_id);
            }
            let r_nodes = input.reader.nodes();
            let mut node_map = Vec::with_capacity(r_nodes.len());
            let mut node_identity = true;
            for (old_idx, node) in r_nodes.iter().enumerate() {
                let new_id = acc.dicts.node_ids.get(node).copied().unwrap_or(0);
                if usize::from(new_id) != old_idx {
                    node_identity = false;
                }
                node_map.push(new_id);
            }
            ReaderDictRemap {
                kind_map: kind_map.into_boxed_slice(),
                kind_identity,
                node_map: node_map.into_boxed_slice(),
                node_identity,
            }
        })
        .collect();
    Ok((preunion_nodes, remaps))
}

fn compute_passthrough_prefix(
    blocks: &[(usize, BlockMeta)],
    reader_eligible: &[bool],
    last_passthrough_old_bid: &[Option<u32>],
    block_cap_u32: u32,
) -> usize {
    let mut local_last = last_passthrough_old_bid.to_vec();
    let mut prefix_len = 0usize;
    for (idx, &(r_idx, meta)) in blocks.iter().enumerate() {
        if !reader_eligible[r_idx] {
            break;
        }
        if local_last[r_idx].is_some_and(|prev| meta.block_id <= prev) {
            break;
        }
        let is_last = idx + 1 == blocks.len();
        if meta.event_count == 0 || meta.event_count > block_cap_u32 {
            break;
        }
        if !is_last && meta.event_count != block_cap_u32 {
            break;
        }
        if idx > 0 && !block_strictly_before(&blocks[idx - 1].1, &meta) {
            break;
        }
        if !is_last && !block_strictly_before(&meta, &blocks[idx + 1].1) {
            break;
        }
        local_last[r_idx] = Some(meta.block_id);
        prefix_len = idx + 1;
    }
    prefix_len
}

fn write_col_desc(frame_buf: &mut [u8], idx: usize, desc: ColumnDesc) {
    let base = idx * 20;
    frame_buf[base..base + 4].copy_from_slice(&desc.rel_offset.to_be_bytes());
    frame_buf[base + 4..base + 8].copy_from_slice(&desc.packed_len.to_be_bytes());
    frame_buf[base + 8..base + 12].copy_from_slice(&desc.raw_len.to_be_bytes());
    frame_buf[base + 12..base + 14].copy_from_slice(&desc.codec.0.to_be_bytes());
    frame_buf[base + 14..base + 16].copy_from_slice(&desc.flags.to_be_bytes());
    frame_buf[base + 16..base + 20].copy_from_slice(&desc.crc32c.to_be_bytes());
}

fn remap_kinds_column(
    path: &Path,
    col_buf: &mut [u8],
    event_count: usize,
    constant_kind: bool,
    kind_map: &[u16],
) -> Result<(u64, u64, Vec<u16>), SegmentError> {
    let mut kind_mask = 0u64;
    let mut low_kind_mask = 0u64;
    let mut high_kind_ids = Vec::new();
    if constant_kind {
        if col_buf.len() != 4 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed constant kind column during remap",
            });
        }
        let old_kid = u16::from_be_bytes([col_buf[0], col_buf[1]]);
        let &new_kid = kind_map
            .get(usize::from(old_kid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "kind id out of range during remap",
            })?;
        col_buf[0..2].copy_from_slice(&new_kid.to_be_bytes());
        kind_mask |= 1u64 << (new_kid % 64);
        if new_kid < 64 {
            low_kind_mask |= 1u64 << new_kid;
        } else {
            high_kind_ids.push(new_kid);
        }
        return Ok((kind_mask, low_kind_mask, high_kind_ids));
    }
    if col_buf.len() != event_count.saturating_mul(4) {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed dense kind column during remap",
        });
    }
    for chunk in col_buf.chunks_exact_mut(4) {
        let old_kid = u16::from_be_bytes([chunk[0], chunk[1]]);
        let &new_kid = kind_map
            .get(usize::from(old_kid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "kind id out of range during remap",
            })?;
        chunk[0..2].copy_from_slice(&new_kid.to_be_bytes());
        kind_mask |= 1u64 << (new_kid % 64);
        if new_kid < 64 {
            low_kind_mask |= 1u64 << new_kid;
        } else {
            high_kind_ids.push(new_kid);
        }
    }
    if high_kind_ids.len() > 1 {
        high_kind_ids.sort_unstable();
        high_kind_ids.dedup();
    }
    Ok((kind_mask, low_kind_mask, high_kind_ids))
}

fn remap_origins_column(
    path: &Path,
    col_buf: &mut [u8],
    event_count: usize,
    delta_origins: bool,
    node_map: &[u16],
) -> Result<bool, SegmentError> {
    if delta_origins {
        if col_buf.len() < 2 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed delta origins column during remap",
            });
        }
        let old_nid = u16::from_be_bytes([col_buf[0], col_buf[1]]);
        let &new_nid = node_map
            .get(usize::from(old_nid))
            .ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "origin node id out of range during remap",
            })?;
        if new_nid != old_nid {
            col_buf[0..2].copy_from_slice(&new_nid.to_be_bytes());
            return Ok(true);
        }
        return Ok(false);
    }
    let mut at = 0usize;
    let mut changed = false;
    for _ in 0..event_count {
        let &tag = col_buf.get(at).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "truncated origins column during remap",
        })?;
        at += 1;
        if tag == 1 {
            if at + 2 > col_buf.len() {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "truncated origin node id during remap",
                });
            }
            let old_nid = u16::from_be_bytes([col_buf[at], col_buf[at + 1]]);
            let &new_nid =
                node_map
                    .get(usize::from(old_nid))
                    .ok_or_else(|| SegmentError::Corrupt {
                        path: path.to_path_buf(),
                        reason: "origin node id out of range during remap",
                    })?;
            if new_nid != old_nid {
                col_buf[at..at + 2].copy_from_slice(&new_nid.to_be_bytes());
                changed = true;
            }
            at += 2;
            let _ = decode_uvarint(col_buf, &mut at).ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed origin sequence during remap",
            })?;
        } else if tag != 0 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "invalid origin tag during remap",
            });
        }
    }
    if at != col_buf.len() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "trailing bytes in origins column during remap",
        });
    }
    Ok(changed)
}

struct RewrittenPassthroughBlock {
    meta: BlockMeta,
    raw_bytes: Vec<u8>,
    remapped_kinds: Option<(u64, Vec<u16>)>,
}

type ScannedKeyBlock = (usize, BlockMeta, Vec<(usize, Key)>);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn rewrite_passthrough_block(
    path: &Path,
    orig_meta: &BlockMeta,
    new_bid: u32,
    stream_idx: u32,
    descs: &[ColumnDesc; COLUMN_COUNT],
    raw_buf: &[u8],
    reader: &SegmentReader,
    remap: &ReaderDictRemap,
    mode: PassthroughMode,
    opts: &OwnedWriteOptions,
    col_buf: &mut Vec<u8>,
    zstd_scratch: &mut Vec<u8>,
    frame_buf: &mut Vec<u8>,
) -> Result<RewrittenPassthroughBlock, SegmentError> {
    let rewrite_kinds = !remap.kind_identity;
    let orig_desc = descs[ColumnKind::Origins as usize];
    let origins_empty = orig_desc.flags & FLAG_SPARSE_EMPTY != 0 && orig_desc.raw_len == 0;
    let rewrite_origins = !remap.node_identity && !origins_empty;
    let parents_desc = descs[ColumnKind::Parents as usize];
    let parents_empty = parents_desc.flags & FLAG_SPARSE_EMPTY != 0 && parents_desc.raw_len == 0;
    let rewrite_parents = !remap.node_identity && orig_meta.has_parents && !parents_empty;
    let text_desc = descs[ColumnKind::Text as usize];
    let rewrite_text = mode == PassthroughMode::TextUpgrade && text_desc.raw_len > 0;

    if !rewrite_kinds && !rewrite_origins && !rewrite_parents && !rewrite_text {
        let updated_meta = BlockMeta {
            block_id: new_bid,
            stream_idx,
            file_offset: 0,
            ..*orig_meta
        };
        return Ok(RewrittenPassthroughBlock {
            meta: updated_meta,
            raw_bytes: raw_buf.to_vec(),
            remapped_kinds: None,
        });
    }

    let body = &raw_buf[BLOCK_HEADER_BYTES..];
    frame_buf.clear();
    frame_buf.resize(BLOCK_HEADER_BYTES, 0);

    let mut new_kind_mask = orig_meta.kind_mask;
    let mut remapped_kinds: Option<(u64, Vec<u16>)> = None;

    for (idx, &desc) in descs.iter().enumerate() {
        let rel_offset = u32::try_from(frame_buf.len() - BLOCK_HEADER_BYTES).unwrap_or(u32::MAX);
        let packed_start = frame_buf.len();

        let copy_raw = |out: &mut Vec<u8>| -> Result<ColumnDesc, SegmentError> {
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                return Ok(ColumnDesc {
                    rel_offset,
                    packed_len: 0,
                    raw_len: 0,
                    codec: desc.codec,
                    flags: desc.flags,
                    crc32c: desc.crc32c,
                });
            }
            let start = desc.rel_offset as usize;
            let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "column slice out of bounds during rewrite",
                }
            })?;
            let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "column slice out of bounds during rewrite",
            })?;
            out.extend_from_slice(packed);
            Ok(ColumnDesc { rel_offset, ..desc })
        };

        let out_desc = if idx == ColumnKind::Kinds as usize && rewrite_kinds {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let constant_kind = desc.flags & FLAG_CONSTANT_KIND != 0;
            let (km, low_km, high_ids) = remap_kinds_column(
                path,
                col_buf,
                orig_meta.event_count as usize,
                constant_kind,
                &remap.kind_map,
            )?;
            new_kind_mask = km;
            remapped_kinds = Some((low_km, high_ids));
            let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
            let codec = if constant_kind || col_buf.is_empty() {
                frame_buf.extend_from_slice(col_buf);
                RAW_CODEC
            } else {
                pack_column_into(col_buf, false, opts, zstd_scratch, frame_buf)
            };
            let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
            let crc32c = crc32c::crc32c(&frame_buf[packed_start..]);
            ColumnDesc {
                rel_offset,
                packed_len,
                raw_len,
                codec,
                flags: desc.flags,
                crc32c,
            }
        } else if idx == ColumnKind::Origins as usize && rewrite_origins {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let delta_origins = desc.flags & FLAG_DELTA_ORIGINS != 0;
            let changed = remap_origins_column(
                path,
                col_buf,
                orig_meta.event_count as usize,
                delta_origins,
                &remap.node_map,
            )?;
            if changed {
                let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
                let codec = pack_column_into(col_buf, false, opts, zstd_scratch, frame_buf);
                let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
                let crc32c = crc32c::crc32c(&frame_buf[packed_start..]);
                ColumnDesc {
                    rel_offset,
                    packed_len,
                    raw_len,
                    codec,
                    flags: desc.flags,
                    crc32c,
                }
            } else {
                copy_raw(frame_buf)?
            }
        } else if idx == ColumnKind::Parents as usize && rewrite_parents {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let mut items =
                decode_sparse_parents(col_buf).ok_or_else(|| SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "malformed sparse parents during remap",
                })?;
            let mut changed = false;
            for (_, nid, _) in &mut items {
                let &mapped_node =
                    remap
                        .node_map
                        .get(usize::from(*nid))
                        .ok_or_else(|| SegmentError::Corrupt {
                            path: path.to_path_buf(),
                            reason: "parent node id out of range during remap",
                        })?;
                if mapped_node != *nid {
                    *nid = mapped_node;
                    changed = true;
                }
            }
            if changed {
                let reencoded = encode_sparse_parents(&items);
                let raw_len = u32::try_from(reencoded.len()).unwrap_or(u32::MAX);
                let codec = pack_column_into(&reencoded, false, opts, zstd_scratch, frame_buf);
                let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
                let crc32c = crc32c::crc32c(&frame_buf[packed_start..]);
                ColumnDesc {
                    rel_offset,
                    packed_len,
                    raw_len,
                    codec,
                    flags: desc.flags,
                    crc32c,
                }
            } else {
                copy_raw(frame_buf)?
            }
        } else if idx == ColumnKind::Text as usize && rewrite_text {
            reader.unpack_single_column_from_body(desc, body, col_buf)?;
            let raw_len = u32::try_from(col_buf.len()).unwrap_or(u32::MAX);
            let codec = pack_column_into(col_buf, true, opts, zstd_scratch, frame_buf);
            let packed_len = u32::try_from(frame_buf.len() - packed_start).unwrap_or(u32::MAX);
            let crc32c = crc32c::crc32c(&frame_buf[packed_start..]);
            ColumnDesc {
                rel_offset,
                packed_len,
                raw_len,
                codec,
                flags: desc.flags,
                crc32c,
            }
        } else {
            copy_raw(frame_buf)?
        };

        write_col_desc(frame_buf, idx, out_desc);
    }

    let updated_meta = BlockMeta {
        block_id: new_bid,
        stream_idx,
        file_offset: 0,
        block_len: u32::try_from(frame_buf.len()).unwrap_or(u32::MAX),
        kind_mask: new_kind_mask,
        ..*orig_meta
    };
    Ok(RewrittenPassthroughBlock {
        meta: updated_meta,
        raw_bytes: frame_buf.as_slice().to_vec(),
        remapped_kinds,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_wave_results(
    results: Vec<WaveTaskResult>,
    inputs: &[CompactInput],
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    remaps: &mut [Vec<Option<u32>>],
    has_passthrough: &mut [bool],
    tracker: &mut CompactOverlayTracker,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    for res in results {
        let track_fresh = res.may_have_passthrough;
        for item in res.outputs {
            match item {
                WaveBlockOutput::Passthrough(pt) => {
                    let PassthroughBlockOutput {
                        reader_idx,
                        orig_meta,
                        meta,
                        key_filter,
                        raw_bytes,
                        remapped_kinds,
                    } = *pt;
                    let file_offset = out.cursor;
                    out.write_all(&raw_bytes)?;
                    if let Some(slot) = remaps[reader_idx].get_mut(orig_meta.block_id as usize) {
                        *slot = Some(meta.block_id);
                    }
                    has_passthrough[reader_idx] = true;
                    tracker
                        .cur_passthrough
                        .push((reader_idx, orig_meta, key_filter.clone()));
                    tracker.cur_has_passthrough = true;
                    let kind_info = match remapped_kinds {
                        Some((low_mask, high_ids)) => {
                            PassthroughKindInfo::Remapped(low_mask, high_ids)
                        }
                        None => {
                            PassthroughKindInfo::Identity(inputs[reader_idx].reader.kinds().len())
                        }
                    };
                    acc.record_passthrough(
                        meta,
                        key_filter,
                        file_offset,
                        bounds,
                        inputs[reader_idx].reader.ascii_chars(),
                        kind_info,
                    );
                    #[cfg(test)]
                    {
                        stats.passthrough_blocks = stats.passthrough_blocks.saturating_add(1);
                    }
                }
                WaveBlockOutput::Built(built) => {
                    let built = *built;
                    let file_offset = out.cursor;
                    out.write_all(&built.bytes)?;
                    tracker.cur_has_built = true;
                    let sink = track_fresh.then_some(&mut tracker.cur_fresh_keys);
                    acc.record_built(built, file_offset, bounds, sink);
                    #[cfg(test)]
                    {
                        stats.decoded_blocks = stats.decoded_blocks.saturating_add(1);
                    }
                }
            }
        }
        if res.is_stream_end {
            finalize_stream_overlays(res.stream_idx, inputs, acc, tracker)?;
            tracker.reset_stream();
        }
    }
    Ok(())
}

fn block_may_have_deleted(reader: &SegmentReader, meta: &BlockMeta) -> bool {
    reader.kinds().iter().enumerate().any(|(idx, kind)| {
        u16::try_from(idx).is_ok_and(|kid| meta.may_contain_kind(kid) && kind.is_tombstone())
    })
}

fn finalize_single_reader_overlays(
    stream_idx: u32,
    p_r_idx: usize,
    old_sid: u32,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
    tracker: &mut CompactOverlayTracker,
) -> Result<(), SegmentError> {
    let reader = &inputs[p_r_idx].reader;
    tracker.ensure_reader_overlays(p_r_idx, reader)?;
    let existing_entries = tracker.reader_overlays[p_r_idx]
        .as_ref()
        .and_then(|map| map.get(&old_sid))
        .map_or(&[][..], Vec::as_slice);
    if !tracker.cur_has_built {
        acc.record_passthrough_stream_overlays(stream_idx, existing_entries);
        return Ok(());
    }

    let existing_keys: HashSet<&Key, FastBuildHasher> =
        existing_entries.iter().map(|(k, _)| k).collect();
    acc.seed_active_stream_overlays(stream_idx, existing_entries);

    let mut probed: HashSet<Key, FastBuildHasher> = HashSet::with_hasher(FastBuildHasher);
    for key in &tracker.cur_fresh_keys {
        if existing_keys.contains(key) || !probed.insert(key.clone()) {
            continue;
        }
        let probe = BlockBloomProbe::for_bytes(key.as_bytes());
        let blocked2 = reader.has_blocked_bloom2();
        for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
            if *r_idx != p_r_idx || !key_filter.may_contain(key.as_bytes(), probe, blocked2) {
                continue;
            }
            let Some(&(_, cur_entry)) = acc.active_stream_overlays.get(key) else {
                continue;
            };
            if let Some((hits, opt_entry)) =
                reader.block_key_overlay_info(orig_meta, key, cur_entry.latest_seq)?
            {
                acc.merge_overlay_hit(key, hits, opt_entry);
            }
        }
    }
    Ok(())
}

fn finalize_stream_overlays(
    stream_idx: u32,
    inputs: &[CompactInput],
    acc: &mut SegmentIndexAcc,
    tracker: &mut CompactOverlayTracker,
) -> Result<(), SegmentError> {
    if !tracker.cur_has_passthrough {
        return Ok(());
    }

    let mut distinct_readers: Vec<(usize, u32)> = Vec::new();
    let mut keyed_readers: Vec<(usize, u32)> = Vec::new();
    for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
        let pair = (*r_idx, orig_meta.stream_idx);
        if !distinct_readers.iter().any(|&(r, _)| r == *r_idx) {
            distinct_readers.push(pair);
        }
        if !key_filter.is_empty() && !keyed_readers.iter().any(|&(r, _)| r == *r_idx) {
            keyed_readers.push(pair);
        }
    }

    if distinct_readers.len() == 1 {
        let (p_r_idx, old_sid) = distinct_readers[0];
        return finalize_single_reader_overlays(stream_idx, p_r_idx, old_sid, inputs, acc, tracker);
    }

    if keyed_readers.is_empty() {
        return Ok(());
    }
    if keyed_readers.len() == 1 {
        let (p_r_idx, old_sid) = keyed_readers[0];
        return finalize_single_reader_overlays(stream_idx, p_r_idx, old_sid, inputs, acc, tracker);
    }

    // Multiple passthrough readers contributed keyed blocks to the same stream: scan only `Keys`
    // (and `Sequences`/`Times`/`Kinds` on duplicate or deleted keys) so cross-reader singletons
    // (`count = 1 + 1 = 2`) are always emitted into `overlays`.
    if acc.active_overlay_stream != Some(stream_idx) {
        acc.flush_active_stream_overlays();
        acc.active_overlay_stream = Some(stream_idx);
    }

    let mut total_counts: HashMap<Key, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(acc.active_stream_overlays.len(), FastBuildHasher);
    for (key, &(count, _)) in &acc.active_stream_overlays {
        total_counts.insert(key.clone(), count);
    }

    let mut scanned_blocks: Vec<ScannedKeyBlock> = Vec::new();
    for (r_idx, orig_meta, key_filter) in &tracker.cur_passthrough {
        if key_filter.is_empty() {
            continue;
        }
        let mut rows = Vec::new();
        inputs[*r_idx]
            .reader
            .scan_block_all_keys(orig_meta, &mut rows)?;
        if rows.is_empty() {
            continue;
        }
        for (_, key) in &rows {
            let entry = total_counts.entry(key.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        scanned_blocks.push((*r_idx, *orig_meta, rows));
    }

    let mut target_rows: Vec<(usize, Key)> = Vec::new();
    for (r_idx, orig_meta, rows) in scanned_blocks {
        let reader = &inputs[r_idx].reader;
        let may_have_deleted = block_may_have_deleted(reader, &orig_meta);
        target_rows.clear();
        for (row, key) in rows {
            if may_have_deleted || total_counts.get(&key).copied().unwrap_or(0) > 1 {
                target_rows.push((row, key));
            }
        }
        if target_rows.is_empty() {
            continue;
        }
        reader.resolve_block_key_overlays(
            &orig_meta,
            &target_rows,
            may_have_deleted,
            |key, entry| {
                if let Some((prev_count, prev_entry)) = acc.active_stream_overlays.get_mut(key) {
                    *prev_count = prev_count.saturating_add(1);
                    if entry.latest_seq >= prev_entry.latest_seq {
                        *prev_entry = entry;
                    }
                } else {
                    acc.active_stream_overlays.insert(key.clone(), (1, entry));
                }
            },
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_wave_task(
    path: &Path,
    task: &WaveTask,
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
) -> Result<WaveTaskResult, SegmentError> {
    COMPACT_DEC_SCRATCH.with(|cell| {
        let mut dec = cell.borrow_mut();
        dec.clear();
        let res = match task {
            WaveTask::PurePassthroughChunk {
                stream_idx,
                base_block_id,
                is_whole_stream_single_block,
                is_stream_end,
                blocks,
            } => execute_pure_passthrough_chunk(
                path,
                *stream_idx,
                *base_block_id,
                *is_whole_stream_single_block,
                *is_stream_end,
                blocks,
                inputs,
                dict_remaps,
                kf_caches,
                row_bits,
                snap,
                opts,
                target_text_codec_id,
                &mut dec,
            ),
            WaveTask::StreamTask {
                stream_idx,
                base_block_id,
                is_single_block_stream,
                passthrough_prefix_len,
                blocks,
            } => execute_compact_stream_task(
                path,
                *stream_idx,
                *base_block_id,
                *is_single_block_stream,
                *passthrough_prefix_len,
                blocks,
                inputs,
                dict_remaps,
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
                target_text_codec_id,
                &mut dec,
            ),
        };
        dec.trim();
        res
    })
}

#[inline]
fn text_codec_passes_gate(descs: &[ColumnDesc; COLUMN_COUNT], target: Option<CodecId>) -> bool {
    let codec = descs[ColumnKind::Text as usize].codec;
    match target {
        Some(target_id) => codec == target_id || codec == RAW_CODEC || codec == ZSTD_CODEC,
        None => codec == RAW_CODEC || codec == ZSTD_CODEC,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_pure_passthrough_chunk(
    path: &Path,
    stream_idx: u32,
    base_block_id: u32,
    is_whole_stream_single_block: bool,
    is_stream_end: bool,
    blocks: &[(usize, BlockMeta)],
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::with_capacity(blocks.len());
    for (offset, &(reader_idx, meta)) in blocks.iter().enumerate() {
        let new_bid = base_block_id + u32::try_from(offset).unwrap_or(u32::MAX);
        let reader = &inputs[reader_idx].reader;
        let mode = inputs[reader_idx].passthrough;
        let descs = reader.read_raw_block_into(&meta, &mut dec.raw_buf)?;
        let can_pass = mode == PassthroughMode::TextUpgrade
            || text_codec_passes_gate(&descs, target_text_codec_id);
        if can_pass {
            let key_filter =
                reader.read_key_filter_cached(&kf_caches[reader_idx], meta.block_id)?;
            let rewritten = rewrite_passthrough_block(
                path,
                &meta,
                new_bid,
                stream_idx,
                &descs,
                &dec.raw_buf,
                reader,
                &dict_remaps[reader_idx],
                mode,
                opts,
                &mut dec.col_buf,
                &mut dec.zstd_scratch,
                &mut dec.frame_buf,
            )?;
            outputs.push(WaveBlockOutput::Passthrough(Box::new(
                PassthroughBlockOutput {
                    reader_idx,
                    orig_meta: meta,
                    meta: rewritten.meta,
                    key_filter,
                    raw_bytes: rewritten.raw_bytes,
                    remapped_kinds: rewritten.remapped_kinds,
                },
            )));
        } else {
            dec.events.clear();
            reader.decode_block_from_raw_buf(
                &meta,
                &descs,
                &dec.raw_buf,
                &mut dec.cols,
                &mut dec.events,
            )?;
            let built = build_single_block_tl(
                path,
                new_bid,
                stream_idx,
                is_whole_stream_single_block,
                BlockRows::Slice(&dec.events),
                row_bits,
                snap,
                opts,
            )?;
            outputs.push(WaveBlockOutput::Built(Box::new(built)));
        }
    }
    Ok(WaveTaskResult {
        stream_idx,
        may_have_passthrough: true,
        is_stream_end,
        outputs,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_compact_stream_task(
    path: &Path,
    stream_idx: u32,
    base_block_id: u32,
    is_single_block_stream: bool,
    passthrough_prefix_len: usize,
    blocks: &[(usize, BlockMeta)],
    inputs: &[CompactInput],
    dict_remaps: &[ReaderDictRemap],
    kf_caches: &[KeyFilterPageCache],
    block_cap: usize,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &OwnedWriteOptions,
    target_text_codec_id: Option<CodecId>,
    dec: &mut CompactDecodeScratch,
) -> Result<WaveTaskResult, SegmentError> {
    let mut outputs = Vec::new();
    let mut actual_prefix = 0usize;
    let mut decoded_first_failed = false;

    for (idx, &(r_idx, meta)) in blocks.iter().take(passthrough_prefix_len).enumerate() {
        let reader = &inputs[r_idx].reader;
        let mode = inputs[r_idx].passthrough;
        let new_bid = base_block_id + u32::try_from(idx).unwrap_or(u32::MAX);
        let descs = reader.read_raw_block_into(&meta, &mut dec.raw_buf)?;
        let can_pass = mode == PassthroughMode::TextUpgrade
            || text_codec_passes_gate(&descs, target_text_codec_id);
        if can_pass {
            let key_filter = reader.read_key_filter_cached(&kf_caches[r_idx], meta.block_id)?;
            let rewritten = rewrite_passthrough_block(
                path,
                &meta,
                new_bid,
                stream_idx,
                &descs,
                &dec.raw_buf,
                reader,
                &dict_remaps[r_idx],
                mode,
                opts,
                &mut dec.col_buf,
                &mut dec.zstd_scratch,
                &mut dec.frame_buf,
            )?;
            outputs.push(WaveBlockOutput::Passthrough(Box::new(
                PassthroughBlockOutput {
                    reader_idx: r_idx,
                    orig_meta: meta,
                    meta: rewritten.meta,
                    key_filter,
                    raw_bytes: rewritten.raw_bytes,
                    remapped_kinds: rewritten.remapped_kinds,
                },
            )));
            actual_prefix = idx + 1;
        } else {
            dec.events.clear();
            reader.decode_block_from_raw_buf(
                &meta,
                &descs,
                &dec.raw_buf,
                &mut dec.cols,
                &mut dec.events,
            )?;
            decoded_first_failed = true;
            break;
        }
    }

    let rem_blocks = &blocks[actual_prefix..];
    if !rem_blocks.is_empty() {
        if !decoded_first_failed {
            dec.events.clear();
        }
        let disjoint = rem_blocks
            .windows(2)
            .all(|w| block_strictly_before(&w[0].1, &w[1].1));
        let skip_first = usize::from(decoded_first_failed);
        for &(r_idx, meta) in &rem_blocks[skip_first..] {
            inputs[r_idx].reader.read_block_into_with_scratch(
                &meta,
                &mut dec.raw_buf,
                &mut dec.cols,
                &mut dec.events,
            )?;
        }
        let next_base = base_block_id + u32::try_from(actual_prefix).unwrap_or(u32::MAX);
        if disjoint {
            for (chunk_idx, chunk) in dec.events.chunks(block_cap).enumerate() {
                let bid = next_base + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
                let built = build_single_block_tl(
                    path,
                    bid,
                    stream_idx,
                    is_single_block_stream,
                    BlockRows::Slice(chunk),
                    row_bits,
                    snap,
                    opts,
                )?;
                outputs.push(WaveBlockOutput::Built(Box::new(built)));
            }
        } else {
            dec.sort_keys.clear();
            dec.sort_keys.reserve(dec.events.len());
            for (idx, stored) in dec.events.iter().enumerate() {
                dec.sort_keys.push(SliceSlot {
                    at_ms: stored.event.at.as_millis(),
                    seq: stored.sequence.get(),
                    idx: u32::try_from(idx).unwrap_or(u32::MAX),
                });
            }
            dec.sort_keys
                .sort_unstable_by_key(|s| (s.at_ms, s.seq, s.idx));
            for (chunk_idx, slot_chunk) in dec.sort_keys.chunks(block_cap).enumerate() {
                let bid = next_base + u32::try_from(chunk_idx).unwrap_or(u32::MAX);
                let built = build_single_block_tl(
                    path,
                    bid,
                    stream_idx,
                    is_single_block_stream,
                    BlockRows::IndexedSlice {
                        events: &dec.events,
                        slots: slot_chunk,
                    },
                    row_bits,
                    snap,
                    opts,
                )?;
                outputs.push(WaveBlockOutput::Built(Box::new(built)));
            }
        }
    }

    Ok(WaveTaskResult {
        stream_idx,
        may_have_passthrough: actual_prefix > 0,
        is_stream_end: true,
        outputs,
    })
}

#[allow(clippy::too_many_arguments)]
fn flush_compact_wave(
    path: &Path,
    wave: &mut Vec<WaveTask>,
    inputs: &Arc<[CompactInput]>,
    dict_remaps: &Arc<[ReaderDictRemap]>,
    kf_caches: &Arc<[KeyFilterPageCache]>,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    remaps: &mut [Vec<Option<u32>>],
    has_passthrough: &mut [bool],
    tracker: &mut CompactOverlayTracker,
    block_cap: usize,
    row_bits: u8,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    if wave.is_empty() {
        return Ok(());
    }
    let target_text_codec_id = opts.target_text_codec_id();
    let results: Vec<WaveTaskResult> = if inner_workers <= 1 || wave.len() <= 1 {
        let mut seq_results = Vec::with_capacity(wave.len());
        for task in wave.iter() {
            seq_results.push(execute_wave_task(
                path,
                task,
                inputs,
                dict_remaps,
                kf_caches,
                block_cap,
                row_bits,
                snap,
                opts,
                target_text_codec_id,
            )?);
        }
        seq_results
    } else {
        let tasks: Arc<[WaveTask]> = Arc::from(std::mem::take(wave));
        let path_arc: Arc<Path> = Arc::from(path);
        let inputs_ref = Arc::clone(inputs);
        let dict_remaps_ref = Arc::clone(dict_remaps);
        let kf_ref = Arc::clone(kf_caches);
        let snap_ref = Arc::clone(snap);
        let opts_ref = Arc::clone(opts);
        let task_count = tasks.len();
        let raw_results = segment_pool()
            .run_collect(task_count, inner_workers, move |idx| {
                execute_wave_task(
                    &path_arc,
                    &tasks[idx],
                    &inputs_ref,
                    &dict_remaps_ref,
                    &kf_ref,
                    block_cap,
                    row_bits,
                    &snap_ref,
                    &opts_ref,
                    target_text_codec_id,
                )
            })
            .map_err(|_| SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment compaction worker panicked",
            })?;
        let mut unpacked = Vec::with_capacity(raw_results.len());
        for res in raw_results {
            unpacked.push(res?);
        }
        unpacked
    };
    wave.clear();
    apply_wave_results(
        results,
        inputs,
        out,
        acc,
        bounds,
        remaps,
        has_passthrough,
        tracker,
        #[cfg(test)]
        stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_decoded_stream_immediate(
    path: &Path,
    stream_idx: u32,
    events: Vec<StoredEvent>,
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &mut SegmentBounds,
    block_cap: usize,
    row_bits: u8,
    max_blocks: usize,
    snap: &Arc<DictSnapshot>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    #[cfg(test)] stats: &mut CompactionStats,
) -> Result<(), SegmentError> {
    let num_blocks = events.len().div_ceil(block_cap);
    if acc.blocks.len() + num_blocks > max_blocks {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "block id exceeds doc_id capacity",
        });
    }
    let is_single_block_stream = events.len() <= block_cap;
    let base_block = acc.blocks.len();
    let mut specs = Vec::with_capacity(num_blocks);
    let mut offset = 0usize;
    while offset < events.len() {
        let end = (offset + block_cap).min(events.len());
        let bid = u32::try_from(base_block + specs.len()).unwrap_or(u32::MAX);
        specs.push(WorkSpanSpec {
            block_id: bid,
            stream_idx,
            is_single_block_stream,
            start: offset,
            end,
        });
        offset = end;
    }
    let source = Arc::new(OwnedBlockSource::Slice(Arc::from(events)));
    for wave in specs.chunks(PARALLEL_BLOCK_WAVE) {
        let built_wave =
            build_block_wave(path, &source, wave, row_bits, snap, opts, inner_workers)?;
        for built in built_wave {
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, bounds, None);
            #[cfg(test)]
            {
                stats.decoded_blocks = stats.decoded_blocks.saturating_add(1);
            }
        }
    }
    Ok(())
}

pub(crate) fn compact_segments_streaming(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<SegmentSummary>, SegmentError> {
    #[cfg(test)]
    {
        Ok(
            compact_segments_inner(path, inputs, opts, inner_workers, dedup_fold)?
                .map(|(summary, _)| summary),
        )
    }
    #[cfg(not(test))]
    {
        compact_segments_inner(path, inputs, opts, inner_workers, dedup_fold)
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn compact_segments_inner(
    path: &Path,
    inputs: &Arc<[CompactInput]>,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<CompactInnerOut>, SegmentError> {
    if inputs.is_empty() {
        return Ok(None);
    }
    let mut heap: BinaryHeap<Reverse<(StreamId, usize, usize)>> = BinaryHeap::new();
    for idx in 0..inputs.len() {
        push_next_input_stream(&mut heap, inputs, idx, 0);
    }
    if heap.is_empty() {
        return Ok(None);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let block_cap = opts.block_events.clamp(1, u16::MAX as usize);
    let block_cap_u32 = u32::try_from(block_cap).unwrap_or(u32::MAX);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);
    let (nodes_preunioned, dict_remaps_vec) = preunion_compaction_dicts(path, inputs, &mut acc)?;
    let dict_remaps: Arc<[ReaderDictRemap]> = Arc::from(dict_remaps_vec);
    let expected_flags = expected_trailer_flags(opts.index);

    let any_time_filtered = inputs.iter().any(|input| input.time_epoch_filter.is_some());
    let reader_eligible: Vec<bool> = inputs
        .iter()
        .map(|input| {
            nodes_preunioned
                && input.time_epoch_filter.is_none()
                && input.passthrough != PassthroughMode::Disabled
                && input.reader.row_bits() == row_bits
                && (input.reader.trailer_flags() & TRAILER_INDEX_FLAGS_MASK)
                    == (expected_flags & TRAILER_INDEX_FLAGS_MASK)
                && input.reader.has_seq_and_ingested()
        })
        .collect();

    let kf_caches: Arc<[KeyFilterPageCache]> = Arc::from(
        inputs
            .iter()
            .enumerate()
            .map(|(idx, input)| {
                if reader_eligible[idx] {
                    (0..input.reader.page_count())
                        .map(|_| OnceLock::new())
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect::<Vec<_>>(),
    );

    let mut remaps: Vec<Vec<Option<u32>>> = inputs
        .iter()
        .enumerate()
        .map(|(idx, input)| {
            if reader_eligible[idx] {
                vec![None; input.reader.block_count() as usize]
            } else {
                Vec::new()
            }
        })
        .collect();
    let mut has_passthrough = vec![false; inputs.len()];
    let mut last_passthrough_old_bid: Vec<Option<u32>> = vec![None; inputs.len()];
    let mut tracker = CompactOverlayTracker::new(inputs.len());
    #[cfg(test)]
    let mut stats = CompactionStats::default();

    let tmp_path = temp_path_for_boot(path, opts.boot_gen);
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();
    let mut snap = Arc::new(acc.dicts.snapshot());
    let mut wave: Vec<WaveTask> = Vec::new();
    let mut wave_blocks = 0usize;
    let mut wave_raw_bytes = 0usize;
    let mut next_block_id = 0usize;
    let mut coord_raw_buf = Vec::new();
    let mut coord_cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
    let mut coord_events: Vec<StoredEvent> = Vec::new();

    while let Some((cur_stream, sources)) = pop_next_input_stream_group(&mut heap, inputs) {
        let mut blocks: Vec<(usize, BlockMeta)> = Vec::new();
        let mut any_dedups = false;
        for r_idx in sources {
            let reader = &inputs[r_idx].reader;
            let epoch_filter = inputs[r_idx].time_epoch_filter;
            reader.for_each_stream_block(&cur_stream, |meta| {
                if let Some((basis, target_epoch, epoch_ms)) = epoch_filter {
                    let (b_lo, b_hi) = basis.block_time_bounds(meta);
                    if b_hi.div_euclid(epoch_ms) < target_epoch
                        || b_lo.div_euclid(epoch_ms) > target_epoch
                    {
                        return Ok::<bool, SegmentError>(true);
                    }
                }
                if meta.has_dedups {
                    any_dedups = true;
                }
                blocks.push((r_idx, *meta));
                Ok::<bool, SegmentError>(true)
            })?;
        }
        if blocks.is_empty() {
            continue;
        }

        if any_dedups || !nodes_preunioned || any_time_filtered {
            flush_compact_wave(
                path,
                &mut wave,
                inputs,
                &dict_remaps,
                &kf_caches,
                &mut out,
                &mut acc,
                &mut bounds,
                &mut remaps,
                &mut has_passthrough,
                &mut tracker,
                block_cap,
                row_bits,
                &snap,
                opts,
                inner_workers,
                #[cfg(test)]
                &mut stats,
            )?;
            wave_blocks = 0;
            wave_raw_bytes = 0;

            coord_events.clear();
            for &(r_idx, meta) in &blocks {
                let start_len = coord_events.len();
                inputs[r_idx].reader.read_block_into_with_scratch(
                    &meta,
                    &mut coord_raw_buf,
                    &mut coord_cols,
                    &mut coord_events,
                )?;
                if let Some((basis, target_epoch, epoch_ms)) = inputs[r_idx].time_epoch_filter {
                    retain_tail(&mut coord_events, start_len, |stored| {
                        let ts = basis.event_time_ms(&stored.event);
                        ts.div_euclid(epoch_ms) == target_epoch
                    });
                }
            }
            if coord_events.is_empty() {
                continue;
            }
            let mut merged = if any_dedups {
                dedup_fold(std::mem::take(&mut coord_events))
            } else {
                std::mem::take(&mut coord_events)
            };
            if merged.is_empty() {
                continue;
            }
            merged.sort_by(|a, b| {
                a.event
                    .at
                    .cmp(&b.event.at)
                    .then_with(|| a.sequence.cmp(&b.sequence))
            });
            let stream_idx = acc.dicts.intern_stream(cur_stream);
            if !nodes_preunioned {
                let prev_nodes = acc.dicts.nodes.len();
                acc.dicts.intern_event_nodes(&merged, path)?;
                if acc.dicts.nodes.len() != prev_nodes {
                    snap = Arc::new(acc.dicts.snapshot());
                }
            }
            encode_decoded_stream_immediate(
                path,
                stream_idx,
                merged,
                &mut out,
                &mut acc,
                &mut bounds,
                block_cap,
                row_bits,
                max_blocks,
                &snap,
                opts,
                inner_workers,
                #[cfg(test)]
                &mut stats,
            )?;
            next_block_id = acc.blocks.len();
            continue;
        }

        blocks.sort_by_key(|&(_, m)| (m.earliest_at, m.min_seq));
        let total_events: usize = blocks.iter().map(|&(_, m)| m.event_count as usize).sum();
        if total_events == 0 {
            continue;
        }
        let stream_idx = acc.dicts.intern_stream(cur_stream);
        let prefix_len = compute_passthrough_prefix(
            &blocks,
            &reader_eligible,
            &last_passthrough_old_bid,
            block_cap_u32,
        );
        for &(r_idx, meta) in &blocks[..prefix_len] {
            last_passthrough_old_bid[r_idx] = Some(meta.block_id);
        }

        let suffix_events: usize = blocks[prefix_len..]
            .iter()
            .map(|&(_, m)| m.event_count as usize)
            .sum();
        let stream_out_blocks = prefix_len + suffix_events.div_ceil(block_cap);
        if next_block_id + stream_out_blocks > max_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block id exceeds doc_id capacity",
            });
        }

        if prefix_len == blocks.len() {
            let is_whole_stream_single_block = blocks.len() == 1;
            let total_chunks = blocks.len().div_ceil(PASSTHROUGH_CHUNK_BLOCKS);
            for (c_idx, chunk) in blocks.chunks(PASSTHROUGH_CHUNK_BLOCKS).enumerate() {
                let chunk_blocks: Vec<(usize, BlockMeta)> = chunk.to_vec();
                let chunk_raw: usize = chunk_blocks
                    .iter()
                    .map(|&(_, m)| m.block_len as usize)
                    .sum();
                let base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
                next_block_id += chunk_blocks.len();
                wave_blocks += chunk_blocks.len();
                wave_raw_bytes += chunk_raw;
                wave.push(WaveTask::PurePassthroughChunk {
                    stream_idx,
                    base_block_id,
                    is_whole_stream_single_block,
                    is_stream_end: c_idx + 1 == total_chunks,
                    blocks: chunk_blocks,
                });
                if inner_workers <= 1
                    || wave_blocks >= PARALLEL_BLOCK_WAVE
                    || wave_raw_bytes >= WAVE_RAW_BYTES_CAP
                {
                    flush_compact_wave(
                        path,
                        &mut wave,
                        inputs,
                        &dict_remaps,
                        &kf_caches,
                        &mut out,
                        &mut acc,
                        &mut bounds,
                        &mut remaps,
                        &mut has_passthrough,
                        &mut tracker,
                        block_cap,
                        row_bits,
                        &snap,
                        opts,
                        inner_workers,
                        #[cfg(test)]
                        &mut stats,
                    )?;
                    wave_blocks = 0;
                    wave_raw_bytes = 0;
                }
            }
        } else {
            let base_block_id = u32::try_from(next_block_id).unwrap_or(u32::MAX);
            next_block_id += stream_out_blocks;
            let stream_raw: usize = blocks[..prefix_len]
                .iter()
                .map(|&(_, m)| m.block_len as usize)
                .sum();
            let is_single_block_stream = stream_out_blocks == 1;
            wave_blocks += stream_out_blocks;
            wave_raw_bytes += stream_raw;
            wave.push(WaveTask::StreamTask {
                stream_idx,
                base_block_id,
                is_single_block_stream,
                passthrough_prefix_len: prefix_len,
                blocks,
            });
            if inner_workers <= 1
                || wave_blocks >= PARALLEL_BLOCK_WAVE
                || wave_raw_bytes >= WAVE_RAW_BYTES_CAP
            {
                flush_compact_wave(
                    path,
                    &mut wave,
                    inputs,
                    &dict_remaps,
                    &kf_caches,
                    &mut out,
                    &mut acc,
                    &mut bounds,
                    &mut remaps,
                    &mut has_passthrough,
                    &mut tracker,
                    block_cap,
                    row_bits,
                    &snap,
                    opts,
                    inner_workers,
                    #[cfg(test)]
                    &mut stats,
                )?;
                wave_blocks = 0;
                wave_raw_bytes = 0;
            }
        }
    }

    if !wave.is_empty() {
        flush_compact_wave(
            path,
            &mut wave,
            inputs,
            &dict_remaps,
            &kf_caches,
            &mut out,
            &mut acc,
            &mut bounds,
            &mut remaps,
            &mut has_passthrough,
            &mut tracker,
            block_cap,
            row_bits,
            &snap,
            opts,
            inner_workers,
            #[cfg(test)]
            &mut stats,
        )?;
    }

    if acc.blocks.is_empty() {
        drop(out);
        return Ok(None);
    }

    let any_passthrough = has_passthrough.iter().any(|&v| v);
    let blobs = if any_passthrough {
        let pt_new_bids: Vec<Vec<u32>> = remaps
            .iter()
            .map(|remap| {
                let mut bids: Vec<u32> = remap.iter().flatten().copied().collect();
                bids.sort_unstable();
                bids.dedup();
                bids
            })
            .collect();
        let pt = PassthroughState {
            inputs,
            remaps: &remaps,
            pt_new_bids: &pt_new_bids,
            has_passthrough: &has_passthrough,
        };
        let sorted = sort_fresh_index_buckets(path, &mut acc, opts, None, inner_workers)?;
        merge_all_passthrough_indexes(
            path,
            &mut acc,
            opts,
            inner_workers,
            sorted.overlays,
            sorted.fts_sorted,
            sorted.sender_sorted,
            sorted.parent_sorted,
            sorted.seq_sorted,
            sorted.ing_sorted,
            &pt,
        )?
    } else {
        build_fresh_index_blobs(path, &mut acc, opts, inner_workers)?
    };
    let summary = finish_segment_file(out, &acc, &bounds, opts, blobs)?;
    fs::rename(&tmp_path, path)?;
    tmp_guard.disarm();
    if opts.sync_parent_dir
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    #[cfg(test)]
    {
        Ok(Some((summary, stats)))
    }
    #[cfg(not(test))]
    {
        Ok(Some(summary))
    }
}

fn retain_tail<T>(vec: &mut Vec<T>, start: usize, mut keep: impl FnMut(&T) -> bool) {
    let mut write = start;
    for read in start..vec.len() {
        if keep(&vec[read]) {
            if write != read {
                vec.swap(write, read);
            }
            write += 1;
        }
    }
    vec.truncate(write);
}

fn merge_sorted_u32_runs(runs: &[MergeRun], out: &mut Vec<u32>) {
    out.clear();
    if runs.is_empty() {
        return;
    }
    if runs.len() == 1 {
        out.extend_from_slice(&runs[0].ids);
        return;
    }
    if runs.len() == 2 {
        let left = &runs[0].ids;
        let right = &runs[1].ids;
        out.reserve(left.len() + right.len());
        let (mut li, mut ri) = (0usize, 0usize);
        let mut last = u32::MAX;
        while li < left.len() && ri < right.len() {
            let pick = if left[li] <= right[ri] {
                let val = left[li];
                li += 1;
                val
            } else {
                let val = right[ri];
                ri += 1;
                val
            };
            if out.is_empty() || pick != last {
                out.push(pick);
                last = pick;
            }
        }
        for &val in &left[li..] {
            if out.is_empty() || val != last {
                out.push(val);
                last = val;
            }
        }
        for &val in &right[ri..] {
            if out.is_empty() || val != last {
                out.push(val);
                last = val;
            }
        }
        return;
    }
    let total: usize = runs.iter().map(|r| r.ids.len()).sum();
    out.reserve(total);
    let mut cursors = vec![0usize; runs.len()];
    let mut last = u32::MAX;
    loop {
        let mut best_val = u32::MAX;
        let mut found = false;
        for (idx, run) in runs.iter().enumerate() {
            if let Some(&val) = run.ids.get(cursors[idx])
                && (!found || val < best_val)
            {
                best_val = val;
                found = true;
            }
        }
        if !found {
            break;
        }
        for (idx, run) in runs.iter().enumerate() {
            while run.ids.get(cursors[idx]) == Some(&best_val) {
                cursors[idx] += 1;
            }
        }
        if out.is_empty() || best_val != last {
            out.push(best_val);
            last = best_val;
        }
    }
}

fn demote_ids_shifted(src: &[u32], shift: u8, out: &mut Vec<u32>) {
    out.clear();
    for &id in src {
        let shifted = id >> shift;
        if out.last() != Some(&shifted) {
            out.push(shifted);
        }
    }
}

#[inline]
const fn is_universal_df(block_df: usize, out_total_blocks: usize) -> bool {
    out_total_blocks >= MULTIGRAN_MIN_BLOCKS
        && block_df.saturating_mul(UNIVERSAL_DF_DEN)
            >= out_total_blocks.saturating_mul(UNIVERSAL_DF_NUM)
}

#[inline]
const fn multigran_budget_allows(saved_raw: usize, spent_raw: usize, extra_cost: usize) -> bool {
    let budget = saved_raw.saturating_mul(MULTIGRAN_BUDGET_NUM) / MULTIGRAN_BUDGET_DEN;
    spent_raw.saturating_add(extra_cost) <= budget
}

#[inline]
fn try_multigran_budget_spend(
    candidate_ids: &[u32],
    block_ids: &[u32],
    saved_universal_raw: usize,
    spent_promoted_raw: &mut usize,
) -> bool {
    let block_bytes = delta_uvarint_byte_len(block_ids);
    let cand_bytes = delta_uvarint_byte_len(candidate_ids);
    let cost = cand_bytes.saturating_sub(block_bytes).max(1);
    if multigran_budget_allows(saved_universal_raw, *spent_promoted_raw, cost) {
        *spent_promoted_raw += cost;
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_mg_or_block_term(
    min_key: u64,
    out_total_blocks: usize,
    mg_ids: &[u32],
    block_ids: &[u32],
    saved_universal_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    if is_universal_df(block_ids.len(), out_total_blocks) {
        *saved_universal_raw =
            saved_universal_raw.saturating_add(delta_uvarint_byte_len(block_ids));
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
    } else if out_total_blocks >= MULTIGRAN_MIN_BLOCKS
        && mg_ids.len() < block_ids.len().saturating_mul(8)
        && try_multigran_budget_spend(mg_ids, block_ids, *saved_universal_raw, spent_promoted_raw)
    {
        page_builder.push_ids(min_key, PostingGranularity::MiniGroup16, mg_ids);
    } else {
        page_builder.push_ids(min_key, PostingGranularity::Block, block_ids);
    }
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments)]
fn emit_merged_all_row_term(
    min_key: u64,
    row_bits: u8,
    out_total_blocks: usize,
    active_runs: &mut [MergeRun],
    merged_ids: &mut Vec<u32>,
    block_scratch: &mut Vec<u32>,
    saved_universal_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    if active_runs.len() == 1
        && active_runs[0].ids.len() <= FTS_ROW_LEVEL_MAX
        && !is_universal_df(active_runs[0].ids.len(), out_total_blocks)
    {
        page_builder.push_ids(min_key, PostingGranularity::Row, &active_runs[0].ids);
        bloom_sink(min_key);
        return;
    }
    merge_sorted_u32_runs(active_runs, merged_ids);
    if merged_ids.len() <= FTS_ROW_LEVEL_MAX && !is_universal_df(merged_ids.len(), out_total_blocks)
    {
        page_builder.push_ids(min_key, PostingGranularity::Row, merged_ids);
        bloom_sink(min_key);
        return;
    }
    demote_ids_shifted(merged_ids, row_bits, block_scratch);
    if is_universal_df(block_scratch.len(), out_total_blocks) {
        *saved_universal_raw =
            saved_universal_raw.saturating_add(delta_uvarint_byte_len(block_scratch));
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
        bloom_sink(min_key);
        return;
    }
    let keep_row = merged_ids.len() <= FTS_ROW_LEVEL_MAX
        || (merged_ids.len() <= FTS_PROMOTE_ROW_MAX
            && out_total_blocks >= MULTIGRAN_MIN_BLOCKS
            && try_multigran_budget_spend(
                merged_ids,
                block_scratch,
                *saved_universal_raw,
                spent_promoted_raw,
            ));
    if keep_row {
        page_builder.push_ids(min_key, PostingGranularity::Row, merged_ids);
        bloom_sink(min_key);
        return;
    }
    if row_bits > MINI_GROUP_BITS {
        let mini_shift = row_bits - MINI_GROUP_BITS;
        for id in merged_ids.iter_mut() {
            *id >>= mini_shift;
        }
        merged_ids.dedup();
        emit_mg_or_block_term(
            min_key,
            out_total_blocks,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }
    page_builder.push_ids(min_key, PostingGranularity::Block, block_scratch);
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments)]
fn emit_merged_adaptive_term(
    min_key: u64,
    row_bits: u8,
    out_total_blocks: usize,
    active_runs: &mut [MergeRun],
    merged_ids: &mut Vec<u32>,
    block_scratch: &mut Vec<u32>,
    saved_universal_raw: &mut usize,
    spent_promoted_raw: &mut usize,
    page_builder: &mut RawPostingPageBuilder,
    bloom_sink: &mut impl FnMut(u64),
) {
    if active_runs
        .iter()
        .all(|r| r.granularity == PostingGranularity::Row)
    {
        emit_merged_all_row_term(
            min_key,
            row_bits,
            out_total_blocks,
            active_runs,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }

    let all_mg_or_row = active_runs.iter().all(|r| {
        matches!(
            r.granularity,
            PostingGranularity::Row | PostingGranularity::MiniGroup16
        )
    });
    if all_mg_or_row && row_bits > MINI_GROUP_BITS {
        let mini_shift = row_bits - MINI_GROUP_BITS;
        for run in active_runs.iter_mut() {
            if run.granularity == PostingGranularity::Row {
                for id in &mut run.ids {
                    *id >>= mini_shift;
                }
                run.ids.dedup();
                run.granularity = PostingGranularity::MiniGroup16;
            }
        }
        merge_sorted_u32_runs(active_runs, merged_ids);
        demote_ids_shifted(merged_ids, MINI_GROUP_BITS, block_scratch);
        emit_mg_or_block_term(
            min_key,
            out_total_blocks,
            merged_ids,
            block_scratch,
            saved_universal_raw,
            spent_promoted_raw,
            page_builder,
            bloom_sink,
        );
        return;
    }

    for run in active_runs.iter_mut() {
        let shift = match run.granularity {
            PostingGranularity::Row => Some(row_bits),
            PostingGranularity::MiniGroup16 => Some(MINI_GROUP_BITS),
            PostingGranularity::Block | PostingGranularity::Universal => None,
        };
        if let Some(s) = shift {
            for id in &mut run.ids {
                *id >>= s;
            }
            run.ids.dedup();
            run.granularity = PostingGranularity::Block;
        }
    }
    merge_sorted_u32_runs(active_runs, merged_ids);
    if is_universal_df(merged_ids.len(), out_total_blocks) {
        *saved_universal_raw =
            saved_universal_raw.saturating_add(delta_uvarint_byte_len(merged_ids));
        page_builder.push_ids(min_key, PostingGranularity::Universal, &[]);
    } else {
        page_builder.push_ids(min_key, PostingGranularity::Block, merged_ids);
    }
    bloom_sink(min_key);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn merge_posting_section_streaming(
    path: &Path,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    out_total_blocks: usize,
    fresh: Option<SortedPostingBuckets>,
    passthrough: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
    mut bloom_sink: impl FnMut(u64),
) -> Result<(Vec<u8>, Vec<u8>), SegmentError> {
    let row_mask = (1u32 << row_bits) - 1;
    let mut fresh_cursor = fresh.map(FreshPostingCursor::new);
    let mut pt_cursors: Vec<PassthroughPostingCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) = PassthroughPostingCursor::open(
            &input.reader,
            kind,
            &passthrough.remaps[r_idx],
            &passthrough.pt_new_bids[r_idx],
        )? {
            pt_cursors.push(cursor);
        }
    }

    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    if let Some(fc) = &fresh_cursor
        && let Some((key, _, _)) = fc.current()
    {
        heap.push(Reverse((key, 0)));
    }
    for (idx, cursor) in pt_cursors.iter().enumerate() {
        if let Some(key) = cursor.current_key() {
            heap.push(Reverse((key, idx + 1)));
        }
    }
    if heap.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut page_builder = RawPostingPageBuilder::new();
    let mut pending_raw_pages: Vec<RawCompactPostingPage> =
        Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut encoded_pages: Vec<(u64, PostingPageMeta, Vec<u8>)> = Vec::new();
    let mut popped_sources: Vec<usize> = Vec::with_capacity(pt_cursors.len() + 1);
    let mut active_runs: Vec<MergeRun> = Vec::new();
    let mut spare_bufs: Vec<Vec<u32>> = Vec::new();
    let mut merged_ids: Vec<u32> = Vec::new();
    let mut block_scratch: Vec<u32> = Vec::new();
    let mut saved_universal_raw = 0usize;
    let mut spent_promoted_raw = 0usize;

    while let Some(&Reverse((min_key, _))) = heap.peek() {
        popped_sources.clear();
        while let Some(&Reverse((k, src))) = heap.peek() {
            if k != min_key {
                break;
            }
            let _ = heap.pop();
            popped_sources.push(src);
        }

        let has_fresh = popped_sources.contains(&0);
        let fresh_passthrough_ok = has_fresh
            && popped_sources.len() == 1
            && fresh_cursor
                .as_ref()
                .and_then(FreshPostingCursor::current)
                .is_some_and(|(_, granularity, bytes)| {
                    !adaptive
                        || (granularity == PostingGranularity::Row
                            && bytes.len() <= FTS_ROW_LEVEL_MAX
                            && !is_universal_df(bytes.len(), out_total_blocks))
                });
        if fresh_passthrough_ok {
            if let Some(fc) = &mut fresh_cursor {
                if let Some((key, granularity, bytes)) = fc.current() {
                    page_builder.push_raw_bytes(key, granularity, bytes);
                    bloom_sink(key);
                }
                fc.advance();
                if let Some((next_k, _, _)) = fc.current() {
                    heap.push(Reverse((next_k, 0)));
                }
            }
        } else {
            for run in active_runs.drain(..) {
                spare_bufs.push(run.ids);
            }
            for &src in &popped_sources {
                if src == 0 {
                    continue;
                }
                let pt = &mut pt_cursors[src - 1];
                let mut buf = spare_bufs.pop().unwrap_or_default();
                if let Some(granularity) = pt.remap_current_into(row_bits, row_mask, &mut buf)
                    && !buf.is_empty()
                {
                    active_runs.push(MergeRun {
                        granularity,
                        ids: buf,
                    });
                } else {
                    spare_bufs.push(buf);
                }
                pt.advance()?;
                if let Some(next_k) = pt.current_key() {
                    heap.push(Reverse((next_k, src)));
                }
            }

            if has_fresh && let Some(fc) = &mut fresh_cursor {
                if !adaptive && active_runs.is_empty() {
                    if let Some((key, granularity, bytes)) = fc.current() {
                        page_builder.push_raw_bytes(key, granularity, bytes);
                        bloom_sink(key);
                    }
                    fc.advance();
                    if let Some((next_k, _, _)) = fc.current() {
                        heap.push(Reverse((next_k, 0)));
                    }
                    if page_builder.len() >= POSTING_PAGE_KEYS {
                        if let Some(raw) = page_builder.finish_raw_page() {
                            pending_raw_pages.push(raw);
                        }
                        if pending_raw_pages.len() >= STREAM_MERGE_PAGE_BATCH {
                            let batch = compress_raw_posting_pages_batch(
                                std::mem::take(&mut pending_raw_pages),
                                zstd_level,
                                inner_workers,
                            )
                            .map_err(|err| pool_err(path, err))?;
                            encoded_pages.extend(batch);
                        }
                    }
                    continue;
                }
                if let Some((_, granularity, bytes)) = fc.current() {
                    let mut buf = spare_bufs.pop().unwrap_or_default();
                    buf.clear();
                    DeltaIds::new(bytes).decode_into(&mut buf);
                    if buf.is_empty() {
                        spare_bufs.push(buf);
                    } else {
                        active_runs.push(MergeRun {
                            granularity,
                            ids: buf,
                        });
                    }
                }
                fc.advance();
                if let Some((next_k, _, _)) = fc.current() {
                    heap.push(Reverse((next_k, 0)));
                }
            }

            if active_runs.is_empty() {
                continue;
            }
            if adaptive {
                emit_merged_adaptive_term(
                    min_key,
                    row_bits,
                    out_total_blocks,
                    &mut active_runs,
                    &mut merged_ids,
                    &mut block_scratch,
                    &mut saved_universal_raw,
                    &mut spent_promoted_raw,
                    &mut page_builder,
                    &mut bloom_sink,
                );
            } else if active_runs.len() == 1 {
                let run = &active_runs[0];
                page_builder.push_ids(min_key, run.granularity, &run.ids);
                bloom_sink(min_key);
            } else {
                let all_row = active_runs
                    .iter()
                    .all(|r| r.granularity == PostingGranularity::Row);
                let out_granularity = if all_row {
                    PostingGranularity::Row
                } else {
                    for run in &mut active_runs {
                        if run.granularity == PostingGranularity::Row {
                            for id in &mut run.ids {
                                *id >>= row_bits;
                            }
                            run.ids.dedup();
                            run.granularity = PostingGranularity::Block;
                        }
                    }
                    PostingGranularity::Block
                };
                merge_sorted_u32_runs(&active_runs, &mut merged_ids);
                page_builder.push_ids(min_key, out_granularity, &merged_ids);
                bloom_sink(min_key);
            }
        }

        if page_builder.len() >= POSTING_PAGE_KEYS {
            if let Some(raw) = page_builder.finish_raw_page() {
                pending_raw_pages.push(raw);
            }
            if pending_raw_pages.len() >= STREAM_MERGE_PAGE_BATCH {
                let batch = compress_raw_posting_pages_batch(
                    std::mem::take(&mut pending_raw_pages),
                    zstd_level,
                    inner_workers,
                )
                .map_err(|err| pool_err(path, err))?;
                encoded_pages.extend(batch);
            }
        }
    }

    if !page_builder.is_empty()
        && let Some(raw) = page_builder.finish_raw_page()
    {
        pending_raw_pages.push(raw);
    }
    if !pending_raw_pages.is_empty() {
        let batch = compress_raw_posting_pages_batch(pending_raw_pages, zstd_level, inner_workers)
            .map_err(|err| pool_err(path, err))?;
        encoded_pages.extend(batch);
    }
    Ok(assemble_posting_parts(encoded_pages))
}

fn merge_ingested_section_streaming(
    path: &Path,
    row_bits: u8,
    fresh: Option<SortedIngestedBuckets>,
    passthrough: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
) -> Result<EncodedIngestedParts, SegmentError> {
    let mut fresh_cursor = fresh.map(FreshIngestedCursor::new);
    let mut pt_cursors: Vec<PassthroughIngestedCursor<'_>> = Vec::new();
    for (r_idx, input) in passthrough.inputs.iter().enumerate() {
        if !passthrough.has_passthrough[r_idx] {
            continue;
        }
        if let Some(cursor) =
            PassthroughIngestedCursor::open(&input.reader, &passthrough.remaps[r_idx], row_bits)?
        {
            pt_cursors.push(cursor);
        }
    }

    let mut heap: BinaryHeap<Reverse<(i64, u32, usize)>> = BinaryHeap::new();
    if let Some(fc) = &fresh_cursor
        && let Some((ts, doc)) = fc.current()
    {
        heap.push(Reverse((ts, doc, 0)));
    }
    for (idx, cursor) in pt_cursors.iter().enumerate() {
        if let Some((ts, doc)) = cursor.current {
            heap.push(Reverse((ts, doc, idx + 1)));
        }
    }
    if heap.is_empty() {
        return Ok(EncodedIngestedParts::default());
    }

    let mut bloom_builder = IngestedBloomBuilder::default();
    let mut page_rows: Vec<(i64, u32)> = Vec::with_capacity(INGESTED_PAGE_ROWS);
    let mut pending_raw: Vec<(i64, i64, Vec<u8>)> = Vec::with_capacity(STREAM_MERGE_PAGE_BATCH);
    let mut encoded_pages: Vec<(IngestedPageMeta, Vec<u8>)> = Vec::new();

    while let Some(Reverse((ts, doc, src))) = heap.pop() {
        bloom_builder.push_sorted(ts);
        page_rows.push((ts, doc));
        if src == 0 {
            if let Some(fc) = &mut fresh_cursor {
                fc.advance();
                if let Some((next_ts, next_doc)) = fc.current() {
                    heap.push(Reverse((next_ts, next_doc, 0)));
                }
            }
        } else {
            let pt = &mut pt_cursors[src - 1];
            pt.advance()?;
            if let Some((next_ts, next_doc)) = pt.current {
                heap.push(Reverse((next_ts, next_doc, src)));
            }
        }

        if page_rows.len() >= INGESTED_PAGE_ROWS {
            if let Some(raw) = build_raw_ingested_page(&page_rows) {
                pending_raw.push(raw);
            }
            page_rows.clear();
            if pending_raw.len() >= STREAM_MERGE_PAGE_BATCH {
                let batch = compress_raw_ingested_pages_batch(
                    std::mem::take(&mut pending_raw),
                    zstd_level,
                    inner_workers,
                )
                .map_err(|err| pool_err(path, err))?;
                encoded_pages.extend(batch);
            }
        }
    }

    if !page_rows.is_empty()
        && let Some(raw) = build_raw_ingested_page(&page_rows)
    {
        pending_raw.push(raw);
    }
    if !pending_raw.is_empty() {
        let batch = compress_raw_ingested_pages_batch(pending_raw, zstd_level, inner_workers)
            .map_err(|err| pool_err(path, err))?;
        encoded_pages.extend(batch);
    }
    let (bloom, has_fine, has_coarse) = bloom_builder.finish();
    let (dir, body) = assemble_ingested_parts(encoded_pages);
    Ok(EncodedIngestedParts {
        dir,
        body,
        bloom,
        has_fine,
        has_coarse,
    })
}

#[derive(Default)]
struct MergedPostingWithFuse {
    dir: Vec<u8>,
    body: Vec<u8>,
    fuse: Option<Fuse8>,
}

#[allow(clippy::too_many_arguments)]
fn merge_posting_with_fuse(
    path: &Path,
    kind: PostingSectionKind,
    adaptive: bool,
    row_bits: u8,
    out_total_blocks: usize,
    sorted: Option<SortedPostingBuckets>,
    pt: &PassthroughState<'_>,
    zstd_level: i32,
    inner_workers: usize,
    min_fuse_keys: usize,
    mut bloom_sink: impl FnMut(u64),
) -> Result<MergedPostingWithFuse, SegmentError> {
    let mut keys = Vec::new();
    let (dir, body) = merge_posting_section_streaming(
        path,
        kind,
        adaptive,
        row_bits,
        out_total_blocks,
        sorted,
        pt,
        zstd_level,
        inner_workers,
        |k| {
            bloom_sink(k);
            keys.push(k);
        },
    )?;
    let fuse = (keys.len() > min_fuse_keys)
        .then(|| Fuse8::build_unique_slices(&[&keys]))
        .flatten();
    Ok(MergedPostingWithFuse { dir, body, fuse })
}

#[allow(clippy::too_many_arguments)]
fn merge_all_passthrough_indexes(
    path: &Path,
    acc: &mut SegmentIndexAcc,
    opts: &OwnedWriteOptions,
    inner_workers: usize,
    overlays: Vec<u8>,
    fts_sorted: Option<SortedPostingBuckets>,
    sender_sorted: Option<SortedPostingBuckets>,
    parent_sorted: Option<SortedPostingBuckets>,
    seq_sorted: Option<SortedPostingBuckets>,
    ing_sorted: Option<SortedIngestedBuckets>,
    pt: &PassthroughState<'_>,
) -> Result<IndexBlobs, SegmentError> {
    let zstd_level = opts.zstd_level;
    let row_bits = acc.row_bits;
    let out_total_blocks = acc.blocks.len();
    acc.fts_bloom = Bloom4096::default();
    acc.sender_bloom = Bloom2048::default();
    acc.parent_bloom = Bloom2048::default();
    let fts = if opts.index.fts_enabled {
        let bloom = &mut acc.fts_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Fts,
            true,
            row_bits,
            out_total_blocks,
            fts_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_FTS_MIN_KEYS,
            |k| bloom.insert_bit_u64(k),
        )?
    } else {
        MergedPostingWithFuse::default()
    };
    let senders = if opts.index.sender_enabled {
        let bloom = &mut acc.sender_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Senders,
            false,
            row_bits,
            out_total_blocks,
            sender_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_SENDER_MIN_KEYS,
            |k| bloom.insert_u64(k),
        )?
    } else {
        MergedPostingWithFuse::default()
    };
    let parents = if acc.has_parents {
        let bloom = &mut acc.parent_bloom;
        merge_posting_with_fuse(
            path,
            PostingSectionKind::Parents,
            false,
            row_bits,
            out_total_blocks,
            parent_sorted,
            pt,
            zstd_level,
            inner_workers,
            FUSE8_PARENT_MIN_KEYS,
            |k| bloom.insert_u64(k),
        )?
    } else {
        MergedPostingWithFuse::default()
    };
    let (seq_map_dir, seq_map_body) = merge_posting_section_streaming(
        path,
        PostingSectionKind::SeqMap,
        false,
        row_bits,
        out_total_blocks,
        seq_sorted,
        pt,
        zstd_level,
        inner_workers,
        |_| {},
    )?;
    let ingested = merge_ingested_section_streaming(
        path,
        row_bits,
        ing_sorted,
        pt,
        zstd_level,
        inner_workers,
    )?;
    Ok(IndexBlobs {
        overlays,
        fts_dir: fts.dir,
        fts_body: fts.body,
        senders_dir: senders.dir,
        senders_body: senders.body,
        parents_dir: parents.dir,
        parents_body: parents.body,
        seq_map_dir,
        seq_map_body,
        ingested_dir: ingested.dir,
        ingested_body: ingested.body,
        ingested_bloom: ingested.bloom,
        has_ingested_fine: ingested.has_fine,
        has_ingested_coarse: ingested.has_coarse,
        fts_fuse: fts.fuse,
        sender_fuse: senders.fuse,
        parent_fuse: parents.fuse,
    })
}
