use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::num::NonZeroU64;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use kernel::{
    CodecError, CodecId, Codecs, DedupKey, Event, Extracted, InstanceName, Key, Kind, NodeId,
    Origin, Payload, Sequence, Shape, StoredEvent, Stream, StreamId, Timestamp,
};
use sha2::{Digest, Sha256};

use crate::index::{
    Bloom2048, Bloom4096, FastBuildHasher, INGESTED_BLOOM_MAX_BUCKETS, INGESTED_SHIFT_COARSE,
    INGESTED_SHIFT_FINE, TextMatcher, decode_uvarint, encode_uvarint, hash_i64_u64, hash_origin,
    index_trigrams_into, ingested_coarse_hash, ingested_fine_hash, zigzag_decode, zigzag_encode,
};
use crate::postings::{
    DecodedIngestedPage, DecodedPostingPage, IngestedDir, IngestedPageRef, PostingDir,
    PostingEntry, PostingPageRef, decode_ingested_dir, decode_ingested_page, decode_posting_dir,
    decode_posting_page, encode_blocked_postings, encode_ingested_index, zstd_compress_tl,
    zstd_decompress_tl,
};
use crate::wal::sync_dir;

pub const SEGMENT_MAGIC: &[u8; 8] = b"ENOBLK\0\x02";
const MAX_COLUMN_RAW_BYTES: usize = 1 << 28;
const MAX_POSTING_PAGE_BYTES: usize = 64 << 20;
pub const COLUMN_COUNT: usize = 11;
pub const BLOCK_HEADER_BYTES: usize = COLUMN_COUNT * 20;
pub const TRAILER_BYTES: usize = 32;

pub(crate) const SEQUENCE_STRIDE: u64 = 4_096;
const PAGE_BLOCKS: usize = 128;
const ZSTD_MIN_BYTES: usize = 64;
const RAW_CODEC: CodecId = CodecId(0);
const ZSTD_CODEC: CodecId = CodecId(1);
const FLAG_SPARSE_EMPTY: u16 = 1 << 0;
const FLAG_CONSTANT_KIND: u16 = 1 << 1;
const FLAG_DELTA_ORIGINS: u16 = 1 << 2;
const META_FLAG_HAS_PARENTS: u8 = 1 << 0;
const META_FLAG_SEQ_SORTED: u8 = 1 << 1;
const META_FLAG_HAS_DEDUPS: u8 = 1 << 2;
const RAW_FLAG_KIND_CONSTANT: u8 = 1 << 0;
const RAW_FLAG_ORIGINS_DELTA: u8 = 1 << 1;
const RAW_FLAG_HAS_PARENTS: u8 = 1 << 2;
const RAW_FLAG_HAS_DEDUPS: u8 = 1 << 3;
const FTS_ROW_LEVEL_MAX: usize = 64;
const SLAB_PAYLOAD_MAX: usize = 4_096;
const TAIL_READ_BYTES: u64 = 16 << 10;
const WRITE_BUF_BYTES: usize = 256 << 10;
const PARALLEL_BLOCK_WAVE: usize = 512;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    #[error("segment io failed")]
    Io(#[from] io::Error),
    #[error("segment {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: &'static str },
    #[error("codec failed during segment operation")]
    Codec(#[from] CodecError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ColumnKind {
    Sequences = 0,
    Kinds = 1,
    Times = 2,
    IngestedTimes = 3,
    Keys = 4,
    Origins = 5,
    Parents = 6,
    DedupKeys = 7,
    Cuts = 8,
    Text = 9,
    Rest = 10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexConfig {
    pub fts_enabled: bool,
    pub sender_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnDesc {
    pub rel_offset: u32,
    pub packed_len: u32,
    pub raw_len: u32,
    pub codec: CodecId,
    pub flags: u16,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionRef {
    pub offset: u64,
    pub len: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexPageRef {
    pub first_stream: u32,
    pub last_stream: u32,
    pub first_block: u32,
    pub last_block: u32,
    pub section: SectionRef,
    pub key_filters: SectionRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockMeta {
    pub block_id: u32,
    pub stream_idx: u32,
    pub file_offset: u64,
    pub block_len: u32,
    pub event_count: u32,
    pub min_seq: Sequence,
    pub max_seq: Sequence,
    pub earliest_at: Timestamp,
    pub latest_at: Timestamp,
    pub earliest_ingested_at: Timestamp,
    pub latest_ingested_at: Timestamp,
    pub kind_mask: u64,
    pub has_parents: bool,
    pub seq_sorted: bool,
    pub has_dedups: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayEntry {
    pub latest_seq: Sequence,
    pub latest_at: Timestamp,
    pub deleted: bool,
}

#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct SegmentFilter {
    pub has_parents: bool,
    pub has_fts: bool,
    pub has_senders: bool,
    pub has_ingested_fine: bool,
    pub has_ingested_coarse: bool,
    pub fts_bloom: Bloom4096,
    pub sender_bloom: Bloom2048,
    pub parent_bloom: Bloom2048,
    pub ingested_bloom: Option<Bloom4096>,
}

#[derive(Debug, Clone)]
pub struct SegmentSummary {
    pub event_count: u64,
    pub block_count: u32,
    pub min_seq: Sequence,
    pub max_seq: Sequence,
    pub earliest_at: Timestamp,
    pub latest_at: Timestamp,
    pub earliest_ingested_at: Timestamp,
    pub latest_ingested_at: Timestamp,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
    pub filter: SegmentFilter,
    pub filter_blob: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Directory {
    event_count: u64,
    block_count: u32,
    row_bits: u8,
    min_seq: Sequence,
    max_seq: Sequence,
    earliest_at: Timestamp,
    latest_at: Timestamp,
    earliest_ingested_at: Timestamp,
    latest_ingested_at: Timestamp,
    filter: SegmentFilter,
    pages: Vec<IndexPageRef>,
    dicts: SectionRef,
    overlays: SectionRef,
    fts: SectionRef,
    senders: SectionRef,
    parents: SectionRef,
    seq_map: SectionRef,
    ingested_index: SectionRef,
}

#[derive(Debug, Clone)]
struct Dictionaries {
    streams: Box<[StreamId]>,
    stream_lookup: Option<HashMap<StreamId, u32, FastBuildHasher>>,
    kinds: Box<[Kind]>,
    nodes: Box<[NodeId]>,
}

pub struct SegmentWriteOptions<'a> {
    pub codecs: &'a Codecs,
    pub text_codec: Option<&'a str>,
    pub zstd_level: i32,
    pub shapes: &'a [Arc<dyn Shape>],
    pub block_events: usize,
    pub index: IndexConfig,
    pub sync_file: bool,
}

pub struct SegmentReader {
    path: PathBuf,
    file: File,
    dir: Directory,
    dicts: Dictionaries,
    codecs: Arc<Codecs>,
    pages_cache: Box<[OnceLock<Box<[BlockMeta]>>]>,
    block_headers: Box<[OnceLock<[ColumnDesc; COLUMN_COUNT]>]>,
    fts_dir: OnceLock<PostingDir>,
    senders_dir: OnceLock<PostingDir>,
    parents_dir: OnceLock<PostingDir>,
    seq_map_dir: OnceLock<PostingDir>,
    ingested_dir: OnceLock<IngestedDir>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PostingSectionKind {
    Fts = 0,
    Senders = 1,
    Parents = 2,
    SeqMap = 3,
}

struct WriteDicts {
    streams: Vec<StreamId>,
    stream_ids: HashMap<StreamId, u32, FastBuildHasher>,
    kinds: Vec<Kind>,
    kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    nodes: Vec<NodeId>,
    node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

struct SegmentIndexAcc {
    dicts: WriteDicts,
    blocks: Vec<BlockMeta>,
    key_filters: Vec<Bloom4096>,
    overlays: BTreeMap<(u32, String), (u32, OverlayEntry)>,
    fts_pairs: Vec<(u64, u32)>,
    sender_pairs: Vec<(u64, u32)>,
    parent_pairs: Vec<(u64, u32)>,
    seq_pairs: Vec<(u64, u32)>,
    ingested_rows: Vec<(i64, u32)>,
    has_parents: bool,
    fts_bloom: Bloom4096,
    sender_bloom: Bloom2048,
    parent_bloom: Bloom2048,
    row_bits: u8,
}

struct SegmentBounds {
    event_count: u64,
    min_seq: Sequence,
    max_seq: Sequence,
    earliest_at: Timestamp,
    latest_at: Timestamp,
    earliest_ingested: Timestamp,
    latest_ingested: Timestamp,
}

struct BuiltBlock {
    meta: BlockMeta,
    key_bloom: Bloom4096,
    bytes: Vec<u8>,
    fts_pairs: Vec<(u64, u32)>,
    sender_pairs: Vec<(u64, u32)>,
    parent_pairs: Vec<(u64, u32)>,
    seq_strides: Vec<u64>,
    ingested_rows: Vec<(i64, u32)>,
    overlays: Vec<(String, u32, OverlayEntry)>,
}

struct TempPathGuard {
    path: Option<PathBuf>,
}

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct BlockWorkItem<'a> {
    block_id: u32,
    stream_idx: u32,
    events: &'a [StoredEvent],
}

#[derive(Default)]
struct RawBlockColumns {
    seq: Vec<u8>,
    kinds: Vec<u8>,
    times: Vec<u8>,
    ingested: Vec<u8>,
    keys: Vec<u8>,
    origins: Vec<u8>,
    parents: Vec<u8>,
    dedups: Vec<u8>,
    cuts: Vec<u8>,
    text: Vec<u8>,
    rest: Vec<u8>,
    kind_mask: u64,
    col_flags: u8,
    key_bloom: Bloom4096,
}

struct DictSnapshot {
    kind_ids: HashMap<Kind, u16, FastBuildHasher>,
    node_ids: HashMap<NodeId, u16, FastBuildHasher>,
}

struct HashedWriter {
    writer: BufWriter<File>,
    hasher: Sha256,
    cursor: u64,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            fts_enabled: true,
            sender_enabled: true,
        }
    }
}

impl BlockMeta {
    #[inline]
    pub const fn may_contain_kind(&self, kind_idx: u16) -> bool {
        (self.kind_mask & (1u64 << (kind_idx % 64))) != 0
    }
}

impl SegmentFilter {
    pub fn encode(&self) -> Vec<u8> {
        let cap = 1
            + Bloom4096::BYTE_LEN
            + 256 * 2
            + if self.ingested_bloom.is_some() {
                Bloom4096::BYTE_LEN
            } else {
                0
            };
        let mut out = Vec::with_capacity(cap);
        let mut flags = 0u8;
        if self.has_parents {
            flags |= 1 << 0;
        }
        if self.has_fts {
            flags |= 1 << 1;
        }
        if self.has_senders {
            flags |= 1 << 2;
        }
        if self.ingested_bloom.is_some() {
            flags |= 1 << 3;
        }
        if self.has_ingested_fine {
            flags |= 1 << 4;
        }
        if self.has_ingested_coarse {
            flags |= 1 << 5;
        }
        out.push(flags);
        self.fts_bloom.encode_into(&mut out);
        out.extend_from_slice(self.sender_bloom.as_bytes());
        out.extend_from_slice(self.parent_bloom.as_bytes());
        if let Some(bloom) = &self.ingested_bloom {
            bloom.encode_into(&mut out);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let base_len = 1 + Bloom4096::BYTE_LEN + 256 * 2;
        if bytes.len() < base_len {
            return None;
        }
        let flags = bytes[0];
        let has_parents = flags & (1 << 0) != 0;
        let has_fts = flags & (1 << 1) != 0;
        let has_senders = flags & (1 << 2) != 0;
        let fts_end = 1 + Bloom4096::BYTE_LEN;
        let sender_end = fts_end + 256;
        let parent_end = sender_end + 256;
        let fts_bloom = Bloom4096::decode_slice(&bytes[1..fts_end])?;
        let sender_bloom = Bloom2048::from_bytes(bytes[fts_end..sender_end].try_into().ok()?);
        let parent_bloom = Bloom2048::from_bytes(bytes[sender_end..parent_end].try_into().ok()?);
        let ingested_bloom = if flags & (1 << 3) != 0 {
            let tail = bytes.get(parent_end..parent_end + Bloom4096::BYTE_LEN)?;
            Some(Bloom4096::decode_slice(tail)?)
        } else {
            None
        };
        let has_ingested_fine = ingested_bloom.is_some() && (flags & (1 << 4) != 0);
        let has_ingested_coarse = ingested_bloom.is_some() && (flags & (1 << 5) != 0);
        Some(Self {
            has_parents,
            has_fts,
            has_senders,
            has_ingested_fine,
            has_ingested_coarse,
            fts_bloom,
            sender_bloom,
            parent_bloom,
            ingested_bloom,
        })
    }
}

impl WriteDicts {
    fn new() -> Self {
        Self {
            streams: Vec::new(),
            stream_ids: HashMap::with_hasher(FastBuildHasher),
            kinds: Vec::new(),
            kind_ids: HashMap::with_hasher(FastBuildHasher),
            nodes: Vec::new(),
            node_ids: HashMap::with_hasher(FastBuildHasher),
        }
    }

    fn intern_stream(&mut self, stream: StreamId) -> u32 {
        if let Some(&id) = self.stream_ids.get(&stream) {
            return id;
        }
        let id = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
        self.stream_ids.insert(stream.clone(), id);
        self.streams.push(stream);
        id
    }

    fn intern_kind(&mut self, kind: &Kind, path: &Path) -> Result<u16, SegmentError> {
        if let Some(&id) = self.kind_ids.get(kind) {
            return Ok(id);
        }
        let id = u16::try_from(self.kinds.len()).map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "kind dictionary exceeded u16 capacity",
        })?;
        self.kind_ids.insert(kind.clone(), id);
        self.kinds.push(kind.clone());
        Ok(id)
    }

    fn intern_node(&mut self, node: NodeId, path: &Path) -> Result<u16, SegmentError> {
        if let Some(&id) = self.node_ids.get(&node) {
            return Ok(id);
        }
        let id = u16::try_from(self.nodes.len()).map_err(|_| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "node dictionary exceeded u16 capacity",
        })?;
        self.node_ids.insert(node, id);
        self.nodes.push(node);
        Ok(id)
    }

    fn pre_intern_events(
        &mut self,
        events: &[StoredEvent],
        path: &Path,
    ) -> Result<(), SegmentError> {
        for stored in events {
            let _ = self.intern_kind(&stored.event.kind, path)?;
            if let Some(origin) = stored.event.origin {
                let _ = self.intern_node(origin.node, path)?;
            }
            if let Some(parent) = stored.event.parent {
                let _ = self.intern_node(parent.node, path)?;
            }
        }
        Ok(())
    }

    fn snapshot(&self) -> DictSnapshot {
        DictSnapshot {
            kind_ids: self.kind_ids.clone(),
            node_ids: self.node_ids.clone(),
        }
    }
}

impl HashedWriter {
    fn create(path: &Path) -> Result<Self, SegmentError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            writer: BufWriter::with_capacity(WRITE_BUF_BYTES, file),
            hasher: Sha256::new(),
            cursor: 0,
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SegmentError> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        self.cursor += bytes.len() as u64;
        Ok(())
    }

    fn write_section(&mut self, bytes: &[u8]) -> Result<SectionRef, SegmentError> {
        let offset = self.cursor;
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let crc32c = crc32c::crc32c(bytes);
        if !bytes.is_empty() {
            self.write_all(bytes)?;
        }
        Ok(SectionRef {
            offset,
            len,
            crc32c,
        })
    }

    fn finish(mut self, sync_file: bool) -> Result<(u64, [u8; 32]), SegmentError> {
        self.writer.flush()?;
        let file = self.writer.into_inner().map_err(io::Error::from)?;
        if sync_file {
            file.sync_all()?;
        }
        Ok((self.cursor, self.hasher.finalize().into()))
    }
}

impl SegmentIndexAcc {
    fn new(row_bits: u8) -> Self {
        Self {
            dicts: WriteDicts::new(),
            blocks: Vec::new(),
            key_filters: Vec::new(),
            overlays: BTreeMap::new(),
            fts_pairs: Vec::new(),
            sender_pairs: Vec::new(),
            parent_pairs: Vec::new(),
            seq_pairs: Vec::new(),
            ingested_rows: Vec::new(),
            has_parents: false,
            fts_bloom: Bloom4096::default(),
            sender_bloom: Bloom2048::default(),
            parent_bloom: Bloom2048::default(),
            row_bits,
        }
    }

    fn record_built(
        &mut self,
        mut built: BuiltBlock,
        file_offset: u64,
        bounds: &mut SegmentBounds,
    ) {
        built.meta.file_offset = file_offset;
        bounds.event_count += u64::from(built.meta.event_count);
        bounds.min_seq = bounds.min_seq.min(built.meta.min_seq);
        bounds.max_seq = bounds.max_seq.max(built.meta.max_seq);
        bounds.earliest_at = bounds.earliest_at.min(built.meta.earliest_at);
        bounds.latest_at = bounds.latest_at.max(built.meta.latest_at);
        bounds.earliest_ingested = bounds
            .earliest_ingested
            .min(built.meta.earliest_ingested_at);
        bounds.latest_ingested = bounds.latest_ingested.max(built.meta.latest_ingested_at);
        if built.meta.has_parents {
            self.has_parents = true;
        }
        for &(term, doc_id) in &built.fts_pairs {
            self.fts_bloom.insert_bit_u64(term);
            self.fts_pairs.push((term, doc_id));
        }
        for &(sender_h, doc_id) in &built.sender_pairs {
            self.sender_bloom.insert_u64(sender_h);
            self.sender_pairs.push((sender_h, doc_id));
        }
        for &(parent_h, doc_id) in &built.parent_pairs {
            self.parent_bloom.insert_u64(parent_h);
            self.parent_pairs.push((parent_h, doc_id));
        }
        for stride in built.seq_strides {
            self.seq_pairs.push((stride, built.meta.block_id));
        }
        self.ingested_rows.extend_from_slice(&built.ingested_rows);
        let stream_idx = built.meta.stream_idx;
        for (key, count, entry) in built.overlays {
            self.overlays
                .entry((stream_idx, key))
                .and_modify(|(prev_count, prev_entry)| {
                    *prev_count = prev_count.saturating_add(count);
                    if entry.latest_seq >= prev_entry.latest_seq {
                        *prev_entry = entry;
                    }
                })
                .or_insert((count, entry));
        }
        self.key_filters.push(built.key_bloom);
        self.blocks.push(built.meta);
    }

    fn build_ingested_bloom(&self) -> (Option<Bloom4096>, bool, bool) {
        if self.ingested_rows.is_empty() {
            return (None, false, false);
        }
        let mut fine_count = 0usize;
        let mut coarse_count = 0usize;
        let mut prev_fine: Option<i64> = None;
        let mut prev_coarse: Option<i64> = None;
        for &(ts_ms, _) in &self.ingested_rows {
            let f = ts_ms >> INGESTED_SHIFT_FINE;
            if prev_fine != Some(f) {
                prev_fine = Some(f);
                fine_count += 1;
            }
            let c = ts_ms >> INGESTED_SHIFT_COARSE;
            if prev_coarse != Some(c) {
                prev_coarse = Some(c);
                coarse_count += 1;
            }
            if fine_count > INGESTED_BLOOM_MAX_BUCKETS && coarse_count > INGESTED_BLOOM_MAX_BUCKETS
            {
                return (None, false, false);
            }
        }
        let mut bloom = Bloom4096::default();
        let has_fine = fine_count <= INGESTED_BLOOM_MAX_BUCKETS;
        let has_coarse = coarse_count <= INGESTED_BLOOM_MAX_BUCKETS;
        if has_fine {
            let mut prev: Option<i64> = None;
            for &(ts_ms, _) in &self.ingested_rows {
                let f = ts_ms >> INGESTED_SHIFT_FINE;
                if prev != Some(f) {
                    prev = Some(f);
                    bloom.insert_bit_u64(ingested_fine_hash(Timestamp::from_millis(ts_ms)));
                }
            }
        }
        if has_coarse {
            let mut prev: Option<i64> = None;
            for &(ts_ms, _) in &self.ingested_rows {
                let c = ts_ms >> INGESTED_SHIFT_COARSE;
                if prev != Some(c) {
                    prev = Some(c);
                    bloom.insert_bit_u64(ingested_coarse_hash(Timestamp::from_millis(ts_ms)));
                }
            }
        }
        (Some(bloom), has_fine, has_coarse)
    }
}

pub fn write_segment(
    path: &Path,
    mut events: Vec<StoredEvent>,
    opts: &SegmentWriteOptions<'_>,
) -> Result<SegmentSummary, SegmentError> {
    if events.is_empty() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot write empty segment",
        });
    }
    events.sort_by(|a, b| {
        a.event
            .source
            .cmp(&b.event.source)
            .then_with(|| a.event.stream.cmp(&b.event.stream))
            .then_with(|| a.event.at.cmp(&b.event.at))
            .then_with(|| a.sequence.cmp(&b.sequence))
    });
    write_segment_presorted(path, &events, opts)
}

pub(crate) fn write_segment_from_unsorted_ref(
    path: &Path,
    events: &[StoredEvent],
    opts: &SegmentWriteOptions<'_>,
) -> Result<SegmentSummary, SegmentError> {
    if events.is_empty() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot write empty segment",
        });
    }
    let mut order: Vec<u32> = (0..u32::try_from(events.len()).unwrap_or(u32::MAX)).collect();
    order.sort_by(|&ai, &bi| {
        let a = &events[ai as usize];
        let b = &events[bi as usize];
        a.event
            .source
            .cmp(&b.event.source)
            .then_with(|| a.event.stream.cmp(&b.event.stream))
            .then_with(|| a.event.at.cmp(&b.event.at))
            .then_with(|| a.sequence.cmp(&b.sequence))
    });
    let sorted: Vec<StoredEvent> = order
        .into_iter()
        .map(|idx| events[idx as usize].clone())
        .collect();
    write_segment_presorted(path, &sorted, opts)
}

pub(crate) fn write_segment_presorted(
    path: &Path,
    events: &[StoredEvent],
    opts: &SegmentWriteOptions<'_>,
) -> Result<SegmentSummary, SegmentError> {
    if events.is_empty() {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "cannot write empty segment",
        });
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let block_cap = opts.block_events.clamp(1, u16::MAX as usize);
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);
    acc.dicts.pre_intern_events(events, path)?;

    let mut work: Vec<BlockWorkItem<'_>> = Vec::new();
    let mut start = 0usize;
    while start < events.len() {
        let sid = StreamId::of(&events[start].event);
        let stream_idx = acc.dicts.intern_stream(sid.clone());
        let mut stream_end = start + 1;
        while stream_end < events.len() && sid.holds(&events[stream_end].event) {
            stream_end += 1;
        }
        let mut chunk_start = start;
        while chunk_start < stream_end {
            let chunk_end = (chunk_start + block_cap).min(stream_end);
            if work.len() >= max_blocks {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "block id exceeds doc_id capacity",
                });
            }
            let block_id = u32::try_from(work.len()).unwrap_or(u32::MAX);
            work.push(BlockWorkItem {
                block_id,
                stream_idx,
                events: &events[chunk_start..chunk_end],
            });
            chunk_start = chunk_end;
        }
        start = stream_end;
    }

    let snap = acc.dicts.snapshot();
    let tmp_path = temp_path_for(path);
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();

    for wave in work.chunks(PARALLEL_BLOCK_WAVE) {
        let built_wave = build_block_wave(path, wave, row_bits, &snap, opts)?;
        for built in built_wave {
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, &mut bounds);
        }
    }

    let summary = finish_segment_file(out, &mut acc, &bounds, opts)?;
    fs::rename(&tmp_path, path)?;
    tmp_guard.disarm();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    Ok(summary)
}

fn pop_next_stream_group(
    heap: &mut BinaryHeap<std::cmp::Reverse<(StreamId, usize, usize)>>,
    inputs: &[Arc<SegmentReader>],
) -> Option<(StreamId, Vec<usize>)> {
    let std::cmp::Reverse((cur_stream, _, _)) = heap.peek().cloned()?;
    let mut sources = Vec::new();
    while let Some(std::cmp::Reverse((sid, r_idx, s_pos))) = heap.peek().cloned() {
        if sid != cur_stream {
            break;
        }
        let _ = heap.pop();
        sources.push(r_idx);
        if let Some(next_sid) = inputs[r_idx].streams().get(s_pos + 1) {
            heap.push(std::cmp::Reverse((next_sid.clone(), r_idx, s_pos + 1)));
        }
    }
    Some((cur_stream, sources))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn compact_segments_streaming(
    path: &Path,
    inputs: &[Arc<SegmentReader>],
    opts: &SegmentWriteOptions<'_>,
    dedup_fold: impl Fn(Vec<StoredEvent>) -> Vec<StoredEvent>,
) -> Result<Option<SegmentSummary>, SegmentError> {
    if inputs.is_empty() {
        return Ok(None);
    }
    let mut heap: BinaryHeap<std::cmp::Reverse<(StreamId, usize, usize)>> = BinaryHeap::new();
    for (idx, reader) in inputs.iter().enumerate() {
        if let Some(first) = reader.streams().first() {
            heap.push(std::cmp::Reverse((first.clone(), idx, 0)));
        }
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
    let row_bits = compute_row_bits(block_cap);
    let max_blocks = 1usize << (32 - usize::from(row_bits));
    let mut acc = SegmentIndexAcc::new(row_bits);
    let tmp_path = temp_path_for(path);
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());
    let mut out = HashedWriter::create(&tmp_path)?;
    out.write_all(SEGMENT_MAGIC)?;
    let mut bounds = empty_bounds();
    let mut raw_buf = Vec::new();
    let mut stream_events = Vec::new();
    let mut snap = acc.dicts.snapshot();
    let mut snap_kinds = 0usize;
    let mut snap_nodes = 0usize;

    while let Some((cur_stream, sources)) = pop_next_stream_group(&mut heap, inputs) {
        stream_events.clear();
        let mut any_dedups = false;
        for r_idx in sources {
            let reader = &inputs[r_idx];
            reader.for_each_stream_block(&cur_stream, |meta| {
                if meta.has_dedups {
                    any_dedups = true;
                }
                reader.read_block_into(meta, &mut raw_buf, &mut stream_events)?;
                Ok::<bool, SegmentError>(true)
            })?;
        }
        if stream_events.is_empty() {
            continue;
        }
        let mut merged = if any_dedups {
            dedup_fold(std::mem::take(&mut stream_events))
        } else {
            std::mem::take(&mut stream_events)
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
        acc.dicts.pre_intern_events(&merged, path)?;
        if acc.dicts.kinds.len() != snap_kinds || acc.dicts.nodes.len() != snap_nodes {
            snap = acc.dicts.snapshot();
            snap_kinds = acc.dicts.kinds.len();
            snap_nodes = acc.dicts.nodes.len();
        }
        for chunk in merged.chunks(block_cap) {
            if acc.blocks.len() >= max_blocks {
                return Err(SegmentError::Corrupt {
                    path: path.to_path_buf(),
                    reason: "block id exceeds doc_id capacity",
                });
            }
            let block_id = u32::try_from(acc.blocks.len()).unwrap_or(u32::MAX);
            let built = build_single_block(
                &BlockWorkItem {
                    block_id,
                    stream_idx,
                    events: chunk,
                },
                row_bits,
                &snap,
                opts,
            );
            let file_offset = out.cursor;
            out.write_all(&built.bytes)?;
            acc.record_built(built, file_offset, &mut bounds);
        }
        stream_events = merged;
    }

    if acc.blocks.is_empty() {
        drop(out);
        return Ok(None);
    }
    let summary = finish_segment_file(out, &mut acc, &bounds, opts)?;
    fs::rename(&tmp_path, path)?;
    tmp_guard.disarm();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    Ok(Some(summary))
}

fn empty_bounds() -> SegmentBounds {
    SegmentBounds {
        event_count: 0,
        min_seq: Sequence::new(NonZeroU64::MAX),
        max_seq: Sequence::FIRST,
        earliest_at: Timestamp::from_millis(i64::MAX),
        latest_at: Timestamp::from_millis(i64::MIN),
        earliest_ingested: Timestamp::from_millis(i64::MAX),
        latest_ingested: Timestamp::from_millis(i64::MIN),
    }
}

fn compute_row_bits(block_cap: usize) -> u8 {
    let bits = (usize::BITS - block_cap.saturating_sub(1).leading_zeros()).clamp(1, 16);
    u8::try_from(bits).unwrap_or(16)
}

fn build_block_wave(
    path: &Path,
    wave: &[BlockWorkItem<'_>],
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &SegmentWriteOptions<'_>,
) -> Result<Vec<BuiltBlock>, SegmentError> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(1);
    if wave.len() < 4 || workers <= 1 {
        return Ok(wave
            .iter()
            .map(|item| build_single_block(item, row_bits, snap, opts))
            .collect());
    }
    let chunk_size = wave.len().div_ceil(workers);
    let mut parts: Vec<Vec<BuiltBlock>> = Vec::with_capacity(workers);
    let mut panicked = false;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for slice in wave.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                slice
                    .iter()
                    .map(|item| build_single_block(item, row_bits, snap, opts))
                    .collect::<Vec<_>>()
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(part) => parts.push(part),
                Err(_) => panicked = true,
            }
        }
    });
    if panicked {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "segment block worker panicked",
        });
    }
    let mut out = Vec::with_capacity(wave.len());
    for part in parts {
        out.extend(part);
    }
    Ok(out)
}

fn build_single_block(
    item: &BlockWorkItem<'_>,
    row_bits: u8,
    snap: &DictSnapshot,
    opts: &SegmentWriteOptions<'_>,
) -> BuiltBlock {
    let events = item.events;
    let mut min_seq = events[0].sequence;
    let mut max_seq = events[0].sequence;
    let mut earliest_at = events[0].event.at;
    let mut latest_at = events[0].event.at;
    let mut earliest_ingested = events[0].event.ingested_at;
    let mut latest_ingested = events[0].event.ingested_at;
    let mut seq_sorted = true;
    let mut prev_seq_check = events[0].sequence;

    for stored in events {
        min_seq = min_seq.min(stored.sequence);
        max_seq = max_seq.max(stored.sequence);
        if stored.sequence < prev_seq_check {
            seq_sorted = false;
        }
        prev_seq_check = stored.sequence;
        earliest_at = earliest_at.min(stored.event.at);
        latest_at = latest_at.max(stored.event.at);
        earliest_ingested = earliest_ingested.min(stored.event.ingested_at);
        latest_ingested = latest_ingested.max(stored.event.ingested_at);
    }

    let encoded = encode_block_rows(
        item.block_id,
        row_bits,
        events,
        min_seq,
        earliest_at,
        earliest_ingested,
        snap,
        opts,
    );
    let bytes = frame_block_columns(&encoded.cols, opts);
    let meta = BlockMeta {
        block_id: item.block_id,
        stream_idx: item.stream_idx,
        file_offset: 0,
        block_len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        event_count: u32::try_from(events.len()).unwrap_or(u32::MAX),
        min_seq,
        max_seq,
        earliest_at,
        latest_at,
        earliest_ingested_at: earliest_ingested,
        latest_ingested_at: latest_ingested,
        kind_mask: encoded.cols.kind_mask,
        has_parents: encoded.cols.col_flags & RAW_FLAG_HAS_PARENTS != 0,
        seq_sorted,
        has_dedups: encoded.cols.col_flags & RAW_FLAG_HAS_DEDUPS != 0,
    };
    BuiltBlock {
        meta,
        key_bloom: encoded.cols.key_bloom,
        bytes,
        fts_pairs: encoded.fts_pairs,
        sender_pairs: encoded.sender_pairs,
        parent_pairs: encoded.parent_pairs,
        seq_strides: encoded.seq_strides,
        ingested_rows: encoded.ingested_rows,
        overlays: encoded.overlays,
    }
}

struct EncodedBlockData {
    cols: RawBlockColumns,
    fts_pairs: Vec<(u64, u32)>,
    sender_pairs: Vec<(u64, u32)>,
    parent_pairs: Vec<(u64, u32)>,
    seq_strides: Vec<u64>,
    ingested_rows: Vec<(i64, u32)>,
    overlays: Vec<(String, u32, OverlayEntry)>,
}

fn init_block_uniformity(
    events: &[StoredEvent],
    snap: &DictSnapshot,
    cols: &mut RawBlockColumns,
) -> (bool, bool) {
    let first_kind = snap
        .kind_ids
        .get(&events[0].event.kind)
        .copied()
        .unwrap_or(0);
    let first_version = events[0].event.version;
    let mut uniform_kind = true;
    let first_origin_node = events[0].event.origin.map(|o| o.node);
    let mut uniform_origin_node = first_origin_node.is_some();

    for stored in events {
        let kid = snap.kind_ids.get(&stored.event.kind).copied().unwrap_or(0);
        if kid != first_kind || stored.event.version != first_version {
            uniform_kind = false;
        }
        if stored.event.origin.map(|o| o.node) != first_origin_node {
            uniform_origin_node = false;
        }
    }
    if uniform_kind {
        cols.col_flags |= RAW_FLAG_KIND_CONSTANT;
        cols.kinds.extend_from_slice(&first_kind.to_be_bytes());
        cols.kinds.extend_from_slice(&first_version.to_be_bytes());
        cols.kind_mask = 1u64 << (first_kind % 64);
    }
    if uniform_origin_node && let Some(node) = first_origin_node {
        cols.col_flags |= RAW_FLAG_ORIGINS_DELTA;
        let nid = snap.node_ids.get(&node).copied().unwrap_or(0);
        cols.origins.extend_from_slice(&nid.to_be_bytes());
    }
    (uniform_kind, uniform_origin_node)
}

#[allow(clippy::too_many_arguments)]
fn encode_block_rows(
    block_id: u32,
    row_bits: u8,
    events: &[StoredEvent],
    min_seq: Sequence,
    earliest_at: Timestamp,
    earliest_ingested: Timestamp,
    snap: &DictSnapshot,
    opts: &SegmentWriteOptions<'_>,
) -> EncodedBlockData {
    let mut cols = RawBlockColumns::default();
    let mut parent_items: Vec<(u16, u16, u64)> = Vec::new();
    let mut dedup_items: Vec<(u16, [u8; 16])> = Vec::new();
    let mut fts_pairs: Vec<(u64, u32)> = Vec::new();
    let mut sender_pairs: Vec<(u64, u32)> = Vec::new();
    let mut parent_pairs: Vec<(u64, u32)> = Vec::new();
    let mut seq_strides: Vec<u64> = Vec::new();
    let mut ingested_rows: Vec<(i64, u32)> = Vec::with_capacity(events.len());
    let mut key_counts: HashMap<&str, (u32, OverlayEntry), FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut row_trigrams: Vec<u64> = Vec::new();
    let mut extracted = Extracted::default();

    let (uniform_kind, uniform_origin_node) = init_block_uniformity(events, snap, &mut cols);
    let mut prev_origin_seq = 0u64;
    let (mut prev_seq, mut prev_at, mut prev_ingested) = (
        min_seq.get(),
        earliest_at.as_millis(),
        earliest_ingested.as_millis(),
    );

    for (row, stored) in events.iter().enumerate() {
        let row_u16 = u16::try_from(row).unwrap_or(u16::MAX);
        let doc_id = (block_id << row_bits) | u32::from(row_u16);
        let event = &stored.event;

        encode_uvarint(
            zigzag_encode(stored.sequence.get().wrapping_sub(prev_seq).cast_signed()),
            &mut cols.seq,
        );
        prev_seq = stored.sequence.get();
        seq_strides.push(stored.sequence.get() / SEQUENCE_STRIDE);

        if !uniform_kind {
            let kind_id = snap.kind_ids.get(&event.kind).copied().unwrap_or(0);
            cols.kind_mask |= 1u64 << (kind_id % 64);
            cols.kinds.extend_from_slice(&kind_id.to_be_bytes());
            cols.kinds.extend_from_slice(&event.version.to_be_bytes());
        }

        encode_uvarint(
            zigzag_encode(event.at.as_millis().wrapping_sub(prev_at)),
            &mut cols.times,
        );
        prev_at = event.at.as_millis();
        encode_uvarint(
            zigzag_encode(event.ingested_at.as_millis().wrapping_sub(prev_ingested)),
            &mut cols.ingested,
        );
        prev_ingested = event.ingested_at.as_millis();
        ingested_rows.push((event.ingested_at.as_millis(), doc_id));

        record_row_key_fast(stored, &mut cols.key_bloom, &mut cols.keys, &mut key_counts);
        record_row_provenance_fast(
            row_u16,
            doc_id,
            event,
            snap,
            uniform_origin_node,
            &mut prev_origin_seq,
            &mut cols.origins,
            &mut parent_items,
            &mut parent_pairs,
            &mut dedup_items,
        );
        record_row_payload_fast(
            doc_id,
            event,
            opts,
            &mut extracted,
            &mut row_trigrams,
            &mut fts_pairs,
            &mut sender_pairs,
            &mut cols.cuts,
            &mut cols.text,
            &mut cols.rest,
        );
    }

    seq_strides.sort_unstable();
    seq_strides.dedup();
    let overlays: Vec<(String, u32, OverlayEntry)> = key_counts
        .into_iter()
        .map(|(k, (count, entry))| (k.to_owned(), count, entry))
        .collect();
    if !parent_items.is_empty() {
        cols.col_flags |= RAW_FLAG_HAS_PARENTS;
    }
    if !dedup_items.is_empty() {
        cols.col_flags |= RAW_FLAG_HAS_DEDUPS;
    }
    cols.parents = encode_sparse_parents(&parent_items);
    cols.dedups = encode_sparse_dedups(&dedup_items);

    EncodedBlockData {
        cols,
        fts_pairs,
        sender_pairs,
        parent_pairs,
        seq_strides,
        ingested_rows,
        overlays,
    }
}

fn record_row_key_fast<'a>(
    stored: &'a StoredEvent,
    key_bloom: &mut Bloom4096,
    col_keys: &mut Vec<u8>,
    key_counts: &mut HashMap<&'a str, (u32, OverlayEntry), FastBuildHasher>,
) {
    let Some(key) = &stored.event.key else {
        encode_uvarint(0, col_keys);
        return;
    };
    let kstr = key.as_ref();
    let kbytes = kstr.as_bytes();
    key_bloom.insert_bytes(kbytes);
    encode_uvarint(kbytes.len() as u64, col_keys);
    col_keys.extend_from_slice(kbytes);
    let deleted = stored.event.kind.as_ref().ends_with("deleted");
    key_counts
        .entry(kstr)
        .and_modify(|(count, entry)| {
            *count = count.saturating_add(1);
            if stored.sequence >= entry.latest_seq {
                entry.latest_seq = stored.sequence;
                entry.latest_at = stored.event.at;
                entry.deleted = deleted;
            }
        })
        .or_insert((
            1,
            OverlayEntry {
                latest_seq: stored.sequence,
                latest_at: stored.event.at,
                deleted,
            },
        ));
}

#[allow(clippy::too_many_arguments)]
fn record_row_provenance_fast(
    row: u16,
    doc_id: u32,
    event: &Event,
    snap: &DictSnapshot,
    uniform_origin_node: bool,
    prev_origin_seq: &mut u64,
    col_origins: &mut Vec<u8>,
    parent_items: &mut Vec<(u16, u16, u64)>,
    parent_pairs: &mut Vec<(u64, u32)>,
    dedup_items: &mut Vec<(u16, [u8; 16])>,
) {
    if uniform_origin_node {
        if let Some(origin) = event.origin {
            let seq = origin.sequence.get();
            encode_uvarint(
                zigzag_encode(seq.wrapping_sub(*prev_origin_seq).cast_signed()),
                col_origins,
            );
            *prev_origin_seq = seq;
        }
    } else if let Some(origin) = event.origin {
        col_origins.push(1);
        let nid = snap.node_ids.get(&origin.node).copied().unwrap_or(0);
        col_origins.extend_from_slice(&nid.to_be_bytes());
        encode_uvarint(origin.sequence.get(), col_origins);
    } else {
        col_origins.push(0);
    }
    if let Some(parent) = event.parent {
        let nid = snap.node_ids.get(&parent.node).copied().unwrap_or(0);
        parent_items.push((row, nid, parent.sequence.get()));
        parent_pairs.push((hash_origin(parent), doc_id));
    }
    if let Some(dedup) = event.dedup_key {
        dedup_items.push((row, *dedup.as_bytes()));
    }
}

#[allow(clippy::too_many_arguments)]
fn record_row_payload_fast(
    doc_id: u32,
    event: &Event,
    opts: &SegmentWriteOptions<'_>,
    extracted: &mut Extracted,
    row_trigrams: &mut Vec<u64>,
    fts_pairs: &mut Vec<(u64, u32)>,
    sender_pairs: &mut Vec<(u64, u32)>,
    col_cuts: &mut Vec<u8>,
    col_text: &mut Vec<u8>,
    col_rest: &mut Vec<u8>,
) {
    let payload = event.payload.as_ref();
    extracted.clear();
    let mut matched_shape = false;
    for shape in opts.shapes {
        if shape.kind().matches(&event.kind, event.version) {
            shape.extract(payload, extracted);
            matched_shape = true;
            break;
        }
    }
    if opts.index.sender_enabled
        && let Some(sender) = extracted.sender
    {
        sender_pairs.push((hash_i64_u64(sender), doc_id));
    }
    normalize_spans_in_place(payload, &mut extracted.text_spans, matched_shape);
    encode_uvarint(payload.len() as u64, col_cuts);
    encode_uvarint(extracted.text_spans.len() as u64, col_cuts);
    let mut prev_pos = 0usize;
    row_trigrams.clear();
    for span in &extracted.text_spans {
        col_rest.extend_from_slice(&payload[prev_pos..span.start]);
        let text_slice = &payload[span.start..span.end];
        col_text.extend_from_slice(text_slice);
        if opts.index.fts_enabled
            && let Ok(text_str) = std::str::from_utf8(text_slice)
        {
            index_trigrams_into(text_str, row_trigrams);
        }
        encode_uvarint((span.start - prev_pos) as u64, col_cuts);
        encode_uvarint((span.end - span.start) as u64, col_cuts);
        prev_pos = span.end;
    }
    col_rest.extend_from_slice(&payload[prev_pos..]);
    if !row_trigrams.is_empty() {
        row_trigrams.sort_unstable();
        row_trigrams.dedup();
        for &term in row_trigrams.iter() {
            fts_pairs.push((term, doc_id));
        }
    }
}

fn normalize_spans_in_place(payload: &[u8], spans: &mut Vec<Range<usize>>, matched_shape: bool) {
    if !matched_shape {
        spans.clear();
        if !payload.is_empty() && std::str::from_utf8(payload).is_ok() {
            spans.push(0..payload.len());
        }
        return;
    }
    if spans.len() == 1 {
        let r = &spans[0];
        if r.start < r.end
            && r.end <= payload.len()
            && std::str::from_utf8(&payload[r.start..r.end]).is_ok()
        {
            return;
        }
        spans.clear();
        return;
    }
    spans.retain(|r| {
        r.start < r.end
            && r.end <= payload.len()
            && std::str::from_utf8(&payload[r.start..r.end]).is_ok()
    });
    spans.sort_unstable_by_key(|r| (r.start, r.end));
    let mut cursor = 0usize;
    let mut write = 0usize;
    for read in 0..spans.len() {
        if spans[read].start >= cursor {
            cursor = spans[read].end;
            spans[write] = spans[read].clone();
            write += 1;
        }
    }
    spans.truncate(write);
}

fn frame_block_columns(cols: &RawBlockColumns, opts: &SegmentWriteOptions<'_>) -> Vec<u8> {
    let raw_columns: [&[u8]; COLUMN_COUNT] = [
        &cols.seq,
        &cols.kinds,
        &cols.times,
        &cols.ingested,
        &cols.keys,
        &cols.origins,
        &cols.parents,
        &cols.dedups,
        &cols.cuts,
        &cols.text,
        &cols.rest,
    ];
    let mut body = Vec::new();
    let mut descriptors = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: 0,
        crc32c: 0,
    }; COLUMN_COUNT];

    let kind_constant = cols.col_flags & RAW_FLAG_KIND_CONSTANT != 0;
    let origins_delta = cols.col_flags & RAW_FLAG_ORIGINS_DELTA != 0;
    for (idx, &raw) in raw_columns.iter().enumerate() {
        let is_text = idx == ColumnKind::Text as usize;
        let skip_compress = (idx == ColumnKind::Kinds as usize && kind_constant) || raw.is_empty();
        let (codec_id, packed_owned) = if skip_compress {
            (RAW_CODEC, None)
        } else {
            pack_column(raw, is_text, opts)
        };
        let packed: &[u8] = packed_owned.as_deref().unwrap_or(raw);
        let mut flags = if raw.is_empty() { FLAG_SPARSE_EMPTY } else { 0 };
        if idx == ColumnKind::Kinds as usize && kind_constant {
            flags |= FLAG_CONSTANT_KIND;
        }
        if idx == ColumnKind::Origins as usize && origins_delta {
            flags |= FLAG_DELTA_ORIGINS;
        }
        descriptors[idx] = ColumnDesc {
            rel_offset: u32::try_from(body.len()).unwrap_or(u32::MAX),
            packed_len: u32::try_from(packed.len()).unwrap_or(u32::MAX),
            raw_len: u32::try_from(raw.len()).unwrap_or(u32::MAX),
            codec: codec_id,
            flags,
            crc32c: crc32c::crc32c(packed),
        };
        body.extend_from_slice(packed);
    }

    let mut bytes = Vec::with_capacity(BLOCK_HEADER_BYTES + body.len());
    for desc in descriptors {
        bytes.extend_from_slice(&desc.rel_offset.to_be_bytes());
        bytes.extend_from_slice(&desc.packed_len.to_be_bytes());
        bytes.extend_from_slice(&desc.raw_len.to_be_bytes());
        bytes.extend_from_slice(&desc.codec.0.to_be_bytes());
        bytes.extend_from_slice(&desc.flags.to_be_bytes());
        bytes.extend_from_slice(&desc.crc32c.to_be_bytes());
    }
    bytes.extend_from_slice(&body);
    bytes
}

fn pack_column(
    raw: &[u8],
    is_text: bool,
    opts: &SegmentWriteOptions<'_>,
) -> (CodecId, Option<Vec<u8>>) {
    let mut best_id = RAW_CODEC;
    let mut best: Option<Vec<u8>> = None;
    let mut best_len = raw.len();

    if is_text
        && let Some(name) = opts.text_codec
        && let Some(codec) = opts.codecs.named(name)
        && let Ok(packed) = codec.encode(raw)
        && packed.len() < best_len
    {
        best_id = codec.id();
        best_len = packed.len();
        best = Some(packed);
    }
    let skip_extra_zstd = is_text && opts.text_codec.is_some() && best_id != RAW_CODEC;
    if !skip_extra_zstd
        && raw.len() >= ZSTD_MIN_BYTES
        && let Some(packed) = zstd_compress_tl(raw, opts.zstd_level)
        && packed.len() < best_len
    {
        best_id = ZSTD_CODEC;
        best = Some(packed);
    }
    (best_id, best)
}

struct WrittenIndexes {
    overlays: SectionRef,
    fts: SectionRef,
    senders: SectionRef,
    parents: SectionRef,
    seq_map: SectionRef,
    ingested_index: SectionRef,
    key_filter_refs: Vec<SectionRef>,
}

fn write_segment_indexes(
    out: &mut HashedWriter,
    acc: &mut SegmentIndexAcc,
    opts: &SegmentWriteOptions<'_>,
) -> Result<WrittenIndexes, SegmentError> {
    let filtered_overlays: BTreeMap<(u32, String), OverlayEntry> = acc
        .overlays
        .iter()
        .filter(|(_, (count, entry))| *count > 1 || entry.deleted)
        .map(|(k, (_, entry))| (k.clone(), *entry))
        .collect();
    let overlays_raw = encode_overlays(&filtered_overlays);
    let overlays_bytes = if overlays_raw.is_empty() {
        Vec::new()
    } else {
        compress_section(&overlays_raw, opts.zstd_level)
    };
    let overlays = out.write_section(&overlays_bytes)?;

    let fts_bytes = if opts.index.fts_enabled {
        build_adaptive_postings(&mut acc.fts_pairs, acc.row_bits, true, opts.zstd_level)
    } else {
        Vec::new()
    };
    let fts = out.write_section(&fts_bytes)?;

    let sender_bytes = if opts.index.sender_enabled {
        build_adaptive_postings(&mut acc.sender_pairs, acc.row_bits, false, opts.zstd_level)
    } else {
        Vec::new()
    };
    let senders = out.write_section(&sender_bytes)?;

    let parent_bytes = if acc.has_parents {
        build_adaptive_postings(&mut acc.parent_pairs, acc.row_bits, false, opts.zstd_level)
    } else {
        Vec::new()
    };
    let parents = out.write_section(&parent_bytes)?;

    let seq_bytes = build_block_postings(&mut acc.seq_pairs, opts.zstd_level);
    let seq_map = out.write_section(&seq_bytes)?;

    acc.ingested_rows.sort_unstable();
    let ingested_bytes = encode_ingested_index(&acc.ingested_rows, opts.zstd_level);
    let ingested_index = out.write_section(&ingested_bytes)?;

    let mut key_filter_refs = Vec::with_capacity(acc.blocks.len().div_ceil(PAGE_BLOCKS));
    for kf_chunk in acc.key_filters.chunks(PAGE_BLOCKS) {
        let mut raw_kf = Vec::with_capacity(kf_chunk.len() * Bloom4096::BYTE_LEN);
        for bloom in kf_chunk {
            bloom.encode_into(&mut raw_kf);
        }
        key_filter_refs.push(out.write_section(&raw_kf)?);
    }

    Ok(WrittenIndexes {
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
        key_filter_refs,
    })
}

fn finish_segment_file(
    mut out: HashedWriter,
    acc: &mut SegmentIndexAcc,
    bounds: &SegmentBounds,
    opts: &SegmentWriteOptions<'_>,
) -> Result<SegmentSummary, SegmentError> {
    let indexes = write_segment_indexes(&mut out, acc, opts)?;
    let tail_start = out.cursor;
    let mut pages = Vec::with_capacity(indexes.key_filter_refs.len());
    for (page_idx, page_slice) in acc.blocks.chunks(PAGE_BLOCKS).enumerate() {
        let section = out.write_section(&encode_block_page(page_slice))?;
        if let (Some(first), Some(last)) = (page_slice.first(), page_slice.last()) {
            pages.push(IndexPageRef {
                first_stream: first.stream_idx,
                last_stream: last.stream_idx,
                first_block: first.block_id,
                last_block: last.block_id,
                section,
                key_filters: indexes.key_filter_refs[page_idx],
            });
        }
    }
    let dicts_ref = out.write_section(&encode_dicts(&acc.dicts))?;

    let (ingested_bloom, has_ingested_fine, has_ingested_coarse) = acc.build_ingested_bloom();
    let filter = SegmentFilter {
        has_parents: acc.has_parents,
        has_fts: indexes.fts.len > 0,
        has_senders: indexes.senders.len > 0,
        has_ingested_fine,
        has_ingested_coarse,
        fts_bloom: acc.fts_bloom,
        sender_bloom: acc.sender_bloom,
        parent_bloom: acc.parent_bloom,
        ingested_bloom,
    };
    let filter_blob = filter.encode();

    let dir = Directory {
        event_count: bounds.event_count,
        block_count: u32::try_from(acc.blocks.len()).unwrap_or(u32::MAX),
        row_bits: acc.row_bits,
        min_seq: bounds.min_seq,
        max_seq: bounds.max_seq,
        earliest_at: bounds.earliest_at,
        latest_at: bounds.latest_at,
        earliest_ingested_at: bounds.earliest_ingested,
        latest_ingested_at: bounds.latest_ingested,
        filter,
        pages,
        dicts: dicts_ref,
        overlays: indexes.overlays,
        fts: indexes.fts,
        senders: indexes.senders,
        parents: indexes.parents,
        seq_map: indexes.seq_map,
        ingested_index: indexes.ingested_index,
    };
    let dir_ref = out.write_section(&encode_directory(&dir))?;
    let tail_len = u32::try_from(out.cursor.saturating_sub(tail_start) + TRAILER_BYTES as u64)
        .unwrap_or(u32::MAX);

    let mut trailer = [0u8; TRAILER_BYTES];
    trailer[0..8].copy_from_slice(&dir_ref.offset.to_be_bytes());
    trailer[8..12].copy_from_slice(&dir_ref.len.to_be_bytes());
    trailer[12..16].copy_from_slice(&dir_ref.crc32c.to_be_bytes());
    trailer[16..20].copy_from_slice(&tail_len.to_be_bytes());
    let mut flags = 0u32;
    if opts.index.fts_enabled {
        flags |= 1 << 0;
    }
    if opts.index.sender_enabled {
        flags |= 1 << 1;
    }
    trailer[20..24].copy_from_slice(&flags.to_be_bytes());
    trailer[24..32].copy_from_slice(SEGMENT_MAGIC);
    out.write_all(&trailer)?;
    let (size_bytes, sha256) = out.finish(opts.sync_file)?;

    Ok(SegmentSummary {
        event_count: bounds.event_count,
        block_count: dir.block_count,
        min_seq: bounds.min_seq,
        max_seq: bounds.max_seq,
        earliest_at: bounds.earliest_at,
        latest_at: bounds.latest_at,
        earliest_ingested_at: bounds.earliest_ingested,
        latest_ingested_at: bounds.latest_ingested,
        size_bytes,
        sha256,
        filter,
        filter_blob,
    })
}

fn build_adaptive_postings(
    pairs: &mut Vec<(u64, u32)>,
    row_bits: u8,
    adaptive: bool,
    zstd_level: i32,
) -> Vec<u8> {
    if pairs.is_empty() {
        return Vec::new();
    }
    pairs.sort_unstable();
    pairs.dedup();
    let mut grouped_ids: Vec<u32> = Vec::with_capacity(pairs.len());
    let mut spans: Vec<(u64, bool, usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < pairs.len() {
        let key = pairs[idx].0;
        let mut end = idx + 1;
        while end < pairs.len() && pairs[end].0 == key {
            end += 1;
        }
        let count = end - idx;
        let start_out = grouped_ids.len();
        let is_row_level = !adaptive || count <= FTS_ROW_LEVEL_MAX;
        if is_row_level {
            for &(_, doc_id) in &pairs[idx..end] {
                grouped_ids.push(doc_id);
            }
        } else {
            let mut prev_bid = u32::MAX;
            for &(_, doc_id) in &pairs[idx..end] {
                let bid = doc_id >> row_bits;
                if bid != prev_bid {
                    grouped_ids.push(bid);
                    prev_bid = bid;
                }
            }
        }
        spans.push((key, is_row_level, start_out, grouped_ids.len()));
        idx = end;
    }
    let entries: Vec<PostingEntry<'_>> = spans
        .iter()
        .map(|&(key, is_row_level, s, e)| PostingEntry {
            key,
            is_row_level,
            ids: &grouped_ids[s..e],
        })
        .collect();
    encode_blocked_postings(&entries, zstd_level)
}

fn build_block_postings(pairs: &mut Vec<(u64, u32)>, zstd_level: i32) -> Vec<u8> {
    if pairs.is_empty() {
        return Vec::new();
    }
    pairs.sort_unstable();
    pairs.dedup();
    let mut grouped_ids: Vec<u32> = Vec::with_capacity(pairs.len());
    let mut spans: Vec<(u64, usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < pairs.len() {
        let key = pairs[idx].0;
        let mut end = idx + 1;
        while end < pairs.len() && pairs[end].0 == key {
            end += 1;
        }
        let start_out = grouped_ids.len();
        for &(_, bid) in &pairs[idx..end] {
            grouped_ids.push(bid);
        }
        spans.push((key, start_out, grouped_ids.len()));
        idx = end;
    }
    let entries: Vec<PostingEntry<'_>> = spans
        .iter()
        .map(|&(key, s, e)| PostingEntry {
            key,
            is_row_level: false,
            ids: &grouped_ids[s..e],
        })
        .collect();
    encode_blocked_postings(&entries, zstd_level)
}

impl SegmentReader {
    pub fn open(path: &Path, codecs: Arc<Codecs>) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Self::open_file_with_size(path, file, len, codecs)
    }

    pub fn open_with_size(
        path: &Path,
        size_bytes: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        let file = File::open(path)?;
        Self::open_file_with_size(path, file, size_bytes, codecs)
    }

    fn open_file_with_size(
        path: &Path,
        file: File,
        len: u64,
        codecs: Arc<Codecs>,
    ) -> Result<Self, SegmentError> {
        if len < (SEGMENT_MAGIC.len() + TRAILER_BYTES) as u64 {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "segment file is too short",
            });
        }
        let tail_read = len.min(TAIL_READ_BYTES);
        let tail_start = len - tail_read;
        let mut tail_buf = vec![0u8; tail_read as usize];
        read_exact_at(&file, tail_start, &mut tail_buf)?;
        let trailer = &tail_buf[tail_buf.len() - TRAILER_BYTES..];
        if &trailer[24..32] != SEGMENT_MAGIC {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "bad segment trailer magic",
            });
        }
        let dir_ref = SectionRef {
            offset: u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8])),
            len: u32::from_be_bytes(trailer[8..12].try_into().unwrap_or([0; 4])),
            crc32c: u32::from_be_bytes(trailer[12..16].try_into().unwrap_or([0; 4])),
        };
        let dir_bytes = read_section_from_tail(&file, path, dir_ref, tail_start, &tail_buf)?;
        let dir = decode_directory(&dir_bytes).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed top-level directory",
        })?;
        let dicts_bytes = read_section_from_tail(&file, path, dir.dicts, tail_start, &tail_buf)?;
        let dicts = decode_dicts(&dicts_bytes).ok_or_else(|| SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed segment dictionaries",
        })?;

        let pages_cache: Vec<OnceLock<Box<[BlockMeta]>>> =
            (0..dir.pages.len()).map(|_| OnceLock::new()).collect();
        for (page_idx, page) in dir.pages.iter().enumerate() {
            if let Some(slice) = slice_in_tail(page.section, tail_start, &tail_buf)
                && crc32c::crc32c(slice) == page.section.crc32c
                && let Some(decoded) = decode_block_page(slice)
            {
                let _ = pages_cache[page_idx].set(decoded.into_boxed_slice());
            }
        }
        let max_expected_blocks = dir.pages.len().saturating_mul(PAGE_BLOCKS);
        if (dir.block_count as usize) > max_expected_blocks {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "block_count exceeds directory pages",
            });
        }
        let block_headers: Vec<OnceLock<[ColumnDesc; COLUMN_COUNT]>> = (0..dir.block_count
            as usize)
            .map(|_| OnceLock::new())
            .collect();

        Ok(Self {
            path: path.to_path_buf(),
            file,
            dir,
            dicts,
            codecs,
            pages_cache: pages_cache.into_boxed_slice(),
            block_headers: block_headers.into_boxed_slice(),
            fts_dir: OnceLock::new(),
            senders_dir: OnceLock::new(),
            parents_dir: OnceLock::new(),
            seq_map_dir: OnceLock::new(),
            ingested_dir: OnceLock::new(),
        })
    }

    pub const fn filter_summary(&self) -> SegmentFilter {
        self.dir.filter
    }

    pub const fn event_count(&self) -> u64 {
        self.dir.event_count
    }

    pub const fn block_count(&self) -> u32 {
        self.dir.block_count
    }

    pub const fn min_seq(&self) -> Sequence {
        self.dir.min_seq
    }

    pub const fn max_seq(&self) -> Sequence {
        self.dir.max_seq
    }

    pub const fn row_bits(&self) -> u8 {
        self.dir.row_bits
    }

    #[inline]
    pub const fn split_doc_id(&self, doc_id: u32) -> (u32, usize) {
        let mask = (1u32 << self.dir.row_bits) - 1;
        (doc_id >> self.dir.row_bits, (doc_id & mask) as usize)
    }

    pub fn streams(&self) -> &[StreamId] {
        &self.dicts.streams
    }

    pub fn stream_at(&self, stream_idx: u32) -> Option<&StreamId> {
        self.dicts.streams.get(stream_idx as usize)
    }

    pub fn has_source(&self, source: &InstanceName) -> bool {
        self.dicts
            .streams
            .iter()
            .any(|stream| &stream.source == source)
    }

    pub fn kind_index(&self, kind: &Kind) -> Option<u16> {
        self.dicts
            .kinds
            .iter()
            .position(|k| k == kind)
            .and_then(|idx| u16::try_from(idx).ok())
    }

    pub const fn filter(&self) -> &SegmentFilter {
        &self.dir.filter
    }

    #[inline]
    pub fn stream_index(&self, stream: &StreamId) -> Option<u32> {
        if let Some(map) = &self.dicts.stream_lookup {
            return map.get(stream).copied();
        }
        self.dicts
            .streams
            .binary_search(stream)
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    pub fn all_blocks(&self) -> Result<Vec<BlockMeta>, SegmentError> {
        let mut all = Vec::with_capacity(self.dir.block_count as usize);
        for page_idx in 0..self.dir.pages.len() {
            all.extend_from_slice(self.read_page_cached(page_idx)?);
        }
        Ok(all)
    }

    pub fn blocks_for_stream(&self, stream: &StreamId) -> Result<Vec<BlockMeta>, SegmentError> {
        let mut found = Vec::new();
        self.for_each_stream_block(stream, |meta| {
            found.push(*meta);
            Ok::<bool, SegmentError>(true)
        })?;
        Ok(found)
    }

    pub fn block_meta_by_id(&self, block_id: u32) -> Result<Option<BlockMeta>, SegmentError> {
        let page_idx = (block_id as usize) / PAGE_BLOCKS;
        if page_idx >= self.dir.pages.len() {
            return Ok(None);
        }
        let page = self.read_page_cached(page_idx)?;
        let Some(offset) =
            (block_id as usize).checked_sub(self.dir.pages[page_idx].first_block as usize)
        else {
            return Ok(None);
        };
        Ok(page.get(offset).copied().filter(|m| m.block_id == block_id))
    }

    pub fn for_each_stream_block<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for (page_idx, page) in self.dir.pages.iter().enumerate() {
            if idx < page.first_stream || idx > page.last_stream {
                continue;
            }
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            for meta in &page_blocks[start..] {
                if meta.stream_idx != idx {
                    break;
                }
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block_with_page<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(usize, usize, &BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for (page_idx, page) in self.dir.pages.iter().enumerate() {
            if idx < page.first_stream || idx > page.last_stream {
                continue;
            }
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            for (slot, meta) in page_blocks[start..].iter().enumerate() {
                if meta.stream_idx != idx {
                    break;
                }
                if !visit(page_idx, start + slot, meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_stream_block_rev<E>(
        &self,
        stream: &StreamId,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        let Some(idx) = self.stream_index(stream) else {
            return Ok(());
        };
        for (page_idx, page) in self.dir.pages.iter().enumerate().rev() {
            if idx < page.first_stream || idx > page.last_stream {
                continue;
            }
            let page_blocks = self.read_page_cached(page_idx)?;
            let start = page_blocks.partition_point(|m| m.stream_idx < idx);
            let end = start + page_blocks[start..].partition_point(|m| m.stream_idx == idx);
            for meta in page_blocks[start..end].iter().rev() {
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_all_blocks<E>(
        &self,
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        for page_idx in 0..self.dir.pages.len() {
            let page_blocks = self.read_page_cached(page_idx)?;
            for meta in page_blocks {
                if !visit(meta)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn for_each_block_by_ids<E>(
        &self,
        wanted: &[u32],
        mut visit: impl FnMut(&BlockMeta) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<SegmentError>,
    {
        if wanted.is_empty() {
            return Ok(());
        }
        for (page_idx, page) in self.dir.pages.iter().enumerate() {
            let lo = wanted.partition_point(|&id| id < page.first_block);
            if lo >= wanted.len() || wanted[lo] > page.last_block {
                continue;
            }
            let page_blocks = self.read_page_cached(page_idx)?;
            for &id in &wanted[lo..] {
                if id > page.last_block {
                    break;
                }
                let offset = (id - page.first_block) as usize;
                if let Some(meta) = page_blocks.get(offset)
                    && meta.block_id == id
                    && !visit(meta)?
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn read_key_filter_page(
        &self,
        page_idx: usize,
    ) -> Result<Box<[Bloom4096]>, SegmentError> {
        let Some(page) = self.dir.pages.get(page_idx) else {
            return Ok(Box::default());
        };
        let bytes = read_section(&self.file, &self.path, page.key_filters)?;
        if bytes.len() % Bloom4096::BYTE_LEN != 0 {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed key filter page",
            });
        }
        let mut out = Vec::with_capacity(bytes.len() / Bloom4096::BYTE_LEN);
        for chunk in bytes.chunks_exact(Bloom4096::BYTE_LEN) {
            let bloom = Bloom4096::decode_slice(chunk).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed key bloom",
            })?;
            out.push(bloom);
        }
        Ok(out.into_boxed_slice())
    }

    pub(crate) fn posting_dir(
        &self,
        kind: PostingSectionKind,
    ) -> Result<Option<&PostingDir>, SegmentError> {
        let (section, cell) = match kind {
            PostingSectionKind::Fts => (self.dir.fts, &self.fts_dir),
            PostingSectionKind::Senders => (self.dir.senders, &self.senders_dir),
            PostingSectionKind::Parents => (self.dir.parents, &self.parents_dir),
            PostingSectionKind::SeqMap => (self.dir.seq_map, &self.seq_map_dir),
        };
        if section.len == 0 {
            return Ok(None);
        }
        if let Some(dir) = cell.get() {
            return Ok(Some(dir));
        }
        let mut count_bytes = [0u8; 4];
        read_exact_at(&self.file, section.offset, &mut count_bytes)?;
        let count = u32::from_le_bytes(count_bytes) as usize;
        let dir_bytes_len = 4usize
            .checked_add(count.checked_mul(24).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir overflow",
            })?)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir overflow",
            })?;
        if dir_bytes_len > section.len as usize {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting dir exceeds section",
            });
        }
        let mut dir_buf = vec![0u8; dir_bytes_len];
        dir_buf[..4].copy_from_slice(&count_bytes);
        if dir_bytes_len > 4 {
            read_exact_at(&self.file, section.offset + 4, &mut dir_buf[4..])?;
        }
        let parsed = decode_posting_dir(&dir_buf).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed posting directory",
        })?;
        for page in &parsed.pages {
            let end = u64::from(page.rel_offset).checked_add(u64::from(page.packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (page.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "posting page out of section bounds",
                });
            }
        }
        let _ = cell.set(parsed);
        Ok(cell.get())
    }

    pub(crate) fn read_posting_page(
        &self,
        kind: PostingSectionKind,
        page_ref: PostingPageRef,
    ) -> Result<DecodedPostingPage, SegmentError> {
        let section = match kind {
            PostingSectionKind::Fts => self.dir.fts,
            PostingSectionKind::Senders => self.dir.senders,
            PostingSectionKind::Parents => self.dir.parents,
            PostingSectionKind::SeqMap => self.dir.seq_map,
        };
        if (page_ref.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(page_ref.packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "posting page exceeds section",
            });
        }
        let build_radix = !matches!(kind, PostingSectionKind::SeqMap);
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; page_ref.packed_len as usize];
        read_exact_at(&self.file, abs_offset, &mut packed)?;
        decode_posting_page(&packed, page_ref, build_radix).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed posting page",
        })
    }

    pub(crate) fn ingested_dir(&self) -> Result<Option<&IngestedDir>, SegmentError> {
        let section = self.dir.ingested_index;
        if section.len == 0 {
            return Ok(None);
        }
        if let Some(dir) = self.ingested_dir.get() {
            return Ok(Some(dir));
        }
        let mut count_bytes = [0u8; 4];
        read_exact_at(&self.file, section.offset, &mut count_bytes)?;
        let count = u32::from_le_bytes(count_bytes) as usize;
        let dir_bytes_len = 4usize
            .checked_add(count.checked_mul(32).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir overflow",
            })?)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir overflow",
            })?;
        if dir_bytes_len > section.len as usize {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested dir exceeds section",
            });
        }
        let mut dir_buf = vec![0u8; dir_bytes_len];
        dir_buf[..4].copy_from_slice(&count_bytes);
        if dir_bytes_len > 4 {
            read_exact_at(&self.file, section.offset + 4, &mut dir_buf[4..])?;
        }
        let parsed = decode_ingested_dir(&dir_buf).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed ingested directory",
        })?;
        for page in &parsed.pages {
            let end = u64::from(page.rel_offset).checked_add(u64::from(page.packed_len));
            if end.is_none_or(|e| e > u64::from(section.len))
                || (page.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "ingested page out of section bounds",
                });
            }
        }
        let _ = self.ingested_dir.set(parsed);
        Ok(self.ingested_dir.get())
    }

    pub(crate) fn read_ingested_page(
        &self,
        page_ref: IngestedPageRef,
    ) -> Result<DecodedIngestedPage, SegmentError> {
        let section = self.dir.ingested_index;
        if (page_ref.packed_len as usize) > MAX_POSTING_PAGE_BYTES
            || u64::from(page_ref.rel_offset)
                .checked_add(u64::from(page_ref.packed_len))
                .is_none_or(|end| end > u64::from(section.len))
        {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "ingested page exceeds section",
            });
        }
        let abs_offset = section.offset + u64::from(page_ref.rel_offset);
        let mut packed = vec![0u8; page_ref.packed_len as usize];
        read_exact_at(&self.file, abs_offset, &mut packed)?;
        decode_ingested_page(&packed, page_ref).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed ingested page",
        })
    }

    pub fn blocks_in_sequence_range(
        &self,
        min_wanted: Sequence,
        max_wanted: Sequence,
    ) -> Result<Vec<BlockMeta>, SegmentError> {
        if min_wanted > self.dir.max_seq || max_wanted < self.dir.min_seq {
            return Ok(Vec::new());
        }
        if min_wanted <= self.dir.min_seq && max_wanted >= self.dir.max_seq {
            return self.all_blocks();
        }
        let Some(dir) = self.posting_dir(PostingSectionKind::SeqMap)? else {
            return self.all_blocks();
        };
        let min_stride = min_wanted.get() / SEQUENCE_STRIDE;
        let max_stride = max_wanted.get() / SEQUENCE_STRIDE;
        let start_page = dir.first_page_ge(min_stride);
        let mut ids = Vec::new();
        for &page_ref in &dir.pages[start_page..] {
            if page_ref.first_key > max_stride {
                break;
            }
            let page = self.read_posting_page(PostingSectionKind::SeqMap, page_ref)?;
            page.collect_range(min_stride, max_stride, &mut ids);
        }
        ids.sort_unstable();
        ids.dedup();
        let mut out = Vec::with_capacity(ids.len());
        self.for_each_block_by_ids(&ids, |meta| {
            if meta.max_seq >= min_wanted && meta.min_seq <= max_wanted {
                out.push(*meta);
            }
            Ok::<bool, SegmentError>(true)
        })?;
        Ok(out)
    }

    pub fn overlay_for(
        &self,
        stream: &StreamId,
        key: &Key,
    ) -> Result<Option<OverlayEntry>, SegmentError> {
        let Some(stream_idx) = self.stream_index(stream) else {
            return Ok(None);
        };
        if self.dir.overlays.len == 0 {
            return Ok(None);
        }
        let bytes = read_section(&self.file, &self.path, self.dir.overlays)?;
        let raw = decompress_section(&bytes).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay section",
        })?;
        let map = decode_overlays(&raw).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed overlay entries",
        })?;
        Ok(map.get(&(stream_idx, key.as_ref().to_owned())).copied())
    }

    pub fn read_column(&self, meta: &BlockMeta, col: ColumnKind) -> Result<Vec<u8>, SegmentError> {
        let descs = self.read_block_header(meta)?;
        let desc = descs[col as usize];
        if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
            return Ok(Vec::new());
        }
        let col_offset = meta.file_offset + BLOCK_HEADER_BYTES as u64 + u64::from(desc.rel_offset);
        let mut packed = vec![0u8; desc.packed_len as usize];
        read_exact_at(&self.file, col_offset, &mut packed)?;
        if crc32c::crc32c(&packed) != desc.crc32c {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column checksum mismatch",
            });
        }
        unpack_column(desc.codec, &packed, desc.raw_len as usize, &self.codecs)
    }

    pub(crate) fn block_has_key_raw(
        &self,
        meta: &BlockMeta,
        wanted: &Key,
    ) -> Result<bool, SegmentError> {
        let raw = self.read_column(meta, ColumnKind::Keys)?;
        let target = wanted.as_ref().as_bytes();
        let mut at = 0usize;
        for _ in 0..meta.event_count {
            let len = usize::try_from(decode_uvarint(&raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed keys column",
                }
            })?)
            .map_err(|_| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "key length overflow",
            })?;
            if len == 0 {
                continue;
            }
            let slice = take(&raw, &mut at, len).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "truncated key slice",
            })?;
            if slice == target {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn block_text_contains(
        &self,
        meta: &BlockMeta,
        matcher: &TextMatcher,
        scratch: &mut String,
    ) -> Result<bool, SegmentError> {
        let raw = self.read_column(meta, ColumnKind::Text)?;
        if raw.is_empty() {
            return Ok(false);
        }
        Ok(matcher.matches_bytes(&raw, scratch))
    }

    pub fn block_has_time_in_range(
        &self,
        meta: &BlockMeta,
        col: ColumnKind,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> Result<bool, SegmentError> {
        let base = match col {
            ColumnKind::Times => meta.earliest_at,
            ColumnKind::IngestedTimes => meta.earliest_ingested_at,
            _ => return Ok(true),
        };
        let raw = self.read_column(meta, col)?;
        let mut at = 0usize;
        let mut prev = base.as_millis();
        for _ in 0..meta.event_count {
            let delta = zigzag_decode(decode_uvarint(&raw, &mut at).ok_or_else(|| {
                SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "malformed time column",
                }
            })?);
            prev = prev.wrapping_add(delta);
            let ts = Timestamp::from_millis(prev);
            if since.is_none_or(|s| ts >= s) && until.is_none_or(|u| ts <= u) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn read_block(&self, meta: &BlockMeta) -> Result<Vec<StoredEvent>, SegmentError> {
        let mut raw_buf = Vec::new();
        let mut out = Vec::with_capacity(meta.event_count as usize);
        self.read_block_into(meta, &mut raw_buf, &mut out)?;
        Ok(out)
    }

    pub(crate) fn read_block_into(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
        out: &mut Vec<StoredEvent>,
    ) -> Result<(), SegmentError> {
        let (descs, cols) = self.unpack_all_columns(meta, raw_buf)?;
        let stream = self
            .dicts
            .streams
            .get(meta.stream_idx as usize)
            .ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "invalid stream index",
            })?;
        decode_block_columns_into(meta, &descs, stream, &self.dicts, &cols, None, out).ok_or_else(
            || SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "malformed column data",
            },
        )
    }

    fn unpack_all_columns(
        &self,
        meta: &BlockMeta,
        raw_buf: &mut Vec<u8>,
    ) -> Result<([ColumnDesc; COLUMN_COUNT], [Vec<u8>; COLUMN_COUNT]), SegmentError> {
        raw_buf.resize(meta.block_len as usize, 0);
        read_exact_at(&self.file, meta.file_offset, raw_buf)?;
        if raw_buf.len() < BLOCK_HEADER_BYTES {
            return Err(SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "block shorter than header",
            });
        }
        let descs = parse_block_header(&raw_buf[..BLOCK_HEADER_BYTES]);
        if let Some(slot) = self.block_headers.get(meta.block_id as usize) {
            let _ = slot.set(descs);
        }
        let body = &raw_buf[BLOCK_HEADER_BYTES..];
        let mut cols: [Vec<u8>; COLUMN_COUNT] = std::array::from_fn(|_| Vec::new());
        for (idx, desc) in descs.iter().enumerate() {
            if desc.flags & FLAG_SPARSE_EMPTY != 0 && desc.raw_len == 0 {
                continue;
            }
            let start = desc.rel_offset as usize;
            let end = start.saturating_add(desc.packed_len as usize);
            let packed = body.get(start..end).ok_or_else(|| SegmentError::Corrupt {
                path: self.path.clone(),
                reason: "column slice out of bounds",
            })?;
            if crc32c::crc32c(packed) != desc.crc32c {
                return Err(SegmentError::Corrupt {
                    path: self.path.clone(),
                    reason: "column checksum mismatch",
                });
            }
            cols[idx] = unpack_column(desc.codec, packed, desc.raw_len as usize, &self.codecs)?;
        }
        Ok((descs, cols))
    }

    fn read_block_header(
        &self,
        meta: &BlockMeta,
    ) -> Result<[ColumnDesc; COLUMN_COUNT], SegmentError> {
        if let Some(slot) = self.block_headers.get(meta.block_id as usize)
            && let Some(&cached) = slot.get()
        {
            return Ok(cached);
        }
        let mut header = [0u8; BLOCK_HEADER_BYTES];
        read_exact_at(&self.file, meta.file_offset, &mut header)?;
        let parsed = parse_block_header(&header);
        if let Some(slot) = self.block_headers.get(meta.block_id as usize) {
            let _ = slot.set(parsed);
        }
        Ok(parsed)
    }

    fn read_page_cached(&self, page_idx: usize) -> Result<&[BlockMeta], SegmentError> {
        if let Some(cached) = self.pages_cache[page_idx].get() {
            return Ok(cached);
        }
        let section = self.dir.pages[page_idx].section;
        let bytes = read_section(&self.file, &self.path, section)?;
        let decoded = decode_block_page(&bytes).ok_or_else(|| SegmentError::Corrupt {
            path: self.path.clone(),
            reason: "malformed block index page",
        })?;
        let _ = self.pages_cache[page_idx].set(decoded.into_boxed_slice());
        Ok(self.pages_cache[page_idx]
            .get()
            .map_or(&[], |boxed| boxed.as_ref()))
    }
}

fn unpack_column(
    codec_id: CodecId,
    packed: &[u8],
    raw_len: usize,
    codecs: &Codecs,
) -> Result<Vec<u8>, SegmentError> {
    if raw_len > MAX_COLUMN_RAW_BYTES {
        return Err(SegmentError::Codec(CodecError::TooLarge(raw_len)));
    }
    if codec_id == RAW_CODEC {
        if packed.len() != raw_len {
            return Err(SegmentError::Codec(CodecError::Damaged(
                "raw column length mismatch",
            )));
        }
        return Ok(packed.to_vec());
    }
    if codec_id == ZSTD_CODEC {
        return zstd_decompress_tl(packed, raw_len)
            .ok_or(SegmentError::Codec(CodecError::Damaged("zstd column body")));
    }
    Ok(codecs.decode(codec_id, packed, raw_len)?)
}

fn parse_block_header(header: &[u8]) -> [ColumnDesc; COLUMN_COUNT] {
    let mut out = [ColumnDesc {
        rel_offset: 0,
        packed_len: 0,
        raw_len: 0,
        codec: RAW_CODEC,
        flags: 0,
        crc32c: 0,
    }; COLUMN_COUNT];
    for (idx, slot) in out.iter_mut().enumerate() {
        let base = idx * 20;
        slot.rel_offset = u32::from_be_bytes([
            header[base],
            header[base + 1],
            header[base + 2],
            header[base + 3],
        ]);
        slot.packed_len = u32::from_be_bytes([
            header[base + 4],
            header[base + 5],
            header[base + 6],
            header[base + 7],
        ]);
        slot.raw_len = u32::from_be_bytes([
            header[base + 8],
            header[base + 9],
            header[base + 10],
            header[base + 11],
        ]);
        slot.codec = CodecId(u16::from_be_bytes([header[base + 12], header[base + 13]]));
        slot.flags = u16::from_be_bytes([header[base + 14], header[base + 15]]);
        slot.crc32c = u32::from_be_bytes([
            header[base + 16],
            header[base + 17],
            header[base + 18],
            header[base + 19],
        ]);
    }
    out
}

#[allow(clippy::too_many_lines)]
fn decode_block_columns_into(
    meta: &BlockMeta,
    descs: &[ColumnDesc; COLUMN_COUNT],
    stream: &StreamId,
    dicts: &Dictionaries,
    cols: &[Vec<u8>; COLUMN_COUNT],
    wanted_rows: Option<&[usize]>,
    out: &mut Vec<StoredEvent>,
) -> Option<()> {
    let count = meta.event_count as usize;
    let constant_kind = descs[ColumnKind::Kinds as usize].flags & FLAG_CONSTANT_KIND != 0;
    let delta_origins = descs[ColumnKind::Origins as usize].flags & FLAG_DELTA_ORIGINS != 0;

    let const_kv = if constant_kind {
        let kb = &cols[ColumnKind::Kinds as usize];
        if kb.len() != 4 {
            return None;
        }
        let kid = u16::from_be_bytes([kb[0], kb[1]]) as usize;
        let ver = u16::from_be_bytes([kb[2], kb[3]]);
        Some((dicts.kinds.get(kid)?.clone(), ver))
    } else {
        None
    };

    let delta_node = if delta_origins {
        let ob = &cols[ColumnKind::Origins as usize];
        if ob.len() < 2 {
            return None;
        }
        let nid = u16::from_be_bytes([ob[0], ob[1]]) as usize;
        Some(*dicts.nodes.get(nid)?)
    } else {
        None
    };

    let parents = decode_sparse_parents(&cols[ColumnKind::Parents as usize])?;
    let dedups = decode_sparse_dedups(&cols[ColumnKind::DedupKeys as usize])?;
    let mut p_cursor = 0usize;
    let mut d_cursor = 0usize;

    let seq_col = &cols[ColumnKind::Sequences as usize];
    let kinds_col = &cols[ColumnKind::Kinds as usize];
    let times_col = &cols[ColumnKind::Times as usize];
    let ing_col = &cols[ColumnKind::IngestedTimes as usize];
    let keys_col = &cols[ColumnKind::Keys as usize];
    let orig_col = &cols[ColumnKind::Origins as usize];
    let cuts_col = &cols[ColumnKind::Cuts as usize];
    let text_col = &cols[ColumnKind::Text as usize];
    let rest_col = &cols[ColumnKind::Rest as usize];

    let (mut s_at, mut k_at, mut t_at, mut i_at, mut key_at, mut o_at) = (
        0usize,
        0usize,
        0usize,
        0usize,
        0usize,
        if delta_origins { 2 } else { 0 },
    );
    let (mut c_at, mut txt_at, mut rst_at) = (0usize, 0usize, 0usize);
    let (mut prev_seq, mut prev_at, mut prev_ing, mut origin_seq_acc) = (
        meta.min_seq.get(),
        meta.earliest_at.as_millis(),
        meta.earliest_ingested_at.as_millis(),
        0u64,
    );

    let reserve_n = wanted_rows.map_or(count, <[usize]>::len);
    out.reserve(reserve_n);
    let out_start = out.len();
    let mut slab = Vec::with_capacity(if wanted_rows.is_some() {
        reserve_n * 128
    } else {
        text_col.len() + rest_col.len()
    });
    let mut slab_slots: Vec<(usize, usize, usize)> = Vec::new();
    let mut w_cursor = 0usize;
    let last_wanted = wanted_rows.and_then(|rows| rows.last().copied());

    for row in 0..count {
        if let Some(limit_row) = last_wanted
            && row > limit_row
        {
            break;
        }
        let seq_delta = zigzag_decode(decode_uvarint(seq_col, &mut s_at)?);
        prev_seq = prev_seq.wrapping_add(seq_delta.cast_unsigned());
        let sequence = Sequence::new(NonZeroU64::new(prev_seq)?);

        let at_delta = zigzag_decode(decode_uvarint(times_col, &mut t_at)?);
        prev_at = prev_at.wrapping_add(at_delta);

        let ing_delta = zigzag_decode(decode_uvarint(ing_col, &mut i_at)?);
        prev_ing = prev_ing.wrapping_add(ing_delta);

        let origin = if let Some(node) = delta_node {
            let odelta = zigzag_decode(decode_uvarint(orig_col, &mut o_at)?);
            origin_seq_acc = origin_seq_acc.wrapping_add(odelta.cast_unsigned());
            Some(Origin {
                node,
                sequence: Sequence::new(NonZeroU64::new(origin_seq_acc)?),
            })
        } else {
            let tag = *orig_col.get(o_at)?;
            o_at += 1;
            if tag == 0 {
                None
            } else if tag == 1 {
                let nid =
                    u16::from_be_bytes(take(orig_col, &mut o_at, 2)?.try_into().ok()?) as usize;
                let oseq = decode_uvarint(orig_col, &mut o_at)?;
                Some(Origin {
                    node: *dicts.nodes.get(nid)?,
                    sequence: Sequence::new(NonZeroU64::new(oseq)?),
                })
            } else {
                return None;
            }
        };

        let key_len = usize::try_from(decode_uvarint(keys_col, &mut key_at)?).ok()?;
        let key_slice = if key_len == 0 {
            None
        } else {
            Some(take(keys_col, &mut key_at, key_len)?)
        };

        let total = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
        let spans = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;

        let keep = if let Some(wanted) = wanted_rows {
            while w_cursor < wanted.len() && wanted[w_cursor] < row {
                w_cursor += 1;
            }
            w_cursor < wanted.len() && wanted[w_cursor] == row
        } else {
            true
        };

        if !keep {
            if !constant_kind {
                k_at += 4;
            }
            let mut consumed = 0usize;
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                rst_at = rst_at.checked_add(gap)?;
                txt_at = txt_at.checked_add(tlen)?;
                consumed = consumed.checked_add(gap)?.checked_add(tlen)?;
            }
            let rem = total.checked_sub(consumed)?;
            rst_at = rst_at.checked_add(rem)?;
            continue;
        }

        let (kind, version) = if let Some((k, v)) = &const_kv {
            (k.clone(), *v)
        } else {
            let kid = u16::from_be_bytes(take(kinds_col, &mut k_at, 2)?.try_into().ok()?) as usize;
            let ver = u16::from_be_bytes(take(kinds_col, &mut k_at, 2)?.try_into().ok()?);
            (dicts.kinds.get(kid)?.clone(), ver)
        };

        let key = if let Some(bytes) = key_slice {
            Some(Key::try_from(std::str::from_utf8(bytes).ok()?).ok()?)
        } else {
            None
        };

        while p_cursor < parents.len() && usize::from(parents[p_cursor].0) < row {
            p_cursor += 1;
        }
        let parent = if p_cursor < parents.len() && usize::from(parents[p_cursor].0) == row {
            let (_, nid, seq) = parents[p_cursor];
            p_cursor += 1;
            Some(Origin {
                node: *dicts.nodes.get(usize::from(nid))?,
                sequence: Sequence::new(NonZeroU64::new(seq)?),
            })
        } else {
            None
        };

        while d_cursor < dedups.len() && usize::from(dedups[d_cursor].0) < row {
            d_cursor += 1;
        }
        let dedup_key = if d_cursor < dedups.len() && usize::from(dedups[d_cursor].0) == row {
            let (_, raw_dk) = dedups[d_cursor];
            d_cursor += 1;
            Some(DedupKey::from(raw_dk))
        } else {
            None
        };

        let out_idx = out.len();
        let payload = if total <= SLAB_PAYLOAD_MAX {
            let s_start = slab.len();
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                slab.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                slab.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
            }
            let rem = total.checked_sub(slab.len() - s_start)?;
            slab.extend_from_slice(take(rest_col, &mut rst_at, rem)?);
            slab_slots.push((out_idx, s_start, total));
            Payload::default()
        } else {
            let mut buf = Vec::with_capacity(total);
            for _ in 0..spans {
                let gap = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                let tlen = usize::try_from(decode_uvarint(cuts_col, &mut c_at)?).ok()?;
                buf.extend_from_slice(take(rest_col, &mut rst_at, gap)?);
                buf.extend_from_slice(take(text_col, &mut txt_at, tlen)?);
            }
            let rem = total.checked_sub(buf.len())?;
            buf.extend_from_slice(take(rest_col, &mut rst_at, rem)?);
            Payload::from(buf)
        };

        out.push(StoredEvent {
            sequence,
            event: Event {
                source: stream.source.clone(),
                kind,
                version,
                stream: stream.stream.clone(),
                key,
                at: Timestamp::from_millis(prev_at),
                ingested_at: Timestamp::from_millis(prev_ing),
                origin,
                parent,
                dedup_key,
                payload,
            },
        });
    }

    if !slab_slots.is_empty() {
        let shared: Arc<[u8]> = Arc::from(slab);
        for (idx, s_start, plen) in slab_slots {
            out[idx].event.payload =
                Payload::from_shared_slice(Arc::clone(&shared), s_start, plen)?;
        }
    }
    let _ = out_start;
    if wanted_rows.is_none()
        && (s_at != seq_col.len()
            || t_at != times_col.len()
            || i_at != ing_col.len()
            || key_at != keys_col.len()
            || o_at != orig_col.len()
            || c_at != cuts_col.len()
            || txt_at != text_col.len()
            || rst_at != rest_col.len())
    {
        return None;
    }
    Some(())
}

fn encode_sparse_parents(items: &[(u16, u16, u64)]) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + items.len() * 8);
    let count = u16::try_from(items.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for &(row, nid, seq) in items {
        out.extend_from_slice(&row.to_be_bytes());
        out.extend_from_slice(&nid.to_be_bytes());
        encode_uvarint(seq, &mut out);
    }
    out
}

fn decode_sparse_parents(bytes: &[u8]) -> Option<Vec<(u16, u16, u64)>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let nid = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let seq = decode_uvarint(bytes, &mut at)?;
        out.push((row, nid, seq));
    }
    (at == bytes.len()).then_some(out)
}

fn encode_sparse_dedups(items: &[(u16, [u8; 16])]) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + items.len() * 18);
    let count = u16::try_from(items.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for &(row, key) in items {
        out.extend_from_slice(&row.to_be_bytes());
        out.extend_from_slice(&key);
    }
    out
}

fn decode_sparse_dedups(bytes: &[u8]) -> Option<Vec<(u16, [u8; 16])>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut at = 0;
    let count = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_be_bytes(take(bytes, &mut at, 2)?.try_into().ok()?);
        let key: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        out.push((row, key));
    }
    (at == bytes.len()).then_some(out)
}

fn encode_dicts(dicts: &WriteDicts) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uvarint(dicts.streams.len() as u64, &mut out);
    for sid in &dicts.streams {
        write_str(&mut out, sid.source.as_ref());
        write_str(&mut out, sid.stream.as_ref());
    }
    encode_uvarint(dicts.kinds.len() as u64, &mut out);
    for kind in &dicts.kinds {
        write_str(&mut out, kind.as_ref());
    }
    encode_uvarint(dicts.nodes.len() as u64, &mut out);
    for node in &dicts.nodes {
        out.extend_from_slice(node.as_bytes());
    }
    out
}

fn decode_dicts(bytes: &[u8]) -> Option<Dictionaries> {
    let mut at = 0;
    let scount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut streams = Vec::with_capacity(scount);
    let mut stream_lookup = if scount > 64 {
        Some(HashMap::with_capacity_and_hasher(scount, FastBuildHasher))
    } else {
        None
    };
    for idx in 0..scount {
        let source = InstanceName::try_from(read_str(bytes, &mut at)?).ok()?;
        let stream = Stream::try_from(read_str(bytes, &mut at)?).ok()?;
        let sid = StreamId { source, stream };
        if let Some(map) = stream_lookup.as_mut() {
            map.insert(sid.clone(), u32::try_from(idx).ok()?);
        }
        streams.push(sid);
    }
    let kcount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut kinds = Vec::with_capacity(kcount);
    for _ in 0..kcount {
        kinds.push(Kind::try_from(read_str(bytes, &mut at)?).ok()?);
    }
    let ncount = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut nodes = Vec::with_capacity(ncount);
    for _ in 0..ncount {
        let raw: [u8; 16] = take(bytes, &mut at, 16)?.try_into().ok()?;
        nodes.push(NodeId::from(raw));
    }
    (at == bytes.len()).then_some(Dictionaries {
        streams: streams.into_boxed_slice(),
        stream_lookup,
        kinds: kinds.into_boxed_slice(),
        nodes: nodes.into_boxed_slice(),
    })
}

fn encode_block_page(blocks: &[BlockMeta]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + blocks.len() * 85);
    let count = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for b in blocks {
        out.extend_from_slice(&b.block_id.to_be_bytes());
        out.extend_from_slice(&b.stream_idx.to_be_bytes());
        out.extend_from_slice(&b.file_offset.to_be_bytes());
        out.extend_from_slice(&b.block_len.to_be_bytes());
        out.extend_from_slice(&b.event_count.to_be_bytes());
        out.extend_from_slice(&b.min_seq.get().to_be_bytes());
        out.extend_from_slice(&b.max_seq.get().to_be_bytes());
        out.extend_from_slice(&b.earliest_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.latest_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.earliest_ingested_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.latest_ingested_at.as_millis().to_be_bytes());
        out.extend_from_slice(&b.kind_mask.to_be_bytes());
        let mut flags = 0u8;
        if b.has_parents {
            flags |= META_FLAG_HAS_PARENTS;
        }
        if b.seq_sorted {
            flags |= META_FLAG_SEQ_SORTED;
        }
        if b.has_dedups {
            flags |= META_FLAG_HAS_DEDUPS;
        }
        out.push(flags);
    }
    out
}

fn decode_block_page(bytes: &[u8]) -> Option<Vec<BlockMeta>> {
    let mut at = 0;
    let count = read_u32(bytes, &mut at)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let block_id = read_u32(bytes, &mut at)?;
        let stream_idx = read_u32(bytes, &mut at)?;
        let file_offset = read_u64(bytes, &mut at)?;
        let block_len = read_u32(bytes, &mut at)?;
        let event_count = read_u32(bytes, &mut at)?;
        let min_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let max_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let earliest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let earliest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let latest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let kind_mask = read_u64(bytes, &mut at)?;
        let flags = take(bytes, &mut at, 1)?[0];
        out.push(BlockMeta {
            block_id,
            stream_idx,
            file_offset,
            block_len,
            event_count,
            min_seq,
            max_seq,
            earliest_at,
            latest_at,
            earliest_ingested_at,
            latest_ingested_at,
            kind_mask,
            has_parents: flags & META_FLAG_HAS_PARENTS != 0,
            seq_sorted: flags & META_FLAG_SEQ_SORTED != 0,
            has_dedups: flags & META_FLAG_HAS_DEDUPS != 0,
        });
    }
    (at == bytes.len()).then_some(out)
}

fn encode_overlays(map: &BTreeMap<(u32, String), OverlayEntry>) -> Vec<u8> {
    if map.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    encode_uvarint(map.len() as u64, &mut out);
    for ((stream_idx, key), entry) in map {
        out.extend_from_slice(&stream_idx.to_be_bytes());
        write_str(&mut out, key);
        out.extend_from_slice(&entry.latest_seq.get().to_be_bytes());
        out.extend_from_slice(&entry.latest_at.as_millis().to_be_bytes());
        out.push(u8::from(entry.deleted));
    }
    out
}

fn decode_overlays(bytes: &[u8]) -> Option<BTreeMap<(u32, String), OverlayEntry>> {
    if bytes.is_empty() {
        return Some(BTreeMap::new());
    }
    let mut at = 0;
    let count = usize::try_from(decode_uvarint(bytes, &mut at)?).ok()?;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let stream_idx = read_u32(bytes, &mut at)?;
        let key = read_str(bytes, &mut at)?.to_owned();
        let latest_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
        let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
        let deleted = take(bytes, &mut at, 1)?[0] != 0;
        map.insert(
            (stream_idx, key),
            OverlayEntry {
                latest_seq,
                latest_at,
                deleted,
            },
        );
    }
    (at == bytes.len()).then_some(map)
}

fn encode_directory(dir: &Directory) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dir.event_count.to_be_bytes());
    out.extend_from_slice(&dir.block_count.to_be_bytes());
    out.push(dir.row_bits);
    out.extend_from_slice(&dir.min_seq.get().to_be_bytes());
    out.extend_from_slice(&dir.max_seq.get().to_be_bytes());
    out.extend_from_slice(&dir.earliest_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.latest_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.earliest_ingested_at.as_millis().to_be_bytes());
    out.extend_from_slice(&dir.latest_ingested_at.as_millis().to_be_bytes());
    let filter_bytes = dir.filter.encode();
    let flen = u32::try_from(filter_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&flen.to_be_bytes());
    out.extend_from_slice(&filter_bytes);
    for section in [
        dir.dicts,
        dir.overlays,
        dir.fts,
        dir.senders,
        dir.parents,
        dir.seq_map,
        dir.ingested_index,
    ] {
        encode_section_ref(section, &mut out);
    }
    let pcount = u32::try_from(dir.pages.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&pcount.to_be_bytes());
    for page in &dir.pages {
        out.extend_from_slice(&page.first_stream.to_be_bytes());
        out.extend_from_slice(&page.last_stream.to_be_bytes());
        out.extend_from_slice(&page.first_block.to_be_bytes());
        out.extend_from_slice(&page.last_block.to_be_bytes());
        encode_section_ref(page.section, &mut out);
        encode_section_ref(page.key_filters, &mut out);
    }
    out
}

fn decode_directory(bytes: &[u8]) -> Option<Directory> {
    let mut at = 0;
    let event_count = read_u64(bytes, &mut at)?;
    let block_count = read_u32(bytes, &mut at)?;
    let row_bits = take(bytes, &mut at, 1)?[0];
    if row_bits == 0 || row_bits > 16 {
        return None;
    }
    let min_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
    let max_seq = Sequence::new(NonZeroU64::new(read_u64(bytes, &mut at)?)?);
    let earliest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let latest_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let earliest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let latest_ingested_at = Timestamp::from_millis(read_i64(bytes, &mut at)?);
    let flen = read_u32(bytes, &mut at)? as usize;
    let filter = SegmentFilter::decode(take(bytes, &mut at, flen)?)?;
    let dicts = decode_section_ref(bytes, &mut at)?;
    let overlays = decode_section_ref(bytes, &mut at)?;
    let fts = decode_section_ref(bytes, &mut at)?;
    let senders = decode_section_ref(bytes, &mut at)?;
    let parents = decode_section_ref(bytes, &mut at)?;
    let seq_map = decode_section_ref(bytes, &mut at)?;
    let ingested_index = decode_section_ref(bytes, &mut at)?;
    let pcount = read_u32(bytes, &mut at)? as usize;
    let mut pages = Vec::with_capacity(pcount);
    for _ in 0..pcount {
        let first_stream = read_u32(bytes, &mut at)?;
        let last_stream = read_u32(bytes, &mut at)?;
        let first_block = read_u32(bytes, &mut at)?;
        let last_block = read_u32(bytes, &mut at)?;
        let section = decode_section_ref(bytes, &mut at)?;
        let key_filters = decode_section_ref(bytes, &mut at)?;
        pages.push(IndexPageRef {
            first_stream,
            last_stream,
            first_block,
            last_block,
            section,
            key_filters,
        });
    }
    (at == bytes.len()).then_some(Directory {
        event_count,
        block_count,
        row_bits,
        min_seq,
        max_seq,
        earliest_at,
        latest_at,
        earliest_ingested_at,
        latest_ingested_at,
        filter,
        pages,
        dicts,
        overlays,
        fts,
        senders,
        parents,
        seq_map,
        ingested_index,
    })
}

fn encode_section_ref(section: SectionRef, out: &mut Vec<u8>) {
    out.extend_from_slice(&section.offset.to_be_bytes());
    out.extend_from_slice(&section.len.to_be_bytes());
    out.extend_from_slice(&section.crc32c.to_be_bytes());
}

fn decode_section_ref(bytes: &[u8], at: &mut usize) -> Option<SectionRef> {
    Some(SectionRef {
        offset: read_u64(bytes, at)?,
        len: read_u32(bytes, at)?,
        crc32c: read_u32(bytes, at)?,
    })
}

fn compress_section(raw: &[u8], level: i32) -> Vec<u8> {
    let raw_len = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    if raw.len() >= ZSTD_MIN_BYTES
        && let Some(packed) = zstd_compress_tl(raw, level)
        && packed.len() < raw.len()
    {
        let mut out = Vec::with_capacity(5 + packed.len());
        out.push(1);
        out.extend_from_slice(&raw_len.to_be_bytes());
        out.extend_from_slice(&packed);
        return out;
    }
    let mut out = Vec::with_capacity(5 + raw.len());
    out.push(0);
    out.extend_from_slice(&raw_len.to_be_bytes());
    out.extend_from_slice(raw);
    out
}

fn decompress_section(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() < 5 {
        return None;
    }
    let mode = bytes[0];
    let raw_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    let body = &bytes[5..];
    match mode {
        0 => (body.len() == raw_len).then(|| body.to_vec()),
        1 => zstd_decompress_tl(body, raw_len),
        _ => None,
    }
}

fn slice_in_tail(section: SectionRef, tail_start: u64, tail_buf: &[u8]) -> Option<&[u8]> {
    if section.len == 0 {
        return Some(&[]);
    }
    let rel = usize::try_from(section.offset.checked_sub(tail_start)?).ok()?;
    let end = rel.checked_add(section.len as usize)?;
    tail_buf.get(rel..end)
}

fn read_section_from_tail(
    file: &File,
    path: &Path,
    section: SectionRef,
    tail_start: u64,
    tail_buf: &[u8],
) -> Result<Vec<u8>, SegmentError> {
    if let Some(slice) = slice_in_tail(section, tail_start, tail_buf) {
        if crc32c::crc32c(slice) != section.crc32c {
            return Err(SegmentError::Corrupt {
                path: path.to_path_buf(),
                reason: "section checksum mismatch",
            });
        }
        return Ok(slice.to_vec());
    }
    read_section(file, path, section)
}

fn read_section(file: &File, path: &Path, section: SectionRef) -> Result<Vec<u8>, SegmentError> {
    if section.len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; section.len as usize];
    read_exact_at(file, section.offset, &mut buf)?;
    if crc32c::crc32c(&buf) != section.crc32c {
        return Err(SegmentError::Corrupt {
            path: path.to_path_buf(),
            reason: "section checksum mismatch",
        });
    }
    Ok(buf)
}

fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut handle = file.try_clone()?;
        handle.seek(SeekFrom::Start(offset))?;
        handle.read_exact(buf)
    }
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut name = path.file_name().map_or_else(
        || "segment".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    name.push_str(".tmp");
    path.with_file_name(name)
}

fn write_str(out: &mut Vec<u8>, text: &str) {
    encode_uvarint(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn read_str<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = usize::try_from(decode_uvarint(bytes, at)?).ok()?;
    std::str::from_utf8(take(bytes, at, len)?).ok()
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    let slice = bytes.get(*at..end)?;
    *at = end;
    Some(slice)
}

fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_be_bytes(take(bytes, at, 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    Some(u64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

fn read_i64(bytes: &[u8], at: &mut usize) -> Option<i64> {
    Some(i64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}
