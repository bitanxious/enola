//! Columnar immutable segment files (`ENOBLK` v2): wire format, reader, writer, and compaction.

mod compact;
mod format;
mod reader;
#[cfg(test)]
mod tests;
mod writer;

pub(crate) use compact::{
    CompactInput, PassthroughMode, SharedCompactionDict, compact_segments_streaming_staged,
    compact_segments_streaming_staged_with_dict, train_shared_compaction_dict,
};
pub use format::{
    BlockMeta, COLUMN_COUNT, ColumnKind, IndexConfig, LabelFilter, OverlayEntry, SEGMENT_MAGIC,
    SegmentError, SegmentFilter, SegmentKeyRange, SegmentSummary, TermFilter2048, TermFilter4096,
};
pub(crate) use format::{
    COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES, LAZY_SINGLE_READ_MAX_BYTES, PostingSectionKind,
};
pub use reader::SegmentReader;
pub(crate) use reader::{
    BitemporalKeyRow, BlockMetadataRow, BlockReadHint, CachedBlock, CachedLookup,
    DEFAULT_OPEN_SEGMENT_FILES, KeyFilterPage, LazyBlock, LazyScratch, SegmentFilePool,
    partition_point_times_seqs_le, partition_point_times_seqs_lt, plan_coalesced_spans,
};
pub(crate) use writer::{
    OwnedWriteOptions, StagedSegment, write_segment_from_wal_chunks,
    write_segment_from_wal_chunks_staged,
};
pub use writer::{SegmentWriteOptions, write_segment};
