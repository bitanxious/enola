//! Columnar immutable segment files (`ENOBLK` v2): wire format, reader, writer, and compaction.

mod compact;
mod format;
mod reader;
#[cfg(test)]
mod tests;
mod writer;

pub(crate) use compact::{CompactInput, PassthroughMode, compact_segments_streaming};
pub use format::{
    BlockMeta, COLUMN_COUNT, ColumnKind, IndexConfig, LabelFilter, OverlayEntry, SEGMENT_MAGIC,
    SegmentError, SegmentFilter, SegmentKeyRange, SegmentSummary,
};
pub(crate) use format::{
    COALESCE_GAP_BYTES, COALESCE_MAX_SPAN_BYTES, LAZY_SINGLE_READ_MAX_BYTES, PostingSectionKind,
};
pub use reader::SegmentReader;
pub(crate) use reader::{
    BlockReadHint, CachedBlock, CachedLookup, KeyFilterPage, LazyBlock, LazyScratch,
    plan_coalesced_spans,
};
pub(crate) use writer::{OwnedWriteOptions, write_segment_from_wal_chunks};
pub use writer::{SegmentWriteOptions, write_segment};
