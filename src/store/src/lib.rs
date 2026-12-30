mod cache;
mod engine;
#[cfg(feature = "export-parquet")]
mod export;
#[cfg(feature = "files")]
mod files;
mod index;
mod manifest;
#[cfg(feature = "mesh")]
mod object;
#[cfg(feature = "files")]
mod pack;
#[cfg(feature = "mesh")]
mod placement;
mod pool;
mod postings;
mod retention;
mod segment;
mod snapshot;
mod state;
#[cfg(feature = "mesh")]
mod tiering;
mod wal;

#[cfg(feature = "mesh")]
pub use engine::RemoteReaderConfig;
pub use engine::{
    CacheUsage, CompiledFilter, DEFAULT_BLOCK_CACHE_MAX_BYTES,
    DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES, DEFAULT_KEY_FILTER_CACHE_MAX_BYTES,
    DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES, DEFAULT_READER_CACHE_MAX_BYTES, FilterEvalScratch,
    PackRefResolver, Store, StoreConfig, StoreError,
};
#[cfg(feature = "export-parquet")]
pub use export::{
    DEFAULT_EXPORT_BATCH_ROWS, DEFAULT_EXPORT_ZSTD_LEVEL, ExportOptions, ExportReport,
    export_parquet_schema,
};
#[cfg(feature = "files")]
pub use files::{FileStore, FileStoreConfig, PackLease, PackLeaseTable, sealed_pack_rel_path};
pub use index::{
    Bloom128, Bloom256, Bloom2048, Bloom4096, Fuse8, query_trigrams, stream_bucket,
    stream_bucket_parts,
};
pub use kernel::{
    AggregateError, AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Codecs,
    ContextQuery, ContextWindow, Cursor, DEFAULT_CONTEXT_MAX_TOTAL_ROWS, DEFAULT_LINEAGE_MAX_DEPTH,
    DEFAULT_LINEAGE_MAX_NODES, DEFAULT_LINEAGE_TIMEOUT_MS, DEFAULT_MAX_SCAN_ROWS,
    DEFAULT_QUERY_TIMEOUT_MS, DedupKey, DistinctField, DistinctSketch, Event, Extracted,
    FilterError, FilterExpr, FilterQuery, GroupCount, GroupField, GroupKey, HLL_PRECISION,
    HLL_REGISTERS, InstanceName, JournalReader, JournalWriter, Key, Kind, KindVersion, LabelError,
    LineageDirection, LineageEdge, LineageError, LineageGraph, LineageNode, LineageQuery,
    MAX_AGG_GROUPS, MAX_FILTER_CONTEXT, MAX_FILTER_DEPTH, MAX_FILTER_NODES, MAX_LINEAGE_DEPTH,
    MAX_LINEAGE_NODES, MAX_REGEX_PATTERN_BYTES, MAX_STREAM_PREFIX_BYTES, MAX_TOPK, NameError,
    NodeId, ORIGIN_SEQ_STRIDE, ORIGIN_SEQ_STRIDE_AREA, Origin, PartialAggregate, Payload, Query,
    QueryBudget, ReplayOrder, Sequence, Shape, SpaceSaving, StorageError, StoreHealth, StoredEvent,
    StoredEventRef, Stream, StreamId, TimeBucket, Timestamp, TopKItem, WarmVisit,
};
#[cfg(feature = "files")]
pub use kernel::{FileHash, FileMeta, FileReader, Files, LoadedFile, MediaHint, SavedFile};
pub use manifest::{
    BootState, CompactionAddEntry, DictMeta, LeaseStore, LeaseTable, ManifestDb, ManifestError,
    ManifestSnapshot, MemoryLeaseStore, PackId, PackMeta, PackRetirementOutcome, PartitionLease,
    PartitionSpec, REPLICA_BIT_LOCAL, REPLICA_BIT_R2, RetentionDropOutcome, SegmentId,
    SegmentLease, SegmentLevel, SegmentMeta, SnapshotWithFilters, hash_file_path_streaming,
};
#[cfg(feature = "mesh")]
pub use object::{
    CloudflareR2Backend, LocalFsBackend, LocalObjectHandler, ObjectBackend, ObjectBackendError,
    ObjectKey, ObjectMeta, PeerNodeBackend, PeerNodeConfig, PutCondition, R2Config, R2LeaseStore,
};
#[cfg(feature = "files")]
pub use pack::{
    ActivePackWriter, BlobLocation, CHUNK_MAGIC, ChunkManifest, ChunkRef, DEFAULT_CHUNK_SIZE,
    DEFAULT_LARGE_BLOB_THRESHOLD, DEFAULT_PACK_TARGET_BYTES, FLAG_CHUNK_MEMBER, FLAG_CHUNKED,
    FLAG_CLOSE_COPY, IDX_MAGIC, PACK_MAGIC, PackError, SealedPackSummary, ShardBloom,
    ShardTableReader, read_sealed_pack_footer, read_sealed_pack_footer_bytes, write_shard_table,
};
#[cfg(feature = "mesh")]
pub use placement::{
    DiskReadCache, DistributedStorage, DurabilityMode, PeerTarget, PlacementPolicy,
    ReplicationReport, ScrubReport, select_rendezvous_peers,
};
pub use pool::{configure_max_threads, max_threads};
pub use retention::{
    DEFAULT_ORPHAN_PACK_GRACE_MS, DEFAULT_REMOTE_DELETE_GRACE_MS, MAX_RETENTION_EPOCH_MS,
    MIN_RETENTION_EPOCH_MS, RetentionPolicy, RetentionReport, RetentionTimeBasis,
};
pub use segment::{
    BlockMeta, ColumnKind, IndexConfig, LabelFilter, OverlayEntry, SEGMENT_MAGIC, SegmentError,
    SegmentFilter, SegmentKeyRange, SegmentReader, SegmentSummary, SegmentWriteOptions,
    TermFilter2048, TermFilter4096, write_segment,
};
pub use snapshot::{
    BranchOptions, BranchReport, DEFAULT_LATEST_SNAPSHOT_KEY, LatestSnapshotPointer,
    MAX_SNAPSHOT_FILTERS_RAW_BYTES, SNAPSHOT_BLOCK_PREFIX, SNAPSHOT_DICT_PREFIX,
    SNAPSHOT_FILTERS_MAGIC, SNAPSHOT_META_PREFIX, SNAPSHOT_PACK_PREFIX, SNAPSHOT_SIG_DOMAIN,
    SnapshotBundleReport, SnapshotError, SnapshotSigner, branch_from_data_dir,
    branch_from_manifest, create_dir_all_no_symlink, decode_filters_zst, encode_filters_zst,
    ensure_no_symlink_under, read_regular_file_under, snapshot_signature_digest,
    snapshot_signature_digest_from_sha, validate_latest_pointer_paths, validate_snapshot_paths,
    validate_snapshot_rel_path, verify_snapshot_bundle, verify_snapshot_bundle_with,
    verify_snapshot_chain, verify_snapshot_chain_with, write_file_atomic, write_file_atomic_under,
    write_snapshot_bundle,
};
#[cfg(feature = "mesh")]
pub use snapshot::{
    SyncOptions, SyncReport, publish_snapshot_bundle, sync_snapshot_delta,
    verify_ed25519_snapshot_sig,
};
pub use state::StateDb;
#[cfg(feature = "mesh")]
pub use tiering::{ColdOffloadPolicy, TierEngine, TierReport, TieringError, TieringPolicy};
pub use wal::{ActiveWal, WAL_MAGIC, WalEntry, WalError};
