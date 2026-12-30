mod cache;
mod engine;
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
mod segment;
mod state;
#[cfg(feature = "mesh")]
mod tiering;
mod wal;

pub use engine::{
    CacheUsage, DEFAULT_BLOCK_CACHE_MAX_BYTES, DEFAULT_INGESTED_PAGE_CACHE_MAX_BYTES,
    DEFAULT_KEY_FILTER_CACHE_MAX_BYTES, DEFAULT_POSTING_PAGE_CACHE_MAX_BYTES,
    DEFAULT_READER_CACHE_MAX_BYTES, Store, StoreConfig, StoreError,
};
#[cfg(feature = "files")]
pub use files::{FileStore, FileStoreConfig, PackLease, PackLeaseTable, sealed_pack_rel_path};
pub use index::{
    Bloom128, Bloom256, Bloom2048, Bloom4096, Fuse8, query_trigrams, stream_bucket,
    stream_bucket_parts,
};
pub use kernel::{
    Codecs, Cursor, DedupKey, Event, Extracted, InstanceName, JournalReader, JournalWriter, Key,
    Kind, KindVersion, LabelError, NameError, NodeId, Origin, Payload, Query, ReplayOrder,
    Sequence, Shape, StorageError, StoreHealth, StoredEvent, StoredEventRef, Stream, StreamId,
    Timestamp, WarmVisit,
};
#[cfg(feature = "files")]
pub use kernel::{FileHash, FileMeta, FileReader, Files, LoadedFile, MediaHint, SavedFile};
pub use manifest::{
    BootState, DictMeta, LeaseStore, LeaseTable, ManifestDb, ManifestError, ManifestSnapshot,
    MemoryLeaseStore, PackId, PackMeta, PartitionLease, PartitionSpec, REPLICA_BIT_LOCAL,
    REPLICA_BIT_R2, SegmentId, SegmentLease, SegmentLevel, SegmentMeta, hash_file_path_streaming,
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
pub use segment::{
    BlockMeta, ColumnKind, IndexConfig, LabelFilter, OverlayEntry, SEGMENT_MAGIC, SegmentError,
    SegmentFilter, SegmentKeyRange, SegmentReader, SegmentSummary, SegmentWriteOptions,
    write_segment,
};
pub use state::StateDb;
#[cfg(feature = "mesh")]
pub use tiering::{ColdOffloadPolicy, TierEngine, TierReport, TieringError, TieringPolicy};
pub use wal::{ActiveWal, WAL_MAGIC, WalEntry, WalError};
