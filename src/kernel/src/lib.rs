mod aggregate;
mod codec;
mod config;
mod event;
mod files;
mod filter;
mod journal;
mod lineage;
mod module;
mod runtime;

pub use aggregate::{
    AggregateError, AggregateQuery, AggregateResult, AggregateSpec, DistinctField, DistinctSketch,
    GroupCount, GroupField, GroupKey, HLL_PRECISION, HLL_REGISTERS, MAX_AGG_GROUPS,
    MAX_SPACE_SAVING_CAP, MAX_TOPK, MIN_SPACE_SAVING_CAP, PartialAggregate, SpaceSaving,
    TimeBucket, TopKItem, time_bucket_start,
};
pub use codec::{CloseCodec, Codec, CodecError, CodecId, Codecs, Extracted, Raw, Shape};
pub use config::{Config, ConfigError, KernelConfig, ModuleConfig, Settings};
pub use event::{
    Cursor, DedupKey, Draft, Event, IngressLane, InstanceName, Key, Kind, KindVersion, LabelError,
    MAX_PAYLOAD_BYTES, NameError, NodeId, Origin, Payload, Sequence, StoredEvent, StoredEventRef,
    Stream, StreamId, Timestamp, check_name, stream_bucket, stream_bucket_parts,
};
pub use files::{
    FileHash, FileMeta, FileReader, Files, LoadedFile, MediaHint, MemoryFiles, ReadSeek, SavedFile,
};
pub use filter::{
    BiTemporalView, ContextQuery, ContextWindow, DEFAULT_CONTEXT_MAX_TOTAL_ROWS,
    DEFAULT_MAX_SCAN_ROWS, DEFAULT_QUERY_TIMEOUT_MS, FilterError, FilterExpr, FilterQuery,
    MAX_FILTER_CONTEXT, MAX_FILTER_DEPTH, MAX_FILTER_NODES, MAX_REGEX_PATTERN_BYTES,
    MAX_STREAM_PREFIX_BYTES, QueryBudget, parse_node_id_hex, parse_origin_str, serde_opt_origin,
    serde_origin,
};
pub use journal::{
    Change, DeadLetter, JournalReader, JournalWriter, MemoryJournal, MemoryState, Query,
    ReplayOrder, State, StateArea, StorageError, StoreHealth, WarmVisit,
};
pub use lineage::{
    DEFAULT_LINEAGE_MAX_DEPTH, DEFAULT_LINEAGE_MAX_NODES, DEFAULT_LINEAGE_TIMEOUT_MS,
    LineageDirection, LineageEdge, LineageError, LineageGraph, LineageNode, LineageQuery,
    MAX_LINEAGE_DEPTH, MAX_LINEAGE_NODES, ORIGIN_SEQ_STRIDE, ORIGIN_SEQ_STRIDE_AREA,
    decode_stride_span, encode_stride_span, origin_stride_key, origin_stride_key_raw,
};
pub use module::{
    Actor, BatchView, Capabilities, CapabilityError, DeliveryMode, EmitError, ErrorClass,
    HandleOutcome, Interest, KindFilter, Manifest, ModuleContext, ModuleError, ModuleFailure,
    Registry, RegistryError, Request, StartPosition, Subscriber,
};
pub use runtime::{
    Activity, BuildError, CommandError, DynamicError, DynamicSession, Kernel, KernelClient,
    KernelHandle, KernelStatus, ModuleStatus, StopError, WriterStatus,
};
