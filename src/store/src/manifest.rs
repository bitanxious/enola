use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use kernel::{NodeId, Sequence, Timestamp};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::postings::{zstd_compress_tl, zstd_decompress_tl};

pub const REPLICA_BIT_LOCAL: u64 = 1 << 0;
pub const REPLICA_BIT_R2: u64 = 1 << 63;

const HASH_BUF_BYTES: usize = 256 << 10;
const SEG_ID_STRIDE: u64 = 1_024;
const SCHEMA_VERSION: i64 = 6;
const FILTER_BLOB_ZSTD_TAG: u8 = 0x31;
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const FILTER_ZSTD_MIN_BYTES: usize = 64;
const FILTER_ZSTD_LEVEL: i32 = 1;
const MAX_FILTER_BLOB_RAW_BYTES: usize = 16 << 20;
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS segments (
        seg_id INTEGER PRIMARY KEY,
        level INTEGER NOT NULL,
        bucket INTEGER,
        path TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        event_count INTEGER NOT NULL,
        min_seq INTEGER NOT NULL,
        max_seq INTEGER NOT NULL,
        earliest_at INTEGER NOT NULL,
        latest_at INTEGER NOT NULL,
        earliest_ingested_at INTEGER NOT NULL,
        latest_ingested_at INTEGER NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        live INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS segment_filters (
        seg_id INTEGER PRIMARY KEY,
        filter_blob BLOB NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_segments_live_level_bucket
        ON segments(live, level, bucket, seg_id);
    CREATE INDEX IF NOT EXISTS idx_segments_live_seq
        ON segments(live, min_seq, max_seq);
    CREATE INDEX IF NOT EXISTS idx_segments_live_time
        ON segments(live, earliest_at, latest_at);

    CREATE TABLE IF NOT EXISTS wal_sealed (
        wal_id INTEGER PRIMARY KEY,
        seg_id INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS packs (
        pack_id INTEGER PRIMARY KEY,
        path TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        entry_count INTEGER NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        live INTEGER NOT NULL DEFAULT 1
    );

    CREATE INDEX IF NOT EXISTS idx_packs_live
        ON packs(live, pack_id);

    CREATE TABLE IF NOT EXISTS dicts (
        dict_id BLOB PRIMARY KEY,
        path TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS segment_pack_refs (
        seg_id INTEGER NOT NULL,
        pack_id INTEGER NOT NULL,
        PRIMARY KEY (seg_id, pack_id)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_segment_pack_refs_pack
        ON segment_pack_refs(pack_id);

    CREATE TABLE IF NOT EXISTS remote_delete_queue (
        object_key TEXT PRIMARY KEY,
        eligible_after_ms INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_remote_delete_eligible
        ON remote_delete_queue(eligible_after_ms);
";
const MIGRATE_SEGMENTS_V4_TO_V5: &str = "
    INSERT OR IGNORE INTO segment_filters (seg_id, filter_blob)
    SELECT seg_id, filter_blob
    FROM segments
    WHERE length(filter_blob) > 0;

    DROP TABLE IF EXISTS segments_v5;
    CREATE TABLE segments_v5 (
        seg_id INTEGER PRIMARY KEY,
        level INTEGER NOT NULL,
        bucket INTEGER,
        path TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 BLOB NOT NULL,
        event_count INTEGER NOT NULL,
        min_seq INTEGER NOT NULL,
        max_seq INTEGER NOT NULL,
        earliest_at INTEGER NOT NULL,
        latest_at INTEGER NOT NULL,
        earliest_ingested_at INTEGER NOT NULL,
        latest_ingested_at INTEGER NOT NULL,
        replicas INTEGER NOT NULL DEFAULT 1,
        live INTEGER NOT NULL DEFAULT 1
    );

    INSERT INTO segments_v5 (
        seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
        min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
        latest_ingested_at, replicas, live
    )
    SELECT
        seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
        min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
        latest_ingested_at, replicas, live
    FROM segments;

    DROP TABLE segments;
    ALTER TABLE segments_v5 RENAME TO segments;

    CREATE INDEX IF NOT EXISTS idx_segments_live_level_bucket
        ON segments(live, level, bucket, seg_id);
    CREATE INDEX IF NOT EXISTS idx_segments_live_seq
        ON segments(live, min_seq, max_seq);
    CREATE INDEX IF NOT EXISTS idx_segments_live_time
        ON segments(live, earliest_at, latest_at);
";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    #[error("manifest io failed")]
    Io(#[from] std::io::Error),
    #[error("manifest database failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("manifest write fenced: active epoch {actual} is newer than writer epoch {writer}")]
    FencedEpoch { writer: u64, actual: u64 },
    #[error("lease conflict on partition {partition_id}")]
    LeaseConflict { partition_id: u16 },
    #[error("remote deletions are disabled for this manifest")]
    RemoteDeleteForbidden,
    #[error("corrupt manifest field: {0}")]
    Corrupt(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SegmentId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SegmentLevel {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionSpec {
    pub partition_id: u16,
    pub bucket_start: u8,
    pub bucket_end: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SegmentMeta {
    pub seg_id: SegmentId,
    pub level: SegmentLevel,
    pub bucket: Option<u8>,
    pub rel_path: String,
    pub epoch: u64,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
    pub event_count: u64,
    pub min_seq: Sequence,
    pub max_seq: Sequence,
    pub earliest_at: Timestamp,
    pub latest_at: Timestamp,
    pub earliest_ingested_at: Timestamp,
    pub latest_ingested_at: Timestamp,
    pub replicas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackMeta {
    pub pack_id: PackId,
    pub rel_path: String,
    pub epoch: u64,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
    pub entry_count: u32,
    pub replicas: u64,
    #[serde(default)]
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DictMeta {
    pub dict_id: [u8; 8],
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
    pub replicas: u64,
    #[serde(default)]
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestSnapshot {
    pub partition: PartitionSpec,
    pub epoch: u64,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_assigned_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters_sha256: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_sha256: Option<[u8; 32]>,
    pub segments: Vec<SegmentMeta>,
    #[serde(default)]
    pub packs: Vec<PackMeta>,
    #[serde(default)]
    pub dicts: Vec<DictMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segment_pack_refs: Vec<(SegmentId, PackId)>,
}

/// Consistent point-in-time manifest snapshot paired with encoded segment filters and pack refs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotWithFilters {
    pub snapshot: ManifestSnapshot,
    pub segment_filters: Vec<(SegmentId, Vec<u8>)>,
    pub segment_pack_refs: Vec<(SegmentId, PackId)>,
    pub last_snapshot_sha256: Option<[u8; 32]>,
}

/// Boot recovery metadata atomically recorded when a [`Store`](crate::Store) opens a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    pub was_clean: bool,
    pub boot_gen: u64,
    pub seg_id_floor: u64,
}

/// Output descriptor for a newly added segment inside [`ManifestDb::commit_compaction_with_refs`].
pub struct CompactionAddEntry<'a> {
    pub meta: &'a SegmentMeta,
    pub filter_blob: &'a [u8],
    pub explicit_pack_ids: &'a [PackId],
    pub inherit_from: &'a [SegmentId],
}

/// Result of an atomic retention drop commit in [`ManifestDb::commit_retention_drop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionDropOutcome {
    pub generation: u64,
    pub queued_remote_deletes: usize,
}

/// Result of an atomic orphan pack retirement commit in [`ManifestDb::commit_pack_retirements`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackRetirementOutcome {
    pub generation: u64,
    pub retired_packs: usize,
    pub queued_remote_deletes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionLease {
    pub partition_id: u16,
    pub holder: NodeId,
    pub epoch: u64,
    pub etag: String,
}

pub trait LeaseStore: Send + Sync + 'static {
    fn get(&self, partition_id: u16) -> Result<Option<PartitionLease>, ManifestError>;

    fn acquire_or_promote(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError>;
}

#[derive(Default)]
pub struct MemoryLeaseStore {
    leases: Mutex<HashMap<u16, PartitionLease>>,
}

type UnlinkHook = Arc<dyn Fn(SegmentId) + Send + Sync>;

struct LeaseSlot {
    count: usize,
    retired_path: Option<PathBuf>,
}

pub struct LeaseTable {
    slots: Mutex<HashMap<SegmentId, LeaseSlot>>,
    on_unlink: Mutex<Option<UnlinkHook>>,
}

pub struct SegmentLease {
    seg_id: SegmentId,
    table: Arc<LeaseTable>,
}

pub struct ManifestDb {
    conn: Mutex<Connection>,
    read_conn: Mutex<Connection>,
    partition: PartitionSpec,
    next_segment_id: AtomicU64,
    seg_id_hi: AtomicU64,
    next_pack_id: AtomicU64,
    live_pack_count: AtomicUsize,
    has_any_pack_refs: AtomicBool,
    live_dict_count: AtomicUsize,
    pending_purges: Mutex<Vec<SegmentId>>,
}

impl fmt::Display for PackId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Default for PartitionSpec {
    fn default() -> Self {
        Self {
            partition_id: 0,
            bucket_start: 0,
            bucket_end: u8::MAX,
        }
    }
}

impl PartitionSpec {
    pub const fn contains_bucket(self, bucket: u8) -> bool {
        bucket >= self.bucket_start && bucket <= self.bucket_end
    }
}

impl SegmentLevel {
    pub(crate) const fn from_i64(val: i64) -> Option<Self> {
        match val {
            0 => Some(Self::L0),
            1 => Some(Self::L1),
            2 => Some(Self::L2),
            3 => Some(Self::L3),
            _ => None,
        }
    }
}

impl LeaseStore for MemoryLeaseStore {
    fn get(&self, partition_id: u16) -> Result<Option<PartitionLease>, ManifestError> {
        Ok(self.leases.lock().get(&partition_id).cloned())
    }

    fn acquire_or_promote(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError> {
        let mut leases = self.leases.lock();
        match (leases.get(&partition_id), expected_etag) {
            (None, None) => {
                let lease = PartitionLease {
                    partition_id,
                    holder,
                    epoch: 1,
                    etag: "epoch-1".to_owned(),
                };
                leases.insert(partition_id, lease.clone());
                Ok(lease)
            }
            (Some(current), Some(expected)) if current.etag == expected => {
                let next_epoch = current.epoch.saturating_add(1);
                let lease = PartitionLease {
                    partition_id,
                    holder,
                    epoch: next_epoch,
                    etag: format!("epoch-{next_epoch}"),
                };
                leases.insert(partition_id, lease.clone());
                Ok(lease)
            }
            _ => Err(ManifestError::LeaseConflict { partition_id }),
        }
    }
}

impl LeaseTable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::default(),
            on_unlink: Mutex::new(None),
        })
    }

    pub fn set_unlink_hook(&self, hook: UnlinkHook) {
        *self.on_unlink.lock() = Some(hook);
    }

    pub(crate) fn is_retired(&self, seg_id: SegmentId) -> bool {
        self.slots
            .lock()
            .get(&seg_id)
            .is_some_and(|slot| slot.retired_path.is_some())
    }

    pub fn acquire(self: &Arc<Self>, seg_id: SegmentId) -> SegmentLease {
        let mut slots = self.slots.lock();
        let slot = slots.entry(seg_id).or_insert(LeaseSlot {
            count: 0,
            retired_path: None,
        });
        slot.count = slot.count.saturating_add(1);
        SegmentLease {
            seg_id,
            table: Arc::clone(self),
        }
    }

    /// Acquires leases for all provided segment ids while holding the lease table lock once.
    pub fn acquire_batch(
        self: &Arc<Self>,
        seg_ids: impl IntoIterator<Item = SegmentId>,
    ) -> Vec<SegmentLease> {
        let iter = seg_ids.into_iter();
        let (lower, _) = iter.size_hint();
        let mut leases = Vec::with_capacity(lower);
        let mut slots = self.slots.lock();
        for seg_id in iter {
            let slot = slots.entry(seg_id).or_insert(LeaseSlot {
                count: 0,
                retired_path: None,
            });
            slot.count = slot.count.saturating_add(1);
            leases.push(SegmentLease {
                seg_id,
                table: Arc::clone(self),
            });
        }
        leases
    }

    pub fn retire(&self, seg_id: SegmentId, abs_path: PathBuf) -> bool {
        let unlink_now = {
            let mut slots = self.slots.lock();
            if let Some(slot) = slots.get_mut(&seg_id) {
                if slot.count > 0 {
                    slot.retired_path = Some(abs_path);
                    None
                } else {
                    slots.remove(&seg_id);
                    Some(abs_path)
                }
            } else {
                Some(abs_path)
            }
        };
        if let Some(path) = unlink_now {
            let removed = match fs::remove_file(&path) {
                Ok(()) => true,
                Err(err) => err.kind() == std::io::ErrorKind::NotFound,
            };
            if removed {
                self.notify_unlinked(seg_id);
            }
            return removed;
        }
        false
    }

    fn release(&self, seg_id: SegmentId) {
        let unlink_path = {
            let mut slots = self.slots.lock();
            let mut remove_key = false;
            let mut path = None;
            if let Some(slot) = slots.get_mut(&seg_id) {
                slot.count = slot.count.saturating_sub(1);
                if slot.count == 0 {
                    path = slot.retired_path.take();
                    remove_key = true;
                }
            }
            if remove_key {
                slots.remove(&seg_id);
            }
            path
        };
        if let Some(path) = unlink_path {
            let removed = match fs::remove_file(&path) {
                Ok(()) => true,
                Err(err) => err.kind() == std::io::ErrorKind::NotFound,
            };
            if removed {
                self.notify_unlinked(seg_id);
            }
        }
    }

    fn notify_unlinked(&self, seg_id: SegmentId) {
        let hook = self.on_unlink.lock().clone();
        if let Some(cb) = hook {
            cb(seg_id);
        }
    }
}

impl Drop for SegmentLease {
    fn drop(&mut self) {
        self.table.release(self.seg_id);
    }
}

impl SegmentLease {
    pub const fn seg_id(&self) -> SegmentId {
        self.seg_id
    }
}

impl ManifestDb {
    pub fn open(
        path: &Path,
        partition: PartitionSpec,
        initial_epoch: u64,
    ) -> Result<Self, ManifestError> {
        if partition.bucket_start > partition.bucket_end {
            return Err(ManifestError::Corrupt("invalid partition bucket range"));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -1024;
             PRAGMA journal_size_limit = 8388608;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(ManifestError::Corrupt("unsupported newer manifest schema"));
        }
        if version != SCHEMA_VERSION {
            if version == 0 {
                conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
            }
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            if version > 0 && version < 4 && !table_has_column(&tx, "packs", "created_at_ms")? {
                tx.execute(
                    "ALTER TABLE packs ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0",
                    [],
                )?;
            }
            if version > 0 && version < 5 && table_has_column(&tx, "segments", "filter_blob")? {
                tx.execute_batch(MIGRATE_SEGMENTS_V4_TO_V5)?;
            }
            init_meta(&tx, partition, initial_epoch.max(1))?;
            tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
            tx.commit()?;
        }
        if version > 0 {
            let stored_pid = get_meta_u64(&conn, "partition_id")?;
            let stored_start = get_meta_u64(&conn, "bucket_start")?;
            let stored_end = get_meta_u64(&conn, "bucket_end")?;
            if stored_pid != u64::from(partition.partition_id)
                || stored_start != u64::from(partition.bucket_start)
                || stored_end != u64::from(partition.bucket_end)
            {
                return Err(ManifestError::Corrupt("partition spec mismatch"));
            }
        }
        let stored_next = get_meta_u64(&conn, "next_segment_id")?;
        let max_seg: u64 = conn
            .query_row("SELECT COALESCE(MAX(seg_id), 0) FROM segments", [], |row| {
                row.get::<_, i64>(0)
            })?
            .cast_unsigned();
        let next_id = stored_next.max(max_seg.saturating_add(1)).max(1);
        let stored_next_pack = get_meta_u64(&conn, "next_pack_id").unwrap_or(1);
        let max_pack: u64 = conn
            .query_row("SELECT COALESCE(MAX(pack_id), 0) FROM packs", [], |row| {
                row.get::<_, i64>(0)
            })?
            .cast_unsigned();
        let next_pack = stored_next_pack.max(max_pack.saturating_add(1)).max(1);
        let live_pack_count =
            query_count_usize(&conn, "SELECT COUNT(*) FROM packs WHERE live = 1")?;
        let has_any_pack_refs = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM segment_pack_refs LIMIT 1)",
            [],
            |row| row.get::<_, i64>(0),
        )? != 0;
        let live_dict_count = query_count_usize(&conn, "SELECT COUNT(*) FROM dicts")?;
        let read_conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        read_conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -1024;
             PRAGMA journal_size_limit = 8388608;",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            read_conn: Mutex::new(read_conn),
            partition,
            next_segment_id: AtomicU64::new(next_id),
            seg_id_hi: AtomicU64::new(next_id),
            next_pack_id: AtomicU64::new(next_pack),
            live_pack_count: AtomicUsize::new(live_pack_count),
            has_any_pack_refs: AtomicBool::new(has_any_pack_refs),
            live_dict_count: AtomicUsize::new(live_dict_count),
            pending_purges: Mutex::new(Vec::new()),
        })
    }

    /// Opens an existing `manifest.db`, reading its stored [`PartitionSpec`] from `meta`.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, ManifestError> {
        let path = path.as_ref();
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let pid = get_meta_u64_optional(&conn, "partition_id")?.unwrap_or(0);
        let b_start = get_meta_u64_optional(&conn, "bucket_start")?.unwrap_or(0);
        let b_end = get_meta_u64_optional(&conn, "bucket_end")?.unwrap_or(u64::from(u8::MAX));
        let partition = PartitionSpec {
            partition_id: u16::try_from(pid)
                .map_err(|_| ManifestError::Corrupt("invalid partition_id meta"))?,
            bucket_start: u8::try_from(b_start)
                .map_err(|_| ManifestError::Corrupt("invalid bucket_start meta"))?,
            bucket_end: u8::try_from(b_end)
                .map_err(|_| ManifestError::Corrupt("invalid bucket_end meta"))?,
        };
        drop(conn);
        Self::open(path, partition, 1)
    }

    /// Atomically starts a [`Store`](crate::Store) boot session, advancing `boot_gen`,
    /// reserving the initial hi-lo segment id window, and clearing `clean_shutdown`.
    pub fn begin_store_boot(&self) -> Result<BootState, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let was_clean = get_meta_u64_optional(&tx, "clean_shutdown")?.unwrap_or(0) == 1;
        let prev_gen = get_meta_u64_optional(&tx, "boot_gen")?.unwrap_or(0);
        let boot_gen = prev_gen.saturating_add(1).max(1);
        let stored_next = get_meta_u64_optional(&tx, "next_segment_id")?.unwrap_or(1);
        let cur_next = self.next_segment_id.load(Ordering::Acquire);
        let seg_id_floor = cur_next.max(stored_next).max(1);
        let new_hi = seg_id_floor.saturating_add(SEG_ID_STRIDE);
        set_meta_u64(&tx, "clean_shutdown", 0)?;
        set_meta_u64(&tx, "boot_gen", boot_gen)?;
        set_meta_u64(&tx, "next_segment_id", new_hi)?;
        tx.commit()?;
        self.next_segment_id
            .fetch_max(seg_id_floor, Ordering::AcqRel);
        self.seg_id_hi.fetch_max(new_hi, Ordering::AcqRel);
        Ok(BootState {
            was_clean,
            boot_gen,
            seg_id_floor,
        })
    }

    /// Flushes deferred retired segment purges and marks the manifest cleanly shut down.
    pub fn mark_clean_shutdown(&self) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let drained_purges = self.drain_pending_purges_into_tx(&tx)?;
        if let Err(err) = set_meta_u64(&tx, "clean_shutdown", 1) {
            self.requeue_pending_purges(drained_purges);
            return Err(err);
        }
        if let Err(err) = tx.commit() {
            self.requeue_pending_purges(drained_purges);
            return Err(ManifestError::Sqlite(err));
        }
        Ok(())
    }

    pub fn advance_pack_id(&self, min_next: u64) {
        self.next_pack_id
            .fetch_max(min_next.max(1), Ordering::AcqRel);
    }

    /// Returns the persisted `max_assigned_seq` watermark from `meta` without scanning `segments`.
    pub fn meta_max_assigned_seq(&self) -> Result<u64, ManifestError> {
        let conn = self.read_conn.lock();
        Ok(get_meta_u64_optional(&conn, "max_assigned_seq")?.unwrap_or(0))
    }

    pub fn max_assigned_sequence(&self) -> Result<Option<Sequence>, ManifestError> {
        let conn = self.read_conn.lock();
        let meta_val = get_meta_u64(&conn, "max_assigned_seq").unwrap_or(0);
        let seg_val: u64 = conn
            .query_row(
                "SELECT COALESCE(MAX(max_seq), 0) FROM segments WHERE live = 1",
                [],
                |row| row.get::<_, i64>(0),
            )?
            .cast_unsigned();
        let highest = meta_val.max(seg_val);
        Ok(NonZeroU64::new(highest).map(Sequence::new))
    }

    pub const fn partition(&self) -> PartitionSpec {
        self.partition
    }

    /// Returns the number of live packs without acquiring any `SQLite` lock.
    pub fn live_pack_count(&self) -> usize {
        self.live_pack_count.load(Ordering::Acquire)
    }

    /// Returns the number of registered compression dictionaries without acquiring any `SQLite` lock.
    pub fn live_dict_count(&self) -> usize {
        self.live_dict_count.load(Ordering::Acquire)
    }

    pub fn epoch(&self) -> Result<u64, ManifestError> {
        let conn = self.read_conn.lock();
        get_meta_u64(&conn, "epoch")
    }

    pub fn generation(&self) -> Result<u64, ManifestError> {
        let conn = self.read_conn.lock();
        get_meta_u64(&conn, "manifest_gen")
    }

    pub fn set_epoch(&self, next_epoch: u64) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = get_meta_u64(&tx, "epoch")?;
        if next_epoch < current {
            return Err(ManifestError::FencedEpoch {
                writer: next_epoch,
                actual: current,
            });
        }
        set_meta_u64(&tx, "epoch", next_epoch)?;
        tx.commit()?;
        Ok(())
    }

    pub fn alloc_segment_id(&self) -> SegmentId {
        let id = self.next_segment_id.fetch_add(1, Ordering::AcqRel);
        let needed = id.saturating_add(1);
        if needed >= self.seg_id_hi.load(Ordering::Acquire) {
            self.reserve_segment_id_window(needed);
        }
        SegmentId(id)
    }

    fn reserve_segment_id_window(&self, needed: u64) {
        let mut conn = self.conn.lock();
        let current_hi = self.seg_id_hi.load(Ordering::Acquire);
        if needed < current_hi {
            return;
        }
        let cur = self
            .next_segment_id
            .load(Ordering::Acquire)
            .max(needed)
            .max(current_hi);
        let new_hi = cur.saturating_add(SEG_ID_STRIDE);
        let persisted = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(ManifestError::Sqlite)
            .and_then(|tx| {
                set_meta_u64(&tx, "next_segment_id", new_hi)?;
                tx.commit()?;
                Ok(())
            });
        if persisted.is_ok() {
            self.seg_id_hi.fetch_max(new_hi, Ordering::AcqRel);
        }
    }

    pub fn alloc_pack_id(&self) -> PackId {
        PackId(self.next_pack_id.fetch_add(1, Ordering::AcqRel))
    }

    pub fn commit_sealed_pack(
        &self,
        writer_epoch: u64,
        pack: &PackMeta,
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        tx.execute(
            "INSERT INTO packs (
                pack_id, path, epoch, size_bytes, sha256, entry_count, replicas, created_at_ms, live
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
            params![
                pack.pack_id.0.cast_signed(),
                pack.rel_path,
                pack.epoch.cast_signed(),
                pack.size_bytes.cast_signed(),
                pack.sha256.as_slice(),
                i64::from(pack.entry_count),
                pack.replicas.cast_signed(),
                pack.created_at_ms,
            ],
        )?;
        let next_id = self
            .next_pack_id
            .load(Ordering::Acquire)
            .max(pack.pack_id.0.saturating_add(1));
        set_meta_u64(&tx, "next_pack_id", next_id)?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        self.live_pack_count.fetch_add(1, Ordering::Release);
        Ok(generation)
    }

    pub fn set_pack_created_at_ms(
        &self,
        pack_id: PackId,
        created_at_ms: i64,
    ) -> Result<(), ManifestError> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE packs SET created_at_ms = ?1 WHERE pack_id = ?2",
            params![created_at_ms, pack_id.0.cast_signed()],
        )?;
        Ok(())
    }

    pub fn commit_dict(&self, writer_epoch: u64, dict: &DictMeta) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        tx.execute(
            "INSERT OR REPLACE INTO dicts (
                dict_id, path, size_bytes, sha256, replicas, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                dict.dict_id.as_slice(),
                dict.rel_path,
                dict.size_bytes.cast_signed(),
                dict.sha256.as_slice(),
                dict.replicas.cast_signed(),
                dict.created_at_ms,
            ],
        )?;
        let dict_count = query_count_usize(&tx, "SELECT COUNT(*) FROM dicts")?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        self.live_dict_count.store(dict_count, Ordering::Release);
        Ok(generation)
    }

    pub fn update_dict_replicas(
        &self,
        dict_id: [u8; 8],
        replicas: u64,
    ) -> Result<(), ManifestError> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE dicts SET replicas = ?1 WHERE dict_id = ?2",
            params![replicas.cast_signed(), dict_id.as_slice()],
        )?;
        Ok(())
    }

    pub fn live_dicts(&self) -> Result<Vec<DictMeta>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT dict_id, path, size_bytes, sha256, replicas, created_at_ms
             FROM dicts
             ORDER BY created_at_ms ASC, dict_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_dict)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn update_pack_replicas_fenced(
        &self,
        writer_epoch: u64,
        pack_id: PackId,
        replicas: u64,
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        tx.execute(
            "UPDATE packs SET replicas = ?1 WHERE pack_id = ?2",
            params![replicas.cast_signed(), pack_id.0.cast_signed()],
        )?;
        let gen_id = bump_generation(&tx)?;
        tx.commit()?;
        Ok(gen_id)
    }

    pub fn update_segment_replicas_fenced(
        &self,
        writer_epoch: u64,
        seg_id: SegmentId,
        replicas: u64,
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        tx.execute(
            "UPDATE segments SET replicas = ?1 WHERE seg_id = ?2",
            params![replicas.cast_signed(), seg_id.0.cast_signed()],
        )?;
        let gen_id = bump_generation(&tx)?;
        tx.commit()?;
        Ok(gen_id)
    }

    pub fn update_pack_replicas(
        &self,
        pack_id: PackId,
        replicas: u64,
    ) -> Result<(), ManifestError> {
        let epoch = self.epoch()?;
        let _ = self.update_pack_replicas_fenced(epoch, pack_id, replicas)?;
        Ok(())
    }

    pub fn update_segment_replicas(
        &self,
        seg_id: SegmentId,
        replicas: u64,
    ) -> Result<(), ManifestError> {
        let epoch = self.epoch()?;
        let _ = self.update_segment_replicas_fenced(epoch, seg_id, replicas)?;
        Ok(())
    }

    pub fn retire_pack(&self, writer_epoch: u64, pack_id: PackId) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        let changed = tx.execute(
            "UPDATE packs SET live = 0 WHERE pack_id = ?1 AND live = 1",
            params![pack_id.0.cast_signed()],
        )?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        if changed > 0 {
            self.live_pack_count.fetch_sub(changed, Ordering::Release);
        }
        Ok(generation)
    }

    pub fn live_packs(&self) -> Result<Vec<PackMeta>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT pack_id, path, epoch, size_bytes, sha256, entry_count, replicas, created_at_ms
             FROM packs
             WHERE live = 1
             ORDER BY pack_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_pack)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn known_pack_ids(&self) -> Result<HashSet<PackId>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached("SELECT pack_id FROM packs")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut set = HashSet::new();
        for row in rows {
            set.insert(PackId(row?.cast_unsigned()));
        }
        Ok(set)
    }

    pub fn sealed_wals(&self) -> Result<HashSet<u64>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached("SELECT wal_id FROM wal_sealed")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut set = HashSet::new();
        for row in rows {
            set.insert(row?.cast_unsigned());
        }
        Ok(set)
    }

    pub fn prune_sealed_wals(&self, keep_min_wal_id: u64) -> Result<(), ManifestError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM wal_sealed WHERE wal_id < ?1",
            params![keep_min_wal_id.cast_signed()],
        )?;
        Ok(())
    }

    pub fn commit_sealed_wal(
        &self,
        writer_epoch: u64,
        wal_id: u64,
        segment: &SegmentMeta,
        filter_blob: &[u8],
    ) -> Result<u64, ManifestError> {
        self.commit_sealed_wal_batch(writer_epoch, &[(wal_id, segment, filter_blob)])
    }

    pub fn commit_sealed_wal_batch(
        &self,
        writer_epoch: u64,
        entries: &[(u64, &SegmentMeta, &[u8])],
    ) -> Result<u64, ManifestError> {
        let with_refs: Vec<(u64, &SegmentMeta, &[u8], &[PackId])> = entries
            .iter()
            .map(|&(wal_id, seg, filter)| (wal_id, seg, filter, &[][..]))
            .collect();
        self.commit_sealed_wal_batch_with_refs(writer_epoch, &with_refs)
    }

    /// Atomically commits sealed WAL segments along with their referenced pack IDs.
    pub fn commit_sealed_wal_batch_with_refs(
        &self,
        writer_epoch: u64,
        entries: &[(u64, &SegmentMeta, &[u8], &[PackId])],
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        if entries.is_empty() {
            return get_meta_u64(&tx, "manifest_gen");
        }
        let prev_max = get_meta_u64(&tx, "max_assigned_seq").unwrap_or(0);
        let mut max_seq_seen = prev_max;
        let mut max_seg_id = 0u64;
        let mut added_pack_refs = false;
        {
            let mut wal_stmt =
                tx.prepare_cached("INSERT INTO wal_sealed (wal_id, seg_id) VALUES (?1, ?2)")?;
            let mut ref_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO segment_pack_refs (seg_id, pack_id) VALUES (?1, ?2)",
            )?;
            for &(wal_id, segment, filter_blob, pack_ids) in entries {
                wal_stmt.execute(params![
                    wal_id.cast_signed(),
                    segment.seg_id.0.cast_signed()
                ])?;
                insert_segment(&tx, segment, filter_blob)?;
                if !pack_ids.is_empty() {
                    added_pack_refs = true;
                }
                for &pack_id in pack_ids {
                    ref_stmt.execute(params![
                        segment.seg_id.0.cast_signed(),
                        pack_id.0.cast_signed()
                    ])?;
                }
                max_seq_seen = max_seq_seen.max(segment.max_seq.get());
                max_seg_id = max_seg_id.max(segment.seg_id.0);
            }
        }
        if max_seq_seen > prev_max {
            set_meta_u64(&tx, "max_assigned_seq", max_seq_seen)?;
        }
        let next_id = self
            .next_segment_id
            .load(Ordering::Acquire)
            .max(self.seg_id_hi.load(Ordering::Acquire))
            .max(max_seg_id.saturating_add(1));
        set_meta_u64(&tx, "next_segment_id", next_id)?;
        let generation = bump_generation(&tx)?;
        let drained_purges = self.drain_pending_purges_into_tx(&tx)?;
        if let Err(err) = tx.commit() {
            self.requeue_pending_purges(drained_purges);
            return Err(ManifestError::Sqlite(err));
        }
        if added_pack_refs {
            self.has_any_pack_refs.store(true, Ordering::Release);
        }
        self.seg_id_hi.fetch_max(next_id, Ordering::AcqRel);
        Ok(generation)
    }

    pub fn commit_compaction(
        &self,
        writer_epoch: u64,
        retire: &[SegmentId],
        add: &[(&SegmentMeta, &[u8])],
    ) -> Result<u64, ManifestError> {
        let entries: Vec<CompactionAddEntry<'_>> = add
            .iter()
            .map(|&(meta, filter_blob)| CompactionAddEntry {
                meta,
                filter_blob,
                explicit_pack_ids: &[],
                inherit_from: &[],
            })
            .collect();
        self.commit_compaction_with_refs(writer_epoch, retire, &entries)
    }

    /// Atomically commits a compaction step, preserving exact per-output `segment_pack_refs`
    /// (inherited from `inherit_from` and/or explicitly provided) before deleting retired rows.
    pub fn commit_compaction_with_refs(
        &self,
        writer_epoch: u64,
        retire: &[SegmentId],
        add: &[CompactionAddEntry<'_>],
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        let mut max_added = 0u64;
        let mut max_seq_seen = get_meta_u64(&tx, "max_assigned_seq").unwrap_or(0);
        {
            let mut retire_stmt = tx.prepare_cached(
                "UPDATE segments SET live = 0 WHERE seg_id = ?1 AND live = 1 RETURNING max_seq",
            )?;
            let mut del_filter_stmt =
                tx.prepare_cached("DELETE FROM segment_filters WHERE seg_id = ?1")?;
            for &old in retire {
                let old_max: Option<i64> = retire_stmt
                    .query_row(params![old.0.cast_signed()], |row| row.get(0))
                    .optional()?;
                let Some(old_max) = old_max else {
                    return Err(ManifestError::Corrupt("compaction input already retired"));
                };
                max_seq_seen = max_seq_seen.max(old_max.cast_unsigned());
                del_filter_stmt.execute(params![old.0.cast_signed()])?;
            }
        }
        let has_explicit_refs = add.iter().any(|entry| !entry.explicit_pack_ids.is_empty());
        let may_have_pack_refs = self.live_pack_count.load(Ordering::Acquire) > 0
            || self.has_any_pack_refs.load(Ordering::Acquire)
            || has_explicit_refs;
        if may_have_pack_refs {
            let mut inherit_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO segment_pack_refs (seg_id, pack_id)
                 SELECT ?1, pack_id FROM segment_pack_refs WHERE seg_id = ?2",
            )?;
            let mut explicit_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO segment_pack_refs (seg_id, pack_id) VALUES (?1, ?2)",
            )?;
            for entry in add {
                insert_segment(&tx, entry.meta, entry.filter_blob)?;
                let new_id = entry.meta.seg_id.0.cast_signed();
                for &src_id in entry.inherit_from {
                    inherit_stmt.execute(params![new_id, src_id.0.cast_signed()])?;
                }
                for &pack_id in entry.explicit_pack_ids {
                    explicit_stmt.execute(params![new_id, pack_id.0.cast_signed()])?;
                }
                max_added = max_added.max(entry.meta.seg_id.0);
                max_seq_seen = max_seq_seen.max(entry.meta.max_seq.get());
            }
            let mut del_ref_stmt =
                tx.prepare_cached("DELETE FROM segment_pack_refs WHERE seg_id = ?1")?;
            for &old in retire {
                del_ref_stmt.execute(params![old.0.cast_signed()])?;
            }
        } else {
            for entry in add {
                insert_segment(&tx, entry.meta, entry.filter_blob)?;
                max_added = max_added.max(entry.meta.seg_id.0);
                max_seq_seen = max_seq_seen.max(entry.meta.max_seq.get());
            }
        }
        set_meta_u64(&tx, "max_assigned_seq", max_seq_seen)?;
        let next_id = self
            .next_segment_id
            .load(Ordering::Acquire)
            .max(self.seg_id_hi.load(Ordering::Acquire))
            .max(max_added.saturating_add(1));
        set_meta_u64(&tx, "next_segment_id", next_id)?;
        let generation = bump_generation(&tx)?;
        let drained_purges = self.drain_pending_purges_into_tx(&tx)?;
        if let Err(err) = tx.commit() {
            self.requeue_pending_purges(drained_purges);
            return Err(ManifestError::Sqlite(err));
        }
        if has_explicit_refs {
            self.has_any_pack_refs.store(true, Ordering::Release);
        }
        self.seg_id_hi.fetch_max(next_id, Ordering::AcqRel);
        Ok(generation)
    }

    /// Enqueues a retired segment id for deferred manifest row deletion without performing I/O.
    pub fn enqueue_retired_purge(&self, seg_id: SegmentId) {
        self.pending_purges.lock().push(seg_id);
    }

    /// Flushes all deferred retired segment purges in a single `SQLite` transaction.
    pub fn flush_pending_purges(&self) -> Result<(), ManifestError> {
        if self.pending_purges.lock().is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let drained_purges = self.drain_pending_purges_into_tx(&tx)?;
        if drained_purges.is_empty() {
            return Ok(());
        }
        if let Err(err) = tx.commit() {
            self.requeue_pending_purges(drained_purges);
            return Err(ManifestError::Sqlite(err));
        }
        Ok(())
    }

    pub fn purge_retired(&self, seg_ids: &[SegmentId]) -> Result<(), ManifestError> {
        if seg_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        delete_retired_segments(&tx, seg_ids)?;
        tx.commit()?;
        Ok(())
    }

    /// Reclaims up to 256 freelist pages and truncates the WAL file on a best-effort basis,
    /// ignoring busy errors so concurrent readers are never blocked.
    pub(crate) fn incremental_vacuum_and_checkpoint(&self) {
        let conn = self.conn.lock();
        let _ = conn.execute_batch("PRAGMA busy_timeout = 0;");
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(256);");
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
        let _ = conn.execute_batch("PRAGMA busy_timeout = 5000;");
    }

    pub fn live_segments(&self) -> Result<Vec<SegmentMeta>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                    min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                    latest_ingested_at, replicas
             FROM segments
             WHERE live = 1
             ORDER BY level DESC, bucket ASC, seg_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_segment)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Scans all live segment metadata sequentially without sorting or joining `segment_filters`.
    pub fn live_segments_unordered(&self) -> Result<Vec<SegmentMeta>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                    min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                    latest_ingested_at, replicas
             FROM segments
             WHERE live = 1",
        )?;
        let rows = stmt.query_map([], row_to_segment)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn live_segments_with_filters(&self) -> Result<Vec<(SegmentMeta, Vec<u8>)>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT s.seg_id, s.level, s.bucket, s.path, s.epoch, s.size_bytes, s.sha256,
                    s.event_count, s.min_seq, s.max_seq, s.earliest_at, s.latest_at,
                    s.earliest_ingested_at, s.latest_ingested_at, s.replicas,
                    COALESCE(f.filter_blob, X'')
             FROM segments s
             LEFT JOIN segment_filters f ON f.seg_id = s.seg_id
             WHERE s.live = 1
             ORDER BY s.level DESC, s.bucket ASC, s.seg_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_segment_with_filter)?;
        let mut out = Vec::new();
        for row in rows {
            let (meta, raw_blob) = row?;
            out.push((meta, load_filter_blob(raw_blob)?));
        }
        Ok(out)
    }

    /// Loads non-empty encoded segment filters for the requested segment ids from `segment_filters`.
    pub fn filter_blobs_for(
        &self,
        seg_ids: &[SegmentId],
    ) -> Result<HashMap<SegmentId, Vec<u8>>, ManifestError> {
        if seg_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = self.read_conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let mut out = HashMap::with_capacity(seg_ids.len());
        {
            let mut stmt =
                tx.prepare_cached("SELECT filter_blob FROM segment_filters WHERE seg_id = ?1")?;
            for &seg_id in seg_ids {
                if let Some(blob) = stmt
                    .query_row(params![seg_id.0.cast_signed()], |row| {
                        row.get::<_, Vec<u8>>(0)
                    })
                    .optional()?
                    && !blob.is_empty()
                {
                    out.insert(seg_id, load_filter_blob(blob)?);
                }
            }
        }
        tx.commit()?;
        Ok(out)
    }

    pub fn retired_paths(&self) -> Result<Vec<(SegmentId, String)>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached("SELECT seg_id, path FROM segments WHERE live = 0")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                SegmentId(row.get::<_, i64>(0)?.cast_unsigned()),
                row.get::<_, String>(1)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn max_sequence(&self) -> Result<Option<Sequence>, ManifestError> {
        let conn = self.read_conn.lock();
        let max_val: Option<i64> = conn
            .query_row(
                "SELECT MAX(max_seq) FROM segments WHERE live = 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(max_val.and_then(|v| NonZeroU64::new(v.cast_unsigned()).map(Sequence::new)))
    }

    pub fn snapshot(&self) -> Result<ManifestSnapshot, ManifestError> {
        let mut conn = self.read_conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let epoch = get_meta_u64(&tx, "epoch")?;
        let generation = get_meta_u64(&tx, "manifest_gen")?;
        let meta_max_seq = get_meta_u64_optional(&tx, "max_assigned_seq")?.unwrap_or(0);
        let retention_floor = get_meta_u64_optional(&tx, "retention_floor_seq")?.unwrap_or(0);
        let last_snapshot_sha256 = get_meta_sha256_optional(&tx, "last_snapshot_sha256")?;
        let segments = query_live_segments(&tx)?;
        let packs = query_live_packs(&tx)?;
        let dicts = query_live_dicts(&tx)?;
        let segment_pack_refs = query_live_segment_pack_refs(&tx)?;
        tx.commit()?;
        let max_seg_seq = segments.iter().map(|s| s.max_seq.get()).max().unwrap_or(0);
        let max_assigned = meta_max_seq.max(max_seg_seq);
        Ok(ManifestSnapshot {
            partition: self.partition,
            epoch,
            generation,
            max_assigned_seq: Some(max_assigned),
            retention_floor_seq: (retention_floor > 0).then_some(retention_floor),
            filters_rel_path: None,
            filters_sha256: None,
            prev_checkpoint_sha256: last_snapshot_sha256,
            segments,
            packs,
            dicts,
            segment_pack_refs,
        })
    }

    /// Reads a consistent point-in-time manifest snapshot along with segment filters and pack refs
    /// inside a single `Deferred` `SQLite` read transaction.
    pub fn snapshot_with_filters(&self) -> Result<SnapshotWithFilters, ManifestError> {
        let mut conn = self.read_conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let epoch = get_meta_u64(&tx, "epoch")?;
        let generation = get_meta_u64(&tx, "manifest_gen")?;
        let meta_max_seq = get_meta_u64_optional(&tx, "max_assigned_seq")?.unwrap_or(0);
        let retention_floor = get_meta_u64_optional(&tx, "retention_floor_seq")?.unwrap_or(0);
        let last_snapshot_sha256 = get_meta_sha256_optional(&tx, "last_snapshot_sha256")?;
        let segments = query_live_segments(&tx)?;
        let packs = query_live_packs(&tx)?;
        let dicts = query_live_dicts(&tx)?;
        let mut segment_filters = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT f.seg_id, f.filter_blob
                 FROM segment_filters f
                 INNER JOIN segments s ON s.seg_id = f.seg_id
                 WHERE s.live = 1 AND length(f.filter_blob) > 0
                 ORDER BY f.seg_id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    SegmentId(row.get::<_, i64>(0)?.cast_unsigned()),
                    row.get::<_, Vec<u8>>(1)?,
                ))
            })?;
            for row in rows {
                let (seg_id, raw_blob) = row?;
                segment_filters.push((seg_id, load_filter_blob(raw_blob)?));
            }
        }
        let segment_pack_refs = query_live_segment_pack_refs(&tx)?;
        tx.commit()?;
        let max_seg_seq = segments.iter().map(|s| s.max_seq.get()).max().unwrap_or(0);
        let max_assigned = meta_max_seq.max(max_seg_seq);
        let snapshot = ManifestSnapshot {
            partition: self.partition,
            epoch,
            generation,
            max_assigned_seq: Some(max_assigned),
            retention_floor_seq: (retention_floor > 0).then_some(retention_floor),
            filters_rel_path: None,
            filters_sha256: None,
            prev_checkpoint_sha256: last_snapshot_sha256,
            segments,
            packs,
            dicts,
            segment_pack_refs: segment_pack_refs.clone(),
        };
        Ok(SnapshotWithFilters {
            snapshot,
            segment_filters,
            segment_pack_refs,
            last_snapshot_sha256,
        })
    }

    /// Replaces this manifest's tables and watermarks from `snapshot` inside a single `Immediate`
    /// `SQLite` transaction (used by zero-copy branching and O(delta) snapshot sync).
    #[allow(clippy::too_many_lines)]
    pub fn seed_from_snapshot(
        &self,
        snapshot: &ManifestSnapshot,
        filters: &[(SegmentId, Vec<u8>)],
        pack_refs: &[(SegmentId, PackId)],
        delete_remote_allowed: bool,
    ) -> Result<(), ManifestError> {
        if snapshot.partition != self.partition {
            return Err(ManifestError::Corrupt("partition spec mismatch"));
        }
        let filter_map: HashMap<SegmentId, &[u8]> =
            filters.iter().map(|(id, b)| (*id, b.as_slice())).collect();
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "DELETE FROM segment_pack_refs;
             DELETE FROM segment_filters;
             DELETE FROM segments;
             DELETE FROM wal_sealed;
             DELETE FROM packs;
             DELETE FROM dicts;
             DELETE FROM remote_delete_queue;",
        )?;

        let mut max_seg_id = 0u64;
        let mut max_seg_seq = 0u64;
        for seg in &snapshot.segments {
            let blob = filter_map.get(&seg.seg_id).copied().unwrap_or(&[]);
            insert_segment(&tx, seg, blob)?;
            max_seg_id = max_seg_id.max(seg.seg_id.0);
            max_seg_seq = max_seg_seq.max(seg.max_seq.get());
        }

        let mut max_pack_id = 0u64;
        {
            let mut pack_stmt = tx.prepare_cached(
                "INSERT INTO packs (
                    pack_id, path, epoch, size_bytes, sha256, entry_count, replicas, created_at_ms, live
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
            )?;
            for pack in &snapshot.packs {
                pack_stmt.execute(params![
                    pack.pack_id.0.cast_signed(),
                    pack.rel_path,
                    pack.epoch.cast_signed(),
                    pack.size_bytes.cast_signed(),
                    pack.sha256.as_slice(),
                    i64::from(pack.entry_count),
                    pack.replicas.cast_signed(),
                    pack.created_at_ms,
                ])?;
                max_pack_id = max_pack_id.max(pack.pack_id.0);
            }
        }
        {
            let mut dict_stmt = tx.prepare_cached(
                "INSERT INTO dicts (
                    dict_id, path, size_bytes, sha256, replicas, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for dict in &snapshot.dicts {
                dict_stmt.execute(params![
                    dict.dict_id.as_slice(),
                    dict.rel_path,
                    dict.size_bytes.cast_signed(),
                    dict.sha256.as_slice(),
                    dict.replicas.cast_signed(),
                    dict.created_at_ms,
                ])?;
            }
        }
        {
            let mut ref_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO segment_pack_refs (seg_id, pack_id) VALUES (?1, ?2)",
            )?;
            for &(seg_id, pack_id) in pack_refs {
                ref_stmt.execute(params![seg_id.0.cast_signed(), pack_id.0.cast_signed()])?;
            }
        }

        let next_seg_id = max_seg_id.saturating_add(1).max(1);
        let next_pack_id = max_pack_id.saturating_add(1).max(1);
        let max_assigned = snapshot.max_assigned_seq.unwrap_or(0).max(max_seg_seq);
        let retention_floor = snapshot.retention_floor_seq.unwrap_or(0);
        set_meta_u64(&tx, "epoch", snapshot.epoch.max(1))?;
        set_meta_u64(&tx, "manifest_gen", snapshot.generation)?;
        set_meta_u64(&tx, "next_segment_id", next_seg_id)?;
        set_meta_u64(&tx, "next_pack_id", next_pack_id)?;
        set_meta_u64(&tx, "max_assigned_seq", max_assigned)?;
        set_meta_u64(&tx, "retention_floor_seq", retention_floor)?;
        set_meta_u64(&tx, "delete_remote", u64::from(delete_remote_allowed))?;
        set_meta_u64(&tx, "clean_shutdown", 1)?;
        set_meta_u64(
            &tx,
            "shard_index_dirty",
            u64::from(!snapshot.packs.is_empty()),
        )?;
        if let Some(prev) = snapshot.prev_checkpoint_sha256 {
            set_meta_str(&tx, "last_snapshot_sha256", &hex_encode(&prev))?;
        }
        tx.commit()?;

        self.next_segment_id.store(next_seg_id, Ordering::Release);
        self.seg_id_hi.store(next_seg_id, Ordering::Release);
        self.next_pack_id.store(next_pack_id, Ordering::Release);
        self.live_pack_count
            .store(snapshot.packs.len(), Ordering::Release);
        self.has_any_pack_refs
            .store(!pack_refs.is_empty(), Ordering::Release);
        self.live_dict_count
            .store(snapshot.dicts.len(), Ordering::Release);
        Ok(())
    }

    pub fn retention_floor_seq(&self) -> Result<u64, ManifestError> {
        let conn = self.read_conn.lock();
        Ok(get_meta_u64_optional(&conn, "retention_floor_seq")?.unwrap_or(0))
    }

    pub fn set_retention_floor_seq(&self, floor: u64) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = get_meta_u64_optional(&tx, "retention_floor_seq")?.unwrap_or(0);
        set_meta_u64(&tx, "retention_floor_seq", current.max(floor))?;
        tx.commit()?;
        Ok(())
    }

    pub fn last_snapshot_sha256(&self) -> Result<Option<[u8; 32]>, ManifestError> {
        let conn = self.read_conn.lock();
        get_meta_sha256_optional(&conn, "last_snapshot_sha256")
    }

    pub fn set_last_snapshot_sha256(&self, sha256: [u8; 32]) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_meta_str(&tx, "last_snapshot_sha256", &hex_encode(&sha256))?;
        tx.commit()?;
        Ok(())
    }

    /// Returns whether this manifest is allowed to issue remote object deletions.
    ///
    /// Hybrid copy-on-write branches persist `meta["delete_remote"] = "0"` so they never delete
    /// shared remote objects owned by the parent archive.
    pub fn delete_remote_allowed(&self) -> Result<bool, ManifestError> {
        let conn = self.read_conn.lock();
        Ok(get_meta_u64_optional(&conn, "delete_remote")?.unwrap_or(1) != 0)
    }

    pub fn set_delete_remote_allowed(&self, allowed: bool) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_meta_u64(&tx, "delete_remote", u64::from(allowed))?;
        tx.commit()?;
        Ok(())
    }

    /// Returns `true` when `manifest.db` was seeded from a snapshot with packs whose local
    /// shard indices must be rebuilt on next [`FileStore`](crate::FileStore) open.
    pub fn shard_index_dirty(&self) -> Result<bool, ManifestError> {
        let conn = self.read_conn.lock();
        Ok(get_meta_u64_optional(&conn, "shard_index_dirty")?.unwrap_or(0) != 0)
    }

    /// Clears the `shard_index_dirty` flag once local pack shard indices have been rebuilt.
    pub fn clear_shard_index_dirty(&self) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_meta_u64(&tx, "shard_index_dirty", 0)?;
        tx.commit()?;
        Ok(())
    }

    /// Enqueues a remote object key for deferred deletion once `now_ms >= eligible_after_ms`.
    pub fn enqueue_remote_delete(
        &self,
        object_key: &str,
        eligible_after_ms: i64,
    ) -> Result<(), ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if get_meta_u64_optional(&tx, "delete_remote")?.unwrap_or(1) == 0 {
            return Err(ManifestError::RemoteDeleteForbidden);
        }
        tx.execute(
            "INSERT INTO remote_delete_queue (object_key, eligible_after_ms)
             VALUES (?1, ?2)
             ON CONFLICT(object_key) DO UPDATE
             SET eligible_after_ms = MAX(remote_delete_queue.eligible_after_ms, excluded.eligible_after_ms)",
            params![object_key, eligible_after_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Returns up to `limit` queued remote object keys whose grace delay has elapsed.
    pub fn due_remote_deletes(
        &self,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<String>, ManifestError> {
        let conn = self.read_conn.lock();
        if get_meta_u64_optional(&conn, "delete_remote")?.unwrap_or(1) == 0 {
            return Ok(Vec::new());
        }
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare_cached(
            "SELECT object_key
             FROM remote_delete_queue
             WHERE eligible_after_ms <= ?1
             ORDER BY eligible_after_ms ASC, object_key ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now_ms, lim], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn complete_remote_delete(&self, object_key: &str) -> Result<bool, ManifestError> {
        let conn = self.conn.lock();
        let removed = conn.execute(
            "DELETE FROM remote_delete_queue WHERE object_key = ?1",
            params![object_key],
        )?;
        Ok(removed > 0)
    }

    /// Atomically retires expired segments, advances `retention_floor_seq` monotonically,
    /// clears their `segment_pack_refs`, and enqueues remote object keys when allowed.
    pub fn commit_retention_drop(
        &self,
        writer_epoch: u64,
        expired_seg_ids: &[SegmentId],
        new_floor_seq: u64,
        remote_delete_keys: &[String],
        eligible_after_ms: i64,
    ) -> Result<RetentionDropOutcome, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        {
            let mut retire_stmt =
                tx.prepare_cached("UPDATE segments SET live = 0 WHERE seg_id = ?1 AND live = 1")?;
            let mut del_filter_stmt =
                tx.prepare_cached("DELETE FROM segment_filters WHERE seg_id = ?1")?;
            let mut del_ref_stmt =
                tx.prepare_cached("DELETE FROM segment_pack_refs WHERE seg_id = ?1")?;
            for &seg_id in expired_seg_ids {
                let id = seg_id.0.cast_signed();
                retire_stmt.execute(params![id])?;
                del_filter_stmt.execute(params![id])?;
                del_ref_stmt.execute(params![id])?;
            }
        }
        let current_floor = get_meta_u64_optional(&tx, "retention_floor_seq")?.unwrap_or(0);
        let updated_floor = current_floor.max(new_floor_seq);
        if updated_floor > current_floor {
            set_meta_u64(&tx, "retention_floor_seq", updated_floor)?;
        }
        let mut queued_remote_deletes = 0usize;
        let delete_allowed = get_meta_u64_optional(&tx, "delete_remote")?.unwrap_or(1) != 0;
        if delete_allowed && !remote_delete_keys.is_empty() {
            let mut queue_stmt = tx.prepare_cached(
                "INSERT INTO remote_delete_queue (object_key, eligible_after_ms)
                 VALUES (?1, ?2)
                 ON CONFLICT(object_key) DO UPDATE
                 SET eligible_after_ms = MAX(remote_delete_queue.eligible_after_ms, excluded.eligible_after_ms)",
            )?;
            for key in remote_delete_keys {
                queue_stmt.execute(params![key, eligible_after_ms])?;
                queued_remote_deletes += 1;
            }
        }
        let generation = bump_generation(&tx)?;
        let drained_purges = self.drain_pending_purges_into_tx(&tx)?;
        if let Err(err) = tx.commit() {
            self.requeue_pending_purges(drained_purges);
            return Err(ManifestError::Sqlite(err));
        }
        Ok(RetentionDropOutcome {
            generation,
            queued_remote_deletes,
        })
    }

    /// Returns live sealed packs older than `grace_cutoff_ms` with zero `segment_pack_refs` rows.
    pub fn find_orphan_packs(&self, grace_cutoff_ms: i64) -> Result<Vec<PackMeta>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT p.pack_id, p.path, p.epoch, p.size_bytes, p.sha256,
                    p.entry_count, p.replicas, p.created_at_ms
             FROM packs p
             WHERE p.live = 1
               AND p.created_at_ms <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM segment_pack_refs r WHERE r.pack_id = p.pack_id
               )
             ORDER BY p.pack_id ASC",
        )?;
        let rows = stmt.query_map(params![grace_cutoff_ms], row_to_pack)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Atomically retires unreferenced packs and enqueues remote object keys when allowed.
    pub fn commit_pack_retirements(
        &self,
        writer_epoch: u64,
        pack_ids: &[PackId],
        remote_delete_keys: &[String],
        eligible_after_ms: i64,
    ) -> Result<PackRetirementOutcome, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        let mut retired_packs = 0usize;
        {
            let mut retire_stmt =
                tx.prepare_cached("UPDATE packs SET live = 0 WHERE pack_id = ?1 AND live = 1")?;
            for &pack_id in pack_ids {
                retired_packs += retire_stmt.execute(params![pack_id.0.cast_signed()])?;
            }
        }
        let mut queued_remote_deletes = 0usize;
        let delete_allowed = get_meta_u64_optional(&tx, "delete_remote")?.unwrap_or(1) != 0;
        if delete_allowed && !remote_delete_keys.is_empty() {
            let mut queue_stmt = tx.prepare_cached(
                "INSERT INTO remote_delete_queue (object_key, eligible_after_ms)
                 VALUES (?1, ?2)
                 ON CONFLICT(object_key) DO UPDATE
                 SET eligible_after_ms = MAX(remote_delete_queue.eligible_after_ms, excluded.eligible_after_ms)",
            )?;
            for key in remote_delete_keys {
                queue_stmt.execute(params![key, eligible_after_ms])?;
                queued_remote_deletes += 1;
            }
        }
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        if retired_packs > 0 {
            self.live_pack_count
                .fetch_sub(retired_packs, Ordering::Release);
        }
        Ok(PackRetirementOutcome {
            generation,
            retired_packs,
            queued_remote_deletes,
        })
    }

    /// Returns all pack IDs currently referenced by `seg_id` in `segment_pack_refs`.
    pub fn segment_pack_refs_for(&self, seg_id: SegmentId) -> Result<Vec<PackId>, ManifestError> {
        let conn = self.read_conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT pack_id FROM segment_pack_refs WHERE seg_id = ?1 ORDER BY pack_id ASC",
        )?;
        let rows = stmt.query_map(params![seg_id.0.cast_signed()], |row| {
            Ok(PackId(row.get::<_, i64>(0)?.cast_unsigned()))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn drain_pending_purges_into_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> Result<Vec<SegmentId>, ManifestError> {
        let pending = {
            let mut queue = self.pending_purges.lock();
            if queue.is_empty() {
                return Ok(Vec::new());
            }
            std::mem::take(&mut *queue)
        };
        if let Err(err) = delete_retired_segments(tx, &pending) {
            self.requeue_pending_purges(pending);
            return Err(err);
        }
        Ok(pending)
    }

    fn requeue_pending_purges(&self, purged: Vec<SegmentId>) {
        if !purged.is_empty() {
            self.pending_purges.lock().extend(purged);
        }
    }
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool, ManifestError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for name in rows {
        if name? == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_meta(
    conn: &Connection,
    partition: PartitionSpec,
    initial_epoch: u64,
) -> Result<(), ManifestError> {
    let defaults = [
        ("partition_id", partition.partition_id.to_string()),
        ("bucket_start", partition.bucket_start.to_string()),
        ("bucket_end", partition.bucket_end.to_string()),
        ("epoch", initial_epoch.to_string()),
        ("manifest_gen", "0".to_owned()),
        ("next_segment_id", "1".to_owned()),
        ("next_pack_id", "1".to_owned()),
        ("max_assigned_seq", "0".to_owned()),
        ("retention_floor_seq", "0".to_owned()),
        ("delete_remote", "1".to_owned()),
        ("clean_shutdown", "0".to_owned()),
        ("boot_gen", "0".to_owned()),
    ];
    for (key, value) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    Ok(())
}

fn check_epoch(conn: &Connection, writer_epoch: u64) -> Result<(), ManifestError> {
    let actual = get_meta_u64(conn, "epoch")?;
    if writer_epoch < actual {
        return Err(ManifestError::FencedEpoch {
            writer: writer_epoch,
            actual,
        });
    }
    if writer_epoch > actual {
        set_meta_u64(conn, "epoch", writer_epoch)?;
    }
    Ok(())
}

fn bump_generation(conn: &Connection) -> Result<u64, ManifestError> {
    let next = get_meta_u64(conn, "manifest_gen")?.saturating_add(1);
    set_meta_u64(conn, "manifest_gen", next)?;
    Ok(next)
}

fn get_meta_u64(conn: &Connection, key: &str) -> Result<u64, ManifestError> {
    let mut stmt = conn.prepare_cached("SELECT value FROM meta WHERE key = ?1")?;
    let text: String = stmt.query_row(params![key], |row| row.get(0))?;
    text.parse::<u64>()
        .map_err(|_| ManifestError::Corrupt("invalid u64 meta entry"))
}

fn get_meta_u64_optional(conn: &Connection, key: &str) -> Result<Option<u64>, ManifestError> {
    let mut stmt = conn.prepare_cached("SELECT value FROM meta WHERE key = ?1")?;
    let Some(text) = stmt
        .query_row(params![key], |row| row.get::<_, String>(0))
        .optional()?
    else {
        return Ok(None);
    };
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| ManifestError::Corrupt("invalid u64 meta entry"))
}

fn set_meta_u64(conn: &Connection, key: &str, value: u64) -> Result<(), ManifestError> {
    set_meta_str(conn, key, &value.to_string())
}

fn set_meta_str(conn: &Connection, key: &str, value: &str) -> Result<(), ManifestError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )?;
    stmt.execute(params![key, value])?;
    Ok(())
}

fn get_meta_sha256_optional(
    conn: &Connection,
    key: &str,
) -> Result<Option<[u8; 32]>, ManifestError> {
    let mut stmt = conn.prepare_cached("SELECT value FROM meta WHERE key = ?1")?;
    let Some(text) = stmt
        .query_row(params![key], |row| row.get::<_, String>(0))
        .optional()?
    else {
        return Ok(None);
    };
    decode_hex_32(&text)
        .map(Some)
        .ok_or(ManifestError::Corrupt("invalid sha256 meta entry"))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(trimmed.as_bytes().chunks_exact(2)) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn query_live_segments(conn: &Connection) -> Result<Vec<SegmentMeta>, ManifestError> {
    let mut stmt = conn.prepare_cached(
        "SELECT seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                latest_ingested_at, replicas
         FROM segments
         WHERE live = 1
         ORDER BY level DESC, bucket ASC, seg_id ASC",
    )?;
    let rows = stmt.query_map([], row_to_segment)?;
    let mut segments = Vec::new();
    for row in rows {
        segments.push(row?);
    }
    Ok(segments)
}

fn query_live_packs(conn: &Connection) -> Result<Vec<PackMeta>, ManifestError> {
    let mut stmt = conn.prepare_cached(
        "SELECT pack_id, path, epoch, size_bytes, sha256, entry_count, replicas, created_at_ms
         FROM packs
         WHERE live = 1
         ORDER BY pack_id ASC",
    )?;
    let rows = stmt.query_map([], row_to_pack)?;
    let mut packs = Vec::new();
    for row in rows {
        packs.push(row?);
    }
    Ok(packs)
}

fn query_live_dicts(conn: &Connection) -> Result<Vec<DictMeta>, ManifestError> {
    let mut stmt = conn.prepare_cached(
        "SELECT dict_id, path, size_bytes, sha256, replicas, created_at_ms
         FROM dicts
         ORDER BY created_at_ms ASC, dict_id ASC",
    )?;
    let rows = stmt.query_map([], row_to_dict)?;
    let mut dicts = Vec::new();
    for row in rows {
        dicts.push(row?);
    }
    Ok(dicts)
}

fn query_live_segment_pack_refs(
    conn: &Connection,
) -> Result<Vec<(SegmentId, PackId)>, ManifestError> {
    let mut stmt = conn.prepare_cached(
        "SELECT r.seg_id, r.pack_id
         FROM segment_pack_refs r
         INNER JOIN segments s ON s.seg_id = r.seg_id
         WHERE s.live = 1
         ORDER BY r.seg_id ASC, r.pack_id ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            SegmentId(row.get::<_, i64>(0)?.cast_unsigned()),
            PackId(row.get::<_, i64>(1)?.cast_unsigned()),
        ))
    })?;
    let mut refs = Vec::new();
    for row in rows {
        refs.push(row?);
    }
    Ok(refs)
}

fn query_count_usize(conn: &Connection, sql: &str) -> Result<usize, ManifestError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let count = stmt.query_row([], |row| row.get::<_, i64>(0))?;
    Ok(usize::try_from(count.max(0)).unwrap_or(usize::MAX))
}

fn delete_retired_segments(conn: &Connection, seg_ids: &[SegmentId]) -> Result<(), ManifestError> {
    let mut seg_stmt =
        conn.prepare_cached("DELETE FROM segments WHERE live = 0 AND seg_id = ?1")?;
    let mut filter_stmt = conn.prepare_cached(
        "DELETE FROM segment_filters
         WHERE seg_id = ?1
           AND NOT EXISTS (SELECT 1 FROM segments WHERE seg_id = ?1 AND live = 1)",
    )?;
    let mut ref_stmt = conn.prepare_cached(
        "DELETE FROM segment_pack_refs
         WHERE seg_id = ?1
           AND NOT EXISTS (SELECT 1 FROM segments WHERE seg_id = ?1 AND live = 1)",
    )?;
    for &seg_id in seg_ids {
        let id = seg_id.0.cast_signed();
        seg_stmt.execute(params![id])?;
        filter_stmt.execute(params![id])?;
        ref_stmt.execute(params![id])?;
    }
    Ok(())
}

fn insert_segment(
    conn: &Connection,
    seg: &SegmentMeta,
    filter_blob: &[u8],
) -> Result<(), ManifestError> {
    let mut seg_stmt = conn.prepare_cached(
        "INSERT INTO segments (
            seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
            min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
            latest_ingested_at, replicas, live
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1)",
    )?;
    seg_stmt.execute(params![
        seg.seg_id.0.cast_signed(),
        i64::from(seg.level as u8),
        seg.bucket.map(i64::from),
        seg.rel_path,
        seg.epoch.cast_signed(),
        seg.size_bytes.cast_signed(),
        seg.sha256.as_slice(),
        seg.event_count.cast_signed(),
        seg.min_seq.get().cast_signed(),
        seg.max_seq.get().cast_signed(),
        seg.earliest_at.as_millis(),
        seg.latest_at.as_millis(),
        seg.earliest_ingested_at.as_millis(),
        seg.latest_ingested_at.as_millis(),
        seg.replicas.cast_signed(),
    ])?;
    if !filter_blob.is_empty() {
        let stored = encode_filter_blob_for_storage(filter_blob);
        let mut filter_stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO segment_filters (seg_id, filter_blob) VALUES (?1, ?2)",
        )?;
        filter_stmt.execute(params![seg.seg_id.0.cast_signed(), stored.as_ref()])?;
    }
    Ok(())
}

fn is_pure_fuse8_filter_blob(raw: &[u8]) -> bool {
    const SEGMENT_FILTER_V2_TAG: u8 = 0x30;
    const V2_FLAG_INGESTED_BLOOM: u16 = 1 << 3;
    const V2_SHIFT_FTS_MODE: u32 = 6;
    const V2_SHIFT_SENDERS_MODE: u32 = 8;
    const V2_SHIFT_PARENTS_MODE: u32 = 10;
    const TERM_MODE_BLOOM: u16 = 1;
    const TERM_MODE_FUSE: u16 = 2;

    if raw.len() < 3 || raw[0] != SEGMENT_FILTER_V2_TAG {
        return false;
    }
    let flags = u16::from_le_bytes([raw[1], raw[2]]);
    let fts_mode = (flags >> V2_SHIFT_FTS_MODE) & 3;
    let senders_mode = (flags >> V2_SHIFT_SENDERS_MODE) & 3;
    let parents_mode = (flags >> V2_SHIFT_PARENTS_MODE) & 3;
    let has_bloom = fts_mode == TERM_MODE_BLOOM
        || senders_mode == TERM_MODE_BLOOM
        || parents_mode == TERM_MODE_BLOOM
        || (flags & V2_FLAG_INGESTED_BLOOM) != 0;
    let has_fuse = fts_mode == TERM_MODE_FUSE
        || senders_mode == TERM_MODE_FUSE
        || parents_mode == TERM_MODE_FUSE;
    has_fuse && !has_bloom
}

fn encode_filter_blob_for_storage(raw: &[u8]) -> Cow<'_, [u8]> {
    if raw.len() < FILTER_ZSTD_MIN_BYTES
        || is_pure_fuse8_filter_blob(raw)
        || (raw.first() == Some(&FILTER_BLOB_ZSTD_TAG)
            && raw.get(1..5) == Some(ZSTD_FRAME_MAGIC.as_slice()))
    {
        return Cow::Borrowed(raw);
    }
    let Some(packed) = zstd_compress_tl(raw, FILTER_ZSTD_LEVEL) else {
        return Cow::Borrowed(raw);
    };
    if packed.len().saturating_add(1) >= raw.len() {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(packed.len() + 1);
    out.push(FILTER_BLOB_ZSTD_TAG);
    out.extend_from_slice(&packed);
    Cow::Owned(out)
}

fn load_filter_blob(stored: Vec<u8>) -> Result<Vec<u8>, ManifestError> {
    let Some((&FILTER_BLOB_ZSTD_TAG, body)) = stored.split_first() else {
        return Ok(stored);
    };
    if !body.starts_with(&ZSTD_FRAME_MAGIC) {
        return Ok(stored);
    }
    let raw_len = match zstd::zstd_safe::get_frame_content_size(body) {
        Ok(Some(len)) => usize::try_from(len)
            .map_err(|_| ManifestError::Corrupt("compressed segment filter too large"))?,
        _ => {
            return Err(ManifestError::Corrupt(
                "compressed segment filter missing frame size",
            ));
        }
    };
    if raw_len == 0 || raw_len > MAX_FILTER_BLOB_RAW_BYTES {
        return Err(ManifestError::Corrupt(
            "compressed segment filter length out of bounds",
        ));
    }
    zstd_decompress_tl(body, raw_len)
        .ok_or(ManifestError::Corrupt("corrupt compressed segment filter"))
}

fn row_to_pack(row: &rusqlite::Row<'_>) -> rusqlite::Result<PackMeta> {
    let pack_id = PackId(row.get::<_, i64>(0)?.cast_unsigned());
    let rel_path: String = row.get(1)?;
    let epoch = row.get::<_, i64>(2)?.cast_unsigned();
    let size_bytes = row.get::<_, i64>(3)?.cast_unsigned();
    let sha_vec: Vec<u8> = row.get(4)?;
    let sha256: [u8; 32] = sha_vec
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let entry_count = u32::try_from(row.get::<_, i64>(5)?).unwrap_or(u32::MAX);
    let replicas = row.get::<_, i64>(6)?.cast_unsigned();
    let created_at_ms: i64 = row.get(7)?;
    Ok(PackMeta {
        pack_id,
        rel_path,
        epoch,
        size_bytes,
        sha256,
        entry_count,
        replicas,
        created_at_ms,
    })
}

fn row_to_dict(row: &rusqlite::Row<'_>) -> rusqlite::Result<DictMeta> {
    let id_vec: Vec<u8> = row.get(0)?;
    let dict_id: [u8; 8] = id_vec
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let rel_path: String = row.get(1)?;
    let size_bytes = row.get::<_, i64>(2)?.cast_unsigned();
    let sha_vec: Vec<u8> = row.get(3)?;
    let sha256: [u8; 32] = sha_vec
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let replicas = row.get::<_, i64>(4)?.cast_unsigned();
    let created_at_ms: i64 = row.get(5)?;
    Ok(DictMeta {
        dict_id,
        rel_path,
        size_bytes,
        sha256,
        replicas,
        created_at_ms,
    })
}

fn row_to_segment(row: &rusqlite::Row<'_>) -> rusqlite::Result<SegmentMeta> {
    let seg_id = SegmentId(row.get::<_, i64>(0)?.cast_unsigned());
    let level_num = row.get::<_, i64>(1)?;
    let level = SegmentLevel::from_i64(level_num).ok_or(rusqlite::Error::InvalidQuery)?;
    let bucket: Option<u8> = row
        .get::<_, Option<i64>>(2)?
        .and_then(|v| u8::try_from(v).ok());
    let rel_path: String = row.get(3)?;
    let epoch = row.get::<_, i64>(4)?.cast_unsigned();
    let size_bytes = row.get::<_, i64>(5)?.cast_unsigned();
    let sha_vec: Vec<u8> = row.get(6)?;
    let sha256: [u8; 32] = sha_vec
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let event_count = row.get::<_, i64>(7)?.cast_unsigned();
    let min_seq = NonZeroU64::new(row.get::<_, i64>(8)?.cast_unsigned())
        .map(Sequence::new)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let max_seq = NonZeroU64::new(row.get::<_, i64>(9)?.cast_unsigned())
        .map(Sequence::new)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let earliest_at = Timestamp::from_millis(row.get(10)?);
    let latest_at = Timestamp::from_millis(row.get(11)?);
    let earliest_ingested_at = Timestamp::from_millis(row.get(12)?);
    let latest_ingested_at = Timestamp::from_millis(row.get(13)?);
    let replicas = row.get::<_, i64>(14)?.cast_unsigned();
    Ok(SegmentMeta {
        seg_id,
        level,
        bucket,
        rel_path,
        epoch,
        size_bytes,
        sha256,
        event_count,
        min_seq,
        max_seq,
        earliest_at,
        latest_at,
        earliest_ingested_at,
        latest_ingested_at,
        replicas,
    })
}

fn row_to_segment_with_filter(row: &rusqlite::Row<'_>) -> rusqlite::Result<(SegmentMeta, Vec<u8>)> {
    Ok((row_to_segment(row)?, row.get(15)?))
}

/// Streams a file from disk and returns its byte length and SHA-256 digest.
pub fn hash_file_path_streaming(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let sha = hash_file_streaming(&mut file)?;
    Ok((size, sha))
}

fn hash_file_streaming(file: &mut File) -> io::Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_lease_defers_unlink_until_readers_drop() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("00000001.eblk");
        fs::write(&file, b"data").unwrap();
        let leases = LeaseTable::new();
        let first = leases.acquire(SegmentId(1));
        let second = leases.acquire(SegmentId(1));
        leases.retire(SegmentId(1), file.clone());
        assert!(file.exists());
        drop(first);
        assert!(file.exists());
        drop(second);
        assert!(!file.exists());
    }

    #[test]
    fn lease_store_and_manifest_fence_stale_epochs() {
        let store = MemoryLeaseStore::default();
        let primary = NodeId::from_public_key(b"primary");
        let standby = NodeId::from_public_key(b"standby");
        let l1 = store.acquire_or_promote(0, primary, None).unwrap();
        assert_eq!(l1.epoch, 1);
        assert!(store.acquire_or_promote(0, standby, None).is_err());
        let l2 = store
            .acquire_or_promote(0, standby, Some(&l1.etag))
            .unwrap();
        assert_eq!(l2.epoch, 2);

        let dir = tempfile::tempdir().unwrap();
        let db =
            ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap();
        db.set_epoch(l2.epoch).unwrap();
        let meta = SegmentMeta {
            seg_id: SegmentId(1),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: "blocks/L0/00000001.eblk".to_owned(),
            epoch: l1.epoch,
            size_bytes: 100,
            sha256: [0; 32],
            event_count: 1,
            min_seq: Sequence::FIRST,
            max_seq: Sequence::FIRST,
            earliest_at: Timestamp::from_millis(1),
            latest_at: Timestamp::from_millis(1),
            earliest_ingested_at: Timestamp::from_millis(2),
            latest_ingested_at: Timestamp::from_millis(2),
            replicas: 1,
        };
        assert!(matches!(
            db.commit_sealed_wal(l1.epoch, 1, &meta, &[]),
            Err(ManifestError::FencedEpoch {
                writer: 1,
                actual: 2
            })
        ));
    }

    #[test]
    fn commit_sealed_wal_batch_is_atomic_on_stale_epoch_and_duplicate_wal() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap();
        let mk_meta = |id: u64, seq_lo: u64, seq_hi: u64, epoch: u64| SegmentMeta {
            seg_id: SegmentId(id),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: format!("blocks/L0/{id:08}.eblk"),
            epoch,
            size_bytes: 128,
            sha256: [u8::try_from(id).unwrap(); 32],
            event_count: seq_hi - seq_lo + 1,
            min_seq: Sequence::new(NonZeroU64::new(seq_lo).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(seq_hi).unwrap()),
            earliest_at: Timestamp::from_millis(100),
            latest_at: Timestamp::from_millis(200),
            earliest_ingested_at: Timestamp::from_millis(100),
            latest_ingested_at: Timestamp::from_millis(200),
            replicas: 1,
        };

        let m1 = mk_meta(1, 1, 10, 1);
        let m2 = mk_meta(2, 11, 20, 1);
        let m3 = mk_meta(3, 21, 30, 1);
        let g1 = db
            .commit_sealed_wal_batch(1, &[(1, &m1, b"f1"), (2, &m2, b"f2"), (3, &m3, b"f3")])
            .unwrap();
        assert_eq!(db.live_segments().unwrap().len(), 3);
        assert_eq!(db.sealed_wals().unwrap().len(), 3);
        assert_eq!(db.max_assigned_sequence().unwrap().unwrap().get(), 30);

        let g_empty = db.commit_sealed_wal_batch(1, &[]).unwrap();
        assert_eq!(g_empty, g1);

        let m4 = mk_meta(4, 31, 40, 1);
        let m5_dup_wal = mk_meta(5, 41, 50, 1);
        assert!(
            db.commit_sealed_wal_batch(1, &[(4, &m4, b"f4"), (2, &m5_dup_wal, b"f5")])
                .is_err()
        );
        assert_eq!(db.live_segments().unwrap().len(), 3);
        assert!(!db.sealed_wals().unwrap().contains(&4));
        assert_eq!(db.max_assigned_sequence().unwrap().unwrap().get(), 30);

        db.set_epoch(2).unwrap();
        let m6 = mk_meta(6, 51, 60, 1);
        let m7 = mk_meta(7, 61, 70, 1);
        assert!(matches!(
            db.commit_sealed_wal_batch(1, &[(6, &m6, b"f6"), (7, &m7, b"f7")]),
            Err(ManifestError::FencedEpoch {
                writer: 1,
                actual: 2
            })
        ));
        assert_eq!(db.live_segments().unwrap().len(), 3);
        assert!(!db.sealed_wals().unwrap().contains(&6));
        assert!(!db.sealed_wals().unwrap().contains(&7));
    }

    const V4_TEST_SCHEMA: &str = "
        PRAGMA journal_mode = WAL;
        CREATE TABLE meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE segments (
            seg_id INTEGER PRIMARY KEY,
            level INTEGER NOT NULL,
            bucket INTEGER,
            path TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 BLOB NOT NULL,
            event_count INTEGER NOT NULL,
            min_seq INTEGER NOT NULL,
            max_seq INTEGER NOT NULL,
            earliest_at INTEGER NOT NULL,
            latest_at INTEGER NOT NULL,
            earliest_ingested_at INTEGER NOT NULL,
            latest_ingested_at INTEGER NOT NULL,
            replicas INTEGER NOT NULL DEFAULT 1,
            filter_blob BLOB NOT NULL DEFAULT X'',
            live INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX idx_segments_live_level_bucket
            ON segments(live, level, bucket, seg_id);
        CREATE INDEX idx_segments_live_seq
            ON segments(live, min_seq, max_seq);
        CREATE INDEX idx_segments_live_time
            ON segments(live, earliest_at, latest_at);
        CREATE TABLE wal_sealed (
            wal_id INTEGER PRIMARY KEY,
            seg_id INTEGER NOT NULL
        );
        CREATE TABLE packs (
            pack_id INTEGER PRIMARY KEY,
            path TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 BLOB NOT NULL,
            entry_count INTEGER NOT NULL,
            replicas INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            live INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE dicts (
            dict_id BLOB PRIMARY KEY,
            path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 BLOB NOT NULL,
            replicas INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL DEFAULT 0
        );
        PRAGMA user_version = 4;
    ";

    struct V4SegmentRow<'a> {
        id: i64,
        level: i64,
        bucket: Option<i64>,
        path: &'a str,
        tag: u8,
        lo: i64,
        hi: i64,
        blob: &'a [u8],
        live: i64,
    }

    fn seed_v4_manifest_db(db_path: &Path) {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch(V4_TEST_SCHEMA).unwrap();
        init_meta(&conn, PartitionSpec::default(), 1).unwrap();
        set_meta_u64(&conn, "next_segment_id", 5).unwrap();
        set_meta_u64(&conn, "max_assigned_seq", 40).unwrap();
        let insert_v4 = "INSERT INTO segments (
            seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
            min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
            latest_ingested_at, replicas, filter_blob, live
         ) VALUES (?1, ?2, ?3, ?4, 1, 1024, ?5, 10, ?6, ?7, 100, 200, 100, 200, 1, ?8, ?9)";
        let rows = [
            V4SegmentRow {
                id: 1,
                level: 0,
                bucket: None,
                path: "blocks/L0/00000001.eblk",
                tag: 1,
                lo: 1,
                hi: 10,
                blob: b"filter-one",
                live: 1,
            },
            V4SegmentRow {
                id: 2,
                level: 3,
                bucket: Some(7),
                path: "blocks/L3/b07/00000002.eblk",
                tag: 2,
                lo: 11,
                hi: 20,
                blob: b"filter-two",
                live: 1,
            },
            V4SegmentRow {
                id: 3,
                level: 3,
                bucket: Some(9),
                path: "blocks/L3/b09/00000003.eblk",
                tag: 3,
                lo: 21,
                hi: 30,
                blob: b"",
                live: 1,
            },
            V4SegmentRow {
                id: 4,
                level: 0,
                bucket: None,
                path: "blocks/L0/00000004.eblk",
                tag: 4,
                lo: 31,
                hi: 40,
                blob: b"retired-filter",
                live: 0,
            },
        ];
        for r in rows {
            conn.execute(
                insert_v4,
                params![
                    r.id,
                    r.level,
                    r.bucket,
                    r.path,
                    [r.tag; 32].as_slice(),
                    r.lo,
                    r.hi,
                    r.blob,
                    r.live
                ],
            )
            .unwrap();
        }
    }

    #[test]
    fn migrates_v4_inline_filter_blobs_to_v5_segment_filters_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        seed_v4_manifest_db(&db_path);

        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        {
            let raw = Connection::open(&db_path).unwrap();
            let version: i64 = raw
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert!(!table_has_column(&raw, "segments", "filter_blob").unwrap());
            let pack_refs_exists: i64 = raw
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='segment_pack_refs'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pack_refs_exists, 1);
            let del_queue_exists: i64 = raw
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='remote_delete_queue'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(del_queue_exists, 1);
            let migrated_count: i64 = raw
                .query_row("SELECT COUNT(*) FROM segment_filters", [], |row| row.get(0))
                .unwrap();
            assert_eq!(migrated_count, 3);
        }

        let with_filters = db.live_segments_with_filters().unwrap();
        assert_eq!(with_filters.len(), 3);
        assert_eq!(with_filters[0].0.seg_id, SegmentId(2));
        assert_eq!(with_filters[0].1, b"filter-two");
        assert_eq!(with_filters[1].0.seg_id, SegmentId(3));
        assert!(with_filters[1].1.is_empty());
        assert_eq!(with_filters[2].0.seg_id, SegmentId(1));
        assert_eq!(with_filters[2].1, b"filter-one");

        let blobs = db
            .filter_blobs_for(&[SegmentId(1), SegmentId(2), SegmentId(3), SegmentId(99)])
            .unwrap();
        assert_eq!(blobs.len(), 2);
        assert_eq!(blobs.get(&SegmentId(1)).unwrap(), b"filter-one");
        assert_eq!(blobs.get(&SegmentId(2)).unwrap(), b"filter-two");
        assert!(!blobs.contains_key(&SegmentId(3)));
        assert!(!blobs.contains_key(&SegmentId(99)));
        assert_eq!(db.live_segments().unwrap().len(), 3);
        assert_eq!(db.snapshot().unwrap().segments.len(), 3);
        drop(db);

        let reopened = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        let reopened_filters = reopened.live_segments_with_filters().unwrap();
        assert_eq!(reopened_filters, with_filters);
        assert_eq!(
            reopened
                .filter_blobs_for(&[SegmentId(1), SegmentId(2)])
                .unwrap(),
            blobs
        );
    }

    #[test]
    fn live_pack_and_dict_counts_stay_exact_across_mutations_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        assert_eq!(db.live_pack_count(), 0);
        assert_eq!(db.live_dict_count(), 0);

        let mk_pack = |id: u64| PackMeta {
            pack_id: PackId(id),
            rel_path: format!("packs/{id:08}.epck"),
            epoch: 1,
            size_bytes: 512,
            sha256: [u8::try_from(id).unwrap(); 32],
            entry_count: 4,
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: 1_000,
        };
        let mk_dict = |tag: u8| DictMeta {
            dict_id: [tag; 8],
            rel_path: format!("dicts/{tag:02x}.zdict"),
            size_bytes: 4_096,
            sha256: [tag; 32],
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: 1_000,
        };

        db.commit_sealed_pack(1, &mk_pack(1)).unwrap();
        db.commit_sealed_pack(1, &mk_pack(2)).unwrap();
        assert_eq!(db.live_pack_count(), 2);
        assert_eq!(db.live_packs().unwrap().len(), 2);

        db.retire_pack(1, PackId(1)).unwrap();
        assert_eq!(db.live_pack_count(), 1);
        db.retire_pack(1, PackId(1)).unwrap();
        assert_eq!(db.live_pack_count(), 1);

        db.commit_dict(1, &mk_dict(0xAA)).unwrap();
        assert_eq!(db.live_dict_count(), 1);
        db.commit_dict(1, &mk_dict(0xAA)).unwrap();
        assert_eq!(db.live_dict_count(), 1);
        db.commit_dict(1, &mk_dict(0xBB)).unwrap();
        assert_eq!(db.live_dict_count(), 2);
        assert_eq!(db.live_dicts().unwrap().len(), 2);

        db.set_epoch(2).unwrap();
        assert!(db.commit_sealed_pack(1, &mk_pack(3)).is_err());
        assert!(db.retire_pack(1, PackId(2)).is_err());
        assert!(db.commit_dict(1, &mk_dict(0xCC)).is_err());
        assert_eq!(db.live_pack_count(), 1);
        assert_eq!(db.live_dict_count(), 2);
        drop(db);

        let reopened = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        assert_eq!(reopened.live_pack_count(), 1);
        assert_eq!(reopened.live_dict_count(), 2);
        assert_eq!(reopened.live_packs().unwrap().len(), 1);
        assert_eq!(reopened.live_dicts().unwrap().len(), 2);
    }

    #[test]
    fn deferred_retired_purges_flush_explicitly_and_piggyback_on_commits() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap();
        let mk_meta = |id: u64, seq_lo: u64, seq_hi: u64| SegmentMeta {
            seg_id: SegmentId(id),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: format!("blocks/L0/{id:08}.eblk"),
            epoch: 1,
            size_bytes: 256,
            sha256: [u8::try_from(id).unwrap(); 32],
            event_count: seq_hi - seq_lo + 1,
            min_seq: Sequence::new(NonZeroU64::new(seq_lo).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(seq_hi).unwrap()),
            earliest_at: Timestamp::from_millis(100),
            latest_at: Timestamp::from_millis(200),
            earliest_ingested_at: Timestamp::from_millis(100),
            latest_ingested_at: Timestamp::from_millis(200),
            replicas: REPLICA_BIT_LOCAL,
        };

        let m1 = mk_meta(1, 1, 10);
        let m2 = mk_meta(2, 11, 20);
        let m3 = mk_meta(3, 21, 30);
        db.commit_sealed_wal_batch(1, &[(1, &m1, b"f1"), (2, &m2, b"f2"), (3, &m3, b"f3")])
            .unwrap();

        let m4 = mk_meta(4, 1, 10);
        db.commit_compaction(1, &[SegmentId(1)], &[(&m4, b"f4")])
            .unwrap();
        assert_eq!(db.retired_paths().unwrap().len(), 1);
        assert!(db.filter_blobs_for(&[SegmentId(1)]).unwrap().is_empty());

        db.enqueue_retired_purge(SegmentId(1));
        assert_eq!(db.retired_paths().unwrap().len(), 1);
        db.flush_pending_purges().unwrap();
        assert!(db.retired_paths().unwrap().is_empty());

        let m5 = mk_meta(5, 11, 20);
        db.commit_compaction(1, &[SegmentId(2)], &[(&m5, b"f5")])
            .unwrap();
        db.enqueue_retired_purge(SegmentId(2));
        let m6 = mk_meta(6, 31, 40);
        db.commit_sealed_wal(1, 4, &m6, b"f6").unwrap();
        assert!(db.retired_paths().unwrap().is_empty());

        let m7 = mk_meta(7, 21, 30);
        db.commit_compaction(1, &[SegmentId(3)], &[(&m7, b"f7")])
            .unwrap();
        db.enqueue_retired_purge(SegmentId(3));
        let m8 = mk_meta(8, 1, 10);
        db.commit_compaction(1, &[SegmentId(4)], &[(&m8, b"f8")])
            .unwrap();
        let retired = db.retired_paths().unwrap();
        assert_eq!(retired.len(), 1);
        assert_eq!(retired[0].0, SegmentId(4));
    }

    #[test]
    fn boot_state_hilo_segment_id_window_batch_leases_and_clean_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();

        let boot1 = db.begin_store_boot().unwrap();
        assert!(!boot1.was_clean);
        assert_eq!(boot1.boot_gen, 1);
        assert_eq!(boot1.seg_id_floor, 1);
        assert_eq!(db.meta_max_assigned_seq().unwrap(), 0);

        let first_id = db.alloc_segment_id();
        assert_eq!(first_id, SegmentId(1));
        let meta = SegmentMeta {
            seg_id: first_id,
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: "blocks/L0/00000001.eblk".to_owned(),
            epoch: 1,
            size_bytes: 128,
            sha256: [1; 32],
            event_count: 5,
            min_seq: Sequence::FIRST,
            max_seq: Sequence::new(NonZeroU64::new(5).unwrap()),
            earliest_at: Timestamp::from_millis(10),
            latest_at: Timestamp::from_millis(20),
            earliest_ingested_at: Timestamp::from_millis(10),
            latest_ingested_at: Timestamp::from_millis(20),
            replicas: REPLICA_BIT_LOCAL,
        };
        db.commit_sealed_wal(1, 1, &meta, b"f1").unwrap();
        assert_eq!(db.meta_max_assigned_seq().unwrap(), 5);
        assert_eq!(db.live_segments_unordered().unwrap().len(), 1);
        assert_eq!(
            get_meta_u64(&db.read_conn.lock(), "next_segment_id").unwrap(),
            1 + SEG_ID_STRIDE
        );

        let mut last_allocated = first_id;
        for _ in 0..SEG_ID_STRIDE {
            last_allocated = db.alloc_segment_id();
        }
        assert_eq!(last_allocated, SegmentId(1 + SEG_ID_STRIDE));
        assert!(get_meta_u64(&db.read_conn.lock(), "next_segment_id").unwrap() > last_allocated.0);

        let file_a = dir.path().join("00000010.eblk");
        let file_b = dir.path().join("00000011.eblk");
        fs::write(&file_a, b"a").unwrap();
        fs::write(&file_b, b"b").unwrap();
        let leases = LeaseTable::new();
        let batch = leases.acquire_batch([SegmentId(10), SegmentId(11)]);
        assert_eq!(batch.len(), 2);
        assert!(!leases.retire(SegmentId(10), file_a.clone()));
        assert!(!leases.retire(SegmentId(11), file_b.clone()));
        assert!(file_a.exists());
        assert!(file_b.exists());
        drop(batch);
        assert!(!file_a.exists());
        assert!(!file_b.exists());

        db.mark_clean_shutdown().unwrap();
        drop(db);

        let reopened = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        let boot2 = reopened.begin_store_boot().unwrap();
        assert!(boot2.was_clean);
        assert_eq!(boot2.boot_gen, 2);
        assert!(boot2.seg_id_floor > last_allocated.0);
    }

    #[test]
    fn reserve_segment_id_window_keeps_seg_id_hi_unchanged_on_sqlite_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        let _ = db.begin_store_boot().unwrap();

        let initial_hi = db.seg_id_hi.load(Ordering::Acquire);
        assert_eq!(initial_hi, 1 + SEG_ID_STRIDE);

        // Put the write connection in query_only mode to simulate a SQLite write error.
        db.conn
            .lock()
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();
        for _ in 0..SEG_ID_STRIDE {
            let _ = db.alloc_segment_id();
        }
        assert_eq!(
            db.seg_id_hi.load(Ordering::Acquire),
            initial_hi,
            "seg_id_hi must not advance when persisting next_segment_id fails"
        );
        assert_eq!(
            get_meta_u64(&db.read_conn.lock(), "next_segment_id").unwrap(),
            initial_hi
        );

        // Re-enable writes; the next allocation must retry and persist the new watermark.
        db.conn
            .lock()
            .execute_batch("PRAGMA query_only = OFF;")
            .unwrap();
        let next_seg = db.alloc_segment_id();
        let updated_hi = db.seg_id_hi.load(Ordering::Acquire);
        assert!(updated_hi > next_seg.0);
        assert_eq!(
            get_meta_u64(&db.read_conn.lock(), "next_segment_id").unwrap(),
            updated_hi
        );
    }

    #[test]
    fn commit_compaction_with_refs_skips_and_tracks_pack_refs_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        assert_eq!(db.live_pack_count(), 0);
        assert!(!db.has_any_pack_refs.load(Ordering::Acquire));

        let mk_seg = |id: u64, level: SegmentLevel| SegmentMeta {
            seg_id: SegmentId(id),
            level,
            bucket: Some(0),
            rel_path: format!("blocks/{id:08}.eblk"),
            epoch: 1,
            size_bytes: 256,
            sha256: [u8::try_from(id).unwrap(); 32],
            event_count: 10,
            min_seq: Sequence::new(NonZeroU64::new(1).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(10).unwrap()),
            earliest_at: Timestamp::from_millis(100),
            latest_at: Timestamp::from_millis(200),
            earliest_ingested_at: Timestamp::from_millis(100),
            latest_ingested_at: Timestamp::from_millis(200),
            replicas: REPLICA_BIT_LOCAL,
        };

        let seg1 = mk_seg(1, SegmentLevel::L0);
        db.commit_sealed_wal(1, 1, &seg1, b"f1").unwrap();
        assert!(!db.has_any_pack_refs.load(Ordering::Acquire));

        // Zero-pack compaction skips segment_pack_refs queries and commits cleanly.
        let seg2 = mk_seg(2, SegmentLevel::L1);
        db.commit_compaction_with_refs(
            1,
            &[SegmentId(1)],
            &[CompactionAddEntry {
                meta: &seg2,
                filter_blob: b"f2",
                explicit_pack_ids: &[],
                inherit_from: &[SegmentId(1)],
            }],
        )
        .unwrap();
        assert!(!db.has_any_pack_refs.load(Ordering::Acquire));
        assert!(db.segment_pack_refs_for(SegmentId(2)).unwrap().is_empty());

        // Register a pack and attach a pack ref via compaction, then verify inheritance and retirement cleanup.
        let pack1 = PackMeta {
            pack_id: PackId(10),
            rel_path: "packs/00000010.epk".to_string(),
            epoch: 1,
            size_bytes: 512,
            sha256: [7u8; 32],
            entry_count: 2,
            replicas: REPLICA_BIT_LOCAL,
            created_at_ms: 100,
        };
        db.commit_sealed_pack(1, &pack1).unwrap();
        assert_eq!(db.live_pack_count(), 1);

        let seg3 = mk_seg(3, SegmentLevel::L2);
        db.commit_compaction_with_refs(
            1,
            &[SegmentId(2)],
            &[CompactionAddEntry {
                meta: &seg3,
                filter_blob: b"f3",
                explicit_pack_ids: &[PackId(10)],
                inherit_from: &[SegmentId(2)],
            }],
        )
        .unwrap();
        assert!(db.has_any_pack_refs.load(Ordering::Acquire));
        assert_eq!(
            db.segment_pack_refs_for(SegmentId(3)).unwrap(),
            vec![PackId(10)]
        );

        // Even after reopening with the pack retired (live_pack_count == 0), has_any_pack_refs detects existing refs.
        db.retire_pack(1, PackId(10)).unwrap();
        assert_eq!(db.live_pack_count(), 0);
        drop(db);

        let reopened = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        assert_eq!(reopened.live_pack_count(), 0);
        assert!(reopened.has_any_pack_refs.load(Ordering::Acquire));

        let seg4 = mk_seg(4, SegmentLevel::L3);
        reopened
            .commit_compaction_with_refs(
                1,
                &[SegmentId(3)],
                &[CompactionAddEntry {
                    meta: &seg4,
                    filter_blob: b"f4",
                    explicit_pack_ids: &[],
                    inherit_from: &[SegmentId(3)],
                }],
            )
            .unwrap();
        assert_eq!(
            reopened.segment_pack_refs_for(SegmentId(4)).unwrap(),
            vec![PackId(10)]
        );
        assert!(
            reopened
                .segment_pack_refs_for(SegmentId(3))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn fresh_manifest_enables_incremental_auto_vacuum_and_sqlite_pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        {
            let w = db.conn.lock();
            let auto_vacuum: i64 = w.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
            let cache_size: i64 = w.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
            let journal_limit: i64 = w
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .unwrap();
            let synchronous: i64 = w.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
            assert_eq!(
                auto_vacuum, 2,
                "expected INCREMENTAL auto_vacuum on fresh db"
            );
            assert_eq!(cache_size, -1024);
            assert_eq!(journal_limit, 8_388_608);
            assert_eq!(synchronous, 2, "synchronous must remain FULL");
        }
        {
            let r = db.read_conn.lock();
            let cache_size: i64 = r.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
            let journal_limit: i64 = r
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .unwrap();
            let query_only: i64 = r.query_row("PRAGMA query_only", [], |r| r.get(0)).unwrap();
            assert_eq!(cache_size, -1024);
            assert_eq!(journal_limit, 8_388_608);
            assert_eq!(query_only, 1);
        }

        // Migrating an existing v4 DB leaves its original auto_vacuum mode untouched.
        let v4_path = dir.path().join("legacy_v4.db");
        seed_v4_manifest_db(&v4_path);
        let migrated = ManifestDb::open(&v4_path, PartitionSpec::default(), 1).unwrap();
        let legacy_auto_vacuum: i64 = migrated
            .conn
            .lock()
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        assert_eq!(legacy_auto_vacuum, 0);
    }

    #[test]
    fn incremental_vacuum_and_checkpoint_reclaims_freelist_and_truncates_wal() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let wal_path = dir.path().join("manifest.db-wal");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();

        let mk_seg = |id: u64| SegmentMeta {
            seg_id: SegmentId(id),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: format!("blocks/L0/{id:08}.eblk"),
            epoch: 1,
            size_bytes: 512,
            sha256: [u8::try_from(id % 251).unwrap(); 32],
            event_count: 10,
            min_seq: Sequence::new(NonZeroU64::new((id - 1) * 10 + 1).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(id * 10).unwrap()),
            earliest_at: Timestamp::from_millis(100),
            latest_at: Timestamp::from_millis(200),
            earliest_ingested_at: Timestamp::from_millis(100),
            latest_ingested_at: Timestamp::from_millis(200),
            replicas: REPLICA_BIT_LOCAL,
        };

        // Pseudo-random incompressible payloads so segment_filters allocate real SQLite pages.
        let mk_incompressible_blob = |seed: u64| -> Vec<u8> {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut out = Vec::with_capacity(8_192);
            out.push(0x00);
            for _ in 1..8_192 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                out.push((state & 0xff) as u8);
            }
            out
        };

        for id in 1..=64u64 {
            let seg = mk_seg(id);
            let blob = mk_incompressible_blob(id);
            db.commit_sealed_wal(1, id, &seg, &blob).unwrap();
        }

        let retire_ids: Vec<SegmentId> = (1..=60u64).map(SegmentId).collect();
        let replacement = mk_seg(65);
        db.commit_compaction(1, &retire_ids, &[(&replacement, b"compact")])
            .unwrap();
        db.purge_retired(&retire_ids).unwrap();

        let freelist_before: i64 = db
            .conn
            .lock()
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        let wal_size_before = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(freelist_before > 0, "expected freelist pages after purge");
        assert!(
            wal_size_before > 0,
            "expected non-empty WAL before checkpoint"
        );

        db.incremental_vacuum_and_checkpoint();

        let freelist_after: i64 = db
            .conn
            .lock()
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        let wal_size_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(
            freelist_after < freelist_before,
            "expected incremental_vacuum to shrink freelist ({freelist_after} vs {freelist_before})"
        );
        assert_eq!(wal_size_after, 0, "expected WAL truncated to 0 bytes");

        // Best-effort call while a read transaction is active must return without blocking.
        {
            let mut rconn = db.read_conn.lock();
            let tx = rconn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .unwrap();
            let _count: i64 = tx
                .query_row("SELECT COUNT(*) FROM segments", [], |r| r.get(0))
                .unwrap();
            db.incremental_vacuum_and_checkpoint();
            tx.commit().unwrap();
        }
        let restored_timeout: i64 = db
            .conn
            .lock()
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(restored_timeout, 5_000);
    }

    fn sample_segment_meta(id: u64) -> SegmentMeta {
        SegmentMeta {
            seg_id: SegmentId(id),
            level: SegmentLevel::L0,
            bucket: None,
            rel_path: format!("blocks/L0/{id:08}.eblk"),
            epoch: 1,
            size_bytes: 512,
            sha256: [u8::try_from(id % 251).unwrap(); 32],
            event_count: 10,
            min_seq: Sequence::new(NonZeroU64::new((id - 1) * 10 + 1).unwrap()),
            max_seq: Sequence::new(NonZeroU64::new(id * 10).unwrap()),
            earliest_at: Timestamp::from_millis(100),
            latest_at: Timestamp::from_millis(200),
            earliest_ingested_at: Timestamp::from_millis(100),
            latest_ingested_at: Timestamp::from_millis(200),
            replicas: REPLICA_BIT_LOCAL,
        }
    }

    fn sample_bloom_and_fuse_blobs() -> (Vec<u8>, Vec<u8>) {
        use crate::index::{Bloom2048, Bloom4096, Fuse8};
        use crate::segment::{
            LabelFilter, SegmentFilter, SegmentKeyRange, TermFilter2048, TermFilter4096,
        };

        let mut fts_bloom = Bloom4096::default();
        fts_bloom.insert_bytes(b"hello");
        let mut sender_bloom = Bloom2048::default();
        sender_bloom.insert_i64(42);
        let mut ingested_bloom = Bloom4096::default();
        ingested_bloom.insert_bytes(b"100");
        let bloom_filter = SegmentFilter {
            has_parents: false,
            has_fts: true,
            has_senders: true,
            has_ingested_fine: true,
            has_ingested_coarse: false,
            fts: TermFilter4096::Bloom(Box::new(fts_bloom)),
            senders: TermFilter2048::Bloom(Box::new(sender_bloom)),
            parents: TermFilter2048::None,
            ingested_bloom: Some(Box::new(ingested_bloom)),
            kinds: LabelFilter::Unknown,
            sources: LabelFilter::Unknown,
            streams: LabelFilter::Unknown,
            has_short_text: false,
            ascii_chars: [0, 0],
            key_range: SegmentKeyRange::Unknown,
        };

        let keys: Vec<u64> = (1..=1_024u64)
            .map(|k| k.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .collect();
        let fuse = Fuse8::build(&keys).unwrap();
        let fuse_filter = SegmentFilter {
            has_parents: false,
            has_fts: true,
            has_senders: false,
            has_ingested_fine: false,
            has_ingested_coarse: false,
            fts: TermFilter4096::Fuse(fuse),
            senders: TermFilter2048::None,
            parents: TermFilter2048::None,
            ingested_bloom: None,
            kinds: LabelFilter::Unknown,
            sources: LabelFilter::Unknown,
            streams: LabelFilter::Unknown,
            has_short_text: false,
            ascii_chars: [0, 0],
            key_range: SegmentKeyRange::Unknown,
        };
        (bloom_filter.encode(), fuse_filter.encode())
    }

    #[test]
    fn segment_filter_compression_round_trips_alongside_legacy_uncompressed_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("manifest.db");
        let db = ManifestDb::open(&db_path, PartitionSpec::default(), 1).unwrap();
        let (bloom_blob, fuse_blob) = sample_bloom_and_fuse_blobs();
        assert_eq!(bloom_blob[0], 0x30);
        assert_eq!(fuse_blob[0], 0x30);

        let (seg1, seg2, seg3) = (
            sample_segment_meta(1),
            sample_segment_meta(2),
            sample_segment_meta(3),
        );
        db.commit_sealed_wal_batch(
            1,
            &[
                (1, &seg1, bloom_blob.as_slice()),
                (2, &seg2, fuse_blob.as_slice()),
                (3, &seg3, b"legacy-raw"),
            ],
        )
        .unwrap();

        // Overwrite seg3 directly in SQLite with an uncompressed bloom blob to simulate legacy data.
        db.conn
            .lock()
            .execute(
                "INSERT OR REPLACE INTO segment_filters (seg_id, filter_blob) VALUES (?1, ?2)",
                params![3i64, bloom_blob.as_slice()],
            )
            .unwrap();

        {
            let raw_conn = db.read_conn.lock();
            let raw1: Vec<u8> = raw_conn
                .query_row(
                    "SELECT filter_blob FROM segment_filters WHERE seg_id = 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(raw1[0], FILTER_BLOB_ZSTD_TAG);
            assert!(raw1.len() < bloom_blob.len());

            let raw2: Vec<u8> = raw_conn
                .query_row(
                    "SELECT filter_blob FROM segment_filters WHERE seg_id = 2",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(raw2, fuse_blob);

            let raw3: Vec<u8> = raw_conn
                .query_row(
                    "SELECT filter_blob FROM segment_filters WHERE seg_id = 3",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(raw3, bloom_blob);
        }

        let loaded = db
            .filter_blobs_for(&[SegmentId(1), SegmentId(2), SegmentId(3)])
            .unwrap();
        assert_eq!(loaded[&SegmentId(1)], bloom_blob);
        assert_eq!(loaded[&SegmentId(2)], fuse_blob);
        assert_eq!(loaded[&SegmentId(3)], bloom_blob);
        for seg_id in [SegmentId(1), SegmentId(2), SegmentId(3)] {
            assert!(crate::segment::SegmentFilter::decode(&loaded[&seg_id]).is_some());
        }

        let with_filters = db.live_segments_with_filters().unwrap();
        assert_eq!(with_filters.len(), 3);
        assert_eq!(with_filters[0].1, bloom_blob);
        assert_eq!(with_filters[1].1, fuse_blob);
        assert_eq!(with_filters[2].1, bloom_blob);

        let snap = db.snapshot_with_filters().unwrap();
        assert_eq!(snap.segment_filters[0], (SegmentId(1), bloom_blob.clone()));
        assert_eq!(snap.segment_filters[1], (SegmentId(2), fuse_blob.clone()));
        assert_eq!(snap.segment_filters[2], (SegmentId(3), bloom_blob.clone()));

        let seeded =
            ManifestDb::open(&dir.path().join("seeded.db"), PartitionSpec::default(), 1).unwrap();
        seeded
            .seed_from_snapshot(
                &snap.snapshot,
                &snap.segment_filters,
                &snap.segment_pack_refs,
                true,
            )
            .unwrap();
        let seeded_loaded = seeded
            .filter_blobs_for(&[SegmentId(1), SegmentId(2), SegmentId(3)])
            .unwrap();
        assert_eq!(seeded_loaded, loaded);
    }
}
