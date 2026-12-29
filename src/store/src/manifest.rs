use std::collections::{HashMap, HashSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use kernel::{NodeId, Sequence, Timestamp};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::pack::PackId;

const SCHEMA_VERSION: i64 = 4;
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
        filter_blob BLOB NOT NULL DEFAULT X'',
        live INTEGER NOT NULL DEFAULT 1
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
    #[error("corrupt manifest field: {0}")]
    Corrupt(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SegmentId(pub u64);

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
    pub segments: Vec<SegmentMeta>,
    #[serde(default)]
    pub packs: Vec<PackMeta>,
    #[serde(default)]
    pub dicts: Vec<DictMeta>,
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
    partition: PartitionSpec,
    next_segment_id: AtomicU64,
    next_pack_id: AtomicU64,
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
             PRAGMA busy_timeout = 5000;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(ManifestError::Corrupt("unsupported newer manifest schema"));
        }
        if version != SCHEMA_VERSION {
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            if version > 0 && version < 4 && !table_has_column(&tx, "packs", "created_at_ms")? {
                tx.execute(
                    "ALTER TABLE packs ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0",
                    [],
                )?;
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
        Ok(Self {
            conn: Mutex::new(conn),
            partition,
            next_segment_id: AtomicU64::new(next_id),
            next_pack_id: AtomicU64::new(next_pack),
        })
    }

    pub fn advance_pack_id(&self, min_next: u64) {
        self.next_pack_id
            .fetch_max(min_next.max(1), Ordering::AcqRel);
    }

    pub fn max_assigned_sequence(&self) -> Result<Option<Sequence>, ManifestError> {
        let conn = self.conn.lock();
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

    pub fn epoch(&self) -> Result<u64, ManifestError> {
        let conn = self.conn.lock();
        get_meta_u64(&conn, "epoch")
    }

    pub fn generation(&self) -> Result<u64, ManifestError> {
        let conn = self.conn.lock();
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
        SegmentId(self.next_segment_id.fetch_add(1, Ordering::AcqRel))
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
        let generation = bump_generation(&tx)?;
        tx.commit()?;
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
        let conn = self.conn.lock();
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
        tx.execute(
            "UPDATE packs SET live = 0 WHERE pack_id = ?1",
            params![pack_id.0.cast_signed()],
        )?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        Ok(generation)
    }

    pub fn live_packs(&self) -> Result<Vec<PackMeta>, ManifestError> {
        let conn = self.conn.lock();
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
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached("SELECT pack_id FROM packs")?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut set = HashSet::new();
        for row in rows {
            set.insert(PackId(row?.cast_unsigned()));
        }
        Ok(set)
    }

    pub fn sealed_wals(&self) -> Result<HashSet<u64>, ManifestError> {
        let conn = self.conn.lock();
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
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        if entries.is_empty() {
            return get_meta_u64(&tx, "manifest_gen");
        }
        let prev_max = get_meta_u64(&tx, "max_assigned_seq").unwrap_or(0);
        let mut max_seq_seen = prev_max;
        let mut max_seg_id = 0u64;
        {
            let mut wal_stmt =
                tx.prepare_cached("INSERT INTO wal_sealed (wal_id, seg_id) VALUES (?1, ?2)")?;
            for &(wal_id, segment, filter_blob) in entries {
                wal_stmt.execute(params![
                    wal_id.cast_signed(),
                    segment.seg_id.0.cast_signed()
                ])?;
                insert_segment(&tx, segment, filter_blob)?;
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
            .max(max_seg_id.saturating_add(1));
        set_meta_u64(&tx, "next_segment_id", next_id)?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        Ok(generation)
    }

    pub fn commit_compaction(
        &self,
        writer_epoch: u64,
        retire: &[SegmentId],
        add: &[(&SegmentMeta, &[u8])],
    ) -> Result<u64, ManifestError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_epoch(&tx, writer_epoch)?;
        let mut max_added = 0u64;
        let mut max_seq_seen = get_meta_u64(&tx, "max_assigned_seq").unwrap_or(0);
        for &old in retire {
            let old_max: Option<i64> = tx
                .query_row(
                    "SELECT max_seq FROM segments WHERE seg_id = ?1 AND live = 1",
                    params![old.0.cast_signed()],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(old_max) = old_max else {
                return Err(ManifestError::Corrupt("compaction input already retired"));
            };
            max_seq_seen = max_seq_seen.max(old_max.cast_unsigned());
            let changed = tx.execute(
                "UPDATE segments SET live = 0 WHERE seg_id = ?1 AND live = 1",
                params![old.0.cast_signed()],
            )?;
            if changed != 1 {
                return Err(ManifestError::Corrupt("compaction input already retired"));
            }
        }
        for &(seg, filter_blob) in add {
            insert_segment(&tx, seg, filter_blob)?;
            max_added = max_added.max(seg.seg_id.0);
            max_seq_seen = max_seq_seen.max(seg.max_seq.get());
        }
        set_meta_u64(&tx, "max_assigned_seq", max_seq_seen)?;
        let next_id = self
            .next_segment_id
            .load(Ordering::Acquire)
            .max(max_added.saturating_add(1));
        set_meta_u64(&tx, "next_segment_id", next_id)?;
        let generation = bump_generation(&tx)?;
        tx.commit()?;
        Ok(generation)
    }

    pub fn purge_retired(&self, seg_ids: &[SegmentId]) -> Result<(), ManifestError> {
        if seg_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt =
                tx.prepare_cached("DELETE FROM segments WHERE live = 0 AND seg_id = ?1")?;
            for &seg_id in seg_ids {
                stmt.execute(params![seg_id.0.cast_signed()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn live_segments(&self) -> Result<Vec<SegmentMeta>, ManifestError> {
        Ok(self
            .live_segments_with_filters()?
            .into_iter()
            .map(|(meta, _)| meta)
            .collect())
    }

    pub fn live_segments_with_filters(&self) -> Result<Vec<(SegmentMeta, Vec<u8>)>, ManifestError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                    min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                    latest_ingested_at, replicas, filter_blob
             FROM segments
             WHERE live = 1
             ORDER BY level DESC, bucket ASC, seg_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_segment_with_filter)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn retired_paths(&self) -> Result<Vec<(SegmentId, String)>, ManifestError> {
        let conn = self.conn.lock();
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
        let conn = self.conn.lock();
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
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let epoch = get_meta_u64(&tx, "epoch")?;
        let generation = get_meta_u64(&tx, "manifest_gen")?;
        let mut segments = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
                        min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
                        latest_ingested_at, replicas, filter_blob
                 FROM segments
                 WHERE live = 1
                 ORDER BY level DESC, bucket ASC, seg_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_segment_with_filter)?;
            for row in rows {
                segments.push(row?.0);
            }
        }
        let mut packs = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT pack_id, path, epoch, size_bytes, sha256, entry_count, replicas, created_at_ms
                 FROM packs
                 WHERE live = 1
                 ORDER BY pack_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_pack)?;
            for row in rows {
                packs.push(row?);
            }
        }
        let mut dicts = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT dict_id, path, size_bytes, sha256, replicas, created_at_ms
                 FROM dicts
                 ORDER BY created_at_ms ASC, dict_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_dict)?;
            for row in rows {
                dicts.push(row?);
            }
        }
        tx.commit()?;
        Ok(ManifestSnapshot {
            partition: self.partition,
            epoch,
            generation,
            segments,
            packs,
            dicts,
        })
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
    let text: String = conn.query_row(
        "SELECT value FROM meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )?;
    text.parse::<u64>()
        .map_err(|_| ManifestError::Corrupt("invalid u64 meta entry"))
}

fn set_meta_u64(conn: &Connection, key: &str, value: u64) -> Result<(), ManifestError> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value.to_string()],
    )?;
    Ok(())
}

fn insert_segment(
    conn: &Connection,
    seg: &SegmentMeta,
    filter_blob: &[u8],
) -> Result<(), ManifestError> {
    conn.execute(
        "INSERT INTO segments (
            seg_id, level, bucket, path, epoch, size_bytes, sha256, event_count,
            min_seq, max_seq, earliest_at, latest_at, earliest_ingested_at,
            latest_ingested_at, replicas, filter_blob, live
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1)",
        params![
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
            filter_blob,
        ],
    )?;
    Ok(())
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

fn row_to_segment_with_filter(row: &rusqlite::Row<'_>) -> rusqlite::Result<(SegmentMeta, Vec<u8>)> {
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
    let filter_blob: Vec<u8> = row.get(15)?;
    Ok((
        SegmentMeta {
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
        },
        filter_blob,
    ))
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
}
