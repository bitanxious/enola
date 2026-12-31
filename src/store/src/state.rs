use std::collections::VecDeque;
use std::fs;
use std::io;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;

use kernel::{Change, Sequence, State, StorageError};
use parking_lot::{Condvar, Mutex};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS kv (
        area TEXT NOT NULL,
        key TEXT NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (area, key)
    ) WITHOUT ROWID;
";
const MAX_STATE_GROUP_CHANGES: usize = 4_096;
const MAX_STATE_LEADER_ROUNDS: usize = 16;

type WaiterHandle = Arc<(Mutex<StateWaiter>, Condvar)>;

struct OwnedWriteBatch {
    writes: Vec<(String, Vec<Change>)>,
    change_count: usize,
}

struct StateWaiter {
    batch: Option<OwnedWriteBatch>,
    result: Option<Result<(), StorageError>>,
    handoff: bool,
    done: bool,
}

#[derive(Default)]
struct StateGroupCommitQueue {
    leader_active: bool,
    waiters: VecDeque<(usize, WaiterHandle)>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<StateGroupCommitQueue>,
    active: bool,
}

struct DrainedWaitersGuard {
    waiters: Vec<WaiterHandle>,
}

/// Durable key-value state database backed by `SQLite` WAL with group-committed writes and
/// a dedicated read-only connection.
pub struct StateDb {
    writer: Mutex<Connection>,
    reader: Mutex<Connection>,
    group_commit: Mutex<StateGroupCommitQueue>,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let drained: Vec<WaiterHandle> = {
            let mut gc = self.queue.lock();
            gc.leader_active = false;
            gc.waiters.drain(..).map(|(_, waiter)| waiter).collect()
        };
        handoff_waiter_list(drained);
    }
}

impl Drop for DrainedWaitersGuard {
    fn drop(&mut self) {
        for waiter in self.waiters.drain(..) {
            let mut guard = waiter.0.lock();
            if !guard.done {
                guard.result = Some(Err(storage_err(
                    "group commit state",
                    io::Error::other("group commit leader aborted"),
                )));
                guard.done = true;
                waiter.1.notify_one();
            }
        }
    }
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| storage_err("create state dir", source))?;
        }
        let writer =
            Connection::open(path).map_err(|source| storage_err("open state db", source))?;
        writer
            .execute_batch(
                "PRAGMA synchronous = FULL;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA cache_size = -1024;
                 PRAGMA journal_size_limit = 8388608;",
            )
            .map_err(|source| storage_err("configure state db", source))?;
        let version: i64 = writer
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|source| storage_err("read state schema version", source))?;
        if version > SCHEMA_VERSION {
            return Err(storage_err(
                "check state schema version",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported state schema version {version}"),
                ),
            ));
        }
        if version != SCHEMA_VERSION {
            writer
                .execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(|source| storage_err("enable state wal", source))?;
            writer
                .execute_batch(SCHEMA)
                .map_err(|source| storage_err("init state schema", source))?;
            writer
                .execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
                .map_err(|source| storage_err("set state schema version", source))?;
        }
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|source| storage_err("open state reader db", source))?;
        reader
            .execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA cache_size = -1024;
                 PRAGMA journal_size_limit = 8388608;",
            )
            .map_err(|source| storage_err("configure state reader db", source))?;
        Ok(Self {
            writer: Mutex::new(writer),
            reader: Mutex::new(reader),
            group_commit: Mutex::default(),
        })
    }

    /// Returns the minimum persisted subscriber cursor across all `position/*` state areas.
    pub fn min_subscriber_position(&self) -> Result<Option<Sequence>, StorageError> {
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT value FROM kv
                 WHERE area > 'position/' AND area < 'position0' AND key = 'sequence'",
            )
            .map_err(|source| storage_err("prepare subscriber position query", source))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|source| storage_err("query subscriber positions", source))?;
        let mut min_seq: Option<Sequence> = None;
        for row in rows {
            let value = row.map_err(|source| storage_err("read subscriber position", source))?;
            let raw = <[u8; 8]>::try_from(value.as_slice())
                .ok()
                .and_then(|bytes| NonZeroU64::new(u64::from_be_bytes(bytes)))
                .ok_or_else(|| {
                    storage_err(
                        "decode subscriber position",
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed 8-byte subscriber sequence",
                        ),
                    )
                })?;
            let seq = Sequence::new(raw);
            min_seq = Some(min_seq.map_or(seq, |cur| cur.min(seq)));
        }
        Ok(min_seq)
    }

    fn commit_leader_session(
        &self,
        mut leader_guard: LeaderGuard<'_>,
        writes: &[(&str, &[Change])],
        leader_changes: usize,
    ) -> Result<(), StorageError> {
        let mut conn = self.writer.lock();

        let initial_waiters = {
            let mut gc = self.group_commit.lock();
            drain_waiter_batch(&mut gc.waiters, leader_changes)
        };
        let mut initial_guard = DrainedWaitersGuard {
            waiters: initial_waiters,
        };
        let initial_batches = take_waiter_batches(&initial_guard.waiters);
        let leader_res = commit_state_tx(&mut conn, writes, &initial_batches);
        notify_waiters(&mut initial_guard, &leader_res);

        let mut rounds = 0usize;
        loop {
            let drained = {
                let mut gc = self.group_commit.lock();
                if gc.waiters.is_empty() {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    return leader_res;
                }
                if rounds >= MAX_STATE_LEADER_ROUNDS {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    let handoff_waiters: Vec<WaiterHandle> =
                        gc.waiters.drain(..).map(|(_, waiter)| waiter).collect();
                    drop(gc);
                    drop(conn);
                    handoff_waiter_list(handoff_waiters);
                    return leader_res;
                }
                drain_waiter_batch(&mut gc.waiters, 0)
            };
            rounds += 1;
            let mut drained_guard = DrainedWaitersGuard { waiters: drained };
            let batches = take_waiter_batches(&drained_guard.waiters);
            let batch_res = commit_state_tx(&mut conn, &[], &batches);
            notify_waiters(&mut drained_guard, &batch_res);
        }
    }
}

impl State for StateDb {
    fn get(&self, area: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let conn = self.reader.lock();
        let mut stmt = conn
            .prepare_cached("SELECT value FROM kv WHERE area = ?1 AND key = ?2")
            .map_err(|source| storage_err("prepare state get", source))?;
        stmt.query_row(params![area, key], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(|source| storage_err("read state key", source))
    }

    fn list(&self, area: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let conn = self.reader.lock();
        let mut results = Vec::new();
        if prefix.is_empty() {
            let mut stmt = conn
                .prepare_cached("SELECT key, value FROM kv WHERE area = ?1 ORDER BY key ASC")
                .map_err(|source| storage_err("prepare state list", source))?;
            let rows = stmt
                .query_map(params![area], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|source| storage_err("query state list", source))?;
            for row in rows {
                results.push(row.map_err(|source| storage_err("read state row", source))?);
            }
            return Ok(results);
        }
        if let Some(upper) = next_prefix(prefix) {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT key, value FROM kv WHERE area = ?1 AND key >= ?2 AND key < ?3 ORDER BY key ASC",
                )
                .map_err(|source| storage_err("prepare state prefix list", source))?;
            let rows = stmt
                .query_map(params![area, prefix, upper], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|source| storage_err("query state prefix list", source))?;
            for row in rows {
                results.push(row.map_err(|source| storage_err("read state row", source))?);
            }
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT key, value FROM kv WHERE area = ?1 AND key >= ?2 ORDER BY key ASC",
                )
                .map_err(|source| storage_err("prepare state prefix list", source))?;
            let rows = stmt
                .query_map(params![area, prefix], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|source| storage_err("query state prefix list", source))?;
            for row in rows {
                let (key, value) = row.map_err(|source| storage_err("read state row", source))?;
                if key.starts_with(prefix) {
                    results.push((key, value));
                }
            }
        }
        Ok(results)
    }

    fn write_many(&self, writes: &[(&str, &[Change])]) -> Result<(), StorageError> {
        let leader_changes: usize = writes.iter().fold(0usize, |acc, (_, changes)| {
            acc.saturating_add(changes.len())
        });
        if leader_changes == 0 {
            return Ok(());
        }

        let mut owned_opt: Option<OwnedWriteBatch> = None;
        loop {
            let (waiter, leader_guard) = {
                let mut gc = self.group_commit.lock();
                if !gc.leader_active {
                    gc.leader_active = true;
                    (
                        None,
                        Some(LeaderGuard {
                            queue: &self.group_commit,
                            active: true,
                        }),
                    )
                } else if let Some(batch) = owned_opt.take() {
                    let count = batch.change_count;
                    let entry = Arc::new((
                        Mutex::new(StateWaiter {
                            batch: Some(batch),
                            result: None,
                            handoff: false,
                            done: false,
                        }),
                        Condvar::new(),
                    ));
                    gc.waiters.push_back((count, Arc::clone(&entry)));
                    (Some(entry), None)
                } else {
                    (None, None)
                }
            };

            if waiter.is_none() && leader_guard.is_none() {
                owned_opt = Some(clone_writes(writes, leader_changes));
                continue;
            }

            if let Some(entry) = waiter {
                let mut guard = entry.0.lock();
                while !guard.done {
                    entry.1.wait(&mut guard);
                }
                if guard.handoff {
                    owned_opt = guard.batch.take();
                    continue;
                }
                return guard.result.take().unwrap_or_else(|| {
                    Err(storage_err(
                        "group commit state",
                        io::Error::other("missing group commit result"),
                    ))
                });
            }

            let Some(leader_guard) = leader_guard else {
                continue;
            };
            return self.commit_leader_session(leader_guard, writes, leader_changes);
        }
    }

    fn sync(&self) -> Result<(), StorageError> {
        let conn = self.writer.lock();
        let (busy, log, checkpointed): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(FULL);", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|source| storage_err("checkpoint state db", source))?;
        if busy != 0 && checkpointed < log {
            return Err(storage_err(
                "checkpoint state db",
                io::Error::new(io::ErrorKind::WouldBlock, "state wal checkpoint busy"),
            ));
        }
        Ok(())
    }
}

fn clone_writes(writes: &[(&str, &[Change])], change_count: usize) -> OwnedWriteBatch {
    let mut owned = Vec::with_capacity(writes.len());
    for &(area, changes) in writes {
        if !changes.is_empty() {
            owned.push((area.to_owned(), changes.to_vec()));
        }
    }
    OwnedWriteBatch {
        writes: owned,
        change_count,
    }
}

fn drain_waiter_batch(
    queue: &mut VecDeque<(usize, WaiterHandle)>,
    initial_changes: usize,
) -> Vec<WaiterHandle> {
    let mut batch = Vec::new();
    let mut total_changes = initial_changes;
    while let Some(&(entry_changes, _)) = queue.front() {
        let has_work = initial_changes > 0 || !batch.is_empty();
        if has_work && total_changes.saturating_add(entry_changes) > MAX_STATE_GROUP_CHANGES {
            break;
        }
        if let Some((_, item)) = queue.pop_front() {
            total_changes = total_changes.saturating_add(entry_changes);
            batch.push(item);
        }
    }
    batch
}

fn take_waiter_batches(waiters: &[WaiterHandle]) -> Vec<OwnedWriteBatch> {
    let mut batches = Vec::with_capacity(waiters.len());
    for waiter in waiters {
        let mut guard = waiter.0.lock();
        if let Some(batch) = guard.batch.take() {
            batches.push(batch);
        }
    }
    batches
}

fn notify_waiters(guard: &mut DrainedWaitersGuard, result: &Result<(), StorageError>) {
    for waiter in std::mem::take(&mut guard.waiters) {
        let mut state = waiter.0.lock();
        state.result = Some(match result {
            Ok(()) => Ok(()),
            Err(err) => Err(storage_err(
                "group commit state",
                io::Error::other(err.to_string()),
            )),
        });
        state.done = true;
        waiter.1.notify_one();
    }
}

fn handoff_waiter_list(waiters: Vec<WaiterHandle>) {
    for waiter in waiters {
        let mut guard = waiter.0.lock();
        guard.handoff = true;
        guard.done = true;
        waiter.1.notify_one();
    }
}

fn commit_state_tx(
    conn: &mut Connection,
    leader_writes: &[(&str, &[Change])],
    follower_batches: &[OwnedWriteBatch],
) -> Result<(), StorageError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|source| storage_err("begin state transaction", source))?;
    {
        let mut upsert = tx
            .prepare_cached(
                "INSERT INTO kv (area, key, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(area, key) DO UPDATE SET value = excluded.value",
            )
            .map_err(|source| storage_err("prepare state upsert", source))?;
        let mut delete = tx
            .prepare_cached("DELETE FROM kv WHERE area = ?1 AND key = ?2")
            .map_err(|source| storage_err("prepare state delete", source))?;
        for &(area, changes) in leader_writes {
            apply_changes(&mut upsert, &mut delete, area, changes)?;
        }
        for batch in follower_batches {
            for (area, changes) in &batch.writes {
                apply_changes(&mut upsert, &mut delete, area, changes)?;
            }
        }
    }
    tx.commit()
        .map_err(|source| storage_err("commit state transaction", source))?;
    Ok(())
}

fn apply_changes(
    upsert: &mut rusqlite::CachedStatement<'_>,
    delete: &mut rusqlite::CachedStatement<'_>,
    area: &str,
    changes: &[Change],
) -> Result<(), StorageError> {
    for change in changes {
        if let Some(value) = &change.value {
            upsert
                .execute(params![area, change.key, value])
                .map_err(|source| storage_err("upsert state key", source))?;
        } else {
            delete
                .execute(params![area, change.key])
                .map_err(|source| storage_err("delete state key", source))?;
        }
    }
    Ok(())
}

fn next_prefix(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let cp = u32::from(last);
        let next_cp = if cp == 0xD7FF { 0xE000 } else { cp + 1 };
        if let Some(next) = char::from_u32(next_cp) {
            chars.push(next);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn storage_err<E: std::error::Error + Send + Sync + 'static>(
    action: &'static str,
    source: E,
) -> StorageError {
    StorageError::Failed {
        action,
        source: Box::new(source),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use super::*;

    #[test]
    fn atomic_multi_area_writes_and_prefix_listing_work() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();
        db.write_many(&[
            (
                "module/a",
                &[
                    Change {
                        key: "k/1".to_owned(),
                        value: Some(b"one".to_vec()),
                    },
                    Change {
                        key: "k/2".to_owned(),
                        value: Some(b"two".to_vec()),
                    },
                    Change {
                        key: "other".to_owned(),
                        value: Some(b"three".to_vec()),
                    },
                ],
            ),
            (
                "module/b",
                &[Change {
                    key: "cursor".to_owned(),
                    value: Some(vec![1, 2, 3]),
                }],
            ),
        ])
        .unwrap();

        assert_eq!(db.get("module/a", "k/1").unwrap().unwrap(), b"one");
        let prefixed = db.list("module/a", "k/").unwrap();
        assert_eq!(prefixed.len(), 2);
        assert_eq!(prefixed[0].0, "k/1");
        assert_eq!(prefixed[1].0, "k/2");

        db.write_many(&[(
            "module/a",
            &[Change {
                key: "k/1".to_owned(),
                value: None,
            }],
        )])
        .unwrap();
        assert!(db.get("module/a", "k/1").unwrap().is_none());
        db.sync().unwrap();
    }

    #[test]
    fn prefix_listing_handles_unicode_surrogate_boundary() {
        assert_eq!(next_prefix("a\u{D7FF}").as_deref(), Some("a\u{E000}"));
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();
        db.write_many(&[(
            "m",
            &[
                Change {
                    key: "a\u{D7FF}x".to_owned(),
                    value: Some(b"hit".to_vec()),
                },
                Change {
                    key: "a\u{E000}x".to_owned(),
                    value: Some(b"miss".to_vec()),
                },
            ],
        )])
        .unwrap();
        let found = db.list("m", "a\u{D7FF}").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "a\u{D7FF}x");
    }

    #[test]
    fn concurrent_group_commit_write_many_and_ro_reads_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let db = Arc::new(StateDb::open(&db_path).unwrap());
        db.write_many(&[]).unwrap();

        let writers_done = Arc::new(AtomicBool::new(false));
        let mut reader_handles = Vec::new();
        for reader_id in 0..4usize {
            let db_r = Arc::clone(&db);
            let done_r = Arc::clone(&writers_done);
            reader_handles.push(thread::spawn(move || {
                let area = format!("worker/{}", reader_id % 16);
                let mut iterations = 0usize;
                while !done_r.load(Ordering::Acquire) || iterations < 5 {
                    let listed = db_r.list(&area, "batch/").unwrap();
                    for (k, v) in &listed {
                        assert!(k.starts_with("batch/"));
                        assert!(!v.is_empty());
                    }
                    let _ = db_r.get(&area, "batch/00").unwrap();
                    iterations += 1;
                }
            }));
        }

        let mut writer_handles = Vec::new();
        for tid in 0..16usize {
            let db_w = Arc::clone(&db);
            writer_handles.push(thread::spawn(move || {
                let area = format!("worker/{tid}");
                for batch in 0..20usize {
                    let key_live = format!("batch/{batch:02}");
                    let key_temp = format!("temp/{batch:02}");
                    let payload = format!("t{tid}-b{batch}").into_bytes();
                    db_w.write_many(&[(
                        area.as_str(),
                        &[
                            Change {
                                key: key_live.clone(),
                                value: Some(payload.clone()),
                            },
                            Change {
                                key: key_temp.clone(),
                                value: Some(b"ephemeral".to_vec()),
                            },
                        ],
                    )])
                    .unwrap();
                    assert_eq!(db_w.get(&area, &key_live).unwrap().unwrap(), payload);
                    db_w.write_many(&[(
                        area.as_str(),
                        &[Change {
                            key: key_temp,
                            value: None,
                        }],
                    )])
                    .unwrap();
                }
            }));
        }

        for h in writer_handles {
            h.join().unwrap();
        }
        writers_done.store(true, Ordering::Release);
        for h in reader_handles {
            h.join().unwrap();
        }

        for tid in 0..16usize {
            let area = format!("worker/{tid}");
            let listed = db.list(&area, "batch/").unwrap();
            assert_eq!(listed.len(), 20);
            for (batch, (k, v)) in listed.iter().enumerate() {
                assert_eq!(k, &format!("batch/{batch:02}"));
                assert_eq!(v, format!("t{tid}-b{batch}").as_bytes());
            }
            assert!(db.list(&area, "temp/").unwrap().is_empty());
        }
        db.sync().unwrap();
        drop(db);

        let reopened = StateDb::open(&db_path).unwrap();
        for tid in 0..16usize {
            let area = format!("worker/{tid}");
            let listed = reopened.list(&area, "batch/").unwrap();
            assert_eq!(listed.len(), 20);
            assert_eq!(
                reopened.get(&area, "batch/19").unwrap().unwrap(),
                format!("t{tid}-b19").as_bytes()
            );
        }
    }

    #[test]
    fn state_db_applies_sqlite_cache_and_journal_pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();
        {
            let w = db.writer.lock();
            let cache_size: i64 = w.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
            let journal_limit: i64 = w
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .unwrap();
            let synchronous: i64 = w.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
            assert_eq!(cache_size, -1024);
            assert_eq!(journal_limit, 8_388_608);
            assert_eq!(synchronous, 2);
        }
        {
            let r = db.reader.lock();
            let cache_size: i64 = r.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
            let journal_limit: i64 = r
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .unwrap();
            let query_only: i64 = r.query_row("PRAGMA query_only", [], |r| r.get(0)).unwrap();
            assert_eq!(cache_size, -1024);
            assert_eq!(journal_limit, 8_388_608);
            assert_eq!(query_only, 1);
        }
    }
}
