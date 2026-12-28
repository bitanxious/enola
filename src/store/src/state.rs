use std::fs;
use std::io;
use std::path::Path;

use kernel::{Change, State, StorageError};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS kv (
        area TEXT NOT NULL,
        key TEXT NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (area, key)
    ) WITHOUT ROWID;
";

pub struct StateDb {
    conn: Mutex<Connection>,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| storage_err("create state dir", source))?;
        }
        let conn = Connection::open(path).map_err(|source| storage_err("open state db", source))?;
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|source| storage_err("configure state db", source))?;
        let version: i64 = conn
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
            conn.execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(|source| storage_err("enable state wal", source))?;
            conn.execute_batch(SCHEMA)
                .map_err(|source| storage_err("init state schema", source))?;
            conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
                .map_err(|source| storage_err("set state schema version", source))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl State for StateDb {
    fn get(&self, area: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached("SELECT value FROM kv WHERE area = ?1 AND key = ?2")
            .map_err(|source| storage_err("prepare state get", source))?;
        stmt.query_row(params![area, key], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(|source| storage_err("read state key", source))
    }

    fn list(&self, area: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let conn = self.conn.lock();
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
        let mut conn = self.conn.lock();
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
            for (area, changes) in writes {
                for change in *changes {
                    if let Some(value) = &change.value {
                        upsert
                            .execute(params![*area, change.key, value])
                            .map_err(|source| storage_err("upsert state key", source))?;
                    } else {
                        delete
                            .execute(params![*area, change.key])
                            .map_err(|source| storage_err("delete state key", source))?;
                    }
                }
            }
        }
        tx.commit()
            .map_err(|source| storage_err("commit state transaction", source))?;
        Ok(())
    }

    fn sync(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock();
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
}
