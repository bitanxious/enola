use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::task;

use crate::event::{
    Cursor, Event, InstanceName, Key, Kind, Origin, Sequence, StoredEvent, StoredEventRef,
    StreamId, Timestamp,
};

type Entries = HashMap<(String, String), Vec<u8>>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    #[error("storage failed to {action}")]
    Failed {
        action: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("storage task stopped while trying to {action}")]
    Interrupted {
        action: &'static str,
        #[source]
        source: task::JoinError,
    },
    #[error("stored position for {instance} is damaged")]
    DamagedPosition { instance: InstanceName },
    #[error("stored position for {instance} is past the end of the journal")]
    PositionAhead { instance: InstanceName },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub key: String,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetter {
    pub sequence: Sequence,
    pub reason: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReplayOrder {
    #[default]
    StrictSequence,
    SegmentOrder,
}

/// Outcome of attempting a cache-resident, non-blocking journal read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmVisit {
    /// Read completed entirely from RAM without blocking I/O.
    Complete,
    /// Read hit an uncached resource or inline scan bound and must run on a blocking thread.
    NeedsBlocking,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub source: Option<InstanceName>,
    pub stream: Option<StreamId>,
    pub kind: Option<Kind>,
    pub sender: Option<i64>,
    pub text: Option<String>,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub ingested_since: Option<Timestamp>,
    pub ingested_until: Option<Timestamp>,
    pub parent: Option<Origin>,
    pub limit: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreHealth {
    pub sealed_segments: usize,
    pub waiting_logs: usize,
    pub unsealed_events: usize,
    pub last_seal_error: Option<String>,
    pub last_merge_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct MemoryJournal {
    events: Mutex<Vec<StoredEvent>>,
}

#[derive(Debug, Default)]
pub struct MemoryState {
    entries: Mutex<Entries>,
}

#[derive(Clone)]
pub struct StateArea {
    state: Arc<dyn State>,
    area: Arc<str>,
}

pub trait JournalWriter: Send + Sync + 'static {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError>;

    fn append_shared(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        self.append(&events)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError>;
}

pub trait JournalReader: Send + Sync + 'static {
    fn last(&self) -> Result<Option<Sequence>, StorageError>;

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError>;

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError>;

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError>;

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError>;

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError>;

    fn streams(&self) -> Result<Vec<StreamId>, StorageError>;

    fn health(&self) -> StoreHealth;

    fn visit_latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        for entry in self.latest(stream, before, limit)? {
            if !visit(entry.as_ref()) {
                break;
            }
        }
        Ok(())
    }

    fn visit_find(
        &self,
        stream: &StreamId,
        key: &Key,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        for entry in self.find(stream, key)? {
            if !visit(entry.as_ref()) {
                break;
            }
        }
        Ok(())
    }

    fn visit_query(
        &self,
        query: &Query,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        for entry in self.query(query)? {
            if !visit(entry.as_ref()) {
                break;
            }
        }
        Ok(())
    }

    fn visit_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        for entry in self.read_after(position, limit, order)? {
            if !visit(entry.as_ref()) {
                break;
            }
        }
        Ok(())
    }

    /// Attempts to visit matching events for `query` purely from RAM without blocking I/O.
    fn try_visit_query_warm(
        &self,
        _query: &Query,
        _visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(WarmVisit::NeedsBlocking)
    }

    /// Attempts to visit the latest events for `stream` purely from RAM without blocking I/O.
    fn try_visit_latest_warm(
        &self,
        _stream: &StreamId,
        _before: Option<Cursor>,
        _limit: NonZeroUsize,
        _visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(WarmVisit::NeedsBlocking)
    }

    /// Attempts to visit events matching `(stream, key)` purely from RAM without blocking I/O.
    fn try_visit_find_warm(
        &self,
        _stream: &StreamId,
        _key: &Key,
        _visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<WarmVisit, StorageError> {
        Ok(WarmVisit::NeedsBlocking)
    }

    /// Attempts to list known streams purely from RAM without blocking I/O.
    fn try_streams_warm(&self) -> Result<Option<Vec<StreamId>>, StorageError> {
        Ok(None)
    }
}

pub trait State: Send + Sync + 'static {
    fn get(&self, area: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    fn list(&self, area: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError>;

    fn write_many(&self, writes: &[(&str, &[Change])]) -> Result<(), StorageError>;

    fn sync(&self) -> Result<(), StorageError> {
        Ok(())
    }

    fn write(&self, area: &str, changes: &[Change]) -> Result<(), StorageError> {
        self.write_many(&[(area, changes)])
    }

    fn put(&self, area: &str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let change = Change {
            key: key.to_owned(),
            value: Some(value.to_vec()),
        };
        self.write(area, &[change])
    }
}

#[async_trait]
pub(crate) trait WriterExt {
    async fn append_batch(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError>;
}

#[async_trait]
pub(crate) trait ReaderExt {
    async fn read_page(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError>;
}

impl JournalWriter for MemoryJournal {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        let mut stored = self.events.lock();
        let first = Sequence::FIRST.plus(stored.len() as u64);
        stored.extend(
            events
                .iter()
                .zip(0u64..)
                .map(|(event, offset)| StoredEvent {
                    sequence: first.plus(offset),
                    event: event.clone(),
                }),
        );
        Ok(first)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.events.lock().last().map(|entry| entry.sequence))
    }
}

impl JournalReader for MemoryJournal {
    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.events.lock().last().map(|entry| entry.sequence))
    }

    fn read_after(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        _order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let stored = self.events.lock();
        let start = stored.partition_point(|entry| Some(entry.sequence) <= position);
        Ok(stored[start..].iter().take(limit.get()).cloned().collect())
    }

    fn latest(
        &self,
        stream: &StreamId,
        before: Option<Cursor>,
        limit: NonZeroUsize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let stored = self.events.lock();
        let mut found: Vec<StoredEvent> = stored
            .iter()
            .filter(|entry| {
                stream.holds(&entry.event) && before.is_none_or(|cursor| Cursor::of(entry) < cursor)
            })
            .cloned()
            .collect();
        found.sort_by_key(|entry| std::cmp::Reverse(Cursor::of(entry)));
        found.truncate(limit.get());
        Ok(found)
    }

    fn find(&self, stream: &StreamId, key: &Key) -> Result<Vec<StoredEvent>, StorageError> {
        let stored = self.events.lock();
        Ok(stored
            .iter()
            .filter(|entry| stream.holds(&entry.event) && entry.event.key.as_ref() == Some(key))
            .cloned()
            .collect())
    }

    fn newest_of(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
    ) -> Result<HashMap<Key, StoredEvent>, StorageError> {
        let stored = self.events.lock();
        let mut found = HashMap::with_capacity(keys.len());
        for entry in stored.iter() {
            if stream.holds(&entry.event)
                && let Some(key) = entry.event.key.as_ref().filter(|key| keys.contains(*key))
            {
                found.insert(key.clone(), entry.clone());
            }
        }
        Ok(found)
    }

    fn query(&self, query: &Query) -> Result<Vec<StoredEvent>, StorageError> {
        if let (Some(source), Some(stream)) = (&query.source, &query.stream)
            && &stream.source != source
        {
            return Ok(Vec::new());
        }
        let stored = self.events.lock();
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let needle_lower = query.text.as_deref().map(str::to_lowercase);
        Ok(stored
            .iter()
            .filter(|entry| {
                query
                    .source
                    .as_ref()
                    .is_none_or(|source| &entry.event.source == source)
                    && query
                        .stream
                        .as_ref()
                        .is_none_or(|stream| stream.holds(&entry.event))
                    && query
                        .kind
                        .as_ref()
                        .is_none_or(|kind| &entry.event.kind == kind)
                    && query.since.is_none_or(|since| entry.event.at >= since)
                    && query.until.is_none_or(|until| entry.event.at <= until)
                    && query
                        .ingested_since
                        .is_none_or(|since| entry.event.ingested_at >= since)
                    && query
                        .ingested_until
                        .is_none_or(|until| entry.event.ingested_at <= until)
                    && query
                        .parent
                        .is_none_or(|parent| entry.event.parent == Some(parent))
                    && needle_lower.as_deref().is_none_or(|needle| {
                        std::str::from_utf8(entry.event.payload.as_ref())
                            .is_ok_and(|text| text.to_lowercase().contains(needle))
                    })
            })
            .take(limit)
            .cloned()
            .collect())
    }

    fn streams(&self) -> Result<Vec<StreamId>, StorageError> {
        let stored = self.events.lock();
        let set: HashSet<StreamId> = stored
            .iter()
            .map(|entry| StreamId::of(&entry.event))
            .collect();
        let mut list: Vec<StreamId> = set.into_iter().collect();
        list.sort();
        Ok(list)
    }

    fn health(&self) -> StoreHealth {
        StoreHealth {
            unsealed_events: self.events.lock().len(),
            ..StoreHealth::default()
        }
    }
}

impl State for MemoryState {
    fn get(&self, area: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let entry = (area.to_owned(), key.to_owned());
        Ok(self.entries.lock().get(&entry).cloned())
    }

    fn list(&self, area: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let entries = self.entries.lock();
        let mut found: Vec<(String, Vec<u8>)> = entries
            .iter()
            .filter(|((home, key), _)| home == area && key.starts_with(prefix))
            .map(|((_, key), value)| (key.clone(), value.clone()))
            .collect();
        found.sort();
        Ok(found)
    }

    fn write_many(&self, writes: &[(&str, &[Change])]) -> Result<(), StorageError> {
        let mut entries = self.entries.lock();
        for (area, changes) in writes {
            for change in *changes {
                let entry = ((*area).to_owned(), change.key.clone());
                match &change.value {
                    Some(value) => entries.insert(entry, value.clone()),
                    None => entries.remove(&entry),
                };
            }
        }
        Ok(())
    }
}

#[async_trait]
impl WriterExt for Arc<dyn JournalWriter> {
    async fn append_batch(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        let journal = Self::clone(self);
        blocking("append events", move || journal.append_shared(events)).await
    }
}

#[async_trait]
impl ReaderExt for Arc<dyn JournalReader> {
    async fn read_page(
        &self,
        position: Option<Sequence>,
        limit: NonZeroUsize,
        order: ReplayOrder,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let journal = Self::clone(self);
        blocking("read events", move || {
            journal.read_after(position, limit, order)
        })
        .await
    }
}

impl StateArea {
    pub(crate) fn module(state: Arc<dyn State>, instance: &InstanceName) -> Self {
        Self::new(state, "module", instance)
    }

    pub(crate) fn position(state: Arc<dyn State>, instance: &InstanceName) -> Self {
        Self::new(state, "position", instance)
    }

    pub(crate) fn dlq(state: Arc<dyn State>, instance: &InstanceName) -> Self {
        Self::new(state, "dlq", instance)
    }

    fn new(state: Arc<dyn State>, group: &str, instance: &InstanceName) -> Self {
        Self {
            state,
            area: Arc::from(format!("{group}/{instance}")),
        }
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let (state, area, key) = (
            Arc::clone(&self.state),
            Arc::clone(&self.area),
            key.to_owned(),
        );
        blocking("read state", move || state.get(&area, &key)).await
    }

    pub async fn list(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let (state, area) = (Arc::clone(&self.state), Arc::clone(&self.area));
        let prefix = prefix.to_owned();
        blocking("list state", move || state.list(&area, &prefix)).await
    }

    pub async fn put(&self, key: &str, value: impl Into<Vec<u8>>) -> Result<(), StorageError> {
        let key = key.to_owned();
        let value = Some(value.into());
        self.write(vec![Change { key, value }]).await
    }

    pub async fn write(&self, changes: Vec<Change>) -> Result<(), StorageError> {
        let (state, area) = (Arc::clone(&self.state), Arc::clone(&self.area));
        blocking("write state", move || state.write(&area, &changes)).await
    }

    pub(crate) async fn commit_many(
        state: Arc<dyn State>,
        writes: Vec<(Arc<str>, Vec<Change>)>,
    ) -> Result<(), StorageError> {
        blocking("write state", move || {
            let borrowed: Vec<(&str, &[Change])> = writes
                .iter()
                .map(|(area, changes)| (area.as_ref(), changes.as_slice()))
                .collect();
            state.write_many(&borrowed)
        })
        .await
    }

    pub(crate) fn area_name(&self) -> Arc<str> {
        Arc::clone(&self.area)
    }
}

pub(crate) async fn blocking<T: Send + 'static>(
    action: &'static str,
    work: impl FnOnce() -> Result<T, StorageError> + Send + 'static,
) -> Result<T, StorageError> {
    task::spawn_blocking(work)
        .await
        .map_err(|source| StorageError::Interrupted { action, source })?
}
