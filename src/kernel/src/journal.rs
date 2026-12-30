use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::task;

use crate::aggregate::{
    AggregateError, AggregateQuery, AggregateResult, AggregateSpec, GroupField, GroupKey,
    PartialAggregate,
};
use crate::event::{
    Cursor, Event, InstanceName, Key, Kind, Origin, Sequence, StoredEvent, StoredEventRef,
    StreamId, Timestamp,
};
use crate::filter::{
    BiTemporalView, ContextQuery, ContextWindow, FilterError, FilterQuery, QueryBudget,
};
use crate::lineage::{
    LineageDirection, LineageEdge, LineageError, LineageGraph, LineageNode, LineageQuery,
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
    #[error("requested sequence {requested:?} is below retention floor {floor}")]
    Truncated {
        requested: Option<Sequence>,
        floor: Sequence,
    },
    #[error("{0}")]
    Filter(#[from] FilterError),
    #[error("{0}")]
    Aggregate(#[from] AggregateError),
    #[error("{0}")]
    Lineage(#[from] LineageError),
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

    /// Executes a structured [`FilterQuery`] with optional bi-temporal view and budget.
    fn query_filter(&self, _query: &FilterQuery) -> Result<Vec<StoredEvent>, StorageError> {
        Err(StorageError::Failed {
            action: "execute filter query",
            source: Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "filter queries are not implemented by this journal reader",
            )),
        })
    }

    /// Streams events matching `query` into `visit`, stopping early when `visit` returns `false`.
    fn visit_filter(
        &self,
        query: &FilterQuery,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        for entry in self.query_filter(query)? {
            if !visit(entry.as_ref()) {
                break;
            }
        }
        Ok(())
    }

    /// Searches matching events and returns merged surrounding per-stream context windows.
    fn search_context(&self, _query: &ContextQuery) -> Result<Vec<ContextWindow>, StorageError> {
        Err(StorageError::Failed {
            action: "execute context search",
            source: Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "context search is not implemented by this journal reader",
            )),
        })
    }

    /// Computes a mergeable [`PartialAggregate`] monoid state for `query`.
    fn aggregate_partial(&self, _query: &AggregateQuery) -> Result<PartialAggregate, StorageError> {
        Err(StorageError::Failed {
            action: "execute aggregate query",
            source: Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "aggregations are not implemented by this journal reader",
            )),
        })
    }

    /// Executes an analytical [`AggregateQuery`] and returns the finalized [`AggregateResult`].
    fn aggregate(&self, query: &AggregateQuery) -> Result<AggregateResult, StorageError> {
        Ok(self.aggregate_partial(query)?.finalize())
    }

    /// Traverses provenance links around `query.root` and returns a bounded [`LineageGraph`].
    fn lineage(&self, _query: &LineageQuery) -> Result<LineageGraph, StorageError> {
        Err(StorageError::Failed {
            action: "execute lineage query",
            source: Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "lineage traversal is not implemented by this journal reader",
            )),
        })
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

    fn query_filter(&self, query: &FilterQuery) -> Result<Vec<StoredEvent>, StorageError> {
        let mut out = Vec::new();
        self.visit_filter(query, &mut |stored| {
            out.push(stored.to_owned());
            true
        })?;
        Ok(out)
    }

    fn visit_filter(
        &self,
        query: &FilterQuery,
        visit: &mut dyn FnMut(StoredEventRef<'_>) -> bool,
    ) -> Result<(), StorageError> {
        query.validate()?;
        if query
            .filter
            .as_ref()
            .is_some_and(crate::filter::FilterExpr::contains_regex)
        {
            return Err(FilterError::InvalidRegex(
                "regex matching requires persistent Store".to_owned(),
            )
            .into());
        }
        let snapshot: Vec<StoredEvent> = self.events.lock().clone();
        let visible = memory_visible_events(&snapshot, query.view);
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        let deadline = memory_deadline(query.budget);
        let mut scanned = 0u64;
        let mut emitted = 0usize;
        for entry in visible {
            scanned += 1;
            check_memory_budget(scanned, query.budget, deadline)?;
            if !query.allows_source(&entry.event.source) {
                continue;
            }
            let matched = match &query.filter {
                None => true,
                Some(expr) => {
                    let mut cache = None;
                    expr.matches_ref_with(entry.as_ref(), &[], &mut cache, &mut |_, _, _| false)
                }
            };
            if matched {
                emitted += 1;
                if !visit(entry.as_ref()) || emitted >= limit {
                    break;
                }
            }
        }
        Ok(())
    }

    fn search_context(&self, query: &ContextQuery) -> Result<Vec<ContextWindow>, StorageError> {
        query.validate()?;
        if query
            .query
            .filter
            .as_ref()
            .is_some_and(crate::filter::FilterExpr::contains_regex)
        {
            return Err(FilterError::InvalidRegex(
                "regex matching requires persistent Store".to_owned(),
            )
            .into());
        }
        let snapshot: Vec<StoredEvent> = self.events.lock().clone();
        let visible = memory_visible_events(&snapshot, query.query.view);
        let mut by_stream: HashMap<StreamId, Vec<&StoredEvent>> = HashMap::new();
        for entry in visible {
            by_stream
                .entry(StreamId::of(&entry.event))
                .or_default()
                .push(entry);
        }
        for rows in by_stream.values_mut() {
            rows.sort_by_key(|entry| Cursor::of(entry));
        }

        let hit_limit = if query.query.limit == 0 {
            usize::MAX
        } else {
            query.query.limit
        };
        let max_total_rows = query.effective_max_total_rows();
        let deadline = memory_deadline(query.query.budget);
        let mut scanned = 0u64;
        let mut total_hits = 0usize;
        let mut total_rows = 0usize;
        let mut streams: Vec<StreamId> = by_stream.keys().cloned().collect();
        streams.sort();
        let mut windows = Vec::new();

        for sid in streams {
            if total_hits >= hit_limit || total_rows >= max_total_rows {
                break;
            }
            if !query.query.allows_source(&sid.source) {
                continue;
            }
            let Some(rows) = by_stream.get(&sid) else {
                continue;
            };
            let mut hit_positions = Vec::new();
            for (idx, entry) in rows.iter().enumerate() {
                scanned += 1;
                check_memory_budget(scanned, query.query.budget, deadline)?;
                let matched = match &query.query.filter {
                    None => true,
                    Some(expr) => {
                        let mut cache = None;
                        expr.matches_ref_with(entry.as_ref(), &[], &mut cache, &mut |_, _, _| false)
                    }
                };
                if matched {
                    hit_positions.push(idx);
                    total_hits += 1;
                    if total_hits >= hit_limit {
                        break;
                    }
                }
            }
            if hit_positions.is_empty() {
                continue;
            }
            merge_stream_context_windows(
                &sid,
                rows,
                &hit_positions,
                query.before,
                query.after,
                max_total_rows,
                &mut total_rows,
                &mut windows,
            );
        }
        Ok(windows)
    }

    fn aggregate_partial(&self, query: &AggregateQuery) -> Result<PartialAggregate, StorageError> {
        query.validate()?;
        if query
            .filter
            .as_ref()
            .is_some_and(crate::filter::FilterExpr::contains_regex)
        {
            return Err(FilterError::InvalidRegex(
                "regex matching requires persistent Store".to_owned(),
            )
            .into());
        }
        let mut acc = PartialAggregate::identity(query.spec)?;
        let snapshot: Vec<StoredEvent> = self.events.lock().clone();
        let visible = memory_visible_events(&snapshot, query.view);
        let deadline = memory_deadline(query.budget);
        let mut scanned = 0u64;
        for entry in visible {
            scanned += 1;
            check_memory_budget(scanned, query.budget, deadline)?;
            if !query.allows_source(&entry.event.source) {
                continue;
            }
            let matched = match &query.filter {
                None => true,
                Some(expr) => {
                    let mut cache = None;
                    expr.matches_ref_with(entry.as_ref(), &[], &mut cache, &mut |_, _, _| false)
                }
            };
            if !matched {
                continue;
            }
            accumulate_memory_row(&mut acc, query.spec, entry);
        }
        Ok(acc)
    }

    fn lineage(&self, query: &LineageQuery) -> Result<LineageGraph, StorageError> {
        query.validate()?;
        let snapshot: Vec<StoredEvent> = self.events.lock().clone();
        memory_lineage(&snapshot, query)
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

fn memory_deadline(budget: QueryBudget) -> Option<Instant> {
    (budget.timeout_ms > 0)
        .then(|| Instant::now().checked_add(Duration::from_millis(budget.timeout_ms)))
        .flatten()
}

fn check_memory_budget(
    scanned: u64,
    budget: QueryBudget,
    deadline: Option<Instant>,
) -> Result<(), FilterError> {
    if budget.max_scan_rows > 0 && scanned > budget.max_scan_rows {
        return Err(FilterError::BudgetExceeded {
            scanned_rows: scanned,
            max_scan_rows: budget.max_scan_rows,
        });
    }
    if scanned.is_multiple_of(512)
        && let Some(limit_at) = deadline
        && Instant::now() > limit_at
    {
        return Err(FilterError::TimedOut {
            timeout_ms: budget.timeout_ms,
        });
    }
    Ok(())
}

fn memory_visible_events(events: &[StoredEvent], view: BiTemporalView) -> Vec<&StoredEvent> {
    let filtered: Vec<&StoredEvent> = events
        .iter()
        .filter(|entry| {
            view.as_of_ingested
                .is_none_or(|as_of| entry.event.ingested_at <= as_of)
        })
        .collect();
    if !view.final_view {
        return filtered;
    }
    let mut winners: HashMap<(StreamId, Key), (Sequence, bool)> = HashMap::new();
    for entry in &filtered {
        if let Some(key) = &entry.event.key {
            let sid = StreamId::of(&entry.event);
            let deleted = entry.event.kind.is_tombstone();
            winners
                .entry((sid, key.clone()))
                .and_modify(|cur| {
                    if entry.sequence >= cur.0 {
                        *cur = (entry.sequence, deleted);
                    }
                })
                .or_insert((entry.sequence, deleted));
        }
    }
    filtered
        .into_iter()
        .filter(|entry| {
            let Some(key) = &entry.event.key else {
                return true;
            };
            let sid = StreamId::of(&entry.event);
            winners
                .get(&(sid, key.clone()))
                .is_some_and(|&(seq, deleted)| seq == entry.sequence && !deleted)
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn merge_stream_context_windows(
    stream: &StreamId,
    rows: &[&StoredEvent],
    hit_positions: &[usize],
    before: usize,
    after: usize,
    max_total_rows: usize,
    total_rows: &mut usize,
    out: &mut Vec<ContextWindow>,
) {
    let mut intervals: Vec<(usize, usize, Vec<usize>)> = Vec::new();
    for &hit in hit_positions {
        let start = hit.saturating_sub(before);
        let end = hit.saturating_add(after).min(rows.len().saturating_sub(1));
        if let Some(last) = intervals.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            last.2.push(hit);
        } else {
            intervals.push((start, end, vec![hit]));
        }
    }
    for (start, end, hits) in intervals {
        let rem = max_total_rows.saturating_sub(*total_rows);
        if rem == 0 {
            break;
        }
        let Some(&first_hit) = hits.first() else {
            continue;
        };
        let span_len = end.saturating_sub(start).saturating_add(1);
        let rel_first_hit = first_hit.saturating_sub(start);
        let take = span_len.min(rem);
        let rel_start = if rel_first_hit < take {
            0
        } else {
            let half_before = take.saturating_sub(1) / 2;
            rel_first_hit
                .saturating_sub(half_before)
                .min(span_len.saturating_sub(take))
        };
        let win_start = start.saturating_add(rel_start);
        let win_end = win_start.saturating_add(take);
        let events: Vec<StoredEvent> = rows[win_start..win_end]
            .iter()
            .map(|entry| (*entry).clone())
            .collect();
        let hit_indices: Vec<usize> = hits
            .into_iter()
            .filter(|&h| h >= win_start && h < win_end)
            .map(|h| h - win_start)
            .collect();
        if hit_indices.is_empty() {
            continue;
        }
        *total_rows = total_rows.saturating_add(events.len());
        out.push(ContextWindow {
            stream: stream.clone(),
            events,
            hit_indices,
        });
    }
}

fn accumulate_memory_row(acc: &mut PartialAggregate, spec: AggregateSpec, entry: &StoredEvent) {
    match spec {
        AggregateSpec::Count => acc.add_count(1),
        AggregateSpec::GroupBy { field } | AggregateSpec::TopK { field, .. } => {
            if let Some(key) = memory_group_key(field, entry) {
                acc.add_group(key, 1);
            }
        }
        AggregateSpec::TimeHistogram { .. } => acc.add_time(entry.event.at, 1),
        AggregateSpec::CountDistinct { field } => {
            if let Some(key) = memory_group_key(GroupField::from(field), entry) {
                acc.add_group(key, 1);
            }
        }
    }
}

fn memory_group_key(field: GroupField, entry: &StoredEvent) -> Option<GroupKey> {
    match field {
        GroupField::Stream => Some(GroupKey::Stream(StreamId::of(&entry.event))),
        GroupField::Source => Some(GroupKey::Source(entry.event.source.clone())),
        GroupField::Kind => Some(GroupKey::Kind(entry.event.kind.clone())),
        GroupField::Sender => None,
    }
}

fn memory_lineage_node(
    entry: &StoredEvent,
    origin: Origin,
    depth: usize,
    include_payload: bool,
) -> LineageNode {
    LineageNode {
        origin,
        sequence: Some(entry.sequence),
        source: Some(entry.event.source.clone()),
        stream: Some(entry.event.stream.clone()),
        kind: Some(entry.event.kind.clone()),
        version: Some(entry.event.version),
        key: entry.event.key.clone(),
        at: Some(entry.event.at),
        ingested_at: Some(entry.event.ingested_at),
        parent: entry.event.parent,
        payload: include_payload.then(|| entry.event.payload.as_slice().to_vec()),
        depth,
        missing: false,
    }
}

struct MemoryLineageState {
    visited: HashSet<Origin>,
    seen_edges: HashSet<LineageEdge>,
    nodes: Vec<LineageNode>,
    edges: Vec<LineageEdge>,
    truncated: bool,
}

fn check_lineage_deadline(deadline: Option<Instant>, timeout_ms: u64) -> Result<(), LineageError> {
    if let Some(limit_at) = deadline
        && Instant::now() > limit_at
    {
        return Err(LineageError::TimedOut { timeout_ms });
    }
    Ok(())
}

fn walk_memory_ancestors(
    by_origin: &HashMap<Origin, &StoredEvent>,
    query: &LineageQuery,
    deadline: Option<Instant>,
    root_parent: Option<Origin>,
    state: &mut MemoryLineageState,
) -> Result<(), StorageError> {
    let mut cur_child = query.root;
    let mut next_parent = root_parent;
    let mut depth = 0usize;
    while let Some(parent_origin) = next_parent {
        check_lineage_deadline(deadline, query.timeout_ms)?;
        let resolved = by_origin.get(&parent_origin).copied();
        if let Some(entry) = resolved
            && !query.allows_source(&entry.event.source)
        {
            break;
        }
        if depth >= query.max_depth || state.nodes.len() >= query.max_nodes {
            state.truncated = true;
            break;
        }
        depth += 1;
        let edge = LineageEdge {
            parent: parent_origin,
            child: cur_child,
        };
        if state.seen_edges.insert(edge) {
            state.edges.push(edge);
        }
        if !state.visited.insert(parent_origin) {
            break;
        }
        let node = match resolved {
            Some(entry) => memory_lineage_node(entry, parent_origin, depth, query.include_payload),
            None => LineageNode::missing(parent_origin, depth),
        };
        next_parent = node.parent;
        cur_child = parent_origin;
        state.nodes.push(node);
    }
    Ok(())
}

fn walk_memory_descendants(
    children: &HashMap<Origin, Vec<&StoredEvent>>,
    query: &LineageQuery,
    deadline: Option<Instant>,
    state: &mut MemoryLineageState,
) -> Result<(), StorageError> {
    let mut queue: VecDeque<(Origin, usize)> = VecDeque::new();
    queue.push_back((query.root, 0));
    while let Some((frontier, depth)) = queue.pop_front() {
        if state.nodes.len() >= query.max_nodes {
            state.truncated = true;
            break;
        }
        check_lineage_deadline(deadline, query.timeout_ms)?;
        let Some(kids) = children.get(&frontier) else {
            continue;
        };
        for child_entry in kids {
            if !query.allows_source(&child_entry.event.source) {
                continue;
            }
            let Some(child_origin) = child_entry.event.origin else {
                continue;
            };
            if depth >= query.max_depth {
                state.truncated = true;
                continue;
            }
            let edge = LineageEdge {
                parent: frontier,
                child: child_origin,
            };
            if state.visited.contains(&child_origin) {
                if state.seen_edges.insert(edge) {
                    state.edges.push(edge);
                }
                continue;
            }
            if state.nodes.len() >= query.max_nodes {
                state.truncated = true;
                break;
            }
            state.visited.insert(child_origin);
            if state.seen_edges.insert(edge) {
                state.edges.push(edge);
            }
            state.nodes.push(memory_lineage_node(
                child_entry,
                child_origin,
                depth + 1,
                query.include_payload,
            ));
            queue.push_back((child_origin, depth + 1));
        }
    }
    Ok(())
}

fn memory_lineage(
    events: &[StoredEvent],
    query: &LineageQuery,
) -> Result<LineageGraph, StorageError> {
    let deadline = (query.timeout_ms > 0)
        .then(|| Instant::now().checked_add(Duration::from_millis(query.timeout_ms)))
        .flatten();
    let mut by_origin: HashMap<Origin, &StoredEvent> = HashMap::new();
    let mut children: HashMap<Origin, Vec<&StoredEvent>> = HashMap::new();
    for entry in events {
        if let Some(origin) = entry.event.origin {
            by_origin.entry(origin).or_insert(entry);
        }
        if let Some(parent) = entry.event.parent {
            children.entry(parent).or_default().push(entry);
        }
    }

    let root_node = match by_origin.get(&query.root) {
        Some(entry) => {
            if !query.allows_source(&entry.event.source) {
                return Err(LineageError::ForbiddenRoot.into());
            }
            memory_lineage_node(entry, query.root, 0, query.include_payload)
        }
        None => LineageNode::missing(query.root, 0),
    };
    let root_parent = root_node.parent;
    let mut state = MemoryLineageState {
        visited: HashSet::from([query.root]),
        seen_edges: HashSet::new(),
        nodes: vec![root_node],
        edges: Vec::new(),
        truncated: false,
    };

    if matches!(
        query.direction,
        LineageDirection::Ancestors | LineageDirection::Both
    ) {
        walk_memory_ancestors(&by_origin, query, deadline, root_parent, &mut state)?;
    }
    if matches!(
        query.direction,
        LineageDirection::Descendants | LineageDirection::Both
    ) {
        walk_memory_descendants(&children, query, deadline, &mut state)?;
    }

    Ok(LineageGraph {
        root: query.root,
        truncated: state.truncated,
        nodes: state.nodes,
        edges: state.edges,
    })
}
