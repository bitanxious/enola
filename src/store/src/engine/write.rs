//! Write path: WAL buffer management, group-commit batching, and parallel WAL sealing.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use kernel::{
    Event, JournalWriter, Key, Query, Sequence, State, StorageError, StoredEvent, StreamId,
    Timestamp,
};
use parking_lot::{Condvar, Mutex};

use crate::index::{Bloom128, Bloom256, stream_bucket_parts};
use crate::manifest::{SegmentId, SegmentLevel, SegmentMeta};
use crate::pool::segment_pool;
use crate::segment::{OwnedWriteOptions, SegmentFilter, write_segment_from_wal_chunks};
use crate::wal::{
    FRAME_BATCH_META_BYTES, MAX_FRAME_BYTES, PreEncodedChunk, StandbyWal, pre_encode_events,
    sync_dir,
};

use super::compact::{meta_from_summary, resolve_compaction_workers, split_worker_budget};
use super::{Store, StoreError, StoreInner, segment_rel_path, to_storage_err};

pub(super) const MAX_GROUP_COMMIT_BYTES: usize = 16 << 20;
const MAX_LEADER_DRAIN_ROUNDS: usize = 32;
pub(super) const HOT_PAGE_EVENTS: usize = 512;
const HOT_TAIL_MAX_CHUNKS: usize = 16;

type SealableWal = (u64, PathBuf, Arc<WalFrozen>);

struct BuiltSeal {
    wal_id: u64,
    wal_path: PathBuf,
    seg_id: SegmentId,
    abs_path: PathBuf,
    meta: SegmentMeta,
    filter: SegmentFilter,
    filter_blob: Vec<u8>,
}

struct SealJob {
    wal_id: u64,
    wal_path: PathBuf,
    frozen: Arc<WalFrozen>,
    seg_id: SegmentId,
    rel_path: String,
    abs_path: PathBuf,
}

#[derive(Clone)]
enum WalChunkEvents {
    Vec(Arc<Vec<Event>>),
    Page(Arc<HotPage>),
}

#[derive(Clone)]
pub(crate) struct WalChunk {
    pub first_seq: Sequence,
    events: WalChunkEvents,
}

pub(crate) struct WalFrozen {
    pub chunks: Vec<WalChunk>,
    pub total_events: usize,
}

pub(super) enum HotPageRows {
    Slice {
        events: Arc<Vec<Event>>,
        start: usize,
        len: usize,
    },
    Owned(Box<[Event]>),
}

pub(super) struct HotTextIndex {
    pub(super) slab: Box<[u8]>,
    pub(super) offsets: Box<[u32]>,
}

pub(super) struct HotPage {
    pub(super) wal_id: u64,
    pub(super) first_seq: Sequence,
    pub(super) last_seq: Sequence,
    pub(super) min_at: Timestamp,
    pub(super) max_at: Timestamp,
    pub(super) min_ingested: Timestamp,
    pub(super) max_ingested: Timestamp,
    pub(super) source_bloom: Bloom128,
    pub(super) stream_bloom: Bloom128,
    pub(super) kind_bloom: Bloom128,
    pub(super) key_bloom: Bloom256,
    pub(super) has_keys: bool,
    pub(super) has_parents: bool,
    pub(super) rows: HotPageRows,
    text_index: OnceLock<Option<HotTextIndex>>,
}

#[derive(Clone)]
pub(super) struct HotWalMeta {
    pub(super) wal_id: u64,
    pub(super) path: PathBuf,
    pub(super) event_count: usize,
}

#[derive(Clone, Default)]
pub(super) struct ActiveHotTail {
    pub(super) wal_id: Option<u64>,
    pub(super) chunks: Box<[WalChunk]>,
    pub(super) event_count: usize,
}

#[derive(Default)]
pub(super) struct HotState {
    pub(super) pages: Box<[Arc<HotPage>]>,
    pub(super) tail: ActiveHotTail,
    pub(super) wals: Box<[HotWalMeta]>,
    pub(super) min_seq: Option<Sequence>,
    pub(super) max_seq: Option<Sequence>,
    pub(super) total_events: usize,
}

pub(super) type HotSnapshot = Arc<HotState>;

pub(super) struct GroupCommitWaiter {
    pre_encoded: Option<PreEncodedChunk>,
    events: Option<Arc<Vec<Event>>>,
    wire_bytes: usize,
    result: Option<Result<Sequence, StorageError>>,
    handoff: bool,
    done: bool,
}

#[derive(Default)]
pub(super) struct StandbyState {
    pub(super) ready: Option<StandbyWal>,
    pub(super) worker: Option<std::thread::JoinHandle<()>>,
    pub(super) inflight: bool,
}

#[derive(Default)]
pub(super) struct GroupCommitQueue {
    pub(super) leader_active: bool,
    pub(super) waiters: VecDeque<Arc<(Mutex<GroupCommitWaiter>, Condvar)>>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<GroupCommitQueue>,
    active: bool,
}

struct DrainedWaitersGuard {
    waiters: Vec<Arc<(Mutex<GroupCommitWaiter>, Condvar)>>,
}

impl WalChunk {
    pub(crate) fn from_arc(first_seq: Sequence, events: Arc<Vec<Event>>) -> Self {
        Self {
            first_seq,
            events: WalChunkEvents::Vec(events),
        }
    }

    fn from_page(page: Arc<HotPage>) -> Self {
        Self {
            first_seq: page.first_seq,
            events: WalChunkEvents::Page(page),
        }
    }

    #[inline]
    pub(crate) fn events(&self) -> &[Event] {
        match &self.events {
            WalChunkEvents::Vec(arc) => arc.as_slice(),
            WalChunkEvents::Page(page) => page.events(),
        }
    }
}

impl HotPageRows {
    #[inline]
    pub(super) fn as_slice(&self) -> &[Event] {
        match self {
            Self::Slice { events, start, len } => {
                events.get(*start..(*start + *len)).unwrap_or(&[])
            }
            Self::Owned(events) => events.as_ref(),
        }
    }
}

impl HotPage {
    pub(super) fn from_rows(
        wal_id: u64,
        first_seq: Sequence,
        rows: HotPageRows,
    ) -> Option<Arc<Self>> {
        let slice = rows.as_slice();
        let last_off = slice.len().checked_sub(1)?;
        let first_ev = &slice[0];
        let last_seq = first_seq.plus(last_off as u64);

        let mut min_at = first_ev.at;
        let mut max_at = first_ev.at;
        let mut min_ingested = first_ev.ingested_at;
        let mut max_ingested = first_ev.ingested_at;
        let mut source_bloom = Bloom128::default();
        let mut stream_bloom = Bloom128::default();
        let mut kind_bloom = Bloom128::default();
        let mut key_bloom = Bloom256::default();
        let mut has_keys = false;
        let mut has_parents = false;

        for ev in slice {
            min_at = min_at.min(ev.at);
            max_at = max_at.max(ev.at);
            min_ingested = min_ingested.min(ev.ingested_at);
            max_ingested = max_ingested.max(ev.ingested_at);
            source_bloom.insert_bytes(ev.source.as_bytes());
            stream_bloom.insert_bytes(ev.stream.as_bytes());
            kind_bloom.insert_bytes(ev.kind.as_bytes());
            if let Some(key) = &ev.key {
                has_keys = true;
                key_bloom.insert_bytes(key.as_bytes());
            }
            if ev.parent.is_some() {
                has_parents = true;
            }
        }

        Some(Arc::new(Self {
            wal_id,
            first_seq,
            last_seq,
            min_at,
            max_at,
            min_ingested,
            max_ingested,
            source_bloom,
            stream_bloom,
            kind_bloom,
            key_bloom,
            has_keys,
            has_parents,
            rows,
            text_index: OnceLock::new(),
        }))
    }

    #[inline]
    pub(super) fn events(&self) -> &[Event] {
        self.rows.as_slice()
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.rows.as_slice().len()
    }

    pub(super) fn text_index(&self) -> Option<&HotTextIndex> {
        self.text_index
            .get_or_init(|| {
                let events = self.events();
                let total_bytes: usize = events
                    .iter()
                    .map(|ev| ev.payload.as_slice().len())
                    .try_fold(0usize, usize::checked_add)?;
                if total_bytes > u32::MAX as usize {
                    return None;
                }
                let mut slab = Vec::with_capacity(total_bytes);
                let mut offsets = Vec::with_capacity(events.len() + 1);
                offsets.push(0u32);
                for ev in events {
                    slab.extend_from_slice(ev.payload.as_slice());
                    offsets.push(u32::try_from(slab.len()).ok()?);
                }
                Some(HotTextIndex {
                    slab: slab.into_boxed_slice(),
                    offsets: offsets.into_boxed_slice(),
                })
            })
            .as_ref()
    }

    #[inline]
    pub(super) fn may_match_stream(&self, stream: &StreamId) -> bool {
        self.source_bloom
            .might_contain_bytes(stream.source.as_bytes())
            && self
                .stream_bloom
                .might_contain_bytes(stream.stream.as_bytes())
    }

    #[inline]
    pub(super) fn may_match_stream_key(&self, stream: &StreamId, key: &Key) -> bool {
        self.has_keys
            && self.may_match_stream(stream)
            && self.key_bloom.might_contain_bytes(key.as_bytes())
    }

    pub(super) fn may_match_any_key(&self, keys: &HashSet<Key>) -> bool {
        self.has_keys
            && keys
                .iter()
                .any(|key| self.key_bloom.might_contain_bytes(key.as_bytes()))
    }

    pub(super) fn may_match_query(&self, query: &Query) -> bool {
        if let Some(since) = query.since
            && self.max_at < since
        {
            return false;
        }
        if let Some(until) = query.until
            && self.min_at > until
        {
            return false;
        }
        if let Some(since) = query.ingested_since
            && self.max_ingested < since
        {
            return false;
        }
        if let Some(until) = query.ingested_until
            && self.min_ingested > until
        {
            return false;
        }
        if let Some(source) = &query.source
            && !self.source_bloom.might_contain_bytes(source.as_bytes())
        {
            return false;
        }
        if let Some(stream) = &query.stream
            && !self.may_match_stream(stream)
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && !self.kind_bloom.might_contain_bytes(kind.as_bytes())
        {
            return false;
        }
        if query.parent.is_some() && !self.has_parents {
            return false;
        }
        true
    }
}

impl HotState {
    pub(super) fn build(
        pages: Vec<Arc<HotPage>>,
        tail: ActiveHotTail,
        wals: Vec<HotWalMeta>,
    ) -> Self {
        let mut min_seq: Option<Sequence> = None;
        let mut max_seq: Option<Sequence> = None;
        let mut total_events = 0usize;
        for page in &pages {
            total_events = total_events.saturating_add(page.len());
            min_seq = Some(min_seq.map_or(page.first_seq, |m| m.min(page.first_seq)));
            max_seq = Some(max_seq.map_or(page.last_seq, |m| m.max(page.last_seq)));
        }
        for chunk in &tail.chunks {
            let Some(last_off) = chunk.events().len().checked_sub(1) else {
                continue;
            };
            let first = chunk.first_seq;
            let last = first.plus(last_off as u64);
            total_events = total_events.saturating_add(chunk.events().len());
            min_seq = Some(min_seq.map_or(first, |m| m.min(first)));
            max_seq = Some(max_seq.map_or(last, |m| m.max(last)));
        }
        Self {
            pages: pages.into_boxed_slice(),
            tail,
            wals: wals.into_boxed_slice(),
            min_seq,
            max_seq,
            total_events,
        }
    }

    pub(super) fn from_recovered_wals(recovered: Vec<(u64, PathBuf, Vec<StoredEvent>)>) -> Self {
        let mut pages = Vec::new();
        let mut wals = Vec::with_capacity(recovered.len());
        for (wal_id, path, stored) in recovered {
            if stored.is_empty() {
                continue;
            }
            let event_count = stored.len();
            let mut chunks = chunks_from_stored(stored);
            flush_tail_into_pages(wal_id, &mut chunks, &mut pages);
            wals.push(HotWalMeta {
                wal_id,
                path,
                event_count,
            });
        }
        Self::build(pages, ActiveHotTail::default(), wals)
    }

    #[inline]
    pub(super) const fn is_empty(&self) -> bool {
        self.total_events == 0
    }

    pub(super) fn for_each_entry(&self, mut visit: impl FnMut(Sequence, &Event) -> bool) {
        for page in &self.pages {
            for (offset, event) in page.events().iter().enumerate() {
                if !visit(page.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_entry_from(
        &self,
        min_wanted: Sequence,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if page.last_seq < min_wanted {
                continue;
            }
            let start_off = if min_wanted > page.first_seq {
                usize::try_from(min_wanted.get() - page.first_seq.get()).unwrap_or(0)
            } else {
                0
            };
            for (offset, event) in page.events().iter().enumerate().skip(start_off) {
                if !visit(page.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            let slice = chunk.events();
            let Some(last_off) = slice.len().checked_sub(1) else {
                continue;
            };
            let chunk_last = chunk.first_seq.plus(last_off as u64);
            if chunk_last < min_wanted {
                continue;
            }
            let start_off = if min_wanted > chunk.first_seq {
                usize::try_from(min_wanted.get() - chunk.first_seq.get()).unwrap_or(0)
            } else {
                0
            };
            for (offset, event) in slice.iter().enumerate().skip(start_off) {
                if !visit(chunk.first_seq.plus(offset as u64), event) {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_stream_key(
        &self,
        stream: &StreamId,
        key: &Key,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if !page.may_match_stream_key(stream, key) {
                continue;
            }
            for (offset, event) in page.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref() == Some(key)
                    && !visit(page.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref() == Some(key)
                    && !visit(chunk.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
    }

    pub(super) fn for_each_stream_keys(
        &self,
        stream: &StreamId,
        keys: &HashSet<Key>,
        mut visit: impl FnMut(Sequence, &Event) -> bool,
    ) {
        for page in &self.pages {
            if !page.has_keys || !page.may_match_stream(stream) || !page.may_match_any_key(keys) {
                continue;
            }
            for (offset, event) in page.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref().is_some_and(|k| keys.contains(k))
                    && !visit(page.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
        for chunk in &self.tail.chunks {
            for (offset, event) in chunk.events().iter().enumerate() {
                if stream.holds(event)
                    && event.key.as_ref().is_some_and(|k| keys.contains(k))
                    && !visit(chunk.first_seq.plus(offset as u64), event)
                {
                    return;
                }
            }
        }
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let drained: Vec<_> = {
            let mut gc = self.queue.lock();
            gc.leader_active = false;
            gc.waiters.drain(..).collect()
        };
        for waiter in drained {
            let mut guard = waiter.0.lock();
            guard.handoff = true;
            guard.done = true;
            waiter.1.notify_one();
        }
    }
}

impl Drop for DrainedWaitersGuard {
    fn drop(&mut self) {
        for waiter in self.waiters.drain(..) {
            let mut guard = waiter.0.lock();
            if !guard.done {
                guard.result = Some(Err(StorageError::Failed {
                    action: "group commit wal",
                    source: Box::new(io::Error::other("group commit leader aborted")),
                }));
                guard.done = true;
                waiter.1.notify_one();
            }
        }
    }
}

fn push_arc_batch_as_pages(
    wal_id: u64,
    first_seq: Sequence,
    batch: &Arc<Vec<Event>>,
    pages: &mut Vec<Arc<HotPage>>,
) {
    let mut start = 0usize;
    let mut cursor = first_seq;
    while start < batch.len() {
        let len = (batch.len() - start).min(HOT_PAGE_EVENTS);
        if let Some(page) = HotPage::from_rows(
            wal_id,
            cursor,
            HotPageRows::Slice {
                events: Arc::clone(batch),
                start,
                len,
            },
        ) {
            pages.push(page);
        }
        cursor = cursor.plus(len as u64);
        start += len;
    }
}

fn flush_tail_into_pages(
    wal_id: u64,
    tail_chunks: &mut Vec<WalChunk>,
    pages: &mut Vec<Arc<HotPage>>,
) {
    if tail_chunks.is_empty() {
        return;
    }
    if tail_chunks.len() == 1
        && let Some(chunk) = tail_chunks.pop()
    {
        match chunk.events {
            WalChunkEvents::Vec(arc) => {
                push_arc_batch_as_pages(wal_id, chunk.first_seq, &arc, pages);
            }
            WalChunkEvents::Page(page) => {
                pages.push(page);
            }
        }
        return;
    }

    let mut buf: Vec<Event> = Vec::with_capacity(HOT_PAGE_EVENTS);
    let mut buf_first_seq: Option<Sequence> = None;
    for chunk in tail_chunks.drain(..) {
        let slice = chunk.events();
        if slice.is_empty() {
            continue;
        }
        let mut off = 0usize;
        while off < slice.len() {
            let cur_seq = chunk.first_seq.plus(off as u64);
            let contiguous =
                buf_first_seq.is_some_and(|first| cur_seq == first.plus(buf.len() as u64));
            if !buf.is_empty()
                && (!contiguous || buf.len() >= HOT_PAGE_EVENTS)
                && let Some(first) = buf_first_seq.take()
                && let Some(page) = HotPage::from_rows(
                    wal_id,
                    first,
                    HotPageRows::Owned(std::mem::take(&mut buf).into_boxed_slice()),
                )
            {
                pages.push(page);
            }
            if buf.is_empty() {
                buf_first_seq = Some(cur_seq);
            }
            let space = HOT_PAGE_EVENTS - buf.len();
            let take = (slice.len() - off).min(space);
            buf.extend_from_slice(&slice[off..off + take]);
            off += take;
        }
    }
    if let Some(first) = buf_first_seq
        && !buf.is_empty()
        && let Some(page) =
            HotPage::from_rows(wal_id, first, HotPageRows::Owned(buf.into_boxed_slice()))
    {
        pages.push(page);
    }
}

impl StoreInner {
    /// Rotates and seals unsealed WAL files into immutable L0 segment files.
    pub(super) fn seal_wal(&self) -> Result<Vec<SegmentId>, StoreError> {
        let _seal_guard = self.seal_mu.lock();
        let to_seal = self.drain_sealable_wals()?;
        if to_seal.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.state.sync();
        let mut non_empty = Vec::with_capacity(to_seal.len());
        let mut empty_wals = Vec::new();
        for item in to_seal {
            if item.2.total_events == 0 {
                empty_wals.push((item.0, item.1));
            } else {
                non_empty.push(item);
            }
        }
        if !empty_wals.is_empty() {
            let empty_ids: HashSet<u64> = empty_wals.iter().map(|(id, _)| *id).collect();
            self.drop_hot_wals(&empty_ids);
            for (_, path) in empty_wals {
                let _ = fs::remove_file(path);
            }
        }
        if non_empty.is_empty() {
            return Ok(Vec::new());
        }
        match self.seal_wal_batch(non_empty) {
            Ok(created) => {
                if !created.is_empty() {
                    self.health_errors.lock().last_seal = None;
                }
                Ok(created)
            }
            Err(error) => {
                self.health_errors.lock().last_seal = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn drop_hot_wals(&self, remove_ids: &HashSet<u64>) {
        let _hot_guard = self.write.hot_mu.lock();
        let cur = self.write.hot.load();
        let pages: Vec<Arc<HotPage>> = cur
            .pages
            .iter()
            .filter(|page| !remove_ids.contains(&page.wal_id))
            .cloned()
            .collect();
        let wals: Vec<HotWalMeta> = cur
            .wals
            .iter()
            .filter(|meta| !remove_ids.contains(&meta.wal_id))
            .cloned()
            .collect();
        let tail = if cur.tail.wal_id.is_some_and(|id| remove_ids.contains(&id)) {
            ActiveHotTail::default()
        } else {
            cur.tail.clone()
        };
        let next = HotState::build(pages, tail, wals);
        let remaining = next.total_events;
        self.write.hot.store(Arc::new(next));
        self.write.hot_events.store(remaining, Ordering::Release);
    }

    fn roll_active_tail_locked(&self, max_wal_id: u64) -> Arc<HotState> {
        let cur = self.write.hot.load_full();
        let Some(tail_wid) = cur.tail.wal_id else {
            return cur;
        };
        if tail_wid > max_wal_id || cur.tail.chunks.is_empty() {
            return cur;
        }
        let mut pages = cur.pages.to_vec();
        let mut tail_chunks = cur.tail.chunks.to_vec();
        flush_tail_into_pages(tail_wid, &mut tail_chunks, &mut pages);
        let next = Arc::new(HotState::build(
            pages,
            ActiveHotTail::default(),
            cur.wals.to_vec(),
        ));
        self.write.hot.store(Arc::clone(&next));
        next
    }

    fn drain_sealable_wals(&self) -> Result<Vec<SealableWal>, StoreError> {
        let new_active_id = {
            let mut wal = self.write.wal.lock();
            let active_id = wal.wal_id();
            let active_has_events = self
                .write
                .hot
                .load()
                .wals
                .iter()
                .any(|meta| meta.wal_id == active_id && meta.event_count > 0);
            if active_has_events {
                let standby = self.take_matching_standby(active_id.saturating_add(1));
                let _ = wal.rotate_with_standby(standby)?;
            }
            wal.wal_id()
        };

        let state = {
            let _hot_guard = self.write.hot_mu.lock();
            self.roll_active_tail_locked(new_active_id.saturating_sub(1))
        };

        let mut ready = Vec::new();
        for meta in &state.wals {
            if meta.wal_id >= new_active_id {
                continue;
            }
            let mut chunks = Vec::new();
            let mut total_events = 0usize;
            for page in &state.pages {
                if page.wal_id == meta.wal_id {
                    total_events = total_events.saturating_add(page.len());
                    chunks.push(WalChunk::from_page(Arc::clone(page)));
                }
            }
            let frozen = Arc::new(WalFrozen {
                chunks,
                total_events,
            });
            ready.push((meta.wal_id, meta.path.clone(), frozen));
        }
        Ok(ready)
    }

    fn seal_wal_batch(&self, batch: Vec<SealableWal>) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let opts = self.owned_write_options_for(SegmentLevel::L0, true, false);
        let budget = resolve_compaction_workers(self.config.compaction_workers);
        let (outer_workers, inner_workers) = split_worker_budget(budget, batch.len());

        let jobs: Vec<SealJob> = batch
            .into_iter()
            .map(|(wal_id, wal_path, frozen)| {
                let seg_id = self.manifest.alloc_segment_id();
                let rel_path = segment_rel_path(SegmentLevel::L0, None, seg_id);
                let abs_path = self.config.data_dir.join(&rel_path);
                SealJob {
                    wal_id,
                    wal_path,
                    frozen,
                    seg_id,
                    rel_path,
                    abs_path,
                }
            })
            .collect();

        let l0_dir = self.config.data_dir.join("blocks/L0");
        fs::create_dir_all(&l0_dir)?;
        let built = run_seal_jobs(jobs, epoch, &opts, outer_workers, inner_workers);
        if built.iter().any(Result::is_ok)
            && let Err(error) = sync_dir(&l0_dir)
        {
            for item in built.into_iter().flatten() {
                let _ = fs::remove_file(item.abs_path);
            }
            return Err(StoreError::Io(error));
        }
        self.commit_sealed_batch(built)
    }

    fn commit_sealed_batch(
        &self,
        built: Vec<Result<BuiltSeal, StoreError>>,
    ) -> Result<Vec<SegmentId>, StoreError> {
        let epoch = self.writer_epoch();
        let mut ready = Vec::with_capacity(built.len());
        let mut first_err: Option<StoreError> = None;

        for item in built {
            match item {
                Ok(seal) => {
                    if first_err.is_some() {
                        let _ = fs::remove_file(&seal.abs_path);
                    } else {
                        ready.push(seal);
                    }
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                }
            }
        }

        let mut created = Vec::with_capacity(ready.len());
        let mut sealed_wals: Vec<(u64, PathBuf)> = Vec::with_capacity(ready.len());
        if !ready.is_empty() {
            let prev = {
                let catalog_guard = self.catalog_mu.lock();
                let batch_refs: Vec<(u64, &SegmentMeta, &[u8])> = ready
                    .iter()
                    .map(|item| (item.wal_id, &item.meta, item.filter_blob.as_slice()))
                    .collect();
                if let Err(error) = self.manifest.commit_sealed_wal_batch(epoch, &batch_refs) {
                    drop(catalog_guard);
                    for item in ready {
                        let _ = fs::remove_file(item.abs_path);
                    }
                    return Err(StoreError::Manifest(error));
                }
                let mut added = Vec::with_capacity(ready.len());
                for item in ready {
                    created.push(item.seg_id);
                    sealed_wals.push((item.wal_id, item.wal_path));
                    added.push((item.meta, Some(item.filter)));
                }
                let swapped = self.apply_catalog_delta_locked(&[], added);
                drop(catalog_guard);
                swapped
            };
            drop(prev);

            let sealed_ids: HashSet<u64> = sealed_wals.iter().map(|(id, _)| *id).collect();
            self.drop_hot_wals(&sealed_ids);
            let mut synced_dir: Option<PathBuf> = None;
            for (_, wal_path) in sealed_wals {
                if fs::remove_file(&wal_path).is_ok()
                    && synced_dir.is_none()
                    && let Some(parent) = wal_path.parent()
                {
                    synced_dir = Some(parent.to_path_buf());
                }
            }
            if let Some(dir) = synced_dir {
                let _ = sync_dir(&dir);
            }
        }

        if let Some(error) = first_err {
            return Err(error);
        }
        Ok(created)
    }

    #[inline]
    pub(super) fn capture_hot_snapshot(&self) -> HotSnapshot {
        self.write.hot.load_full()
    }

    /// Wait-free snapshot of hot WAL state, returning `None` if total events exceed `max_events`.
    #[inline]
    pub(super) fn try_capture_hot_snapshot_warm(&self, max_events: usize) -> Option<HotSnapshot> {
        let state = self.write.hot.load_full();
        (state.total_events <= max_events).then_some(state)
    }

    fn take_matching_standby(&self, expected_wal_id: u64) -> Option<StandbyWal> {
        let (matched, stale) = {
            let mut state = self.write.standby_slot.lock();
            if state
                .ready
                .as_ref()
                .is_some_and(|s| s.expected_wal_id() == expected_wal_id)
            {
                (state.ready.take(), None)
            } else {
                (None, state.ready.take())
            }
        };
        drop(stale);
        matched
    }

    fn maybe_prepare_standby(&self, wal_dir: &Path, next_id: u64) {
        let (discarded, old_worker, should_spawn) = {
            let mut state = self.write.standby_slot.lock();
            let discarded = if state
                .ready
                .as_ref()
                .is_some_and(|s| s.expected_wal_id() != next_id)
            {
                state.ready.take()
            } else {
                None
            };
            if state.ready.is_none() && !state.inflight {
                state.inflight = true;
                (discarded, state.worker.take(), true)
            } else {
                (discarded, None, false)
            }
        };
        drop(discarded);
        if let Some(handle) = old_worker {
            let _ = handle.join();
        }
        if !should_spawn {
            return;
        }
        let slot = Arc::clone(&self.write.standby_slot);
        let dir = wal_dir.to_path_buf();
        match std::thread::Builder::new()
            .name("enola-wal-standby".to_owned())
            .spawn(move || {
                let prepared = StandbyWal::prepare(&dir, next_id).ok();
                let mut state = slot.lock();
                state.inflight = false;
                if let Some(standby) = prepared
                    && state.ready.is_none()
                {
                    state.ready = Some(standby);
                }
            }) {
            Ok(handle) => {
                self.write.standby_slot.lock().worker = Some(handle);
            }
            Err(_) => {
                self.write.standby_slot.lock().inflight = false;
            }
        }
    }

    fn append_batches_to_hot_state(
        &self,
        wal_id: u64,
        wal_path: PathBuf,
        first: Sequence,
        total_added: usize,
        event_batches: Vec<Arc<Vec<Event>>>,
    ) {
        let _hot_guard = self.write.hot_mu.lock();
        let cur = self.write.hot.load();
        let mut pages = cur.pages.to_vec();
        let mut tail_wal_id = cur.tail.wal_id;
        let mut tail_chunks = cur.tail.chunks.to_vec();
        let mut tail_events = cur.tail.event_count;
        let mut wals = cur.wals.to_vec();

        if let Some(prev_wid) = tail_wal_id
            && prev_wid != wal_id
            && !tail_chunks.is_empty()
        {
            flush_tail_into_pages(prev_wid, &mut tail_chunks, &mut pages);
            tail_events = 0;
        }
        tail_wal_id = Some(wal_id);

        if let Some(meta) = wals.last_mut().filter(|meta| meta.wal_id == wal_id) {
            meta.event_count = meta.event_count.saturating_add(total_added);
        } else {
            wals.push(HotWalMeta {
                wal_id,
                path: wal_path,
                event_count: total_added,
            });
        }

        let mut cursor = first;
        for batch in event_batches {
            let len = batch.len();
            if len == 0 {
                continue;
            }
            if len >= HOT_PAGE_EVENTS {
                if !tail_chunks.is_empty() {
                    flush_tail_into_pages(wal_id, &mut tail_chunks, &mut pages);
                    tail_events = 0;
                }
                push_arc_batch_as_pages(wal_id, cursor, &batch, &mut pages);
            } else {
                tail_chunks.push(WalChunk::from_arc(cursor, batch));
                tail_events = tail_events.saturating_add(len);
                if tail_events >= HOT_PAGE_EVENTS || tail_chunks.len() >= HOT_TAIL_MAX_CHUNKS {
                    flush_tail_into_pages(wal_id, &mut tail_chunks, &mut pages);
                    tail_events = 0;
                }
            }
            cursor = cursor.plus(len as u64);
        }

        let tail = if tail_chunks.is_empty() {
            ActiveHotTail::default()
        } else {
            ActiveHotTail {
                wal_id: tail_wal_id,
                chunks: tail_chunks.into_boxed_slice(),
                event_count: tail_events,
            }
        };
        let next = HotState::build(pages, tail, wals);
        let total = next.total_events;
        self.write.hot.store(Arc::new(next));
        self.write.hot_events.store(total, Ordering::Release);
    }

    fn append_committed_chunks(
        &self,
        chunks: &[&PreEncodedChunk],
        event_batches: Vec<Arc<Vec<Event>>>,
    ) -> Result<Sequence, StorageError> {
        let total_added: usize = event_batches.iter().map(|b| b.len()).sum();
        let Some(last_off) = total_added.checked_sub(1) else {
            return Ok(self.load_last_seq().unwrap_or(Sequence::FIRST));
        };

        let (first, arm_standby) = {
            let mut wal = self.write.wal.lock();
            let first = self
                .load_last_seq()
                .map_or(Sequence::FIRST, |seq| seq.plus(1));
            let wal_size = wal
                .append_vectored(first, chunks)
                .map_err(|error| to_storage_err("append wal batch", error))?;
            let wal_id = wal.wal_id();
            let wal_path = wal.path().to_path_buf();
            let last = first.plus(last_off as u64);

            self.append_batches_to_hot_state(wal_id, wal_path, first, total_added, event_batches);
            self.write.last_seq.store(last.get(), Ordering::Release);

            let mut arm_standby = None;
            if wal_size >= self.config.wal_rotate_bytes {
                let next_id = wal.wal_id().saturating_add(1);
                let standby = self.take_matching_standby(next_id);
                match wal.rotate_with_standby(standby) {
                    Ok(_) => {
                        let _hot_guard = self.write.hot_mu.lock();
                        let _ = self.roll_active_tail_locked(wal_id);
                    }
                    Err(error) => {
                        self.health_errors.lock().last_seal =
                            Some(format!("rotate wal file: {error}"));
                    }
                }
            } else if wal_size >= self.config.wal_rotate_bytes / 2 {
                arm_standby = Some((wal.dir().to_path_buf(), wal.wal_id().saturating_add(1)));
            }
            (first, arm_standby)
        };

        if let Some((wal_dir, next_id)) = arm_standby {
            self.maybe_prepare_standby(&wal_dir, next_id);
        }
        Ok(first)
    }

    fn append_leader_drain(
        &self,
        mut leader_guard: LeaderGuard<'_>,
        leader_chunk: &PreEncodedChunk,
        leader_events: Arc<Vec<Event>>,
    ) -> Result<Sequence, StorageError> {
        let leader_res = self.append_committed_chunks(&[leader_chunk], vec![leader_events]);
        let max_batch_bytes = MAX_GROUP_COMMIT_BYTES.min(MAX_FRAME_BYTES);
        let mut rounds = 0usize;
        loop {
            let drained: Vec<Arc<(Mutex<GroupCommitWaiter>, Condvar)>> = {
                let mut gc = self.write.group_commit.lock();
                if gc.waiters.is_empty() {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    return leader_res;
                }
                if rounds >= MAX_LEADER_DRAIN_ROUNDS {
                    gc.leader_active = false;
                    leader_guard.active = false;
                    let handoff_waiters: Vec<_> = gc.waiters.drain(..).collect();
                    drop(gc);
                    for waiter in handoff_waiters {
                        let mut guard = waiter.0.lock();
                        guard.handoff = true;
                        guard.done = true;
                        waiter.1.notify_one();
                    }
                    return leader_res;
                }
                let mut batch = Vec::new();
                let mut bytes = FRAME_BATCH_META_BYTES;
                let mut total_events = 0u64;
                while let Some(front) = gc.waiters.front() {
                    let (entry_bytes, entry_events) = {
                        let g = front.0.lock();
                        (
                            g.wire_bytes,
                            u64::from(g.pre_encoded.as_ref().map_or(0, |c| c.event_count)),
                        )
                    };
                    if !batch.is_empty()
                        && (bytes.saturating_add(entry_bytes) > max_batch_bytes
                            || total_events.saturating_add(entry_events) > u64::from(u32::MAX))
                    {
                        break;
                    }
                    if let Some(item) = gc.waiters.pop_front() {
                        bytes = bytes.saturating_add(entry_bytes);
                        total_events = total_events.saturating_add(entry_events);
                        batch.push(item);
                    }
                }
                batch
            };
            rounds += 1;
            let mut drained_guard = DrainedWaitersGuard { waiters: drained };
            let mut pre_chunks: Vec<PreEncodedChunk> =
                Vec::with_capacity(drained_guard.waiters.len());
            let mut event_arcs: Vec<Arc<Vec<Event>>> =
                Vec::with_capacity(drained_guard.waiters.len());
            let mut offsets: Vec<u64> = Vec::with_capacity(drained_guard.waiters.len());
            let mut running_offset = 0u64;
            for waiter in &drained_guard.waiters {
                let mut guard = waiter.0.lock();
                offsets.push(running_offset);
                if let (Some(chunk), Some(events)) = (guard.pre_encoded.take(), guard.events.take())
                {
                    running_offset = running_offset.saturating_add(events.len() as u64);
                    pre_chunks.push(chunk);
                    event_arcs.push(events);
                }
            }
            let chunk_refs: Vec<&PreEncodedChunk> = pre_chunks.iter().collect();
            let batch_res = self.append_committed_chunks(&chunk_refs, event_arcs);
            for (waiter, offset) in std::mem::take(&mut drained_guard.waiters)
                .into_iter()
                .zip(offsets)
            {
                let mut guard = waiter.0.lock();
                guard.result = Some(match &batch_res {
                    Ok(first) => Ok(first.plus(offset)),
                    Err(err) => Err(StorageError::Failed {
                        action: "group commit wal",
                        source: Box::new(io::Error::other(err.to_string())),
                    }),
                });
                guard.done = true;
                waiter.1.notify_one();
            }
        }
    }

    fn append_shared_impl(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        let full_partition =
            self.config.partition.bucket_start == 0 && self.config.partition.bucket_end == u8::MAX;
        if !full_partition {
            for event in events.iter() {
                let bucket = stream_bucket_parts(event.source.as_ref(), event.stream.as_ref());
                if !self.config.partition.contains_bucket(bucket) {
                    return Err(to_storage_err(
                        "check event partition",
                        StoreError::WrongPartition {
                            stream: StreamId::of(event),
                            bucket,
                            partition_id: self.config.partition.partition_id,
                        },
                    ));
                }
            }
        }

        let pre_encoded = pre_encode_events(&events)
            .map_err(|error| to_storage_err("encode wal batch", error))?;
        let wire_bytes = pre_encoded.bytes.len();
        let mut pre_encoded_opt = Some(pre_encoded);
        let mut events_opt = Some(events);
        loop {
            let (waiter, leader_guard) = {
                let mut gc = self.write.group_commit.lock();
                if gc.leader_active {
                    let entry = Arc::new((
                        Mutex::new(GroupCommitWaiter {
                            pre_encoded: pre_encoded_opt.take(),
                            events: events_opt.take(),
                            wire_bytes,
                            result: None,
                            handoff: false,
                            done: false,
                        }),
                        Condvar::new(),
                    ));
                    gc.waiters.push_back(Arc::clone(&entry));
                    (Some(entry), None)
                } else {
                    gc.leader_active = true;
                    (
                        None,
                        Some(LeaderGuard {
                            queue: &self.write.group_commit,
                            active: true,
                        }),
                    )
                }
            };

            if let Some(entry) = waiter {
                let mut guard = entry.0.lock();
                while !guard.done {
                    entry.1.wait(&mut guard);
                }
                if guard.handoff {
                    pre_encoded_opt = guard.pre_encoded.take();
                    events_opt = guard.events.take();
                    continue;
                }
                return guard.result.take().unwrap_or_else(|| {
                    Err(StorageError::Failed {
                        action: "group commit wal",
                        source: Box::new(io::Error::other("missing group commit result")),
                    })
                });
            }

            let Some(leader_guard) = leader_guard else {
                continue;
            };
            let (Some(chunk), Some(shared_events)) = (pre_encoded_opt.take(), events_opt.take())
            else {
                return Err(StorageError::Failed {
                    action: "group commit wal",
                    source: Box::new(io::Error::other("missing pre-encoded wal batch")),
                });
            };
            return self.append_leader_drain(leader_guard, &chunk, shared_events);
        }
    }
}

impl JournalWriter for Store {
    fn append(&self, events: &[Event]) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.inner.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.inner.append_shared_impl(Arc::new(events.to_vec()))
    }

    fn append_shared(&self, events: Arc<Vec<Event>>) -> Result<Sequence, StorageError> {
        if events.is_empty() {
            return Ok(self.inner.load_last_seq().unwrap_or(Sequence::FIRST));
        }
        self.inner.append_shared_impl(events)
    }

    fn last(&self) -> Result<Option<Sequence>, StorageError> {
        Ok(self.inner.load_last_seq())
    }
}

pub(super) fn chunks_from_stored(stored: Vec<StoredEvent>) -> Vec<WalChunk> {
    let mut chunks = Vec::new();
    let mut cur_first: Option<Sequence> = None;
    let mut cur_events: Vec<Event> = Vec::new();
    for item in stored {
        let contiguous =
            cur_first.is_some_and(|first| item.sequence == first.plus(cur_events.len() as u64));
        if contiguous {
            cur_events.push(item.event);
        } else {
            if let Some(first_seq) = cur_first
                && !cur_events.is_empty()
            {
                chunks.push(WalChunk::from_arc(
                    first_seq,
                    Arc::new(std::mem::take(&mut cur_events)),
                ));
            }
            cur_first = Some(item.sequence);
            cur_events.push(item.event);
        }
    }
    if let Some(first_seq) = cur_first
        && !cur_events.is_empty()
    {
        chunks.push(WalChunk::from_arc(first_seq, Arc::new(cur_events)));
    }
    chunks
}

fn run_single_seal_job(
    job: &SealJob,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    inner_workers: usize,
) -> Result<BuiltSeal, StoreError> {
    let summary =
        write_segment_from_wal_chunks(&job.abs_path, Arc::clone(&job.frozen), opts, inner_workers)?;
    let meta = meta_from_summary(
        job.seg_id,
        SegmentLevel::L0,
        None,
        job.rel_path.clone(),
        epoch,
        &summary,
    );
    Ok(BuiltSeal {
        wal_id: job.wal_id,
        wal_path: job.wal_path.clone(),
        seg_id: job.seg_id,
        abs_path: job.abs_path.clone(),
        meta,
        filter: summary.filter,
        filter_blob: summary.filter_blob,
    })
}

fn run_seal_jobs(
    jobs: Vec<SealJob>,
    epoch: u64,
    opts: &Arc<OwnedWriteOptions>,
    outer_workers: usize,
    inner_workers: usize,
) -> Vec<Result<BuiltSeal, StoreError>> {
    if outer_workers <= 1 || jobs.len() <= 1 {
        return jobs
            .iter()
            .map(|job| run_single_seal_job(job, epoch, opts, inner_workers))
            .collect();
    }

    let job_count = jobs.len();
    let jobs_arc: Arc<[SealJob]> = Arc::from(jobs);
    let jobs_ref = Arc::clone(&jobs_arc);
    let opts_ref = Arc::clone(opts);
    if let Ok(results) = segment_pool().run_collect(job_count, outer_workers, move |idx| {
        run_single_seal_job(&jobs_ref[idx], epoch, &opts_ref, inner_workers)
    }) {
        results
    } else {
        for job in jobs_arc.iter() {
            let _ = fs::remove_file(&job.abs_path);
        }
        vec![Err(StoreError::Io(io::Error::other(
            "seal worker panicked",
        )))]
    }
}
