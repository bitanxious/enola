//! Lock-free SWAR 8-way set-associative CLOCK+Ghost cache with optional byte budgeting.

use std::cmp::Ordering as CmpOrdering;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use arc_swap::{ArcSwapOption, Guard};
use parking_lot::Mutex;

const WAYS: usize = 8;
const GHOST_LEN: usize = 8;
const SWAR_ONES: u64 = 0x0101_0101_0101_0101;
const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;
const NEIGHBOR_SHED_SHARDS: usize = 16;
const NEIGHBOR_LOCK_ATTEMPTS: usize = 32;

/// Shared approximate byte budget coordinated across multiple [`ShardedArcCache`] instances.
pub(crate) struct SharedByteBudget {
    used_bytes: AtomicUsize,
    max_bytes: usize,
}

impl SharedByteBudget {
    /// Creates a shared byte budget with ceiling `max_bytes`.
    pub(crate) const fn new(max_bytes: usize) -> Self {
        Self {
            used_bytes: AtomicUsize::new(0),
            max_bytes,
        }
    }

    /// Returns the approximate combined bytes currently tracked across attached caches.
    #[inline]
    pub(crate) fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    fn add_bytes(&self, delta: usize) {
        if delta > 0 {
            self.used_bytes.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    fn sub_bytes(&self, delta: usize) {
        if delta > 0 {
            self.used_bytes.fetch_sub(delta, Ordering::Relaxed);
        }
    }
}

struct SlotEntry<K, V> {
    key: K,
    hash: u64,
    value: Arc<V>,
}

/// Cache-line-isolated read-mostly shard holding 8 packed `h2` tags, CLOCK bits, and atomic slots.
#[repr(align(128))]
struct ReadShard<K, V> {
    tags: AtomicU64,
    referenced: AtomicU8,
    slots: [ArcSwapOption<SlotEntry<K, V>>; WAYS],
}

#[derive(Default)]
struct GhostRing {
    hashes: [u64; GHOST_LEN],
    valid: u8,
    cursor: u8,
}

#[derive(Default)]
struct ShardWriteState {
    ghost: GhostRing,
    hand: u8,
    slot_bytes: [u32; WAYS],
}

/// Cache-line-isolated writer metadata for a single shard.
#[repr(align(128))]
#[derive(Default)]
struct WriteShard {
    mu: Mutex<ShardWriteState>,
}

/// Stack-backed collector for replaced/evicted entries dropped after releasing a shard mutex.
struct DeferredDrops<K, V> {
    entries: [Option<Arc<SlotEntry<K, V>>>; WAYS],
    len: usize,
    overflow: Vec<Arc<SlotEntry<K, V>>>,
}

impl<K, V> DeferredDrops<K, V> {
    #[inline]
    fn new() -> Self {
        Self {
            entries: [const { None }; WAYS],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, entry: Option<Arc<SlotEntry<K, V>>>) {
        let Some(entry) = entry else {
            return;
        };
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = Some(entry);
            self.len += 1;
        } else {
            self.overflow.push(entry);
        }
    }
}

/// Sharded 8-way set-associative cache with lock-free SWAR reads and O(1) byte-budget eviction.
pub(crate) struct ShardedArcCache<K, V> {
    enabled: bool,
    shard_mask: u64,
    max_bytes: usize,
    min_floor_bytes: usize,
    shared_budget: Option<Arc<SharedByteBudget>>,
    total_bytes: AtomicUsize,
    entry_count: AtomicUsize,
    shed_cursor: AtomicUsize,
    read_shards: Box<[ReadShard<K, V>]>,
    write_shards: Box<[WriteShard]>,
}

impl<K, V> Drop for ShardedArcCache<K, V> {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared_budget {
            let live = *self.total_bytes.get_mut();
            shared.sub_bytes(live);
        }
    }
}

/// Borrowed reference guard into a live cache slot without incrementing the value's `Arc` count.
pub(crate) struct BorrowedHit<K, V> {
    guard: Guard<Option<Arc<SlotEntry<K, V>>>>,
}

impl<K, V> Default for ReadShard<K, V> {
    fn default() -> Self {
        Self {
            tags: AtomicU64::new(0),
            referenced: AtomicU8::new(0),
            slots: std::array::from_fn(|_| ArcSwapOption::const_empty()),
        }
    }
}

impl GhostRing {
    fn contains(&self, hash: u64) -> bool {
        for slot in 0..GHOST_LEN {
            if (self.valid & (1u8 << slot)) != 0 && self.hashes[slot] == hash {
                return true;
            }
        }
        false
    }

    fn take(&mut self, hash: u64) -> bool {
        for slot in 0..GHOST_LEN {
            let bit = 1u8 << slot;
            if (self.valid & bit) != 0 && self.hashes[slot] == hash {
                self.valid &= !bit;
                self.hashes[slot] = 0;
                return true;
            }
        }
        false
    }

    fn record(&mut self, hash: u64) {
        for slot in 0..GHOST_LEN {
            if (self.valid & (1u8 << slot)) != 0 && self.hashes[slot] == hash {
                return;
            }
        }
        let slot = usize::from(self.cursor);
        self.hashes[slot] = hash;
        self.valid |= 1u8 << slot;
        self.cursor = (self.cursor + 1) & 7;
    }
}

impl<K, V> BorrowedHit<K, V> {
    /// Returns the cached value reference held by this slot guard.
    #[inline]
    pub fn get(&self) -> Option<&V> {
        self.guard.as_ref().map(|entry| entry.value.as_ref())
    }
}

impl<K, V> ShardedArcCache<K, V>
where
    K: Copy + Eq,
{
    /// Creates an entry-bounded cache with no byte cap (`max_bytes = usize::MAX`).
    #[cfg(any(test, feature = "files", feature = "mesh"))]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self::with_capacity_and_bytes(max_entries, usize::MAX)
    }

    /// Creates a cache bounded by both entry count and approximate byte budget.
    pub fn with_capacity_and_bytes(max_entries: usize, max_bytes: usize) -> Self {
        Self::build(max_entries, max_bytes, None, 0)
    }

    /// Creates a cache bounded by entry count, its own `max_bytes`, and a shared byte budget
    /// with a protected `min_floor_bytes` reservation.
    pub(crate) fn with_shared_budget(
        max_entries: usize,
        max_bytes: usize,
        shared_budget: Arc<SharedByteBudget>,
        min_floor_bytes: usize,
    ) -> Self {
        Self::build(
            max_entries,
            max_bytes,
            Some(shared_budget),
            min_floor_bytes.min(max_bytes),
        )
    }

    fn build(
        max_entries: usize,
        max_bytes: usize,
        shared_budget: Option<Arc<SharedByteBudget>>,
        min_floor_bytes: usize,
    ) -> Self {
        if max_entries == 0 || max_bytes == 0 {
            return Self {
                enabled: false,
                shard_mask: 0,
                max_bytes: 0,
                min_floor_bytes: 0,
                shared_budget: None,
                total_bytes: AtomicUsize::new(0),
                entry_count: AtomicUsize::new(0),
                shed_cursor: AtomicUsize::new(0),
                read_shards: Box::default(),
                write_shards: Box::default(),
            };
        }
        let num_shards = max_entries.div_ceil(WAYS).next_power_of_two().max(1);
        let mut read_shards = Vec::with_capacity(num_shards);
        let mut write_shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            read_shards.push(ReadShard::default());
            write_shards.push(WriteShard::default());
        }
        Self {
            enabled: true,
            shard_mask: (num_shards as u64) - 1,
            max_bytes,
            min_floor_bytes,
            shared_budget,
            total_bytes: AtomicUsize::new(0),
            entry_count: AtomicUsize::new(0),
            shed_cursor: AtomicUsize::new(0),
            read_shards: read_shards.into_boxed_slice(),
            write_shards: write_shards.into_boxed_slice(),
        }
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.read_shards.len() * WAYS
    }

    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        self.read_shards.len()
    }

    /// Returns the number of live cached entries across all shards.
    #[cfg(test)]
    #[inline]
    pub(crate) fn entry_count(&self) -> usize {
        self.entry_count.load(Ordering::Acquire)
    }

    /// Returns the approximate total cached bytes tracked across all shards.
    #[inline]
    pub(crate) fn approx_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    fn shard_index(&self, hash: u64) -> usize {
        usize::try_from(hash & self.shard_mask).unwrap_or(0)
    }

    /// Looks up `(key, hash)` lock-free and returns a borrowed slot guard on hit.
    #[inline]
    pub fn get_borrowed(&self, key: K, hash: u64) -> Option<BorrowedHit<K, V>> {
        if !self.enabled {
            return None;
        }
        let read = &self.read_shards[self.shard_index(hash)];
        let tags = read.tags.load(Ordering::Acquire);
        let mut matches = swar_match_byte(tags, h2_tag(hash));
        while matches != 0 {
            let slot = (matches.trailing_zeros() as usize) >> 3;
            matches &= matches - 1;
            let guard = read.slots[slot].load();
            if let Some(entry) = guard.as_ref()
                && entry.hash == hash
                && entry.key == key
            {
                let bit = 1u8 << slot;
                if (read.referenced.load(Ordering::Relaxed) & bit) == 0 {
                    read.referenced.fetch_or(bit, Ordering::Relaxed);
                }
                return Some(BorrowedHit { guard });
            }
        }
        None
    }

    /// Looks up `(key, hash)` lock-free and clones the cached `Arc<V>` on hit.
    #[inline]
    pub fn get(&self, key: K, hash: u64) -> Option<Arc<V>> {
        let hit = self.get_borrowed(key, hash)?;
        hit.guard.as_ref().map(|entry| Arc::clone(&entry.value))
    }

    /// Records `hash` in its shard's ghost ring and returns `true` if it was already present.
    #[inline]
    pub(crate) fn touch_ghost_admission(&self, hash: u64) -> bool {
        if !self.enabled {
            return false;
        }
        let mut state = self.write_shards[self.shard_index(hash)].mu.lock();
        if state.ghost.contains(hash) {
            return true;
        }
        state.ghost.record(hash);
        false
    }

    /// Inserts `(key, hash, value)` with zero byte-budget weight.
    #[cfg(any(test, feature = "files", feature = "mesh"))]
    pub fn insert(&self, key: K, hash: u64, value: Arc<V>) {
        self.insert_sized(key, hash, value, 0);
    }

    /// Inserts `(key, hash, value)` charged at `bytes`, enforcing CLOCK+Ghost and byte limits.
    pub fn insert_sized(&self, key: K, hash: u64, value: Arc<V>, bytes: usize) {
        if !self.enabled {
            return;
        }
        let entry_budget_cap = match &self.shared_budget {
            Some(shared) if self.max_bytes == usize::MAX => shared.max_bytes,
            _ => self.max_bytes,
        };
        if entry_budget_cap < usize::MAX && bytes > (entry_budget_cap / WAYS).max(1) {
            return;
        }
        if let Some(shared) = &self.shared_budget
            && bytes > shared.max_bytes.max(self.min_floor_bytes)
        {
            return;
        }
        let bytes_u32 = u32::try_from(bytes).unwrap_or(u32::MAX);
        let idx = self.shard_index(hash);
        let mut evicted = DeferredDrops::new();
        let need_neighbor_shed = {
            let read = &self.read_shards[idx];
            let mut state = self.write_shards[idx].mu.lock();
            let mut tags = read.tags.load(Ordering::Relaxed);
            let Some((slot, initial_ref)) = select_insert_slot(read, &mut state, tags, key, hash)
            else {
                drop(state);
                return;
            };
            let old_bytes = state.slot_bytes[slot];
            if self.exceeds_budget(old_bytes, bytes_u32) {
                tags = self.shed_shard_for_budget(
                    read,
                    &mut state,
                    tags,
                    Some(slot),
                    old_bytes,
                    bytes_u32,
                    &mut evicted,
                );
            }
            let replaced = self.store_slot(
                read,
                &mut state,
                tags,
                slot,
                key,
                hash,
                value,
                bytes_u32,
                initial_ref,
            );
            evicted.push(replaced);
            self.exceeds_budget(0, 0)
        };
        drop(evicted);
        if need_neighbor_shed {
            self.shed_neighbors(idx);
        }
    }

    /// Removes `(key, hash)` if present and releases its tracked bytes.
    pub fn remove(&self, key: K, hash: u64) {
        if !self.enabled {
            return;
        }
        let idx = self.shard_index(hash);
        let evicted = {
            let read = &self.read_shards[idx];
            let mut state = self.write_shards[idx].mu.lock();
            let _ = state.ghost.take(hash);
            let tags = read.tags.load(Ordering::Relaxed);
            let mut matches = swar_match_byte(tags, h2_tag(hash));
            let mut removed = None;
            while matches != 0 {
                let slot = (matches.trailing_zeros() as usize) >> 3;
                matches &= matches - 1;
                if read.slots[slot]
                    .load()
                    .as_ref()
                    .is_some_and(|entry| entry.hash == hash && entry.key == key)
                {
                    let (_, prev) = self.clear_slot(read, &mut state, tags, slot);
                    removed = prev;
                    break;
                }
            }
            removed
        };
        drop(evicted);
    }

    /// Removes all entries matching `pred` across every shard and clears ghost rings.
    #[cfg(test)]
    pub fn remove_where(&self, mut pred: impl FnMut(K) -> bool) {
        self.remove_where_entry(|k, _| pred(k), true);
    }

    /// Removes retired entries matching `pred`, skipping empty shards lock-free and preserving
    /// ghost admission history for surviving keys.
    pub(crate) fn evict_retired_where(&self, mut pred: impl FnMut(K) -> bool) {
        self.remove_where_entry(|k, _| pred(k), false);
    }

    /// Removes all entries whose cached value matches `pred` across every shard.
    #[cfg(any(test, feature = "files"))]
    pub fn remove_where_value(&self, mut pred: impl FnMut(&V) -> bool) {
        self.remove_where_entry(|_, v| pred(v), true);
    }

    fn remove_where_entry(&self, mut pred: impl FnMut(K, &V) -> bool, clear_ghosts: bool) {
        if !self.enabled || self.entry_count.load(Ordering::Acquire) == 0 {
            return;
        }
        for idx in 0..self.read_shards.len() {
            let read = &self.read_shards[idx];
            if !clear_ghosts && read.tags.load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut evicted = DeferredDrops::new();
            {
                let mut state = self.write_shards[idx].mu.lock();
                if clear_ghosts {
                    state.ghost = GhostRing::default();
                }
                let mut tags = read.tags.load(Ordering::Relaxed);
                if tags == 0 {
                    continue;
                }
                let mut clear_mask = 0u8;
                let mut removed_slots = [false; WAYS];
                let mut removed_count = 0usize;
                for (slot, removed) in removed_slots.iter_mut().enumerate() {
                    if tag_byte(tags, slot) != 0
                        && let Some(entry) = read.slots[slot].load().as_ref()
                        && pred(entry.key, entry.value.as_ref())
                    {
                        if !clear_ghosts {
                            let _ = state.ghost.take(entry.hash);
                        }
                        tags = set_tag_byte(tags, slot, 0);
                        clear_mask |= 1u8 << slot;
                        *removed = true;
                        removed_count += 1;
                    }
                }
                if clear_mask == 0 {
                    continue;
                }
                read.tags.store(tags, Ordering::Release);
                let mut freed_bytes = 0usize;
                for (slot, removed) in removed_slots.into_iter().enumerate() {
                    if removed {
                        evicted.push(read.slots[slot].swap(None));
                        freed_bytes += state.slot_bytes[slot] as usize;
                        state.slot_bytes[slot] = 0;
                    }
                }
                read.referenced.fetch_and(!clear_mask, Ordering::Relaxed);
                self.sub_tracked_bytes(freed_bytes);
                self.entry_count.fetch_sub(removed_count, Ordering::Release);
            }
            drop(evicted);
        }
    }

    #[inline]
    fn adjust_total_bytes(&self, old_bytes: u32, new_bytes: u32) {
        match new_bytes.cmp(&old_bytes) {
            CmpOrdering::Greater => {
                let delta = (new_bytes - old_bytes) as usize;
                self.total_bytes.fetch_add(delta, Ordering::Relaxed);
                if let Some(shared) = &self.shared_budget {
                    shared.add_bytes(delta);
                }
            }
            CmpOrdering::Less => {
                self.sub_tracked_bytes((old_bytes - new_bytes) as usize);
            }
            CmpOrdering::Equal => {}
        }
    }

    #[inline]
    fn sub_tracked_bytes(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        self.total_bytes.fetch_sub(delta, Ordering::Relaxed);
        if let Some(shared) = &self.shared_budget {
            shared.sub_bytes(delta);
        }
    }

    #[inline]
    fn exceeds_budget(&self, pending_old_bytes: u32, pending_new_bytes: u32) -> bool {
        if self.max_bytes == usize::MAX && self.shared_budget.is_none() {
            return false;
        }
        let projected_local = self
            .total_bytes
            .load(Ordering::Relaxed)
            .saturating_sub(pending_old_bytes as usize)
            .saturating_add(pending_new_bytes as usize);
        if self.max_bytes < usize::MAX && projected_local > self.max_bytes {
            return true;
        }
        if let Some(shared) = &self.shared_budget {
            let projected_shared = shared
                .used_bytes()
                .saturating_sub(pending_old_bytes as usize)
                .saturating_add(pending_new_bytes as usize);
            if projected_shared > shared.max_bytes && projected_local > self.min_floor_bytes {
                return true;
            }
        }
        false
    }

    /// Publishes an entry into `slot`: swap slot -> update ref bit -> publish tag (`Release`).
    ///
    /// Returns any displaced slot entry so the caller drops it outside the shard mutex.
    #[allow(clippy::too_many_arguments)]
    fn store_slot(
        &self,
        read: &ReadShard<K, V>,
        state: &mut ShardWriteState,
        tags: u64,
        slot: usize,
        key: K,
        hash: u64,
        value: Arc<V>,
        bytes_u32: u32,
        initial_ref: bool,
    ) -> Option<Arc<SlotEntry<K, V>>> {
        let was_empty = tag_byte(tags, slot) == 0;
        let displaced = read.slots[slot].swap(Some(Arc::new(SlotEntry { key, hash, value })));
        let bit = 1u8 << slot;
        if initial_ref {
            read.referenced.fetch_or(bit, Ordering::Relaxed);
        } else {
            read.referenced.fetch_and(!bit, Ordering::Relaxed);
        }
        if was_empty {
            self.entry_count.fetch_add(1, Ordering::Release);
        }
        let next_tags = set_tag_byte(tags, slot, h2_tag(hash));
        read.tags.store(next_tags, Ordering::Release);
        let old_bytes = state.slot_bytes[slot];
        state.slot_bytes[slot] = bytes_u32;
        self.adjust_total_bytes(old_bytes, bytes_u32);
        displaced
    }

    /// Clears `slot`: zero tag (`Release`) -> swap `None` -> clear ref bit -> subtract bytes.
    ///
    /// Returns the updated tags and cleared entry so the caller drops it outside the shard mutex.
    fn clear_slot(
        &self,
        read: &ReadShard<K, V>,
        state: &mut ShardWriteState,
        tags: u64,
        slot: usize,
    ) -> (u64, Option<Arc<SlotEntry<K, V>>>) {
        let was_occupied = tag_byte(tags, slot) != 0;
        let next_tags = set_tag_byte(tags, slot, 0);
        read.tags.store(next_tags, Ordering::Release);
        let removed = read.slots[slot].swap(None);
        read.referenced.fetch_and(!(1u8 << slot), Ordering::Relaxed);
        let old_bytes = state.slot_bytes[slot];
        state.slot_bytes[slot] = 0;
        self.adjust_total_bytes(old_bytes, 0);
        if was_occupied {
            self.entry_count.fetch_sub(1, Ordering::Release);
        }
        (next_tags, removed)
    }

    #[allow(clippy::too_many_arguments)]
    fn shed_shard_for_budget(
        &self,
        read: &ReadShard<K, V>,
        state: &mut ShardWriteState,
        mut tags: u64,
        exclude_slot: Option<usize>,
        pending_old_bytes: u32,
        pending_new_bytes: u32,
        evicted: &mut DeferredDrops<K, V>,
    ) -> u64 {
        while self.exceeds_budget(pending_old_bytes, pending_new_bytes) {
            let refs = read.referenced.load(Ordering::Relaxed);
            let Some(victim) = pick_eviction_slot(tags, refs, state.hand, exclude_slot) else {
                break;
            };
            if let Some(prev) = read.slots[victim].load().as_ref() {
                state.ghost.record(prev.hash);
            }
            let (next_tags, removed) = self.clear_slot(read, state, tags, victim);
            tags = next_tags;
            evicted.push(removed);
            state.hand = u8::try_from((victim + 1) & 7).unwrap_or(0);
        }
        tags
    }

    fn shed_neighbors(&self, origin_idx: usize) {
        let shard_count = self.read_shards.len();
        if shard_count <= 1 {
            return;
        }
        let start = self.shed_cursor.fetch_add(1, Ordering::Relaxed);
        let mut steps_taken = 0usize;
        let mut evicted_shards = 0usize;
        let mut lock_attempts = 0usize;
        for step in 0..shard_count {
            if !self.exceeds_budget(0, 0)
                || evicted_shards >= NEIGHBOR_SHED_SHARDS
                || lock_attempts >= NEIGHBOR_LOCK_ATTEMPTS
            {
                break;
            }
            steps_taken = step + 1;
            let probe = start.wrapping_add(step) & (shard_count - 1);
            if probe == origin_idx {
                continue;
            }
            if self.read_shards[probe].tags.load(Ordering::Relaxed) == 0 {
                continue;
            }
            lock_attempts += 1;
            let mut evicted = DeferredDrops::new();
            let changed = {
                let Some(mut state) = self.write_shards[probe].mu.try_lock() else {
                    continue;
                };
                let read = &self.read_shards[probe];
                let tags = read.tags.load(Ordering::Relaxed);
                if tags == 0 {
                    continue;
                }
                let next_tags =
                    self.shed_shard_for_budget(read, &mut state, tags, None, 0, 0, &mut evicted);
                next_tags != tags
            };
            drop(evicted);
            if changed {
                evicted_shards += 1;
            }
        }
        if steps_taken > 1 {
            self.shed_cursor
                .fetch_add(steps_taken - 1, Ordering::Relaxed);
        }
    }
}

/// Maps top hash byte to `0x01..=0xff` so `0x00` always denotes an empty slot.
#[inline]
const fn h2_tag(hash: u64) -> u8 {
    let byte = hash.to_be_bytes()[0];
    if byte == 0 { 1 } else { byte }
}

#[inline]
const fn tag_byte(tags: u64, slot: usize) -> u8 {
    ((tags >> (slot * 8)) & 0xff) as u8
}

#[inline]
const fn set_tag_byte(tags: u64, slot: usize, tag: u8) -> u64 {
    let shift = slot * 8;
    (tags & !(0xffu64 << shift)) | ((tag as u64) << shift)
}

#[inline]
const fn swar_match_byte(tags: u64, byte: u8) -> u64 {
    let diff = tags ^ (byte as u64).wrapping_mul(SWAR_ONES);
    diff.wrapping_sub(SWAR_ONES) & !diff & SWAR_HIGH_BITS
}

#[inline]
const fn swar_zero_bytes(tags: u64) -> u64 {
    tags.wrapping_sub(SWAR_ONES) & !tags & SWAR_HIGH_BITS
}

fn select_insert_slot<K: Copy + Eq, V>(
    read: &ReadShard<K, V>,
    state: &mut ShardWriteState,
    tags: u64,
    key: K,
    hash: u64,
) -> Option<(usize, bool)> {
    let mut matches = swar_match_byte(tags, h2_tag(hash));
    while matches != 0 {
        let slot = (matches.trailing_zeros() as usize) >> 3;
        matches &= matches - 1;
        if read.slots[slot]
            .load()
            .as_ref()
            .is_some_and(|entry| entry.hash == hash && entry.key == key)
        {
            return Some((slot, true));
        }
    }
    let empty_mask = swar_zero_bytes(tags);
    if empty_mask != 0 {
        let free = (empty_mask.trailing_zeros() as usize) >> 3;
        return Some((free, false));
    }
    let in_ghost = state.ghost.take(hash);
    let refs = read.referenced.load(Ordering::Relaxed);
    let cold = !refs.rotate_right(u32::from(state.hand));
    let (victim, initial_ref) = if cold != 0 {
        let slot = (usize::from(state.hand) + cold.trailing_zeros() as usize) & 7;
        state.hand = u8::try_from((slot + 1) & 7).unwrap_or(0);
        (slot, in_ghost)
    } else if !in_ghost {
        state.ghost.record(hash);
        read.referenced
            .fetch_and(!(1u8 << state.hand), Ordering::Relaxed);
        state.hand = (state.hand + 1) & 7;
        return None;
    } else {
        let slot = usize::from(state.hand);
        read.referenced.store(0, Ordering::Relaxed);
        state.hand = (state.hand + 1) & 7;
        (slot, true)
    };
    if let Some(prev) = read.slots[victim].load().as_ref() {
        state.ghost.record(prev.hash);
    }
    Some((victim, initial_ref))
}

#[inline]
fn pick_eviction_slot(tags: u64, refs: u8, hand: u8, exclude_slot: Option<usize>) -> Option<usize> {
    let mut hot_fallback = None;
    for step in 0..WAYS {
        let slot = (usize::from(hand) + step) & 7;
        if Some(slot) == exclude_slot || tag_byte(tags, slot) == 0 {
            continue;
        }
        if (refs & (1u8 << slot)) == 0 {
            return Some(slot);
        }
        if hot_fallback.is_none() {
            hot_fallback = Some(slot);
        }
    }
    hot_fallback
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::*;
    use crate::index::splitmix64;

    #[test]
    fn capacity_enforcement_and_disabled_mode() {
        let disabled: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(0);
        assert_eq!(disabled.shard_count(), 0);
        assert_eq!(disabled.capacity(), 0);
        assert_eq!(disabled.approx_bytes(), 0);
        disabled.insert(1, splitmix64(1), Arc::new(10));
        assert!(disabled.get(1, splitmix64(1)).is_none());
        assert!(disabled.get_borrowed(1, splitmix64(1)).is_none());

        let zero_bytes: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity_and_bytes(64, 0);
        assert_eq!(zero_bytes.shard_count(), 0);
        assert_eq!(zero_bytes.capacity(), 0);
        zero_bytes.insert_sized(1, splitmix64(1), Arc::new(10), 64);
        assert!(zero_bytes.get(1, splitmix64(1)).is_none());
        assert_eq!(zero_bytes.approx_bytes(), 0);

        let large: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(4_096);
        assert_eq!(large.shard_count(), 512);
        assert_eq!(large.capacity(), 4_096);

        let rounded: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(600);
        assert_eq!(rounded.shard_count(), 128);
        assert_eq!(rounded.capacity(), 1_024);
    }

    #[test]
    fn clock_ghost_resists_cold_scan_pollution() {
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(128);
        let mut hot_keys = Vec::with_capacity(128);
        for shard in 0..16u64 {
            for slot in 0..8u64 {
                let key = shard * 1_000 + slot;
                let hash = (splitmix64(key) & !0xf) | shard;
                cache.insert(key, hash, Arc::new(key));
                assert!(cache.get(key, hash).is_some());
                assert!(cache.get_borrowed(key, hash).is_some());
                hot_keys.push((key, hash));
            }
        }

        for i in 0..10_000u64 {
            let cold_key = 1_000_000 + i;
            let cold_hash = splitmix64(cold_key);
            cache.insert(cold_key, cold_hash, Arc::new(cold_key));
        }

        let retained = hot_keys
            .iter()
            .filter(|&&(k, h)| cache.get(k, h).is_some())
            .count();
        assert!(
            retained * 100 >= hot_keys.len() * 85,
            "expected >= 85% hot retention across cold scan, got {retained}/{}",
            hot_keys.len()
        );
    }

    #[test]
    fn clock_ghost_allows_smooth_working_set_shift() {
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(64);
        let mut set_a = Vec::with_capacity(64);
        for shard in 0..8u64 {
            for slot in 0..8u64 {
                let key = shard * 100 + slot;
                let hash = (splitmix64(key) & !0x7) | shard;
                cache.insert(key, hash, Arc::new(key));
                assert!(cache.get(key, hash).is_some());
                set_a.push((key, hash));
            }
        }

        let mut set_b = Vec::with_capacity(64);
        for shard in 0..8u64 {
            for slot in 0..8u64 {
                let key = 50_000 + shard * 100 + slot;
                let hash = (splitmix64(key) & !0x7) | shard;
                set_b.push((key, hash));
            }
        }

        for _ in 0..3 {
            for &(key, hash) in &set_b {
                if cache.get(key, hash).is_none() {
                    cache.insert(key, hash, Arc::new(key));
                }
            }
        }

        let resident_b = set_b
            .iter()
            .filter(|&&(k, h)| cache.get(k, h).is_some())
            .count();
        assert_eq!(resident_b, set_b.len());
    }

    #[test]
    fn remove_clears_referenced_bit_for_reused_slot() {
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(8);
        for k in 0..8u64 {
            let h = splitmix64(k) & !0x7;
            cache.insert(k, h, Arc::new(k));
            assert!(cache.get(k, h).is_some());
        }
        let h0 = splitmix64(0) & !0x7;
        cache.remove(0, h0);
        assert!(cache.get(0, h0).is_none());

        let cold_h = splitmix64(999) & !0x7;
        cache.insert(999, cold_h, Arc::new(999));
        let challenger_h = splitmix64(1_000) & !0x7;
        cache.insert(1_000, challenger_h, Arc::new(1_000));
        assert!(cache.get(999, cold_h).is_none());
        assert!(cache.get(1_000, challenger_h).is_some());
        for k in 1..8u64 {
            let h = splitmix64(k) & !0x7;
            assert!(cache.get(k, h).is_some());
        }
    }

    #[test]
    fn byte_budget_enforcement_keeps_approx_bytes_bounded() {
        let max_bytes = 16_384;
        let cache: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_capacity_and_bytes(256, max_bytes);

        // Spread large entries across all shards.
        for key in 0..300u64 {
            let hash = splitmix64(key);
            cache.insert_sized(key, hash, Arc::new(key), 2_000);
            assert!(
                cache.approx_bytes() <= max_bytes,
                "spread insert {key} exceeded byte budget: {} > {max_bytes}",
                cache.approx_bytes()
            );
        }
        assert!(cache.approx_bytes() > 0);

        // Skewed inserts pinned to two shards still respect byte cap.
        for key in 10_000..10_200u64 {
            let shard = key & 1;
            let hash = (splitmix64(key) & !0x1f) | shard;
            cache.insert_sized(key, hash, Arc::new(key), 1_500);
            assert!(
                cache.approx_bytes() <= max_bytes,
                "skewed insert {key} exceeded byte budget: {} > {max_bytes}",
                cache.approx_bytes()
            );
        }
    }

    #[test]
    fn giant_entry_bypass_skips_oversized_entries_without_evicting() {
        let max_bytes = 8_192;
        let cache: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_capacity_and_bytes(64, max_bytes);
        let mut baseline = Vec::new();
        for key in 0..4u64 {
            let hash = splitmix64(key);
            cache.insert_sized(key, hash, Arc::new(key), 1_024);
            baseline.push((key, hash));
        }
        assert_eq!(cache.approx_bytes(), 4_096);

        // Strictly above max_bytes / 8 (1_024) must be bypassed.
        let giant_key = 999u64;
        let giant_hash = splitmix64(giant_key);
        cache.insert_sized(giant_key, giant_hash, Arc::new(giant_key), 1_025);
        assert!(cache.get(giant_key, giant_hash).is_none());
        assert_eq!(cache.approx_bytes(), 4_096);
        for &(key, hash) in &baseline {
            assert_eq!(cache.get(key, hash).as_deref(), Some(&key));
        }

        // Exact boundary (max_bytes / 8 == 1_024) is admitted.
        let edge_key = 1_000u64;
        let edge_hash = splitmix64(edge_key);
        cache.insert_sized(edge_key, edge_hash, Arc::new(edge_key), 1_024);
        assert_eq!(cache.get(edge_key, edge_hash).as_deref(), Some(&edge_key));
        assert_eq!(cache.approx_bytes(), 5_120);
    }

    #[test]
    fn exact_byte_accounting_across_insert_overwrite_remove_and_remove_where() {
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity_and_bytes(64, 65_536);

        let keys: Vec<(u64, u64)> = (1..=16u64).map(|k| (k, splitmix64(k))).collect();
        for &(k, h) in &keys {
            cache.insert_sized(k, h, Arc::new(k * 10), 500);
        }
        assert_eq!(cache.approx_bytes(), 16 * 500);

        // Overwrite with a larger size, then with a smaller size.
        let (k0, h0) = keys[0];
        cache.insert_sized(k0, h0, Arc::new(77), 1_200);
        assert_eq!(cache.approx_bytes(), 15 * 500 + 1_200);
        assert_eq!(cache.get(k0, h0).as_deref(), Some(&77));

        cache.insert_sized(k0, h0, Arc::new(88), 300);
        assert_eq!(cache.approx_bytes(), 15 * 500 + 300);
        assert_eq!(cache.get(k0, h0).as_deref(), Some(&88));

        // Remove single present key and one absent key.
        cache.remove(k0, h0);
        assert!(cache.get(k0, h0).is_none());
        assert_eq!(cache.approx_bytes(), 15 * 500);
        cache.remove(99_999, splitmix64(99_999));
        assert_eq!(cache.approx_bytes(), 15 * 500);

        // Remove half via predicate, then drain by value predicate.
        cache.remove_where(|k| k % 2 == 0);
        assert_eq!(cache.approx_bytes(), 7 * 500);
        // Remaining values: 30, 50, 70, 90, 110, 130, 150 -> removing > 100 leaves 4 entries.
        cache.remove_where_value(|v| *v > 100);
        assert_eq!(cache.approx_bytes(), 4 * 500);
        assert!(cache.get(9, splitmix64(9)).is_some());
        assert!(cache.get(11, splitmix64(11)).is_none());
        cache.remove_where_value(|_| true);
        assert_eq!(cache.approx_bytes(), 0);
    }

    #[test]
    fn concurrent_borrowed_reads_sized_inserts_and_removes_stay_consistent() {
        let max_bytes = 32_768;
        let cache = Arc::new(ShardedArcCache::<u64, u64>::with_capacity_and_bytes(
            128, max_bytes,
        ));
        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for tid in 0..threads {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for iter in 0..2_000u64 {
                    let key = ((tid as u64) * 13 + iter) % 256;
                    let hash = splitmix64(key);
                    let expected = key.wrapping_mul(31).wrapping_add(7);
                    match iter % 5 {
                        0 | 1 => {
                            if let Some(hit) = cache.get_borrowed(key, hash) {
                                assert_eq!(hit.get(), Some(&expected));
                            }
                        }
                        2 => {
                            cache.insert_sized(key, hash, Arc::new(expected), 1_024);
                        }
                        3 => {
                            if let Some(val) = cache.get(key, hash) {
                                assert_eq!(*val, expected);
                            }
                        }
                        _ => {
                            if iter % 40 == 4 {
                                cache.remove(key, hash);
                            } else {
                                cache.insert_sized(key, hash, Arc::new(expected), 512);
                            }
                        }
                    }
                    // Concurrent inserts across threads may momentarily overshoot by in-flight writes.
                    assert!(
                        cache.approx_bytes() <= max_bytes + threads * 2_048,
                        "concurrent approx_bytes blew up: {}",
                        cache.approx_bytes()
                    );
                }
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }
        cache.remove_where(|_| true);
        assert_eq!(cache.approx_bytes(), 0);
    }

    #[test]
    fn swar_h2_tag_zero_mapping_and_collisions_stay_exact() {
        assert_eq!(h2_tag(0), 1);
        assert_eq!(h2_tag(0x00ff_ffff_ffff_ffff), 1);
        assert_eq!(h2_tag(0x0100_0000_0000_0000), 1);
        assert_eq!(h2_tag(0xff00_0000_0000_0000), 0xff);

        // Single-shard cache where all keys share shard 0 and exercise h2 collisions + SWAR borrow.
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity_and_bytes(8, 16_384);
        let h_zero = 0x0000_0000_0000_0010u64; // h2_tag -> 1
        let h_one = 0x0100_0000_0000_0020u64; // h2_tag -> 1 (collides with h_zero)
        let h_two = 0x0200_0000_0000_0030u64; // h2_tag -> 2 (diff with 1 == 3, diff with 3 == 1)
        let h_three = 0x0300_0000_0000_0040u64; // h2_tag -> 3 (adjacent SWAR borrow candidate)
        let h_same_hash_other_key = h_zero;

        cache.insert_sized(1, h_zero, Arc::new(101), 256);
        cache.insert_sized(2, h_one, Arc::new(202), 256);
        cache.insert_sized(3, h_two, Arc::new(303), 256);
        cache.insert_sized(4, h_three, Arc::new(404), 256);
        cache.insert_sized(5, h_same_hash_other_key, Arc::new(505), 256);

        assert_eq!(cache.approx_bytes(), 5 * 256);
        assert_eq!(
            cache.get_borrowed(1, h_zero).and_then(|h| h.get().copied()),
            Some(101)
        );
        assert_eq!(
            cache.get_borrowed(2, h_one).and_then(|h| h.get().copied()),
            Some(202)
        );
        assert_eq!(
            cache.get_borrowed(3, h_two).and_then(|h| h.get().copied()),
            Some(303)
        );
        assert_eq!(
            cache
                .get_borrowed(4, h_three)
                .and_then(|h| h.get().copied()),
            Some(404)
        );
        assert_eq!(
            cache
                .get_borrowed(5, h_same_hash_other_key)
                .and_then(|h| h.get().copied()),
            Some(505)
        );
        assert!(cache.get(99, h_zero).is_none());

        cache.remove(1, h_zero);
        assert!(cache.get(1, h_zero).is_none());
        assert_eq!(cache.get(5, h_same_hash_other_key).as_deref(), Some(&505));
        assert_eq!(cache.approx_bytes(), 4 * 256);
    }

    #[test]
    fn entry_count_tracks_inserts_overwrites_evictions_and_removals() {
        let cache: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity_and_bytes(16, 4_096);
        assert_eq!(cache.entry_count(), 0);

        // Removing from an empty cache hits the zero-count fast path without touching predicates.
        let mut pred_calls = 0usize;
        cache.remove_where(|_| {
            pred_calls += 1;
            true
        });
        assert_eq!(pred_calls, 0);
        assert_eq!(cache.entry_count(), 0);

        // Fill shard 0 completely (8 entries).
        for slot in 0..8u64 {
            let key = slot + 1;
            let hash = splitmix64(key) & !1;
            cache.insert_sized(key, hash, Arc::new(key * 10), 128);
        }
        assert_eq!(cache.entry_count(), 8);

        // Overwrite an existing key: count must stay unchanged.
        let key1_hash = splitmix64(1) & !1;
        cache.insert_sized(1, key1_hash, Arc::new(999), 256);
        assert_eq!(cache.entry_count(), 8);
        assert_eq!(cache.get(1, key1_hash).as_deref(), Some(&999));

        // CLOCK replacement of a cold slot in full shard 0: count must stay 8.
        let replace_key = 100u64;
        let replace_hash = splitmix64(replace_key) & !1;
        cache.insert_sized(replace_key, replace_hash, Arc::new(1000), 128);
        assert_eq!(cache.entry_count(), 8);

        // Insert into shard 1 with a tight budget cache to exercise budget shedding and neighbor shedding.
        let tight: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity_and_bytes(32, 1_024);
        for key in 0..24u64 {
            tight.insert_sized(key, splitmix64(key), Arc::new(key), 128);
        }
        let live_in_tight = (0..24u64)
            .filter(|&k| tight.get(k, splitmix64(k)).is_some())
            .count();
        assert_eq!(tight.entry_count(), live_in_tight);
        assert!(tight.approx_bytes() <= 1_024);

        // Single remove decrements by 1; removing a missing key does not change count.
        cache.remove(1, key1_hash);
        assert_eq!(cache.entry_count(), 7);
        cache.remove(1, key1_hash);
        assert_eq!(cache.entry_count(), 7);

        // Selective remove_where decrements accurately, then full clear returns count to 0.
        cache.remove_where(|k| k % 2 == 0);
        let remaining = (1..=100u64)
            .filter(|&k| {
                let h = splitmix64(k) & !1;
                cache.get(k, h).is_some()
            })
            .count();
        assert_eq!(cache.entry_count(), remaining);

        cache.remove_where(|_| true);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.approx_bytes(), 0);

        // Subsequent remove_where on emptied cache short-circuits cleanly.
        let mut after_clear_calls = 0usize;
        cache.remove_where(|_| {
            after_clear_calls += 1;
            true
        });
        assert_eq!(after_clear_calls, 0);
    }

    #[test]
    fn replaced_and_evicted_values_drop_outside_shard_lock() {
        use std::sync::Weak;

        struct LockProbe {
            cache: Weak<ShardedArcCache<u64, Self>>,
            shard_idx: usize,
            total_drops: Arc<AtomicUsize>,
            unlocked_drops: Arc<AtomicUsize>,
        }

        impl Drop for LockProbe {
            fn drop(&mut self) {
                self.total_drops.fetch_add(1, Ordering::AcqRel);
                if let Some(cache) = self.cache.upgrade()
                    && cache.write_shards[self.shard_idx].mu.try_lock().is_some()
                {
                    self.unlocked_drops.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        let cache: Arc<ShardedArcCache<u64, LockProbe>> =
            Arc::new(ShardedArcCache::with_capacity_and_bytes(16, 1_024));
        let total_drops = Arc::new(AtomicUsize::new(0));
        let unlocked_drops = Arc::new(AtomicUsize::new(0));

        let mk_probe = |hash: u64| {
            let shard_idx = cache.shard_index(hash);
            Arc::new(LockProbe {
                cache: Arc::downgrade(&cache),
                shard_idx,
                total_drops: Arc::clone(&total_drops),
                unlocked_drops: Arc::clone(&unlocked_drops),
            })
        };

        // Fill shard 0 (8 entries), then overwrite key 1 and CLOCK-evict a cold entry.
        for key in 1..=8u64 {
            let hash = splitmix64(key) & !1;
            cache.insert_sized(key, hash, mk_probe(hash), 64);
        }
        let h1 = splitmix64(1) & !1;
        cache.insert_sized(1, h1, mk_probe(h1), 64);
        let h9 = splitmix64(9) & !1;
        cache.insert_sized(9, h9, mk_probe(h9), 64);
        cache.remove(1, h1);

        // Trigger same-shard and cross-shard neighbor budget shedding on shard 1.
        for key in 100..120u64 {
            let hash = (splitmix64(key) & !1) | 1;
            cache.insert_sized(key, hash, mk_probe(hash), 128);
        }

        // Trigger remove_where and remove_where_value.
        cache.remove_where(|k| k % 2 == 0);
        cache.remove_where_value(|_| true);

        let dropped = total_drops.load(Ordering::Acquire);
        assert!(dropped > 0);
        assert_eq!(
            unlocked_drops.load(Ordering::Acquire),
            dropped,
            "every evicted or replaced cache value must drop after releasing the shard mutex"
        );
    }

    #[test]
    fn shared_byte_budget_enforces_combined_cap_and_protects_floors() {
        let shared = Arc::new(SharedByteBudget::new(24_576));
        assert_eq!(shared.max_bytes(), 24_576);
        assert_eq!(shared.used_bytes(), 0);

        let cache_a: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_shared_budget(256, 32_768, Arc::clone(&shared), 8_192);
        let cache_b: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_shared_budget(256, 32_768, Arc::clone(&shared), 8_192);

        // Fill cache_a up to the shared ceiling on its own.
        for key in 0..48u64 {
            cache_a.insert_sized(key, splitmix64(key), Arc::new(key), 1_024);
            assert!(
                shared.used_bytes() <= shared.max_bytes(),
                "cache_a fill exceeded shared budget: {}",
                shared.used_bytes()
            );
        }
        assert_eq!(shared.used_bytes(), cache_a.approx_bytes());
        assert!(cache_a.approx_bytes() > 16_384);

        // Cache B can claim up to its protected 8 KiB floor without self-evicting.
        for key in 1_000..1_008u64 {
            cache_b.insert_sized(key, splitmix64(key), Arc::new(key), 1_024);
        }
        assert_eq!(cache_b.approx_bytes(), 8_192);
        assert_eq!(
            shared.used_bytes(),
            cache_a.approx_bytes() + cache_b.approx_bytes()
        );

        // Subsequent inserts into cache_a shed from cache_a until combined usage returns <= 24 KiB,
        // without draining cache_a below its 8 KiB floor or disturbing cache_b.
        for key in 2_000..2_032u64 {
            cache_a.insert_sized(key, splitmix64(key), Arc::new(key), 1_024);
            assert!(
                cache_a.approx_bytes() >= 8_192,
                "cache_a dropped below protected floor: {}",
                cache_a.approx_bytes()
            );
        }
        assert!(shared.used_bytes() <= shared.max_bytes());
        assert_eq!(cache_b.approx_bytes(), 8_192);

        // Flood cache_b; combined total stays bounded and cache_b keeps at least its floor.
        for key in 3_000..3_048u64 {
            cache_b.insert_sized(key, splitmix64(key), Arc::new(key), 1_024);
            assert!(
                shared.used_bytes() <= shared.max_bytes(),
                "cache_b flood exceeded shared budget: {}",
                shared.used_bytes()
            );
            assert!(cache_b.approx_bytes() >= 8_192);
        }

        // Removing entries and dropping cache_b keep shared accounting exact.
        cache_b.evict_retired_where(|k| k % 2 == 0);
        assert_eq!(
            shared.used_bytes(),
            cache_a.approx_bytes() + cache_b.approx_bytes()
        );
        drop(cache_b);
        assert_eq!(shared.used_bytes(), cache_a.approx_bytes());

        cache_a.remove_where(|_| true);
        assert_eq!(cache_a.approx_bytes(), 0);
        assert_eq!(shared.used_bytes(), 0);
    }

    #[test]
    fn neighbor_shedding_cursor_reaches_budget_without_overshoot() {
        let max_bytes = 16_384;
        let cache: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_capacity_and_bytes(256, max_bytes);
        assert_eq!(cache.shard_count(), 32);

        // Seed 1 small 512-byte entry in every shard (32 * 512 = 16_384 == exact budget).
        for shard in 0..32u64 {
            let key = shard + 1;
            let hash = (splitmix64(key) & !31) | shard;
            cache.insert_sized(key, hash, Arc::new(key), 512);
        }
        assert_eq!(cache.approx_bytes(), max_bytes);

        // Insert a 2_048-byte entry into shard 5: requires shedding shard 5 plus 3 neighbor shards.
        let large_key = 10_005u64;
        let large_hash = (splitmix64(large_key) & !31) | 5;
        cache.insert_sized(large_key, large_hash, Arc::new(large_key), 2_048);
        assert!(
            cache.approx_bytes() <= max_bytes,
            "multi-shard shed overshot budget: {} > {max_bytes}",
            cache.approx_bytes()
        );
        let cursor_after_first = cache.shed_cursor.load(Ordering::Relaxed);
        assert!(
            cursor_after_first >= 3,
            "shed_cursor should advance past visited shards, got {cursor_after_first}"
        );

        // Insert 2_048-byte entries across a sparse bed of 256-byte entries (8 neighbor shards).
        cache.remove_where(|_| true);
        for shard in 0..32u64 {
            for slot in 0..2u64 {
                let key = 20_000 + shard * 10 + slot;
                let hash = (splitmix64(key) & !31) | shard;
                cache.insert_sized(key, hash, Arc::new(key), 256);
            }
        }
        assert_eq!(cache.approx_bytes(), max_bytes);

        for i in 0..20u64 {
            let key = 30_000 + i;
            let shard = (i * 3) & 31;
            let hash = (splitmix64(key) & !31) | shard;
            cache.insert_sized(key, hash, Arc::new(key), 2_048);
            assert!(
                cache.approx_bytes() <= max_bytes,
                "insert {i} overshot budget: {} > {max_bytes}",
                cache.approx_bytes()
            );
        }
        assert!(cache.shed_cursor.load(Ordering::Relaxed) > cursor_after_first);
    }

    #[test]
    fn evict_retired_where_skips_empty_shards_and_preserves_live_ghosts() {
        let shared = Arc::new(SharedByteBudget::new(65_536));
        let cache: ShardedArcCache<u64, u64> =
            ShardedArcCache::with_shared_budget(128, 65_536, Arc::clone(&shared), 8_192);
        assert_eq!(cache.shard_count(), 16);

        // Populate only shard 0 so shards 1..16 have tags == 0.
        let retired_key = 10u64;
        let retired_hash = splitmix64(retired_key) & !15;
        let live_key = 20u64;
        let live_hash = splitmix64(live_key) & !15;
        cache.insert_sized(retired_key, retired_hash, Arc::new(100), 512);
        cache.insert_sized(live_key, live_hash, Arc::new(200), 768);
        assert_eq!(cache.entry_count(), 2);
        assert_eq!(cache.approx_bytes(), 1_280);
        assert_eq!(shared.used_bytes(), 1_280);

        // Record ghost entries in both occupied shard 0 and empty shard 1.
        let live_ghost_shard0 = splitmix64(500) & !15;
        let live_ghost_shard1 = (splitmix64(501) & !15) | 1;
        assert!(!cache.touch_ghost_admission(live_ghost_shard0));
        assert!(!cache.touch_ghost_admission(live_ghost_shard1));

        // Hold empty shard 1's mutex while running evict_retired_where to prove it skips empty
        // shards lock-free without ever attempting to lock shard 1.
        let empty_shard_guard = cache.write_shards[1].mu.lock();
        cache.evict_retired_where(|k| k == retired_key);
        drop(empty_shard_guard);

        assert!(cache.get(retired_key, retired_hash).is_none());
        assert_eq!(cache.get(live_key, live_hash).as_deref(), Some(&200));
        assert_eq!(cache.entry_count(), 1);
        assert_eq!(cache.approx_bytes(), 768);
        assert_eq!(shared.used_bytes(), 768);

        // Surviving ghost history in both shard 0 and shard 1 must stay intact.
        assert!(cache.touch_ghost_admission(live_ghost_shard0));
        assert!(cache.touch_ghost_admission(live_ghost_shard1));

        // Full remove_where still resets ghost history as expected.
        cache.remove_where(|_| true);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(shared.used_bytes(), 0);
        assert!(!cache.touch_ghost_admission(live_ghost_shard0));
        assert!(!cache.touch_ghost_admission(live_ghost_shard1));
    }
}
