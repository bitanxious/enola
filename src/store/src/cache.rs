use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use arc_swap::{ArcSwap, Guard};
use parking_lot::Mutex;

const WAYS: usize = 8;
const GHOST_LEN: usize = 8;

struct WayTable<K, V> {
    hashes: [u64; WAYS],
    valid: u8,
    referenced: [AtomicU8; WAYS],
    entries: [Option<(K, Arc<V>)>; WAYS],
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
}

#[repr(align(128))]
struct Shard<K, V> {
    table: ArcSwap<WayTable<K, V>>,
    write_mu: Mutex<ShardWriteState>,
}

pub(crate) struct ShardedArcCache<K, V> {
    enabled: bool,
    shard_mask: u64,
    shards: Box<[Shard<K, V>]>,
}

pub(crate) struct BorrowedHit<K, V> {
    guard: Guard<Arc<WayTable<K, V>>>,
    slot: usize,
}

impl<K: Clone, V> Clone for WayTable<K, V> {
    fn clone(&self) -> Self {
        Self {
            hashes: self.hashes,
            valid: self.valid,
            referenced: std::array::from_fn(|i| {
                AtomicU8::new(self.referenced[i].load(Ordering::Relaxed))
            }),
            entries: std::array::from_fn(|i| self.entries[i].clone()),
        }
    }
}

impl<K, V> Default for WayTable<K, V> {
    fn default() -> Self {
        Self {
            hashes: [0; WAYS],
            valid: 0,
            referenced: std::array::from_fn(|_| AtomicU8::new(0)),
            entries: std::array::from_fn(|_| None),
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

impl<K, V> Default for Shard<K, V> {
    fn default() -> Self {
        Self {
            table: ArcSwap::from_pointee(WayTable::default()),
            write_mu: Mutex::new(ShardWriteState::default()),
        }
    }
}

impl<K, V> BorrowedHit<K, V> {
    #[inline]
    pub fn get(&self) -> Option<&V> {
        self.guard.entries[self.slot]
            .as_ref()
            .map(|(_, val)| val.as_ref())
    }
}

impl<K, V> ShardedArcCache<K, V>
where
    K: Copy + Eq,
{
    pub fn with_capacity(max_entries: usize) -> Self {
        if max_entries == 0 {
            return Self {
                enabled: false,
                shard_mask: 0,
                shards: Box::default(),
            };
        }
        let num_shards = max_entries.div_ceil(WAYS).next_power_of_two().max(1);
        let mut shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            shards.push(Shard::default());
        }
        Self {
            enabled: true,
            shard_mask: (num_shards as u64) - 1,
            shards: shards.into_boxed_slice(),
        }
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.shards.len() * WAYS
    }

    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    fn shard_index(&self, hash: u64) -> usize {
        usize::try_from(hash & self.shard_mask).unwrap_or(0)
    }

    #[inline]
    pub fn get_borrowed(&self, key: K, hash: u64) -> Option<BorrowedHit<K, V>> {
        if !self.enabled {
            return None;
        }
        let shard = &self.shards[self.shard_index(hash)];
        let guard = shard.table.load();
        let valid = guard.valid;
        if valid == 0 {
            return None;
        }
        for slot in 0..WAYS {
            if (valid & (1u8 << slot)) != 0
                && guard.hashes[slot] == hash
                && let Some((k, _)) = &guard.entries[slot]
                && *k == key
            {
                if guard.referenced[slot].load(Ordering::Relaxed) == 0 {
                    guard.referenced[slot].store(1, Ordering::Relaxed);
                }
                return Some(BorrowedHit { guard, slot });
            }
        }
        None
    }

    #[inline]
    pub fn get(&self, key: K, hash: u64) -> Option<Arc<V>> {
        if !self.enabled {
            return None;
        }
        let shard = &self.shards[self.shard_index(hash)];
        let guard = shard.table.load();
        let valid = guard.valid;
        if valid == 0 {
            return None;
        }
        for slot in 0..WAYS {
            if (valid & (1u8 << slot)) != 0
                && guard.hashes[slot] == hash
                && let Some((k, v)) = &guard.entries[slot]
                && *k == key
            {
                if guard.referenced[slot].load(Ordering::Relaxed) == 0 {
                    guard.referenced[slot].store(1, Ordering::Relaxed);
                }
                return Some(Arc::clone(v));
            }
        }
        None
    }

    #[inline]
    pub(crate) fn touch_ghost_admission(&self, hash: u64) -> bool {
        if !self.enabled {
            return false;
        }
        let shard = &self.shards[self.shard_index(hash)];
        let mut state = shard.write_mu.lock();
        if state.ghost.contains(hash) {
            return true;
        }
        state.ghost.record(hash);
        false
    }

    pub fn insert(&self, key: K, hash: u64, value: Arc<V>) {
        if !self.enabled {
            return;
        }
        let shard = &self.shards[self.shard_index(hash)];
        let mut state = shard.write_mu.lock();
        let current = shard.table.load();
        for slot in 0..WAYS {
            if (current.valid & (1u8 << slot)) != 0
                && current.hashes[slot] == hash
                && current.entries[slot]
                    .as_ref()
                    .is_some_and(|(k, _)| *k == key)
            {
                let mut next = (**current).clone();
                next.entries[slot] = Some((key, value));
                next.referenced[slot] = AtomicU8::new(1);
                shard.table.store(Arc::new(next));
                return;
            }
        }
        if current.valid != u8::MAX {
            let free = (!current.valid).trailing_zeros() as usize;
            let mut next = (**current).clone();
            next.hashes[free] = hash;
            next.valid |= 1u8 << free;
            next.referenced[free] = AtomicU8::new(0);
            next.entries[free] = Some((key, value));
            shard.table.store(Arc::new(next));
            return;
        }
        let in_ghost = state.ghost.take(hash);
        let mut cold_victim = None;
        for step in 0..WAYS {
            let slot = (usize::from(state.hand) + step) & 7;
            if current.referenced[slot].load(Ordering::Relaxed) == 0 {
                cold_victim = Some(slot);
                break;
            }
        }
        let (victim, initial_ref) = if let Some(slot) = cold_victim {
            state.hand = u8::try_from((slot + 1) & 7).unwrap_or(0);
            (slot, u8::from(in_ghost))
        } else if !in_ghost {
            state.ghost.record(hash);
            let hand = usize::from(state.hand);
            current.referenced[hand].store(0, Ordering::Relaxed);
            state.hand = (state.hand + 1) & 7;
            return;
        } else {
            let mut chosen = usize::from(state.hand);
            for _ in 0..=WAYS {
                let slot = usize::from(state.hand);
                state.hand = (state.hand + 1) & 7;
                if current.referenced[slot].load(Ordering::Relaxed) == 0 {
                    chosen = slot;
                    break;
                }
                current.referenced[slot].store(0, Ordering::Relaxed);
            }
            (chosen, 1u8)
        };
        let mut next = (**current).clone();
        let evicted_hash = next.hashes[victim];
        state.ghost.record(evicted_hash);
        next.hashes[victim] = hash;
        next.valid |= 1u8 << victim;
        next.referenced[victim] = AtomicU8::new(initial_ref);
        next.entries[victim] = Some((key, value));
        shard.table.store(Arc::new(next));
    }

    pub fn remove(&self, key: K, hash: u64) {
        if !self.enabled {
            return;
        }
        let shard = &self.shards[self.shard_index(hash)];
        let mut state = shard.write_mu.lock();
        let _ = state.ghost.take(hash);
        let current = shard.table.load();
        let mut hit = None;
        for slot in 0..WAYS {
            if (current.valid & (1u8 << slot)) != 0
                && current.hashes[slot] == hash
                && current.entries[slot]
                    .as_ref()
                    .is_some_and(|(k, _)| *k == key)
            {
                hit = Some(slot);
                break;
            }
        }
        if let Some(slot) = hit {
            let mut next = (**current).clone();
            next.valid &= !(1u8 << slot);
            next.hashes[slot] = 0;
            next.referenced[slot] = AtomicU8::new(0);
            next.entries[slot] = None;
            shard.table.store(Arc::new(next));
        }
    }

    pub fn remove_where(&self, mut pred: impl FnMut(K) -> bool) {
        if !self.enabled {
            return;
        }
        for shard in &self.shards {
            let mut state = shard.write_mu.lock();
            state.ghost = GhostRing::default();
            let cur = shard.table.load();
            if cur.valid == 0 {
                continue;
            }
            let any = (0..WAYS).any(|slot| {
                (cur.valid & (1u8 << slot)) != 0
                    && cur.entries[slot].as_ref().is_some_and(|(k, _)| pred(*k))
            });
            if !any {
                continue;
            }
            let mut next = (**cur).clone();
            let mut changed = false;
            for slot in 0..WAYS {
                if (next.valid & (1u8 << slot)) != 0
                    && next.entries[slot].as_ref().is_some_and(|(k, _)| pred(*k))
                {
                    next.valid &= !(1u8 << slot);
                    next.hashes[slot] = 0;
                    next.referenced[slot] = AtomicU8::new(0);
                    next.entries[slot] = None;
                    changed = true;
                }
            }
            if changed {
                shard.table.store(Arc::new(next));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::splitmix64;

    #[test]
    fn capacity_enforcement_and_disabled_mode() {
        let disabled: ShardedArcCache<u64, u64> = ShardedArcCache::with_capacity(0);
        assert_eq!(disabled.shard_count(), 0);
        assert_eq!(disabled.capacity(), 0);
        disabled.insert(1, splitmix64(1), Arc::new(10));
        assert!(disabled.get(1, splitmix64(1)).is_none());
        assert!(disabled.get_borrowed(1, splitmix64(1)).is_none());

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
}
