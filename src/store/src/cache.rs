use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use parking_lot::Mutex;

const WAYS: usize = 8;

struct WayTable<K, V> {
    hashes: [u64; WAYS],
    valid: u8,
    hand: u8,
    entries: [Option<(K, Arc<V>)>; WAYS],
}

impl<K: Clone, V> Clone for WayTable<K, V> {
    fn clone(&self) -> Self {
        Self {
            hashes: self.hashes,
            valid: self.valid,
            hand: self.hand,
            entries: std::array::from_fn(|i| self.entries[i].clone()),
        }
    }
}

impl<K, V> Default for WayTable<K, V> {
    fn default() -> Self {
        Self {
            hashes: [0; WAYS],
            valid: 0,
            hand: 0,
            entries: std::array::from_fn(|_| None),
        }
    }
}

#[repr(align(128))]
struct Shard<K, V> {
    table: ArcSwap<WayTable<K, V>>,
    write_mu: Mutex<()>,
}

impl<K, V> Default for Shard<K, V> {
    fn default() -> Self {
        Self {
            table: ArcSwap::from_pointee(WayTable::default()),
            write_mu: Mutex::new(()),
        }
    }
}

pub(crate) struct ShardedArcCache<K, V, const SHARDS: usize> {
    enabled: bool,
    shards: Box<[Shard<K, V>]>,
}

pub(crate) struct BorrowedHit<K, V> {
    guard: Guard<Arc<WayTable<K, V>>>,
    slot: usize,
}

impl<K, V> BorrowedHit<K, V> {
    #[inline]
    pub fn get(&self) -> Option<&V> {
        self.guard.entries[self.slot]
            .as_ref()
            .map(|(_, val)| val.as_ref())
    }
}

impl<K, V, const SHARDS: usize> ShardedArcCache<K, V, SHARDS>
where
    K: Copy + Eq,
{
    pub fn new(enabled: bool) -> Self {
        let mut shards = Vec::with_capacity(SHARDS);
        for _ in 0..SHARDS {
            shards.push(Shard::default());
        }
        Self {
            enabled,
            shards: shards.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_index(hash: u64) -> usize {
        usize::try_from(hash & (SHARDS as u64 - 1)).unwrap_or(0)
    }

    #[inline]
    pub fn get_borrowed(&self, key: K, hash: u64) -> Option<BorrowedHit<K, V>> {
        if !self.enabled {
            return None;
        }
        let shard = &self.shards[Self::shard_index(hash)];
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
        let shard = &self.shards[Self::shard_index(hash)];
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
                return Some(Arc::clone(v));
            }
        }
        None
    }

    pub fn insert(&self, key: K, hash: u64, value: Arc<V>) {
        if !self.enabled {
            return;
        }
        let shard = &self.shards[Self::shard_index(hash)];
        let _mu = shard.write_mu.lock();
        let mut next = (**shard.table.load()).clone();
        for slot in 0..WAYS {
            if (next.valid & (1u8 << slot)) != 0
                && next.hashes[slot] == hash
                && next.entries[slot].as_ref().is_some_and(|(k, _)| *k == key)
            {
                next.entries[slot] = Some((key, value));
                shard.table.store(Arc::new(next));
                return;
            }
        }
        let victim = if next.valid == u8::MAX {
            let slot = usize::from(next.hand);
            next.hand = (next.hand + 1) & 7;
            slot
        } else {
            (!next.valid).trailing_zeros() as usize
        };
        next.hashes[victim] = hash;
        next.valid |= 1u8 << victim;
        next.entries[victim] = Some((key, value));
        shard.table.store(Arc::new(next));
    }

    pub fn remove(&self, key: K, hash: u64) {
        if !self.enabled {
            return;
        }
        let shard = &self.shards[Self::shard_index(hash)];
        let _mu = shard.write_mu.lock();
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
            next.entries[slot] = None;
            shard.table.store(Arc::new(next));
        }
    }

    pub fn remove_where(&self, mut pred: impl FnMut(K) -> bool) {
        if !self.enabled {
            return;
        }
        for shard in &self.shards {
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
            let _mu = shard.write_mu.lock();
            let mut next = (**shard.table.load()).clone();
            let mut changed = false;
            for slot in 0..WAYS {
                if (next.valid & (1u8 << slot)) != 0
                    && next.entries[slot].as_ref().is_some_and(|(k, _)| pred(*k))
                {
                    next.valid &= !(1u8 << slot);
                    next.hashes[slot] = 0;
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
