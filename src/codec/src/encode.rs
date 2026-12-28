use std::cell::RefCell;

use crate::model::{Encoder, MAX_COPY, number_code};
use crate::table::{AFTER_COPY, BITS, DISTANCE, LENGTH, RARE, write_varint};

pub(crate) const LANES: usize = 8;
pub(crate) const CLASS_BITS: usize = 5;
pub(crate) const CLASS_BYTES: usize = (CLASS_BITS * (LANES - 1)).div_ceil(8);
pub(crate) const TILE_DEPTH: usize = 128;
pub(crate) const TILE_SYMS: usize = LANES * TILE_DEPTH;
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const SEARCH_STEPS: usize = 512;
const GOOD_MATCH: usize = 400;
const MIN_MATCH: usize = 3;
const MAX_DISTANCE: usize = (1 << 18) - 1;
const MAX_MATCHES_PER_POS: usize = 8;
const EVERY_LENGTH_UP_TO: u32 = 48;
const NOWHERE: u32 = u32::MAX;
const WAYS: usize = 2;
const SCRATCH_RETENTION_BLOCK: usize = 1 << 16;

thread_local! {
    static ENCODE_SCRATCH: RefCell<EncodeScratch> = RefCell::new(EncodeScratch::new());
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    held: u64,
    count: u32,
}

#[derive(Default)]
struct Plan {
    symbols: Vec<(usize, u32)>,
    extra: BitWriter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    length: u32,
    distance: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) phrase: u32,
    pub(crate) length: u32,
    pub(crate) distance: u32,
    pub(crate) class: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Way {
    cost: f32,
    class: usize,
    from: usize,
    slot: usize,
    phrase: u32,
    distance: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Ways([Way; WAYS]);

struct EncodeScratch {
    latest: Vec<u32>,
    latest_gen: Vec<u32>,
    gen_id: u32,
    previous: Vec<u32>,
    starts: Vec<u32>,
    items: Vec<Match>,
    reached: Vec<Ways>,
    path: Vec<Step>,
    plan: Plan,
    words: Vec<u16>,
}

impl BitWriter {
    fn clear(&mut self) {
        self.bytes.clear();
        self.held = 0;
        self.count = 0;
    }

    fn put(&mut self, value: u32, bits: u32) {
        self.held |= u64::from(value) << self.count;
        self.count += bits;
        while self.count >= 8 {
            self.bytes.push((self.held & 255) as u8);
            self.held >>= 8;
            self.count -= 8;
        }
    }
}

impl EncodeScratch {
    fn new() -> Self {
        Self {
            latest: vec![NOWHERE; HASH_SIZE],
            latest_gen: vec![0; HASH_SIZE],
            gen_id: 0,
            previous: Vec::new(),
            starts: Vec::new(),
            items: Vec::new(),
            reached: Vec::new(),
            path: Vec::new(),
            plan: Plan::default(),
            words: Vec::new(),
        }
    }

    fn next_generation(&mut self) -> u32 {
        self.gen_id = self.gen_id.wrapping_add(1);
        if self.gen_id == 0 {
            self.latest_gen.fill(0);
            self.gen_id = 1;
        }
        self.gen_id
    }

    fn trim_if_huge(&mut self) {
        if self.reached.capacity() > SCRATCH_RETENTION_BLOCK {
            self.previous.clear();
            self.previous.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.starts.clear();
            self.starts.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.items.clear();
            self.items.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.reached.clear();
            self.reached.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.path.clear();
            self.path.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.plan.symbols.clear();
            self.plan.symbols.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.plan.extra.bytes.clear();
            self.plan.extra.bytes.shrink_to(SCRATCH_RETENTION_BLOCK);
            self.words.clear();
            self.words.shrink_to(SCRATCH_RETENTION_BLOCK);
        }
    }
}

impl Encoder {
    pub(crate) fn encode(&self, block: &[u8]) -> Option<Vec<u8>> {
        ENCODE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = (|| {
                self.split_into(block, &mut scratch)?;
                self.plan_into(&mut scratch)?;
                self.write_from(&mut scratch, hidden_values(block))
            })();
            scratch.trim_if_huge();
            result
        })
    }

    pub(crate) fn encode_tiled(&self, block: &[u8]) -> Option<Vec<u8>> {
        ENCODE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = (|| {
                self.split_into(block, &mut scratch)?;
                self.plan_into(&mut scratch)?;
                self.write_tiled_from(&mut scratch, hidden_values(block))
            })();
            scratch.trim_if_huge();
            result
        })
    }

    fn plan_into(&self, scratch: &mut EncodeScratch) -> Option<()> {
        scratch.plan.symbols.clear();
        scratch.plan.extra.clear();
        for &step in &scratch.path {
            if self.code(step.class, step.phrase).is_some() {
                scratch.plan.symbols.push((step.class, step.phrase));
            } else {
                let home = self.homes[step.phrase as usize];
                let symbol = self.symbols[home as usize];
                self.code(step.class, self.escape())?;
                self.code(RARE, home)?;
                scratch.plan.symbols.push((step.class, self.escape()));
                scratch.plan.symbols.push((RARE, home));
                scratch
                    .plan
                    .extra
                    .put(step.phrase - symbol.first, symbol.extra_bits);
            }
            if step.phrase == self.copy() {
                self.plan_number(
                    &mut scratch.plan,
                    step.length,
                    LENGTH,
                    self.length_symbols(),
                )?;
                self.plan_number(
                    &mut scratch.plan,
                    step.distance,
                    DISTANCE,
                    self.distance_symbols(),
                )?;
            }
        }
        scratch.plan.extra.put(0, 7);
        Some(())
    }

    fn plan_number(&self, plan: &mut Plan, value: u32, class: usize, first: usize) -> Option<()> {
        let (code, bits) = number_code(value);
        let symbol = (first + code) as u32;
        self.code(class, symbol)?;
        plan.symbols.push((class, symbol));
        plan.extra.put(value & ((1 << bits) - 1), bits);
        Some(())
    }

    fn write_from(&self, scratch: &mut EncodeScratch, hidden: [u16; LANES]) -> Option<Vec<u8>> {
        let symbols = &scratch.plan.symbols;
        let each = symbols.len().div_ceil(LANES);
        let mut states = hidden.map(|value| 1 << 16 | u32::from(value));
        scratch.words.clear();
        for index in (0..each).rev() {
            for lane in (0..LANES).rev() {
                let Some(&(class, symbol)) = symbols.get(lane * each + index) else {
                    continue;
                };
                let code = self.code(class, symbol)?;
                let state = &mut states[lane];
                if u64::from(*state) >= u64::from(code.frequency) << (32 - BITS) {
                    scratch.words.push((*state & 0xffff) as u16);
                    *state >>= 16;
                }
                *state = ((*state / code.frequency) << BITS) + *state % code.frequency + code.start;
            }
        }
        let classes = (1..LANES).fold(0u64, |classes, lane| {
            let class = symbols.get(lane * each).map_or(0, |symbol| symbol.0);
            classes | (class as u64) << (CLASS_BITS * (lane - 1))
        });
        let mut out =
            Vec::with_capacity(scratch.words.len() * 2 + scratch.plan.extra.bytes.len() + 48);
        write_varint(&mut out, symbols.len());
        write_varint(&mut out, scratch.words.len());
        out.extend(&classes.to_le_bytes()[..CLASS_BYTES]);
        out.extend(
            scratch
                .words
                .iter()
                .rev()
                .flat_map(|word| word.to_le_bytes()),
        );
        out.extend(&scratch.plan.extra.bytes);
        out.extend(states.iter().flat_map(|state| state.to_le_bytes()));
        Some(out)
    }

    fn write_tiled_from(
        &self,
        scratch: &mut EncodeScratch,
        hidden: [u16; LANES],
    ) -> Option<Vec<u8>> {
        let symbols = &scratch.plan.symbols;
        let num_tiles = symbols.len().div_ceil(TILE_SYMS).max(1);
        let mut states = hidden.map(|value| 1 << 16 | u32::from(value));
        scratch.words.clear();
        for tile_idx in (0..num_tiles).rev() {
            let start = tile_idx * TILE_SYMS;
            let end = (start + TILE_SYMS).min(symbols.len());
            let tile = &symbols[start..end];
            let depth = tile.len().div_ceil(LANES);
            for index in (0..depth).rev() {
                for lane in (0..LANES).rev() {
                    let Some(&(class, symbol)) = tile.get(lane * depth + index) else {
                        continue;
                    };
                    let code = self.code(class, symbol)?;
                    let state = &mut states[lane];
                    if u64::from(*state) >= u64::from(code.frequency) << (32 - BITS) {
                        scratch.words.push((*state & 0xffff) as u16);
                        *state >>= 16;
                    }
                    *state =
                        ((*state / code.frequency) << BITS) + *state % code.frequency + code.start;
                }
            }
        }
        let mut out = Vec::with_capacity(
            scratch.words.len() * 2 + scratch.plan.extra.bytes.len() + num_tiles * CLASS_BYTES + 48,
        );
        write_varint(&mut out, symbols.len());
        write_varint(&mut out, scratch.words.len());
        for tile_idx in 0..num_tiles {
            let start = tile_idx * TILE_SYMS;
            let end = (start + TILE_SYMS).min(symbols.len());
            let tile = &symbols[start..end];
            let depth = tile.len().div_ceil(LANES);
            let classes = (1..LANES).fold(0u64, |classes, lane| {
                let class = tile.get(lane * depth).map_or(0, |symbol| symbol.0);
                classes | (class as u64) << (CLASS_BITS * (lane - 1))
            });
            out.extend(&classes.to_le_bytes()[..CLASS_BYTES]);
        }
        out.extend(
            scratch
                .words
                .iter()
                .rev()
                .flat_map(|word| word.to_le_bytes()),
        );
        out.extend(&scratch.plan.extra.bytes);
        out.extend(states.iter().flat_map(|state| state.to_le_bytes()));
        Some(out)
    }
}

impl Way {
    const NONE: Self = Self {
        cost: f32::MAX,
        class: 0,
        from: 0,
        slot: 0,
        phrase: 0,
        distance: 0,
    };

    const fn exists(&self) -> bool {
        self.cost < f32::MAX
    }
}

impl Ways {
    fn offer(&mut self, new: Way) {
        let [first, second] = &mut self.0;
        if new.cost >= second.cost && new.cost >= first.cost {
            return;
        }
        if first.exists() && first.class == new.class {
            if new.cost < first.cost {
                *first = new;
            }
        } else if new.cost < first.cost {
            *second = *first;
            *first = new;
        } else if new.cost < second.cost {
            *second = new;
        }
    }

    fn cheapest(&self, price: impl Fn(usize) -> f32) -> (f32, usize) {
        let mut best = (f32::MAX, 0);
        for (index, way) in self.0.iter().take_while(|way| way.exists()).enumerate() {
            let cost = way.cost + price(way.class);
            if cost < best.0 {
                best = (cost, index);
            }
        }
        best
    }
}

impl Encoder {
    fn split_into(&self, block: &[u8], scratch: &mut EncodeScratch) -> Option<()> {
        find_matches_into(block, scratch);
        scratch.reached.clear();
        scratch
            .reached
            .resize(block.len() + 1, Ways([Way::NONE; WAYS]));
        scratch.reached[0].0[0].cost = 0.0;
        for at in 0..block.len() {
            self.try_phrases(block, at, &mut scratch.reached);
            let start = scratch.starts[at] as usize;
            let end = scratch.starts[at + 1] as usize;
            self.try_copies(&scratch.items[start..end], at, &mut scratch.reached);
        }
        scratch.path.clear();
        let (mut at, mut slot) = (block.len(), 0);
        while at > 0 {
            let step = scratch.reached[at].0[slot];
            if !step.exists() || step.from >= at {
                return None;
            }
            scratch.path.push(Step {
                phrase: step.phrase,
                length: (at - step.from) as u32,
                distance: step.distance,
                class: scratch.reached[step.from].0[step.slot].class,
            });
            (at, slot) = (step.from, step.slot);
        }
        scratch.path.reverse();
        Some(())
    }

    fn try_phrases(&self, block: &[u8], at: usize, reached: &mut [Ways]) {
        let here = reached[at];
        let mut node = self.trie.root(block[at]);
        let end = block.len().min(at + self.longest);
        for next in at + 1..=end {
            let Some(current) = node else { break };
            if let Some(phrase) = current.phrase() {
                let (cost, slot) =
                    here.cheapest(|class| self.costs[class * self.phrases + phrase as usize]);
                reached[next].offer(Way {
                    cost,
                    class: usize::from(self.groups[phrase as usize]),
                    from: at,
                    slot,
                    phrase,
                    distance: 0,
                });
            }
            if next < end {
                node = self.trie.child(current, block[next]);
            }
        }
    }

    fn try_copies(&self, matches: &[Match], at: usize, reached: &mut [Ways]) {
        if matches.is_empty() {
            return;
        }
        let copy = self.copy();
        let (start, slot) =
            reached[at].cheapest(|class| self.costs[class * self.phrases + copy as usize]);
        for &Match { length, distance } in matches {
            let Some(&dist_cost) = self.distance_costs.get(number_code(distance).0) else {
                continue;
            };
            let base = start + dist_cost;
            let whole = (length > EVERY_LENGTH_UP_TO).then_some(length.min(MAX_COPY));
            let short = MIN_MATCH as u32..=length.min(EVERY_LENGTH_UP_TO);
            for length in short.chain(whole) {
                let Some(&len_cost) = self.length_costs.get(number_code(length).0) else {
                    continue;
                };
                reached[at + length as usize].offer(Way {
                    cost: base + len_cost,
                    class: AFTER_COPY,
                    from: at,
                    slot,
                    phrase: copy,
                    distance,
                });
            }
        }
    }
}

fn hidden_values(block: &[u8]) -> [u16; LANES] {
    let checksum = crc32c::crc32c(block);
    let size = block.len();
    let mut hidden = [0; LANES];
    hidden[0] = (checksum & 0xffff) as u16;
    hidden[1] = (checksum >> 16) as u16;
    hidden[2] = (size & 0xffff) as u16;
    hidden[3] = (size >> 16) as u16;
    hidden
}

fn find_matches_into(block: &[u8], scratch: &mut EncodeScratch) {
    let gen_id = scratch.next_generation();
    scratch.previous.clear();
    scratch.previous.resize(block.len(), NOWHERE);
    scratch.starts.clear();
    scratch.starts.reserve(block.len() + 1);
    scratch.items.clear();
    scratch.starts.push(0);
    let limit = block.len().saturating_sub(MIN_MATCH - 1);
    for at in 0..block.len() {
        if at < limit {
            let bucket = hash(&block[at..]);
            let candidate = if scratch.latest_gen[bucket] == gen_id {
                scratch.latest[bucket]
            } else {
                scratch.latest_gen[bucket] = gen_id;
                NOWHERE
            };
            scratch.latest[bucket] = at as u32;
            scratch.previous[at] = candidate;
            let running = at.checked_sub(1).and_then(|before| {
                let start = scratch.starts[before] as usize;
                let end = scratch.starts[before + 1] as usize;
                (end > start).then(|| scratch.items[end - 1])
            });
            if let Some(Match { length, distance }) = running
                && length as usize > GOOD_MATCH
                && (distance as usize) <= MAX_DISTANCE
            {
                scratch.items.push(Match {
                    length: length - 1,
                    distance,
                });
            } else {
                search(block, at, candidate, &scratch.previous, &mut scratch.items);
            }
        }
        let item_idx = u32::try_from(scratch.items.len()).unwrap_or(u32::MAX);
        scratch.starts.push(item_idx);
    }
}

fn search(block: &[u8], at: usize, mut candidate: u32, previous: &[u32], matches: &mut Vec<Match>) {
    let mut best = MIN_MATCH - 1;
    let start_len = matches.len();
    for _ in 0..SEARCH_STEPS {
        if candidate == NOWHERE || best >= GOOD_MATCH {
            break;
        }
        let from = candidate as usize;
        let distance = at - from;
        if distance > MAX_DISTANCE {
            break;
        }
        let promising = at + best < block.len()
            && block[from + best] == block[at + best]
            && block[from] == block[at];
        if promising {
            let length = common_prefix_len(&block[at..], &block[from..]);
            if length > best {
                let entry = Match {
                    length: length as u32,
                    distance: distance as u32,
                };
                if matches.len() - start_len < MAX_MATCHES_PER_POS {
                    matches.push(entry);
                } else if let Some(last) = matches.last_mut() {
                    *last = entry;
                }
                best = length;
            }
        }
        candidate = previous[from];
    }
}

#[inline(always)]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let mut i = 0;
    while i + 8 <= limit {
        let wa = u64::from_ne_bytes([
            a[i],
            a[i + 1],
            a[i + 2],
            a[i + 3],
            a[i + 4],
            a[i + 5],
            a[i + 6],
            a[i + 7],
        ]);
        let wb = u64::from_ne_bytes([
            b[i],
            b[i + 1],
            b[i + 2],
            b[i + 3],
            b[i + 4],
            b[i + 5],
            b[i + 6],
            b[i + 7],
        ]);
        let diff = wa ^ wb;
        if diff != 0 {
            #[cfg(target_endian = "little")]
            return i + (diff.trailing_zeros() / 8) as usize;
            #[cfg(target_endian = "big")]
            return i + (diff.leading_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < limit && a[i] == b[i] {
        i += 1;
    }
    i
}

fn hash(bytes: &[u8]) -> usize {
    let key = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
    (key.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_cheapest_ways_of_different_classes_are_kept() {
        let mut ways = Ways([Way::NONE; WAYS]);
        ways.offer(Way {
            cost: 5.0,
            class: 1,
            from: 0,
            slot: 0,
            phrase: 1,
            distance: 0,
        });
        ways.offer(Way {
            cost: 4.0,
            class: 1,
            from: 0,
            slot: 0,
            phrase: 2,
            distance: 0,
        });
        ways.offer(Way {
            cost: 6.0,
            class: 2,
            from: 0,
            slot: 0,
            phrase: 3,
            distance: 0,
        });
        assert_eq!(ways.0[0].phrase, 2);
        assert_eq!(ways.0[1].phrase, 3);
    }
}
