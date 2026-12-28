use crate::model::{Encoder, MAX_COPY, number_code};
use crate::table::{AFTER_COPY, BITS, DISTANCE, LENGTH, RARE, write_varint};

pub(crate) const LANES: usize = 8;
pub(crate) const CLASS_BITS: usize = 5;
pub(crate) const CLASS_BYTES: usize = (CLASS_BITS * (LANES - 1)).div_ceil(8);
const HASH_BITS: u32 = 15;
const SEARCH_STEPS: usize = 512;
const GOOD_MATCH: usize = 400;
const MIN_MATCH: usize = 3;
const EVERY_LENGTH_UP_TO: u32 = 48;
const NOWHERE: u32 = u32::MAX;
const WAYS: usize = 2;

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

impl BitWriter {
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

impl Encoder {
    pub(crate) fn encode(&self, block: &[u8]) -> Option<Vec<u8>> {
        let plan = self.plan(&self.split(block)?)?;
        self.write(&plan, hidden_values(block))
    }

    fn plan(&self, path: &[Step]) -> Option<Plan> {
        let mut plan = Plan::default();
        for step in path {
            if self.code(step.class, step.phrase).is_some() {
                plan.symbols.push((step.class, step.phrase));
            } else {
                let home = self.homes[step.phrase as usize];
                let symbol = self.symbols[home as usize];
                self.code(step.class, self.escape())?;
                self.code(RARE, home)?;
                plan.symbols.push((step.class, self.escape()));
                plan.symbols.push((RARE, home));
                plan.extra
                    .put(step.phrase - symbol.first, symbol.extra_bits);
            }
            if step.phrase == self.copy() {
                self.plan_number(&mut plan, step.length, LENGTH, self.length_symbols())?;
                self.plan_number(&mut plan, step.distance, DISTANCE, self.distance_symbols())?;
            }
        }
        plan.extra.put(0, 7);
        Some(plan)
    }

    fn plan_number(&self, plan: &mut Plan, value: u32, class: usize, first: usize) -> Option<()> {
        let (code, bits) = number_code(value);
        let symbol = (first + code) as u32;
        self.code(class, symbol)?;
        plan.symbols.push((class, symbol));
        plan.extra.put(value & ((1 << bits) - 1), bits);
        Some(())
    }

    fn write(&self, plan: &Plan, hidden: [u16; LANES]) -> Option<Vec<u8>> {
        let each = plan.symbols.len().div_ceil(LANES);
        let mut states = hidden.map(|value| 1 << 16 | u32::from(value));
        let mut words: Vec<u16> = Vec::with_capacity(plan.symbols.len());
        for index in (0..each).rev() {
            for lane in (0..LANES).rev() {
                let Some(&(class, symbol)) = plan.symbols.get(lane * each + index) else {
                    continue;
                };
                let code = self.code(class, symbol)?;
                let state = &mut states[lane];
                if u64::from(*state) >= u64::from(code.frequency) << (32 - BITS) {
                    words.push((*state & 0xffff) as u16);
                    *state >>= 16;
                }
                *state = ((*state / code.frequency) << BITS) + *state % code.frequency + code.start;
            }
        }
        let classes = (1..LANES).fold(0u64, |classes, lane| {
            let class = plan.symbols.get(lane * each).map_or(0, |symbol| symbol.0);
            classes | (class as u64) << (CLASS_BITS * (lane - 1))
        });
        let mut out = Vec::with_capacity(words.len() * 2 + plan.extra.bytes.len() + 48);
        write_varint(&mut out, plan.symbols.len());
        write_varint(&mut out, words.len());
        out.extend(&classes.to_le_bytes()[..CLASS_BYTES]);
        out.extend(words.iter().rev().flat_map(|word| word.to_le_bytes()));
        out.extend(&plan.extra.bytes);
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
    pub(crate) fn split(&self, block: &[u8]) -> Option<Vec<Step>> {
        let matches = find_matches(block);
        let mut reached = vec![Ways([Way::NONE; WAYS]); block.len() + 1];
        reached[0].0[0].cost = 0.0;
        for at in 0..block.len() {
            self.try_phrases(block, at, &mut reached);
            self.try_copies(matches.at(at), at, &mut reached);
        }
        let mut path = Vec::new();
        let (mut at, mut slot) = (block.len(), 0);
        while at > 0 {
            let step = reached[at].0[slot];
            if !step.exists() || step.from >= at {
                return None;
            }
            path.push(Step {
                phrase: step.phrase,
                length: (at - step.from) as u32,
                distance: step.distance,
                class: reached[step.from].0[step.slot].class,
            });
            (at, slot) = (step.from, step.slot);
        }
        path.reverse();
        Some(path)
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
            let base = start + self.distance_costs[number_code(distance).0];
            let whole = (length > EVERY_LENGTH_UP_TO).then_some(length.min(MAX_COPY));
            let short = MIN_MATCH as u32..=length.min(EVERY_LENGTH_UP_TO);
            for length in short.chain(whole) {
                reached[at + length as usize].offer(Way {
                    cost: base + self.length_costs[number_code(length).0],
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

struct Matches {
    starts: Vec<u32>,
    items: Vec<Match>,
}

impl Matches {
    fn at(&self, index: usize) -> &[Match] {
        let start = self.starts[index] as usize;
        let end = self.starts[index + 1] as usize;
        &self.items[start..end]
    }
}

fn find_matches(block: &[u8]) -> Matches {
    let mut latest = vec![NOWHERE; 1 << HASH_BITS];
    let mut previous = vec![NOWHERE; block.len()];
    let mut starts = Vec::with_capacity(block.len() + 1);
    let mut items = Vec::with_capacity(block.len());
    starts.push(0);
    let limit = block.len().saturating_sub(MIN_MATCH - 1);
    for at in 0..block.len() {
        if at < limit {
            let slot = &mut latest[hash(&block[at..])];
            let candidate = std::mem::replace(slot, at as u32);
            previous[at] = candidate;
            let running = at.checked_sub(1).and_then(|before| {
                let start = starts[before] as usize;
                let end = starts[before + 1] as usize;
                (end > start).then(|| items[end - 1])
            });
            if let Some(Match { length, distance }) = running
                && length as usize > GOOD_MATCH
            {
                items.push(Match {
                    length: length - 1,
                    distance,
                });
            } else {
                search(block, at, candidate, &previous, &mut items);
            }
        }
        starts.push(items.len() as u32);
    }
    Matches { starts, items }
}

fn search(block: &[u8], at: usize, mut candidate: u32, previous: &[u32], matches: &mut Vec<Match>) {
    let mut best = MIN_MATCH - 1;
    for _ in 0..SEARCH_STEPS {
        if candidate == NOWHERE || best >= GOOD_MATCH {
            break;
        }
        let from = candidate as usize;
        let promising = at + best < block.len()
            && block[from + best] == block[at + best]
            && block[from] == block[at];
        if promising {
            let length = block[at..]
                .iter()
                .zip(&block[from..])
                .take_while(|(a, b)| a == b)
                .count();
            if length > best {
                matches.push(Match {
                    length: length as u32,
                    distance: (at - from) as u32,
                });
                best = length;
            }
        }
        candidate = previous[from];
    }
}

fn hash(bytes: &[u8]) -> usize {
    let key = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
    (key.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(cost: f32, class: usize) -> Way {
        Way {
            cost,
            class,
            ..Way::NONE
        }
    }

    #[test]
    fn the_two_cheapest_ways_of_different_classes_are_kept() {
        let mut ways = Ways([Way::NONE; WAYS]);
        for (cost, class) in [(5.0, 1), (4.0, 2), (3.0, 1), (9.0, 3), (2.5, 2), (2.6, 2)] {
            ways.offer(way(cost, class));
        }
        assert_eq!(ways.0, [way(2.5, 2), way(3.0, 1)]);
        assert_eq!(ways.cheapest(|class| [0.0, 1.0, 2.0][class]), (4.0, 1));
    }
}
