use std::cell::RefCell;

use crate::model::{
    Code, Encoder, MAX_COPY, PRUNED_COPY_LENGTHS, UNUSABLE_COST_Q10, UNUSABLE_Q10, number_code,
};
use crate::table::{AFTER_COPY, BITS, DISTANCE, GROUPS, LENGTH, RARE, write_varint};

pub(crate) const LANES: usize = 8;
pub(crate) const CLASS_BITS: usize = 5;
pub(crate) const CLASS_BYTES: usize = (CLASS_BITS * (LANES - 1)).div_ceil(8);
pub(crate) const TILE_DEPTH: usize = 128;
pub(crate) const TILE_SYMS: usize = LANES * TILE_DEPTH;
const MAX_BLOCK_BYTES: usize = 1 << 24;
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const SEARCH_STEPS: usize = 24;
const GOOD_MATCH: usize = 128;
const MIN_MATCH: usize = 3;
const MAX_DISTANCE: usize = (1 << 18) - 1;
const MAX_MATCHES_PER_POS: usize = 8;
const NOWHERE: u32 = u32::MAX;
const WAYS: usize = 2;
const FROM_MASK: u32 = (1 << 25) - 1;
const SLOT_SHIFT: u32 = 25;
const CLASS_SHIFT: u32 = 26;
const PLAN_CLASS_SHIFT: u32 = 27;
const PLAN_SYMBOL_MASK: u32 = (1 << PLAN_CLASS_SHIFT) - 1;
const FAST_HASH_BITS: u32 = 12;
const FAST_SETS: usize = 1 << FAST_HASH_BITS;
const FAST_WAYS: usize = 4;
const FAST_MIN_MATCH: usize = 4;
const FAST_LAZY_THRESHOLD: usize = 16;
const FAST_INIT_COST_Q10: u64 = 24 * 1024;
const FAST_INIT_BYTES: u64 = 8;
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
    symbols: Vec<u32>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Way {
    cost: u32,
    from_and_slot: u32,
    phrase: u32,
    distance: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ways([Way; WAYS]);

struct EncodeScratch {
    latest: Vec<u32>,
    latest_gen: Vec<u32>,
    gen_id: u32,
    fast_table: Vec<[u32; FAST_WAYS]>,
    fast_gen: Vec<u32>,
    fast_gen_id: u32,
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
            fast_table: vec![[NOWHERE; FAST_WAYS]; FAST_SETS],
            fast_gen: vec![0; FAST_SETS],
            fast_gen_id: 0,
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

    fn next_fast_generation(&mut self) -> u32 {
        self.fast_gen_id = self.fast_gen_id.wrapping_add(1);
        if self.fast_gen_id == 0 {
            self.fast_gen.fill(0);
            self.fast_gen_id = 1;
        }
        self.fast_gen_id
    }

    #[inline(always)]
    fn insert_fast_pos(&mut self, block: &[u8], at: usize, gen_id: u32) {
        if at + FAST_MIN_MATCH > block.len() {
            return;
        }
        let set = hash4(&block[at..]);
        let pos = at as u32;
        if self.fast_gen[set] == gen_id {
            let row = &mut self.fast_table[set];
            row[3] = row[2];
            row[2] = row[1];
            row[1] = row[0];
            row[0] = pos;
        } else {
            self.fast_gen[set] = gen_id;
            self.fast_table[set] = [pos, NOWHERE, NOWHERE, NOWHERE];
        }
    }

    fn trim_if_huge(&mut self) {
        if self.reached.capacity() > SCRATCH_RETENTION_BLOCK
            || self.path.capacity() > SCRATCH_RETENTION_BLOCK
            || self.words.capacity() > SCRATCH_RETENTION_BLOCK
        {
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

impl Way {
    const NONE: Self = Self {
        cost: u32::MAX,
        from_and_slot: 0,
        phrase: 0,
        distance: 0,
    };

    #[inline(always)]
    const fn new(
        cost: u32,
        class: usize,
        from: usize,
        slot: usize,
        phrase: u32,
        distance: u32,
    ) -> Self {
        let from_and_slot = (from as u32 & FROM_MASK)
            | ((slot as u32 & 1) << SLOT_SHIFT)
            | ((class as u32 & 31) << CLASS_SHIFT);
        Self {
            cost,
            from_and_slot,
            phrase,
            distance,
        }
    }

    #[inline(always)]
    const fn exists(&self) -> bool {
        self.cost < u32::MAX
    }

    #[inline(always)]
    const fn from(&self) -> usize {
        (self.from_and_slot & FROM_MASK) as usize
    }

    #[inline(always)]
    const fn slot(&self) -> usize {
        ((self.from_and_slot >> SLOT_SHIFT) & 1) as usize
    }

    #[inline(always)]
    const fn class(&self) -> usize {
        ((self.from_and_slot >> CLASS_SHIFT) & 31) as usize
    }
}

impl Ways {
    #[inline(always)]
    fn offer(&mut self, new: Way) {
        let [first, second] = &mut self.0;
        if new.cost >= second.cost && new.cost >= first.cost {
            return;
        }
        if first.exists() && first.class() == new.class() {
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

    #[inline(always)]
    fn cheapest(&self, row: &[u16; GROUPS]) -> (u32, usize) {
        let mut best = (u32::MAX, 0);
        for (index, way) in self.0.iter().take_while(|way| way.exists()).enumerate() {
            let edge = row[way.class()];
            if edge == UNUSABLE_Q10 {
                continue;
            }
            let cost = way.cost.saturating_add(u32::from(edge));
            if cost < best.0 {
                best = (cost, index);
            }
        }
        best
    }
}

impl Encoder {
    pub(crate) fn encode(&self, block: &[u8]) -> Option<Vec<u8>> {
        self.run_with_scratch(block, false, false)
    }

    pub(crate) fn encode_fast(&self, block: &[u8]) -> Option<Vec<u8>> {
        self.run_with_scratch(block, false, true)
    }

    pub(crate) fn encode_tiled(&self, block: &[u8]) -> Option<Vec<u8>> {
        self.run_with_scratch(block, true, false)
    }

    pub(crate) fn encode_tiled_fast(&self, block: &[u8]) -> Option<Vec<u8>> {
        self.run_with_scratch(block, true, true)
    }

    pub(crate) fn split_into_steps(&self, block: &[u8], out: &mut Vec<Step>) -> Option<()> {
        ENCODE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = self.split_into(block, &mut scratch).map(|()| {
                out.clear();
                out.extend_from_slice(&scratch.path);
            });
            scratch.trim_if_huge();
            result
        })
    }

    fn run_with_scratch(&self, block: &[u8], tiled: bool, fast: bool) -> Option<Vec<u8>> {
        ENCODE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = (|| {
                if fast {
                    self.split_fast_into(block, &mut scratch)?;
                } else {
                    self.split_into(block, &mut scratch)?;
                }
                self.plan_into(&mut scratch)?;
                if tiled {
                    self.write_tiled_from(&mut scratch, hidden_values(block))
                } else {
                    self.write_from(&mut scratch, hidden_values(block))
                }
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
                scratch
                    .plan
                    .symbols
                    .push(pack_plan_symbol(step.class, step.phrase));
            } else {
                let home = self.homes[step.phrase as usize];
                let symbol = self.symbols[home as usize];
                self.code(step.class, self.escape())?;
                self.code(RARE, home)?;
                scratch
                    .plan
                    .symbols
                    .push(pack_plan_symbol(step.class, self.escape()));
                scratch.plan.symbols.push(pack_plan_symbol(RARE, home));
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
        plan.symbols.push(pack_plan_symbol(class, symbol));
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
                let Some(&packed) = symbols.get(lane * each + index) else {
                    continue;
                };
                let (class, symbol) = unpack_plan_symbol(packed);
                let code = self.code(class, symbol)?;
                rans_step(&mut states[lane], code, &mut scratch.words);
            }
        }
        let classes = (1..LANES).fold(0u64, |classes, lane| {
            let class = symbols
                .get(lane * each)
                .map_or(0, |&packed| unpack_plan_symbol(packed).0);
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
                    let Some(&packed) = tile.get(lane * depth + index) else {
                        continue;
                    };
                    let (class, symbol) = unpack_plan_symbol(packed);
                    let code = self.code(class, symbol)?;
                    rans_step(&mut states[lane], code, &mut scratch.words);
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
                let class = tile
                    .get(lane * depth)
                    .map_or(0, |&packed| unpack_plan_symbol(packed).0);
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

    fn split_into(&self, block: &[u8], scratch: &mut EncodeScratch) -> Option<()> {
        if block.len() > MAX_BLOCK_BYTES {
            return None;
        }
        find_matches_into(block, scratch);
        scratch.reached.clear();
        scratch
            .reached
            .resize(block.len() + 1, Ways([Way::NONE; WAYS]));
        scratch.reached[0].0[0].cost = 0;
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
            let from = step.from();
            if !step.exists() || from >= at {
                return None;
            }
            scratch.path.push(Step {
                phrase: step.phrase,
                length: (at - from) as u32,
                distance: step.distance,
                class: scratch.reached[from].0[step.slot()].class(),
            });
            (at, slot) = (from, step.slot());
        }
        scratch.path.reverse();
        Some(())
    }

    fn split_fast_into(&self, block: &[u8], scratch: &mut EncodeScratch) -> Option<()> {
        if block.len() > MAX_BLOCK_BYTES {
            return None;
        }
        scratch.path.clear();
        if block.is_empty() {
            return Some(());
        }
        let gen_id = scratch.next_fast_generation();
        let copy = self.copy();
        let mut at = 0usize;
        let mut class = 0usize;
        let mut total_cost_q10 = FAST_INIT_COST_Q10;
        let mut total_bytes = FAST_INIT_BYTES;
        let mut pending_next: Option<(Step, u32)> = None;
        while at < block.len() {
            let rate_q10 = (total_cost_q10 / total_bytes) as i64;
            let (step, step_cost, step_score) =
                if let Some((cached_step, cached_cost)) = pending_next.take() {
                    let score = i64::from(cached_cost) - i64::from(cached_step.length) * rate_q10;
                    (cached_step, cached_cost, score)
                } else {
                    self.best_fast_step(
                        block,
                        at,
                        class,
                        rate_q10,
                        &scratch.fast_table,
                        &scratch.fast_gen,
                        gen_id,
                    )?
                };
            scratch.insert_fast_pos(block, at, gen_id);
            let step_len = step.length as usize;
            if step_len > 1
                && step_len < FAST_LAZY_THRESHOLD
                && at + 1 < block.len()
                && let Some(p1) = self.trie.root_phrase(block[at])
            {
                let raw_cost1 = self.costs[p1 as usize][class];
                if raw_cost1 != UNUSABLE_Q10 {
                    let cost1 = u32::from(raw_cost1);
                    let class1 = usize::from(self.groups[p1 as usize]);
                    if let Some((next_step, next_cost, _)) = self.best_fast_step(
                        block,
                        at + 1,
                        class1,
                        rate_q10,
                        &scratch.fast_table,
                        &scratch.fast_gen,
                        gen_id,
                    ) {
                        let combined_len = 1 + i64::from(next_step.length);
                        let combined_score = i64::from(cost1 + next_cost) - combined_len * rate_q10;
                        if combined_score < step_score {
                            scratch.path.push(Step {
                                phrase: p1,
                                length: 1,
                                distance: 0,
                                class,
                            });
                            total_cost_q10 += u64::from(cost1);
                            total_bytes += 1;
                            class = class1;
                            at += 1;
                            pending_next = Some((next_step, next_cost));
                            continue;
                        }
                    }
                }
            }
            if step_len > 1 {
                let insert_end = (at + step_len).min(at + 64);
                for pos in at + 1..insert_end {
                    scratch.insert_fast_pos(block, pos, gen_id);
                }
                if step_len > 64 {
                    let mut pos = insert_end;
                    while pos < at + step_len - 1 {
                        scratch.insert_fast_pos(block, pos, gen_id);
                        pos += 4;
                    }
                    scratch.insert_fast_pos(block, at + step_len - 1, gen_id);
                }
            }
            scratch.path.push(step);
            total_cost_q10 += u64::from(step_cost);
            total_bytes += step_len as u64;
            class = if step.phrase == copy {
                AFTER_COPY
            } else {
                usize::from(self.groups[step.phrase as usize])
            };
            at += step_len;
        }
        Some(())
    }

    #[allow(clippy::too_many_arguments)]
    fn best_fast_step(
        &self,
        block: &[u8],
        at: usize,
        class: usize,
        rate_q10: i64,
        fast_table: &[[u32; FAST_WAYS]],
        fast_gen: &[u32],
        gen_id: u32,
    ) -> Option<(Step, u32, i64)> {
        let mut best = self.best_fast_phrase(block, at, class, rate_q10);
        if at + FAST_MIN_MATCH <= block.len() {
            let set = hash4(&block[at..]);
            if fast_gen[set] == gen_id {
                let copy = self.copy();
                let copy_raw = self.costs[copy as usize][class];
                if copy_raw != UNUSABLE_Q10 {
                    let copy_base = u32::from(copy_raw);
                    let head = load_u32_ne(&block[at..]);
                    for &cand in &fast_table[set] {
                        if cand == NOWHERE {
                            break;
                        }
                        let from = cand as usize;
                        let distance = at - from;
                        if distance == 0 || distance > MAX_DISTANCE {
                            continue;
                        }
                        if load_u32_ne(&block[from..]) != head {
                            continue;
                        }
                        let len =
                            common_prefix_len(&block[at..], &block[from..]).min(MAX_COPY as usize);
                        let Some(dist_cost) = self
                            .distance_costs
                            .get(number_code(distance as u32).0)
                            .copied()
                            .filter(|&c| c < UNUSABLE_COST_Q10)
                        else {
                            continue;
                        };
                        let Some(len_cost) = self
                            .length_costs
                            .get(number_code(len as u32).0)
                            .copied()
                            .filter(|&c| c < UNUSABLE_COST_Q10)
                        else {
                            continue;
                        };
                        let cost = copy_base + dist_cost + len_cost;
                        let score = i64::from(cost) - (len as i64) * rate_q10;
                        if best.is_none_or(|(_, _, best_score)| score < best_score) {
                            best = Some((
                                Step {
                                    phrase: copy,
                                    length: len as u32,
                                    distance: distance as u32,
                                    class,
                                },
                                cost,
                                score,
                            ));
                        }
                    }
                }
            }
        }
        best
    }

    fn best_fast_phrase(
        &self,
        block: &[u8],
        at: usize,
        class: usize,
        rate_q10: i64,
    ) -> Option<(Step, u32, i64)> {
        let mut best = self.trie.root_phrase(block[at]).and_then(|phrase| {
            let raw = self.costs[phrase as usize][class];
            if raw == UNUSABLE_Q10 {
                return None;
            }
            let cost = u32::from(raw);
            Some((
                Step {
                    phrase,
                    length: 1,
                    distance: 0,
                    class,
                },
                cost,
                i64::from(cost) - rate_q10,
            ))
        });
        let end = block.len().min(at + self.longest);
        if at + 2 > end {
            return best;
        }
        let mut node = self.trie.root2(block[at], block[at + 1]);
        for next in at + 2..=end {
            let Some(current) = node else { break };
            if let Some(phrase) = current.phrase() {
                let raw = self.costs[phrase as usize][class];
                if raw != UNUSABLE_Q10 {
                    let len = next - at;
                    let cost = u32::from(raw);
                    let score = i64::from(cost) - (len as i64) * rate_q10;
                    if best.is_none_or(|(_, _, best_score)| score < best_score) {
                        best = Some((
                            Step {
                                phrase,
                                length: len as u32,
                                distance: 0,
                                class,
                            },
                            cost,
                            score,
                        ));
                    }
                }
            }
            if next < end {
                node = self.trie.child(current, block[next]);
            }
        }
        best
    }

    fn try_phrases(&self, block: &[u8], at: usize, reached: &mut [Ways]) {
        let here = reached[at];
        if let Some(phrase) = self.trie.root_phrase(block[at]) {
            let (cost, slot) = here.cheapest(&self.costs[phrase as usize]);
            if cost < u32::MAX {
                reached[at + 1].offer(Way::new(
                    cost,
                    usize::from(self.groups[phrase as usize]),
                    at,
                    slot,
                    phrase,
                    0,
                ));
            }
        }
        let end = block.len().min(at + self.longest);
        if at + 2 > end {
            return;
        }
        let mut node = self.trie.root2(block[at], block[at + 1]);
        for next in at + 2..=end {
            let Some(current) = node else { break };
            if let Some(phrase) = current.phrase() {
                let (cost, slot) = here.cheapest(&self.costs[phrase as usize]);
                if cost < u32::MAX {
                    reached[next].offer(Way::new(
                        cost,
                        usize::from(self.groups[phrase as usize]),
                        at,
                        slot,
                        phrase,
                        0,
                    ));
                }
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
        let (start, slot) = reached[at].cheapest(&self.costs[copy as usize]);
        if start == u32::MAX {
            return;
        }
        for &Match { length, distance } in matches {
            let Some(dist_cost) = self
                .distance_costs
                .get(number_code(distance).0)
                .copied()
                .filter(|&c| c < UNUSABLE_COST_Q10)
            else {
                continue;
            };
            let base = start.saturating_add(dist_cost);
            let capped = length.min(MAX_COPY);
            let mut emitted_capped = false;
            for (&cand, &len_cost) in PRUNED_COPY_LENGTHS.iter().zip(&self.pruned_len_costs) {
                if cand > capped {
                    break;
                }
                if cand == capped {
                    emitted_capped = true;
                }
                if len_cost < UNUSABLE_COST_Q10 {
                    reached[at + cand as usize].offer(Way::new(
                        base.saturating_add(len_cost),
                        AFTER_COPY,
                        at,
                        slot,
                        copy,
                        distance,
                    ));
                }
            }
            if !emitted_capped
                && capped >= MIN_MATCH as u32
                && let Some(len_cost) = self
                    .length_costs
                    .get(number_code(capped).0)
                    .copied()
                    .filter(|&c| c < UNUSABLE_COST_Q10)
            {
                reached[at + capped as usize].offer(Way::new(
                    base.saturating_add(len_cost),
                    AFTER_COPY,
                    at,
                    slot,
                    copy,
                    distance,
                ));
            }
        }
    }
}

#[inline(always)]
const fn pack_plan_symbol(class: usize, symbol: u32) -> u32 {
    ((class as u32) << PLAN_CLASS_SHIFT) | (symbol & PLAN_SYMBOL_MASK)
}

#[inline(always)]
const fn unpack_plan_symbol(packed: u32) -> (usize, u32) {
    (
        (packed >> PLAN_CLASS_SHIFT) as usize,
        packed & PLAN_SYMBOL_MASK,
    )
}

#[inline(always)]
fn rans_step(state: &mut u32, code: Code, words: &mut Vec<u16>) {
    if u64::from(*state) >= u64::from(code.frequency) << (32 - BITS) {
        words.push((*state & 0xffff) as u16);
        *state >>= 16;
    }
    let q = ((u128::from(*state) * u128::from(code.rcp_mul)) >> 63) as u32;
    let rem = *state - q * code.frequency;
    *state = (q << BITS) + rem + code.start;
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
            && block[from] == block[at]
            && block[from + 1] == block[at + 1];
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

#[inline(always)]
fn load_u32_ne(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline(always)]
fn hash(bytes: &[u8]) -> usize {
    let key = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
    (key.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
}

#[inline(always)]
fn hash4(bytes: &[u8]) -> usize {
    let key = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (key.wrapping_mul(0x9e37_79b1) >> (32 - FAST_HASH_BITS)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn way_and_ways_are_compact_and_round_trip_fields() {
        assert_eq!(std::mem::size_of::<Way>(), 16);
        assert_eq!(std::mem::size_of::<Ways>(), 32);
        let way = Way::new(12_800, 18, MAX_BLOCK_BYTES, 1, 42, 999);
        assert!(way.exists());
        assert_eq!(way.class(), 18);
        assert_eq!(way.from(), MAX_BLOCK_BYTES);
        assert_eq!(way.slot(), 1);
        assert_eq!(way.phrase, 42);
        assert_eq!(way.distance, 999);
    }

    #[test]
    fn the_two_cheapest_ways_of_different_classes_are_kept() {
        let mut ways = Ways([Way::NONE; WAYS]);
        ways.offer(Way::new(5_120, 1, 0, 0, 1, 0));
        ways.offer(Way::new(4_096, 1, 0, 0, 2, 0));
        ways.offer(Way::new(6_144, 2, 0, 0, 3, 0));
        assert_eq!(ways.0[0].phrase, 2);
        assert_eq!(ways.0[1].phrase, 3);
    }

    #[test]
    fn rans_step_matches_reference_division_across_boundary_states() {
        let mut rng = 0x55aa_1337_beef_cafe_u64;
        for freq in [1u32, 2, 3, 4, 7, 15, 16, 17, 255, 256, 2048, 4095, 4096] {
            let start = (4096 - freq) / 2;
            let code = Code::new(start, freq);
            for init in [
                1u32 << 16,
                (1u32 << 16) + 1,
                (freq << (32 - BITS)).saturating_sub(1),
                freq << (32 - BITS),
                u32::MAX,
            ] {
                let mut got_state = init;
                let mut got_words = Vec::new();
                rans_step(&mut got_state, code, &mut got_words);

                let mut ref_state = init;
                let mut ref_words = Vec::new();
                if u64::from(ref_state) >= u64::from(freq) << (32 - BITS) {
                    ref_words.push((ref_state & 0xffff) as u16);
                    ref_state >>= 16;
                }
                ref_state = ((ref_state / freq) << BITS) + ref_state % freq + start;

                assert_eq!(got_state, ref_state);
                assert_eq!(got_words, ref_words);
            }
            for _ in 0..200 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let init = (rng as u32).max(1 << 16);
                let mut got_state = init;
                let mut got_words = Vec::new();
                rans_step(&mut got_state, code, &mut got_words);

                let mut ref_state = init;
                let mut ref_words = Vec::new();
                if u64::from(ref_state) >= u64::from(freq) << (32 - BITS) {
                    ref_words.push((ref_state & 0xffff) as u16);
                    ref_state >>= 16;
                }
                ref_state = ((ref_state / freq) << BITS) + ref_state % freq + start;

                assert_eq!(got_state, ref_state);
                assert_eq!(got_words, ref_words);
            }
        }
    }
}
