use std::collections::VecDeque;

use crate::table::{
    AFTER_COPY, BITS, Bucket, CLASSES, DISTANCE, GROUPS, LENGTH, NUMBER_CODES, PHRASE_BYTES, RARE,
    SLOTS, Table, TableError, Weight,
};

pub(crate) const COPY_MARK: u8 = 63;
pub(crate) const MAX_COPY: u32 = 65_535;
const UNUSABLE: f32 = 1e6;
const MAX_TEXT_BYTES: usize = 1 << 21;
const NO_PHRASE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Symbol {
    pub(crate) first: u32,
    pub(crate) extra_bits: u32,
    at: u32,
    stride: u32,
    next: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Code {
    pub(crate) start: u32,
    pub(crate) frequency: u32,
    pub(crate) rcp_mul: u64,
    pub(crate) rcp_shift: u32,
}

pub(crate) struct Decoder {
    pub(crate) text: Vec<u8>,
    pub(crate) slots: Vec<[u16; SLOTS]>,
    pub(crate) rows: Vec<u64>,
}

pub(crate) struct Encoder {
    pub(crate) phrases: usize,
    pub(crate) longest: usize,
    pub(crate) groups: Vec<u8>,
    pub(crate) trie: Trie,
    pub(crate) symbols: Vec<Symbol>,
    pub(crate) homes: Vec<u32>,
    pub(crate) codes: Vec<Option<Code>>,
    pub(crate) costs: Vec<f32>,
    pub(crate) length_costs: Vec<f32>,
    pub(crate) distance_costs: Vec<f32>,
}

struct Layout {
    text: Vec<u8>,
    symbols: Vec<Symbol>,
    homes: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Node {
    first: u32,
    phrase: u32,
    count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Trie {
    nodes: Vec<Node>,
    labels: Vec<u8>,
    roots: [u32; 256],
    roots2: Box<[u32]>,
}

impl Code {
    pub(crate) const fn new(start: u32, frequency: u32) -> Self {
        let (rcp_mul, rcp_shift) = if frequency <= 1 {
            (1, 0)
        } else {
            let shift = 33 + (frequency - 1).ilog2();
            let denom = frequency as u128;
            let mul = (1u128 << shift).div_ceil(denom) as u64;
            (mul, shift)
        };
        Self {
            start,
            frequency,
            rcp_mul,
            rcp_shift,
        }
    }
}

impl Layout {
    fn new(table: &Table) -> Result<Self, TableError> {
        let count = table.phrases.len();
        let mut layout = Self {
            text: vec![0; PHRASE_BYTES + 1],
            symbols: Vec::new(),
            homes: Vec::with_capacity(count),
        };
        let mut shared = Vec::with_capacity(table.buckets.len());
        for bucket in &table.buckets {
            shared.push(layout.place(table, *bucket));
        }
        layout.text.extend([0; PHRASE_BYTES + 1]);
        if layout.text.len() > MAX_TEXT_BYTES {
            return Err(TableError::Invalid("phrase text is too large"));
        }
        layout.symbols.push(Symbol {
            first: count as u32,
            extra_bits: 0,
            at: 0,
            stride: 0,
            next: RARE,
        });
        for (home, symbol) in (layout.symbols.len() as u32..).zip(shared) {
            layout
                .homes
                .extend(std::iter::repeat_n(home, 1 << symbol.extra_bits));
            layout.symbols.push(symbol);
        }
        for next in [DISTANCE, AFTER_COPY] {
            layout
                .symbols
                .extend((0..NUMBER_CODES).map(|code| number_symbol(code, next)));
        }
        Ok(layout)
    }

    fn place(&mut self, table: &Table, bucket: Bucket) -> Symbol {
        let copy = table.phrases.len() - 1;
        let range = bucket.first as usize..bucket.first as usize + (1 << bucket.bits);
        let longest = table.phrases[range.clone()].iter().map(Vec::len).max();
        let stride = longest.unwrap_or(0) + 1;
        let next = |id: usize| {
            if id == copy {
                LENGTH
            } else {
                usize::from(table.groups[id])
            }
        };
        let at = self.text.len();
        for id in range.clone() {
            let start = self.text.len();
            let phrase = &table.phrases[id];
            self.text.push(if id == copy {
                COPY_MARK
            } else {
                phrase.len() as u8
            });
            self.text.extend_from_slice(phrase);
            self.text.resize(start + stride, 0);
            self.symbols.push(Symbol {
                first: id as u32,
                extra_bits: 0,
                at: start as u32,
                stride: 0,
                next: next(id),
            });
        }
        Symbol {
            first: bucket.first,
            extra_bits: bucket.bits,
            at: at as u32,
            stride: stride as u32,
            next: next(range.start),
        }
    }
}

impl Decoder {
    fn new(table: &Table, layout: &Layout) -> Result<Self, TableError> {
        let mut decoder = Self {
            text: layout.text.clone(),
            slots: Vec::with_capacity(CLASSES),
            rows: Vec::new(),
        };
        for weights in &table.classes {
            let mut start = 0;
            let mut slots = [0; SLOTS];
            for &Weight { symbol, frequency } in weights {
                let row = u16::try_from(decoder.rows.len())
                    .map_err(|_| TableError::Invalid("too many weights"))?;
                let symbol = layout.symbols[symbol as usize];
                slots[start as usize..(start + frequency) as usize].fill(row);
                decoder.rows.push(pack_row(symbol, start, frequency));
                start += frequency;
            }
            decoder.slots.push(slots);
        }
        Ok(decoder)
    }

    pub(crate) const fn memory(&self) -> usize {
        self.text.len() + self.slots.len() * SLOTS * 2 + self.rows.len() * 8
    }
}

impl Encoder {
    fn new(table: &Table, layout: Layout) -> Self {
        let count = table.phrases.len();
        let mut encoder = Self {
            phrases: count,
            longest: table.phrases.iter().map(Vec::len).max().unwrap_or(1),
            groups: table.groups.clone(),
            trie: Trie::new(&table.phrases),
            codes: vec![None; CLASSES * layout.symbols.len()],
            symbols: layout.symbols,
            homes: layout.homes,
            costs: Vec::with_capacity(GROUPS * count),
            length_costs: Vec::new(),
            distance_costs: Vec::new(),
        };
        for (class, weights) in table.classes.iter().enumerate() {
            let mut start = 0;
            for &Weight { symbol, frequency } in weights {
                let place = class * encoder.symbols.len() + symbol as usize;
                encoder.codes[place] = Some(Code::new(start, frequency));
                start += frequency;
            }
        }
        encoder.price();
        encoder
    }

    pub(crate) const fn copy(&self) -> u32 {
        self.phrases as u32 - 1
    }

    pub(crate) const fn escape(&self) -> u32 {
        self.phrases as u32
    }

    pub(crate) const fn length_symbols(&self) -> usize {
        self.symbols.len() - 2 * NUMBER_CODES
    }

    pub(crate) const fn distance_symbols(&self) -> usize {
        self.symbols.len() - NUMBER_CODES
    }

    pub(crate) fn code(&self, class: usize, symbol: u32) -> Option<Code> {
        self.codes[class * self.symbols.len() + symbol as usize]
    }

    fn cost(&self, class: usize, symbol: u32) -> f32 {
        self.code(class, symbol).map_or(UNUSABLE, |code| {
            BITS as f32 - (code.frequency as f32).log2()
        })
    }

    fn price(&mut self) {
        for group in 0..GROUPS {
            let escape = self.cost(group, self.escape());
            for phrase in 0..self.phrases as u32 {
                let home = self.homes[phrase as usize];
                let extra = self.symbols[home as usize].extra_bits as f32;
                let price = if self.code(group, phrase).is_some() {
                    self.cost(group, phrase)
                } else {
                    escape + self.cost(RARE, home) + extra
                };
                self.costs.push(price);
            }
        }
        self.length_costs = self.number_costs(LENGTH, self.length_symbols());
        self.distance_costs = self.number_costs(DISTANCE, self.distance_symbols());
    }

    fn number_costs(&self, class: usize, first: usize) -> Vec<f32> {
        (0..NUMBER_CODES)
            .map(|code| self.cost(class, (first + code) as u32) + number_bits(code) as f32)
            .collect()
    }
}

impl Node {
    pub(crate) fn phrase(self) -> Option<u32> {
        (self.phrase != NO_PHRASE).then_some(self.phrase)
    }
}

impl Trie {
    pub(crate) fn new(phrases: &[Vec<u8>]) -> Self {
        let mut order: Vec<u32> = (0..phrases.len() as u32)
            .filter(|&id| !phrases[id as usize].is_empty())
            .collect();
        order.sort_by(|&a, &b| phrases[a as usize].cmp(&phrases[b as usize]));
        let mut trie = Self {
            nodes: Vec::new(),
            labels: Vec::new(),
            roots: [0; 256],
            roots2: vec![0u32; 65_536].into_boxed_slice(),
        };
        let root = trie.push(0);
        let mut waiting = VecDeque::from([(root, 0..order.len(), 0usize)]);
        while let Some((node, range, depth)) = waiting.pop_front() {
            let mut members = &order[range.clone()];
            let mut offset = range.start;
            while let Some((&id, rest)) = members.split_first()
                && phrases[id as usize].len() == depth
            {
                trie.nodes[node].phrase = id;
                members = rest;
                offset += 1;
            }
            trie.nodes[node].first = trie.nodes.len() as u32;
            for part in
                members.chunk_by(|&a, &b| phrases[a as usize][depth] == phrases[b as usize][depth])
            {
                let label = phrases[part[0] as usize][depth];
                let child = trie.push(label);
                trie.nodes[node].count += 1;
                waiting.push_back((child, offset..offset + part.len(), depth + 1));
                offset += part.len();
            }
        }
        trie.index_roots();
        trie
    }

    #[inline(always)]
    pub(crate) fn root(&self, byte: u8) -> Option<Node> {
        let child = self.roots[usize::from(byte)];
        (child != 0).then(|| self.nodes[child as usize])
    }

    #[inline(always)]
    pub(crate) fn root2(&self, first: u8, second: u8) -> Option<Node> {
        let idx = (usize::from(first) << 8) | usize::from(second);
        let child = self.roots2.get(idx).copied().unwrap_or(0);
        (child != 0).then(|| self.nodes[child as usize])
    }

    pub(crate) fn child(&self, node: Node, byte: u8) -> Option<Node> {
        let first = node.first as usize;
        let labels = &self.labels[first..first + usize::from(node.count)];
        let place = if labels.len() <= 8 {
            labels.iter().position(|&label| label == byte)?
        } else {
            labels.binary_search(&byte).ok()?
        };
        Some(self.nodes[first + place])
    }

    fn push(&mut self, label: u8) -> usize {
        self.labels.push(label);
        self.nodes.push(Node {
            first: 0,
            phrase: NO_PHRASE,
            count: 0,
        });
        self.nodes.len() - 1
    }

    fn index_roots(&mut self) {
        let root = self.nodes[0];
        for child in root.first..root.first + u32::from(root.count) {
            let first = usize::from(self.labels[child as usize]);
            self.roots[first] = child;
            let node = self.nodes[child as usize];
            for grandchild in node.first..node.first + u32::from(node.count) {
                let second = usize::from(self.labels[grandchild as usize]);
                if let Some(slot) = self.roots2.get_mut((first << 8) | second) {
                    *slot = grandchild;
                }
            }
        }
    }
}

pub(crate) fn build(table: &Table) -> Result<(Encoder, Decoder), TableError> {
    check_groups(table)?;
    let layout = Layout::new(table)?;
    let decoder = Decoder::new(table, &layout)?;
    let encoder = Encoder::new(table, layout);
    Ok((encoder, decoder))
}

pub(crate) const fn number_code(value: u32) -> (usize, u32) {
    if value < 16 {
        return (value as usize, 0);
    }
    let log = value.ilog2();
    let code = 16 + (log - 4) * 4 + ((value >> (log - 2)) & 3);
    (code as usize, log - 2)
}

const fn number_bits(code: usize) -> u32 {
    if code < 16 {
        0
    } else {
        (code as u32 - 16) / 4 + 2
    }
}

const fn number_symbol(code: usize, next: usize) -> Symbol {
    let extra_bits = number_bits(code);
    let value = code as u32;
    Symbol {
        first: 0,
        extra_bits,
        at: if code < 16 {
            value
        } else {
            (4 + (value - 16) % 4) << extra_bits
        },
        stride: 1,
        next,
    }
}

fn check_groups(table: &Table) -> Result<(), TableError> {
    for bucket in &table.buckets {
        let range = bucket.first as usize..bucket.first as usize + (1 << bucket.bits);
        if table.groups[range]
            .windows(2)
            .any(|pair| pair[0] != pair[1])
        {
            return Err(TableError::Invalid("bucket mixes groups"));
        }
    }
    Ok(())
}

const fn pack_row(symbol: Symbol, start: u32, frequency: u32) -> u64 {
    let output = symbol.at << 10 | symbol.stride << 4 | symbol.extra_bits;
    let state = (frequency - 1) | start << BITS | (symbol.next as u32) << (2 * BITS);
    (output as u64) << 32 | state as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_phrase_is_found_and_nothing_else() {
        let phrases: Vec<Vec<u8>> = ["he", "hello", "h", "help", "", "zoo"]
            .iter()
            .map(|text| text.as_bytes().to_vec())
            .collect();
        let trie = Trie::new(&phrases);
        let find = |text: &str| {
            let (&first, rest) = text.as_bytes().split_first()?;
            rest.iter()
                .try_fold(trie.root(first)?, |node, &byte| trie.child(node, byte))?
                .phrase()
        };
        for (id, phrase) in (0u32..).zip(&phrases) {
            let expected = (!phrase.is_empty()).then_some(id);
            assert_eq!(find(std::str::from_utf8(phrase).unwrap()), expected);
        }
        assert_eq!(find("hel"), None);
        assert_eq!(find("hex"), None);
        assert_eq!(find("a"), None);
        assert_eq!(trie.root2(b'h', b'e').and_then(Node::phrase), Some(0));
        assert_eq!(trie.root2(b'h', b'x'), None);
        assert_eq!(trie.root2(b'z', b'o').and_then(Node::phrase), None);
        assert_eq!(
            trie.root2(b'z', b'o')
                .and_then(|n| trie.child(n, b'o'))
                .and_then(Node::phrase),
            Some(5)
        );
    }

    #[test]
    fn reciprocal_rans_division_is_exact_for_all_frequencies() {
        let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
        for d in 1..=SLOTS as u32 {
            let code = Code::new(0, d);
            let edges = [
                0,
                1,
                d.saturating_sub(1),
                d,
                d.saturating_add(1),
                u32::MAX / 2,
                u32::MAX - 1,
                u32::MAX,
            ];
            for state in edges {
                let q = ((u128::from(state) * u128::from(code.rcp_mul)) >> code.rcp_shift) as u32;
                let rem = state - q * code.frequency;
                assert_eq!((q, rem), (state / d, state % d));
            }
            for _ in 0..1_000 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let state = rng as u32;
                let q = ((u128::from(state) * u128::from(code.rcp_mul)) >> code.rcp_shift) as u32;
                let rem = state - q * code.frequency;
                assert_eq!((q, rem), (state / d, state % d));
            }
        }
    }
}
