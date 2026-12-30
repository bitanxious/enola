use std::collections::VecDeque;

use crate::table::{
    AFTER_COPY, BITS, Bucket, CLASSES, DISTANCE, GROUPS, LENGTH, NUMBER_CODES, PHRASE_BYTES, RARE,
    SLOTS, Table, TableError, Weight,
};

pub(crate) const COPY_MARK: u8 = 63;
pub(crate) const MAX_COPY: u32 = 65_535;
pub(crate) const UNUSABLE_Q10: u16 = u16::MAX;
pub(crate) const UNUSABLE_COST_Q10: u32 = 1 << 24;
pub(crate) const PRUNED_COPY_LENGTHS: [u32; 9] = [3, 4, 5, 6, 8, 12, 16, 24, 32];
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
}

pub(crate) struct Decoder {
    pub(crate) text: Vec<u8>,
    pub(crate) table: Box<[[u64; SLOTS]; CLASSES]>,
}

pub(crate) struct Encoder {
    pub(crate) phrases: usize,
    pub(crate) longest: usize,
    pub(crate) groups: Vec<u8>,
    pub(crate) trie: Trie,
    pub(crate) symbols: Vec<Symbol>,
    pub(crate) homes: Vec<u32>,
    pub(crate) codes: Vec<Option<Code>>,
    pub(crate) costs: Box<[[u16; GROUPS]]>,
    pub(crate) length_costs: [u32; NUMBER_CODES],
    pub(crate) distance_costs: [u32; NUMBER_CODES],
    pub(crate) pruned_len_costs: [u32; PRUNED_COPY_LENGTHS.len()],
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
    root_phrase: [u32; 256],
    roots2: Box<[u32]>,
}

impl Code {
    pub(crate) const fn new(start: u32, frequency: u32) -> Self {
        let denom = if frequency == 0 { 1 } else { frequency as u128 };
        let rcp_mul = (1u128 << 63).div_ceil(denom) as u64;
        Self {
            start,
            frequency,
            rcp_mul,
        }
    }
}

impl Layout {
    fn new(table: &Table, need_homes: bool) -> Result<Self, TableError> {
        let count = table.phrase_count();
        let mut layout = Self {
            text: vec![0; PHRASE_BYTES + 1],
            symbols: Vec::with_capacity(count + 1 + table.buckets.len() + 2 * NUMBER_CODES),
            homes: if need_homes {
                Vec::with_capacity(count)
            } else {
                Vec::new()
            },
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
            if need_homes {
                layout
                    .homes
                    .extend(std::iter::repeat_n(home, 1 << symbol.extra_bits));
            }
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
        let copy = table.phrase_count() - 1;
        let range = bucket.first as usize..bucket.first as usize + (1 << bucket.bits);
        let longest = range.clone().map(|id| table.phrase(id).len()).max();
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
            let phrase = table.phrase(id);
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
    fn new(table: &Table, text: Vec<u8>, symbols: &[Symbol]) -> Result<Self, TableError> {
        #[allow(clippy::large_stack_arrays)]
        let mut entries: Box<[[u64; SLOTS]; CLASSES]> = vec![[0u64; SLOTS]; CLASSES]
            .into_boxed_slice()
            .try_into()
            .map_err(|_| TableError::Invalid("class count"))?;
        for (class_slots, weights) in entries.iter_mut().zip(&table.classes) {
            let mut start = 0u32;
            for &Weight { symbol, frequency } in weights {
                let sym = symbols[symbol as usize];
                let packed = pack_row(sym, start, frequency);
                class_slots[start as usize..(start + frequency) as usize].fill(packed);
                start += frequency;
            }
        }
        Ok(Self {
            text,
            table: entries,
        })
    }

    pub(crate) const fn memory(&self) -> usize {
        self.text.len() + std::mem::size_of::<[[u64; SLOTS]; CLASSES]>()
    }
}

impl Encoder {
    fn new(table: &Table, layout: Layout) -> Self {
        let count = table.phrase_count();
        let longest = (0..count)
            .map(|id| table.phrase(id).len())
            .max()
            .unwrap_or(1);
        let mut encoder = Self {
            phrases: count,
            longest,
            groups: table.groups.clone(),
            trie: Trie::new(table),
            codes: vec![None; CLASSES * layout.symbols.len()],
            symbols: layout.symbols,
            homes: layout.homes,
            costs: vec![[UNUSABLE_Q10; GROUPS]; count].into_boxed_slice(),
            length_costs: [UNUSABLE_COST_Q10; NUMBER_CODES],
            distance_costs: [UNUSABLE_COST_Q10; NUMBER_CODES],
            pruned_len_costs: [UNUSABLE_COST_Q10; PRUNED_COPY_LENGTHS.len()],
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

    fn cost_bits(&self, class: usize, symbol: u32) -> Option<f32> {
        self.code(class, symbol)
            .map(|code| BITS as f32 - (code.frequency as f32).log2())
    }

    fn price(&mut self) {
        let mut escapes = [None; GROUPS];
        for (group, slot) in escapes.iter_mut().enumerate() {
            *slot = self.cost_bits(group, self.escape());
        }
        for phrase in 0..self.phrases {
            let phrase_id = phrase as u32;
            let home = self.homes[phrase];
            let rare_and_extra = self
                .cost_bits(RARE, home)
                .map(|rare| rare + self.symbols[home as usize].extra_bits as f32);
            let mut row = [UNUSABLE_Q10; GROUPS];
            for (group, cell) in row.iter_mut().enumerate() {
                let bits = if let Some(direct) = self.cost_bits(group, phrase_id) {
                    Some(direct)
                } else {
                    escapes[group].zip(rare_and_extra).map(|(esc, r)| esc + r)
                };
                *cell = bits.map_or(UNUSABLE_Q10, to_q10_u16);
            }
            self.costs[phrase] = row;
        }
        self.length_costs = self.number_costs(LENGTH, self.length_symbols());
        self.distance_costs = self.number_costs(DISTANCE, self.distance_symbols());
        for (slot, &len) in self.pruned_len_costs.iter_mut().zip(&PRUNED_COPY_LENGTHS) {
            *slot = self.length_costs[number_code(len).0];
        }
    }

    fn number_costs(&self, class: usize, first: usize) -> [u32; NUMBER_CODES] {
        let mut out = [UNUSABLE_COST_Q10; NUMBER_CODES];
        for (code, slot) in out.iter_mut().enumerate() {
            if let Some(bits) = self.cost_bits(class, (first + code) as u32) {
                *slot = to_q10_u32(bits + number_bits(code) as f32);
            }
        }
        out
    }
}

impl Node {
    pub(crate) fn phrase(self) -> Option<u32> {
        (self.phrase != NO_PHRASE).then_some(self.phrase)
    }
}

impl Trie {
    pub(crate) fn new(table: &Table) -> Self {
        Self::from_flat(&table.phrase_bytes, &table.phrase_offsets)
    }

    pub(crate) fn from_flat(phrase_bytes: &[u8], phrase_offsets: &[u32]) -> Self {
        let phrase_of = |id: u32| -> &[u8] {
            let idx = id as usize;
            &phrase_bytes[phrase_offsets[idx] as usize..phrase_offsets[idx + 1] as usize]
        };
        let count = phrase_offsets.len().saturating_sub(1);
        let mut order: Vec<u32> = (0..count as u32)
            .filter(|&id| !phrase_of(id).is_empty())
            .collect();
        order.sort_by(|&a, &b| phrase_of(a).cmp(phrase_of(b)));
        let mut trie = Self {
            nodes: Vec::new(),
            labels: Vec::new(),
            root_phrase: [NO_PHRASE; 256],
            roots2: vec![0u32; 65_536].into_boxed_slice(),
        };
        let root = trie.push(0);
        let mut waiting = VecDeque::from([(root, 0..order.len(), 0usize)]);
        while let Some((node, range, depth)) = waiting.pop_front() {
            let mut members = &order[range.clone()];
            let mut offset = range.start;
            while let Some((&id, rest)) = members.split_first()
                && phrase_of(id).len() == depth
            {
                trie.nodes[node].phrase = id;
                members = rest;
                offset += 1;
            }
            trie.nodes[node].first = trie.nodes.len() as u32;
            for part in members.chunk_by(|&a, &b| phrase_of(a)[depth] == phrase_of(b)[depth]) {
                let label = phrase_of(part[0])[depth];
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
    pub(crate) fn root_phrase(&self, byte: u8) -> Option<u32> {
        let id = self.root_phrase[usize::from(byte)];
        (id != NO_PHRASE).then_some(id)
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
            let node = self.nodes[child as usize];
            self.root_phrase[first] = node.phrase;
            for grandchild in node.first..node.first + u32::from(node.count) {
                let second = usize::from(self.labels[grandchild as usize]);
                if let Some(slot) = self.roots2.get_mut((first << 8) | second) {
                    *slot = grandchild;
                }
            }
        }
    }
}

pub(crate) fn build_decoder(table: &Table) -> Result<Decoder, TableError> {
    check_groups(table)?;
    let layout = Layout::new(table, false)?;
    Decoder::new(table, layout.text, &layout.symbols)
}

pub(crate) fn build_encoder(table: &Table) -> Result<Encoder, TableError> {
    check_groups(table)?;
    let layout = Layout::new(table, true)?;
    Ok(Encoder::new(table, layout))
}

pub(crate) fn build(table: &Table) -> Result<(Encoder, Decoder), TableError> {
    check_groups(table)?;
    let layout = Layout::new(table, true)?;
    let decoder = Decoder::new(table, layout.text.clone(), &layout.symbols)?;
    let encoder = Encoder::new(table, layout);
    Ok((encoder, decoder))
}

fn to_q10_u16(bits: f32) -> u16 {
    (bits * 1024.0).round().clamp(0.0, 65_534.0) as u16
}

fn to_q10_u32(bits: f32) -> u32 {
    (bits * 1024.0)
        .round()
        .clamp(0.0, (UNUSABLE_COST_Q10 - 1) as f32) as u32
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
        let raw = ["he", "hello", "h", "help", "", "zoo"];
        let mut phrase_bytes = Vec::new();
        let mut phrase_offsets = vec![0u32];
        for text in raw {
            phrase_bytes.extend_from_slice(text.as_bytes());
            phrase_offsets.push(phrase_bytes.len() as u32);
        }
        let trie = Trie::from_flat(&phrase_bytes, &phrase_offsets);
        let find = |text: &str| match text.as_bytes() {
            [] => None,
            &[first] => trie.root_phrase(first),
            &[first, second, ref rest @ ..] => rest
                .iter()
                .try_fold(trie.root2(first, second)?, |node, &byte| {
                    trie.child(node, byte)
                })?
                .phrase(),
        };
        for (id, phrase) in (0u32..).zip(raw) {
            let expected = (!phrase.is_empty()).then_some(id);
            assert_eq!(find(phrase), expected);
        }
        assert_eq!(trie.root_phrase(b'h'), Some(2));
        assert_eq!(trie.root_phrase(b'z'), None);
        assert_eq!(trie.root_phrase(b'a'), None);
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
        assert_eq!(std::mem::size_of::<Code>(), 16);
        assert_eq!(std::mem::size_of::<[[u64; SLOTS]; CLASSES]>(), 608 * 1024);
        let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
        for d in 1..=SLOTS as u32 {
            let code = Code::new(0, d);
            let edges = [
                0,
                1,
                d.saturating_sub(1),
                d,
                d.saturating_add(1),
                (1u32 << 16) - 1,
                1u32 << 16,
                (d << (32 - BITS)).saturating_sub(1),
                d << (32 - BITS),
                u32::MAX / 2,
                u32::MAX - 1,
                u32::MAX,
            ];
            for state in edges {
                let q = ((u128::from(state) * u128::from(code.rcp_mul)) >> 63) as u32;
                let rem = state - q * code.frequency;
                assert_eq!((q, rem), (state / d, state % d));
            }
            for _ in 0..1_000 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let state = rng as u32;
                let q = ((u128::from(state) * u128::from(code.rcp_mul)) >> 63) as u32;
                let rem = state - q * code.frequency;
                assert_eq!((q, rem), (state / d, state % d));
            }
        }
    }
}
