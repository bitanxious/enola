use std::collections::HashMap;

use crate::model::{Trie, build, number_code};
use crate::table::{
    AFTER_COPY, Bucket, CLASSES, DISTANCE, GROUPS, LENGTH, NUMBER_CODES, PHRASE_BYTES, RARE, SLOTS,
    Table, TableError, Weight,
};

const MIN_PHRASE_LIMIT: usize = 512;
const MAX_PHRASE_LIMIT: usize = 32_768;
const MAX_CANDIDATE_TRACKED: usize = 250_000;
const DIRECT_PER_GROUP: usize = 256;
const MAX_BUCKET_BITS: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrainConfig {
    pub max_phrases: usize,
    pub zstd_level: Option<i32>,
}

struct Transitions {
    groups: Vec<HashMap<u32, u64>>,
    rare: Vec<u64>,
    lengths: [u64; NUMBER_CODES],
    distances: [u64; NUMBER_CODES],
}

impl Default for TrainConfig {
    fn default() -> Self {
        Self {
            max_phrases: 4_096,
            zstd_level: Some(9),
        }
    }
}

pub fn train_chat_dict(samples: &[&[u8]], config: &TrainConfig) -> Result<Vec<u8>, TableError> {
    let limit = config.max_phrases.clamp(MIN_PHRASE_LIMIT, MAX_PHRASE_LIMIT);
    let mut single_counts = [1u64; 256];
    let mut candidate_counts: HashMap<Vec<u8>, u64> = HashMap::new();

    for sample in samples {
        for &b in *sample {
            single_counts[usize::from(b)] += 1;
        }
        mine_candidates(sample, &mut candidate_counts);
    }

    let mut ranked: Vec<(Vec<u8>, u64, u64)> = candidate_counts
        .into_iter()
        .filter(|(p, c)| p.len() >= 2 && p.len() <= PHRASE_BYTES && *c >= 2)
        .map(|(p, c)| {
            let gain = c.saturating_mul((p.len() - 1) as u64);
            (p, c, gain)
        })
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

    let extra_budget = limit.saturating_sub(257);
    let mut grouped: Vec<Vec<(Vec<u8>, u64)>> = vec![Vec::new(); GROUPS];
    for byte in 0..=u8::MAX {
        let g = trailing_group(byte);
        grouped[g].push((vec![byte], single_counts[usize::from(byte)]));
    }
    for (phrase, count, _) in ranked.into_iter().take(extra_budget) {
        if let Some(&last) = phrase.last() {
            let g = trailing_group(last);
            grouped[g].push((phrase, count));
        }
    }

    let mut phrases: Vec<Vec<u8>> = Vec::with_capacity(limit);
    let mut groups: Vec<u8> = Vec::with_capacity(limit);
    let mut buckets: Vec<Bucket> = Vec::new();

    for (group_idx, mut list) in grouped.into_iter().enumerate() {
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let group_start = phrases.len() as u32;
        let count = list.len();
        for (phrase, _) in list {
            phrases.push(phrase);
            groups.push(group_idx as u8);
        }
        partition_buckets(group_start, count, &mut buckets);
    }

    let copy_id = phrases.len() as u32;
    phrases.push(Vec::new());
    groups.push(AFTER_COPY as u8);
    buckets.push(Bucket {
        first: copy_id,
        bits: 0,
    });

    let phrase_count = phrases.len();
    let escape_sym = phrase_count as u32;
    let first_bucket_sym = phrase_count + 1;
    let first_len_sym = first_bucket_sym + buckets.len();
    let first_dist_sym = first_len_sym + NUMBER_CODES;

    let mut homes = vec![0u32; phrase_count];
    for (b_idx, bucket) in buckets.iter().enumerate() {
        let sym = (first_bucket_sym + b_idx) as u32;
        let start = bucket.first as usize;
        let len = 1usize << bucket.bits;
        for slot in &mut homes[start..start + len] {
            *slot = sym;
        }
    }

    let transitions = collect_transitions(samples, &phrases, &groups, &homes, first_bucket_sym);

    let mut classes: Vec<Vec<Weight>> = Vec::with_capacity(CLASSES);
    for g in 0..GROUPS {
        let weights = build_group_class(&transitions.groups[g], escape_sym, copy_id);
        classes.push(weights);
    }

    let rare_items: Vec<(u32, u64)> = (0..buckets.len())
        .map(|i| ((first_bucket_sym + i) as u32, transitions.rare[i].max(1)))
        .collect();
    classes.push(scale_to_slots(&rare_items)?);

    let len_items: Vec<(u32, u64)> = (0..NUMBER_CODES)
        .map(|i| ((first_len_sym + i) as u32, transitions.lengths[i].max(1)))
        .collect();
    classes.push(scale_to_slots(&len_items)?);

    let dist_items: Vec<(u32, u64)> = (0..NUMBER_CODES)
        .map(|i| ((first_dist_sym + i) as u32, transitions.distances[i].max(1)))
        .collect();
    classes.push(scale_to_slots(&dist_items)?);

    let table = Table {
        phrases,
        groups,
        buckets,
        classes,
    };
    let encoded = table.encode_v2(config.zstd_level)?;
    let parsed = Table::parse_any(&encoded)?;
    let _ = build(&parsed)?;
    Ok(encoded)
}

fn mine_candidates(sample: &[u8], counts: &mut HashMap<Vec<u8>, u64>) {
    let n = sample.len();
    let mut boundaries: Vec<usize> = Vec::with_capacity(n / 4 + 2);
    boundaries.push(0);
    let mut prev_kind = 0u8;
    for (i, &b) in sample.iter().enumerate() {
        let kind = byte_class(b);
        if i > 0 && kind != prev_kind {
            boundaries.push(i);
        }
        prev_kind = kind;
    }
    boundaries.push(n);

    for w in 0..boundaries.len().saturating_sub(1) {
        if counts.len() >= MAX_CANDIDATE_TRACKED {
            break;
        }
        let start = boundaries[w];
        let max_span = (boundaries.len() - 1 - w).min(5);
        for span in 1..=max_span {
            let end = boundaries[w + span];
            let len = end - start;
            if len > PHRASE_BYTES {
                break;
            }
            if len >= 2 {
                bump_candidate(counts, &sample[start..end]);
            }
        }
        let token_end = boundaries[w + 1];
        if token_end > start + 3 {
            let max_prefix = (token_end - start).min(PHRASE_BYTES);
            for sub in [2usize, 3, 4] {
                if sub < max_prefix {
                    bump_candidate(counts, &sample[start..start + sub]);
                }
            }
        }
    }
}

fn bump_candidate(counts: &mut HashMap<Vec<u8>, u64>, slice: &[u8]) {
    if let Some(entry) = counts.get_mut(slice) {
        *entry += 1;
    } else if counts.len() < MAX_CANDIDATE_TRACKED {
        counts.insert(slice.to_vec(), 1);
    }
}

const fn byte_class(b: u8) -> u8 {
    if b.is_ascii_alphanumeric() || b == b'_' {
        1
    } else if b == b' ' {
        2
    } else if b == b'\n' || b == b'\r' {
        3
    } else if b >= 0x80 {
        4
    } else {
        5
    }
}

const fn trailing_group(byte: u8) -> usize {
    match byte {
        b' ' => 0,
        b'\n' | b'\r' => 1,
        b'"' | b'\'' => 2,
        b':' | b'=' => 3,
        b',' | b';' => 4,
        b'{' | b'}' | b'[' | b']' | b'(' | b')' => 5,
        b'.' | b'/' | b'-' | b'_' => 6,
        b'0'..=b'9' => 7,
        b'a' | b'e' | b'i' | b'o' | b'u' => 8,
        b'b'..=b'd' | b'f'..=b'h' | b'j'..=b'n' => 9,
        b'p'..=b't' | b'v'..=b'z' => 10,
        b'A'..=b'Z' => 11,
        0x80..=0xbf => 12,
        0xc0..=0xff => 13,
        _ => 14,
    }
}

fn partition_buckets(mut first: u32, mut remaining: usize, buckets: &mut Vec<Bucket>) {
    let mut step_limit = 0u32;
    while remaining > 0 {
        let mut bits = (usize::BITS - 1 - remaining.leading_zeros()).min(MAX_BUCKET_BITS);
        if step_limit < 4 {
            bits = bits.min(step_limit + 2);
            step_limit += 1;
        }
        let size = 1usize << bits;
        buckets.push(Bucket { first, bits });
        first += size as u32;
        remaining -= size;
    }
}

fn collect_transitions(
    samples: &[&[u8]],
    phrases: &[Vec<u8>],
    groups: &[u8],
    homes: &[u32],
    first_bucket_sym: usize,
) -> Transitions {
    let trie = Trie::new(phrases);
    let longest = phrases.iter().map(Vec::len).max().unwrap_or(1);
    let bucket_count = homes
        .iter()
        .copied()
        .max()
        .map_or(1, |m| m as usize - first_bucket_sym + 1);
    let mut group_counts: Vec<HashMap<u32, u64>> = vec![HashMap::new(); GROUPS];
    let mut rare_counts = vec![1u64; bucket_count];
    let mut len_counts = [1u64; NUMBER_CODES];
    let mut dist_counts = [1u64; NUMBER_CODES];

    for sample in samples {
        let mut class = 0usize;
        let mut at = 0usize;
        while at < sample.len() {
            let mut node = trie.root(sample[at]);
            let mut best = None;
            let end = sample.len().min(at + longest);
            for next in at + 1..=end {
                let Some(cur) = node else { break };
                if let Some(id) = cur.phrase() {
                    best = Some((id, next - at));
                }
                if next < end {
                    node = trie.child(cur, sample[next]);
                }
            }
            if let Some((phrase_id, advance)) = best {
                *group_counts[class].entry(phrase_id).or_insert(0) += 1;
                let home = homes[phrase_id as usize] as usize;
                if let Some(slot) = rare_counts.get_mut(home - first_bucket_sym) {
                    *slot += 1;
                }
                class = usize::from(groups[phrase_id as usize]);
                at += advance;
            } else {
                at += 1;
            }
        }
    }

    for len in 3..=48u32 {
        let (code, _) = number_code(len);
        len_counts[code] += u64::from(50 - len);
    }
    for exp in 0..14u32 {
        let dist = 1u32 << exp;
        let (code, _) = number_code(dist);
        dist_counts[code] += 8;
    }

    let _ = (RARE, LENGTH, DISTANCE);
    Transitions {
        groups: group_counts,
        rare: rare_counts,
        lengths: len_counts,
        distances: dist_counts,
    }
}

fn build_group_class(counts: &HashMap<u32, u64>, escape_sym: u32, copy_id: u32) -> Vec<Weight> {
    let mut pairs: Vec<(u32, u64)> = counts.iter().map(|(&s, &c)| (s, c)).collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut chosen: Vec<(u32, u64)> = Vec::with_capacity(DIRECT_PER_GROUP + 2);
    let mut escaped = 1u64;
    for (idx, (sym, count)) in pairs.into_iter().enumerate() {
        if idx < DIRECT_PER_GROUP && sym != copy_id {
            chosen.push((sym, count));
        } else {
            escaped = escaped.saturating_add(count);
        }
    }
    let total_chosen: u64 = chosen.iter().map(|(_, c)| *c).sum();
    let copy_weight = (total_chosen / 16).max(4);
    chosen.push((copy_id, copy_weight));
    chosen.push((escape_sym, escaped.max((total_chosen / 32).max(4))));
    scale_to_slots(&chosen).unwrap_or_else(|_| {
        vec![Weight {
            symbol: escape_sym,
            frequency: SLOTS as u32,
        }]
    })
}

fn scale_to_slots(items: &[(u32, u64)]) -> Result<Vec<Weight>, TableError> {
    if items.is_empty() || items.len() > SLOTS {
        return Err(TableError::Invalid("class symbol count"));
    }
    let total: u64 = items.iter().map(|(_, c)| (*c).max(1)).sum();
    let remaining_slots = (SLOTS - items.len()) as u64;
    let mut freqs: Vec<(u32, u32, u64)> = Vec::with_capacity(items.len());
    let mut assigned = 0usize;
    for &(sym, count) in items {
        let c = count.max(1);
        let scaled = c.saturating_mul(remaining_slots);
        let extra = (scaled / total) as u32;
        let rem = scaled % total;
        let freq = 1 + extra;
        assigned += freq as usize;
        freqs.push((sym, freq, rem));
    }
    let mut leftover = SLOTS.saturating_sub(assigned);
    freqs.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
    let mut idx = 0;
    while leftover > 0 {
        freqs[idx].1 += 1;
        leftover -= 1;
        idx = (idx + 1) % freqs.len();
    }
    freqs.sort_by_key(|&(sym, _, _)| sym);
    Ok(freqs
        .into_iter()
        .map(|(symbol, frequency, _)| Weight { symbol, frequency })
        .collect())
}
