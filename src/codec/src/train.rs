use std::collections::{HashMap, HashSet};

use crate::encode::Step;
use crate::model::{Trie, build, build_encoder, number_code};
use crate::table::{
    AFTER_COPY, BITS, Bucket, CLASSES, GROUPS, NUMBER_CODES, PHRASE_BYTES, SLOTS, Table,
    TableError, Weight,
};

const MIN_PHRASE_LIMIT: usize = 512;
const MAX_PHRASE_LIMIT: usize = 32_768;
const MAX_CANDIDATE_TRACKED: usize = 250_000;
const MAX_DIRECT_PER_GROUP: usize = 512;
const MAX_BUCKET_BITS: u32 = 10;
const CONTEXT_FEATURES: usize = 32;
const KL_CLUSTERS: usize = AFTER_COPY;
const KL_ITERS: usize = 6;
const KL_PRIOR_WEIGHT: f64 = 32.0;
const KL_SPLIT_MIN_NATS: f64 = 64.0;
const KL_MOVE_HYSTERESIS: f32 = 0.5;
const EM_ROUNDS: usize = 2;
const MAX_PRUNE_BYTES: usize = 256 * 1024;
const MAX_EM_BYTES: usize = 128 * 1024;
const EM_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrainConfig {
    pub max_phrases: usize,
    pub zstd_level: Option<i32>,
}

struct Vocabulary {
    phrase_bytes: Vec<u8>,
    phrase_offsets: Vec<u32>,
    groups: Vec<u8>,
    buckets: Vec<Bucket>,
    homes: Vec<u32>,
    copy_id: u32,
    escape_sym: u32,
    first_bucket_sym: usize,
    first_len_sym: usize,
    first_dist_sym: usize,
}

struct Tallies {
    groups: Vec<HashMap<u32, u64>>,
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
    let prune_slices = bounded_slices(samples, MAX_PRUNE_BYTES);
    let em_slices = bounded_slices(samples, MAX_EM_BYTES);

    let selected = select_phrases(&prune_slices, limit);
    let (vocab, bootstrap_tallies) = build_clustered_vocab(&prune_slices, &selected);

    let init_classes = build_classes_rd(&vocab, &bootstrap_tallies, true)?;
    let mut table = Table {
        phrase_bytes: vocab.phrase_bytes.clone(),
        phrase_offsets: vocab.phrase_offsets.clone(),
        groups: vocab.groups.clone(),
        buckets: vocab.buckets.clone(),
        classes: init_classes,
    };

    let mut steps = Vec::new();
    for _ in 0..EM_ROUNDS {
        let encoder = build_encoder(&table)?;
        let mut tallies = tally_em_round(&encoder, &em_slices, vocab.copy_id, &mut steps);
        blend_phrase_prior(&mut tallies.groups, &bootstrap_tallies.groups);
        backfill_after_copy(&mut tallies.groups, vocab.copy_id);
        table.classes = build_classes_rd(&vocab, &tallies, false)?;
    }

    let encoded = table.encode_v2(config.zstd_level)?;
    let parsed = Table::parse_any(&encoded)?;
    let _ = build(&parsed)?;
    Ok(encoded)
}

fn blend_phrase_prior(em: &mut [HashMap<u32, u64>], prior: &[HashMap<u32, u64>]) {
    for (em_group, prior_group) in em.iter_mut().zip(prior) {
        for (&sym, &count) in prior_group {
            let add = count / 8;
            if add > 0 {
                *em_group.entry(sym).or_insert(0) += add;
            }
        }
    }
}

fn backfill_after_copy(groups: &mut [HashMap<u32, u64>], copy_id: u32) {
    let observed: u64 = groups[AFTER_COPY].values().sum();
    if observed >= 32 {
        return;
    }
    let mut pooled: HashMap<u32, u64> = HashMap::new();
    for group in &groups[..AFTER_COPY] {
        for (&sym, &count) in group {
            if sym != copy_id {
                *pooled.entry(sym).or_insert(0) += count;
            }
        }
    }
    for (sym, count) in pooled {
        let add = (count / 8).max(1);
        *groups[AFTER_COPY].entry(sym).or_insert(0) += add;
    }
}

fn bounded_slices<'a>(samples: &[&'a [u8]], budget: usize) -> Vec<&'a [u8]> {
    let non_empty: Vec<&'a [u8]> = samples.iter().copied().filter(|s| !s.is_empty()).collect();
    let total: usize = non_empty.iter().map(|s| s.len()).sum();
    if total <= budget || non_empty.is_empty() {
        return non_empty;
    }
    let mut out = Vec::with_capacity(non_empty.len());
    let mut remaining = budget;
    for (idx, &sample) in non_empty.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let left_samples = non_empty.len() - idx;
        let share = (remaining / left_samples).max(1).min(sample.len());
        out.push(&sample[..share]);
        remaining = remaining.saturating_sub(share);
    }
    out
}

fn select_phrases(samples: &[&[u8]], limit: usize) -> Vec<(Vec<u8>, u64)> {
    let mut single_counts = [1u64; 256];
    let mut candidate_counts: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut atomic_counts: HashMap<Vec<u8>, u64> = HashMap::new();
    for &sample in samples {
        for &b in sample {
            single_counts[usize::from(b)] += 1;
        }
        mine_candidates(sample, &mut candidate_counts, &mut atomic_counts);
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
    let mut multi: Vec<(Vec<u8>, u64)> = ranked
        .into_iter()
        .take(extra_budget.saturating_mul(3))
        .map(|(p, c, _)| (p, c))
        .collect();

    for target in [extra_budget.saturating_mul(3) / 2, extra_budget] {
        if multi.is_empty() {
            break;
        }
        let used = count_unigram_viterbi(samples, &single_counts, &multi);
        let mut scored: Vec<(Vec<u8>, u64, u64)> = multi
            .into_iter()
            .enumerate()
            .filter_map(|(i, (p, _))| {
                let count = used[256 + i];
                (count >= 2).then(|| {
                    let gain = count.saturating_mul((p.len() - 1) as u64);
                    (p, count, gain)
                })
            })
            .collect();
        scored.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        scored.truncate(target);
        multi = scored.into_iter().map(|(p, c, _)| (p, c)).collect();
    }

    // Retain frequent atomic tokens not already present so fast/unseen parses
    // never fall back to byte-by-byte spelling of common words.
    if multi.len() < extra_budget {
        let mut existing: HashSet<Vec<u8>> = multi.iter().map(|(p, _)| p.clone()).collect();
        let mut atomics: Vec<(Vec<u8>, u64)> = atomic_counts
            .into_iter()
            .filter(|(p, c)| {
                p.len() >= 2 && p.len() <= PHRASE_BYTES && *c >= 3 && !existing.contains(p)
            })
            .collect();
        atomics.sort_by(|a, b| {
            let ga = a.1.saturating_mul((a.0.len() - 1) as u64);
            let gb = b.1.saturating_mul((b.0.len() - 1) as u64);
            gb.cmp(&ga).then_with(|| a.0.cmp(&b.0))
        });
        let atomic_cap = (extra_budget - multi.len()).min(extra_budget / 3);
        for (p, c) in atomics.into_iter().take(atomic_cap) {
            existing.insert(p.clone());
            multi.push((p, c));
        }
    }

    let final_used = count_unigram_viterbi(samples, &single_counts, &multi);
    let mut out = Vec::with_capacity(256 + multi.len());
    for byte in 0..=u8::MAX {
        let count = final_used[usize::from(byte)].max(single_counts[usize::from(byte)].min(1));
        out.push((vec![byte], count));
    }
    for (i, (phrase, raw_c)) in multi.into_iter().enumerate() {
        out.push((phrase, final_used[256 + i].max(raw_c.min(1))));
    }
    out
}

fn flatten_phrases(phrases: &[Vec<u8>]) -> (Vec<u8>, Vec<u32>, usize) {
    let mut bytes = Vec::new();
    let mut offsets = Vec::with_capacity(phrases.len() + 1);
    offsets.push(0u32);
    let mut longest = 1usize;
    for phrase in phrases {
        longest = longest.max(phrase.len());
        bytes.extend_from_slice(phrase);
        offsets.push(bytes.len() as u32);
    }
    (bytes, offsets, longest)
}

fn unigram_costs(phrases: &[Vec<u8>], counts: &[u64], multi_start: usize) -> Vec<f32> {
    let total: f64 = counts
        .iter()
        .map(|&c| c.max(1) as f64)
        .sum::<f64>()
        .max(256.0);
    let log_total = total.log2();
    counts
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let eff = c.max(1) as f64;
            let mdl_overhead = if i < multi_start {
                0.0
            } else {
                (4.0 * phrases[i].len() as f64 + 16.0) / eff
            };
            ((log_total - eff.log2()) + mdl_overhead).max(0.5) as f32
        })
        .collect()
}

fn segment_unigram_viterbi(
    trie: &Trie,
    costs: &[f32],
    longest: usize,
    sample: &[u8],
    out_ids: &mut Vec<u32>,
) {
    let n = sample.len();
    if n == 0 {
        return;
    }
    let mut dp = vec![f32::INFINITY; n + 1];
    let mut prev = vec![(0u32, 1u8); n + 1];
    dp[0] = 0.0;

    for at in 0..n {
        let base = dp[at];
        if !base.is_finite() {
            continue;
        }
        if let Some(id) = trie.root_phrase(sample[at]) {
            let cand = base + costs[id as usize];
            if cand < dp[at + 1] {
                dp[at + 1] = cand;
                prev[at + 1] = (id, 1);
            }
        }
        let end = n.min(at + longest);
        if at + 2 > end {
            continue;
        }
        let mut node = trie.root2(sample[at], sample[at + 1]);
        for next in at + 2..=end {
            let Some(cur) = node else { break };
            if let Some(id) = cur.phrase() {
                let cand = base + costs[id as usize];
                if cand < dp[next] {
                    dp[next] = cand;
                    prev[next] = (id, (next - at) as u8);
                }
            }
            if next < end {
                node = trie.child(cur, sample[next]);
            }
        }
    }

    let start = out_ids.len();
    let mut pos = n;
    while pos > 0 {
        let (id, step_len) = prev[pos];
        out_ids.push(id);
        pos = pos.saturating_sub(usize::from(step_len).max(1));
    }
    out_ids[start..].reverse();
}

fn count_unigram_viterbi(
    samples: &[&[u8]],
    single_counts: &[u64; 256],
    multi: &[(Vec<u8>, u64)],
) -> Vec<u64> {
    let mut all = Vec::with_capacity(256 + multi.len());
    let mut counts = Vec::with_capacity(256 + multi.len());
    for byte in 0..=u8::MAX {
        all.push(vec![byte]);
        counts.push(single_counts[usize::from(byte)]);
    }
    for (p, c) in multi {
        all.push(p.clone());
        counts.push(*c);
    }
    let (bytes, offsets, longest) = flatten_phrases(&all);
    let trie = Trie::from_flat(&bytes, &offsets);
    let costs = unigram_costs(&all, &counts, 256);
    let mut used = vec![0u64; all.len()];
    let mut ids = Vec::new();
    for &sample in samples {
        for chunk in sample.chunks(EM_CHUNK_BYTES) {
            ids.clear();
            segment_unigram_viterbi(&trie, &costs, longest, chunk, &mut ids);
            for &id in &ids {
                used[id as usize] += 1;
            }
        }
    }
    used
}

fn build_clustered_vocab(samples: &[&[u8]], selected: &[(Vec<u8>, u64)]) -> (Vocabulary, Tallies) {
    let raw_phrases: Vec<Vec<u8>> = selected.iter().map(|(p, _)| p.clone()).collect();
    let raw_counts: Vec<u64> = selected.iter().map(|(_, c)| *c).collect();
    let (raw_bytes, raw_offsets, longest) = flatten_phrases(&raw_phrases);
    let trie = Trie::from_flat(&raw_bytes, &raw_offsets);
    let costs = unigram_costs(&raw_phrases, &raw_counts, 256);

    let mut seq = Vec::new();
    let mut succ_counts = vec![0u64; selected.len()];
    for &sample in samples {
        for chunk in sample.chunks(EM_CHUNK_BYTES) {
            let start = seq.len();
            segment_unigram_viterbi(&trie, &costs, longest, chunk, &mut seq);
            for &id in seq[start..].iter().skip(1) {
                succ_counts[id as usize] += 1;
            }
            seq.push(u32::MAX);
        }
    }

    let clusters = cluster_contexts_kl(selected, &seq, &succ_counts);
    let mut grouped: Vec<Vec<(usize, u64)>> = vec![Vec::new(); KL_CLUSTERS];
    for (old_id, (_, count)) in selected.iter().enumerate() {
        grouped[clusters[old_id]].push((old_id, *count));
    }

    let mut phrase_bytes = Vec::with_capacity(raw_bytes.len());
    let mut phrase_offsets = Vec::with_capacity(selected.len() + 2);
    phrase_offsets.push(0u32);
    let mut groups = Vec::with_capacity(selected.len() + 1);
    let mut buckets = Vec::new();
    let mut old_to_new = vec![0u32; selected.len()];

    for (group_idx, mut members) in grouped.into_iter().enumerate() {
        members.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| selected[a.0].0.cmp(&selected[b.0].0))
        });
        let group_start = groups.len() as u32;
        let count = members.len();
        for (old_id, _) in members {
            let new_id = groups.len() as u32;
            old_to_new[old_id] = new_id;
            phrase_bytes.extend_from_slice(&selected[old_id].0);
            phrase_offsets.push(phrase_bytes.len() as u32);
            groups.push(group_idx as u8);
        }
        partition_buckets(group_start, count, &mut buckets);
    }

    let copy_id = groups.len() as u32;
    phrase_offsets.push(phrase_bytes.len() as u32);
    groups.push(AFTER_COPY as u8);
    buckets.push(Bucket {
        first: copy_id,
        bits: 0,
    });

    let phrase_count = groups.len();
    let escape_sym = phrase_count as u32;
    let first_bucket_sym = phrase_count + 1;
    let first_len_sym = first_bucket_sym + buckets.len();
    let first_dist_sym = first_len_sym + NUMBER_CODES;

    let mut homes = vec![0u32; phrase_count];
    for (b_idx, bucket) in buckets.iter().enumerate() {
        let sym = (first_bucket_sym + b_idx) as u32;
        let start = bucket.first as usize;
        let len = 1usize << bucket.bits;
        homes[start..start + len].fill(sym);
    }

    let mut group_tallies: Vec<HashMap<u32, u64>> = vec![HashMap::new(); GROUPS];
    let mut class = 0usize;
    for &raw_id in &seq {
        if raw_id == u32::MAX {
            class = 0;
            continue;
        }
        let new_id = old_to_new[raw_id as usize];
        *group_tallies[class].entry(new_id).or_insert(0) += 1;
        class = usize::from(groups[new_id as usize]);
    }

    let (lengths, distances) = prior_number_counts();
    let vocab = Vocabulary {
        phrase_bytes,
        phrase_offsets,
        groups,
        buckets,
        homes,
        copy_id,
        escape_sym,
        first_bucket_sym,
        first_len_sym,
        first_dist_sym,
    };
    let tallies = Tallies {
        groups: group_tallies,
        lengths,
        distances,
    };
    (vocab, tallies)
}

fn cluster_contexts_kl(
    selected: &[(Vec<u8>, u64)],
    seq: &[u32],
    succ_counts: &[u64],
) -> Vec<usize> {
    let n = selected.len();
    let mut clusters: Vec<usize> = selected
        .iter()
        .map(|(phrase, _)| phrase.last().copied().map_or(0, trailing_group))
        .collect();

    let mut top_succ: Vec<usize> = (0..n).collect();
    top_succ.sort_by(|&a, &b| {
        succ_counts[b]
            .cmp(&succ_counts[a])
            .then_with(|| selected[a].0.cmp(&selected[b].0))
    });
    let mut feat_of = vec![(CONTEXT_FEATURES - 1) as u8; n];
    for (rank, &id) in top_succ.iter().take(CONTEXT_FEATURES - 1).enumerate() {
        feat_of[id] = rank as u8;
    }

    let mut raw_feats: Vec<HashMap<u8, u32>> = vec![HashMap::new(); n];
    let mut global_counts = [0u64; CONTEXT_FEATURES];
    for pair in seq.windows(2) {
        if pair[0] != u32::MAX && pair[1] != u32::MAX {
            let feat = feat_of[pair[1] as usize];
            *raw_feats[pair[0] as usize].entry(feat).or_insert(0) += 1;
            global_counts[usize::from(feat)] += 1;
        }
    }
    let global_total: u64 = global_counts.iter().sum();
    if global_total == 0 {
        return clusters;
    }
    let mut bg_prob = [0.0f64; CONTEXT_FEATURES];
    let bg_denom = global_total as f64 + CONTEXT_FEATURES as f64;
    for f in 0..CONTEXT_FEATURES {
        bg_prob[f] = (global_counts[f] as f64 + 1.0) / bg_denom;
    }

    let mut totals = vec![0u32; n];
    let sparse: Vec<Vec<(u8, u32)>> = raw_feats
        .into_iter()
        .enumerate()
        .map(|(id, map)| {
            let mut items: Vec<(u8, u32)> = map.into_iter().collect();
            items.sort_unstable_by_key(|&(feat, _)| feat);
            totals[id] = items.iter().map(|&(_, c)| c).sum();
            items
        })
        .collect();

    seed_high_kl_clusters(&mut clusters, &sparse, &totals, &bg_prob, global_total);

    for _ in 0..KL_ITERS {
        let neg_log_q = cluster_neg_log_probs(&clusters, &sparse, &bg_prob);
        let mut moved = 0usize;
        for (id, feats) in sparse.iter().enumerate() {
            if totals[id] < 4 {
                continue;
            }
            let cur_c = clusters[id];
            let cur_score = kl_cross_entropy(feats, &neg_log_q[cur_c]);
            let mut best_c = cur_c;
            let mut best_score = cur_score - KL_MOVE_HYSTERESIS;
            for (c, costs) in neg_log_q.iter().enumerate() {
                if c == cur_c {
                    continue;
                }
                let score = kl_cross_entropy(feats, costs);
                if score < best_score {
                    best_score = score;
                    best_c = c;
                }
            }
            if best_c != cur_c {
                clusters[id] = best_c;
                moved += 1;
            }
        }
        if moved == 0 {
            break;
        }
    }
    clusters
}

fn cluster_neg_log_probs(
    clusters: &[usize],
    sparse: &[Vec<(u8, u32)>],
    bg_prob: &[f64; CONTEXT_FEATURES],
) -> [[f32; CONTEXT_FEATURES]; KL_CLUSTERS] {
    let mut counts = [[0u64; CONTEXT_FEATURES]; KL_CLUSTERS];
    for (id, feats) in sparse.iter().enumerate() {
        let row = &mut counts[clusters[id]];
        for &(feat, count) in feats {
            row[usize::from(feat)] += u64::from(count);
        }
    }
    let mut neg_log_q = [[0.0f32; CONTEXT_FEATURES]; KL_CLUSTERS];
    for c in 0..KL_CLUSTERS {
        let sum: u64 = counts[c].iter().sum();
        let denom = sum as f64 + KL_PRIOR_WEIGHT;
        for f in 0..CONTEXT_FEATURES {
            let p = (counts[c][f] as f64 + KL_PRIOR_WEIGHT * bg_prob[f]) / denom;
            neg_log_q[c][f] = -p.ln() as f32;
        }
    }
    neg_log_q
}

#[inline(always)]
fn kl_cross_entropy(feats: &[(u8, u32)], costs: &[f32; CONTEXT_FEATURES]) -> f32 {
    let mut score = 0.0f32;
    for &(feat, count) in feats {
        score += (count as f32) * costs[usize::from(feat)];
    }
    score
}

fn seed_high_kl_clusters(
    clusters: &mut [usize],
    sparse: &[Vec<(u8, u32)>],
    totals: &[u32],
    bg_prob: &[f64; CONTEXT_FEATURES],
    global_total: u64,
) {
    let mut cluster_mass = [0u64; KL_CLUSTERS];
    for (id, &c) in clusters.iter().enumerate() {
        cluster_mass[c] += u64::from(totals[id]);
    }
    let spare_threshold = (global_total / 200).max(4);
    let spare_slots: Vec<usize> = (0..KL_CLUSTERS)
        .filter(|&c| cluster_mass[c] <= spare_threshold)
        .collect();
    for slot in spare_slots {
        let neg_log_q = cluster_neg_log_probs(clusters, sparse, bg_prob);
        let mut best_id = None;
        let mut best_gain = KL_SPLIT_MIN_NATS;
        for (id, feats) in sparse.iter().enumerate() {
            let tot = totals[id];
            if tot < 16 {
                continue;
            }
            let tot_f = f64::from(tot);
            let mut own_entropy = 0.0f64;
            let mut cross = 0.0f64;
            let costs = &neg_log_q[clusters[id]];
            for &(feat, count) in feats {
                let c_f = f64::from(count);
                let p = c_f / tot_f;
                own_entropy -= c_f * p.ln();
                cross += c_f * f64::from(costs[usize::from(feat)]);
            }
            let kl_nats = cross - own_entropy;
            if kl_nats > best_gain {
                best_gain = kl_nats;
                best_id = Some(id);
            }
        }
        let Some(seed_id) = best_id else { break };
        clusters[seed_id] = slot;
    }
}

fn tally_em_round(
    encoder: &crate::model::Encoder,
    slices: &[&[u8]],
    copy_id: u32,
    steps: &mut Vec<Step>,
) -> Tallies {
    let mut group_counts: Vec<HashMap<u32, u64>> = vec![HashMap::new(); GROUPS];
    let mut lengths = [0u64; NUMBER_CODES];
    let mut distances = [0u64; NUMBER_CODES];
    let mut total_copies = 0u64;

    for &slice in slices {
        for chunk in slice.chunks(EM_CHUNK_BYTES) {
            if encoder.split_into_steps(chunk, steps).is_none() {
                continue;
            }
            for &step in steps.iter() {
                *group_counts[step.class].entry(step.phrase).or_insert(0) += 1;
                if step.phrase == copy_id {
                    total_copies += 1;
                    lengths[number_code(step.length).0] += 1;
                    distances[number_code(step.distance).0] += 1;
                }
            }
        }
    }

    if total_copies < 16 {
        let (prior_len, prior_dist) = prior_number_counts();
        for i in 0..NUMBER_CODES {
            lengths[i] += prior_len[i];
            distances[i] += prior_dist[i];
        }
    }

    Tallies {
        groups: group_counts,
        lengths,
        distances,
    }
}

fn build_classes_rd(
    vocab: &Vocabulary,
    tallies: &Tallies,
    bootstrap: bool,
) -> Result<Vec<Vec<Weight>>, TableError> {
    let num_buckets = vocab.buckets.len();
    let mut rare_bits = vec![(num_buckets.max(1) as f32).log2(); num_buckets];
    let mut escape_bits = [4.0f32; GROUPS];
    let mut group_chosen: Vec<Vec<(u32, u64)>> = vec![Vec::new(); GROUPS];
    let mut rare_counts = vec![0u64; num_buckets];

    for _ in 0..2 {
        rare_counts.fill(0);
        for g in 0..GROUPS {
            let (chosen, esc_w, total_g) = select_group_rd(
                vocab,
                &tallies.groups[g],
                &rare_bits,
                escape_bits[g],
                bootstrap,
                &mut rare_counts,
            );
            let esc_slots =
                ((SLOTS as f32) * (esc_w as f32) / total_g.max(1.0)).clamp(1.0, SLOTS as f32);
            escape_bits[g] = BITS as f32 - esc_slots.log2();
            group_chosen[g] = chosen;
        }
        let rare_total: f32 = rare_counts.iter().map(|&c| (c + 1) as f32).sum();
        for (b_idx, &count) in rare_counts.iter().enumerate() {
            let slots = ((SLOTS as f32) * ((count + 1) as f32) / rare_total.max(1.0)).max(1.0);
            rare_bits[b_idx] = BITS as f32 - slots.log2();
        }
    }

    let mut classes = Vec::with_capacity(CLASSES);
    for chosen in &group_chosen {
        classes.push(scale_to_slots(chosen)?);
    }

    let rare_items: Vec<(u32, u64)> = (0..num_buckets)
        .map(|i| ((vocab.first_bucket_sym + i) as u32, rare_counts[i] + 1))
        .collect();
    classes.push(scale_to_slots(&rare_items)?);

    let len_items: Vec<(u32, u64)> = (0..NUMBER_CODES)
        .map(|i| ((vocab.first_len_sym + i) as u32, tallies.lengths[i] + 1))
        .collect();
    classes.push(scale_to_slots(&len_items)?);

    let dist_items: Vec<(u32, u64)> = (0..NUMBER_CODES)
        .map(|i| ((vocab.first_dist_sym + i) as u32, tallies.distances[i] + 1))
        .collect();
    classes.push(scale_to_slots(&dist_items)?);

    Ok(classes)
}

fn select_group_rd(
    vocab: &Vocabulary,
    counts: &HashMap<u32, u64>,
    rare_bits: &[f32],
    escape_bits: f32,
    bootstrap: bool,
    rare_counts: &mut [u64],
) -> (Vec<(u32, u64)>, u64, f32) {
    let mut pairs: Vec<(u32, u64)> = counts
        .iter()
        .filter(|&(&sym, _)| sym != vocab.copy_id)
        .map(|(&sym, &count)| (sym, count))
        .collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let total_ordinary: u64 = pairs.iter().map(|(_, c)| *c).sum();
    let real_copy = counts.get(&vocab.copy_id).copied().unwrap_or(0);
    let copy_weight = if bootstrap {
        (total_ordinary / 16).max(4)
    } else {
        real_copy.max(1)
    };
    let total_g = (total_ordinary.saturating_add(copy_weight)).max(1) as f32;
    let slot_tax_unit = total_g / (SLOTS as f32 * std::f32::consts::LN_2);

    let mut chosen = Vec::with_capacity(pairs.len().min(MAX_DIRECT_PER_GROUP) + 2);
    let mut escaped = 0u64;
    for (sym, count) in pairs {
        let b_idx = vocab.homes[sym as usize] as usize - vocab.first_bucket_sym;
        let esc_cost = escape_bits + rare_bits[b_idx] + vocab.buckets[b_idx].bits as f32;
        let fair_slots = (SLOTS as f32) * (count as f32) / total_g;
        let dir_cost = BITS as f32 - fair_slots.max(1.0).log2();
        let tax = if fair_slots < 1.0 {
            slot_tax_unit * (1.0 - fair_slots)
        } else {
            0.0
        };
        let saving = (count as f32) * (esc_cost - dir_cost) - tax;
        if chosen.len() < MAX_DIRECT_PER_GROUP && count >= 2 && saving > 0.0 {
            chosen.push((sym, count));
        } else {
            escaped = escaped.saturating_add(count);
            rare_counts[b_idx] = rare_counts[b_idx].saturating_add(count);
        }
    }

    let escape_weight = if bootstrap {
        escaped.max((total_ordinary / 32).max(4))
    } else {
        escaped.max((total_ordinary / 64).max(4))
    };
    chosen.push((vocab.copy_id, copy_weight));
    chosen.push((vocab.escape_sym, escape_weight));
    (chosen, escape_weight, total_g)
}

fn prior_number_counts() -> ([u64; NUMBER_CODES], [u64; NUMBER_CODES]) {
    let mut lengths = [0u64; NUMBER_CODES];
    let mut distances = [0u64; NUMBER_CODES];
    for len in 3..=48u32 {
        let (code, _) = number_code(len);
        lengths[code] += u64::from(50 - len);
    }
    for exp in 0..14u32 {
        let dist = 1u32 << exp;
        let (code, _) = number_code(dist);
        distances[code] += 8;
    }
    (lengths, distances)
}

fn mine_candidates(
    sample: &[u8],
    counts: &mut HashMap<Vec<u8>, u64>,
    atomics: &mut HashMap<Vec<u8>, u64>,
) {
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
        let token_end = boundaries[w + 1];
        if token_end - start >= 2 && token_end - start <= PHRASE_BYTES {
            bump_candidate(atomics, &sample[start..token_end]);
        }
        let max_span = (boundaries.len() - 1 - w).min(8);
        for span in 1..=max_span {
            let end = boundaries[w + span];
            let len = end - start;
            if len > PHRASE_BYTES {
                break;
            }
            if len >= 2 {
                bump_candidate(counts, &sample[start..end]);
            }
            if sample[end - 1] == b'\n' || sample[end - 1] == b'\r' {
                break;
            }
        }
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
    freqs.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use kernel::Codec;

    use super::*;
    use crate::table::DICT_V2_MAGIC;
    use crate::{Chat2, DictStore};

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, limit: usize) -> usize {
            (self.next() as usize) % limit
        }
    }

    fn realistic_json_chat(seed: u64, lines: usize) -> Vec<u8> {
        let mut rng = Rng(seed);
        let users = [
            "alice", "bob", "charlie", "diana", "eve", "frank", "grace", "heidi",
        ];
        let channels = ["general", "ops", "releases", "random", "alerts"];
        let openers = [
            "hey everyone",
            "quick update:",
            "just pushed",
            "can someone check",
            "looks good to me,",
            "heads up —",
            "verified on staging:",
            "thanks!",
        ];
        let bodies = [
            "the latest deployment is live on node primary",
            "compaction finished cleanly with zero warnings",
            "relay throughput hit 320k events/sec in the canary",
            "backup checksum matches sha256 on cloudflare r2",
            "the new dictionary cut wire size by another 15%",
            "waiting for ci to finish before tagging v0.4.2",
            "latency p99 stayed under 1.2ms all morning",
            "привет как дела проверка юникода 🔥",
            "let's sync after standup at 10:30 UTC",
            "restarted worker-03 and queue depth drained",
        ];
        let mut out = Vec::with_capacity(lines * 110);
        let mut ts = 1_760_000_000u64 + (seed & 0xffff);
        for i in 0..lines {
            ts += 1 + (rng.next() % 17);
            let user = users[rng.below(users.len())];
            let chan = channels[rng.below(channels.len())];
            let open = openers[rng.below(openers.len())];
            let body = bodies[rng.below(bodies.len())];
            let line = format!(
                "{{\"id\":{i},\"ts\":{ts},\"ch\":\"{chan}\",\"from\":\"{user}\",\"text\":\"{open} {body}\"}}\n"
            );
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    fn realistic_plain_chat(seed: u64, lines: usize) -> Vec<u8> {
        let mut rng = Rng(seed);
        let names = ["alex", "sam", "jordan", "taylor", "morgan", "casey"];
        let starters = [
            "yeah", "honestly", "wait", "actually", "hey", "ok so", "nah", "lol", "btw",
        ];
        let verbs = [
            "think we should",
            "just saw",
            "forgot to",
            "need to",
            "might",
            "already tried to",
            "can probably",
        ];
        let objects = [
            "check the logs before lunch",
            "ship this fix today",
            "ask the team in #general",
            "run the benchmark again",
            "grab coffee first",
            "look at the PR comments",
            "update the docs tomorrow",
            "test it on linux too",
        ];
        let tails = ["", " lol", " 👍", " tbh", " right?", " asap", "!"];
        let mut out = Vec::with_capacity(lines * 64);
        for _ in 0..lines {
            let name = names[rng.below(names.len())];
            let s = starters[rng.below(starters.len())];
            let v = verbs[rng.below(verbs.len())];
            let o = objects[rng.below(objects.len())];
            let t = tails[rng.below(tails.len())];
            let line = format!("{name}: {s} i {v} {o}{t}\n");
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    fn realistic_diverse_chat(seed: u64, lines: usize) -> Vec<u8> {
        let mut rng = Rng(seed);
        let users = [
            "alice", "bob", "charlie", "diana", "eve", "frank", "grace", "heidi", "ivan", "judy",
            "mallory", "oscar",
        ];
        let words = [
            "the", "be", "to", "of", "and", "a", "in", "that", "have", "i", "it", "for", "not",
            "on", "with", "he", "as", "you", "do", "at", "this", "but", "his", "by", "from",
            "they", "we", "say", "her", "she", "or", "an", "will", "my", "one", "all", "would",
            "there", "their", "what", "so", "up", "out", "if", "about", "who", "get", "which",
            "go", "me", "when", "make", "can", "like", "time", "no", "just", "him", "know", "take",
            "people", "into", "year", "your", "good", "some", "could", "them", "see", "other",
            "than", "then", "now", "look", "only", "come", "its", "over", "think", "also", "back",
            "after", "use", "two", "how", "our", "work", "first", "well", "way", "even", "new",
            "want", "because", "any", "these", "give", "day", "most", "us", "hey", "yeah", "lol",
            "actually", "maybe", "probably", "pretty", "really", "still", "already", "never",
            "always", "server", "deploy", "build", "error", "fixed", "merged", "branch", "commit",
            "query", "cache", "index", "table", "packet", "latency", "memory", "disk", "cluster",
            "config", "status", "alert", "metric", "graph", "trace", "debug", "release", "version",
        ];
        let punct = ["", "", "", ".", "!", "?", "...", " lol", " 👍", " :)"];
        let mut out = Vec::with_capacity(lines * 60);
        for i in 0..lines {
            let user = users[rng.below(users.len())];
            let wc = 4 + rng.below(10);
            let mut msg = String::new();
            for j in 0..wc {
                if j > 0 {
                    msg.push(' ');
                }
                msg.push_str(words[rng.below(words.len())]);
            }
            msg.push_str(punct[rng.below(punct.len())]);
            let line = format!("[{i:04}] <{user}> {msg}\n");
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    #[test]
    fn em_trainer_produces_valid_deterministic_v2_dicts_with_strong_compression() {
        let train_json = realistic_json_chat(0x1111_2222, 600);
        let test_json = realistic_json_chat(0x3333_4444, 600);
        let train_plain = realistic_plain_chat(0x5555_6666, 800);
        let test_plain = realistic_plain_chat(0x7777_8888, 800);
        let train_div = realistic_diverse_chat(0x9999_aaaa, 1200);
        let test_div = realistic_diverse_chat(0xbbbb_cccc, 300);

        let cfg = TrainConfig::default();
        let dict_json = train_chat_dict(&[&train_json], &cfg).unwrap();
        let dict_plain = train_chat_dict(&[&train_plain], &cfg).unwrap();
        let dict_div = train_chat_dict(&[&train_div], &cfg).unwrap();

        // Deterministic output and valid ENODCT v2 headers & tables.
        assert_eq!(dict_json, train_chat_dict(&[&train_json], &cfg).unwrap());
        assert_eq!(dict_plain, train_chat_dict(&[&train_plain], &cfg).unwrap());
        assert_eq!(dict_div, train_chat_dict(&[&train_div], &cfg).unwrap());
        for dict in [&dict_json, &dict_plain, &dict_div] {
            assert!(dict.starts_with(&DICT_V2_MAGIC));
            let parsed = Table::parse_any(dict).unwrap();
            assert_eq!(parsed.classes.len(), CLASSES);
            let copy_id = parsed.phrase_count() - 1;
            assert_eq!(usize::from(parsed.groups[copy_id]), AFTER_COPY);
            assert!(
                parsed.groups[..copy_id]
                    .iter()
                    .all(|&g| usize::from(g) < AFTER_COPY)
            );
            let _ = build(&parsed).unwrap();
        }

        let dicts = Arc::new(DictStore::in_memory(8));
        let id_json = dicts.register_bytes(&dict_json).unwrap();
        let id_plain = dicts.register_bytes(&dict_plain).unwrap();
        let id_div = dicts.register_bytes(&dict_div).unwrap();

        let chat2_json = Chat2::new(Arc::clone(&dicts), Some(id_json));
        let packed_json = chat2_json.encode(&test_json).unwrap();
        let packed_json_fast = chat2_json.encode_fast(&test_json).unwrap();
        assert_eq!(
            chat2_json.decode(&packed_json, test_json.len()).unwrap(),
            test_json
        );
        assert_eq!(
            chat2_json
                .decode(&packed_json_fast, test_json.len())
                .unwrap(),
            test_json
        );
        // Beats greedy baseline (5642 B on held-out JSON).
        assert!(
            packed_json.len() < 5_000,
            "json packed={} should beat baseline 5642",
            packed_json.len()
        );

        let chat2_plain = Chat2::new(Arc::clone(&dicts), Some(id_plain));
        let packed_plain = chat2_plain.encode(&test_plain).unwrap();
        let packed_plain_fast = chat2_plain.encode_fast(&test_plain).unwrap();
        assert_eq!(
            chat2_plain.decode(&packed_plain, test_plain.len()).unwrap(),
            test_plain
        );
        assert_eq!(
            chat2_plain
                .decode(&packed_plain_fast, test_plain.len())
                .unwrap(),
            test_plain
        );
        // Beats greedy baseline (3233 B on held-out PLAIN).
        assert!(
            packed_plain.len() < 2_200,
            "plain packed={} should beat baseline 3233",
            packed_plain.len()
        );

        let chat2_div = Chat2::new(Arc::clone(&dicts), Some(id_div));
        let packed_div = chat2_div.encode(&test_div).unwrap();
        let packed_div_fast = chat2_div.encode_fast(&test_div).unwrap();
        assert_eq!(
            chat2_div.decode(&packed_div, test_div.len()).unwrap(),
            test_div
        );
        assert_eq!(
            chat2_div.decode(&packed_div_fast, test_div.len()).unwrap(),
            test_div
        );
        // Beats or matches greedy baseline (3389 B on held-out DIVERSE).
        assert!(
            packed_div.len() <= 3_389,
            "diverse packed={} should beat or match baseline 3389",
            packed_div.len()
        );
    }

    #[test]
    fn em_trainer_handles_empty_and_lz_heavy_corpora() {
        let cfg = TrainConfig::default();
        let empty_dict = train_chat_dict(&[], &cfg).unwrap();
        assert!(empty_dict.starts_with(&DICT_V2_MAGIC));
        let parsed_empty = Table::parse_any(&empty_dict).unwrap();
        assert_eq!(parsed_empty.phrase_count(), 257);
        let _ = build(&parsed_empty).unwrap();

        // Long repeating alert lines that trigger real LZ77 copies in EM rounds.
        let mut lz_corpus = Vec::new();
        for i in 0..200 {
            let line = format!(
                "{{\"seq\":{i},\"payload\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0123456789abcdefghijklmnopqrstuvwxyz\"}}\n"
            );
            lz_corpus.extend_from_slice(line.as_bytes());
        }
        let lz_dict = train_chat_dict(&[&lz_corpus], &cfg).unwrap();
        let dicts = Arc::new(DictStore::in_memory(4));
        let id = dicts.register_bytes(&lz_dict).unwrap();
        let chat2 = Chat2::new(dicts, Some(id));
        let packed = chat2.encode(&lz_corpus).unwrap();
        assert_eq!(chat2.decode(&packed, lz_corpus.len()).unwrap(), lz_corpus);
        assert!(packed.len() < lz_corpus.len() / 10);
    }
}
