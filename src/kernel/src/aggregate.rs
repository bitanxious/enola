use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::event::{InstanceName, Kind, StreamId, Timestamp};
use crate::filter::{BiTemporalView, FilterError, FilterExpr, QueryBudget};

/// Hard cardinality cap for exact `GroupBy`, `TimeHistogram`, and exact `CountDistinct`.
pub const MAX_AGG_GROUPS: usize = 65_536;
/// Maximum `k` permitted for [`AggregateSpec::TopK`].
pub const MAX_TOPK: usize = 1_000;
/// Minimum internal capacity for Space-Saving `TopK` summaries.
pub const MIN_SPACE_SAVING_CAP: usize = 16;
/// Maximum internal capacity for Space-Saving `TopK` summaries.
pub const MAX_SPACE_SAVING_CAP: usize = 2_000;
/// `HyperLogLog`++ register precision (`2^14 = 16,384` registers, 16 KiB).
pub const HLL_PRECISION: usize = 14;
/// Number of `HyperLogLog`++ registers (`16,384`).
pub const HLL_REGISTERS: usize = 1 << HLL_PRECISION;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// Errors returned while validating or merging aggregate queries and partial states.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AggregateError {
    #[error("{0}")]
    Filter(#[from] FilterError),
    #[error("time histogram bucketMs must be > 0, got {0}")]
    InvalidBucketMs(i64),
    #[error("topK k must be between 1 and {max}, got {k}")]
    InvalidTopK { k: usize, max: usize },
    #[error("cannot merge incompatible partial aggregate variants")]
    IncompatibleMerge,
}

/// Grouping dimension for `GroupBy` and `TopK` aggregations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum GroupField {
    Stream,
    Source,
    Kind,
    Sender,
}

/// Cardinality dimension for `CountDistinct` aggregations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DistinctField {
    Stream,
    Source,
    Kind,
    Sender,
}

/// Typed key identifying one aggregation group or distinct value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
#[non_exhaustive]
pub enum GroupKey {
    Stream(StreamId),
    Source(InstanceName),
    Kind(Kind),
    Sender(i64),
}

/// Supported analytical aggregation operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum AggregateSpec {
    Count,
    GroupBy { field: GroupField },
    TimeHistogram { bucket_ms: i64 },
    TopK { field: GroupField, k: usize },
    CountDistinct { field: DistinctField },
}

impl<'de> Deserialize<'de> for AggregateSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            tag = "op",
            rename_all = "camelCase",
            rename_all_fields = "camelCase",
            deny_unknown_fields
        )]
        enum StrictWire {
            Count {},
            GroupBy { field: GroupField },
            TimeHistogram { bucket_ms: i64 },
            TopK { field: GroupField, k: usize },
            CountDistinct { field: DistinctField },
        }
        Ok(match StrictWire::deserialize(deserializer)? {
            StrictWire::Count {} => Self::Count,
            StrictWire::GroupBy { field } => Self::GroupBy { field },
            StrictWire::TimeHistogram { bucket_ms } => Self::TimeHistogram { bucket_ms },
            StrictWire::TopK { field, k } => Self::TopK { field, k },
            StrictWire::CountDistinct { field } => Self::CountDistinct { field },
        })
    }
}

/// Analytical aggregation query with optional filter, bi-temporal view, and budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateQuery {
    pub spec: AggregateSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FilterExpr>,
    #[serde(default)]
    pub view: BiTemporalView,
    #[serde(default)]
    pub budget: QueryBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sources: Option<Vec<InstanceName>>,
}

/// Single `(key, count)` row in a finalized [`AggregateResult::GroupBy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupCount {
    pub key: GroupKey,
    pub count: u64,
}

/// Single `(bucketStart, count)` bucket in a finalized [`AggregateResult::TimeHistogram`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeBucket {
    pub bucket_start: Timestamp,
    pub count: u64,
}

/// Single heavy-hitter entry in a finalized [`AggregateResult::TopK`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopKItem {
    pub key: GroupKey,
    pub count: u64,
    pub error_bound: u64,
}

/// Finalized user-facing aggregation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum AggregateResult {
    Count {
        count: u64,
    },
    GroupBy {
        groups: Vec<GroupCount>,
        truncated: bool,
    },
    TimeHistogram {
        bucket_ms: i64,
        buckets: Vec<TimeBucket>,
        truncated: bool,
    },
    TopK {
        items: Vec<TopKItem>,
        approximate: bool,
    },
    CountDistinct {
        count: u64,
        approximate: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpaceSavingHeapEntry {
    count: u64,
    key: GroupKey,
}

impl Ord for SpaceSavingHeapEntry {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap keeps the eviction target (smallest count, lexicographically largest key) at peek().
        other
            .count
            .cmp(&self.count)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for SpaceSavingHeapEntry {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Space-Saving heavy-hitter sketch with parallel merge support.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceSaving {
    pub k: usize,
    pub cap: usize,
    #[serde(with = "serde_space_saving_entries")]
    pub entries: HashMap<GroupKey, (u64, u64)>,
    pub approximate: bool,
    #[serde(skip)]
    min_heap: BinaryHeap<SpaceSavingHeapEntry>,
    #[serde(skip)]
    heap_synced: bool,
}

impl PartialEq for SpaceSaving {
    fn eq(&self, other: &Self) -> bool {
        self.k == other.k
            && self.cap == other.cap
            && self.approximate == other.approximate
            && self.entries == other.entries
    }
}

impl Eq for SpaceSaving {}

/// Exact-to-`HyperLogLog`++ cardinality sketch (`p = 14`, 16 KiB registers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistinctSketch {
    Exact(HashSet<GroupKey>),
    Hll14(Box<[u8; HLL_REGISTERS]>),
}

impl Serialize for DistinctSketch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "mode", content = "state", rename_all = "camelCase")]
        enum Wire<'a> {
            Exact(Vec<&'a GroupKey>),
            Hll14(&'a [u8]),
        }
        match self {
            Self::Exact(set) => {
                let mut keys: Vec<&GroupKey> = set.iter().collect();
                keys.sort();
                Wire::Exact(keys).serialize(serializer)
            }
            Self::Hll14(regs) => Wire::Hll14(regs.as_slice()).serialize(serializer),
        }
    }
}

#[derive(Debug)]
struct BoundedExactSet(HashSet<GroupKey>);

impl<'de> Deserialize<'de> for BoundedExactSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ExactVisitor;
        impl<'de> serde::de::Visitor<'de> for ExactVisitor {
            type Value = HashSet<GroupKey>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a sequence of at most {MAX_AGG_GROUPS} distinct keys")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX_AGG_GROUPS);
                let mut set = HashSet::with_capacity(cap);
                let mut seen = 0usize;
                while let Some(key) = seq.next_element::<GroupKey>()? {
                    seen += 1;
                    if seen > MAX_AGG_GROUPS {
                        return Err(serde::de::Error::custom(format!(
                            "exact distinct sketch exceeds limit of {MAX_AGG_GROUPS} entries"
                        )));
                    }
                    set.insert(key);
                }
                Ok(set)
            }
        }
        deserializer.deserialize_seq(ExactVisitor).map(Self)
    }
}

#[derive(Debug)]
struct BoundedHllRegs(Box<[u8; HLL_REGISTERS]>);

impl<'de> Deserialize<'de> for BoundedHllRegs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HllVisitor;
        impl<'de> serde::de::Visitor<'de> for HllVisitor {
            type Value = Box<[u8; HLL_REGISTERS]>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "exactly {HLL_REGISTERS} hll register bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; HLL_REGISTERS] = v.try_into().map_err(|_| {
                    E::custom(format!(
                        "expected {HLL_REGISTERS} hll registers, got {}",
                        v.len()
                    ))
                })?;
                Ok(Box::new(arr))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut regs = Box::new([0u8; HLL_REGISTERS]);
                let mut idx = 0usize;
                while let Some(byte) = seq.next_element::<u8>()? {
                    if idx >= HLL_REGISTERS {
                        return Err(serde::de::Error::custom(format!(
                            "hll registers exceed {HLL_REGISTERS} bytes"
                        )));
                    }
                    regs[idx] = byte;
                    idx += 1;
                }
                if idx != HLL_REGISTERS {
                    return Err(serde::de::Error::custom(format!(
                        "expected {HLL_REGISTERS} hll registers, got {idx}"
                    )));
                }
                Ok(regs)
            }
        }
        deserializer.deserialize_any(HllVisitor).map(Self)
    }
}

impl<'de> Deserialize<'de> for DistinctSketch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "mode", content = "state", rename_all = "camelCase")]
        enum Wire {
            Exact(BoundedExactSet),
            Hll14(BoundedHllRegs),
        }
        match Wire::deserialize(deserializer)? {
            Wire::Exact(BoundedExactSet(set)) => Ok(Self::Exact(set)),
            Wire::Hll14(BoundedHllRegs(regs)) => Ok(Self::Hll14(regs)),
        }
    }
}

/// Commutative monoid state for local and distributed scatter-gather aggregation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum PartialAggregate {
    Count {
        count: u64,
    },
    GroupBy {
        #[serde(with = "serde_group_counts")]
        counts: HashMap<GroupKey, u64>,
        truncated: bool,
    },
    TimeHistogram {
        bucket_ms: i64,
        #[serde(with = "serde_time_buckets")]
        buckets: BTreeMap<i64, u64>,
        truncated: bool,
    },
    TopK {
        sketch: SpaceSaving,
    },
    CountDistinct {
        sketch: DistinctSketch,
    },
}

impl From<DistinctField> for GroupField {
    fn from(field: DistinctField) -> Self {
        match field {
            DistinctField::Stream => Self::Stream,
            DistinctField::Source => Self::Source,
            DistinctField::Kind => Self::Kind,
            DistinctField::Sender => Self::Sender,
        }
    }
}

impl AggregateSpec {
    /// Validates parameters of this aggregation specification.
    pub fn validate(&self) -> Result<(), AggregateError> {
        match *self {
            Self::Count | Self::GroupBy { .. } | Self::CountDistinct { .. } => Ok(()),
            Self::TimeHistogram { bucket_ms } => {
                if bucket_ms <= 0 {
                    return Err(AggregateError::InvalidBucketMs(bucket_ms));
                }
                Ok(())
            }
            Self::TopK { k, .. } => {
                if k == 0 || k > MAX_TOPK {
                    return Err(AggregateError::InvalidTopK { k, max: MAX_TOPK });
                }
                Ok(())
            }
        }
    }
}

impl AggregateQuery {
    /// Validates the aggregation spec and any attached filter expression.
    pub fn validate(&self) -> Result<(), AggregateError> {
        self.spec.validate()?;
        if let Some(expr) = &self.filter {
            expr.validate()?;
        }
        Ok(())
    }

    /// Returns `true` when `source` is allowed by this query's optional `allowed_sources` scope.
    pub fn allows_source(&self, source: &InstanceName) -> bool {
        self.allowed_sources
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|s| s == source))
    }
}

/// Computes the Euclidean bucket start for `ts` and positive `bucket_ms`.
#[inline]
pub fn time_bucket_start(ts: Timestamp, bucket_ms: i64) -> i64 {
    debug_assert!(bucket_ms > 0);
    let ms = ts.as_millis();
    ms.checked_div_euclid(bucket_ms)
        .and_then(|q| q.checked_mul(bucket_ms))
        .unwrap_or(i64::MIN)
}

impl SpaceSaving {
    /// Returns the internal entry capacity used by a Space-Saving sketch sized for `k`.
    pub const fn cap_for_k(k: usize) -> usize {
        let clamped_k = if k < 1 {
            1
        } else if k > MAX_TOPK {
            MAX_TOPK
        } else {
            k
        };
        let doubled = clamped_k.saturating_mul(2);
        if doubled < MIN_SPACE_SAVING_CAP {
            MIN_SPACE_SAVING_CAP
        } else if doubled > MAX_SPACE_SAVING_CAP {
            MAX_SPACE_SAVING_CAP
        } else {
            doubled
        }
    }

    /// Creates an empty Space-Saving sketch sized for `k`.
    pub fn new(k: usize) -> Self {
        let clamped_k = k.clamp(1, MAX_TOPK);
        let cap = Self::cap_for_k(clamped_k);
        Self {
            k: clamped_k,
            cap,
            entries: HashMap::new(),
            approximate: false,
            min_heap: BinaryHeap::new(),
            heap_synced: false,
        }
    }

    /// Builds a sketch seeded with exact top heavy hitters (`error_bound = 0`).
    ///
    /// Marks the sketch `approximate` when `total_distinct` exceeds the retained entry count so
    /// distributed [`Self::merge`] keeps a sound upper bound for excluded keys.
    pub fn from_exact(k: usize, items: Vec<(GroupKey, u64)>, total_distinct: usize) -> Self {
        let clamped_k = k.clamp(1, MAX_TOPK);
        let cap = Self::cap_for_k(clamped_k);
        let mut entries: HashMap<GroupKey, (u64, u64)> =
            HashMap::with_capacity(items.len().min(cap));
        for (key, count) in items {
            if count > 0 {
                entries
                    .entry(key)
                    .and_modify(|(cur, _)| *cur = cur.saturating_add(count))
                    .or_insert((count, 0));
            }
        }
        let observed_distinct = total_distinct.max(entries.len());
        if entries.len() > cap {
            let mut ranked: Vec<(GroupKey, (u64, u64))> = entries.into_iter().collect();
            ranked.sort_unstable_by(|(ka, (ca, _)), (kb, (cb, _))| {
                cb.cmp(ca).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(cap);
            entries = ranked.into_iter().collect();
        }
        let approximate = observed_distinct > entries.len();
        Self {
            k: clamped_k,
            cap,
            entries,
            approximate,
            min_heap: BinaryHeap::new(),
            heap_synced: false,
        }
    }

    /// Observes `weight` occurrences of `key`.
    pub fn observe(&mut self, key: GroupKey, weight: u64) {
        if weight == 0 {
            return;
        }
        if let Some((count, _)) = self.entries.get_mut(&key) {
            *count = count.saturating_add(weight);
            return;
        }
        if self.entries.len() < self.cap {
            if self.heap_synced {
                self.min_heap.push(SpaceSavingHeapEntry {
                    count: weight,
                    key: key.clone(),
                });
            }
            self.entries.insert(key, (weight, 0));
            return;
        }
        if !self.heap_synced || self.min_heap.len() != self.entries.len() {
            self.rebuild_min_heap();
        }
        let Some((evict_key, min_count)) = self.pop_min_entry() else {
            return;
        };
        self.entries.remove(&evict_key);
        let next_count = min_count.saturating_add(weight);
        self.min_heap.push(SpaceSavingHeapEntry {
            count: next_count,
            key: key.clone(),
        });
        self.entries.insert(key, (next_count, min_count));
        self.approximate = true;
    }

    fn rebuild_min_heap(&mut self) {
        self.min_heap.clear();
        self.min_heap.reserve(self.entries.len());
        for (key, &(count, _)) in &self.entries {
            self.min_heap.push(SpaceSavingHeapEntry {
                count,
                key: key.clone(),
            });
        }
        self.heap_synced = true;
    }

    fn pop_min_entry(&mut self) -> Option<(GroupKey, u64)> {
        loop {
            let Some(top) = self.min_heap.pop() else {
                if self.entries.is_empty() {
                    return None;
                }
                self.rebuild_min_heap();
                continue;
            };
            let Some(&(actual_count, _)) = self.entries.get(&top.key) else {
                continue;
            };
            if actual_count == top.count {
                return Some((top.key, actual_count));
            }
            self.min_heap.push(SpaceSavingHeapEntry {
                count: actual_count,
                key: top.key,
            });
        }
    }

    fn eviction_floor(&self) -> u64 {
        if !self.approximate {
            return 0;
        }
        self.entries
            .values()
            .map(|&(count, _)| count)
            .min()
            .unwrap_or(0)
    }

    /// Merges `other` into `self` using the commutative parallel Space-Saving merge rule.
    pub fn merge(&mut self, other: Self) -> Result<(), AggregateError> {
        if self.k != other.k || self.cap != other.cap {
            return Err(AggregateError::IncompatibleMerge);
        }
        if other.entries.is_empty() {
            return Ok(());
        }
        if self.entries.is_empty() {
            *self = other;
            return Ok(());
        }
        let m1 = self.eviction_floor();
        let m2 = other.eviction_floor();
        let mut combined: HashMap<GroupKey, (u64, u64)> =
            HashMap::with_capacity(self.entries.len() + other.entries.len());

        for (key, (c1, e1)) in self.entries.drain() {
            if let Some(&(c2, e2)) = other.entries.get(&key) {
                combined.insert(key, (c1.saturating_add(c2), e1.saturating_add(e2)));
            } else {
                combined.insert(key, (c1.saturating_add(m2), e1.saturating_add(m2)));
            }
        }
        for (key, (c2, e2)) in other.entries {
            combined
                .entry(key)
                .or_insert_with(|| (c2.saturating_add(m1), e2.saturating_add(m1)));
        }

        let mut approx = self.approximate || other.approximate;
        if combined.len() > self.cap {
            let mut ranked: Vec<(GroupKey, (u64, u64))> = combined.into_iter().collect();
            ranked.sort_by(|(ka, (ca, ea)), (kb, (cb, eb))| {
                cb.cmp(ca).then_with(|| ea.cmp(eb)).then_with(|| ka.cmp(kb))
            });
            ranked.truncate(self.cap);
            self.entries = ranked.into_iter().collect();
            approx = true;
        } else {
            self.entries = combined;
        }
        self.approximate = approx;
        self.min_heap.clear();
        self.heap_synced = false;
        Ok(())
    }

    /// Finalizes the top-`k` heavy hitters sorted by descending count then ascending key.
    pub fn finalize(self) -> (Vec<TopKItem>, bool) {
        let mut items: Vec<TopKItem> = self
            .entries
            .into_iter()
            .map(|(key, (count, error_bound))| TopKItem {
                key,
                count,
                error_bound,
            })
            .collect();
        items.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.error_bound.cmp(&b.error_bound))
                .then_with(|| a.key.cmp(&b.key))
        });
        items.truncate(self.k);
        (items, self.approximate)
    }
}

impl Default for DistinctSketch {
    fn default() -> Self {
        Self::Exact(HashSet::new())
    }
}

impl DistinctSketch {
    /// Inserts one distinct `key`, upgrading from exact set to 16 KiB HLL++ above `MAX_AGG_GROUPS`.
    pub fn insert(&mut self, key: GroupKey) {
        match self {
            Self::Exact(set) => {
                if set.contains(&key) {
                    return;
                }
                if set.len() < MAX_AGG_GROUPS {
                    set.insert(key);
                    return;
                }
                let mut regs = Box::new([0u8; HLL_REGISTERS]);
                for existing in set.drain() {
                    hll_add(&mut regs, &existing);
                }
                hll_add(&mut regs, &key);
                *self = Self::Hll14(regs);
            }
            Self::Hll14(regs) => {
                hll_add(regs, &key);
            }
        }
    }

    /// Merges `other` into `self` with exact union or registerwise `max`.
    pub fn merge(&mut self, other: Self) {
        match (self, other) {
            (slot @ Self::Exact(_), Self::Exact(b)) => {
                let needs_upgrade = match slot {
                    Self::Exact(a) => {
                        let mut new_keys = 0usize;
                        for key in &b {
                            if !a.contains(key) {
                                new_keys += 1;
                                if a.len().saturating_add(new_keys) > MAX_AGG_GROUPS {
                                    break;
                                }
                            }
                        }
                        if a.len().saturating_add(new_keys) <= MAX_AGG_GROUPS {
                            a.extend(b);
                            return;
                        }
                        true
                    }
                    Self::Hll14(_) => false,
                };
                if needs_upgrade {
                    let mut regs = Box::new([0u8; HLL_REGISTERS]);
                    if let Self::Exact(a) = slot {
                        for key in a.drain() {
                            hll_add(&mut regs, &key);
                        }
                    }
                    for key in b {
                        hll_add(&mut regs, &key);
                    }
                    *slot = Self::Hll14(regs);
                }
            }
            (slot @ Self::Exact(_), Self::Hll14(mut b_regs)) => {
                if let Self::Exact(a) = slot {
                    for key in a.drain() {
                        hll_add(&mut b_regs, &key);
                    }
                }
                *slot = Self::Hll14(b_regs);
            }
            (Self::Hll14(a_regs), Self::Exact(b)) => {
                for key in b {
                    hll_add(a_regs, &key);
                }
            }
            (Self::Hll14(a_regs), Self::Hll14(b_regs)) => {
                for (dst, &src) in a_regs.iter_mut().zip(b_regs.iter()) {
                    if src > *dst {
                        *dst = src;
                    }
                }
            }
        }
    }

    /// Returns `(estimated_distinct_count, is_approximate)`.
    pub fn finalize(&self) -> (u64, bool) {
        match self {
            Self::Exact(set) => (set.len() as u64, false),
            Self::Hll14(regs) => (hll_estimate(regs), true),
        }
    }
}

impl PartialAggregate {
    /// Returns the monoid identity element for `spec`.
    pub fn identity(spec: AggregateSpec) -> Result<Self, AggregateError> {
        spec.validate()?;
        Ok(match spec {
            AggregateSpec::Count => Self::Count { count: 0 },
            AggregateSpec::GroupBy { .. } => Self::GroupBy {
                counts: HashMap::new(),
                truncated: false,
            },
            AggregateSpec::TimeHistogram { bucket_ms } => Self::TimeHistogram {
                bucket_ms,
                buckets: BTreeMap::new(),
                truncated: false,
            },
            AggregateSpec::TopK { k, .. } => Self::TopK {
                sketch: SpaceSaving::new(k),
            },
            AggregateSpec::CountDistinct { .. } => Self::CountDistinct {
                sketch: DistinctSketch::default(),
            },
        })
    }

    /// Builds a `TopK` partial aggregate seeded with exact heavy hitters (`error_bound = 0`).
    ///
    /// Marks the sketch `approximate` when `total_distinct` exceeds retained capacity so
    /// distributed [`PartialAggregate::merge`] preserves a sound upper bound for excluded keys.
    pub fn from_exact_topk(
        field: GroupField,
        k: usize,
        items: Vec<(GroupKey, u64)>,
        total_distinct: usize,
    ) -> Result<Self, AggregateError> {
        AggregateSpec::TopK { field, k }.validate()?;
        Ok(Self::TopK {
            sketch: SpaceSaving::from_exact(k, items, total_distinct),
        })
    }

    /// Adds `delta` to a `Count` partial aggregate.
    pub fn add_count(&mut self, delta: u64) {
        if let Self::Count { count } = self {
            *count = count.saturating_add(delta);
        }
    }

    /// Adds `(key, delta)` to a `GroupBy`, `TopK`, or `CountDistinct` partial aggregate.
    pub fn add_group(&mut self, key: GroupKey, delta: u64) {
        if delta == 0 {
            return;
        }
        match self {
            Self::GroupBy { counts, truncated } => {
                if let Some(entry) = counts.get_mut(&key) {
                    *entry = entry.saturating_add(delta);
                } else if counts.len() < MAX_AGG_GROUPS {
                    counts.insert(key, delta);
                } else {
                    *truncated = true;
                }
            }
            Self::TopK { sketch } => sketch.observe(key, delta),
            Self::CountDistinct { sketch } => sketch.insert(key),
            Self::Count { .. } | Self::TimeHistogram { .. } => {}
        }
    }

    /// Adds `(ts, delta)` to a `TimeHistogram` partial aggregate.
    pub fn add_time(&mut self, ts: Timestamp, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Self::TimeHistogram {
            bucket_ms,
            buckets,
            truncated,
        } = self
        {
            let start = time_bucket_start(ts, *bucket_ms);
            if let Some(entry) = buckets.get_mut(&start) {
                *entry = entry.saturating_add(delta);
            } else if buckets.len() < MAX_AGG_GROUPS {
                buckets.insert(start, delta);
            } else {
                *truncated = true;
            }
        }
    }

    /// Adds a pre-computed bucket start `(bucket_start, delta)` to a `TimeHistogram`.
    pub fn add_time_bucket(&mut self, bucket_start: i64, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Self::TimeHistogram {
            buckets, truncated, ..
        } = self
        {
            if let Some(entry) = buckets.get_mut(&bucket_start) {
                *entry = entry.saturating_add(delta);
            } else if buckets.len() < MAX_AGG_GROUPS {
                buckets.insert(bucket_start, delta);
            } else {
                *truncated = true;
            }
        }
    }

    /// Commutatively merges `other` into `self`.
    pub fn merge(&mut self, other: Self) -> Result<(), AggregateError> {
        match (self, other) {
            (Self::Count { count: a }, Self::Count { count: b }) => {
                *a = a.saturating_add(b);
                Ok(())
            }
            (
                Self::GroupBy {
                    counts: a,
                    truncated: ta,
                },
                Self::GroupBy {
                    counts: b,
                    truncated: tb,
                },
            ) => {
                *ta |= tb;
                for (key, count) in b {
                    a.entry(key)
                        .and_modify(|cur| *cur = cur.saturating_add(count))
                        .or_insert(count);
                }
                if a.len() > MAX_AGG_GROUPS {
                    let mut ranked: Vec<(GroupKey, u64)> = a.drain().collect();
                    ranked.sort_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
                    ranked.truncate(MAX_AGG_GROUPS);
                    a.extend(ranked);
                    *ta = true;
                }
                Ok(())
            }
            (
                Self::TimeHistogram {
                    bucket_ms: ba,
                    buckets: a,
                    truncated: ta,
                },
                Self::TimeHistogram {
                    bucket_ms: bb,
                    buckets: b,
                    truncated: tb,
                },
            ) => {
                if *ba != bb {
                    return Err(AggregateError::IncompatibleMerge);
                }
                *ta |= tb;
                for (bucket, count) in b {
                    a.entry(bucket)
                        .and_modify(|cur| *cur = cur.saturating_add(count))
                        .or_insert(count);
                }
                while a.len() > MAX_AGG_GROUPS {
                    let _ = a.pop_last();
                    *ta = true;
                }
                Ok(())
            }
            (Self::TopK { sketch: a }, Self::TopK { sketch: b }) => a.merge(b),
            (Self::CountDistinct { sketch: a }, Self::CountDistinct { sketch: b }) => {
                a.merge(b);
                Ok(())
            }
            _ => Err(AggregateError::IncompatibleMerge),
        }
    }

    /// Consumes this partial aggregate and produces the finalized [`AggregateResult`].
    pub fn finalize(self) -> AggregateResult {
        match self {
            Self::Count { count } => AggregateResult::Count { count },
            Self::GroupBy { counts, truncated } => {
                let mut groups: Vec<GroupCount> = counts
                    .into_iter()
                    .map(|(key, count)| GroupCount { key, count })
                    .collect();
                groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
                AggregateResult::GroupBy { groups, truncated }
            }
            Self::TimeHistogram {
                bucket_ms,
                buckets,
                truncated,
            } => {
                let list = buckets
                    .into_iter()
                    .map(|(start, count)| TimeBucket {
                        bucket_start: Timestamp::from_millis(start),
                        count,
                    })
                    .collect();
                AggregateResult::TimeHistogram {
                    bucket_ms,
                    buckets: list,
                    truncated,
                }
            }
            Self::TopK { sketch } => {
                let (items, approximate) = sketch.finalize();
                AggregateResult::TopK { items, approximate }
            }
            Self::CountDistinct { sketch } => {
                let (count, approximate) = sketch.finalize();
                AggregateResult::CountDistinct { count, approximate }
            }
        }
    }
}

fn hash_group_key(key: &GroupKey) -> u64 {
    let mut h = FNV_OFFSET;
    match key {
        GroupKey::Stream(sid) => {
            h = fnv64(h, &[1u8]);
            h = fnv64(h, sid.source.as_bytes());
            h = fnv64(h, &[0u8]);
            h = fnv64(h, sid.stream.as_bytes());
        }
        GroupKey::Source(source) => {
            h = fnv64(h, &[2u8]);
            h = fnv64(h, source.as_bytes());
        }
        GroupKey::Kind(kind) => {
            h = fnv64(h, &[3u8]);
            h = fnv64(h, kind.as_bytes());
        }
        GroupKey::Sender(sender) => {
            h = fnv64(h, &[4u8]);
            h = fnv64(h, &sender.to_le_bytes());
        }
    }
    splitmix64(h)
}

#[inline]
fn fnv64(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hll_add(regs: &mut [u8; HLL_REGISTERS], key: &GroupKey) {
    let h = hash_group_key(key);
    let idx = usize::try_from(h >> (64 - HLL_PRECISION)).unwrap_or(0) & (HLL_REGISTERS - 1);
    let shifted = (h << HLL_PRECISION) | (1u64 << (HLL_PRECISION - 1));
    let rho = u8::try_from(shifted.leading_zeros() + 1).unwrap_or(51);
    if rho > regs[idx] {
        regs[idx] = rho;
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn hll_estimate(regs: &[u8; HLL_REGISTERS]) -> u64 {
    let m = HLL_REGISTERS as f64;
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let mut sum = 0.0_f64;
    let mut zeros = 0u32;
    for &r in regs {
        if r == 0 {
            zeros += 1;
            sum += 1.0;
        } else {
            sum += f64::from_bits(u64::from(1023u32.saturating_sub(u32::from(r))) << 52);
        }
    }
    let raw = alpha * m * m / sum;
    if raw <= 2.5 * m && zeros > 0 {
        return (m * (m / f64::from(zeros)).ln()).round().max(0.0) as u64;
    }
    raw.round().max(0.0) as u64
}

mod serde_time_buckets {
    use super::{BTreeMap, Deserializer, MAX_AGG_GROUPS, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<i64, u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(i64, u64)> = map.iter().map(|(&k, &v)| (k, v)).collect();
        pairs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<i64, u64>, D::Error> {
        struct BucketsVisitor;
        impl<'de> serde::de::Visitor<'de> for BucketsVisitor {
            type Value = BTreeMap<i64, u64>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "at most {MAX_AGG_GROUPS} time histogram buckets")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                let mut seen = 0usize;
                while let Some((bucket, count)) = seq.next_element::<(i64, u64)>()? {
                    seen += 1;
                    if seen > MAX_AGG_GROUPS {
                        return Err(serde::de::Error::custom(format!(
                            "time histogram exceeds limit of {MAX_AGG_GROUPS} buckets"
                        )));
                    }
                    out.insert(bucket, count);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(BucketsVisitor)
    }
}

mod serde_group_counts {
    use super::{Deserializer, GroupKey, HashMap, MAX_AGG_GROUPS, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &HashMap<GroupKey, u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut pairs: Vec<(&GroupKey, u64)> = map.iter().map(|(k, &v)| (k, v)).collect();
        pairs.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));
        pairs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<GroupKey, u64>, D::Error> {
        struct GroupCountsVisitor;
        impl<'de> serde::de::Visitor<'de> for GroupCountsVisitor {
            type Value = HashMap<GroupKey, u64>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "at most {MAX_AGG_GROUPS} group count entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX_AGG_GROUPS);
                let mut out = HashMap::with_capacity(cap);
                let mut seen = 0usize;
                while let Some((key, count)) = seq.next_element::<(GroupKey, u64)>()? {
                    seen += 1;
                    if seen > MAX_AGG_GROUPS {
                        return Err(serde::de::Error::custom(format!(
                            "group counts exceed limit of {MAX_AGG_GROUPS} entries"
                        )));
                    }
                    out.insert(key, count);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(GroupCountsVisitor)
    }
}

mod serde_space_saving_entries {
    use super::{Deserializer, GroupKey, HashMap, MAX_SPACE_SAVING_CAP, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        map: &HashMap<GroupKey, (u64, u64)>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut pairs: Vec<(&GroupKey, u64, u64)> =
            map.iter().map(|(k, &(c, e))| (k, c, e)).collect();
        pairs.sort_by(|(ka, _, _), (kb, _, _)| ka.cmp(kb));
        pairs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<GroupKey, (u64, u64)>, D::Error> {
        struct SpaceSavingVisitor;
        impl<'de> serde::de::Visitor<'de> for SpaceSavingVisitor {
            type Value = HashMap<GroupKey, (u64, u64)>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "at most {MAX_SPACE_SAVING_CAP} space-saving entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX_SPACE_SAVING_CAP);
                let mut out = HashMap::with_capacity(cap);
                let mut seen = 0usize;
                while let Some((key, count, err)) = seq.next_element::<(GroupKey, u64, u64)>()? {
                    seen += 1;
                    if seen > MAX_SPACE_SAVING_CAP {
                        return Err(serde::de::Error::custom(format!(
                            "space-saving entries exceed limit of {MAX_SPACE_SAVING_CAP}"
                        )));
                    }
                    out.insert(key, (count, err));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(SpaceSavingVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_aggregate_monoid_commutativity_and_associativity() {
        let mut a = PartialAggregate::identity(AggregateSpec::GroupBy {
            field: GroupField::Sender,
        })
        .unwrap();
        let mut b = a.clone();
        let mut c = a.clone();
        a.add_group(GroupKey::Sender(1), 10);
        a.add_group(GroupKey::Sender(2), 5);
        b.add_group(GroupKey::Sender(2), 7);
        b.add_group(GroupKey::Sender(3), 4);
        c.add_group(GroupKey::Sender(1), 2);
        c.add_group(GroupKey::Sender(3), 9);

        let mut ab_c = a.clone();
        ab_c.merge(b.clone()).unwrap();
        ab_c.merge(c.clone()).unwrap();

        let mut bc = b.clone();
        bc.merge(c.clone()).unwrap();
        let mut a_bc = a.clone();
        a_bc.merge(bc).unwrap();

        let mut ba_c = b;
        ba_c.merge(a).unwrap();
        ba_c.merge(c).unwrap();

        assert_eq!(ab_c.clone().finalize(), a_bc.finalize());
        assert_eq!(ab_c.finalize(), ba_c.finalize());
    }

    #[test]
    fn time_histogram_handles_negative_and_positive_timestamps() {
        assert_eq!(
            time_bucket_start(Timestamp::from_millis(1_500), 1_000),
            1_000
        );
        assert_eq!(time_bucket_start(Timestamp::from_millis(-1), 1_000), -1_000);
        assert_eq!(
            time_bucket_start(Timestamp::from_millis(-1_000), 1_000),
            -1_000
        );
        assert_eq!(
            time_bucket_start(Timestamp::from_millis(-1_001), 1_000),
            -2_000
        );

        let mut p =
            PartialAggregate::identity(AggregateSpec::TimeHistogram { bucket_ms: 1_000 }).unwrap();
        p.add_time(Timestamp::from_millis(-500), 2);
        p.add_time(Timestamp::from_millis(250), 3);
        p.add_time(Timestamp::from_millis(999), 1);
        let res = p.finalize();
        assert_eq!(
            res,
            AggregateResult::TimeHistogram {
                bucket_ms: 1_000,
                buckets: vec![
                    TimeBucket {
                        bucket_start: Timestamp::from_millis(-1_000),
                        count: 2,
                    },
                    TimeBucket {
                        bucket_start: Timestamp::from_millis(0),
                        count: 4,
                    },
                ],
                truncated: false,
            }
        );
    }

    #[test]
    fn count_distinct_upgrades_to_hll14_with_bounded_error_and_commutative_merge() {
        let mut left = PartialAggregate::identity(AggregateSpec::CountDistinct {
            field: DistinctField::Sender,
        })
        .unwrap();
        let mut right = left.clone();
        for i in 0..40_000i64 {
            left.add_group(GroupKey::Sender(i), 1);
        }
        for i in 20_000..100_000i64 {
            right.add_group(GroupKey::Sender(i), 1);
        }
        let mut lr = left.clone();
        lr.merge(right.clone()).unwrap();
        let mut rl = right;
        rl.merge(left).unwrap();
        assert_eq!(lr, rl);
        match lr.finalize() {
            AggregateResult::CountDistinct { count, approximate } => {
                assert!(approximate);
                let delta = count.abs_diff(100_000);
                assert!(delta < 3_000, "hll estimate {count} too far from 100_000");
            }
            other => panic!("unexpected result {other:?}"),
        }
    }

    #[test]
    fn topk_space_saving_tracks_heavy_hitters_and_merges_commutatively() {
        let mut a = PartialAggregate::identity(AggregateSpec::TopK {
            field: GroupField::Sender,
            k: 3,
        })
        .unwrap();
        let mut b = a.clone();
        for id in 0..100i64 {
            a.add_group(GroupKey::Sender(id), 1);
            b.add_group(GroupKey::Sender(id + 50), 1);
        }
        a.add_group(GroupKey::Sender(7), 500);
        a.add_group(GroupKey::Sender(42), 300);
        b.add_group(GroupKey::Sender(42), 250);
        b.add_group(GroupKey::Sender(99), 400);

        let mut ab = a.clone();
        ab.merge(b.clone()).unwrap();
        let mut ba = b;
        ba.merge(a).unwrap();
        assert_eq!(ab.clone().finalize(), ba.finalize());

        match ab.finalize() {
            AggregateResult::TopK { items, .. } => {
                assert_eq!(items.len(), 3);
                assert_eq!(items[0].key, GroupKey::Sender(42));
                assert_eq!(items[1].key, GroupKey::Sender(7));
                assert_eq!(items[2].key, GroupKey::Sender(99));
            }
            other => panic!("unexpected result {other:?}"),
        }
    }

    #[test]
    fn space_saving_heap_eviction_matches_linear_scan_with_deterministic_ties() {
        let mut linear: HashMap<GroupKey, (u64, u64)> = HashMap::new();
        let mut linear_approx = false;
        let cap = SpaceSaving::cap_for_k(5);
        let mut fast = SpaceSaving::new(5);

        let mut observations: Vec<(GroupKey, u64)> = Vec::new();
        for i in 0..80i64 {
            observations.push((
                GroupKey::Sender(i % 25),
                u64::try_from((i % 3) + 1).unwrap(),
            ));
        }
        for i in (0..120i64).rev() {
            observations.push((GroupKey::Sender(i), 1));
        }
        for i in 0..40i64 {
            observations.push((GroupKey::Sender(i % 10), 2));
        }
        for (key, weight) in observations {
            fast.observe(key.clone(), weight);

            if let Some((count, _)) = linear.get_mut(&key) {
                *count = count.saturating_add(weight);
            } else if linear.len() < cap {
                linear.insert(key, (weight, 0));
            } else if let Some((evict_key, min_count)) = linear
                .iter()
                .min_by(|(ka, (ca, _)), (kb, (cb, _))| ca.cmp(cb).then_with(|| kb.cmp(ka)))
                .map(|(k, &(c, _))| (k.clone(), c))
            {
                linear.remove(&evict_key);
                linear.insert(key, (min_count.saturating_add(weight), min_count));
                linear_approx = true;
            }
            assert_eq!(fast.entries, linear);
            assert_eq!(fast.approximate, linear_approx);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn from_exact_topk_preserves_zero_error_and_sound_distributed_merge() {
        assert!(matches!(
            PartialAggregate::from_exact_topk(GroupField::Sender, 0, Vec::new(), 0),
            Err(AggregateError::InvalidTopK { k: 0, .. })
        ));

        // Exact when total_distinct <= cap.
        let small = PartialAggregate::from_exact_topk(
            GroupField::Sender,
            3,
            vec![
                (GroupKey::Sender(10), 50),
                (GroupKey::Sender(2), 50),
                (GroupKey::Sender(7), 20),
            ],
            3,
        )
        .unwrap();
        assert_eq!(
            small.finalize(),
            AggregateResult::TopK {
                items: vec![
                    TopKItem {
                        key: GroupKey::Sender(2),
                        count: 50,
                        error_bound: 0,
                    },
                    TopKItem {
                        key: GroupKey::Sender(10),
                        count: 50,
                        error_bound: 0,
                    },
                    TopKItem {
                        key: GroupKey::Sender(7),
                        count: 20,
                        error_bound: 0,
                    },
                ],
                approximate: false,
            }
        );

        // Approximate flag set when total_distinct > cap so merge maintains sound error bounds.
        let cap = SpaceSaving::cap_for_k(3);
        let mut left_truth: HashMap<i64, u64> = HashMap::new();
        let mut right_truth: HashMap<i64, u64> = HashMap::new();
        for s in 0..40i64 {
            let ca = if s == 5 {
                200
            } else if s == 12 {
                120
            } else {
                u64::try_from(40 - s).unwrap()
            };
            let cb = if s == 12 {
                150
            } else if s == 30 {
                210
            } else {
                u64::try_from((s % 15) + 1).unwrap()
            };
            left_truth.insert(s, ca);
            right_truth.insert(s, cb);
        }
        let top_vec = |m: &HashMap<i64, u64>| -> Vec<(GroupKey, u64)> {
            let mut v: Vec<(GroupKey, u64)> =
                m.iter().map(|(&k, &c)| (GroupKey::Sender(k), c)).collect();
            v.sort_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
            v.truncate(cap);
            v
        };
        let part_a = PartialAggregate::from_exact_topk(
            GroupField::Sender,
            3,
            top_vec(&left_truth),
            left_truth.len(),
        )
        .unwrap();
        let part_b = PartialAggregate::from_exact_topk(
            GroupField::Sender,
            3,
            top_vec(&right_truth),
            right_truth.len(),
        )
        .unwrap();

        let mut ab = part_a.clone();
        ab.merge(part_b.clone()).unwrap();
        let mut ba = part_b;
        ba.merge(part_a).unwrap();
        assert_eq!(ab.clone().finalize(), ba.finalize());

        let AggregateResult::TopK { items, approximate } = ab.finalize() else {
            panic!("expected TopK result");
        };
        assert!(approximate);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].key, GroupKey::Sender(12));
        assert_eq!(items[0].count, 270);
        assert_eq!(items[0].error_bound, 0);
        for item in &items {
            let GroupKey::Sender(s) = item.key else {
                panic!("expected sender key");
            };
            let truth = left_truth[&s] + right_truth[&s];
            assert!(truth <= item.count);
            assert!(item.count.saturating_sub(item.error_bound) <= truth);
        }
    }

    #[test]
    fn partial_aggregate_deserializers_enforce_collection_caps() {
        use serde::de::IntoDeserializer;
        use serde::de::value::{Error as ValError, SeqDeserializer};

        // 1. SpaceSaving entries cap (MAX_SPACE_SAVING_CAP).
        let ss_ok_iter = (0..MAX_SPACE_SAVING_CAP).map(|i| {
            let de_k = GroupKey::Sender(i64::try_from(i).unwrap());
            (de_k, 1u64, 0u64)
        });
        let parsed = serde_space_saving_entries::deserialize(SeqDeserializer::<_, ValError>::new(
            ss_ok_iter.map(Tuple3De),
        ))
        .unwrap();
        assert_eq!(parsed.len(), MAX_SPACE_SAVING_CAP);

        let ss_over_iter = (0..=MAX_SPACE_SAVING_CAP).map(|i| {
            let de_k = GroupKey::Sender(i64::try_from(i).unwrap());
            (de_k, 1u64, 0u64)
        });
        let ss_over_err = serde_space_saving_entries::deserialize(
            SeqDeserializer::<_, ValError>::new(ss_over_iter.map(Tuple3De)),
        )
        .unwrap_err()
        .to_string();
        assert!(ss_over_err.contains("exceed"), "{ss_over_err}");

        // 2. TimeHistogram buckets cap (MAX_AGG_GROUPS).
        let hist_over = (0..=MAX_AGG_GROUPS).map(|i| Tuple2I64De(i64::try_from(i).unwrap(), 1u64));
        let hist_err =
            serde_time_buckets::deserialize(SeqDeserializer::<_, ValError>::new(hist_over))
                .unwrap_err()
                .to_string();
        assert!(hist_err.contains("exceed"), "{hist_err}");

        // 3. GroupBy counts cap (MAX_AGG_GROUPS).
        let grp_over = (0..=MAX_AGG_GROUPS)
            .map(|i| Tuple2KeyDe(GroupKey::Sender(i64::try_from(i).unwrap()), 1));
        let grp_err =
            serde_group_counts::deserialize(SeqDeserializer::<_, ValError>::new(grp_over))
                .unwrap_err()
                .to_string();
        assert!(grp_err.contains("exceed"), "{grp_err}");

        // 4. DistinctSketch::Exact cap (MAX_AGG_GROUPS).
        let exact_over =
            (0..=MAX_AGG_GROUPS).map(|i| GroupKeyDe(GroupKey::Sender(i64::try_from(i).unwrap())));
        let exact_err =
            BoundedExactSet::deserialize(SeqDeserializer::<_, ValError>::new(exact_over))
                .unwrap_err()
                .to_string();
        assert!(exact_err.contains("exceed"), "{exact_err}");

        // Verify IntoDeserializer usage for exact boundary on TimeHistogram.
        let hist_ok = (0..16i64).map(|i| Tuple2I64De(i, 2u64));
        let buckets =
            serde_time_buckets::deserialize(SeqDeserializer::<_, ValError>::new(hist_ok)).unwrap();
        assert_eq!(buckets.len(), 16);

        let _ = 0u8.into_deserializer() as serde::de::value::U8Deserializer<ValError>;
    }

    struct GroupKeyDe(GroupKey);
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for GroupKeyDe {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for GroupKeyDe {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            let GroupKey::Sender(v) = self.0 else {
                return Err(serde::de::Error::custom("test only supports sender"));
            };
            visitor.visit_map(serde::de::value::MapDeserializer::new(
                [
                    ("type", TagOrVal::Tag("sender")),
                    ("value", TagOrVal::Val(v)),
                ]
                .into_iter(),
            ))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    enum TagOrVal {
        Tag(&'static str),
        Val(i64),
    }
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for TagOrVal {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for TagOrVal {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self {
                Self::Tag(s) => visitor.visit_str(s),
                Self::Val(v) => visitor.visit_i64(v),
            }
        }
        fn deserialize_enum<V: serde::de::Visitor<'de>>(
            self,
            name: &'static str,
            variants: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self {
                Self::Tag(s) => serde::de::value::StrDeserializer::new(s)
                    .deserialize_enum(name, variants, visitor),
                Self::Val(v) => visitor.visit_i64(v),
            }
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct identifier ignored_any
        }
    }

    struct Tuple2I64De(i64, u64);
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for Tuple2I64De {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for Tuple2I64De {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            visitor.visit_seq(serde::de::value::SeqDeserializer::new(
                [NumDe::I(self.0), NumDe::U(self.1)].into_iter(),
            ))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    enum NumDe {
        I(i64),
        U(u64),
        Key(GroupKey),
    }
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for NumDe {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for NumDe {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self {
                Self::I(v) => visitor.visit_i64(v),
                Self::U(v) => visitor.visit_u64(v),
                Self::Key(k) => GroupKeyDe(k).deserialize_any(visitor),
            }
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    struct Tuple2KeyDe(GroupKey, u64);
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for Tuple2KeyDe {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for Tuple2KeyDe {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            visitor.visit_seq(serde::de::value::SeqDeserializer::new(
                [NumDe::Key(self.0), NumDe::U(self.1)].into_iter(),
            ))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    struct Tuple3De((GroupKey, u64, u64));
    impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for Tuple3De {
        type Deserializer = Self;
        fn into_deserializer(self) -> Self {
            self
        }
    }
    impl<'de> Deserializer<'de> for Tuple3De {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            let (k, c, e) = self.0;
            visitor.visit_seq(serde::de::value::SeqDeserializer::new(
                [NumDe::Key(k), NumDe::U(c), NumDe::U(e)].into_iter(),
            ))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }
}
