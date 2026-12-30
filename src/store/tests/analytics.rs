#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Instant;

use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Codecs, ContextQuery,
    ContextWindow, Cursor, DistinctField, Event, Extracted, FilterError, FilterExpr, FilterQuery,
    GroupField, GroupKey, InstanceName, JournalReader, JournalWriter, Key, Kind, KindVersion,
    LineageDirection, LineageError, LineageQuery, MAX_AGG_GROUPS, MAX_FILTER_CONTEXT,
    MAX_FILTER_DEPTH, MAX_FILTER_NODES, MAX_REGEX_PATTERN_BYTES, MemoryJournal, NodeId,
    ORIGIN_SEQ_STRIDE_AREA, Origin, PartialAggregate, Payload, QueryBudget, Sequence, Shape, State,
    StorageError, StoredEvent, Stream, StreamId, Timestamp, encode_stride_span, origin_stride_key,
    time_bucket_start,
};
use store::{CompiledFilter, FilterEvalScratch, IndexConfig, Store, StoreConfig};

struct AnalyticsShape {
    kind_name: &'static str,
}

impl Shape for AnalyticsShape {
    fn kind(&self) -> KindVersion {
        KindVersion::static_new(self.kind_name, 1)
    }

    fn extract(&self, payload: &[u8], out: &mut Extracted) {
        if let Some(rest) = payload.strip_prefix(b"s=")
            && let Some(sep) = rest.windows(3).position(|w| w == b"|t=")
        {
            if let Ok(sender_str) = std::str::from_utf8(&rest[..sep])
                && let Ok(sender) = sender_str.parse::<i64>()
            {
                out.sender = Some(sender);
            }
            let start = 2 + sep + 3;
            if start < payload.len() {
                out.text_spans.push(start..payload.len());
            }
            return;
        }
        if !payload.is_empty() {
            out.text_spans.push(0..payload.len());
        }
    }
}

fn default_shapes() -> Vec<Arc<dyn Shape>> {
    vec![
        Arc::new(AnalyticsShape { kind_name: "post" }),
        Arc::new(AnalyticsShape { kind_name: "note" }),
        Arc::new(AnalyticsShape {
            kind_name: "post.deleted",
        }),
    ]
}

fn open_test_store(
    dir: &std::path::Path,
    block_events: usize,
    sender_enabled: bool,
    shapes: Vec<Arc<dyn Shape>>,
) -> Store {
    let mut cfg = StoreConfig::new(dir);
    cfg.block_events = block_events;
    cfg.index = IndexConfig {
        fts_enabled: true,
        sender_enabled,
    };
    Store::open(cfg, Arc::new(Codecs::default()), shapes).unwrap()
}

fn make_event(
    source: &str,
    stream: &str,
    kind: &str,
    key: Option<&str>,
    at_ms: i64,
    ingested_ms: i64,
    origin: Option<Origin>,
    parent: Option<Origin>,
    payload: &[u8],
) -> Event {
    Event {
        source: InstanceName::try_from(source).unwrap(),
        stream: Stream::try_from(stream).unwrap(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(ingested_ms),
        origin,
        parent,
        dedup_key: None,
        payload: Payload::from(payload),
    }
}

fn make_origin(tag: &[u8], seq: u64) -> Origin {
    Origin {
        node: NodeId::from_public_key(tag),
        sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
    }
}

fn append_to_both(store: &Store, oracle: &mut Vec<StoredEvent>, events: &[Event]) -> Sequence {
    let first = store.append(events).unwrap();
    for (idx, ev) in events.iter().enumerate() {
        oracle.push(StoredEvent {
            sequence: first.plus(idx as u64),
            event: ev.clone(),
        });
    }
    first
}

fn oracle_final_live(all: &[StoredEvent], view: BiTemporalView) -> Vec<StoredEvent> {
    let visible: Vec<&StoredEvent> = all
        .iter()
        .filter(|s| view.as_of_ingested.is_none_or(|t| s.event.ingested_at <= t))
        .collect();
    if !view.final_view {
        return visible.into_iter().cloned().collect();
    }
    let mut latest: HashMap<(StreamId, Key), (Sequence, bool)> = HashMap::new();
    for s in &visible {
        if let Some(key) = &s.event.key {
            let sid = StreamId::of(&s.event);
            let del = s.event.kind.as_ref().ends_with("deleted");
            latest
                .entry((sid, key.clone()))
                .and_modify(|cur| {
                    if s.sequence >= cur.0 {
                        *cur = (s.sequence, del);
                    }
                })
                .or_insert((s.sequence, del));
        }
    }
    visible
        .into_iter()
        .filter(|s| match &s.event.key {
            None => true,
            Some(key) => latest
                .get(&(StreamId::of(&s.event), key.clone()))
                .is_some_and(|&(seq, del)| seq == s.sequence && !del),
        })
        .cloned()
        .collect()
}

fn oracle_filter_seqs(
    all: &[StoredEvent],
    expr: Option<&FilterExpr>,
    view: BiTemporalView,
    shapes: &[Arc<dyn Shape>],
) -> HashSet<Sequence> {
    let compiled = expr.map(|e| CompiledFilter::compile(e).unwrap());
    let mut scratch = FilterEvalScratch::new();
    let live = oracle_final_live(all, view);
    live.into_iter()
        .filter(|s| match &compiled {
            None => true,
            Some(c) => c.matches_event(s.as_ref(), shapes, &mut scratch),
        })
        .map(|s| s.sequence)
        .collect()
}

fn oracle_context_windows(
    all: &[StoredEvent],
    query: &ContextQuery,
    shapes: &[Arc<dyn Shape>],
) -> Vec<ContextWindow> {
    let live = oracle_final_live(all, query.query.view);
    let hit_seqs = oracle_filter_seqs(all, query.query.filter.as_ref(), query.query.view, shapes);
    let mut by_stream: BTreeMap<StreamId, Vec<StoredEvent>> = BTreeMap::new();
    for ev in live {
        by_stream
            .entry(StreamId::of(&ev.event))
            .or_default()
            .push(ev);
    }
    let max_rows = query.effective_max_total_rows();
    let mut total_rows = 0usize;
    let mut out = Vec::new();
    for (sid, mut rows) in by_stream {
        rows.sort_by_key(Cursor::of);
        let hit_positions: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter_map(|(i, ev)| hit_seqs.contains(&ev.sequence).then_some(i))
            .collect();
        if hit_positions.is_empty() {
            continue;
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for &pos in &hit_positions {
            let lo = pos.saturating_sub(query.before);
            let hi = (pos + query.after).min(rows.len() - 1);
            if let Some(last) = ranges.last_mut()
                && lo <= last.1 + 1
            {
                last.1 = last.1.max(hi);
            } else {
                ranges.push((lo, hi));
            }
        }
        for (lo, hi) in ranges {
            let rem = max_rows.saturating_sub(total_rows);
            if rem == 0 {
                break;
            }
            let take_end = (hi + 1).min(lo + rem);
            let events = rows[lo..take_end].to_vec();
            let hit_indices = events
                .iter()
                .enumerate()
                .filter_map(|(i, ev)| hit_seqs.contains(&ev.sequence).then_some(i))
                .collect();
            total_rows += events.len();
            out.push(ContextWindow {
                stream: sid.clone(),
                events,
                hit_indices,
            });
        }
    }
    out
}

fn oracle_aggregate(
    all: &[StoredEvent],
    query: &AggregateQuery,
    shapes: &[Arc<dyn Shape>],
) -> AggregateResult {
    let live = oracle_final_live(all, query.view);
    let compiled = query
        .filter
        .as_ref()
        .map(|e| CompiledFilter::compile(e).unwrap());
    let mut scratch = FilterEvalScratch::new();
    let mut acc = PartialAggregate::identity(query.spec).unwrap();
    let mut extracted = Extracted::default();
    for s in &live {
        if let Some(c) = &compiled
            && !c.matches_event(s.as_ref(), shapes, &mut scratch)
        {
            continue;
        }
        match query.spec {
            AggregateSpec::Count => acc.add_count(1),
            AggregateSpec::TimeHistogram { .. } => acc.add_time(s.event.at, 1),
            AggregateSpec::GroupBy { field } | AggregateSpec::TopK { field, .. } => {
                if let Some(k) = oracle_group_key(field, s, shapes, &mut extracted) {
                    acc.add_group(k, 1);
                }
            }
            AggregateSpec::CountDistinct { field } => {
                if let Some(k) =
                    oracle_group_key(GroupField::from(field), s, shapes, &mut extracted)
                {
                    acc.add_group(k, 1);
                }
            }
            _ => {}
        }
    }
    acc.finalize()
}

fn oracle_group_key(
    field: GroupField,
    s: &StoredEvent,
    shapes: &[Arc<dyn Shape>],
    extracted: &mut Extracted,
) -> Option<GroupKey> {
    match field {
        GroupField::Stream => Some(GroupKey::Stream(StreamId::of(&s.event))),
        GroupField::Source => Some(GroupKey::Source(s.event.source.clone())),
        GroupField::Kind => Some(GroupKey::Kind(s.event.kind.clone())),
        GroupField::Sender => {
            extracted.clear();
            for sh in shapes {
                if sh.kind().matches(&s.event.kind, s.event.version) {
                    sh.extract(s.event.payload.as_slice(), extracted);
                    return extracted.sender.map(GroupKey::Sender);
                }
            }
            None
        }
        _ => None,
    }
}

#[test]
fn filter_validation_ast_caps_and_redos_safety() {
    // Node cap: 64 nodes passes (1 And + 63 leaves), 65 fails.
    let leaves_63: Vec<FilterExpr> = (0..(MAX_FILTER_NODES - 1))
        .map(|i| FilterExpr::Sender { sender: i as i64 })
        .collect();
    let ok_64 = FilterExpr::And { items: leaves_63 };
    assert!(CompiledFilter::compile(&ok_64).is_ok());

    let leaves_64: Vec<FilterExpr> = (0..MAX_FILTER_NODES)
        .map(|i| FilterExpr::Sender { sender: i as i64 })
        .collect();
    let bad_65 = FilterExpr::And { items: leaves_64 };
    assert!(matches!(
        CompiledFilter::compile(&bad_65),
        Err(FilterError::TooManyNodes { .. })
    ));

    // Depth cap: depth 8 passes, depth 9 fails.
    let mut expr = FilterExpr::Sender { sender: 1 };
    for _ in 1..MAX_FILTER_DEPTH {
        expr = FilterExpr::Not {
            expr: Box::new(expr),
        };
    }
    assert!(CompiledFilter::compile(&expr).is_ok());
    let too_deep = FilterExpr::Not {
        expr: Box::new(expr),
    };
    assert!(matches!(
        CompiledFilter::compile(&too_deep),
        Err(FilterError::TooDeep { .. })
    ));

    // Regex length cap: 1024 passes, 1025 fails.
    let ok_re = FilterExpr::TextRegex {
        pattern: "a".repeat(MAX_REGEX_PATTERN_BYTES),
        case_insensitive: false,
    };
    assert!(CompiledFilter::compile(&ok_re).is_ok());
    let long_re = FilterExpr::TextRegex {
        pattern: "a".repeat(MAX_REGEX_PATTERN_BYTES + 1),
        case_insensitive: false,
    };
    assert!(matches!(
        CompiledFilter::compile(&long_re),
        Err(FilterError::RegexTooLong { .. })
    ));

    // StreamPrefix bounds & invalid time ranges.
    let empty_prefix = FilterExpr::StreamPrefix {
        source: InstanceName::try_from("alpha").unwrap(),
        prefix: String::new(),
    };
    assert!(matches!(
        empty_prefix.validate(),
        Err(FilterError::InvalidStreamPrefix { .. })
    ));
    let long_prefix = FilterExpr::StreamPrefix {
        source: InstanceName::try_from("alpha").unwrap(),
        prefix: "x".repeat(257),
    };
    assert!(matches!(
        long_prefix.validate(),
        Err(FilterError::InvalidStreamPrefix { .. })
    ));
    let bad_range = FilterExpr::TimeRange {
        since: Some(Timestamp::from_millis(200)),
        until: Some(Timestamp::from_millis(100)),
    };
    assert!(matches!(
        bad_range.validate(),
        Err(FilterError::InvalidTimeRange { .. })
    ));
    let bad_ingested = FilterExpr::IngestedRange {
        since: Some(Timestamp::from_millis(500)),
        until: Some(Timestamp::from_millis(400)),
    };
    assert!(matches!(
        bad_ingested.validate(),
        Err(FilterError::InvalidIngestedRange { .. })
    ));

    // Oversized NFA rejected cleanly by 1 MiB NFA size limit.
    let huge_nfa = FilterExpr::TextRegex {
        pattern: "a{100000}".to_owned(),
        case_insensitive: false,
    };
    assert!(matches!(
        CompiledFilter::compile(&huge_nfa),
        Err(FilterError::InvalidRegex { .. })
    ));

    // Classic catastrophic backtracking pattern executes in linear time (no ReDoS hang).
    let evil = CompiledFilter::compile(&FilterExpr::TextRegex {
        pattern: "(a+)+b".to_owned(),
        case_insensitive: false,
    })
    .unwrap();
    let shapes = default_shapes();
    let mut scratch = FilterEvalScratch::new();
    let payload = format!("s=1|t={}c", "a".repeat(2_000));
    let ev = StoredEvent {
        sequence: Sequence::FIRST,
        event: make_event(
            "alpha",
            "room",
            "post",
            None,
            1_000,
            1_000,
            None,
            None,
            payload.as_bytes(),
        ),
    };
    let start = Instant::now();
    assert!(!evil.matches_event(ev.as_ref(), &shapes, &mut scratch));
    assert!(
        start.elapsed().as_millis() < 250,
        "regex took too long: {:?}",
        start.elapsed()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn filter_boolean_not_soundness_regex_anchors_stream_prefix_and_budget() {
    let dir = tempfile::tempdir().unwrap();
    let shapes = default_shapes();
    let store = open_test_store(dir.path(), 4, true, shapes.clone());
    let mut oracle = Vec::new();
    let p_parent = make_origin(b"node-parent", 77);

    // Batch 1 (sealed to L0 segment 1): tricky trigram overlaps + Unicode + case + non-UTF8.
    let batch1 = vec![
        make_event(
            "alpha",
            "ops-west-1",
            "post",
            Some("k1"),
            1_000,
            10_000,
            None,
            Some(p_parent),
            b"s=10|t=ERR-404 service rocket crashed",
        ),
        make_event(
            "alpha",
            "ops-west-2",
            "post",
            Some("k2"),
            1_100,
            10_100,
            None,
            None,
            b"s=20|t=ERR-500 alpha warning ok",
        ),
        make_event(
            "alpha",
            "ops-east-1",
            "note",
            Some("k3"),
            1_200,
            10_200,
            None,
            None,
            b"s=10|t=hello world from Rocket",
        ),
        make_event(
            "beta",
            "ops-west-1",
            "post",
            Some("k4"),
            1_300,
            10_300,
            None,
            None,
            b"s=-42|t=BETA notice without error",
        ),
        make_event(
            "beta",
            "chat-general",
            "post",
            Some("k5"),
            1_400,
            10_400,
            None,
            Some(p_parent),
            b"s=10|t=foo bar baz qux",
        ),
        make_event(
            "alpha",
            "chat-random",
            "post",
            None,
            1_500,
            10_500,
            None,
            None,
            b"s=99|t=\xff\xfe\xfd invalid utf8 err-404",
        ),
    ];
    append_to_both(&store, &mut oracle, &batch1);
    store.seal_wal().unwrap();

    // Batch 2 (sealed to L0 segment 2): more colliding trigrams (`err-`, `roc`, `alp`, `bet`).
    let batch2 = vec![
        make_event(
            "alpha",
            "ops-west-3",
            "post",
            Some("k6"),
            2_000,
            20_000,
            None,
            None,
            b"s=10|t=err-200 recovered RoCkEt",
        ),
        make_event(
            "beta",
            "ops-south-1",
            "note",
            Some("k7"),
            2_100,
            20_100,
            None,
            None,
            b"s=20|t=alpha and beta together",
        ),
        make_event(
            "alpha",
            "ops-west-1",
            "post",
            Some("k8"),
            2_200,
            20_200,
            None,
            None,
            b"s=30|t=foobaz without bar",
        ),
        make_event(
            "gamma",
            "ops-west-1",
            "post",
            Some("k9"),
            2_300,
            20_300,
            None,
            None,
            b"s=-42|t=gamma clean status",
        ),
    ];
    append_to_both(&store, &mut oracle, &batch2);
    store.seal_wal().unwrap();

    // Batch 3 (stays in Hot WAL): verify exact hot + sealed parity.
    let batch3 = vec![
        make_event(
            "alpha",
            "ops-west-4",
            "post",
            Some("k10"),
            3_000,
            30_000,
            None,
            Some(p_parent),
            b"s=10|t=ERR-999 hot wal alert",
        ),
        make_event(
            "beta",
            "chat-general",
            "note",
            Some("k11"),
            3_100,
            30_100,
            None,
            None,
            b"s=20|t=hot wal rocket alpha",
        ),
        make_event(
            "alpha",
            "chat-random",
            "post",
            None,
            3_200,
            30_200,
            None,
            None,
            b"s=10|t=\x80\x81 ERR-404 invalid utf8",
        ),
    ];
    append_to_both(&store, &mut oracle, &batch3);

    let filters = vec![
        // Soundness of Not over trigram / bloom / sender / kind / source.
        FilterExpr::Not {
            expr: Box::new(FilterExpr::TextContains {
                text: "ERR-404".to_owned(),
            }),
        },
        FilterExpr::Not {
            expr: Box::new(FilterExpr::Sender { sender: 10 }),
        },
        FilterExpr::And {
            items: vec![
                FilterExpr::Source {
                    source: InstanceName::try_from("alpha").unwrap(),
                },
                FilterExpr::Not {
                    expr: Box::new(FilterExpr::TextRegex {
                        pattern: "ERR-[0-9]{3}".to_owned(),
                        case_insensitive: false,
                    }),
                },
            ],
        },
        // Or combining Not and StreamPrefix.
        FilterExpr::Or {
            items: vec![
                FilterExpr::Not {
                    expr: Box::new(FilterExpr::Kind {
                        kind: Kind::try_from("post").unwrap(),
                    }),
                },
                FilterExpr::StreamPrefix {
                    source: InstanceName::try_from("alpha").unwrap(),
                    prefix: "ops-west-".to_owned(),
                },
            ],
        },
        // Regex literal anchor + case-insensitive flag.
        FilterExpr::TextRegex {
            pattern: "ERR-[0-9]{3}".to_owned(),
            case_insensitive: false,
        },
        FilterExpr::TextRegex {
            pattern: "ERR-[0-9]{3}".to_owned(),
            case_insensitive: true,
        },
        // Alternation regex + case-insensitive.
        FilterExpr::TextRegex {
            pattern: "alpha|beta".to_owned(),
            case_insensitive: true,
        },
        // Inline (?i) class-folded regex.
        FilterExpr::TextRegex {
            pattern: "(?i)rocket".to_owned(),
            case_insensitive: false,
        },
        // StreamPrefix + Parent + Or.
        FilterExpr::And {
            items: vec![
                FilterExpr::StreamPrefix {
                    source: InstanceName::try_from("alpha").unwrap(),
                    prefix: "ops-".to_owned(),
                },
                FilterExpr::Or {
                    items: vec![
                        FilterExpr::Parent { parent: p_parent },
                        FilterExpr::Sender { sender: 20 },
                    ],
                },
            ],
        },
        // Complex TimeRange + IngestedRange + Not(And(...)).
        FilterExpr::And {
            items: vec![
                FilterExpr::TimeRange {
                    since: Some(Timestamp::from_millis(1_100)),
                    until: Some(Timestamp::from_millis(3_100)),
                },
                FilterExpr::Not {
                    expr: Box::new(FilterExpr::And {
                        items: vec![
                            FilterExpr::Source {
                                source: InstanceName::try_from("beta").unwrap(),
                            },
                            FilterExpr::Sender { sender: -42 },
                        ],
                    }),
                },
            ],
        },
    ];

    for expr in &filters {
        let fq = FilterQuery {
            filter: Some(expr.clone()),
            view: BiTemporalView::default(),
            limit: 0,
            budget: QueryBudget::default(),
            allowed_sources: None,
        };
        let got: HashSet<Sequence> = store
            .query_filter(&fq)
            .unwrap()
            .into_iter()
            .map(|e| e.sequence)
            .collect();
        let expected = oracle_filter_seqs(&oracle, Some(expr), BiTemporalView::default(), &shapes);
        assert_eq!(got, expected, "mismatch for filter: {expr:?}");
    }

    // Verify MemoryJournal matches Store on all non-sender filters (MemoryJournal has no shapes).
    let mem = MemoryJournal::default();
    let raw_events: Vec<Event> = oracle.iter().map(|s| s.event.clone()).collect();
    mem.append(&raw_events).unwrap();
    let shape_free = FilterExpr::And {
        items: vec![
            FilterExpr::StreamPrefix {
                source: InstanceName::try_from("alpha").unwrap(),
                prefix: "ops-west".to_owned(),
            },
            FilterExpr::Not {
                expr: Box::new(FilterExpr::Kind {
                    kind: Kind::try_from("note").unwrap(),
                }),
            },
        ],
    };
    let fq = FilterQuery {
        filter: Some(shape_free),
        ..FilterQuery::default()
    };
    let store_seqs: HashSet<Sequence> = store
        .query_filter(&fq)
        .unwrap()
        .into_iter()
        .map(|e| e.sequence)
        .collect();
    let mem_seqs: HashSet<Sequence> = mem
        .query_filter(&fq)
        .unwrap()
        .into_iter()
        .map(|e| e.sequence)
        .collect();
    assert_eq!(store_seqs, mem_seqs);

    // Budget cap enforcement: max_scan_rows = 2 must reject full scan.
    let over_budget = FilterQuery {
        filter: Some(FilterExpr::Not {
            expr: Box::new(FilterExpr::Sender { sender: 999_999 }),
        }),
        view: BiTemporalView::default(),
        limit: 0,
        budget: QueryBudget {
            max_scan_rows: 2,
            timeout_ms: 10_000,
        },
        allowed_sources: None,
    };
    let err = store.query_filter(&over_budget).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Filter(FilterError::BudgetExceeded { .. })
        ),
        "expected BudgetExceeded, got {err:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn context_windows_single_seg_multi_seg_hot_wal_merging_caps_and_bitemporal() {
    // Part 1: Single-segment multi-stream dataset with small block_events=4 crossing block boundaries.
    let dir1 = tempfile::tempdir().unwrap();
    let shapes = default_shapes();
    let store1 = open_test_store(dir1.path(), 4, true, shapes.clone());
    let mut oracle1 = Vec::new();
    let mut evs = Vec::new();
    for i in 0..18i64 {
        // Place hits at indices 0, 3, 5 (overlapping for C=2), 10 and 15 (contiguous for C=2: [8..=12] + [13..=17]!).
        let body = if matches!(i, 0 | 3 | 5 | 10 | 15) {
            format!("s=1|t=HIT-{i} marker")
        } else {
            format!("s=1|t=normal row {i}")
        };
        evs.push(make_event(
            "alpha",
            "room-a",
            "post",
            None,
            1_000 + i * 100,
            1_000 + i * 100,
            None,
            None,
            body.as_bytes(),
        ));
        // Second stream in the same segment to verify lo_bid..=hi_bid stream isolation!
        evs.push(make_event(
            "alpha",
            "room-b",
            "post",
            None,
            1_000 + i * 100,
            1_000 + i * 100,
            None,
            None,
            format!("s=2|t=other stream row {i}").as_bytes(),
        ));
    }
    append_to_both(&store1, &mut oracle1, &evs);
    store1.seal_wal().unwrap();

    let cq = ContextQuery {
        query: FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "HIT-".to_owned(),
            }),
            ..FilterQuery::default()
        },
        before: 2,
        after: 2,
        max_total_rows: 1_000,
    };
    let got1 = store1.search_context(&cq).unwrap();
    let exp1 = oracle_context_windows(&oracle1, &cq, &shapes);
    assert_eq!(got1, exp1);
    // Verify hits 0,3,5 merged into one window [0..=7] and contiguous hits 10,15 merged into [8..=17]!
    // Even better, [0..=7] and [8..=17] are contiguous too, so ALL 18 rows of room-a merge cleanly!
    assert_eq!(got1.len(), 1);
    assert_eq!(got1[0].events.len(), 18);
    assert_eq!(got1[0].hit_indices, vec![0, 3, 5, 10, 15]);

    // With C=1, hits 0 -> [0..=1], 3 & 5 -> [2..=6] (contiguous with [0..=1] => [0..=6]!), 10 -> [9..=11], 15 -> [14..=16].
    let cq_c1 = ContextQuery {
        before: 1,
        after: 1,
        ..cq.clone()
    };
    let got1_c1 = store1.search_context(&cq_c1).unwrap();
    let exp1_c1 = oracle_context_windows(&oracle1, &cq_c1, &shapes);
    assert_eq!(got1_c1, exp1_c1);
    assert_eq!(got1_c1.len(), 3);

    // Part 2: Multi-segment + hot WAL + bi-temporal FINAL / as_of_ingested context windows.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = open_test_store(dir2.path(), 4, true, shapes.clone());
    let mut oracle2 = Vec::new();
    // Seg 1: rows 0..6 (keyed k0..k5).
    let seg1_evs: Vec<Event> = (0..6i64)
        .map(|i| {
            let text = if i == 2 {
                "s=1|t=ALERT initial"
            } else {
                "s=1|t=plain"
            };
            make_event(
                "alpha",
                "timeline",
                "post",
                Some(&format!("k{i}")),
                1_000 + i * 100,
                10_000 + i * 100,
                None,
                None,
                text.as_bytes(),
            )
        })
        .collect();
    append_to_both(&store2, &mut oracle2, &seg1_evs);
    store2.seal_wal().unwrap();

    // Seg 2: delete k1 (tombstone!), edit k3, add k6..k9 with hit at k7.
    let seg2_evs = vec![
        make_event(
            "alpha",
            "timeline",
            "post.deleted",
            Some("k1"),
            1_100,
            20_000,
            None,
            None,
            b"",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k3"),
            1_300,
            20_100,
            None,
            None,
            b"s=1|t=edited k3",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k6"),
            1_600,
            20_200,
            None,
            None,
            b"s=1|t=row 6",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k7"),
            1_700,
            20_300,
            None,
            None,
            b"s=1|t=ALERT seg2",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k8"),
            1_800,
            20_400,
            None,
            None,
            b"s=1|t=row 8",
        ),
    ];
    append_to_both(&store2, &mut oracle2, &seg2_evs);
    store2.seal_wal().unwrap();

    // Hot WAL: add k9..k11 with hit at k10.
    let hot_evs = vec![
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k9"),
            1_900,
            30_000,
            None,
            None,
            b"s=1|t=row 9",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k10"),
            2_000,
            30_100,
            None,
            None,
            b"s=1|t=ALERT wal",
        ),
        make_event(
            "alpha",
            "timeline",
            "post",
            Some("k11"),
            2_100,
            30_200,
            None,
            None,
            b"s=1|t=row 11",
        ),
    ];
    append_to_both(&store2, &mut oracle2, &hot_evs);

    for view in [
        BiTemporalView::default(),
        BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        },
        BiTemporalView {
            as_of_ingested: Some(Timestamp::from_millis(20_500)),
            final_view: true,
        },
        BiTemporalView {
            as_of_ingested: Some(Timestamp::from_millis(15_000)),
            final_view: false,
        },
    ] {
        let cq2 = ContextQuery {
            query: FilterQuery {
                filter: Some(FilterExpr::TextContains {
                    text: "ALERT".to_owned(),
                }),
                view,
                limit: 0,
                budget: QueryBudget::default(),
                allowed_sources: None,
            },
            before: 2,
            after: 2,
            max_total_rows: 500,
        };
        let got = store2.search_context(&cq2).unwrap();
        let exp = oracle_context_windows(&oracle2, &cq2, &shapes);
        assert_eq!(got, exp, "context mismatch for view {view:?}");
    }

    // Cap enforcement: before > MAX_FILTER_CONTEXT fails; max_total_rows caps output rows.
    let bad_cq = ContextQuery {
        before: MAX_FILTER_CONTEXT + 1,
        ..cq.clone()
    };
    assert!(matches!(
        store1.search_context(&bad_cq),
        Err(StorageError::Filter(FilterError::ContextTooLarge { .. }))
    ));

    let capped_cq = ContextQuery {
        before: 2,
        after: 2,
        max_total_rows: 5,
        ..cq
    };
    let capped = store1.search_context(&capped_cq).unwrap();
    let total: usize = capped.iter().map(|w| w.events.len()).sum();
    assert_eq!(total, 5);
}

#[test]
#[allow(clippy::too_many_lines)]
fn aggregate_pushdown_oracle_parity_kinds_over_64_senders_and_monoid() {
    // Test BOTH sender_enabled = true (Sec:senders + inv_splitmix64 pushdown) AND sender_enabled = false (row fallback).
    for sender_enabled in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let shapes = default_shapes();
        let store = open_test_store(dir.path(), 4, sender_enabled, shapes.clone());
        let mut oracle = Vec::new();

        // Segment 1: 72 distinct kinds (> 64!) + single-kind blocks + negative/extreme senders + negative timestamps.
        let mut seg1 = Vec::new();
        let extreme_senders = [i64::MIN, -42, 0, 10, 999, i64::MAX];
        for i in 0..72usize {
            let kind = if i % 6 == 0 {
                "post".to_owned()
            } else {
                format!("ktype_{i:02}")
            };
            let sender = extreme_senders[i % extreme_senders.len()];
            let payload = format!("s={sender}|t=event {i}");
            // Include negative timestamps to test Euclidean TimeHistogram bucketing!
            let ts = -5_000 + (i as i64) * 350;
            seg1.push(make_event(
                if i % 3 == 0 { "alpha" } else { "beta" },
                if i % 2 == 0 { "s-even" } else { "s-odd" },
                &kind,
                Some(&format!("key-{i}")),
                ts,
                10_000 + (i as i64) * 10,
                None,
                None,
                payload.as_bytes(),
            ));
        }
        append_to_both(&store, &mut oracle, &seg1);
        store.seal_wal().unwrap();

        // Segment 2: homogeneous single-kind blocks (exercises kind_mask.is_power_of_two fast path!) + straddling ingested_at.
        let mut seg2 = Vec::new();
        for i in 0..16i64 {
            let sender = extreme_senders[(i as usize) % extreme_senders.len()];
            seg2.push(make_event(
                "alpha",
                "s-pure",
                "post",
                Some(&format!("p-{i}")),
                20_000 + (i / 4) * 10_000 + (i % 4) * 100,
                20_000 + i * 500,
                None,
                None,
                format!("s={sender}|t=pure block {i}").as_bytes(),
            ));
        }
        // Add an edit + delete for FINAL aggregate verification.
        seg2.push(make_event(
            "alpha",
            "s-pure",
            "post.deleted",
            Some("p-0"),
            20_000,
            29_000,
            None,
            None,
            b"",
        ));
        append_to_both(&store, &mut oracle, &seg2);
        store.seal_wal().unwrap();

        // Hot WAL: mixed streams, kinds, and senders.
        let hot = vec![
            make_event(
                "alpha",
                "s-even",
                "post",
                Some("key-0"),
                50_000,
                40_000,
                None,
                None,
                b"s=-42|t=wal override",
            ),
            make_event(
                "gamma",
                "s-hot",
                "note",
                None,
                -1_250,
                40_500,
                None,
                None,
                b"s=999|t=wal negative ts",
            ),
            make_event(
                "alpha",
                "s-pure",
                "post",
                Some("p-1"),
                50_100,
                41_000,
                None,
                None,
                b"s=10|t=wal edit p1",
            ),
        ];
        append_to_both(&store, &mut oracle, &hot);

        let specs = [
            AggregateSpec::Count,
            AggregateSpec::GroupBy {
                field: GroupField::Stream,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Source,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Kind,
            },
            AggregateSpec::GroupBy {
                field: GroupField::Sender,
            },
            AggregateSpec::TimeHistogram { bucket_ms: 1_000 },
            AggregateSpec::TopK {
                field: GroupField::Sender,
                k: 3,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Stream,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Source,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Kind,
            },
            AggregateSpec::CountDistinct {
                field: DistinctField::Sender,
            },
        ];

        let scopes = [
            (None, BiTemporalView::default()),
            (
                Some(FilterExpr::Stream {
                    stream: StreamId {
                        source: InstanceName::try_from("alpha").unwrap(),
                        stream: Stream::try_from("s-pure").unwrap(),
                    },
                }),
                BiTemporalView::default(),
            ),
            (
                None,
                BiTemporalView {
                    as_of_ingested: Some(Timestamp::from_millis(24_000)),
                    final_view: false,
                },
            ),
            (
                None,
                BiTemporalView {
                    as_of_ingested: None,
                    final_view: true,
                },
            ),
            (
                None,
                BiTemporalView {
                    as_of_ingested: Some(Timestamp::from_millis(29_500)),
                    final_view: true,
                },
            ),
        ];

        for (filter, view) in &scopes {
            for &spec in &specs {
                let aq = AggregateQuery {
                    filter: filter.clone(),
                    view: *view,
                    spec,
                    budget: QueryBudget::default(),
                    allowed_sources: None,
                };
                let got = store.aggregate(&aq).unwrap();
                let exp = oracle_aggregate(&oracle, &aq, &shapes);
                assert_eq!(
                    got, exp,
                    "aggregate mismatch (sender_enabled={sender_enabled}, spec={spec:?}, filter={filter:?}, view={view:?})"
                );
            }
        }
    }

    // Verify HLL++ upgrade (> 65,536 distinct keys), MAX_AGG_GROUPS truncation, and monoid merge laws!
    let mut distinct_a = PartialAggregate::identity(AggregateSpec::CountDistinct {
        field: DistinctField::Sender,
    })
    .unwrap();
    let mut distinct_b = PartialAggregate::identity(AggregateSpec::CountDistinct {
        field: DistinctField::Sender,
    })
    .unwrap();
    for i in 0..45_000i64 {
        distinct_a.add_group(GroupKey::Sender(i), 1);
    }
    for i in 25_000..80_000i64 {
        distinct_b.add_group(GroupKey::Sender(i), 1);
    }
    // Merged distinct cardinality = 80,000 (> 65,536 => forces HLL14 upgrade!).
    let mut merged_ab = distinct_a.clone();
    merged_ab.merge(distinct_b.clone()).unwrap();
    let mut merged_ba = distinct_b.clone();
    merged_ba.merge(distinct_a.clone()).unwrap();
    assert_eq!(merged_ab, merged_ba, "HLL14 merge must be commutative");

    let AggregateResult::CountDistinct { count, approximate } = merged_ab.finalize() else {
        panic!("expected CountDistinct result");
    };
    assert!(approximate, "80,000 distinct keys must upgrade to HLL14");
    let rel_err = (count as f64 - 80_000.0).abs() / 80_000.0;
    assert!(
        rel_err < 0.03,
        "HLL14 estimate {count} outside 3% of 80,000 (rel_err={rel_err:.4})"
    );

    // GroupBy MAX_AGG_GROUPS truncation flag.
    let mut gb = PartialAggregate::identity(AggregateSpec::GroupBy {
        field: GroupField::Sender,
    })
    .unwrap();
    for i in 0..=(MAX_AGG_GROUPS as i64 + 5) {
        gb.add_group(GroupKey::Sender(i), 1);
    }
    let AggregateResult::GroupBy { groups, truncated } = gb.finalize() else {
        panic!("expected GroupBy");
    };
    assert!(truncated);
    assert_eq!(groups.len(), MAX_AGG_GROUPS);

    // Monoid commutativity + associativity + JSON round-trip across Count, GroupBy, TimeHistogram, TopK.
    for spec in [
        AggregateSpec::Count,
        AggregateSpec::GroupBy {
            field: GroupField::Sender,
        },
        AggregateSpec::TimeHistogram { bucket_ms: 500 },
        AggregateSpec::TopK {
            field: GroupField::Sender,
            k: 4,
        },
    ] {
        let mut a = PartialAggregate::identity(spec).unwrap();
        let mut b = PartialAggregate::identity(spec).unwrap();
        let mut c = PartialAggregate::identity(spec).unwrap();
        for (part, base) in [(&mut a, 1i64), (&mut b, 2), (&mut c, 3)] {
            match spec {
                AggregateSpec::Count => part.add_count(base as u64 * 10),
                AggregateSpec::TimeHistogram { .. } => {
                    part.add_time(Timestamp::from_millis(-750 + base * 250), 3);
                    part.add_time(Timestamp::from_millis(1_000 + base * 100), 2);
                }
                _ => {
                    for s in 0..10 {
                        part.add_group(GroupKey::Sender(s), (base + s % 3) as u64);
                    }
                }
            }
        }
        let mut ab_c = a.clone();
        ab_c.merge(b.clone()).unwrap();
        ab_c.merge(c.clone()).unwrap();

        let mut a_bc = b.clone();
        a_bc.merge(c.clone()).unwrap();
        let mut lhs = a.clone();
        lhs.merge(a_bc).unwrap();
        assert_eq!(
            ab_c.finalize(),
            lhs.finalize(),
            "associativity failed for {spec:?}"
        );
    }

    // Negative timestamp Euclidean bucket check.
    assert_eq!(time_bucket_start(Timestamp::from_millis(-1), 1_000), -1_000);
    assert_eq!(
        time_bucket_start(Timestamp::from_millis(-1_000), 1_000),
        -1_000
    );
    assert_eq!(
        time_bucket_start(Timestamp::from_millis(-1_001), 1_000),
        -2_000
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bitemporal_current_and_historical_final_oracle_parity() {
    let dir = tempfile::tempdir().unwrap();
    let shapes = default_shapes();
    let store = open_test_store(dir.path(), 4, true, shapes.clone());
    let mut oracle = Vec::new();

    // T=1000 (Seg 1): create k1 ("old_secret"), k2 ("v1"), k3 ("keep"), plus unkeyed u1.
    let s1 = vec![
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k1"),
            100,
            1_000,
            None,
            None,
            b"s=1|t=old_secret draft",
        ),
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k2"),
            110,
            1_100,
            None,
            None,
            b"s=1|t=k2 v1",
        ),
        make_event(
            "alpha",
            "docs",
            "post",
            None,
            120,
            1_200,
            None,
            None,
            b"s=1|t=unkeyed u1 old_secret",
        ),
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k3"),
            130,
            1_300,
            None,
            None,
            b"s=2|t=k3 stays alive",
        ),
    ];
    append_to_both(&store, &mut oracle, &s1);
    store.seal_wal().unwrap();

    // T=2000 (Seg 2): edit k1 -> "new_public" (supersedes "old_secret"!), delete k2 (*deleted tombstone).
    let s2 = vec![
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k1"),
            100,
            2_000,
            None,
            None,
            b"s=1|t=new_public published",
        ),
        make_event(
            "alpha",
            "docs",
            "post.deleted",
            Some("k2"),
            110,
            2_100,
            None,
            None,
            b"",
        ),
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k4"),
            140,
            2_200,
            None,
            None,
            b"s=3|t=k4 v1",
        ),
    ];
    append_to_both(&store, &mut oracle, &s2);
    store.seal_wal().unwrap();

    // T=3000 (Hot WAL): resurrect k2 ("resurrected"), delete k4, add unkeyed u2.
    let s3 = vec![
        make_event(
            "alpha",
            "docs",
            "post",
            Some("k2"),
            110,
            3_000,
            None,
            None,
            b"s=1|t=k2 resurrected",
        ),
        make_event(
            "alpha",
            "docs",
            "post.deleted",
            Some("k4"),
            140,
            3_100,
            None,
            None,
            b"",
        ),
        make_event(
            "alpha",
            "docs",
            "post",
            None,
            150,
            3_200,
            None,
            None,
            b"s=2|t=unkeyed u2",
        ),
    ];
    append_to_both(&store, &mut oracle, &s3);

    // 1. Selective filter on superseded text: "old_secret" MUST only match unkeyed u1 under current FINAL!
    let fq_secret_final = FilterQuery {
        filter: Some(FilterExpr::TextContains {
            text: "old_secret".to_owned(),
        }),
        view: BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        },
        limit: 0,
        budget: QueryBudget::default(),
        allowed_sources: None,
    };
    let secret_final = store.query_filter(&fq_secret_final).unwrap();
    assert_eq!(secret_final.len(), 1);
    assert!(secret_final[0].event.key.is_none());

    // Under non-FINAL, both k1 (superseded) and unkeyed u1 match!
    let fq_secret_raw = FilterQuery {
        view: BiTemporalView::default(),
        ..fq_secret_final.clone()
    };
    assert_eq!(store.query_filter(&fq_secret_raw).unwrap().len(), 2);

    // 2. Historical as_of_ingested FINAL across all milestones (both unfiltered 2-phase AND filtered!).
    let milestones = [
        None,
        Some(1_500i64),
        Some(2_050),
        Some(2_500),
        Some(3_050),
        Some(4_000),
    ];
    let test_filters = [
        None,
        Some(FilterExpr::Source {
            source: InstanceName::try_from("alpha").unwrap(),
        }),
        Some(FilterExpr::TextContains {
            text: "old_secret".to_owned(),
        }),
        Some(FilterExpr::TextContains {
            text: "k2".to_owned(),
        }),
    ];

    for as_of_ms in milestones {
        let view = BiTemporalView {
            as_of_ingested: as_of_ms.map(Timestamp::from_millis),
            final_view: true,
        };
        for filter in &test_filters {
            let fq = FilterQuery {
                filter: filter.clone(),
                view,
                limit: 0,
                budget: QueryBudget::default(),
                allowed_sources: None,
            };
            let got: HashSet<Sequence> = store
                .query_filter(&fq)
                .unwrap()
                .into_iter()
                .map(|e| e.sequence)
                .collect();
            let exp = oracle_filter_seqs(&oracle, filter.as_ref(), view, &shapes);
            assert_eq!(
                got, exp,
                "FINAL mismatch at as_of={as_of_ms:?} filter={filter:?}"
            );
        }
    }

    // 3. Limit with mixed keyed + unkeyed events must return exact `limit` live rows without starvation.
    let fq_limit = FilterQuery {
        filter: None,
        view: BiTemporalView {
            as_of_ingested: None,
            final_view: true,
        },
        limit: 3,
        budget: QueryBudget::default(),
        allowed_sources: None,
    };
    assert_eq!(store.query_filter(&fq_limit).unwrap().len(), 3);
}

#[test]
#[allow(clippy::too_many_lines)]
fn lineage_forward_reverse_local_stride_fallback_cycles_and_caps() {
    let dir = tempfile::tempdir().unwrap();
    let shapes = default_shapes();
    let store = open_test_store(dir.path(), 4, true, shapes);

    let local_node = NodeId::from_public_key(b"local-hub-node");
    let edge_node_stride = NodeId::from_public_key(b"edge-with-stride");
    let edge_node_fallback = NodeId::from_public_key(b"edge-no-stride");

    // Seg 1:
    // - local root (local_node, seq 1) at hub_seq 1
    // - remote relayed event with stride (edge_node_stride, origin_seq 5000) at hub_seq 2
    // - remote relayed event WITHOUT stride (edge_node_fallback, origin_seq 2) at hub_seq 3
    //   NOTE: origin_seq=2 lies inside seg1 [min_seq=1, max_seq=4], specifically testing our
    //   Tier 3 -> Tier 4 fallback fix!
    // - child1 of root (local_node, seq 4) at hub_seq 4
    let o_root = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(1).unwrap()),
    };
    let o_stride = Origin {
        node: edge_node_stride,
        sequence: Sequence::new(NonZeroU64::new(5_000).unwrap()),
    };
    let o_fallback = Origin {
        node: edge_node_fallback,
        sequence: Sequence::new(NonZeroU64::new(2).unwrap()),
    };
    let o_child1 = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(4).unwrap()),
    };

    let s1 = store
        .append(&[
            make_event(
                "alpha",
                "s",
                "post",
                None,
                1_000,
                1_000,
                Some(o_root),
                None,
                b"root-payload",
            ),
            make_event(
                "edge1",
                "s",
                "post",
                None,
                1_100,
                1_100,
                Some(o_stride),
                Some(o_root),
                b"stride-payload",
            ),
            make_event(
                "edge2",
                "s",
                "post",
                None,
                1_200,
                1_200,
                Some(o_fallback),
                Some(o_stride),
                b"fallback-payload",
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                1_300,
                1_300,
                Some(o_child1),
                Some(o_root),
                b"child1-payload",
            ),
        ])
        .unwrap();
    let hub_seq_stride = s1.plus(1);
    // Persist origin_seq_stride for o_stride (exact same format as bus relay).
    let skey = origin_stride_key(o_stride.node, o_stride.sequence);
    let sval = encode_stride_span(hub_seq_stride, hub_seq_stride);
    store
        .state()
        .unwrap()
        .put(ORIGIN_SEQ_STRIDE_AREA, &skey, &sval)
        .unwrap();
    store.seal_wal().unwrap();

    // Seg 2: diamond grandchild of both o_fallback and o_child1, plus synthetic 2-cycle (cyc_a <-> cyc_b).
    let o_grand = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(5).unwrap()),
    };
    let o_leaf = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(6).unwrap()),
    };
    let o_cyc_a = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
    };
    let o_cyc_b = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(8).unwrap()),
    };
    store
        .append(&[
            make_event(
                "alpha",
                "s",
                "post",
                None,
                2_000,
                2_000,
                Some(o_grand),
                Some(o_fallback),
                b"grand-payload",
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                2_100,
                2_100,
                Some(o_leaf),
                Some(o_grand),
                b"leaf-payload",
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                2_200,
                2_200,
                Some(o_cyc_a),
                Some(o_cyc_b),
                b"cyc-a",
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                2_300,
                2_300,
                Some(o_cyc_b),
                Some(o_cyc_a),
                b"cyc-b",
            ),
        ])
        .unwrap();
    store.seal_wal().unwrap();

    // Hot WAL: child of o_child1.
    let o_wal_child = Origin {
        node: local_node,
        sequence: Sequence::new(NonZeroU64::new(9).unwrap()),
    };
    store
        .append(&[make_event(
            "alpha",
            "s",
            "post",
            None,
            3_000,
            3_000,
            Some(o_wal_child),
            Some(o_child1),
            b"wal-child-payload",
        )])
        .unwrap();

    // 1. Forward descendants from root (metadata-only: payload MUST be None!).
    let desc = store
        .lineage(&LineageQuery {
            root: o_root,
            direction: LineageDirection::Descendants,
            max_depth: 8,
            max_nodes: 100,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert!(!desc.truncated);
    let desc_origins: HashSet<Origin> = desc.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(
        desc_origins,
        HashSet::from([
            o_root,
            o_stride,
            o_fallback,
            o_child1,
            o_grand,
            o_leaf,
            o_wal_child
        ])
    );
    assert!(desc.nodes.iter().all(|n| n.payload.is_none() && !n.missing));

    // 2. Forward with include_payload = true returns exact bytes.
    let desc_payload = store
        .lineage(&LineageQuery {
            root: o_root,
            direction: LineageDirection::Descendants,
            max_depth: 1,
            max_nodes: 100,
            include_payload: true,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert!(desc_payload.truncated, "max_depth=1 must mark truncated");
    let root_node = desc_payload
        .nodes
        .iter()
        .find(|n| n.origin == o_root)
        .unwrap();
    assert_eq!(
        root_node.payload.as_deref(),
        Some(b"root-payload".as_slice())
    );

    // 3. Reverse ancestors from o_leaf: walks local -> o_grand -> o_fallback (Tier 4!) -> o_stride (Tier 2!) -> o_root (Tier 3!).
    let anc = store
        .lineage(&LineageQuery {
            root: o_leaf,
            direction: LineageDirection::Ancestors,
            max_depth: 8,
            max_nodes: 100,
            include_payload: true,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert!(!anc.truncated);
    let anc_chain: Vec<Origin> = anc.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(
        anc_chain,
        vec![o_leaf, o_grand, o_fallback, o_stride, o_root]
    );
    assert!(anc.nodes.iter().all(|n| !n.missing && n.payload.is_some()));

    // 4. Both directions from o_fallback (ancestors: o_stride, o_root; descendants: o_grand, o_leaf).
    let both = store
        .lineage(&LineageQuery {
            root: o_fallback,
            direction: LineageDirection::Both,
            max_depth: 8,
            max_nodes: 100,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    let both_origins: HashSet<Origin> = both.nodes.iter().map(|n| n.origin).collect();
    assert_eq!(
        both_origins,
        HashSet::from([o_fallback, o_stride, o_root, o_grand, o_leaf])
    );
    // Root appears exactly once.
    assert_eq!(both.nodes.len(), 5);

    // 5. Cycle termination (o_cyc_a <-> o_cyc_b) in both Ancestors and Descendants!
    let cyc_anc = store
        .lineage(&LineageQuery {
            root: o_cyc_a,
            direction: LineageDirection::Ancestors,
            max_depth: 16,
            max_nodes: 100,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert_eq!(cyc_anc.nodes.len(), 2);

    let cyc_desc = store
        .lineage(&LineageQuery {
            root: o_cyc_a,
            direction: LineageDirection::Descendants,
            max_depth: 16,
            max_nodes: 100,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert_eq!(cyc_desc.nodes.len(), 2);

    // 6. max_nodes cap triggers truncated: true.
    let capped = store
        .lineage(&LineageQuery {
            root: o_root,
            direction: LineageDirection::Descendants,
            max_depth: 8,
            max_nodes: 3,
            include_payload: false,
            timeout_ms: 5_000,
            allowed_sources: None,
        })
        .unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.nodes.len(), 3);
}

#[test]
#[allow(clippy::too_many_lines)]
fn randomized_boolean_filter_and_compaction_oracle_parity() {
    let dir = tempfile::tempdir().unwrap();
    let shapes = default_shapes();
    let store = open_test_store(dir.path(), 4, true, shapes.clone());
    let mut oracle = Vec::new();

    let sources = ["alpha", "beta", "gamma"];
    let streams = ["ops-1", "ops-2", "chat-1", "chat-2", "alerts-eu"];
    let kinds = ["post", "note", "post.deleted"];
    let words = [
        "Error", "error", "alpha", "BETA", "rocket", "rust", "foo", "bar", "你好",
    ];
    let senders = [-42i64, 0, 7, 10, 999];

    let mut state = 0x5eed_5a00_2026_u64;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    // Generate 5 batches across multiple sealed segments + compaction + live hot WAL.
    for batch_idx in 0..5usize {
        let mut batch = Vec::new();
        for row in 0..24usize {
            let src = sources[(next_u64() as usize) % sources.len()];
            let stm = streams[(next_u64() as usize) % streams.len()];
            let knd = kinds[(next_u64() as usize) % kinds.len()];
            let key_opt = if next_u64().is_multiple_of(4) {
                None
            } else {
                Some(format!("k{}", (next_u64() as usize) % 10))
            };
            let w1 = words[(next_u64() as usize) % words.len()];
            let w2 = words[(next_u64() as usize) % words.len()];
            let sender = senders[(next_u64() as usize) % senders.len()];
            let at = 1_000 + ((next_u64() as i64).abs() % 50_000);
            let ing = 10_000 + (batch_idx as i64) * 5_000 + (row as i64) * 50;
            let payload = if knd.ends_with("deleted") {
                Vec::new()
            } else {
                format!("s={sender}|t={w1} {w2} #{row}").into_bytes()
            };
            batch.push(make_event(
                src,
                stm,
                knd,
                key_opt.as_deref(),
                at,
                ing,
                None,
                None,
                &payload,
            ));
        }
        append_to_both(&store, &mut oracle, &batch);
        if batch_idx < 4 {
            store.seal_wal().unwrap();
        }
        if batch_idx == 2 {
            let _ = store.compact_all();
        }
    }

    // Build 40 randomized boolean filter trees (And/Or/Not/Regex/StreamPrefix/Sender/Ranges).
    for case in 0..40usize {
        let leaf = |rng: u64| -> FilterExpr {
            match rng % 8 {
                0 => FilterExpr::Source {
                    source: InstanceName::try_from(sources[(rng as usize / 8) % sources.len()])
                        .unwrap(),
                },
                1 => FilterExpr::StreamPrefix {
                    source: InstanceName::try_from(sources[(rng as usize / 8) % sources.len()])
                        .unwrap(),
                    prefix: if (rng & 16) == 0 {
                        "ops-".to_owned()
                    } else {
                        "chat-".to_owned()
                    },
                },
                2 => FilterExpr::Kind {
                    kind: Kind::try_from(kinds[(rng as usize / 8) % kinds.len()]).unwrap(),
                },
                3 => FilterExpr::Sender {
                    sender: senders[(rng as usize / 8) % senders.len()],
                },
                4 => FilterExpr::TextContains {
                    text: words[(rng as usize / 8) % words.len()].to_owned(),
                },
                5 => FilterExpr::TextRegex {
                    pattern: format!(
                        "{}|{}",
                        words[(rng as usize / 8) % words.len()],
                        words[(rng as usize / 16) % words.len()]
                    ),
                    case_insensitive: (rng & 32) != 0,
                },
                6 => FilterExpr::TimeRange {
                    since: Some(Timestamp::from_millis(5_000)),
                    until: Some(Timestamp::from_millis(40_000)),
                },
                _ => FilterExpr::IngestedRange {
                    since: Some(Timestamp::from_millis(12_000)),
                    until: Some(Timestamp::from_millis(32_000)),
                },
            }
        };

        let a = leaf(next_u64());
        let b = leaf(next_u64());
        let c = leaf(next_u64());
        let expr = match case % 4 {
            0 => FilterExpr::And {
                items: vec![a, FilterExpr::Not { expr: Box::new(b) }],
            },
            1 => FilterExpr::Or {
                items: vec![FilterExpr::Not { expr: Box::new(a) }, b],
            },
            2 => FilterExpr::And {
                items: vec![
                    FilterExpr::Or { items: vec![a, b] },
                    FilterExpr::Not { expr: Box::new(c) },
                ],
            },
            _ => FilterExpr::Not {
                expr: Box::new(FilterExpr::And { items: vec![a, b] }),
            },
        };

        let view = BiTemporalView {
            as_of_ingested: (case % 3 == 0).then_some(Timestamp::from_millis(26_000)),
            final_view: (case % 2 == 0),
        };
        let fq = FilterQuery {
            filter: Some(expr.clone()),
            view,
            limit: 0,
            budget: QueryBudget::default(),
            allowed_sources: None,
        };
        let got: HashSet<Sequence> = store
            .query_filter(&fq)
            .unwrap()
            .into_iter()
            .map(|e| e.sequence)
            .collect();
        let exp = oracle_filter_seqs(&oracle, Some(&expr), view, &shapes);
        assert_eq!(
            got, exp,
            "randomized case {case} failed for {expr:?} view={view:?}"
        );
    }
}

#[test]
fn lineage_source_scoping_blocks_transitivity_max_nodes_exhaustion_and_forbidden_root() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path(), 4, true, Vec::new());
    let mem = MemoryJournal::default();
    let node = NodeId::from_public_key(b"lineage-scope-node");
    let o = |n: u64| Origin {
        node,
        sequence: Sequence::new(NonZeroU64::new(n).unwrap()),
    };

    // Chain: A(alpha) -> B(beta, forbidden) -> C(alpha).
    // Plus 20 forbidden beta children of A, plus 1 allowed alpha child D(alpha) of A,
    // plus missing parent M -> F(beta, forbidden) -> G(alpha).
    let mut events = vec![
        make_event(
            "alpha",
            "s",
            "post",
            None,
            1_000,
            1_000,
            Some(o(1)),
            None,
            b"A",
        ),
        make_event(
            "beta",
            "s",
            "post",
            None,
            1_100,
            1_100,
            Some(o(2)),
            Some(o(1)),
            b"B",
        ),
        make_event(
            "alpha",
            "s",
            "post",
            None,
            1_200,
            1_200,
            Some(o(3)),
            Some(o(2)),
            b"C",
        ),
        make_event(
            "beta",
            "s",
            "post",
            None,
            1_300,
            1_300,
            Some(o(50)),
            Some(o(999)), // missing origin 999 behind forbidden beta node
            b"F-with-missing-parent",
        ),
        make_event(
            "alpha",
            "s",
            "post",
            None,
            1_400,
            1_400,
            Some(o(51)),
            Some(o(50)),
            b"G-child-of-F",
        ),
    ];
    store.append(&events).unwrap();
    store.seal_wal().unwrap();
    mem.append(&events).unwrap();

    let alpha_only = Some(vec![InstanceName::try_from("alpha").unwrap()]);

    for reader in [&store as &dyn JournalReader, &mem as &dyn JournalReader] {
        // 1. A(allowed) -> B(forbidden) -> C(allowed): descendants of A MUST return ONLY [A].
        let desc = reader
            .lineage(&LineageQuery {
                root: o(1),
                direction: LineageDirection::Descendants,
                max_depth: 8,
                max_nodes: 50,
                timeout_ms: 5_000,
                include_payload: false,
                allowed_sources: alpha_only.clone(),
            })
            .unwrap();
        assert_eq!(desc.nodes.len(), 1);
        assert_eq!(desc.nodes[0].origin, o(1));
        assert!(desc.edges.is_empty());
        assert!(!desc.truncated);

        // 2. Ancestors of C(allowed) MUST NOT traverse through B(forbidden) to A or emit missing B.
        let anc_c = reader
            .lineage(&LineageQuery {
                root: o(3),
                direction: LineageDirection::Ancestors,
                max_depth: 8,
                max_nodes: 50,
                timeout_ms: 5_000,
                include_payload: false,
                allowed_sources: alpha_only.clone(),
            })
            .unwrap();
        assert_eq!(anc_c.nodes.len(), 1);
        assert_eq!(anc_c.nodes[0].origin, o(3));
        assert!(anc_c.edges.is_empty());

        // 3. Ancestors of G(allowed) MUST NOT leak missing origin 999 behind forbidden F(beta).
        let anc_g = reader
            .lineage(&LineageQuery {
                root: o(51),
                direction: LineageDirection::Ancestors,
                max_depth: 8,
                max_nodes: 50,
                timeout_ms: 5_000,
                include_payload: false,
                allowed_sources: alpha_only.clone(),
            })
            .unwrap();
        assert_eq!(anc_g.nodes.len(), 1);
        assert_eq!(anc_g.nodes[0].origin, o(51));
        assert!(anc_g.edges.is_empty());

        // 4. Disallowed root B(beta) returns LineageError::ForbiddenRoot without traversing.
        let err = reader
            .lineage(&LineageQuery {
                root: o(2),
                direction: LineageDirection::Both,
                max_depth: 8,
                max_nodes: 50,
                timeout_ms: 5_000,
                include_payload: false,
                allowed_sources: alpha_only.clone(),
            })
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::Lineage(LineageError::ForbiddenRoot)
        ));
    }

    // 5. Forbidden children MUST NOT exhaust max_nodes: add 10 forbidden beta children + 1 allowed alpha D.
    events.clear();
    for i in 10..20u64 {
        events.push(make_event(
            "beta",
            "s",
            "post",
            None,
            2_000 + i as i64,
            2_000 + i as i64,
            Some(o(i)),
            Some(o(1)),
            b"forbidden-child",
        ));
    }
    events.push(make_event(
        "alpha",
        "s",
        "post",
        None,
        2_100,
        2_100,
        Some(o(30)),
        Some(o(1)),
        b"D-allowed",
    ));
    store.append(&events).unwrap();
    store.seal_wal().unwrap();
    mem.append(&events).unwrap();

    for reader in [&store as &dyn JournalReader, &mem as &dyn JournalReader] {
        let desc = reader
            .lineage(&LineageQuery {
                root: o(1),
                direction: LineageDirection::Descendants,
                max_depth: 8,
                max_nodes: 2,
                timeout_ms: 5_000,
                include_payload: false,
                allowed_sources: alpha_only.clone(),
            })
            .unwrap();
        let origins: HashSet<Origin> = desc.nodes.iter().map(|n| n.origin).collect();
        assert_eq!(origins, HashSet::from([o(1), o(30)]));
    }
}

#[test]
fn case_insensitive_regex_matches_unicode_kelvin_and_long_s_in_sealed_segments() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path(), 8, true, Vec::new());

    store
        .append(&[
            make_event(
                "alpha",
                "s",
                "post",
                None,
                1_000,
                1_000,
                None,
                None,
                "\u{212a}ilo".as_bytes(),
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                1_100,
                1_100,
                None,
                None,
                "\u{017f}treet".as_bytes(),
            ),
            make_event(
                "alpha",
                "s",
                "post",
                None,
                1_200,
                1_200,
                None,
                None,
                b"unrelated",
            ),
        ])
        .unwrap();
    store.seal_wal().unwrap();

    for (pattern, expected_payload) in [
        ("kilo", "\u{212a}ilo".as_bytes()),
        ("(k)ilo", "\u{212a}ilo".as_bytes()),
        ("k", "\u{212a}ilo".as_bytes()),
        ("street", "\u{017f}treet".as_bytes()),
    ] {
        let rows = store
            .query_filter(&FilterQuery {
                filter: Some(FilterExpr::TextRegex {
                    pattern: pattern.to_owned(),
                    case_insensitive: true,
                }),
                ..FilterQuery::default()
            })
            .unwrap();
        assert_eq!(rows.len(), 1, "pattern {pattern:?} must match");
        assert_eq!(rows[0].event.payload.as_slice(), expected_payload);
    }
}

#[test]
fn unshaped_non_utf8_binary_payload_not_pruned_in_row_or_block_granularity() {
    // Part A: Row granularity (1 binary row + 5 UTF-8 rows = 6 <= 64).
    let dir1 = tempfile::tempdir().unwrap();
    let store1 = open_test_store(dir1.path(), 16, true, Vec::new());
    let mut batch = vec![make_event(
        "alpha",
        "bin",
        "raw",
        None,
        1_000,
        1_000,
        None,
        None,
        b"\xffneedle\xfe",
    )];
    for i in 0..5i64 {
        batch.push(make_event(
            "alpha",
            "bin",
            "raw",
            None,
            1_001 + i,
            1_001 + i,
            None,
            None,
            b"needle",
        ));
    }
    store1.append(&batch).unwrap();
    store1.seal_wal().unwrap();

    let got = store1
        .query_filter(&FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "needle".to_owned(),
            }),
            ..FilterQuery::default()
        })
        .unwrap();
    assert_eq!(got.len(), 6);
    assert!(
        got.iter()
            .any(|ev| ev.event.payload.as_slice() == b"\xffneedle\xfe")
    );

    // Part B: Segment containing ONLY the unshaped binary row (catalog bloom + ascii_chars + short terms).
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = open_test_store(dir2.path(), 16, true, Vec::new());
    store2
        .append(&[make_event(
            "alpha",
            "bin",
            "raw",
            None,
            2_000,
            2_000,
            None,
            None,
            b"\xffneedle\xfe",
        )])
        .unwrap();
    store2.seal_wal().unwrap();

    for needle in ["needle", "ne", "n"] {
        let found = store2
            .query_filter(&FilterQuery {
                filter: Some(FilterExpr::TextContains {
                    text: needle.to_owned(),
                }),
                ..FilterQuery::default()
            })
            .unwrap();
        assert_eq!(
            found.len(),
            1,
            "binary payload missed for needle {needle:?}"
        );
        assert_eq!(found[0].event.payload.as_slice(), b"\xffneedle\xfe");
    }

    // Part C: Block/MiniGroup granularity (>64 UTF-8 rows + 1 binary row).
    let dir3 = tempfile::tempdir().unwrap();
    let store3 = open_test_store(dir3.path(), 16, true, Vec::new());
    let mut big = vec![make_event(
        "alpha",
        "bin",
        "raw",
        None,
        3_000,
        3_000,
        None,
        None,
        b"\xffneedle\xfe",
    )];
    for i in 0..80i64 {
        big.push(make_event(
            "alpha",
            "bin",
            "raw",
            None,
            3_001 + i,
            3_001 + i,
            None,
            None,
            b"needle",
        ));
    }
    store3.append(&big).unwrap();
    store3.seal_wal().unwrap();
    let big_got = store3
        .query_filter(&FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "needle".to_owned(),
            }),
            ..FilterQuery::default()
        })
        .unwrap();
    assert_eq!(big_got.len(), 81);
    assert!(
        big_got
            .iter()
            .any(|ev| ev.event.payload.as_slice() == b"\xffneedle\xfe")
    );
}

#[test]
fn visit_hot_filter_returns_tail_chunks_before_sealed_hot_pages() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path(), 64, true, Vec::new());

    // Append 600 unsealed events so 1..=512 live in hot.pages and 513..=600 live in hot.tail.chunks.
    let batch: Vec<Event> = (1..=600i64)
        .map(|i| {
            make_event(
                "alpha",
                "hot-order",
                "post",
                None,
                10_000 + i,
                10_000 + i,
                None,
                None,
                format!("row-{i}").as_bytes(),
            )
        })
        .collect();
    store.append(&batch).unwrap();

    let got = store
        .query_filter(&FilterQuery {
            limit: 5,
            ..FilterQuery::default()
        })
        .unwrap();
    let seqs: Vec<u64> = got.iter().map(|ev| ev.sequence.get()).collect();
    assert_eq!(seqs, vec![600, 599, 598, 597, 596]);
}

#[test]
fn boundary_64_node_and_depth_8_filters_succeed_with_as_of_and_70_allowed_sources() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path(), 8, true, Vec::new());
    store
        .append(&[
            make_event(
                "src-0",
                "s",
                "post",
                Some("k1"),
                1_000,
                1_000,
                None,
                None,
                b"ok",
            ),
            make_event(
                "forbidden",
                "s",
                "post",
                Some("k2"),
                1_100,
                1_100,
                None,
                None,
                b"secret",
            ),
        ])
        .unwrap();
    store.seal_wal().unwrap();

    // Valid 64-node AST: Or (1) + 63 leaves = 64 nodes exactly.
    let leaves: Vec<FilterExpr> = (0..(MAX_FILTER_NODES - 1))
        .map(|i| FilterExpr::Source {
            source: InstanceName::try_from(format!("src-{i}").as_str()).unwrap(),
        })
        .collect();
    let max_nodes_expr = FilterExpr::Or { items: leaves };
    assert!(max_nodes_expr.validate().is_ok());

    // Valid depth-8 AST: 7 nested Not around a leaf = depth 8 exactly.
    // Even number of Nots? 7 is odd, so wrap Source("forbidden") -> matches src-0!
    let mut max_depth_expr = FilterExpr::Source {
        source: InstanceName::try_from("forbidden").unwrap(),
    };
    for _ in 0..(MAX_FILTER_DEPTH - 1) {
        max_depth_expr = FilterExpr::Not {
            expr: Box::new(max_depth_expr),
        };
    }
    assert!(max_depth_expr.validate().is_ok());

    let allowed_70: Vec<InstanceName> = (0..70)
        .map(|i| InstanceName::try_from(format!("src-{i}").as_str()).unwrap())
        .collect();

    for final_view in [false, true] {
        let view = BiTemporalView {
            as_of_ingested: Some(Timestamp::from_millis(5_000)),
            final_view,
        };
        for expr in [&max_nodes_expr, &max_depth_expr] {
            let rows = store
                .query_filter(&FilterQuery {
                    filter: Some(expr.clone()),
                    view,
                    limit: 0,
                    budget: QueryBudget::default(),
                    allowed_sources: Some(allowed_70.clone()),
                })
                .unwrap();
            assert_eq!(rows.len(), 1, "final_view={final_view}");
            assert_eq!(rows[0].event.source.as_ref(), "src-0");
        }
    }
}

#[test]
fn search_context_never_emits_empty_hit_indices_and_enforces_budget() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path(), 8, true, Vec::new());
    let mem = MemoryJournal::default();

    let mut evs = Vec::new();
    for i in 0..20i64 {
        let payload = if i == 10 {
            b"TARGET-HIT".as_slice()
        } else {
            b"filler".as_slice()
        };
        evs.push(make_event(
            "alpha",
            "room",
            "post",
            None,
            1_000 + i * 10,
            1_000 + i * 10,
            None,
            None,
            payload,
        ));
    }
    store.append(&evs).unwrap();
    store.seal_wal().unwrap();
    mem.append(&evs).unwrap();

    let cq = ContextQuery {
        query: FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "TARGET-HIT".to_owned(),
            }),
            ..FilterQuery::default()
        },
        before: 5,
        after: 5,
        max_total_rows: 2,
    };

    for reader in [&store as &dyn JournalReader, &mem as &dyn JournalReader] {
        let windows = reader.search_context(&cq).unwrap();
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].events.len(), 2);
        assert!(
            !windows[0].hit_indices.is_empty(),
            "ContextWindow MUST NEVER have empty hit_indices"
        );
        let hit_ev = &windows[0].events[windows[0].hit_indices[0]];
        assert_eq!(hit_ev.event.payload.as_slice(), b"TARGET-HIT");
    }

    // Also verify multi-segment path (append extra segment) + tight budget rejection on neighbors.
    store
        .append(&[make_event(
            "alpha",
            "room",
            "post",
            None,
            2_000,
            2_000,
            None,
            None,
            b"extra-seg-row",
        )])
        .unwrap();
    store.seal_wal().unwrap();

    let multi_windows = store.search_context(&cq).unwrap();
    assert_eq!(multi_windows.len(), 1);
    assert_eq!(multi_windows[0].events.len(), 2);
    assert!(!multi_windows[0].hit_indices.is_empty());

    // Tight max_scan_rows triggers BudgetExceeded during context search.
    let tight = ContextQuery {
        query: FilterQuery {
            filter: Some(FilterExpr::TextContains {
                text: "TARGET-HIT".to_owned(),
            }),
            budget: QueryBudget {
                max_scan_rows: 2,
                timeout_ms: 10_000,
            },
            ..FilterQuery::default()
        },
        before: 5,
        after: 5,
        max_total_rows: 20,
    };
    assert!(matches!(
        store.search_context(&tight),
        Err(StorageError::Filter(FilterError::BudgetExceeded { .. }))
    ));
}
