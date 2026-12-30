#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bus::{
    BusServer, BusServerHandle, NodeEndpoint, QuerySortOrder, RelayReceiverConfig, ScatterClient,
    ScatterConfig, ScatterError, ScatterPolicy, ShardMap, ShardRoute, TrustedPeers,
};
use kernel::{
    AggregateQuery, AggregateResult, AggregateSpec, BiTemporalView, Config, DistinctField, Event,
    FilterExpr, FilterQuery, GroupField, InstanceName, JournalReader, JournalWriter, Kernel,
    KernelHandle, Key, Kind, MemoryFiles, MemoryJournal, MemoryState, NodeId, Origin, Payload,
    Query, QueryBudget, Registry, Sequence, Stream, StreamId, Timestamp, stream_bucket,
};
use parking_lot::RwLock;

struct ShardNode {
    node_id: NodeId,
    socket: PathBuf,
    journal: Arc<MemoryJournal>,
    kernel: KernelHandle,
    bus: Option<BusServerHandle>,
}

impl ShardNode {
    async fn start(shard_id: u16, dir: &std::path::Path, tag: &str) -> Self {
        let node_id = NodeId::from_public_key(format!("shard-{shard_id}-{tag}").as_bytes());
        let socket = dir.join(format!("shard-{shard_id}-{tag}.sock"));
        let journal = Arc::new(MemoryJournal::default());
        let state = Arc::new(MemoryState::default());
        let files = Arc::new(MemoryFiles::default());
        let kernel = Kernel::new(
            node_id,
            Registry::default(),
            Config::default(),
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            Arc::clone(&journal) as Arc<dyn JournalReader>,
            state,
            files,
        )
        .unwrap()
        .start();

        let trusted: TrustedPeers = Arc::new(RwLock::new(HashMap::new()));
        let server = BusServer::new(kernel.client(), trusted, RelayReceiverConfig::default());
        let (bus_handle, _) = server.start(Some(&socket), None).await.unwrap();

        Self {
            node_id,
            socket,
            journal,
            kernel,
            bus: Some(bus_handle),
        }
    }

    fn endpoint(&self) -> NodeEndpoint {
        NodeEndpoint::unix(self.node_id, &self.socket)
    }

    async fn shutdown_bus(&mut self) {
        if let Some(bus) = self.bus.take() {
            bus.stop().await;
        }
    }

    async fn stop(mut self) {
        self.shutdown_bus().await;
        let _ = self.kernel.stop().await;
    }
}

fn make_event(
    sid: &StreamId,
    kind: &str,
    key: Option<&str>,
    at_ms: i64,
    origin: Origin,
    payload: &str,
) -> Event {
    Event {
        source: sid.source.clone(),
        kind: Kind::try_from(kind).unwrap(),
        version: 1,
        stream: sid.stream.clone(),
        key: key.map(|k| Key::try_from(k).unwrap()),
        at: Timestamp::from_millis(at_ms),
        ingested_at: Timestamp::from_millis(at_ms + 10),
        origin: Some(origin),
        parent: None,
        dedup_key: None,
        payload: Payload::from(payload.as_bytes()),
    }
}

fn make_stream_id(source: &str, stream: &str) -> StreamId {
    StreamId {
        source: InstanceName::try_from(source).unwrap(),
        stream: Stream::try_from(stream).unwrap(),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn shard_map_validates_exact_coverage_and_prunes_filter_targets() {
    let ep = |id: u16| {
        NodeEndpoint::unix(
            NodeId::from_public_key(&id.to_be_bytes()),
            format!("/tmp/shard-{id}.sock"),
        )
    };

    // Empty map rejected.
    assert!(matches!(
        ShardMap::new(vec![]),
        Err(ScatterError::EmptyShardMap)
    ));

    // Duplicate shard ID rejected.
    assert!(matches!(
        ShardMap::new(vec![
            ShardRoute {
                shard_id: 1,
                bucket_start: 0,
                bucket_end: 127,
                primary: ep(1),
                read_replicas: vec![],
            },
            ShardRoute {
                shard_id: 1,
                bucket_start: 128,
                bucket_end: 255,
                primary: ep(2),
                read_replicas: vec![],
            },
        ]),
        Err(ScatterError::DuplicateShardId(1))
    ));

    // Invalid range (start > end) rejected.
    assert!(matches!(
        ShardMap::new(vec![ShardRoute {
            shard_id: 0,
            bucket_start: 200,
            bucket_end: 100,
            primary: ep(0),
            read_replicas: vec![],
        }]),
        Err(ScatterError::InvalidBucketRange { shard_id: 0, .. })
    ));

    // Gap rejected (bucket 101 missing).
    assert!(matches!(
        ShardMap::new(vec![
            ShardRoute {
                shard_id: 0,
                bucket_start: 0,
                bucket_end: 100,
                primary: ep(0),
                read_replicas: vec![],
            },
            ShardRoute {
                shard_id: 1,
                bucket_start: 102,
                bucket_end: 255,
                primary: ep(1),
                read_replicas: vec![],
            },
        ]),
        Err(ScatterError::BucketGap { bucket: 101 })
    ));

    // Overlap rejected (bucket 128 covered by shard 0 and shard 1).
    assert!(matches!(
        ShardMap::new(vec![
            ShardRoute {
                shard_id: 0,
                bucket_start: 0,
                bucket_end: 128,
                primary: ep(0),
                read_replicas: vec![],
            },
            ShardRoute {
                shard_id: 1,
                bucket_start: 128,
                bucket_end: 255,
                primary: ep(1),
                read_replicas: vec![],
            },
        ]),
        Err(ScatterError::BucketOverlap {
            bucket: 128,
            first_shard: 0,
            second_shard: 1
        })
    ));

    // Valid 3-shard full coverage.
    let map = ShardMap::new(vec![
        ShardRoute {
            shard_id: 0,
            bucket_start: 0,
            bucket_end: 84,
            primary: ep(0),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 1,
            bucket_start: 85,
            bucket_end: 169,
            primary: ep(1),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 2,
            bucket_start: 170,
            bucket_end: 255,
            primary: ep(2),
            read_replicas: vec![],
        },
    ])
    .unwrap();

    for b in 0..=255u8 {
        let expected = if b <= 84 {
            0
        } else if b <= 169 {
            1
        } else {
            2
        };
        assert_eq!(map.route_for_bucket(b).shard_id, expected);
        assert_eq!(map.bucket_table()[usize::from(b)], expected);
    }

    // Filter pruning: single stream targets exactly 1 shard; Not(Stream) targets all 3.
    let sid = make_stream_id("app", "room-alpha");
    let expected_shard = map.route_for_stream(&sid).shard_id;
    let targeted = map.target_shards_for_filter(Some(&FilterExpr::Stream {
        stream: sid.clone(),
    }));
    assert_eq!(targeted.len(), 1);
    assert_eq!(targeted[0].shard_id, expected_shard);

    let negated = map.target_shards_for_filter(Some(&FilterExpr::Not {
        expr: Box::new(FilterExpr::Stream { stream: sid }),
    }));
    assert_eq!(negated.len(), 3);
}

fn find_stream_in_bucket_range(source: &str, lo: u8, hi: u8) -> StreamId {
    for idx in 0..10_000u32 {
        let sid = make_stream_id(source, &format!("stream-{idx}"));
        let b = stream_bucket(&sid);
        if b >= lo && b <= hi {
            return sid;
        }
    }
    panic!("failed to find stream in bucket range {lo}..={hi}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn three_shard_scatter_matches_single_node_oracle_and_enforces_policies() {
    let dir = tempfile::tempdir().unwrap();
    let s0 = ShardNode::start(0, dir.path(), "p").await;
    let s1 = ShardNode::start(1, dir.path(), "p").await;
    let mut s2 = ShardNode::start(2, dir.path(), "p").await;
    // Replica for shard 2 to verify hedged failover.
    let s2_replica = ShardNode::start(2, dir.path(), "r").await;

    let oracle = Arc::new(MemoryJournal::default());

    let map = ShardMap::new(vec![
        ShardRoute {
            shard_id: 0,
            bucket_start: 0,
            bucket_end: 84,
            primary: s0.endpoint(),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 1,
            bucket_start: 85,
            bucket_end: 169,
            primary: s1.endpoint(),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 2,
            bucket_start: 170,
            bucket_end: 255,
            primary: s2.endpoint(),
            read_replicas: vec![],
        },
    ])
    .unwrap();

    // Pick 2 distinct streams per shard (6 streams total across all 3 shards).
    let streams = [
        find_stream_in_bucket_range("svc-a", 0, 84),
        find_stream_in_bucket_range("svc-b", 0, 84),
        find_stream_in_bucket_range("svc-a", 85, 169),
        find_stream_in_bucket_range("svc-b", 85, 169),
        find_stream_in_bucket_range("svc-a", 170, 255),
        find_stream_in_bucket_range("svc-b", 170, 255),
    ];

    let origin_node = NodeId::from_public_key(b"cluster-ingest");
    let mut seq_gen = 1u64;
    let kinds = ["msg", "edit", "msg", "alert"];

    // Insert 120 events across all 6 streams with interleaved timestamps, keys, updates, and tombstones.
    let mut shard_batches: [Vec<Event>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut oracle_batch = Vec::new();
    for i in 0..120i64 {
        let sid = &streams[usize::try_from(i % 6).unwrap()];
        let is_tombstone = i % 24 == 23;
        let kind = if is_tombstone {
            "msg.deleted"
        } else {
            kinds[usize::try_from(i % 4).unwrap()]
        };
        // Reuse 10 keys per stream so FINAL collapses multiple versions cleanly.
        let key_str = format!("k-{}", i % 10);
        let payload = if is_tombstone {
            String::new()
        } else {
            format!("event-{i}-body")
        };
        // Mix timestamps non-monotonically across shards so K-way merge really exercises ordering.
        let at_ms = 1_700_000_000_000 + ((i * 73) % 500) * 1_000;
        let ev = make_event(
            sid,
            kind,
            Some(&key_str),
            at_ms,
            Origin {
                node: origin_node,
                sequence: Sequence::new(NonZeroU64::new(seq_gen).unwrap()),
            },
            &payload,
        );
        seq_gen += 1;

        let owner = map.route_for_stream(sid).shard_id as usize;
        shard_batches[owner].push(ev.clone());
        oracle_batch.push(ev);
    }

    s0.journal.append(&shard_batches[0]).unwrap();
    s1.journal.append(&shard_batches[1]).unwrap();
    s2.journal.append(&shard_batches[2]).unwrap();
    s2_replica.journal.append(&shard_batches[2]).unwrap();
    oracle.append(&oracle_batch).unwrap();

    let strict_client = ScatterClient::new(
        map.clone(),
        ScatterConfig {
            policy: ScatterPolicy::Strict,
            timeout: Duration::from_secs(5),
            hedge_delay: Duration::from_millis(25),
            ..ScatterConfig::default()
        },
    );

    // 1. Streams union across all 3 shards matches oracle.
    let scattered_streams = strict_client.streams().await.unwrap();
    assert!(!scattered_streams.partial);
    assert_eq!(scattered_streams.data, oracle.streams().unwrap());

    // 2. Cross-shard AtDesc K-way merge matches oracle across multiple limits.
    for limit in [10usize, 37, 120] {
        let fq = FilterQuery {
            filter: None,
            view: BiTemporalView::default(),
            limit,
            budget: QueryBudget::default(),
            allowed_sources: None,
        };
        let scattered = strict_client
            .query_ordered(&fq, QuerySortOrder::AtDesc)
            .await
            .unwrap();
        assert!(!scattered.partial);
        assert_eq!(scattered.data.len(), limit);

        let mut oracle_rows = oracle.query_filter(&FilterQuery::default()).unwrap();
        oracle_rows.sort_by(|a, b| {
            b.event
                .at
                .cmp(&a.event.at)
                .then_with(|| {
                    b.event
                        .origin
                        .map(|o| (*o.node.as_bytes(), o.sequence.get()))
                        .cmp(
                            &a.event
                                .origin
                                .map(|o| (*o.node.as_bytes(), o.sequence.get())),
                        )
                })
                .then_with(|| b.sequence.cmp(&a.sequence))
        });
        oracle_rows.truncate(limit);

        let got_origins: Vec<_> = scattered.data.iter().map(|e| e.event.origin).collect();
        let exp_origins: Vec<_> = oracle_rows.iter().map(|e| e.event.origin).collect();
        assert_eq!(
            got_origins, exp_origins,
            "K-way AtDesc mismatch for limit={limit}"
        );
    }

    // 3. Cross-shard monoid pushdown (COUNT, GROUP BY, TOP K, COUNT(DISTINCT), TIME_HISTOGRAM)
    //    BOTH raw AND with sharded FINAL view!
    let specs = [
        AggregateSpec::Count,
        AggregateSpec::GroupBy {
            field: GroupField::Kind,
        },
        AggregateSpec::GroupBy {
            field: GroupField::Stream,
        },
        AggregateSpec::TopK {
            field: GroupField::Kind,
            k: 2,
        },
        AggregateSpec::CountDistinct {
            field: DistinctField::Stream,
        },
        AggregateSpec::TimeHistogram { bucket_ms: 60_000 },
    ];
    for final_view in [false, true] {
        for spec in specs {
            let aq = AggregateQuery {
                spec,
                filter: None,
                view: BiTemporalView {
                    as_of_ingested: None,
                    final_view,
                },
                budget: QueryBudget::default(),
                allowed_sources: None,
            };
            let scattered = strict_client.aggregate(&aq).await.unwrap();
            assert!(!scattered.partial);
            let expected = oracle.aggregate(&aq).unwrap();
            assert_eq!(
                scattered.data, expected,
                "aggregate mismatch for spec={spec:?} final_view={final_view}"
            );
        }
    }

    // 4. Local short-circuit for shard 0 works even when pointing shard 0 at a non-existent socket.
    let short_circuit_map = ShardMap::new(vec![
        ShardRoute {
            shard_id: 0,
            bucket_start: 0,
            bucket_end: 84,
            primary: NodeEndpoint::unix(s0.node_id, dir.path().join("unreachable-0.sock")),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 1,
            bucket_start: 85,
            bucket_end: 169,
            primary: s1.endpoint(),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 2,
            bucket_start: 170,
            bucket_end: 255,
            primary: s2.endpoint(),
            read_replicas: vec![],
        },
    ])
    .unwrap();
    let local_client = ScatterClient::new(
        short_circuit_map,
        ScatterConfig {
            local_node: Some((
                s0.node_id,
                Arc::clone(&s0.journal) as Arc<dyn JournalReader>,
            )),
            ..ScatterConfig::default()
        },
    );
    let sc_count = local_client
        .aggregate(&AggregateQuery {
            spec: AggregateSpec::Count,
            filter: None,
            view: BiTemporalView::default(),
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    assert_eq!(sc_count.data, AggregateResult::Count { count: 120 });

    // 5. Shut down shard 2 primary to verify:
    //    (a) O(1) single-stream latest/find/query for shard 0 succeeds unaffected!
    //    (b) Strict fails on 3-shard query/aggregate when shard 2 is down.
    //    (c) BestEffort returns partial=true + failed_shards=[shard 2] with exact shard 0+1 data.
    //    (d) Hedged read replica rescues shard 2 transparently!
    s2.shutdown_bus().await;

    let s0_stream = &streams[0];
    let latest_out = strict_client
        .latest(s0_stream, None, NonZeroUsize::new(5).unwrap())
        .await
        .unwrap();
    assert!(!latest_out.partial);
    let oracle_latest = oracle
        .latest(s0_stream, None, NonZeroUsize::new(5).unwrap())
        .unwrap();
    assert_eq!(
        latest_out
            .data
            .iter()
            .map(|e| e.event.origin)
            .collect::<Vec<_>>(),
        oracle_latest
            .iter()
            .map(|e| e.event.origin)
            .collect::<Vec<_>>()
    );

    let find_key = Key::try_from("k-0").unwrap();
    let find_out = strict_client.find(s0_stream, &find_key).await.unwrap();
    assert!(!find_out.partial);
    assert_eq!(
        find_out.data.len(),
        oracle.find(s0_stream, &find_key).unwrap().len()
    );

    let single_q = Query {
        stream: Some(s0_stream.clone()),
        limit: 100,
        ..Query::default()
    };
    let single_q_out = strict_client.query(&single_q).await.unwrap();
    assert!(!single_q_out.partial);
    assert_eq!(
        single_q_out.data.len(),
        oracle.query(&single_q).unwrap().len()
    );

    // Strict fails when shard 2 is down.
    let strict_err = strict_client
        .aggregate(&AggregateQuery {
            spec: AggregateSpec::Count,
            filter: None,
            view: BiTemporalView::default(),
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        strict_err,
        ScatterError::ShardFailed { shard_id: 2, .. }
    ));

    // BestEffort returns partial=true and exact healthy shard count (shard 0 + shard 1).
    let best_effort = ScatterClient::new(
        map.clone(),
        ScatterConfig {
            policy: ScatterPolicy::BestEffort,
            timeout: Duration::from_secs(2),
            ..ScatterConfig::default()
        },
    );
    let partial_agg = best_effort
        .aggregate(&AggregateQuery {
            spec: AggregateSpec::Count,
            filter: None,
            view: BiTemporalView::default(),
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    assert!(partial_agg.partial);
    assert_eq!(partial_agg.failed_shards.len(), 1);
    assert_eq!(partial_agg.failed_shards[0].shard_id, 2);
    let expected_partial = (shard_batches[0].len() + shard_batches[1].len()) as u64;
    assert_eq!(
        partial_agg.data,
        AggregateResult::Count {
            count: expected_partial
        }
    );

    // Hedged read replica for shard 2 rescues Strict query transparently!
    let hedged_map = ShardMap::new(vec![
        ShardRoute {
            shard_id: 0,
            bucket_start: 0,
            bucket_end: 84,
            primary: s0.endpoint(),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 1,
            bucket_start: 85,
            bucket_end: 169,
            primary: s1.endpoint(),
            read_replicas: vec![],
        },
        ShardRoute {
            shard_id: 2,
            bucket_start: 170,
            bucket_end: 255,
            primary: s2.endpoint(),
            read_replicas: vec![s2_replica.endpoint()],
        },
    ])
    .unwrap();
    let hedged_client = ScatterClient::new(
        hedged_map,
        ScatterConfig {
            policy: ScatterPolicy::Strict,
            timeout: Duration::from_secs(5),
            hedge_delay: Duration::from_millis(20),
            ..ScatterConfig::default()
        },
    );
    let hedged_agg = hedged_client
        .aggregate(&AggregateQuery {
            spec: AggregateSpec::Count,
            filter: None,
            view: BiTemporalView::default(),
            budget: QueryBudget::default(),
            allowed_sources: None,
        })
        .await
        .unwrap();
    assert!(!hedged_agg.partial);
    assert_eq!(hedged_agg.data, AggregateResult::Count { count: 120 });

    s0.stop().await;
    s1.stop().await;
    s2.stop().await;
    s2_replica.stop().await;
}
