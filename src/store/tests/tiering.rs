#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::io::Read;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use kernel::{
    Codecs, Event, Files, InstanceName, Key, Kind, MediaHint, NodeId, Origin, Payload, Query,
    Sequence, Stream, StreamId, Timestamp,
};
use store::{
    ColdOffloadPolicy, DictMeta, DiskReadCache, DistributedStorage, DurabilityMode, FileStore,
    FileStoreConfig, LocalFsBackend, ManifestDb, ObjectBackend, ObjectBackendError, ObjectKey,
    ObjectMeta, PartitionSpec, PeerTarget, PlacementPolicy, PutCondition, REPLICA_BIT_LOCAL,
    REPLICA_BIT_R2, SegmentLevel, Store, StoreConfig, TierEngine, TieringError, TieringPolicy,
    sealed_pack_rel_path,
};

const ONE_DAY_MS: i64 = 86_400_000;

fn test_codecs() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    Arc::new(codecs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiering_cold_offload_verifies_remote_and_preserves_reads() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.wal_rotate_bytes = 2_048;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    let store = Arc::new(Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap());

    let local_obj = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let r2_obj = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let storage = Arc::new(DistributedStorage::new(
        Some(local_obj),
        Vec::new(),
        Some(r2_obj),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::SyncRemote { min_replicas: 1 },
            hedge_delay: Duration::from_millis(50),
            cache_max_bytes: 0,
        },
    ));
    let rt = tokio::runtime::Handle::current();
    store.attach_distributed(Arc::clone(&storage), rt.clone());

    let files = FileStore::open_distributed(
        FileStoreConfig::new(local_dir.path()),
        Arc::clone(&codecs),
        Some(store.manifest_arc().unwrap()),
        Arc::clone(&storage),
        rt.clone(),
    )
    .unwrap();

    let payload_blob = b"cold archived attachment payload ".repeat(128);
    let saved_file = files
        .put_stream(&mut std::io::Cursor::new(&payload_blob), MediaHint::Auto)
        .unwrap();
    let sealed_pack = files.seal_active_pack().unwrap().unwrap();
    store
        .manifest()
        .unwrap()
        .set_pack_created_at_ms(sealed_pack.pack_id, 5 * ONE_DAY_MS)
        .unwrap();

    let node = NodeId::from_public_key(b"tier-test-node");
    let mut seq = 1u64;
    for batch in 0..4u64 {
        for idx in 0..10u64 {
            let body = format!("cold archived event batch {batch} number {idx} payload data");
            let ev = Event {
                source: InstanceName::try_from("ops").unwrap(),
                kind: Kind::try_from("note").unwrap(),
                version: 1,
                stream: Stream::try_from("room-101").unwrap(),
                key: None,
                at: Timestamp::from_millis(5 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(5 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(body.into_bytes()),
            };
            store.append(&[ev]).unwrap();
            seq += 1;
        }
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    let segs_before = store.manifest().unwrap().live_segments().unwrap();
    assert!(!segs_before.is_empty());
    let l2_segs: Vec<_> = segs_before
        .iter()
        .filter(|s| s.level >= SegmentLevel::L2)
        .collect();
    assert!(!l2_segs.is_empty());

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        Some(files.clone()),
        store.manifest_arc().unwrap(),
    )
    .with_distributed(Arc::clone(&storage), rt);

    let now_ms = 100 * ONE_DAY_MS;
    assert!(matches!(
        engine.run(&TieringPolicy::default(), now_ms, false),
        Err(TieringError::Disabled)
    ));

    let offload_policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };

    let report = engine.run(&offload_policy, now_ms, false).unwrap();
    assert_eq!(report.packs_offloaded, 1);
    assert_eq!(report.segments_offloaded, l2_segs.len());
    assert!(report.bytes_freed_local > 0);

    let pack_local_path = local_dir
        .path()
        .join(sealed_pack_rel_path(sealed_pack.pack_id));
    assert!(!pack_local_path.exists());
    for seg in &l2_segs {
        assert!(!local_dir.path().join(&seg.rel_path).exists());
    }

    let packs_after = store.manifest().unwrap().live_packs().unwrap();
    assert_eq!(packs_after[0].replicas & REPLICA_BIT_LOCAL, 0);
    assert_ne!(packs_after[0].replicas & REPLICA_BIT_R2, 0);

    let mut read_back = Vec::new();
    files
        .open(&saved_file.hash)
        .unwrap()
        .unwrap()
        .read_to_end(&mut read_back)
        .unwrap();
    assert_eq!(read_back, payload_blob);

    let events = store.query(&Query::default()).unwrap();
    assert_eq!(events.len(), 40);
}

#[test]
fn manifest_pins_and_tracks_chat2_dictionaries() {
    let dir = tempfile::tempdir().unwrap();
    let manifest =
        ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap();
    let meta = DictMeta {
        dict_id: [1, 2, 3, 4, 5, 6, 7, 8],
        rel_path: "dicts/0102030405060708.dict".to_owned(),
        size_bytes: 12_345,
        sha256: [0xab; 32],
        replicas: REPLICA_BIT_LOCAL,
        created_at_ms: 1_700_000_000_000,
    };
    manifest.commit_dict(1, &meta).unwrap();
    manifest
        .update_dict_replicas(meta.dict_id, REPLICA_BIT_LOCAL | REPLICA_BIT_R2)
        .unwrap();

    let snapshot = manifest.snapshot().unwrap();
    assert_eq!(snapshot.dicts.len(), 1);
    assert_eq!(snapshot.dicts[0].dict_id, meta.dict_id);
    assert_eq!(
        snapshot.dicts[0].replicas,
        REPLICA_BIT_LOCAL | REPLICA_BIT_R2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_offload_requires_real_remote_and_close_copy_reupload_restores_exact() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();
    let manifest = Arc::new(
        ManifestDb::open(
            &local_dir.path().join("manifest.db"),
            PartitionSpec::default(),
            1,
        )
        .unwrap(),
    );

    let local_obj = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let r2_obj = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let storage = Arc::new(DistributedStorage::new(
        Some(local_obj),
        Vec::new(),
        Some(Arc::clone(&r2_obj)),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(50),
            cache_max_bytes: 0,
        },
    ));
    let rt = tokio::runtime::Handle::current();

    let files = FileStore::open_distributed(
        FileStoreConfig::new(local_dir.path()),
        Arc::clone(&codecs),
        Some(Arc::clone(&manifest)),
        Arc::clone(&storage),
        rt.clone(),
    )
    .unwrap();

    let sample_blob = b"synthetic cold offload verification payload ".repeat(128);
    let saved = files
        .put_stream(&mut std::io::Cursor::new(&sample_blob), MediaHint::Auto)
        .unwrap();
    let sealed = files.seal_active_pack().unwrap().unwrap();
    storage.drain_replication().await;

    let pack_rel = sealed_pack_rel_path(sealed.pack_id);
    let pack_key = store::ObjectKey::try_from(pack_rel.as_str()).unwrap();
    assert!(r2_obj.delete(&pack_key).await.unwrap());
    manifest
        .update_pack_replicas(sealed.pack_id, REPLICA_BIT_LOCAL | REPLICA_BIT_R2)
        .unwrap();
    manifest
        .set_pack_created_at_ms(sealed.pack_id, ONE_DAY_MS)
        .unwrap();

    let engine = TierEngine::new(None, Some(files.clone()), Arc::clone(&manifest))
        .with_distributed(Arc::clone(&storage), rt);
    let offload_policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };
    let err = engine.run(&offload_policy, 100 * ONE_DAY_MS, false);
    assert!(matches!(
        err,
        Err(TieringError::RemoteVerificationFailed { .. })
    ));
    assert!(local_dir.path().join(&pack_rel).exists());

    manifest
        .update_pack_replicas(sealed.pack_id, REPLICA_BIT_LOCAL)
        .unwrap();
    let report = engine
        .run(&offload_policy, 100 * ONE_DAY_MS, false)
        .unwrap();
    assert_eq!(report.packs_offloaded, 1);
    assert!(!local_dir.path().join(&pack_rel).exists());
    assert!(r2_obj.head(&pack_key).await.unwrap().is_some());

    let loaded = files.get_bytes(&saved.hash).unwrap().unwrap();
    assert!(loaded.meta.is_exact);
    assert_eq!(loaded.bytes, sample_blob);
}

struct CountingBackend {
    inner: Arc<dyn ObjectBackend>,
    get_all_calls: AtomicUsize,
    get_range_calls: AtomicUsize,
    get_range_bytes: AtomicU64,
    in_flight_puts: AtomicUsize,
    max_concurrent_puts: AtomicUsize,
    put_delay: Duration,
}

impl CountingBackend {
    fn new(inner: Arc<dyn ObjectBackend>) -> Self {
        Self {
            inner,
            get_all_calls: AtomicUsize::new(0),
            get_range_calls: AtomicUsize::new(0),
            get_range_bytes: AtomicU64::new(0),
            in_flight_puts: AtomicUsize::new(0),
            max_concurrent_puts: AtomicUsize::new(0),
            put_delay: Duration::ZERO,
        }
    }

    fn with_put_delay(mut self, delay: Duration) -> Self {
        self.put_delay = delay;
        self
    }

    fn reset(&self) {
        self.get_all_calls.store(0, Ordering::SeqCst);
        self.get_range_calls.store(0, Ordering::SeqCst);
        self.get_range_bytes.store(0, Ordering::SeqCst);
    }
}

#[async_trait]
impl ObjectBackend for CountingBackend {
    fn name(&self) -> &str {
        self.inner.name()
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner.put(key, bytes, sha256).await
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let cur = self.in_flight_puts.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent_puts.fetch_max(cur, Ordering::SeqCst);
        if !self.put_delay.is_zero() {
            tokio::time::sleep(self.put_delay).await;
        }
        let res = self.inner.put_file(key, path, size, sha256).await;
        self.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
        res
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner
            .put_conditional(key, bytes, sha256, condition)
            .await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let bytes = self.inner.get_range(key, offset, len).await?;
        self.get_range_bytes
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        Ok(bytes)
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        self.get_all_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_all(key).await
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        self.inner.verify_sha256(key, expected_sha256).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.inner.head(key).await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.inner.delete(key).await
    }
}

fn synthetic_incompressible_payload(seed: u64, label: &str) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xbf58_476d_1ce4_e5b9;
    let mut out = format!("{label} ").into_bytes();
    out.reserve(1_024);
    for _ in 0..1_024 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let byte = ((state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) & 0x3f) as u8;
        out.push(b'!' + byte);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offloaded_segment_queries_use_direct_range_reads_and_compaction_hydrates() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 2;
    cfg.text_codec = "raw".to_owned();
    let store = Arc::new(Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap());

    let local_obj = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let raw_r2 = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let counting_r2 = Arc::new(CountingBackend::new(raw_r2));
    let storage = Arc::new(DistributedStorage::new(
        Some(local_obj),
        Vec::new(),
        Some(Arc::clone(&counting_r2) as Arc<dyn ObjectBackend>),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::SyncRemote { min_replicas: 1 },
            hedge_delay: Duration::from_millis(25),
            cache_max_bytes: 0,
        },
    ));
    let rt = tokio::runtime::Handle::current();
    store.attach_distributed(Arc::clone(&storage), rt.clone());

    let node = NodeId::from_public_key(b"n6-range-node");
    let source = InstanceName::try_from("chat").unwrap();
    let stream = Stream::try_from("archive-channel").unwrap();
    let stream_id = StreamId {
        source: source.clone(),
        stream: stream.clone(),
    };
    let kind = Kind::try_from("message").unwrap();

    // Create 4 L0s -> 2 L1s -> 1 multi-block L2 segment (~32 blocks, > 500 KiB).
    let mut seq = 1u64;
    for batch in 0..4u64 {
        let mut events = Vec::with_capacity(128);
        for idx in 0..128u64 {
            let label = format!("needle_b{batch}_i{idx}");
            let payload = synthetic_incompressible_payload(seq, &label);
            events.push(Event {
                source: source.clone(),
                kind: kind.clone(),
                version: 1,
                stream: stream.clone(),
                key: Some(Key::try_from(format!("msg-{seq}").as_str()).unwrap()),
                at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(payload),
            });
            seq += 1;
        }
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    let live = store.manifest().unwrap().live_segments().unwrap();
    let l2_segs: Vec<_> = live
        .iter()
        .filter(|s| s.level == SegmentLevel::L2)
        .cloned()
        .collect();
    assert_eq!(l2_segs.len(), 1);
    let offloaded_seg = &l2_segs[0];
    assert!(
        offloaded_seg.size_bytes > 256 * 1024,
        "expected multi-block L2 > 256 KiB, got {} bytes",
        offloaded_seg.size_bytes
    );

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        None,
        store.manifest_arc().unwrap(),
    )
    .with_distributed(Arc::clone(&storage), rt);
    let policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };
    let report = engine.run(&policy, 100 * ONE_DAY_MS, false).unwrap();
    assert_eq!(report.segments_offloaded, 1);
    assert!(!local_dir.path().join(&offloaded_seg.rel_path).exists());

    counting_r2.reset();

    // Point key lookup on offloaded segment uses direct range reads, zero get_all hydration.
    let found_key = store
        .find(&stream_id, &Key::try_from("msg-275").unwrap())
        .unwrap();
    assert_eq!(found_key.len(), 1);
    assert_eq!(
        found_key[0].event.key.as_ref().map(AsRef::as_ref),
        Some("msg-275")
    );

    // FTS query for a unique token in a different block also uses direct range reads.
    let text_query = Query {
        source: Some(source.clone()),
        stream: Some(stream_id.clone()),
        text: Some("needle_b3_i99".to_owned()),
        ..Query::default()
    };
    let found_text = store.query(&text_query).unwrap();
    assert_eq!(found_text.len(), 1);
    assert!(
        std::str::from_utf8(found_text[0].event.payload.as_ref())
            .unwrap()
            .starts_with("needle_b3_i99 ")
    );

    let query_get_all = counting_r2.get_all_calls.load(Ordering::SeqCst);
    let query_range_calls = counting_r2.get_range_calls.load(Ordering::SeqCst);
    let query_range_bytes = counting_r2.get_range_bytes.load(Ordering::SeqCst);
    assert_eq!(query_get_all, 0, "queries must not hydrate full segments");
    assert!(query_range_calls > 0, "queries must issue range reads");
    assert!(
        query_range_bytes < offloaded_seg.size_bytes / 2,
        "expected direct range reads ({query_range_bytes} B) << segment size ({} B)",
        offloaded_seg.size_bytes
    );
    let hydrated_cache_path = local_dir.path().join(format!(
        "cache/segments/s{:016x}.eblk",
        offloaded_seg.seg_id.0
    ));
    assert!(
        !hydrated_cache_path.exists(),
        "query path must not write to hydrated segment cache"
    );

    // Produce a second L2 segment in the same bucket to trigger L2 -> L3 compaction
    // that must read the offloaded L2 segment via open_segment_for_compaction.
    for batch in 4..8u64 {
        let mut events = Vec::with_capacity(32);
        for idx in 0..32u64 {
            let label = format!("post_offload_b{batch}_i{idx}");
            events.push(Event {
                source: source.clone(),
                kind: kind.clone(),
                version: 1,
                stream: stream.clone(),
                key: Some(Key::try_from(format!("msg-{seq}").as_str()).unwrap()),
                at: Timestamp::from_millis(90 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(90 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(label.into_bytes()),
            });
            seq += 1;
        }
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    assert!(
        counting_r2.get_all_calls.load(Ordering::SeqCst) >= 1,
        "compaction of offloaded segment should hydrate via open_segment_for_compaction"
    );
    let live_after = store.manifest().unwrap().live_segments().unwrap();
    assert!(
        live_after.iter().any(|s| s.level == SegmentLevel::L3),
        "expected compacted L3 segment"
    );
    let all_events = store.query(&Query::default()).unwrap();
    assert_eq!(all_events.len(), 512 + 128);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_cold_offload_bounds_concurrency_preserves_dry_run_and_batches_eviction() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 8;
    let store = Arc::new(Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap());

    let local_obj = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let raw_r2 = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let counting_r2 =
        Arc::new(CountingBackend::new(raw_r2).with_put_delay(Duration::from_millis(40)));
    let storage = Arc::new(DistributedStorage::new(
        Some(local_obj),
        Vec::new(),
        Some(Arc::clone(&counting_r2) as Arc<dyn ObjectBackend>),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::SyncRemote { min_replicas: 1 },
            hedge_delay: Duration::from_millis(25),
            cache_max_bytes: 0,
        },
    ));
    let rt = tokio::runtime::Handle::current();
    store.attach_distributed(Arc::clone(&storage), rt.clone());

    let node = NodeId::from_public_key(b"n7-parallel-offload");
    let source = InstanceName::try_from("ops").unwrap();
    let kind = Kind::try_from("metric").unwrap();
    let mut seq = 1u64;
    for batch in 0..4u64 {
        let mut events = Vec::new();
        for s_idx in 0..16u64 {
            let stream = Stream::try_from(format!("bucket-stream-{s_idx}").as_str()).unwrap();
            events.push(Event {
                source: source.clone(),
                kind: kind.clone(),
                version: 1,
                stream,
                key: Some(Key::try_from(format!("k-{seq}").as_str()).unwrap()),
                at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("batch-{batch}-stream-{s_idx}").into_bytes()),
            });
            seq += 1;
        }
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    let l2_segs: Vec<_> = store
        .manifest()
        .unwrap()
        .live_segments()
        .unwrap()
        .into_iter()
        .filter(|s| s.level == SegmentLevel::L2)
        .collect();
    assert!(
        l2_segs.len() >= 6,
        "expected >= 6 distinct bucket L2 segments, got {}",
        l2_segs.len()
    );

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        None,
        store.manifest_arc().unwrap(),
    )
    .with_distributed(Arc::clone(&storage), rt);
    let policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };

    let dry = engine.run(&policy, 100 * ONE_DAY_MS, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.segments_offloaded, l2_segs.len());
    assert_eq!(counting_r2.max_concurrent_puts.load(Ordering::SeqCst), 0);
    for seg in &l2_segs {
        assert!(local_dir.path().join(&seg.rel_path).exists());
    }

    let real = engine.run(&policy, 100 * ONE_DAY_MS, false).unwrap();
    assert!(!real.dry_run);
    assert_eq!(real.segments_offloaded, dry.segments_offloaded);
    assert_eq!(real.bytes_freed_local, dry.bytes_freed_local);

    let peak_puts = counting_r2.max_concurrent_puts.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&peak_puts),
        "expected bounded parallel offload concurrency in 2..=4, observed {peak_puts}"
    );
    for seg in &l2_segs {
        assert!(!local_dir.path().join(&seg.rel_path).exists());
    }

    counting_r2.reset();
    let all = store.query(&Query::default()).unwrap();
    assert_eq!(all.len(), 64);
    assert_eq!(counting_r2.get_all_calls.load(Ordering::SeqCst), 0);
}

struct CorruptingBackend {
    inner: Arc<dyn ObjectBackend>,
    corrupt_reads: AtomicUsize,
}

#[async_trait]
impl ObjectBackend for CorruptingBackend {
    fn name(&self) -> &str {
        self.inner.name()
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner.put(key, bytes, sha256).await
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner.put_file(key, path, size, sha256).await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        let mut bytes = self.inner.get_range(key, offset, len).await?;
        self.corrupt_reads.fetch_add(1, Ordering::SeqCst);
        for byte in &mut bytes {
            *byte ^= 0x55;
        }
        Ok(bytes)
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let (mut bytes, etag) = self.inner.get_all(key).await?;
        for byte in &mut bytes {
            *byte ^= 0x55;
        }
        Ok((bytes, etag))
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.inner.head(key).await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.inner.delete(key).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_remote_replica_fails_over_without_poisoning_disk_read_cache() {
    let local_dir = tempfile::tempdir().unwrap();
    let bad_dir = tempfile::tempdir().unwrap();
    let good_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.block_events = 16;
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 8;
    cfg.text_codec = "raw".to_owned();
    let store = Arc::new(Store::open(cfg.clone(), Arc::clone(&codecs), Vec::new()).unwrap());

    let local_obj = Arc::new(LocalFsBackend::new(local_dir.path()).unwrap());
    let bad_raw = Arc::new(LocalFsBackend::new(bad_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let good_raw =
        Arc::new(LocalFsBackend::new(good_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let bad_peer = Arc::new(CorruptingBackend {
        inner: Arc::clone(&bad_raw),
        corrupt_reads: AtomicUsize::new(0),
    });
    let cache = Arc::new(DiskReadCache::open(cache_dir.path(), 64 << 20).unwrap());

    let peers = vec![
        PeerTarget {
            node_id: NodeId::from_public_key(b"peer-bad-primary"),
            weight: 100_000,
            zone: "z-a".to_owned(),
            backend: Arc::clone(&bad_peer) as Arc<dyn ObjectBackend>,
        },
        PeerTarget {
            node_id: NodeId::from_public_key(b"peer-good-secondary"),
            weight: 1,
            zone: "z-b".to_owned(),
            backend: Arc::clone(&good_raw),
        },
    ];
    let storage = Arc::new(DistributedStorage::new(
        Some(local_obj),
        peers,
        None,
        Some(Arc::clone(&cache)),
        PlacementPolicy {
            vps_replicas: 2,
            use_r2: false,
            durability: DurabilityMode::SyncRemote { min_replicas: 2 },
            hedge_delay: Duration::from_millis(10),
            cache_max_bytes: 64 << 20,
        },
    ));
    let rt = tokio::runtime::Handle::current();
    store.attach_distributed(Arc::clone(&storage), rt.clone());

    let node = NodeId::from_public_key(b"failover-node");
    let source = InstanceName::try_from("chat").unwrap();
    let stream = Stream::try_from("failover-room").unwrap();
    let stream_id = StreamId {
        source: source.clone(),
        stream: stream.clone(),
    };
    let kind = Kind::try_from("msg").unwrap();

    let mut seq = 1u64;
    for batch in 0..4u64 {
        let mut events = Vec::with_capacity(32);
        for idx in 0..32u64 {
            let label = format!("failover_b{batch}_i{idx}");
            events.push(Event {
                source: source.clone(),
                kind: kind.clone(),
                version: 1,
                stream: stream.clone(),
                key: Some(Key::try_from(format!("fk-{seq}").as_str()).unwrap()),
                at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(synthetic_incompressible_payload(seq, &label)),
            });
            seq += 1;
        }
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    let l2_seg = store
        .manifest()
        .unwrap()
        .live_segments()
        .unwrap()
        .into_iter()
        .find(|s| s.level == SegmentLevel::L2)
        .unwrap();

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        None,
        store.manifest_arc().unwrap(),
    )
    .with_distributed(Arc::clone(&storage), rt.clone());
    let policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };
    let report = engine.run(&policy, 100 * ONE_DAY_MS, false).unwrap();
    assert_eq!(report.segments_offloaded, 1);
    assert!(!local_dir.path().join(&l2_seg.rel_path).exists());

    // Pre-poison DiskReadCache for the segment trailer range to verify cache validation + eviction.
    let seg_key = ObjectKey::try_from(l2_seg.rel_path.as_str()).unwrap();
    let tail_read = l2_seg.size_bytes.min(64 << 10);
    let tail_start = l2_seg.size_bytes - tail_read;
    let tail_len = u32::try_from(tail_read).unwrap();
    cache.put(
        &seg_key,
        tail_start,
        tail_len,
        &vec![0xeeu8; tail_len as usize],
    );

    let found_key = store
        .find(&stream_id, &Key::try_from("fk-77").unwrap())
        .unwrap();
    assert_eq!(found_key.len(), 1);
    assert_eq!(
        found_key[0].event.key.as_ref().map(AsRef::as_ref),
        Some("fk-77")
    );

    let found_text = store
        .query(&Query {
            source: Some(source.clone()),
            stream: Some(stream_id.clone()),
            text: Some("failover_b3_i19".to_owned()),
            ..Query::default()
        })
        .unwrap();
    assert_eq!(found_text.len(), 1);

    let all_rows = store.query(&Query::default()).unwrap();
    assert_eq!(all_rows.len(), 128);
    assert!(
        bad_peer.corrupt_reads.load(Ordering::SeqCst) > 0,
        "corrupt primary peer should have been hit and rejected"
    );
    assert!(cache.cached_bytes() > 0);
    drop(store);

    // Reopen Store with the SAME DiskReadCache and ONLY the corrupt peer (no healthy peer):
    // every range already cached in DiskReadCache must be clean (never poisoned by bad_peer).
    let bad_only_storage = Arc::new(DistributedStorage::new(
        None,
        vec![PeerTarget {
            node_id: NodeId::from_public_key(b"peer-bad-only"),
            weight: 100,
            zone: "z-a".to_owned(),
            backend: Arc::clone(&bad_peer) as Arc<dyn ObjectBackend>,
        }],
        None,
        Some(Arc::clone(&cache)),
        PlacementPolicy {
            vps_replicas: 1,
            use_r2: false,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(10),
            cache_max_bytes: 64 << 20,
        },
    ));
    let reopened = Store::open(cfg, codecs, Vec::new()).unwrap();
    reopened.attach_distributed(bad_only_storage, rt);
    let cached_hit = reopened
        .find(&stream_id, &Key::try_from("fk-77").unwrap())
        .unwrap();
    assert_eq!(cached_hit.len(), 1);
}

struct VanishingCandidateBackend {
    inner: Arc<dyn ObjectBackend>,
    vanish_target: String,
    vanish_local_path: std::path::PathBuf,
}

#[async_trait]
impl ObjectBackend for VanishingCandidateBackend {
    fn name(&self) -> &str {
        self.inner.name()
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.inner.put(key, bytes, sha256).await
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        if key.as_str() == self.vanish_target {
            let _ = std::fs::remove_file(&self.vanish_local_path);
            return Err(ObjectBackendError::Io(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )));
        }
        self.inner.put_file(key, path, size, sha256).await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.inner.get_range(key, offset, len).await
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        self.inner.get_all(key).await
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        self.inner.verify_sha256(key, expected_sha256).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.inner.head(key).await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.inner.delete(key).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_compaction_deleting_candidate_during_cold_offload_is_skipped_cleanly() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.l0_compaction_trigger = 2;
    cfg.l1_compaction_trigger = 2;
    cfg.l2_bucket_compaction_trigger = 8;
    let store = Arc::new(Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap());

    let node = NodeId::from_public_key(b"vanish-node");
    let source = InstanceName::try_from("ops").unwrap();
    let kind = Kind::try_from("ev").unwrap();
    let mut seq = 1u64;
    for batch in 0..4u64 {
        let mut events = Vec::new();
        for s_idx in 0..8u64 {
            let stream = Stream::try_from(format!("vanish-stream-{s_idx}").as_str()).unwrap();
            events.push(Event {
                source: source.clone(),
                kind: kind.clone(),
                version: 1,
                stream,
                key: None,
                at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                ingested_at: Timestamp::from_millis(2 * ONE_DAY_MS + seq.cast_signed()),
                origin: Some(Origin {
                    node,
                    sequence: Sequence::new(NonZeroU64::new(seq).unwrap()),
                }),
                parent: None,
                dedup_key: None,
                payload: Payload::from(format!("vanish-{batch}-{s_idx}").into_bytes()),
            });
            seq += 1;
        }
        store.append(&events).unwrap();
        store.seal_wal().unwrap();
        if batch % 2 == 1 {
            store.compact_all().unwrap();
        }
    }
    store.compact_all().unwrap();

    let l2_segs: Vec<_> = store
        .manifest()
        .unwrap()
        .live_segments()
        .unwrap()
        .into_iter()
        .filter(|s| s.level == SegmentLevel::L2)
        .collect();
    assert!(l2_segs.len() >= 3);

    // Delete candidate[0] upfront (before replicate_file_now) and delete candidate[1] mid-upload
    // inside put_file so replicate_file_now returns replica_mask == 0.
    std::fs::remove_file(local_dir.path().join(&l2_segs[0].rel_path)).unwrap();

    let raw_r2 = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let vanishing_r2 = Arc::new(VanishingCandidateBackend {
        inner: raw_r2,
        vanish_target: l2_segs[1].rel_path.clone(),
        vanish_local_path: local_dir.path().join(&l2_segs[1].rel_path),
    }) as Arc<dyn ObjectBackend>;
    let storage = Arc::new(DistributedStorage::new(
        Some(Arc::new(LocalFsBackend::new(local_dir.path()).unwrap())),
        Vec::new(),
        Some(vanishing_r2),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(25),
            cache_max_bytes: 0,
        },
    ));
    let rt = tokio::runtime::Handle::current();
    store.attach_distributed(Arc::clone(&storage), rt.clone());

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        None,
        store.manifest_arc().unwrap(),
    )
    .with_distributed(storage, rt);
    let policy = TieringPolicy {
        enabled: true,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };
    let report = engine.run(&policy, 100 * ONE_DAY_MS, false).unwrap();
    assert_eq!(report.segments_offloaded, l2_segs.len() - 2);
}

#[tokio::test]
async fn sync_store_query_on_current_thread_runtime_with_remote_segment_returns_error_not_deadlock()
{
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = test_codecs();

    let mut cfg = StoreConfig::new(local_dir.path());
    cfg.l0_compaction_trigger = 4;
    let store = Arc::new(Store::open(cfg, Arc::clone(&codecs), Vec::new()).unwrap());

    let node = NodeId::from_public_key(b"current-thread-node");
    store
        .append(&[Event {
            source: InstanceName::try_from("ops").unwrap(),
            kind: Kind::try_from("note").unwrap(),
            version: 1,
            stream: Stream::try_from("rt-test").unwrap(),
            key: None,
            at: Timestamp::from_millis(ONE_DAY_MS),
            ingested_at: Timestamp::from_millis(ONE_DAY_MS),
            origin: Some(Origin {
                node,
                sequence: Sequence::FIRST,
            }),
            parent: None,
            dedup_key: None,
            payload: Payload::from(b"remote current_thread check".as_slice()),
        }])
        .unwrap();
    store.seal_wal().unwrap();

    let seg = store
        .manifest()
        .unwrap()
        .live_segments()
        .unwrap()
        .pop()
        .unwrap();
    let seg_abs = local_dir.path().join(&seg.rel_path);
    let r2_obj = Arc::new(LocalFsBackend::new(r2_dir.path()).unwrap()) as Arc<dyn ObjectBackend>;
    let seg_key = ObjectKey::try_from(seg.rel_path.as_str()).unwrap();
    r2_obj
        .put_file(&seg_key, &seg_abs, seg.size_bytes, seg.sha256)
        .await
        .unwrap();
    std::fs::remove_file(&seg_abs).unwrap();
    store
        .manifest()
        .unwrap()
        .update_segment_replicas(seg.seg_id, REPLICA_BIT_R2)
        .unwrap();

    let storage = Arc::new(DistributedStorage::new(
        None,
        Vec::new(),
        Some(r2_obj),
        None,
        PlacementPolicy {
            vps_replicas: 0,
            use_r2: true,
            durability: DurabilityMode::LocalThenAsync,
            hedge_delay: Duration::from_millis(25),
            cache_max_bytes: 0,
        },
    ));
    store.attach_distributed(storage, tokio::runtime::Handle::current());

    let err = store.query(&Query::default()).unwrap_err();
    let mut chain = err.to_string();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&err);
    while let Some(src) = cur {
        chain.push_str(": ");
        chain.push_str(&src.to_string());
        cur = src.source();
    }
    assert!(
        chain.contains("current_thread"),
        "expected descriptive current_thread bridge error, got: {chain}"
    );
}
