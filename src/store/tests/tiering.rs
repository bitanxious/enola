#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::io::Read;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use codec::PHOTO_2;
use kernel::{
    Codecs, Event, Files, InstanceName, JournalReader, JournalWriter, Kind, MediaHint, NodeId,
    Origin, Payload, Query, Sequence, Stream, Timestamp,
};
use media::{Quality, STILL_1};
use store::{
    ColdOffloadPolicy, DictMeta, DistributedStorage, DurabilityMode, FLAG_CLOSE_COPY, FileStore,
    FileStoreConfig, LocalFsBackend, ManifestDb, MediaReencodePolicy, ObjectBackend, PartitionSpec,
    PlacementPolicy, REPLICA_BIT_LOCAL, REPLICA_BIT_R2, SegmentLevel, Store, StoreConfig,
    TierEngine, TieringError, TieringPolicy, sealed_pack_rel_path,
};

const SAMPLE_JPEG: &[u8] = include_bytes!("../../codec/tests/photos/portrait.jpg");
const ONE_DAY_MS: i64 = 86_400_000;

fn full_codecs() -> Arc<Codecs> {
    let mut codecs = Codecs::default();
    codec::register(&mut codecs).unwrap();
    media::register(&mut codecs, Quality::new(55).unwrap()).unwrap();
    Arc::new(codecs)
}

#[test]
fn tiering_reencodes_lossless_photo_to_still1_preserving_hash_and_leases() {
    let dir = tempfile::tempdir().unwrap();
    let codecs = full_codecs();
    let manifest = Arc::new(
        ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap(),
    );
    let files = FileStore::open_with_manifest(
        FileStoreConfig::new(dir.path()),
        Arc::clone(&codecs),
        Arc::clone(&manifest),
    )
    .unwrap();

    let saved_photo = files
        .put_stream(&mut std::io::Cursor::new(SAMPLE_JPEG), MediaHint::Photo)
        .unwrap();
    let other_blob = b"important audit metadata that must stay exact and untouched".repeat(8);
    let saved_other = files
        .put_stream(&mut std::io::Cursor::new(&other_blob), MediaHint::Auto)
        .unwrap();
    let sealed = files.seal_active_pack().unwrap().unwrap();
    let old_pack_id = sealed.pack_id;

    let before_loc = files.lookup_location(&saved_photo.hash).unwrap().unwrap();
    assert_eq!(before_loc.codec, PHOTO_2);
    assert_eq!(before_loc.flags & FLAG_CLOSE_COPY, 0);

    let now_ms = 200 * ONE_DAY_MS;
    manifest
        .set_pack_created_at_ms(old_pack_id, 10 * ONE_DAY_MS)
        .unwrap();

    let engine = TierEngine::new(None, Some(files.clone()), Arc::clone(&manifest));

    let disabled = TieringPolicy::default();
    assert!(matches!(
        engine.run(&disabled, now_ms, false),
        Err(TieringError::Disabled)
    ));

    let unconfirmed = TieringPolicy {
        enabled: true,
        media_reencode: Some(MediaReencodePolicy {
            after_days: 90,
            target_codec: "still-1".to_owned(),
            confirm_irreversible: false,
            min_savings_bytes: 128,
        }),
        cold_offload: None,
    };
    assert!(matches!(
        engine.run(&unconfirmed, now_ms, false),
        Err(TieringError::IrreversibleNotConfirmed)
    ));

    let dry = engine.run(&unconfirmed, now_ms, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.packs_scanned, 1);
    assert_eq!(dry.packs_replaced, 1);
    assert_eq!(dry.blobs_reencoded, 1);
    assert_eq!(dry.blobs_kept_original, 1);
    assert!(dry.bytes_after_reencode < dry.bytes_before_reencode);

    let still_original = files.lookup_location(&saved_photo.hash).unwrap().unwrap();
    assert_eq!(still_original.pack_id, old_pack_id);
    assert_eq!(still_original.codec, PHOTO_2);

    let lease = files.acquire_pack_lease(old_pack_id);
    let old_pack_abs = dir.path().join(sealed_pack_rel_path(old_pack_id));
    assert!(old_pack_abs.exists());

    let confirmed = TieringPolicy {
        enabled: true,
        media_reencode: Some(MediaReencodePolicy {
            after_days: 90,
            target_codec: "still-1".to_owned(),
            confirm_irreversible: true,
            min_savings_bytes: 128,
        }),
        cold_offload: None,
    };
    let applied = engine.run(&confirmed, now_ms, false).unwrap();
    assert!(!applied.dry_run);
    assert_eq!(applied.packs_replaced, 1);
    assert_eq!(applied.blobs_reencoded, 1);
    assert_eq!(applied.blobs_kept_original, 1);
    assert!(applied.bytes_after_reencode < applied.bytes_before_reencode);

    assert!(old_pack_abs.exists());
    drop(lease);
    assert!(!old_pack_abs.exists());

    let after_loc = files.lookup_location(&saved_photo.hash).unwrap().unwrap();
    assert!(after_loc.pack_id > old_pack_id);
    assert_eq!(after_loc.codec, STILL_1);
    assert_ne!(after_loc.flags & FLAG_CLOSE_COPY, 0);

    let mut restored_photo = Vec::new();
    files
        .open(&saved_photo.hash)
        .unwrap()
        .unwrap()
        .read_to_end(&mut restored_photo)
        .unwrap();
    assert!(restored_photo.starts_with(&[0x89, b'P', b'N', b'G']));

    let mut restored_other = Vec::new();
    files
        .open(&saved_other.hash)
        .unwrap()
        .unwrap()
        .read_to_end(&mut restored_other)
        .unwrap();
    assert_eq!(restored_other, other_blob);

    let live_packs = manifest.live_packs().unwrap();
    assert_eq!(live_packs.len(), 1);
    assert_eq!(live_packs[0].pack_id, after_loc.pack_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiering_cold_offload_verifies_remote_and_preserves_reads() {
    let local_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let codecs = full_codecs();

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
        Some(store.manifest_arc()),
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

    let segs_before = store.manifest().live_segments().unwrap();
    assert!(!segs_before.is_empty());
    let l2_segs: Vec<_> = segs_before
        .iter()
        .filter(|s| s.level >= SegmentLevel::L2)
        .collect();
    assert!(!l2_segs.is_empty());

    let engine = TierEngine::new(
        Some(Arc::clone(&store)),
        Some(files.clone()),
        store.manifest_arc(),
    )
    .with_distributed(Arc::clone(&storage), rt);

    let offload_policy = TieringPolicy {
        enabled: true,
        media_reencode: None,
        cold_offload: Some(ColdOffloadPolicy {
            after_days: 30,
            local_budget_bytes: None,
            min_segment_level: SegmentLevel::L2,
            require_remote_verified: true,
        }),
    };

    let now_ms = 100 * ONE_DAY_MS;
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

    let packs_after = store.manifest().live_packs().unwrap();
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
    let codecs = full_codecs();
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

    let saved = files
        .put_stream(&mut std::io::Cursor::new(SAMPLE_JPEG), MediaHint::Photo)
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
        media_reencode: None,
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

    let reencode_policy = TieringPolicy {
        enabled: true,
        media_reencode: Some(MediaReencodePolicy {
            after_days: 30,
            target_codec: "still-1".to_owned(),
            confirm_irreversible: true,
            min_savings_bytes: 128,
        }),
        cold_offload: None,
    };
    let re_report = engine
        .run(&reencode_policy, 100 * ONE_DAY_MS, false)
        .unwrap();
    assert_eq!(re_report.blobs_reencoded, 1);
    let mut reader = files.open(&saved.hash).unwrap().unwrap();
    assert!(!reader.meta().is_exact);
    let declared_len = reader.meta().raw_size;
    let mut restored_png = Vec::new();
    reader.read_to_end(&mut restored_png).unwrap();
    assert_eq!(declared_len, restored_png.len() as u64);

    let reuploaded = files
        .put_stream(&mut std::io::Cursor::new(SAMPLE_JPEG), MediaHint::Photo)
        .unwrap();
    assert!(reuploaded.is_new);
    let exact = files.get_bytes(&saved.hash).unwrap().unwrap();
    assert!(exact.meta.is_exact);
    assert_eq!(exact.bytes, SAMPLE_JPEG);
}
