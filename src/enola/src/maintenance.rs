use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "files")]
use store::FileStore;
use store::Store;
#[cfg(feature = "mesh")]
use store::{DistributedStorage, ManifestDb, ObjectKey, TierEngine, TieringPolicy};
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::config::MaintenanceSection;

#[derive(Debug, Default)]
pub struct MaintenanceStats {
    pub seals: AtomicU64,
    pub compactions: AtomicU64,
    pub pack_seals: AtomicU64,
    pub retention_runs: AtomicU64,
    pub retention_dropped_segments: AtomicU64,
    pub retention_retired_packs: AtomicU64,
    pub scrub_checked: AtomicU64,
    pub scrub_repaired: AtomicU64,
    pub scrub_unrecoverable: AtomicU64,
    pub tier_runs: AtomicU64,
}

#[derive(Default)]
pub struct MaintenanceDeps {
    pub store: Option<Arc<Store>>,
    #[cfg(feature = "files")]
    pub files: Option<FileStore>,
    #[cfg(feature = "mesh")]
    pub distributed: Option<Arc<DistributedStorage>>,
    #[cfg(feature = "mesh")]
    pub tier_policy: TieringPolicy,
}

pub struct MaintenanceRunner {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    store: Option<Arc<Store>>,
    #[cfg(feature = "files")]
    files: Option<FileStore>,
    #[cfg(feature = "mesh")]
    distributed: Option<Arc<DistributedStorage>>,
    stats: Arc<MaintenanceStats>,
}

impl MaintenanceRunner {
    pub fn start(cfg: &MaintenanceSection, deps: MaintenanceDeps) -> Self {
        let MaintenanceDeps {
            store,
            #[cfg(feature = "files")]
            files,
            #[cfg(feature = "mesh")]
            distributed,
            #[cfg(feature = "mesh")]
            tier_policy,
        } = deps;
        let cancel = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let stats = Arc::new(MaintenanceStats::default());

        if !cfg.enabled {
            return Self {
                cancel,
                tasks,
                store,
                #[cfg(feature = "files")]
                files,
                #[cfg(feature = "mesh")]
                distributed,
                stats,
            };
        }

        if let Some(st) = store.as_ref().filter(|s| !s.is_read_only()) {
            if cfg.seal_interval_secs > 0 {
                spawn_seal_task(
                    &mut tasks,
                    Arc::clone(st),
                    cancel.child_token(),
                    Arc::clone(&stats),
                    Duration::from_secs(cfg.seal_interval_secs),
                );
            }
            if cfg.compact_interval_secs > 0 {
                spawn_compact_task(
                    &mut tasks,
                    Arc::clone(st),
                    cancel.child_token(),
                    Arc::clone(&stats),
                    Duration::from_secs(cfg.compact_interval_secs),
                );
            }
            if cfg.retention_interval_secs > 0 {
                spawn_retention_task(
                    &mut tasks,
                    Arc::clone(st),
                    #[cfg(feature = "files")]
                    files.clone(),
                    cancel.child_token(),
                    Arc::clone(&stats),
                    Duration::from_secs(cfg.retention_interval_secs),
                );
            }
        }

        #[cfg(feature = "files")]
        if let Some(fs_store) = files.as_ref()
            && cfg.pack_seal_interval_secs > 0
        {
            spawn_pack_seal_task(
                &mut tasks,
                fs_store.clone(),
                cancel.child_token(),
                Arc::clone(&stats),
                Duration::from_secs(cfg.pack_seal_interval_secs),
            );
        }

        #[cfg(feature = "mesh")]
        spawn_mesh_tasks(
            &mut tasks,
            cfg,
            store.as_ref(),
            files.as_ref(),
            distributed.as_ref(),
            &tier_policy,
            &cancel,
            &stats,
        );

        Self {
            cancel,
            tasks,
            store,
            #[cfg(feature = "files")]
            files,
            #[cfg(feature = "mesh")]
            distributed,
            stats,
        }
    }

    pub fn stats(&self) -> Arc<MaintenanceStats> {
        Arc::clone(&self.stats)
    }

    pub async fn stop_and_flush(mut self) {
        self.cancel.cancel();
        while self.tasks.join_next().await.is_some() {}
        if let Some(st) = self.store
            && !st.is_read_only()
        {
            let _ = tokio::task::spawn_blocking(move || st.seal_wal()).await;
        }
        #[cfg(feature = "files")]
        if let Some(files) = self.files {
            let _ = tokio::task::spawn_blocking(move || files.seal_active_pack()).await;
        }
        #[cfg(feature = "mesh")]
        if let Some(dist) = self.distributed {
            dist.drain_replication().await;
        }
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn spawn_seal_task(
    tasks: &mut JoinSet<()>,
    st: Arc<Store>,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let s = Arc::clone(&st);
            match tokio::task::spawn_blocking(move || s.seal_wal()).await {
                Ok(Ok(created)) if !created.is_empty() => {
                    stats
                        .seals
                        .fetch_add(created.len() as u64, Ordering::Relaxed);
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "background wal seal failed");
                }
                _ => {}
            }
        }
    });
}

fn spawn_compact_task(
    tasks: &mut JoinSet<()>,
    st: Arc<Store>,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let s = Arc::clone(&st);
            match tokio::task::spawn_blocking(move || {
                let mut ran = 0u64;
                while s.compact_step_background()? {
                    ran += 1;
                }
                Ok::<u64, store::StoreError>(ran)
            })
            .await
            {
                Ok(Ok(ran)) if ran > 0 => {
                    stats.compactions.fetch_add(ran, Ordering::Relaxed);
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "background compaction failed");
                }
                _ => {}
            }
        }
    });
}

fn spawn_retention_task(
    tasks: &mut JoinSet<()>,
    st: Arc<Store>,
    #[cfg(feature = "files")] files: Option<FileStore>,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let now_ms = now_unix_ms();
            let s = Arc::clone(&st);
            #[cfg(feature = "files")]
            let f = files.clone();
            let res = tokio::task::spawn_blocking(move || {
                #[cfg(feature = "files")]
                if let Some(ref fs_store) = f {
                    let _ = fs_store.seal_active_pack_if_epoch_changed(now_ms);
                    return s.run_retention_with_files(now_ms, fs_store);
                }
                s.run_retention(now_ms)
            })
            .await;
            match res {
                Ok(Ok(report)) => {
                    stats.retention_runs.fetch_add(1, Ordering::Relaxed);
                    if report.dropped_segments > 0 {
                        stats
                            .retention_dropped_segments
                            .fetch_add(report.dropped_segments as u64, Ordering::Relaxed);
                    }
                    if report.retired_packs > 0 {
                        stats
                            .retention_retired_packs
                            .fetch_add(report.retired_packs as u64, Ordering::Relaxed);
                    }
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "background retention sweep failed");
                }
                Err(_) => {}
            }
        }
    });
}

#[cfg(feature = "files")]
fn spawn_pack_seal_task(
    tasks: &mut JoinSet<()>,
    fs_store: FileStore,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let f = fs_store.clone();
            match tokio::task::spawn_blocking(move || f.seal_active_pack()).await {
                Ok(Ok(Some(_))) => {
                    stats.pack_seals.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "background active pack seal failed");
                }
                _ => {}
            }
        }
    });
}

#[cfg(feature = "mesh")]
#[allow(clippy::too_many_arguments)]
fn spawn_mesh_tasks(
    tasks: &mut JoinSet<()>,
    cfg: &MaintenanceSection,
    store: Option<&Arc<Store>>,
    files: Option<&FileStore>,
    distributed: Option<&Arc<DistributedStorage>>,
    tier_policy: &TieringPolicy,
    cancel: &CancellationToken,
    stats: &Arc<MaintenanceStats>,
) {
    let Some(st) = store else {
        return;
    };
    let Some(manifest) = st.manifest_arc() else {
        return;
    };
    if let Some(dist) = distributed {
        if cfg.scrub_interval_secs > 0 {
            spawn_scrub_task(
                tasks,
                Arc::clone(&manifest),
                Arc::clone(dist),
                cancel.child_token(),
                Arc::clone(stats),
                Duration::from_secs(cfg.scrub_interval_secs),
            );
        }
        spawn_remote_delete_task(
            tasks,
            Arc::clone(&manifest),
            Arc::clone(dist),
            cancel.child_token(),
            Duration::from_secs(cfg.max_reader_poll_secs.max(1)),
        );
    }
    if tier_policy.enabled && cfg.tier_interval_secs > 0 {
        spawn_tier_task(
            tasks,
            Arc::clone(st),
            files.cloned(),
            Arc::clone(&manifest),
            distributed.cloned(),
            tier_policy.clone(),
            cancel.child_token(),
            Arc::clone(stats),
            Duration::from_secs(cfg.tier_interval_secs),
        );
    }
}

#[cfg(feature = "mesh")]
fn spawn_scrub_task(
    tasks: &mut JoinSet<()>,
    manifest: Arc<ManifestDb>,
    dist: Arc<DistributedStorage>,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let m = Arc::clone(&manifest);
            let objects = tokio::task::spawn_blocking(move || collect_live_object_hashes(&m))
                .await
                .unwrap_or_default();
            if !objects.is_empty() {
                let report = dist.scrub_and_repair(&objects).await;
                stats
                    .scrub_checked
                    .fetch_add(report.checked as u64, Ordering::Relaxed);
                stats
                    .scrub_repaired
                    .fetch_add(report.repaired as u64, Ordering::Relaxed);
                stats
                    .scrub_unrecoverable
                    .fetch_add(report.unrecoverable as u64, Ordering::Relaxed);
            }
        }
    });
}

#[cfg(feature = "mesh")]
fn collect_live_object_hashes(manifest: &ManifestDb) -> Vec<(ObjectKey, [u8; 32])> {
    let mut list = Vec::new();
    if let Ok(segs) = manifest.live_segments() {
        for seg in segs {
            if let Ok(key) = ObjectKey::try_from(seg.rel_path.as_str()) {
                list.push((key, seg.sha256));
            }
        }
    }
    if let Ok(packs) = manifest.live_packs() {
        for pack in packs {
            if let Ok(key) = ObjectKey::try_from(pack.rel_path.as_str()) {
                list.push((key, pack.sha256));
            }
        }
    }
    list
}

#[cfg(feature = "mesh")]
#[allow(clippy::too_many_arguments)]
fn spawn_tier_task(
    tasks: &mut JoinSet<()>,
    st: Arc<Store>,
    files: Option<FileStore>,
    manifest: Arc<ManifestDb>,
    distributed: Option<Arc<DistributedStorage>>,
    tier_policy: TieringPolicy,
    tok: CancellationToken,
    stats: Arc<MaintenanceStats>,
    interval: Duration,
) {
    let rt = tokio::runtime::Handle::current();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(interval) => {}
                () = tok.cancelled() => break,
            }
            let mut engine =
                TierEngine::new(Some(Arc::clone(&st)), files.clone(), Arc::clone(&manifest));
            if let Some(dist) = &distributed {
                engine = engine.with_distributed(Arc::clone(dist), rt.clone());
            }
            let policy = tier_policy.clone();
            match tokio::task::spawn_blocking(move || engine.run_now(&policy, false)).await {
                Ok(Ok(_)) => {
                    stats.tier_runs.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "background tiering failed");
                }
                _ => {}
            }
        }
    });
}

#[cfg(feature = "mesh")]
fn spawn_remote_delete_task(
    tasks: &mut JoinSet<()>,
    manifest: Arc<ManifestDb>,
    dist: Arc<DistributedStorage>,
    tok: CancellationToken,
    poll: Duration,
) {
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = sleep(poll) => {}
                () = tok.cancelled() => break,
            }
            drain_due_remote_deletes(&manifest, &dist, now_unix_ms()).await;
        }
    });
}

#[cfg(feature = "mesh")]
async fn drain_due_remote_deletes(
    manifest: &Arc<ManifestDb>,
    dist: &Arc<DistributedStorage>,
    now_ms: i64,
) {
    let m = Arc::clone(manifest);
    let due = tokio::task::spawn_blocking(move || m.due_remote_deletes(now_ms, 64))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for raw_key in due {
        let Ok(key) = ObjectKey::try_from(raw_key.as_str()) else {
            continue;
        };
        match dist.delete_remote(&key).await {
            Ok(_) => {
                let m = Arc::clone(manifest);
                let _ =
                    tokio::task::spawn_blocking(move || m.complete_remote_delete(&raw_key)).await;
            }
            Err(error) => {
                tracing::warn!(
                    key = %raw_key,
                    %error,
                    "deferred remote delete failed; retaining queue entry for retry"
                );
            }
        }
    }
}

#[cfg(all(test, feature = "mesh"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use async_trait::async_trait;
    use store::{ObjectBackend, ObjectBackendError, ObjectMeta, PartitionSpec, PlacementPolicy};

    use super::*;

    struct FlakyDeleteBackend {
        fail_delete: AtomicBool,
        attempts: AtomicUsize,
    }

    #[async_trait]
    impl ObjectBackend for FlakyDeleteBackend {
        fn name(&self) -> &'static str {
            "flaky-delete"
        }

        async fn put(
            &self,
            _key: &ObjectKey,
            _bytes: &[u8],
            _sha256: [u8; 32],
        ) -> Result<ObjectMeta, ObjectBackendError> {
            Err(ObjectBackendError::Unavailable(
                "not implemented".to_owned(),
            ))
        }

        async fn get_all(
            &self,
            key: &ObjectKey,
        ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
            Err(ObjectBackendError::NotFound(key.to_string()))
        }

        async fn get_range(
            &self,
            key: &ObjectKey,
            _offset: u64,
            _len: u32,
        ) -> Result<Vec<u8>, ObjectBackendError> {
            Err(ObjectBackendError::NotFound(key.to_string()))
        }

        async fn head(&self, _key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
            Ok(None)
        }

        async fn delete(&self, _key: &ObjectKey) -> Result<bool, ObjectBackendError> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            if self.fail_delete.load(Ordering::Acquire) {
                return Err(ObjectBackendError::Http {
                    status: 503,
                    body: "service unavailable".to_owned(),
                });
            }
            Ok(true)
        }
    }

    #[tokio::test]
    async fn failed_remote_delete_retains_queue_entry_until_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = Arc::new(
            ManifestDb::open(&dir.path().join("manifest.db"), PartitionSpec::default(), 1).unwrap(),
        );
        let key_str = "blocks/L2/b00/0000000000000001.eblk";
        manifest.enqueue_remote_delete(key_str, 1_000).unwrap();

        let backend = Arc::new(FlakyDeleteBackend {
            fail_delete: AtomicBool::new(true),
            attempts: AtomicUsize::new(0),
        });
        let dist = Arc::new(DistributedStorage::new(
            None,
            Vec::new(),
            Some(Arc::clone(&backend) as Arc<dyn ObjectBackend>),
            None,
            PlacementPolicy {
                vps_replicas: 0,
                use_r2: true,
                ..PlacementPolicy::default()
            },
        ));

        // First drain fails with HTTP 503 -> entry must remain queued.
        drain_due_remote_deletes(&manifest, &dist, 2_000).await;
        assert_eq!(backend.attempts.load(Ordering::Relaxed), 1);
        assert_eq!(
            manifest.due_remote_deletes(2_000, 16).unwrap(),
            vec![key_str.to_owned()]
        );

        // Once backend recovers, next drain succeeds and clears the queue.
        backend.fail_delete.store(false, Ordering::Release);
        drain_due_remote_deletes(&manifest, &dist, 2_000).await;
        assert_eq!(backend.attempts.load(Ordering::Relaxed), 2);
        assert!(manifest.due_remote_deletes(2_000, 16).unwrap().is_empty());
    }
}
