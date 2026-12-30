use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(feature = "files")]
use store::FileStore;
use store::Store;
#[cfg(feature = "mesh")]
use store::{DistributedStorage, ObjectKey, TierEngine, TieringPolicy};
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::config::MaintenanceSection;

#[derive(Debug, Default)]
pub struct MaintenanceStats {
    pub seals: AtomicU64,
    pub compactions: AtomicU64,
    pub pack_seals: AtomicU64,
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
    #[allow(clippy::too_many_lines)]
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

        if let Some(st) = store.as_ref()
            && cfg.seal_interval_secs > 0
        {
            let st = Arc::clone(st);
            let tok = cancel.child_token();
            let stats_c = Arc::clone(&stats);
            let interval = Duration::from_secs(cfg.seal_interval_secs);
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        () = sleep(interval) => {}
                        () = tok.cancelled() => break,
                    }
                    let s = Arc::clone(&st);
                    match tokio::task::spawn_blocking(move || s.seal_wal()).await {
                        Ok(Ok(created)) if !created.is_empty() => {
                            stats_c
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

        if let Some(st) = store.as_ref()
            && cfg.compact_interval_secs > 0
        {
            let st = Arc::clone(st);
            let tok = cancel.child_token();
            let stats_c = Arc::clone(&stats);
            let interval = Duration::from_secs(cfg.compact_interval_secs);
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        () = sleep(interval) => {}
                        () = tok.cancelled() => break,
                    }
                    let s = Arc::clone(&st);
                    match tokio::task::spawn_blocking(move || {
                        let mut ran = 0u64;
                        while s.compact_step()? {
                            ran += 1;
                        }
                        Ok::<u64, store::StoreError>(ran)
                    })
                    .await
                    {
                        Ok(Ok(ran)) if ran > 0 => {
                            stats_c.compactions.fetch_add(ran, Ordering::Relaxed);
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "background compaction failed");
                        }
                        _ => {}
                    }
                }
            });
        }

        #[cfg(feature = "files")]
        if let Some(fs_store) = files.as_ref()
            && cfg.pack_seal_interval_secs > 0
        {
            let fs_store = fs_store.clone();
            let tok = cancel.child_token();
            let stats_c = Arc::clone(&stats);
            let interval = Duration::from_secs(cfg.pack_seal_interval_secs);
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        () = sleep(interval) => {}
                        () = tok.cancelled() => break,
                    }
                    let f = fs_store.clone();
                    match tokio::task::spawn_blocking(move || f.seal_active_pack()).await {
                        Ok(Ok(Some(_))) => {
                            stats_c.pack_seals.fetch_add(1, Ordering::Relaxed);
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
        if let (Some(st), Some(dist)) = (store.as_ref(), distributed.as_ref())
            && cfg.scrub_interval_secs > 0
        {
            let manifest = st.manifest_arc();
            let dist = Arc::clone(dist);
            let tok = cancel.child_token();
            let stats_c = Arc::clone(&stats);
            let interval = Duration::from_secs(cfg.scrub_interval_secs);
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        () = sleep(interval) => {}
                        () = tok.cancelled() => break,
                    }
                    let m = Arc::clone(&manifest);
                    let objects = tokio::task::spawn_blocking(move || {
                        let mut list = Vec::new();
                        if let Ok(segs) = m.live_segments() {
                            for seg in segs {
                                if let Ok(key) = ObjectKey::try_from(seg.rel_path.as_str()) {
                                    list.push((key, seg.sha256));
                                }
                            }
                        }
                        if let Ok(packs) = m.live_packs() {
                            for pack in packs {
                                if let Ok(key) = ObjectKey::try_from(pack.rel_path.as_str()) {
                                    list.push((key, pack.sha256));
                                }
                            }
                        }
                        list
                    })
                    .await
                    .unwrap_or_default();
                    if !objects.is_empty() {
                        let report = dist.scrub_and_repair(&objects).await;
                        stats_c
                            .scrub_checked
                            .fetch_add(report.checked as u64, Ordering::Relaxed);
                        stats_c
                            .scrub_repaired
                            .fetch_add(report.repaired as u64, Ordering::Relaxed);
                        stats_c
                            .scrub_unrecoverable
                            .fetch_add(report.unrecoverable as u64, Ordering::Relaxed);
                    }
                }
            });
        }

        #[cfg(feature = "mesh")]
        if tier_policy.enabled
            && cfg.tier_interval_secs > 0
            && let Some(st) = store.as_ref()
        {
            let manifest = st.manifest_arc();
            let st_c = Arc::clone(st);
            let files_c = files.clone();
            let dist_c = distributed.clone();
            let tok = cancel.child_token();
            let stats_c = Arc::clone(&stats);
            let interval = Duration::from_secs(cfg.tier_interval_secs);
            let rt = tokio::runtime::Handle::current();
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        () = sleep(interval) => {}
                        () = tok.cancelled() => break,
                    }
                    let mut engine = TierEngine::new(
                        Some(Arc::clone(&st_c)),
                        files_c.clone(),
                        Arc::clone(&manifest),
                    );
                    if let Some(dist) = &dist_c {
                        engine = engine.with_distributed(Arc::clone(dist), rt.clone());
                    }
                    let policy = tier_policy.clone();
                    match tokio::task::spawn_blocking(move || engine.run_now(&policy, false)).await
                    {
                        Ok(Ok(_)) => {
                            stats_c.tier_runs.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "background tiering failed");
                        }
                        _ => {}
                    }
                }
            });
        }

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
        if let Some(st) = self.store {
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
