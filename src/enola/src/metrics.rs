use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use kernel::KernelClient;
use store::Store;

use crate::http::{
    BoxFuture, HttpBody, HttpHandler, HttpResponse, HttpServerConfig, HttpServerHandle, HttpWriter,
    RequestHead,
};
use crate::maintenance::MaintenanceStats;

const METRICS_MAX_CONNS: usize = 32;
const METRICS_IO_TIMEOUT: Duration = Duration::from_secs(5);

pub struct MetricsSource {
    pub kernel: KernelClient,
    pub store: Option<Arc<Store>>,
    pub maintenance: Arc<MaintenanceStats>,
    pub ready: Arc<AtomicBool>,
    pub active_sessions_fn: Arc<dyn Fn() -> usize + Send + Sync>,
}

struct MetricsHandler {
    source: Arc<MetricsSource>,
}

pub struct MetricsServerHandle {
    inner: HttpServerHandle,
}

impl HttpHandler for MetricsHandler {
    fn handle<'a, 'b>(
        &'a self,
        head: RequestHead,
        _body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if head.method != "GET" && head.method != "HEAD" {
                let _ = writer
                    .write_response(
                        &HttpResponse::text("405 Method Not Allowed", "method not allowed\n"),
                        true,
                    )
                    .await;
                return false;
            }
            let resp = match head.path.as_str() {
                "/healthz" => HttpResponse::text("200 OK", "ok\n"),
                "/readyz" => {
                    if self.source.ready.load(Ordering::Acquire) {
                        HttpResponse::text("200 OK", "ready\n")
                    } else {
                        HttpResponse::text("503 Service Unavailable", "not ready\n")
                    }
                }
                "/metrics" => HttpResponse {
                    status: "200 OK",
                    content_type: "text/plain; version=0.0.4; charset=utf-8",
                    extra_headers: Vec::new(),
                    body: render_openmetrics(&self.source).into_bytes(),
                },
                _ => HttpResponse::text("404 Not Found", "not found\n"),
            };
            writer.write_response(&resp, false).await.is_ok()
        })
    }
}

impl MetricsServerHandle {
    pub async fn start(bind: SocketAddr, source: Arc<MetricsSource>) -> Result<Self> {
        let mut cfg = HttpServerConfig::new(bind);
        cfg.max_connections = METRICS_MAX_CONNS;
        cfg.header_timeout = METRICS_IO_TIMEOUT;
        cfg.idle_timeout = METRICS_IO_TIMEOUT;
        cfg.io_timeout = METRICS_IO_TIMEOUT;
        let inner = HttpServerHandle::start(cfg, Arc::new(MetricsHandler { source })).await?;
        Ok(Self { inner })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub async fn stop(self) {
        self.inner.stop().await;
    }
}

pub fn render_openmetrics(source: &MetricsSource) -> String {
    let status = source.kernel.status();
    let mut out = String::with_capacity(1_024);
    let _ = writeln!(
        out,
        "enola_writer_stored_events_total {}",
        status.writer.stored
    );
    let _ = writeln!(
        out,
        "enola_writer_failed_writes_total {}",
        status.writer.failed_writes
    );
    if let Some(lag) = status.writer.last_ingest_lag_ms {
        let _ = writeln!(out, "enola_writer_ingest_lag_ms {lag}");
    }
    let _ = writeln!(
        out,
        "enola_bus_active_remote_sessions {}",
        (source.active_sessions_fn)()
    );
    if let Some(store) = &source.store {
        let health = kernel::JournalReader::health(store.as_ref());
        let _ = writeln!(
            out,
            "enola_store_sealed_segments {}",
            health.sealed_segments
        );
        let _ = writeln!(out, "enola_store_waiting_logs {}", health.waiting_logs);
        let _ = writeln!(
            out,
            "enola_store_unsealed_events {}",
            health.unsealed_events
        );
        if let Ok(packs) = store.manifest().live_packs() {
            let _ = writeln!(out, "enola_store_live_packs {}", packs.len());
        }
        if let Ok(dicts) = store.manifest().live_dicts() {
            let _ = writeln!(out, "enola_store_live_dicts {}", dicts.len());
        }
    }
    let m = &source.maintenance;
    let _ = writeln!(
        out,
        "enola_maintenance_seals_total {}",
        m.seals.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_compactions_total {}",
        m.compactions.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_pack_seals_total {}",
        m.pack_seals.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_scrub_checked_total {}",
        m.scrub_checked.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_scrub_repaired_total {}",
        m.scrub_repaired.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_scrub_unrecoverable_total {}",
        m.scrub_unrecoverable.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "enola_maintenance_tier_runs_total {}",
        m.tier_runs.load(Ordering::Relaxed)
    );
    for (name, module) in status.modules {
        let _ = writeln!(
            out,
            "enola_module_restarts_total{{module=\"{name}\"}} {}",
            module.restarts
        );
        let _ = writeln!(
            out,
            "enola_module_dead_letters_total{{module=\"{name}\"}} {}",
            module.dead_letters
        );
    }
    out
}
