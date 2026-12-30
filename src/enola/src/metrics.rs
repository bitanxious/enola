use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use kernel::KernelClient;
use store::Store;

use crate::http::{
    HttpBody, HttpHandler, HttpResponse, HttpServerConfig, HttpServerHandle, HttpWriter,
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
    async fn handle<'a, 'b>(
        &'a self,
        head: RequestHead<'a>,
        _body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> bool {
        if head.method != "GET" && head.method != "HEAD" {
            let _ = writer
                .write_response_parts(
                    "405 Method Not Allowed",
                    "text/plain; charset=utf-8",
                    &[],
                    b"method not allowed\n",
                    true,
                )
                .await;
            return false;
        }
        match head.path.as_ref() {
            "/healthz" => writer
                .write_response_parts("200 OK", "text/plain; charset=utf-8", &[], b"ok\n", false)
                .await
                .is_ok(),
            "/readyz" => {
                let (status, body) = if self.source.ready.load(Ordering::Acquire) {
                    ("200 OK", b"ready\n".as_slice())
                } else {
                    ("503 Service Unavailable", b"not ready\n".as_slice())
                };
                writer
                    .write_response_parts(status, "text/plain; charset=utf-8", &[], body, false)
                    .await
                    .is_ok()
            }
            "/metrics" => {
                let body = render_openmetrics(&self.source);
                writer
                    .write_response_parts(
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        &[],
                        body.as_bytes(),
                        false,
                    )
                    .await
                    .is_ok()
            }
            _ => {
                let resp = HttpResponse::text("404 Not Found", "not found\n");
                writer.write_response(&resp, false).await.is_ok()
            }
        }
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
        let _ = writeln!(
            out,
            "enola_store_live_packs {}",
            store.manifest().live_pack_count()
        );
        let _ = writeln!(
            out,
            "enola_store_live_dicts {}",
            store.manifest().live_dict_count()
        );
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
