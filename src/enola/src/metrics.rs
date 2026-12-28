use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use kernel::KernelClient;
use store::Store;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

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

pub struct MetricsServerHandle {
    addr: SocketAddr,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl MetricsServerHandle {
    pub async fn start(bind: SocketAddr, source: Arc<MetricsSource>) -> Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let tok = cancel.clone();
        let sem = Arc::new(Semaphore::new(METRICS_MAX_CONNS));
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    () = tok.cancelled() => break,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    continue;
                };
                let src = Arc::clone(&source);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = timeout(METRICS_IO_TIMEOUT, handle_http_conn(stream, &src)).await;
                });
            }
        });
        Ok(Self { addr, cancel, task })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

async fn handle_http_conn(mut stream: TcpStream, source: &MetricsSource) {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut hdr_line = String::new();
    for _ in 0..64 {
        hdr_line.clear();
        if reader.read_line(&mut hdr_line).await.unwrap_or(0) == 0
            || hdr_line == "\r\n"
            || hdr_line == "\n"
        {
            break;
        }
    }

    if method != "GET" && method != "HEAD" {
        let _ = write_response(
            &mut write_half,
            "405 Method Not Allowed",
            "text/plain",
            b"method not allowed\n",
            method == "HEAD",
        )
        .await;
        return;
    }

    match path {
        "/healthz" => {
            let _ = write_response(
                &mut write_half,
                "200 OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                method == "HEAD",
            )
            .await;
        }
        "/readyz" => {
            if source.ready.load(Ordering::Acquire) {
                let _ = write_response(
                    &mut write_half,
                    "200 OK",
                    "text/plain; charset=utf-8",
                    b"ready\n",
                    method == "HEAD",
                )
                .await;
            } else {
                let _ = write_response(
                    &mut write_half,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    b"not ready\n",
                    method == "HEAD",
                )
                .await;
            }
        }
        "/metrics" => {
            let body = render_openmetrics(source);
            let _ = write_response(
                &mut write_half,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
                method == "HEAD",
            )
            .await;
        }
        _ => {
            let _ = write_response(
                &mut write_half,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                method == "HEAD",
            )
            .await;
        }
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes()).await?;
    if !is_head {
        writer.write_all(body).await?;
    }
    writer.flush().await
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
