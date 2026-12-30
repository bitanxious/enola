//! Cloudflare R2 S3-compatible object backend and lease store.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kernel::NodeId;
use ring::hmac;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::manifest::{LeaseStore, ManifestError, PartitionLease};
use crate::placement::run_sync_bridge;

use super::{
    DEFAULT_RPC_TIMEOUT, MAX_HTTP_BODY_BYTES, ObjectBackend, ObjectBackendError, ObjectKey,
    ObjectMeta, PutCondition, STREAM_IO_BUF_BYTES, hex_encode, strip_etag_quotes,
};

const MAX_HTTP_HEADER_BYTES: usize = 64 << 10;
const MAX_HTTP_LINE_BYTES: usize = 8 << 10;
const MAX_TRAILER_BYTES: usize = 16 << 10;
const R2_SINGLE_PUT_LIMIT: u64 = 64 << 20;
const R2_MULTIPART_PART_BYTES: usize = 16 << 20;
const R2_MULTIPART_CONCURRENCY: usize = 6;
const R2_POOL_MAX_IDLE: usize = 16;
const R2_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const R2_MAX_RETRIES: u32 = 3;
const R2_RETRY_BASE_MS: u64 = 50;

/// Configuration for connecting to a Cloudflare R2 (S3-compatible) bucket.
#[derive(Debug, Clone)]
pub struct R2Config {
    pub name: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

enum R2Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

struct PooledConn {
    stream: R2Stream,
    idle_since: Instant,
}

struct R2Inner {
    config: R2Config,
    endpoint: ParsedEndpoint,
    tls_config: Option<Arc<ClientConfig>>,
    pool: AsyncMutex<VecDeque<PooledConn>>,
    jitter_counter: AtomicU64,
}

/// S3-compatible HTTP/1.1 [`ObjectBackend`] for Cloudflare R2 with `SigV4` signing and connection pooling.
pub struct CloudflareR2Backend {
    inner: Arc<R2Inner>,
}

/// [`LeaseStore`] implementation using conditional object puts for partition leader leases.
pub struct R2LeaseStore {
    backend: Arc<dyn ObjectBackend>,
    runtime: tokio::runtime::Handle,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    etag: Option<String>,
    content_length: Option<u64>,
    close_connection: bool,
    body: Vec<u8>,
}

struct HttpHead {
    status: u16,
    etag: Option<String>,
    content_length: Option<u64>,
    is_chunked: bool,
    close_connection: bool,
}

impl AsyncRead for R2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for R2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl R2Config {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            name: "cloudflare-r2".to_owned(),
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: "auto".to_owned(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            timeout: DEFAULT_RPC_TIMEOUT,
        }
    }
}

impl CloudflareR2Backend {
    pub fn new(config: R2Config) -> Result<Self, ObjectBackendError> {
        let endpoint = parse_endpoint(&config.endpoint)?;
        if config.bucket.is_empty() || config.bucket.contains('/') {
            return Err(ObjectBackendError::Unavailable(
                "invalid r2 bucket name".to_owned(),
            ));
        }
        let tls_config = if endpoint.use_tls {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .map_err(|error| ObjectBackendError::Unavailable(error.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(cfg))
        } else {
            None
        };
        Ok(Self {
            inner: Arc::new(R2Inner {
                config,
                endpoint,
                tls_config,
                pool: AsyncMutex::new(VecDeque::new()),
                jitter_counter: AtomicU64::new(1),
            }),
        })
    }
}

impl R2Inner {
    fn canonical_uri(&self, key: &ObjectKey) -> String {
        let mut path = String::new();
        if !self.endpoint.base_path.is_empty() {
            path.push('/');
            path.push_str(&uri_encode_path(&self.endpoint.base_path));
        }
        path.push('/');
        path.push_str(&uri_encode_path(&self.config.bucket));
        path.push('/');
        path.push_str(&uri_encode_path(key.as_str()));
        path
    }

    async fn acquire_stream(
        &self,
        allow_pooled: bool,
    ) -> Result<(R2Stream, bool), ObjectBackendError> {
        if allow_pooled {
            let now = Instant::now();
            let mut pool = self.pool.lock().await;
            while let Some(conn) = pool.pop_back() {
                if now.duration_since(conn.idle_since) <= R2_POOL_IDLE_TTL {
                    return Ok((conn.stream, true));
                }
            }
        }
        let stream = self.connect_fresh().await?;
        Ok((stream, false))
    }

    async fn connect_fresh(&self) -> Result<R2Stream, ObjectBackendError> {
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port)).await?;
        let _ = tcp.set_nodelay(true);
        if let Some(tls_cfg) = &self.tls_config {
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let server_name = ServerName::try_from(self.endpoint.host.clone())
                .map_err(|error| ObjectBackendError::Unavailable(error.to_string()))?;
            let tls = connector.connect(server_name, tcp).await?;
            Ok(R2Stream::Tls(Box::new(tls)))
        } else {
            Ok(R2Stream::Plain(tcp))
        }
    }

    async fn return_stream(&self, stream: R2Stream) {
        let mut pool = self.pool.lock().await;
        if pool.len() >= R2_POOL_MAX_IDLE {
            pool.pop_front();
        }
        pool.push_back(PooledConn {
            stream,
            idle_since: Instant::now(),
        });
    }

    fn backoff_delay(&self, attempt: u32) -> Duration {
        let exp = R2_RETRY_BASE_MS.saturating_mul(1u64 << attempt.min(5));
        let jitter = (self.jitter_counter.fetch_add(1, Ordering::Relaxed) % 37) * 5;
        Duration::from_millis(exp.saturating_add(jitter))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed(
        &self,
        method: &str,
        key: &ObjectKey,
        query: &str,
        extra_headers: &[(&str, String)],
        body: &[u8],
        idempotent: bool,
    ) -> Result<HttpResponse, ObjectBackendError> {
        validate_extra_headers(extra_headers)?;
        let uri = self.canonical_uri(key);
        let payload_hash = hex_encode(&Sha256::digest(body));
        let mut last_err = None;
        for attempt in 0..R2_MAX_RETRIES {
            let now = OffsetDateTime::now_utc();
            let raw_request = build_signed_http_request(
                method,
                &uri,
                query,
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                &self.config.secret_access_key,
                now,
                &payload_hash,
                extra_headers,
                body.len() as u64,
            );
            let res = timeout(
                self.config.timeout,
                self.execute_pooled(method == "HEAD", &raw_request, body, idempotent),
            )
            .await
            .map_err(|_| ObjectBackendError::Timeout)?;

            match res {
                Ok(resp)
                    if is_retryable_status(resp.status)
                        && (idempotent || matches!(resp.status, 429 | 503))
                        && attempt + 1 < R2_MAX_RETRIES =>
                {
                    sleep(self.backoff_delay(attempt)).await;
                    last_err = Some(ObjectBackendError::Http {
                        status: resp.status,
                        body: String::from_utf8_lossy(&resp.body).into_owned(),
                    });
                }
                Ok(resp) => return Ok(resp),
                Err(err)
                    if idempotent && is_retryable_error(&err) && attempt + 1 < R2_MAX_RETRIES =>
                {
                    sleep(self.backoff_delay(attempt)).await;
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or(ObjectBackendError::Timeout))
    }

    async fn execute_pooled(
        &self,
        is_head: bool,
        headers_bytes: &[u8],
        body: &[u8],
        idempotent: bool,
    ) -> Result<HttpResponse, ObjectBackendError> {
        let (mut stream, reused) = self.acquire_stream(idempotent).await?;
        match exchange_http(&mut stream, is_head, headers_bytes, body).await {
            Ok(resp) => {
                if !resp.close_connection {
                    self.return_stream(stream).await;
                }
                Ok(resp)
            }
            Err(err) if reused && idempotent && is_retryable_error(&err) => {
                let mut fresh = self.connect_fresh().await?;
                let resp = exchange_http(&mut fresh, is_head, headers_bytes, body).await?;
                if !resp.close_connection {
                    self.return_stream(fresh).await;
                }
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    async fn execute_file_put_pooled(
        &self,
        headers_bytes: &[u8],
        path: &Path,
        size: u64,
    ) -> Result<HttpResponse, ObjectBackendError> {
        let (mut stream, reused) = self.acquire_stream(true).await?;
        match exchange_http_file_body(&mut stream, headers_bytes, path, size).await {
            Ok(resp) => {
                if !resp.close_connection {
                    self.return_stream(stream).await;
                }
                Ok(resp)
            }
            Err(err) if reused && is_retryable_error(&err) => {
                let mut fresh = self.connect_fresh().await?;
                let resp = exchange_http_file_body(&mut fresh, headers_bytes, path, size).await?;
                if !resp.close_connection {
                    self.return_stream(fresh).await;
                }
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    async fn put_file_single(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let uri = self.canonical_uri(key);
        let payload_hash = hex_encode(&sha256);
        let op_timeout = self
            .config
            .timeout
            .saturating_add(Duration::from_secs((size / (1 << 20)).min(600)));
        for attempt in 0..R2_MAX_RETRIES {
            let now = OffsetDateTime::now_utc();
            let raw_request = build_signed_http_request(
                "PUT",
                &uri,
                "",
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                &self.config.secret_access_key,
                now,
                &payload_hash,
                &[],
                size,
            );
            let outcome = timeout(
                op_timeout,
                self.execute_file_put_pooled(&raw_request, path, size),
            )
            .await
            .map_err(|_| ObjectBackendError::Timeout)?;

            match outcome {
                Ok(resp) => match resp.status {
                    200 | 201 | 204 => {
                        return Ok(ObjectMeta {
                            size,
                            etag: resp.etag,
                        });
                    }
                    409 | 412 => return Err(ObjectBackendError::PreconditionFailed),
                    status if is_retryable_status(status) && attempt + 1 < R2_MAX_RETRIES => {
                        sleep(self.backoff_delay(attempt)).await;
                    }
                    status => {
                        return Err(ObjectBackendError::Http {
                            status,
                            body: String::from_utf8_lossy(&resp.body).into_owned(),
                        });
                    }
                },
                Err(err) if is_retryable_error(&err) && attempt + 1 < R2_MAX_RETRIES => {
                    sleep(self.backoff_delay(attempt)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(ObjectBackendError::Timeout)
    }

    async fn put_file_multipart(
        self: &Arc<Self>,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        expected_sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.put_file_multipart_with_part_size(
            key,
            path,
            size,
            expected_sha256,
            R2_MULTIPART_PART_BYTES,
        )
        .await
    }

    async fn put_file_multipart_with_part_size(
        self: &Arc<Self>,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        expected_sha256: [u8; 32],
        part_bytes: usize,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let meta_path = path.to_path_buf();
        let meta = tokio::task::spawn_blocking(move || std::fs::metadata(&meta_path))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))??;
        if meta.len() != size {
            return Err(ObjectBackendError::Protocol(format!(
                "local file size mismatch before multipart upload: expected {size}, found {}",
                meta.len()
            )));
        }
        let init_resp = self
            .send_signed("POST", key, "uploads=", &[], &[], false)
            .await?;
        if init_resp.status != 200 {
            return Err(ObjectBackendError::Http {
                status: init_resp.status,
                body: String::from_utf8_lossy(&init_resp.body).into_owned(),
            });
        }
        let body_text = String::from_utf8_lossy(&init_resp.body);
        let upload_id = extract_xml_tag(&body_text, "UploadId").ok_or_else(|| {
            ObjectBackendError::Unavailable("missing UploadId in multipart init".to_owned())
        })?;
        let encoded_uid = uri_encode_component(&upload_id);

        let result = self
            .upload_multipart_parts(key, path, size, expected_sha256, part_bytes, &encoded_uid)
            .await;
        match result {
            Ok(meta) => Ok(meta),
            Err(err) => {
                let abort_q = format!("uploadId={encoded_uid}");
                let _ = self
                    .send_signed("DELETE", key, &abort_q, &[], &[], true)
                    .await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn upload_multipart_parts(
        self: &Arc<Self>,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        expected_sha256: [u8; 32],
        part_bytes: usize,
        encoded_uid: &str,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let chunk_cap = part_bytes.max(1);
        let owned_path = path.to_path_buf();
        let abort_flag = Arc::new(AtomicBool::new(false));
        let reader_abort = Arc::clone(&abort_flag);
        let hasher_abort = Arc::clone(&abort_flag);
        let (part_tx, mut part_rx) = mpsc::channel::<(u32, Arc<Vec<u8>>)>(R2_MULTIPART_CONCURRENCY);
        let (hash_tx, mut hash_rx) = mpsc::channel::<Arc<Vec<u8>>>(R2_MULTIPART_CONCURRENCY);

        let hasher_handle = tokio::task::spawn_blocking(move || -> [u8; 32] {
            let mut hasher = Sha256::new();
            while let Some(part) = hash_rx.blocking_recv() {
                if hasher_abort.load(Ordering::Relaxed) {
                    continue;
                }
                hasher.update(part.as_slice());
            }
            hasher.finalize().into()
        });

        let reader_handle = tokio::task::spawn_blocking(
            move || -> Result<(), ObjectBackendError> {
                let mut file = File::open(&owned_path)?;
                let mut total_read = 0u64;
                let mut part_num = 1u32;
                let mut io_buf = vec![0u8; STREAM_IO_BUF_BYTES];
                loop {
                    if reader_abort.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    let mut part = Vec::with_capacity(
                        usize::try_from(size.saturating_sub(total_read).min(chunk_cap as u64))
                            .unwrap_or(chunk_cap),
                    );
                    while part.len() < chunk_cap {
                        let want = (chunk_cap - part.len()).min(io_buf.len());
                        let n = file.read(&mut io_buf[..want])?;
                        if n == 0 {
                            break;
                        }
                        total_read = total_read.saturating_add(n as u64);
                        if total_read > size {
                            return Err(ObjectBackendError::Protocol(format!(
                                "local file grew during multipart upload: expected {size}, read > {size}"
                            )));
                        }
                        part.extend_from_slice(&io_buf[..n]);
                    }
                    if part.is_empty() {
                        break;
                    }
                    let shared = Arc::new(part);
                    if part_tx
                        .blocking_send((part_num, Arc::clone(&shared)))
                        .is_err()
                    {
                        return Ok(());
                    }
                    if hash_tx.blocking_send(shared).is_err() {
                        return Ok(());
                    }
                    part_num = part_num.saturating_add(1);
                }
                if total_read != size {
                    return Err(ObjectBackendError::Protocol(format!(
                        "local file size changed during multipart upload: expected {size}, read {total_read}"
                    )));
                }
                Ok(())
            },
        );

        let shared_uid: Arc<str> = Arc::from(encoded_uid);
        let mut etags: Vec<(u32, String)> = Vec::new();
        let mut set: JoinSet<Result<(u32, String), ObjectBackendError>> = JoinSet::new();

        let spawn_part = |set: &mut JoinSet<Result<(u32, String), ObjectBackendError>>,
                          pnum: u32,
                          data: Arc<Vec<u8>>| {
            let inner = Arc::clone(self);
            let k = key.clone();
            let uid = Arc::clone(&shared_uid);
            set.spawn(async move {
                let query = format!("partNumber={pnum}&uploadId={uid}");
                let resp = inner
                    .send_signed("PUT", &k, &query, &[], data.as_slice(), true)
                    .await?;
                if resp.status != 200 {
                    return Err(ObjectBackendError::Http {
                        status: resp.status,
                        body: String::from_utf8_lossy(&resp.body).into_owned(),
                    });
                }
                let etag = resp.etag.ok_or_else(|| {
                    ObjectBackendError::Unavailable("missing ETag on multipart part".to_owned())
                })?;
                Ok((pnum, etag))
            });
        };

        let mut upload_err: Option<ObjectBackendError> = None;
        while let Some((pnum, data)) = part_rx.recv().await {
            while set.len() >= R2_MULTIPART_CONCURRENCY {
                if let Some(joined) = set.join_next().await {
                    let outcome = match joined {
                        Ok(res) => res,
                        Err(err) => Err(ObjectBackendError::Unavailable(err.to_string())),
                    };
                    match outcome {
                        Ok(pair) => etags.push(pair),
                        Err(err) => {
                            upload_err = Some(err);
                            break;
                        }
                    }
                }
            }
            if upload_err.is_some() {
                break;
            }
            spawn_part(&mut set, pnum, data);
        }
        drop(part_rx);

        if let Some(err) = upload_err {
            abort_flag.store(true, Ordering::Relaxed);
            set.abort_all();
            while set.join_next().await.is_some() {}
            let _ = reader_handle.await;
            let _ = hasher_handle.await;
            return Err(err);
        }

        while let Some(joined) = set.join_next().await {
            let outcome = match joined {
                Ok(res) => res,
                Err(err) => Err(ObjectBackendError::Unavailable(err.to_string())),
            };
            match outcome {
                Ok(pair) => etags.push(pair),
                Err(err) => {
                    abort_flag.store(true, Ordering::Relaxed);
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    let _ = reader_handle.await;
                    let _ = hasher_handle.await;
                    return Err(err);
                }
            }
        }

        let reader_res = reader_handle
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?;
        if let Err(err) = reader_res {
            abort_flag.store(true, Ordering::Relaxed);
            let _ = hasher_handle.await;
            return Err(err);
        }
        let actual_sha = hasher_handle
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?;
        if actual_sha != expected_sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }

        etags.sort_unstable_by_key(|(num, _)| *num);

        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in &etags {
            let _ = write!(
                xml,
                "<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        let complete_q = format!("uploadId={encoded_uid}");
        let resp = self
            .send_signed("POST", key, &complete_q, &[], xml.as_bytes(), false)
            .await?;
        if resp.status != 200 {
            return Err(ObjectBackendError::Http {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(ObjectMeta {
            size,
            etag: resp.etag,
        })
    }

    async fn verify_sha256_pooled(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let uri = self.canonical_uri(key);
        let payload_hash = hex_encode(&Sha256::digest([]));
        let now = OffsetDateTime::now_utc();
        let raw_request = build_signed_http_request(
            "GET",
            &uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            &self.config.secret_access_key,
            now,
            &payload_hash,
            &[],
            0,
        );
        let op_timeout = self.config.timeout.saturating_mul(10);
        timeout(op_timeout, async {
            let (mut stream, reused) = self.acquire_stream(true).await?;
            match verify_sha256_on_stream(&mut stream, key, &raw_request, expected_sha256).await {
                Ok((outcome, keep_alive)) => {
                    if keep_alive {
                        self.return_stream(stream).await;
                    }
                    outcome
                }
                Err(err) if reused && is_retryable_error(&err) => {
                    let mut fresh = self.connect_fresh().await?;
                    let (outcome, keep_alive) =
                        verify_sha256_on_stream(&mut fresh, key, &raw_request, expected_sha256)
                            .await?;
                    if keep_alive {
                        self.return_stream(fresh).await;
                    }
                    outcome
                }
                Err(err) => Err(err),
            }
        })
        .await
        .map_err(|_| ObjectBackendError::Timeout)?
    }
}

#[async_trait]
impl ObjectBackend for CloudflareR2Backend {
    fn name(&self) -> &str {
        &self.inner.config.name
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        self.put_conditional(key, bytes, sha256, PutCondition::Always)
            .await
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        if size <= R2_SINGLE_PUT_LIMIT {
            self.inner.put_file_single(key, path, size, sha256).await
        } else {
            self.inner.put_file_multipart(key, path, size, sha256).await
        }
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        let idempotent = matches!(condition, PutCondition::Always);
        let mut extra = Vec::new();
        match condition {
            PutCondition::Always => {}
            PutCondition::IfNoneMatch => extra.push(("if-none-match", "*".to_owned())),
            PutCondition::IfMatch(etag) => extra.push(("if-match", etag)),
        }
        let resp = self
            .inner
            .send_signed("PUT", key, "", &extra, bytes, idempotent)
            .await?;
        match resp.status {
            200 | 201 | 204 => Ok(ObjectMeta {
                size: bytes.len() as u64,
                etag: resp.etag,
            }),
            409 | 412 => Err(ObjectBackendError::PreconditionFailed),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(u64::from(len) - 1);
        let extra = [("range", format!("bytes={offset}-{end}"))];
        let resp = self
            .inner
            .send_signed("GET", key, "", &extra, &[], true)
            .await?;
        match resp.status {
            206 => Ok(resp.body),
            200 => {
                let Ok(start) = usize::try_from(offset) else {
                    return Ok(Vec::new());
                };
                if start >= resp.body.len() {
                    return Ok(Vec::new());
                }
                let end_idx = start.saturating_add(len as usize).min(resp.body.len());
                Ok(resp.body[start..end_idx].to_vec())
            }
            404 => Err(ObjectBackendError::NotFound(key.to_string())),
            416 => Ok(Vec::new()),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let resp = self
            .inner
            .send_signed("GET", key, "", &[], &[], true)
            .await?;
        match resp.status {
            200 => Ok((resp.body, resp.etag)),
            404 => Err(ObjectBackendError::NotFound(key.to_string())),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn get_if_none_match(
        &self,
        key: &ObjectKey,
        etag: &str,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, ObjectBackendError> {
        let extra = [("if-none-match", etag.to_owned())];
        let resp = self
            .inner
            .send_signed("GET", key, "", &extra, &[], true)
            .await?;
        match resp.status {
            200 => Ok(Some((resp.body, resp.etag))),
            304 => Ok(None),
            404 => Err(ObjectBackendError::NotFound(key.to_string())),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        self.inner.verify_sha256_pooled(key, expected_sha256).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let resp = self
            .inner
            .send_signed("HEAD", key, "", &[], &[], true)
            .await?;
        match resp.status {
            200 => Ok(Some(ObjectMeta {
                size: resp.content_length.unwrap_or(0),
                etag: resp.etag,
            })),
            404 => Ok(None),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let resp = self
            .inner
            .send_signed("DELETE", key, "", &[], &[], true)
            .await?;
        match resp.status {
            200 | 204 => Ok(true),
            404 => Ok(false),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }
}

impl R2LeaseStore {
    pub fn new(backend: Arc<dyn ObjectBackend>, runtime: tokio::runtime::Handle) -> Self {
        Self { backend, runtime }
    }

    fn lease_key(partition_id: u16) -> Result<ObjectKey, ManifestError> {
        ObjectKey::try_from(format!("partition/{partition_id:04}/lease.json"))
            .map_err(|_| ManifestError::Corrupt("invalid lease key"))
    }

    pub async fn get_async(
        &self,
        partition_id: u16,
    ) -> Result<Option<PartitionLease>, ManifestError> {
        let key = Self::lease_key(partition_id)?;
        let (bytes, etag) = match self.backend.get_all(&key).await {
            Ok(pair) => pair,
            Err(ObjectBackendError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(ManifestError::Io(io::Error::other(error.to_string()))),
        };
        let mut lease: PartitionLease = serde_json::from_slice(&bytes)
            .map_err(|_| ManifestError::Corrupt("invalid lease json"))?;
        if let Some(remote_etag) = etag {
            lease.etag = remote_etag;
        }
        Ok(Some(lease))
    }

    pub async fn acquire_or_promote_async(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError> {
        let key = Self::lease_key(partition_id)?;
        let (next_epoch, condition) = match expected_etag {
            None => (1u64, PutCondition::IfNoneMatch),
            Some(expected) => {
                let Some(current) = self.get_async(partition_id).await? else {
                    return Err(ManifestError::LeaseConflict { partition_id });
                };
                if strip_etag_quotes(&current.etag) != strip_etag_quotes(expected) {
                    return Err(ManifestError::LeaseConflict { partition_id });
                }
                (
                    current.epoch.saturating_add(1),
                    PutCondition::IfMatch(current.etag.clone()),
                )
            }
        };
        let mut lease = PartitionLease {
            partition_id,
            holder,
            epoch: next_epoch,
            etag: String::new(),
        };
        let bytes = serde_json::to_vec(&lease)
            .map_err(|_| ManifestError::Corrupt("failed to serialize lease"))?;
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let meta = match self
            .backend
            .put_conditional(&key, &bytes, sha256, condition)
            .await
        {
            Ok(meta) => meta,
            Err(ObjectBackendError::PreconditionFailed) => {
                return Err(ManifestError::LeaseConflict { partition_id });
            }
            Err(error) => return Err(ManifestError::Io(io::Error::other(error.to_string()))),
        };
        lease.etag = if let Some(etag) = meta.etag {
            etag
        } else {
            self.backend
                .head(&key)
                .await
                .map_err(|err| ManifestError::Io(io::Error::other(err.to_string())))?
                .and_then(|m| m.etag)
                .ok_or(ManifestError::Corrupt("lease put response missing etag"))?
        };
        Ok(lease)
    }
}

impl LeaseStore for R2LeaseStore {
    fn get(&self, partition_id: u16) -> Result<Option<PartitionLease>, ManifestError> {
        run_sync_bridge(&self.runtime, self.get_async(partition_id))?
    }

    fn acquire_or_promote(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError> {
        run_sync_bridge(
            &self.runtime,
            self.acquire_or_promote_async(partition_id, holder, expected_etag),
        )?
    }
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn validate_extra_headers(headers: &[(&str, String)]) -> Result<(), ObjectBackendError> {
    for (name, val) in headers {
        if name.bytes().any(|b| b == b'\r' || b == b'\n' || b == b':')
            || val.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(ObjectBackendError::Unavailable(
                "invalid control characters in http header".to_owned(),
            ));
        }
    }
    Ok(())
}

fn parse_endpoint(raw: &str) -> Result<ParsedEndpoint, ObjectBackendError> {
    let (use_tls, default_port, rest) = if let Some(s) = raw.strip_prefix("https://") {
        (true, 443u16, s)
    } else if let Some(s) = raw.strip_prefix("http://") {
        (false, 80u16, s)
    } else {
        return Err(ObjectBackendError::Unavailable(
            "endpoint must start with http:// or https://".to_owned(),
        ));
    };
    let (authority, path_raw) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(ObjectBackendError::Unavailable(
            "endpoint host is empty".to_owned(),
        ));
    }
    let (host, port, is_ipv6) = if let Some(bracket_end) = authority.rfind(']') {
        if !authority.starts_with('[') || bracket_end <= 1 {
            return Err(ObjectBackendError::Unavailable(
                "malformed ipv6 host".to_owned(),
            ));
        }
        let h = &authority[1..bracket_end];
        let after = &authority[bracket_end + 1..];
        let p = if let Some(port_s) = after.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| ObjectBackendError::Unavailable("invalid port".to_owned()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(ObjectBackendError::Unavailable(
                "malformed endpoint authority".to_owned(),
            ));
        };
        (h.to_owned(), p, true)
    } else if let Some(colon) = authority.rfind(':') {
        let h = &authority[..colon];
        if h.is_empty() {
            return Err(ObjectBackendError::Unavailable(
                "endpoint host is empty".to_owned(),
            ));
        }
        let p = authority[colon + 1..]
            .parse::<u16>()
            .map_err(|_| ObjectBackendError::Unavailable("invalid port".to_owned()))?;
        (h.to_owned(), p, false)
    } else {
        (authority.to_owned(), default_port, false)
    };
    let host_part = if is_ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_part
    } else {
        format!("{host_part}:{port}")
    };
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        host_header,
        base_path: path_raw.trim_matches('/').to_owned(),
    })
}

#[allow(clippy::too_many_arguments)]
fn build_signed_http_request(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    now: OffsetDateTime,
    payload_sha256_hex: &str,
    extra_headers: &[(&str, String)],
    content_length: u64,
) -> Vec<u8> {
    let date_stamp = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let amz_date = format!(
        "{date_stamp}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    let mut headers: Vec<(&str, String)> = Vec::with_capacity(extra_headers.len() + 3);
    headers.push(("host", host_header.to_owned()));
    headers.push(("x-amz-content-sha256", payload_sha256_hex.to_owned()));
    headers.push(("x-amz-date", amz_date.clone()));
    for (name, val) in extra_headers {
        headers.push((*name, val.clone()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let authorization = compute_sigv4_authorization(
        method,
        canonical_uri,
        canonical_query,
        &headers,
        payload_sha256_hex,
        &date_stamp,
        &amz_date,
        region,
        "s3",
        access_key,
        secret_key,
    );

    let mut req = if canonical_query.is_empty() {
        format!("{method} {canonical_uri} HTTP/1.1\r\n")
    } else {
        format!("{method} {canonical_uri}?{canonical_query} HTTP/1.1\r\n")
    };
    for (name, val) in &headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(val);
        req.push_str("\r\n");
    }
    if content_length > 0 || method == "PUT" || method == "POST" {
        let _ = write!(req, "content-length: {content_length}\r\n");
    }
    req.push_str("authorization: ");
    req.push_str(&authorization);
    req.push_str("\r\nconnection: keep-alive\r\n\r\n");
    req.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn compute_sigv4_authorization(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    sorted_headers: &[(&str, String)],
    payload_sha256_hex: &str,
    date_stamp: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (name, val)) in sorted_headers.iter().enumerate() {
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(name);
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(val.trim());
        canonical_headers.push('\n');
    }
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let canonical_hash = hex_encode(&Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

async fn exchange_http<S>(
    stream: &mut S,
    is_head: bool,
    headers_bytes: &[u8],
    body: &[u8],
) -> Result<HttpResponse, ObjectBackendError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(headers_bytes).await?;
    let mut write_aborted = false;
    if !body.is_empty()
        && let Err(err) = stream.write_all(body).await
    {
        if matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            write_aborted = true;
        } else {
            return Err(ObjectBackendError::Io(err));
        }
    }
    if !write_aborted && let Err(err) = stream.flush().await {
        if !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            return Err(ObjectBackendError::Io(err));
        }
        write_aborted = true;
    }

    let mut reader = BufReader::new(stream);
    let mut head = read_http_head(&mut reader).await?;
    if write_aborted {
        head.close_connection = true;
    }

    if is_head || head.status == 204 || head.status == 304 {
        return Ok(HttpResponse {
            status: head.status,
            etag: head.etag,
            content_length: head.content_length,
            close_connection: head.close_connection,
            body: Vec::new(),
        });
    }

    let (resp_body, eof_delimited) = read_http_body(&mut reader, &head).await?;
    Ok(HttpResponse {
        status: head.status,
        etag: head.etag,
        content_length: head.content_length,
        close_connection: head.close_connection || eof_delimited,
        body: resp_body,
    })
}

async fn exchange_http_file_body<S>(
    stream: &mut S,
    headers_bytes: &[u8],
    path: &Path,
    expected_size: u64,
) -> Result<HttpResponse, ObjectBackendError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(headers_bytes).await?;
    let owned = path.to_path_buf();
    let (tx, mut rx) = mpsc::channel::<io::Result<Vec<u8>>>(4);
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut file = match File::open(&owned) {
            Ok(f) => f,
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });

    let mut sent = 0u64;
    let mut write_aborted = false;
    while let Some(item) = rx.recv().await {
        let chunk = item?;
        sent = sent.saturating_add(chunk.len() as u64);
        if sent > expected_size {
            drop(rx);
            let _ = reader_task.await;
            return Err(ObjectBackendError::Protocol(format!(
                "local file grew during streaming http put: expected {expected_size}, read > {expected_size}"
            )));
        }
        if let Err(err) = stream.write_all(&chunk).await {
            if matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) {
                write_aborted = true;
                break;
            }
            drop(rx);
            let _ = reader_task.await;
            return Err(ObjectBackendError::Io(err));
        }
    }
    drop(rx);
    let _ = reader_task.await;
    if !write_aborted && sent != expected_size {
        return Err(ObjectBackendError::Protocol(format!(
            "local file size changed during streaming http put: expected {expected_size}, sent {sent}"
        )));
    }
    if !write_aborted && let Err(err) = stream.flush().await {
        if !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            return Err(ObjectBackendError::Io(err));
        }
        write_aborted = true;
    }

    let mut reader = BufReader::new(stream);
    let head = read_http_head(&mut reader).await?;
    if head.status == 204 || head.status == 304 {
        return Ok(HttpResponse {
            status: head.status,
            etag: head.etag,
            content_length: head.content_length,
            close_connection: head.close_connection || write_aborted,
            body: Vec::new(),
        });
    }
    let (resp_body, eof_delimited) = read_http_body(&mut reader, &head).await?;
    Ok(HttpResponse {
        status: head.status,
        etag: head.etag,
        content_length: head.content_length,
        close_connection: head.close_connection || write_aborted || eof_delimited,
        body: resp_body,
    })
}

async fn verify_sha256_on_stream<S>(
    stream: &mut S,
    key: &ObjectKey,
    raw_request: &[u8],
    expected_sha256: [u8; 32],
) -> Result<(Result<u64, ObjectBackendError>, bool), ObjectBackendError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(raw_request).await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let head = read_http_head(&mut reader).await?;
    if head.status == 404 {
        return Ok((Err(ObjectBackendError::NotFound(key.to_string())), false));
    }
    if head.status != 200 {
        return Ok((
            Err(ObjectBackendError::Http {
                status: head.status,
                body: String::new(),
            }),
            false,
        ));
    }
    let (total, actual, eof_delimited) = hash_http_body_streaming(&mut reader, &head).await?;
    let keep_alive = !head.close_connection && !eof_delimited;
    if actual != expected_sha256 {
        return Ok((Err(ObjectBackendError::ChecksumMismatch), keep_alive));
    }
    Ok((Ok(total), keep_alive))
}

async fn read_http_head<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<HttpHead, ObjectBackendError> {
    loop {
        let status_line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
        if status_line.is_empty() {
            return Err(ObjectBackendError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before http status line",
            )));
        }
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let status = parts
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| {
                ObjectBackendError::Unavailable("malformed http status line".to_owned())
            })?;

        let mut received_header_len = status_line.len();
        let mut content_length: Option<u64> = None;
        let mut is_chunked = false;
        let mut close_connection = version == "HTTP/1.0";
        let mut etag: Option<String> = None;

        loop {
            let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
            if line.is_empty() {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof inside http headers",
                )));
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            received_header_len = received_header_len.saturating_add(line.len());
            if received_header_len > MAX_HTTP_HEADER_BYTES {
                return Err(ObjectBackendError::Unavailable(
                    "http headers too large".to_owned(),
                ));
            }
            if let Some((k, v)) = line.split_once(':') {
                let key_lc = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key_lc.as_str() {
                    "content-length" => {
                        content_length = val.parse::<u64>().ok();
                    }
                    "transfer-encoding" => {
                        if val.to_ascii_lowercase().contains("chunked") {
                            is_chunked = true;
                        }
                    }
                    "connection" => {
                        let lc = val.to_ascii_lowercase();
                        if lc.contains("close") {
                            close_connection = true;
                        } else if lc.contains("keep-alive") {
                            close_connection = false;
                        }
                    }
                    "etag" => {
                        etag = Some(val.to_owned());
                    }
                    _ => {}
                }
            }
        }

        if (100..200).contains(&status) {
            continue;
        }
        return Ok(HttpHead {
            status,
            etag,
            content_length,
            is_chunked,
            close_connection,
        });
    }
}

async fn read_http_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    head: &HttpHead,
) -> Result<(Vec<u8>, bool), ObjectBackendError> {
    if head.is_chunked {
        return read_chunked_body(reader).await;
    }
    if let Some(clen) = head.content_length {
        if clen > MAX_HTTP_BODY_BYTES as u64 {
            return Err(ObjectBackendError::Unavailable(
                "http body exceeds maximum size".to_owned(),
            ));
        }
        let len = usize::try_from(clen).unwrap_or(0);
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        return Ok((buf, false));
    }
    let mut buf = Vec::new();
    let limit = (MAX_HTTP_BODY_BYTES as u64).saturating_add(1);
    reader.take(limit).read_to_end(&mut buf).await?;
    if buf.len() > MAX_HTTP_BODY_BYTES {
        return Err(ObjectBackendError::Unavailable(
            "http body exceeds maximum size".to_owned(),
        ));
    }
    Ok((buf, true))
}

async fn hash_http_body_streaming<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    head: &HttpHead,
) -> Result<(u64, [u8; 32], bool), ObjectBackendError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];

    if head.is_chunked {
        loop {
            let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
            if line.is_empty() {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof in chunked stream",
                )));
            }
            let size_str = line.trim().split(';').next().unwrap_or("");
            let mut remaining = u64::from_str_radix(size_str, 16)
                .map_err(|_| ObjectBackendError::Unavailable("invalid chunked size".to_owned()))?;
            if remaining == 0 {
                let eof_delimited = !drain_chunk_trailers(reader).await?;
                return Ok((total, hasher.finalize().into(), eof_delimited));
            }
            while remaining > 0 {
                let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                reader.read_exact(&mut buf[..want]).await?;
                hasher.update(&buf[..want]);
                total = total.saturating_add(want as u64);
                remaining -= want as u64;
            }
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
        }
    }

    if let Some(mut remaining) = head.content_length {
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = reader.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof before content-length",
                )));
            }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
            remaining -= n as u64;
        }
        return Ok((total, hasher.finalize().into(), false));
    }

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().into(), true))
}

async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, ObjectBackendError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(ObjectBackendError::Unavailable(
                    "http line exceeds maximum length".to_owned(),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(ObjectBackendError::Unavailable(
                "http line exceeds maximum length".to_owned(),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map_err(|_| ObjectBackendError::Unavailable("non-utf8 http header line".to_owned()))
}

async fn read_chunked_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(Vec<u8>, bool), ObjectBackendError> {
    let mut out = Vec::new();
    loop {
        let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
        if line.is_empty() {
            return Err(ObjectBackendError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected eof before chunked terminator",
            )));
        }
        let size_str = line.trim().split(';').next().unwrap_or("");
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| ObjectBackendError::Unavailable("invalid chunked size".to_owned()))?;
        if chunk_len == 0 {
            let eof_delimited = !drain_chunk_trailers(reader).await?;
            return Ok((out, eof_delimited));
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(ObjectBackendError::Unavailable(
                "chunked body exceeds limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
}

async fn drain_chunk_trailers<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<bool, ObjectBackendError> {
    let mut total = 0usize;
    loop {
        let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
        if line.is_empty() {
            return Ok(false);
        }
        total = total.saturating_add(line.len());
        if total > MAX_TRAILER_BYTES {
            return Err(ObjectBackendError::Protocol(
                "chunked trailer section exceeds maximum size".to_owned(),
            ));
        }
        if line == "\r\n" || line == "\n" {
            return Ok(true);
        }
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

fn is_retryable_error(error: &ObjectBackendError) -> bool {
    match error {
        ObjectBackendError::Timeout => true,
        ObjectBackendError::Io(err) => matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted
        ),
        _ => false,
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_owned())
}

fn uri_encode_path(path: &str) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn uri_encode_component(val: &str) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(val.len());
    for byte in val.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoint_preserves_ipv6_brackets() {
        let ep = parse_endpoint("https://[2001:db8::1]:8443/r2").unwrap();
        assert_eq!(ep.host, "2001:db8::1");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.host_header, "[2001:db8::1]:8443");
        assert_eq!(ep.base_path, "r2");
    }

    #[test]
    fn aws_sigv4_matches_official_s3_get_test_vector() {
        let headers = vec![
            ("host", "examplebucket.s3.amazonaws.com".to_owned()),
            ("range", "bytes=0-9".to_owned()),
            (
                "x-amz-content-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            ),
            ("x-amz-date", "20130524T000000Z".to_owned()),
        ];
        let auth = compute_sigv4_authorization(
            "GET",
            "/test.txt",
            "",
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20130524",
            "20130524T000000Z",
            "us-east-1",
            "s3",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[tokio::test]
    async fn http_parser_handles_100_continue_204_and_rejects_truncated_chunked() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nETag: \"abc\"\r\n\r\n";
        let mut reader = BufReader::new(&wire[..]);
        let head = read_http_head(&mut reader).await.unwrap();
        assert_eq!(head.status, 204);
        assert_eq!(head.etag.as_deref(), Some("\"abc\""));

        let truncated = b"5\r\nhel";
        let mut trunc_reader = BufReader::new(&truncated[..]);
        assert!(read_chunked_body(&mut trunc_reader).await.is_err());

        let missing_zero = b"5\r\nhello\r\n";
        let mut eof_reader = BufReader::new(&missing_zero[..]);
        assert!(read_chunked_body(&mut eof_reader).await.is_err());

        // Premature EOF after 0\r\n without terminating CRLF marks eof_delimited = true.
        let premature_eof = b"5\r\nhello\r\n0\r\n";
        let mut prem_reader = BufReader::new(&premature_eof[..]);
        let (body, eof_delimited) = read_chunked_body(&mut prem_reader).await.unwrap();
        assert_eq!(body, b"hello");
        assert!(eof_delimited);

        // Clean CRLF after trailers marks eof_delimited = false.
        let clean = b"5\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut clean_reader = BufReader::new(&clean[..]);
        let (body2, eof_delimited2) = read_chunked_body(&mut clean_reader).await.unwrap();
        assert_eq!(body2, b"hello");
        assert!(!eof_delimited2);

        // Oversized trailers exceeding MAX_TRAILER_BYTES fail with Protocol error.
        let mut oversized = b"0\r\n".to_vec();
        for _ in 0..300 {
            oversized.extend_from_slice(
                b"X-Pad: 012345678901234567890123456789012345678901234567890123456789\r\n",
            );
        }
        oversized.extend_from_slice(b"\r\n");
        let mut over_reader = BufReader::new(&oversized[..]);
        assert!(matches!(
            read_chunked_body(&mut over_reader).await,
            Err(ObjectBackendError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn exchange_http_file_body_returns_protocol_error_on_size_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("short.bin");
        std::fs::write(&path, b"short").unwrap();
        let (mut client, _server) = tokio::io::duplex(4_096);
        let err = exchange_http_file_body(&mut client, b"PUT /k HTTP/1.1\r\n\r\n", &path, 128)
            .await
            .unwrap_err();
        assert!(matches!(err, ObjectBackendError::Protocol(_)));
        assert!(!is_retryable_error(&err));
    }

    #[tokio::test]
    async fn non_idempotent_request_bypasses_stale_pool_and_never_retries_after_write() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = accepts_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2_048];
                let _ = sock.read(&mut buf).await;
                if n == 0 {
                    // First request stays keep-alive, then server closes silently.
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                    drop(sock);
                } else if n == 1 {
                    // Second connection succeeds cleanly for conditional PUT on fresh socket.
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                } else {
                    // Third connection reads the conditional PUT request (write already started!)
                    // and drops without replying: client must NOT retry onto a 4th socket.
                    drop(sock);
                }
            }
        });

        let cfg = R2Config::new(
            format!("http://127.0.0.1:{}", addr.port()),
            "bucket",
            "ak",
            "sk",
        );
        let backend = CloudflareR2Backend::new(cfg).unwrap();
        let key = ObjectKey::try_from("lease/test").unwrap();
        // Warm pool with an idempotent HEAD request, then wait for server to close socket #0.
        assert!(backend.head(&key).await.unwrap().is_some());
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 1. Non-idempotent conditional put bypasses stale pooled socket #0 and dials fresh #1.
        let data = b"lease-payload";
        let sha: [u8; 32] = Sha256::digest(data).into();
        let meta = backend
            .put_conditional(&key, data, sha, PutCondition::IfNoneMatch)
            .await
            .unwrap();
        assert_eq!(meta.etag.as_deref(), Some("\"e1\""));
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        // 2. When server drops socket #2 after receiving the conditional PUT write, client
        // returns an error and MUST NOT retry onto a 4th connection.
        let err = backend
            .put_conditional(&key, data, sha, PutCondition::IfNoneMatch)
            .await
            .unwrap_err();
        assert!(matches!(err, ObjectBackendError::Io(_)));
        assert_eq!(accepts.load(Ordering::SeqCst), 3);

        server.abort();
    }

    #[tokio::test]
    async fn put_file_multipart_aborts_on_sha256_mismatch() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let saw_abort = Arc::new(AtomicBool::new(false));
        let saw_complete = Arc::new(AtomicBool::new(false));
        let abort_c = Arc::clone(&saw_abort);
        let complete_c = Arc::clone(&saw_complete);

        let server = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let abort_t = Arc::clone(&abort_c);
                let complete_t = Arc::clone(&complete_c);
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut reader = BufReader::new(r);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut content_len = 0usize;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut discard = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut discard).await;
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    let (method, target) = (parts[0], parts[1]);
                    let resp = if method == "POST" && target.contains("uploads=") {
                        let xml = "<InitiateMultipartUploadResult><UploadId>uid-1</UploadId></InitiateMultipartUploadResult>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        )
                    } else if method == "PUT" && target.contains("partNumber=") {
                        "HTTP/1.1 200 OK\r\nETag: \"part-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    } else if method == "DELETE" && target.contains("uploadId=uid-1") {
                        abort_t.store(true, Ordering::SeqCst);
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    } else if method == "POST" && target.contains("uploadId=uid-1") {
                        complete_t.store(true, Ordering::SeqCst);
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    let _ = w.write_all(resp.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("multi.bin");
        let payload = vec![0x3cu8; 160 << 10];
        std::fs::write(&file_path, &payload).unwrap();

        let cfg = R2Config::new(
            format!("http://127.0.0.1:{}", addr.port()),
            "bucket",
            "ak",
            "sk",
        );
        let backend = CloudflareR2Backend::new(cfg).unwrap();
        let key = ObjectKey::try_from("seg/multi.eblk").unwrap();
        let wrong_sha = [0xffu8; 32];
        let err = backend
            .inner
            .put_file_multipart_with_part_size(
                &key,
                &file_path,
                payload.len() as u64,
                wrong_sha,
                64 << 10,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ObjectBackendError::ChecksumMismatch));
        assert!(saw_abort.load(Ordering::SeqCst));
        assert!(!saw_complete.load(Ordering::SeqCst));

        server.abort();
    }
}
