use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const MAX_LINE_BYTES: usize = 8 << 10;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 << 10;
const MAX_TRAILER_BYTES: usize = 8 << 10;
const READ_CHUNK_BYTES: usize = 64 << 10;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const DRAIN_GRACE: Duration = Duration::from_secs(5);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub bind: SocketAddr,
    pub max_connections: usize,
    pub max_tls_handshakes: usize,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub io_timeout: Duration,
    pub max_requests_per_conn: usize,
    pub tls: Option<HttpTlsConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug, Clone)]
pub struct RequestHead {
    pub method: String,
    pub raw_target: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub framing: BodyFraming,
    pub expect_continue: bool,
    pub keep_alive: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BodyError {
    #[error("request body exceeds maximum allowed size")]
    TooLarge,
    #[error("malformed chunked transfer encoding")]
    MalformedChunked,
    #[error("request body read timed out")]
    Timeout,
    #[error("unexpected eof while reading request body")]
    UnexpectedEof,
    #[error("request body io error")]
    Io(#[from] io::Error),
}

#[derive(Clone, Copy)]
enum HeadError {
    Eof,
    Timeout,
    Protocol(&'static str, &'static str),
    Io,
}

pub struct HttpBody<'a> {
    reader: &'a mut (dyn AsyncBufRead + Unpin + Send),
    framing: BodyFraming,
    remaining_fixed: u64,
    chunk_remaining: u64,
    chunk_expect_crlf: bool,
    total_read: u64,
    max_bytes: u64,
    io_timeout: Duration,
    drained: bool,
}

pub struct HttpWriter<'a> {
    writer: &'a mut (dyn AsyncWrite + Unpin + Send),
    is_head: bool,
    keep_alive: bool,
    closed_by_response: bool,
    io_timeout: Duration,
}

pub trait HttpHandler: Send + Sync + 'static {
    fn handle<'a, 'b>(
        &'a self,
        head: RequestHead,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> BoxFuture<'a, bool>;
}

pub struct HttpServerHandle {
    addr: SocketAddr,
    cancel: CancellationToken,
    accept_task: JoinHandle<()>,
    conn_tasks: Arc<AsyncMutex<JoinSet<()>>>,
}

impl HttpServerConfig {
    pub const fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            max_connections: 128,
            max_tls_handshakes: 64,
            header_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(30),
            max_requests_per_conn: 1_000,
            tls: None,
        }
    }
}

impl RequestHead {
    pub fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn bearer_token(&self) -> Option<&str> {
        let value = self.header("authorization")?;
        let mut parts = value.splitn(2, ' ');
        let scheme = parts.next()?;
        let token = parts.next()?.trim();
        if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
            Some(token)
        } else {
            None
        }
    }
}

impl HttpResponse {
    pub fn text(status: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn json(status: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body,
        }
    }

    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}

impl<'a> HttpBody<'a> {
    fn new(
        reader: &'a mut (dyn AsyncBufRead + Unpin + Send),
        framing: BodyFraming,
        io_timeout: Duration,
    ) -> Self {
        let (remaining_fixed, drained) = match framing {
            BodyFraming::None | BodyFraming::ContentLength(0) => (0, true),
            BodyFraming::ContentLength(n) => (n, false),
            BodyFraming::Chunked => (0, false),
        };
        Self {
            reader,
            framing,
            remaining_fixed,
            chunk_remaining: 0,
            chunk_expect_crlf: false,
            total_read: 0,
            max_bytes: u64::MAX,
            io_timeout,
            drained,
        }
    }

    pub const fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_bytes = max_bytes;
    }

    pub const fn declared_len(&self) -> Option<u64> {
        match self.framing {
            BodyFraming::None => Some(0),
            BodyFraming::ContentLength(n) => Some(n),
            BodyFraming::Chunked => None,
        }
    }

    pub const fn is_drained(&self) -> bool {
        self.drained
    }

    pub async fn read_chunk_into(&mut self, buf: &mut Vec<u8>) -> Result<usize, BodyError> {
        buf.clear();
        if self.drained {
            return Ok(0);
        }
        match self.framing {
            BodyFraming::None => {
                self.drained = true;
                Ok(0)
            }
            BodyFraming::ContentLength(total) => {
                if total > self.max_bytes {
                    return Err(BodyError::TooLarge);
                }
                if self.remaining_fixed == 0 {
                    self.drained = true;
                    return Ok(0);
                }
                let want = usize::try_from(self.remaining_fixed.min(READ_CHUNK_BYTES as u64))
                    .unwrap_or(READ_CHUNK_BYTES);
                buf.resize(want, 0);
                let n = timeout(self.io_timeout, self.reader.read(buf))
                    .await
                    .map_err(|_| BodyError::Timeout)??;
                if n == 0 {
                    buf.clear();
                    return Err(BodyError::UnexpectedEof);
                }
                buf.truncate(n);
                self.remaining_fixed = self.remaining_fixed.saturating_sub(n as u64);
                self.total_read = self.total_read.saturating_add(n as u64);
                if self.remaining_fixed == 0 {
                    self.drained = true;
                }
                Ok(n)
            }
            BodyFraming::Chunked => self.read_chunked_piece_into(buf).await,
        }
    }

    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        let mut buf = Vec::new();
        let n = self.read_chunk_into(&mut buf).await?;
        if n == 0 { Ok(None) } else { Ok(Some(buf)) }
    }

    pub async fn read_all(&mut self) -> Result<Vec<u8>, BodyError> {
        if let Some(declared) = self.declared_len()
            && declared > self.max_bytes
        {
            return Err(BodyError::TooLarge);
        }
        let cap = self
            .declared_len()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(1 << 20);
        let mut out = Vec::with_capacity(cap);
        let mut scratch = Vec::new();
        while self.read_chunk_into(&mut scratch).await? > 0 {
            out.extend_from_slice(&scratch);
        }
        Ok(out)
    }

    async fn read_chunked_piece_into(&mut self, buf: &mut Vec<u8>) -> Result<usize, BodyError> {
        if self.chunk_remaining == 0 {
            if self.chunk_expect_crlf {
                let mut crlf = [0u8; 2];
                timeout(self.io_timeout, self.reader.read_exact(&mut crlf))
                    .await
                    .map_err(|_| BodyError::Timeout)??;
                if crlf != *b"\r\n" {
                    return Err(BodyError::MalformedChunked);
                }
                self.chunk_expect_crlf = false;
            }
            let size_line = read_bounded_line(self.reader, MAX_LINE_BYTES, self.io_timeout)
                .await
                .map_err(map_head_to_body_err)?;
            let size_token = size_line
                .split(';')
                .next()
                .map(str::trim)
                .ok_or(BodyError::MalformedChunked)?;
            if size_token.is_empty() {
                return Err(BodyError::MalformedChunked);
            }
            let chunk_size =
                u64::from_str_radix(size_token, 16).map_err(|_| BodyError::MalformedChunked)?;
            if chunk_size == 0 {
                drain_trailers(self.reader, self.io_timeout).await?;
                self.drained = true;
                return Ok(0);
            }
            let projected = self.total_read.checked_add(chunk_size);
            if projected.is_none_or(|n| n > self.max_bytes) {
                return Err(BodyError::TooLarge);
            }
            self.chunk_remaining = chunk_size;
            self.chunk_expect_crlf = true;
        }
        let want = usize::try_from(self.chunk_remaining.min(READ_CHUNK_BYTES as u64))
            .unwrap_or(READ_CHUNK_BYTES);
        buf.resize(want, 0);
        let n = timeout(self.io_timeout, self.reader.read(buf))
            .await
            .map_err(|_| BodyError::Timeout)??;
        if n == 0 {
            buf.clear();
            return Err(BodyError::UnexpectedEof);
        }
        buf.truncate(n);
        self.chunk_remaining = self.chunk_remaining.saturating_sub(n as u64);
        self.total_read = self.total_read.saturating_add(n as u64);
        Ok(n)
    }
}

impl<'a> HttpWriter<'a> {
    fn new(
        writer: &'a mut (dyn AsyncWrite + Unpin + Send),
        keep_alive: bool,
        is_head: bool,
        io_timeout: Duration,
    ) -> Self {
        Self {
            writer,
            is_head,
            keep_alive,
            closed_by_response: false,
            io_timeout,
        }
    }

    pub const fn allows_keep_alive(&self) -> bool {
        self.keep_alive && !self.closed_by_response
    }

    pub const fn is_head(&self) -> bool {
        self.is_head
    }

    pub async fn send_continue(&mut self) -> io::Result<()> {
        timeout(
            self.io_timeout,
            self.writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "flush timeout"))?
    }

    pub async fn write_response(
        &mut self,
        response: &HttpResponse,
        force_close: bool,
    ) -> io::Result<()> {
        let keep = self.keep_alive && !force_close;
        if !keep {
            self.closed_by_response = true;
        }
        let conn = if keep { "keep-alive" } else { "close" };
        let mut head = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
            response.status,
            response.content_type,
            response.body.len(),
            conn
        );
        for (name, value) in &response.extra_headers {
            if !has_crlf(name) && !has_crlf(value) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
        }
        head.push_str("\r\n");
        timeout(self.io_timeout, self.writer.write_all(head.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        if !self.is_head && !response.body.is_empty() {
            timeout(self.io_timeout, self.writer.write_all(&response.body))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        }
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "flush timeout"))?
    }

    pub async fn write_stream_headers(
        &mut self,
        status: &str,
        content_type: &str,
        content_length: Option<u64>,
        extra_headers: &[(&str, String)],
        force_close: bool,
    ) -> io::Result<()> {
        let keep = self.keep_alive && !force_close;
        if !keep {
            self.closed_by_response = true;
        }
        let conn = if keep { "keep-alive" } else { "close" };
        let mut head = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n");
        if let Some(len) = content_length {
            let _ = write!(head, "Content-Length: {len}\r\n");
        } else {
            head.push_str("Transfer-Encoding: chunked\r\n");
        }
        let _ = write!(head, "Connection: {conn}\r\n");
        for (name, value) in extra_headers {
            if !has_crlf(name) && !has_crlf(value) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
        }
        head.push_str("\r\n");
        timeout(self.io_timeout, self.writer.write_all(head.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "flush timeout"))?
    }

    pub async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.is_head || bytes.is_empty() {
            return Ok(());
        }
        timeout(self.io_timeout, self.writer.write_all(bytes))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
    }

    pub async fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.is_head || bytes.is_empty() {
            return Ok(());
        }
        let mut hdr_buf = [0u8; 20];
        let hdr = format_chunk_header(bytes.len(), &mut hdr_buf);
        let total = hdr.len() + bytes.len() + 2;
        if total <= 4_096 {
            let mut stack = [0u8; 4_096];
            stack[..hdr.len()].copy_from_slice(hdr);
            stack[hdr.len()..hdr.len() + bytes.len()].copy_from_slice(bytes);
            stack[hdr.len() + bytes.len()..total].copy_from_slice(b"\r\n");
            return timeout(self.io_timeout, self.writer.write_all(&stack[..total]))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?;
        }
        let mut framed = Vec::with_capacity(total);
        framed.extend_from_slice(hdr);
        framed.extend_from_slice(bytes);
        framed.extend_from_slice(b"\r\n");
        timeout(self.io_timeout, self.writer.write_all(&framed))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
    }

    pub async fn finish_chunked(&mut self) -> io::Result<()> {
        if !self.is_head {
            timeout(self.io_timeout, self.writer.write_all(b"0\r\n\r\n"))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        }
        self.flush().await
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "flush timeout"))?
    }
}

impl HttpServerHandle {
    pub async fn start<H: HttpHandler>(config: HttpServerConfig, handler: Arc<H>) -> Result<Self> {
        let tls_acceptor = match &config.tls {
            Some(tls) => Some(TlsAcceptor::from(load_tls_server_config(tls)?)),
            None => None,
        };
        let listener = TcpListener::bind(config.bind)
            .await
            .with_context(|| format!("failed to bind http listener on {}", config.bind))?;
        let addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let tok = cancel.clone();
        let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let hs_sem = Arc::new(Semaphore::new(config.max_tls_handshakes.max(1)));
        let conn_tasks = Arc::new(AsyncMutex::new(JoinSet::new()));
        let conn_tasks_bg = Arc::clone(&conn_tasks);

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    () = tok.cancelled() => break,
                };
                let (tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "http accept failed");
                        tokio::select! {
                            () = sleep(ACCEPT_ERR_BACKOFF) => {}
                            () = tok.cancelled() => break,
                        }
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    continue;
                };
                let h = Arc::clone(&handler);
                let cfg = config.clone();
                let conn_cancel = tok.child_token();
                let tls_opt = tls_acceptor.clone();
                let hs_sem_c = Arc::clone(&hs_sem);

                let mut tasks = conn_tasks_bg.lock().await;
                while tasks.try_join_next().is_some() {}
                tasks.spawn(async move {
                    let _permit = conn_permit;
                    if let Some(acceptor) = tls_opt {
                        let Ok(hs_permit) = hs_sem_c.try_acquire_owned() else {
                            return;
                        };
                        let tls_res = tokio::select! {
                            res = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)) => res,
                            () = conn_cancel.cancelled() => return,
                        };
                        drop(hs_permit);
                        let Ok(Ok(tls_stream)) = tls_res else {
                            return;
                        };
                        serve_stream(tls_stream, h, &cfg, conn_cancel).await;
                    } else {
                        serve_stream(tcp, h, &cfg, conn_cancel).await;
                    }
                });
            }
        });

        Ok(Self {
            addr,
            cancel,
            accept_task,
            conn_tasks,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.accept_task.await;
        let drain = async {
            let mut tasks = self.conn_tasks.lock().await;
            while tasks.join_next().await.is_some() {}
        };
        if timeout(DRAIN_GRACE, drain).await.is_err() {
            let mut tasks = self.conn_tasks.lock().await;
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }
}

pub fn format_chunk_header(mut len: usize, buf: &mut [u8; 20]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 20usize;
    pos -= 1;
    buf[pos] = b'\n';
    pos -= 1;
    buf[pos] = b'\r';
    if len == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while len > 0 {
            pos -= 1;
            buf[pos] = HEX[len & 0x0f];
            len >>= 4;
        }
    }
    &buf[pos..]
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

pub fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    bool::from(left.ct_eq(right))
}

pub fn percent_decode(input: &str, plus_as_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'%' => {
                let hi = hex_nibble(*bytes.get(idx + 1)?)?;
                let lo = hex_nibble(*bytes.get(idx + 2)?)?;
                let val = (hi << 4) | lo;
                if val == 0 {
                    return None;
                }
                out.push(val);
                idx += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                idx += 1;
            }
            0 => return None,
            b => {
                out.push(b);
                idx += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

async fn serve_stream<S, H>(
    stream: S,
    handler: Arc<H>,
    cfg: &HttpServerConfig,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: HttpHandler,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(16 << 10, read_half);

    for req_idx in 0..cfg.max_requests_per_conn {
        let first_timeout = if req_idx == 0 {
            cfg.header_timeout
        } else {
            cfg.idle_timeout
        };
        let parsed = tokio::select! {
            res = read_request_head(&mut reader, first_timeout, cfg.header_timeout) => res,
            () = cancel.cancelled() => return,
        };
        let head = match parsed {
            Ok(h) => h,
            Err(HeadError::Eof | HeadError::Timeout | HeadError::Io) => return,
            Err(HeadError::Protocol(status, msg)) => {
                let mut w = HttpWriter::new(&mut write_half, false, false, cfg.io_timeout);
                let _ = w
                    .write_response(&HttpResponse::text(status, msg), true)
                    .await;
                return;
            }
        };
        let is_head = head.method == "HEAD";
        let want_keep_alive = head.keep_alive && req_idx + 1 < cfg.max_requests_per_conn;
        let framing = head.framing;
        let mut body = HttpBody::new(&mut reader, framing, cfg.io_timeout);
        let mut writer = HttpWriter::new(&mut write_half, want_keep_alive, is_head, cfg.io_timeout);
        let allow_keep = handler.handle(head, &mut body, &mut writer).await;
        if !allow_keep || !body.is_drained() || !writer.allows_keep_alive() {
            return;
        }
    }
}

struct ParsedRequestLine {
    method: String,
    raw_target: String,
    path: String,
    query: Vec<(String, String)>,
    default_keep_alive: bool,
}

struct HeaderMeta {
    content_length: Option<u64>,
    has_te: bool,
    expect_continue: bool,
    keep_alive: bool,
}

fn parse_request_line(request_line: &str) -> Result<ParsedRequestLine, HeadError> {
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HeadError::Protocol(
            "400 Bad Request",
            "invalid request line\n",
        ))?
        .to_owned();
    let raw_target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HeadError::Protocol(
            "400 Bad Request",
            "missing request target\n",
        ))?
        .to_owned();
    let version = parts.next().ok_or(HeadError::Protocol(
        "400 Bad Request",
        "missing http version\n",
    ))?;
    if parts.next().is_some() {
        return Err(HeadError::Protocol(
            "400 Bad Request",
            "malformed request line\n",
        ));
    }
    let default_keep_alive = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(HeadError::Protocol(
                "505 HTTP Version Not Supported",
                "unsupported http version\n",
            ));
        }
    };
    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target.as_str(), None),
    };
    let path = percent_decode(raw_path, false).ok_or(HeadError::Protocol(
        "400 Bad Request",
        "invalid path encoding\n",
    ))?;
    let mut query = Vec::new();
    if let Some(qs) = raw_query {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode(k_raw, true).ok_or(HeadError::Protocol(
                "400 Bad Request",
                "invalid query key\n",
            ))?;
            let v = percent_decode(v_raw, true).ok_or(HeadError::Protocol(
                "400 Bad Request",
                "invalid query value\n",
            ))?;
            query.push((k, v));
        }
    }
    Ok(ParsedRequestLine {
        method,
        raw_target,
        path,
        query,
        default_keep_alive,
    })
}

fn apply_header(meta: &mut HeaderMeta, name: &str, value: &str) -> Result<(), HeadError> {
    if name == "content-length" {
        if meta.content_length.is_some() {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "duplicate content-length header\n",
            ));
        }
        let parsed = value
            .parse::<u64>()
            .map_err(|_| HeadError::Protocol("400 Bad Request", "invalid content-length\n"))?;
        meta.content_length = Some(parsed);
    } else if name == "transfer-encoding" {
        if meta.has_te {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "duplicate transfer-encoding header\n",
            ));
        }
        if !value.eq_ignore_ascii_case("chunked") {
            return Err(HeadError::Protocol(
                "501 Not Implemented",
                "unsupported transfer-encoding\n",
            ));
        }
        meta.has_te = true;
    } else if name == "expect" {
        if value.eq_ignore_ascii_case("100-continue") {
            meta.expect_continue = true;
        } else {
            return Err(HeadError::Protocol(
                "417 Expectation Failed",
                "unsupported expect header\n",
            ));
        }
    } else if name == "connection" {
        for token in value.split(',').map(str::trim) {
            if token.eq_ignore_ascii_case("close") {
                meta.keep_alive = false;
            } else if token.eq_ignore_ascii_case("keep-alive") {
                meta.keep_alive = true;
            }
        }
    }
    Ok(())
}

async fn read_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    first_line_timeout: Duration,
    header_timeout: Duration,
) -> Result<RequestHead, HeadError> {
    let request_line = read_bounded_line(reader, MAX_LINE_BYTES, first_line_timeout).await?;
    let parsed = parse_request_line(&request_line)?;
    let deadline = tokio::time::Instant::now() + header_timeout;
    let mut headers = Vec::new();
    let mut total_hdr_bytes = request_line.len();
    let mut meta = HeaderMeta {
        content_length: None,
        has_te: false,
        expect_continue: false,
        keep_alive: parsed.default_keep_alive,
    };

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(HeadError::Timeout);
        }
        let line = read_bounded_line(reader, MAX_LINE_BYTES, remaining).await?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HeadError::Protocol(
                "431 Request Header Fields Too Large",
                "too many headers\n",
            ));
        }
        total_hdr_bytes = total_hdr_bytes.saturating_add(line.len());
        if total_hdr_bytes > MAX_HEADER_BYTES {
            return Err(HeadError::Protocol(
                "431 Request Header Fields Too Large",
                "headers exceed limit\n",
            ));
        }
        let (name_raw, value_raw) = line
            .split_once(':')
            .ok_or(HeadError::Protocol("400 Bad Request", "malformed header\n"))?;
        let name = name_raw.trim().to_ascii_lowercase();
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "invalid header name\n",
            ));
        }
        let value = value_raw.trim().to_owned();
        apply_header(&mut meta, &name, &value)?;
        headers.push((name, value));
    }

    if meta.has_te && meta.content_length.is_some() {
        return Err(HeadError::Protocol(
            "400 Bad Request",
            "conflicting transfer-encoding and content-length\n",
        ));
    }
    let framing = if meta.has_te {
        BodyFraming::Chunked
    } else if let Some(len) = meta.content_length {
        BodyFraming::ContentLength(len)
    } else {
        BodyFraming::None
    };

    Ok(RequestHead {
        method: parsed.method,
        raw_target: parsed.raw_target,
        path: parsed.path,
        query: parsed.query,
        headers,
        framing,
        expect_continue: meta.expect_continue,
        keep_alive: meta.keep_alive,
    })
}

async fn read_bounded_line<R: AsyncBufRead + Unpin + ?Sized>(
    reader: &mut R,
    max_len: usize,
    wait: Duration,
) -> Result<String, HeadError> {
    let mut buf = Vec::with_capacity(128);
    let fut = async {
        loop {
            let available = reader.fill_buf().await.map_err(|_| HeadError::Io)?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Err(HeadError::Eof);
                }
                return Err(HeadError::Protocol("400 Bad Request", "truncated line\n"));
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len().saturating_add(take) > max_len {
                    return Err(HeadError::Protocol(
                        "431 Request Header Fields Too Large",
                        "header line exceeds limit\n",
                    ));
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let avail_len = available.len();
            if buf.len().saturating_add(avail_len) > max_len {
                return Err(HeadError::Protocol(
                    "431 Request Header Fields Too Large",
                    "header line exceeds limit\n",
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(avail_len);
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        String::from_utf8(buf)
            .map_err(|_| HeadError::Protocol("400 Bad Request", "non-utf8 header\n"))
    };
    timeout(wait, fut).await.map_err(|_| HeadError::Timeout)?
}

async fn drain_trailers<R: AsyncBufRead + Unpin + ?Sized>(
    reader: &mut R,
    wait: Duration,
) -> Result<(), BodyError> {
    let mut seen = 0usize;
    loop {
        let line = read_bounded_line(reader, MAX_LINE_BYTES, wait)
            .await
            .map_err(map_head_to_body_err)?;
        if line.is_empty() {
            return Ok(());
        }
        seen = seen.saturating_add(line.len());
        if seen > MAX_TRAILER_BYTES {
            return Err(BodyError::MalformedChunked);
        }
    }
}

fn map_head_to_body_err(err: HeadError) -> BodyError {
    match err {
        HeadError::Eof => BodyError::UnexpectedEof,
        HeadError::Timeout => BodyError::Timeout,
        HeadError::Protocol(_, _) => BodyError::MalformedChunked,
        HeadError::Io => BodyError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "http body read failed",
        )),
    }
}

#[allow(deprecated)]
fn load_tls_server_config(tls: &HttpTlsConfig) -> Result<Arc<ServerConfig>> {
    check_tls_key_permissions(&tls.key_path)?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert_path)
        .with_context(|| format!("failed to open tls cert {}", tls.cert_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse tls cert {}", tls.cert_path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!(
            "tls certificate file {} contains no certificates",
            tls.cert_path.display()
        ));
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key_path)
        .with_context(|| format!("failed to load tls key {}", tls.key_path.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure tls versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid tls certificate or private key")?;
    Ok(Arc::new(cfg))
}

fn check_tls_key_permissions(path: &Path) -> Result<()> {
    let meta =
        fs::metadata(path).with_context(|| format!("failed to stat tls key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(anyhow!(
                "tls key {} is world-accessible (mode {:04o})",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
