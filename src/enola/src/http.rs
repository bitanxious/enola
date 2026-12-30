use std::borrow::Cow;
use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const MAX_LINE_BYTES: usize = 8 << 10;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 << 10;
const MAX_TRAILER_BYTES: usize = 8 << 10;
const READ_CHUNK_BYTES: usize = 64 << 10;
const COALESCE_BODY_MAX_BYTES: usize = 64 << 10;
const HEAD_BUF_TRIM_CAP: usize = 64 << 10;
const RESP_BUF_TRIM_CAP: usize = 256 << 10;
const INLINE_HEADERS: usize = 16;
const INLINE_QUERY_PAIRS: usize = 8;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const DRAIN_GRACE: Duration = Duration::from_secs(5);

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
pub struct RequestHead<'a> {
    pub method: &'a str,
    pub raw_target: &'a str,
    pub path: Cow<'a, str>,
    headers: &'a [(&'a str, &'a str)],
    query: &'a [(Cow<'a, str>, Cow<'a, str>)],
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

#[derive(Debug, Clone, Copy)]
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

struct SmallHeaders<'a> {
    inline: [(&'a str, &'a str); INLINE_HEADERS],
    len: usize,
    overflow: Option<Vec<(&'a str, &'a str)>>,
}

struct SmallQueryPairs<'a> {
    inline: [(Cow<'a, str>, Cow<'a, str>); INLINE_QUERY_PAIRS],
    len: usize,
    overflow: Option<Vec<(Cow<'a, str>, Cow<'a, str>)>>,
}

struct RawHead {
    req_range: (usize, usize),
    header_ranges: [(usize, usize); MAX_HEADERS],
    header_len: usize,
}

pub struct StreamPermitGuard {
    _permit: OwnedSemaphorePermit,
}

pub struct HttpWriter<'a> {
    writer: &'a mut (dyn AsyncWrite + Unpin + Send),
    resp_buf: &'a mut Vec<u8>,
    is_head: bool,
    keep_alive: bool,
    closed_by_response: bool,
    io_timeout: Duration,
    cancel: &'a CancellationToken,
    conn_permit: Option<&'a mut Option<OwnedSemaphorePermit>>,
}

pub trait HttpHandler: Send + Sync + 'static {
    fn handle<'a, 'b>(
        &'a self,
        head: RequestHead<'a>,
        body: &'a mut HttpBody<'b>,
        writer: &'a mut HttpWriter<'b>,
    ) -> impl Future<Output = bool> + Send + 'a;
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

impl<'a> SmallHeaders<'a> {
    const fn new() -> Self {
        Self {
            inline: [("", ""); INLINE_HEADERS],
            len: 0,
            overflow: None,
        }
    }

    fn push(&mut self, pair: (&'a str, &'a str)) {
        if let Some(vec) = &mut self.overflow {
            vec.push(pair);
            self.len = vec.len();
            return;
        }
        if self.len < INLINE_HEADERS {
            self.inline[self.len] = pair;
            self.len += 1;
            return;
        }
        let mut vec = Vec::with_capacity(MAX_HEADERS);
        vec.extend_from_slice(&self.inline);
        vec.push(pair);
        self.len = vec.len();
        self.overflow = Some(vec);
    }

    #[inline]
    fn as_slice(&self) -> &[(&'a str, &'a str)] {
        match &self.overflow {
            Some(vec) => vec.as_slice(),
            None => &self.inline[..self.len],
        }
    }
}

impl<'a> SmallQueryPairs<'a> {
    fn new() -> Self {
        Self {
            inline: std::array::from_fn(|_| (Cow::Borrowed(""), Cow::Borrowed(""))),
            len: 0,
            overflow: None,
        }
    }

    fn push(&mut self, pair: (Cow<'a, str>, Cow<'a, str>)) {
        if let Some(vec) = &mut self.overflow {
            vec.push(pair);
            self.len = vec.len();
            return;
        }
        if self.len < INLINE_QUERY_PAIRS {
            self.inline[self.len] = pair;
            self.len += 1;
            return;
        }
        let mut vec = Vec::with_capacity(INLINE_QUERY_PAIRS * 2);
        for slot in &mut self.inline {
            vec.push(std::mem::replace(
                slot,
                (Cow::Borrowed(""), Cow::Borrowed("")),
            ));
        }
        vec.push(pair);
        self.len = vec.len();
        self.overflow = Some(vec);
    }

    #[inline]
    fn as_slice(&self) -> &[(Cow<'a, str>, Cow<'a, str>)] {
        match &self.overflow {
            Some(vec) => vec.as_slice(),
            None => &self.inline[..self.len],
        }
    }
}

impl<'a> RequestHead<'a> {
    /// Returns the parsed HTTP headers borrowed from the per-connection read buffer.
    pub const fn headers(&self) -> &'a [(&'a str, &'a str)] {
        self.headers
    }

    /// Returns the percent-decoded query pairs borrowed from per-request scratch storage.
    pub const fn query(&self) -> &'a [(Cow<'a, str>, Cow<'a, str>)] {
        self.query
    }

    /// Looks up the first header matching `name` using ASCII case-insensitive comparison.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    /// Looks up the first query parameter whose decoded key equals `key`.
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k.as_ref() == key)
            .map(|(_, v)| v.as_ref())
    }

    /// Extracts the Bearer token from the `Authorization` header, if present and non-empty.
    pub fn bearer_token(&self) -> Option<&'a str> {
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

    pub async fn fill_buf_chunk(&mut self) -> Result<&[u8], BodyError> {
        if self.drained {
            return Ok(&[]);
        }
        match self.framing {
            BodyFraming::None => {
                self.drained = true;
                Ok(&[])
            }
            BodyFraming::ContentLength(total) => {
                if total > self.max_bytes {
                    return Err(BodyError::TooLarge);
                }
                if self.remaining_fixed == 0 {
                    self.drained = true;
                    return Ok(&[]);
                }
                let avail = timeout(self.io_timeout, self.reader.fill_buf())
                    .await
                    .map_err(|_| BodyError::Timeout)??;
                if avail.is_empty() {
                    return Err(BodyError::UnexpectedEof);
                }
                let cap = usize::try_from(self.remaining_fixed.min(avail.len() as u64))
                    .unwrap_or(avail.len());
                Ok(&avail[..cap])
            }
            BodyFraming::Chunked => {
                if self.chunk_remaining == 0 {
                    self.advance_chunk_header().await?;
                    if self.drained {
                        return Ok(&[]);
                    }
                }
                let avail = timeout(self.io_timeout, self.reader.fill_buf())
                    .await
                    .map_err(|_| BodyError::Timeout)??;
                if avail.is_empty() {
                    return Err(BodyError::UnexpectedEof);
                }
                let cap = usize::try_from(self.chunk_remaining.min(avail.len() as u64))
                    .unwrap_or(avail.len());
                Ok(&avail[..cap])
            }
        }
    }

    pub fn consume_chunk(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        match self.framing {
            BodyFraming::None => {}
            BodyFraming::ContentLength(_) => {
                let take = usize::try_from(self.remaining_fixed.min(n as u64)).unwrap_or(n);
                self.reader.consume(take);
                self.remaining_fixed = self.remaining_fixed.saturating_sub(take as u64);
                self.total_read = self.total_read.saturating_add(take as u64);
                if self.remaining_fixed == 0 {
                    self.drained = true;
                }
            }
            BodyFraming::Chunked => {
                let take = usize::try_from(self.chunk_remaining.min(n as u64)).unwrap_or(n);
                self.reader.consume(take);
                self.chunk_remaining = self.chunk_remaining.saturating_sub(take as u64);
                self.total_read = self.total_read.saturating_add(take as u64);
            }
        }
    }

    pub async fn read_chunk_into(&mut self, buf: &mut Vec<u8>) -> Result<usize, BodyError> {
        buf.clear();
        let slice = self.fill_buf_chunk().await?;
        let take = slice.len().min(READ_CHUNK_BYTES);
        if take == 0 {
            return Ok(0);
        }
        buf.extend_from_slice(&slice[..take]);
        self.consume_chunk(take);
        Ok(take)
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
        loop {
            let chunk = self.fill_buf_chunk().await?;
            if chunk.is_empty() {
                break;
            }
            let n = chunk.len();
            out.extend_from_slice(chunk);
            self.consume_chunk(n);
        }
        Ok(out)
    }

    async fn advance_chunk_header(&mut self) -> Result<(), BodyError> {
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
        if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyError::MalformedChunked);
        }
        let chunk_size =
            u64::from_str_radix(size_token, 16).map_err(|_| BodyError::MalformedChunked)?;
        if chunk_size == 0 {
            drain_trailers(self.reader, self.io_timeout).await?;
            self.drained = true;
            return Ok(());
        }
        let projected = self.total_read.checked_add(chunk_size);
        if projected.is_none_or(|n| n > self.max_bytes) {
            return Err(BodyError::TooLarge);
        }
        self.chunk_remaining = chunk_size;
        self.chunk_expect_crlf = true;
        Ok(())
    }
}

impl<'a> HttpWriter<'a> {
    fn new(
        writer: &'a mut (dyn AsyncWrite + Unpin + Send),
        resp_buf: &'a mut Vec<u8>,
        keep_alive: bool,
        is_head: bool,
        io_timeout: Duration,
        cancel: &'a CancellationToken,
        conn_permit: Option<&'a mut Option<OwnedSemaphorePermit>>,
    ) -> Self {
        Self {
            writer,
            resp_buf,
            is_head,
            keep_alive,
            closed_by_response: false,
            io_timeout,
            cancel,
            conn_permit,
        }
    }

    pub const fn allows_keep_alive(&self) -> bool {
        self.keep_alive && !self.closed_by_response
    }

    pub const fn is_head(&self) -> bool {
        self.is_head
    }

    pub const fn cancel_token(&self) -> &CancellationToken {
        self.cancel
    }

    /// Drops the regular HTTP connection permit immediately and transfers ownership of the
    /// dedicated stream permit to the returned guard while disabling post-stream keep-alive.
    pub fn upgrade_to_stream(&mut self, permit: OwnedSemaphorePermit) -> StreamPermitGuard {
        if let Some(slot) = self.conn_permit.as_deref_mut() {
            drop(slot.take());
        }
        self.closed_by_response = true;
        StreamPermitGuard { _permit: permit }
    }

    pub async fn send_continue(&mut self) -> io::Result<()> {
        timeout(self.io_timeout, async {
            self.writer
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
    }

    /// Writes an HTTP/1.1 response, coalescing headers and bodies up to 64 KiB into a single write.
    pub async fn write_response_parts(
        &mut self,
        status: &str,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        force_close: bool,
    ) -> io::Result<()> {
        let keep = self.keep_alive && !force_close;
        if !keep {
            self.closed_by_response = true;
        }
        let conn = if keep { "keep-alive" } else { "close" };
        let mut len_buf = [0u8; 20];
        let len_ascii = format_u64_ascii(body.len() as u64, &mut len_buf);

        let coalesce_body =
            !self.is_head && !body.is_empty() && body.len() <= COALESCE_BODY_MAX_BYTES;
        let extra_est: usize = extra_headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + 4)
            .sum();
        let reserve = 96
            + status.len()
            + content_type.len()
            + extra_est
            + if coalesce_body { body.len() } else { 0 };
        self.resp_buf.clear();
        self.resp_buf.reserve(reserve);

        self.resp_buf.extend_from_slice(b"HTTP/1.1 ");
        self.resp_buf.extend_from_slice(status.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\nContent-Type: ");
        self.resp_buf.extend_from_slice(content_type.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\nContent-Length: ");
        self.resp_buf.extend_from_slice(len_ascii);
        self.resp_buf.extend_from_slice(b"\r\nConnection: ");
        self.resp_buf.extend_from_slice(conn.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\n");
        for &(name, value) in extra_headers {
            if !has_crlf(name) && !has_crlf(value) {
                self.resp_buf.extend_from_slice(name.as_bytes());
                self.resp_buf.extend_from_slice(b": ");
                self.resp_buf.extend_from_slice(value.as_bytes());
                self.resp_buf.extend_from_slice(b"\r\n");
            }
        }
        self.resp_buf.extend_from_slice(b"\r\n");

        if coalesce_body {
            self.resp_buf.extend_from_slice(body);
            timeout(self.io_timeout, async {
                self.writer.write_all(self.resp_buf).await?;
                self.writer.flush().await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
        } else {
            let is_head = self.is_head;
            timeout(self.io_timeout, async {
                self.writer.write_all(self.resp_buf).await?;
                if !is_head && !body.is_empty() {
                    self.writer.write_all(body).await?;
                }
                self.writer.flush().await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
        }
    }

    pub async fn write_response(
        &mut self,
        response: &HttpResponse,
        force_close: bool,
    ) -> io::Result<()> {
        if response.extra_headers.is_empty() {
            return self
                .write_response_parts(
                    response.status,
                    response.content_type,
                    &[],
                    &response.body,
                    force_close,
                )
                .await;
        }
        let mut stack = [("", ""); 8];
        if response.extra_headers.len() <= stack.len() {
            for (slot, (k, v)) in stack.iter_mut().zip(&response.extra_headers) {
                *slot = (k.as_str(), v.as_str());
            }
            return self
                .write_response_parts(
                    response.status,
                    response.content_type,
                    &stack[..response.extra_headers.len()],
                    &response.body,
                    force_close,
                )
                .await;
        }
        let borrowed: Vec<(&str, &str)> = response
            .extra_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.write_response_parts(
            response.status,
            response.content_type,
            &borrowed,
            &response.body,
            force_close,
        )
        .await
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
        self.resp_buf.clear();
        self.resp_buf.extend_from_slice(b"HTTP/1.1 ");
        self.resp_buf.extend_from_slice(status.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\nContent-Type: ");
        self.resp_buf.extend_from_slice(content_type.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\n");
        if let Some(len) = content_length {
            let mut len_buf = [0u8; 20];
            let len_ascii = format_u64_ascii(len, &mut len_buf);
            self.resp_buf.extend_from_slice(b"Content-Length: ");
            self.resp_buf.extend_from_slice(len_ascii);
            self.resp_buf.extend_from_slice(b"\r\n");
        } else {
            self.resp_buf
                .extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        self.resp_buf.extend_from_slice(b"Connection: ");
        self.resp_buf.extend_from_slice(conn.as_bytes());
        self.resp_buf.extend_from_slice(b"\r\n");
        for (name, value) in extra_headers {
            if !has_crlf(name) && !has_crlf(value) {
                self.resp_buf.extend_from_slice(name.as_bytes());
                self.resp_buf.extend_from_slice(b": ");
                self.resp_buf.extend_from_slice(value.as_bytes());
                self.resp_buf.extend_from_slice(b"\r\n");
            }
        }
        self.resp_buf.extend_from_slice(b"\r\n");
        timeout(self.io_timeout, async {
            self.writer.write_all(self.resp_buf).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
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
        self.resp_buf.clear();
        self.resp_buf.reserve(total);
        self.resp_buf.extend_from_slice(hdr);
        self.resp_buf.extend_from_slice(bytes);
        self.resp_buf.extend_from_slice(b"\r\n");
        timeout(self.io_timeout, self.writer.write_all(self.resp_buf))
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
                    let conn_permit = Some(conn_permit);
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
                        let (read_half, write_half) = tokio::io::split(tls_stream);
                        serve_halves(read_half, write_half, h, &cfg, conn_cancel, conn_permit)
                            .await;
                    } else {
                        let (read_half, write_half) = tcp.into_split();
                        serve_halves(read_half, write_half, h, &cfg, conn_cancel, conn_permit)
                            .await;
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

/// Percent-decodes an HTTP path or query component, borrowing `input` directly when unchanged.
pub fn percent_decode_cow(input: &str, plus_as_space: bool) -> Option<Cow<'_, str>> {
    let bytes = input.as_bytes();
    let mut needs_decode = false;
    for &b in bytes {
        if b == 0 {
            return None;
        }
        if b == b'%' || (plus_as_space && b == b'+') {
            needs_decode = true;
            break;
        }
    }
    if !needs_decode {
        return Some(Cow::Borrowed(input));
    }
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
    String::from_utf8(out).ok().map(Cow::Owned)
}

pub fn percent_decode(input: &str, plus_as_space: bool) -> Option<String> {
    percent_decode_cow(input, plus_as_space).map(Cow::into_owned)
}

async fn serve_halves<R, W, H>(
    read_half: R,
    mut write_half: W,
    handler: Arc<H>,
    cfg: &HttpServerConfig,
    cancel: CancellationToken,
    mut conn_permit: Option<OwnedSemaphorePermit>,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    H: HttpHandler,
{
    let mut reader = BufReader::with_capacity(16 << 10, read_half);
    let mut head_buf = Vec::with_capacity(4 << 10);
    let mut resp_buf = Vec::with_capacity(8 << 10);

    for req_idx in 0..cfg.max_requests_per_conn {
        let first_timeout = if req_idx == 0 {
            cfg.header_timeout
        } else {
            cfg.idle_timeout
        };
        let raw_res = tokio::select! {
            res = read_raw_head(&mut reader, &mut head_buf, first_timeout, cfg.header_timeout) => res,
            () = cancel.cancelled() => return,
        };
        let raw_head = match raw_res {
            Ok(raw) => raw,
            Err(HeadError::Eof | HeadError::Timeout | HeadError::Io) => return,
            Err(HeadError::Protocol(status, msg)) => {
                let mut w = HttpWriter::new(
                    &mut write_half,
                    &mut resp_buf,
                    false,
                    false,
                    cfg.io_timeout,
                    &cancel,
                    None,
                );
                let _ = w
                    .write_response_parts(
                        status,
                        "text/plain; charset=utf-8",
                        &[],
                        msg.as_bytes(),
                        true,
                    )
                    .await;
                return;
            }
        };

        let mut headers_buf = SmallHeaders::new();
        let mut query_buf = SmallQueryPairs::new();
        let head = match parse_raw_head(&head_buf, &raw_head, &mut headers_buf, &mut query_buf) {
            Ok(h) => h,
            Err(HeadError::Eof | HeadError::Timeout | HeadError::Io) => return,
            Err(HeadError::Protocol(status, msg)) => {
                let mut w = HttpWriter::new(
                    &mut write_half,
                    &mut resp_buf,
                    false,
                    false,
                    cfg.io_timeout,
                    &cancel,
                    None,
                );
                let _ = w
                    .write_response_parts(
                        status,
                        "text/plain; charset=utf-8",
                        &[],
                        msg.as_bytes(),
                        true,
                    )
                    .await;
                return;
            }
        };

        let is_head = head.method == "HEAD";
        let want_keep_alive = head.keep_alive && req_idx + 1 < cfg.max_requests_per_conn;
        let framing = head.framing;
        let keep_conn = {
            let mut body = HttpBody::new(&mut reader, framing, cfg.io_timeout);
            let mut writer = HttpWriter::new(
                &mut write_half,
                &mut resp_buf,
                want_keep_alive,
                is_head,
                cfg.io_timeout,
                &cancel,
                Some(&mut conn_permit),
            );
            let allow_keep = handler.handle(head, &mut body, &mut writer).await;
            allow_keep && body.is_drained() && writer.allows_keep_alive() && conn_permit.is_some()
        };
        if !keep_conn {
            return;
        }
        if head_buf.capacity() > HEAD_BUF_TRIM_CAP {
            head_buf = Vec::new();
        }
        if resp_buf.capacity() > RESP_BUF_TRIM_CAP {
            resp_buf = Vec::new();
        }
    }
}

struct ParsedRequestLine<'a> {
    method: &'a str,
    raw_target: &'a str,
    path: Cow<'a, str>,
    default_keep_alive: bool,
}

struct HeaderMeta {
    content_length: Option<u64>,
    has_te: bool,
    expect_continue: bool,
    keep_alive: bool,
}

fn parse_request_line<'a>(
    request_line: &'a str,
    query_buf: &mut SmallQueryPairs<'a>,
) -> Result<ParsedRequestLine<'a>, HeadError> {
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HeadError::Protocol(
            "400 Bad Request",
            "invalid request line\n",
        ))?;
    let raw_target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HeadError::Protocol(
            "400 Bad Request",
            "missing request target\n",
        ))?;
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
        None => (raw_target, None),
    };
    let path = percent_decode_cow(raw_path, false).ok_or(HeadError::Protocol(
        "400 Bad Request",
        "invalid path encoding\n",
    ))?;
    if let Some(qs) = raw_query {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode_cow(k_raw, true).ok_or(HeadError::Protocol(
                "400 Bad Request",
                "invalid query key\n",
            ))?;
            let v = percent_decode_cow(v_raw, true).ok_or(HeadError::Protocol(
                "400 Bad Request",
                "invalid query value\n",
            ))?;
            query_buf.push((k, v));
        }
    }
    Ok(ParsedRequestLine {
        method,
        raw_target,
        path,
        default_keep_alive,
    })
}

fn apply_header(meta: &mut HeaderMeta, name: &str, value: &str) -> Result<(), HeadError> {
    if name.eq_ignore_ascii_case("content-length") {
        if meta.content_length.is_some() {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "duplicate content-length header\n",
            ));
        }
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "invalid content-length\n",
            ));
        }
        let parsed = value
            .parse::<u64>()
            .map_err(|_| HeadError::Protocol("400 Bad Request", "invalid content-length\n"))?;
        meta.content_length = Some(parsed);
    } else if name.eq_ignore_ascii_case("transfer-encoding") {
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
    } else if name.eq_ignore_ascii_case("expect") {
        if value.eq_ignore_ascii_case("100-continue") {
            meta.expect_continue = true;
        } else {
            return Err(HeadError::Protocol(
                "417 Expectation Failed",
                "unsupported expect header\n",
            ));
        }
    } else if name.eq_ignore_ascii_case("connection") {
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

async fn read_raw_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    head_buf: &mut Vec<u8>,
    first_line_timeout: Duration,
    header_timeout: Duration,
) -> Result<RawHead, HeadError> {
    head_buf.clear();
    let req_range = timeout(
        first_line_timeout,
        read_line_into_buf(reader, head_buf, MAX_LINE_BYTES),
    )
    .await
    .map_err(|_| HeadError::Timeout)??;
    if req_range.1 == req_range.0 {
        return Err(HeadError::Protocol(
            "400 Bad Request",
            "invalid request line\n",
        ));
    }

    let mut header_ranges = [(0usize, 0usize); MAX_HEADERS];
    let mut header_len = 0usize;
    let mut total_hdr_bytes = req_range.1 - req_range.0;

    timeout(header_timeout, async {
        loop {
            let (start, end) = read_line_into_buf(reader, head_buf, MAX_LINE_BYTES).await?;
            let line_len = end - start;
            if line_len == 0 {
                break;
            }
            if header_len >= MAX_HEADERS {
                return Err(HeadError::Protocol(
                    "431 Request Header Fields Too Large",
                    "too many headers\n",
                ));
            }
            total_hdr_bytes = total_hdr_bytes.saturating_add(line_len);
            if total_hdr_bytes > MAX_HEADER_BYTES {
                return Err(HeadError::Protocol(
                    "431 Request Header Fields Too Large",
                    "headers exceed limit\n",
                ));
            }
            header_ranges[header_len] = (start, end);
            header_len += 1;
        }
        Ok::<(), HeadError>(())
    })
    .await
    .map_err(|_| HeadError::Timeout)??;

    Ok(RawHead {
        req_range,
        header_ranges,
        header_len,
    })
}

fn parse_raw_head<'buf, 'scratch>(
    head_buf: &'buf [u8],
    raw: &RawHead,
    headers_buf: &'scratch mut SmallHeaders<'buf>,
    query_buf: &'scratch mut SmallQueryPairs<'buf>,
) -> Result<RequestHead<'scratch>, HeadError>
where
    'buf: 'scratch,
{
    let head_str = std::str::from_utf8(head_buf)
        .map_err(|_| HeadError::Protocol("400 Bad Request", "non-utf8 header\n"))?;
    let request_line =
        head_str
            .get(raw.req_range.0..raw.req_range.1)
            .ok_or(HeadError::Protocol(
                "400 Bad Request",
                "invalid request line\n",
            ))?;
    let parsed = parse_request_line(request_line, query_buf)?;
    let mut meta = HeaderMeta {
        content_length: None,
        has_te: false,
        expect_continue: false,
        keep_alive: parsed.default_keep_alive,
    };

    for &(start, end) in &raw.header_ranges[..raw.header_len] {
        let line = head_str
            .get(start..end)
            .ok_or(HeadError::Protocol("400 Bad Request", "malformed header\n"))?;
        let (name_raw, value_raw) = line
            .split_once(':')
            .ok_or(HeadError::Protocol("400 Bad Request", "malformed header\n"))?;
        let name = name_raw.trim();
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(HeadError::Protocol(
                "400 Bad Request",
                "invalid header name\n",
            ));
        }
        let value = value_raw.trim();
        apply_header(&mut meta, name, value)?;
        headers_buf.push((name, value));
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
        headers: headers_buf.as_slice(),
        query: query_buf.as_slice(),
        framing,
        expect_continue: meta.expect_continue,
        keep_alive: meta.keep_alive,
    })
}

async fn read_line_into_buf<R: AsyncBufRead + Unpin + ?Sized>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> Result<(usize, usize), HeadError> {
    let start = buf.len();
    loop {
        let available = reader.fill_buf().await.map_err(|_| HeadError::Io)?;
        if available.is_empty() {
            if buf.len() == start {
                return Err(HeadError::Eof);
            }
            return Err(HeadError::Protocol("400 Bad Request", "truncated line\n"));
        }
        let line_so_far = buf.len() - start;
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line_so_far.saturating_add(take) > max_len {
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
        if line_so_far.saturating_add(avail_len) > max_len {
            return Err(HeadError::Protocol(
                "431 Request Header Fields Too Large",
                "header line exceeds limit\n",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
    // Preserve trailing `\n` in `buf` as an ASCII barrier between lines so a single UTF-8 check
    // cannot merge invalid multi-byte sequences across adjacent lines.
    let mut content_end = buf.len() - 1;
    if content_end > start && buf[content_end - 1] == b'\r' {
        content_end -= 1;
    }
    Ok((start, content_end))
}

async fn read_bounded_line<R: AsyncBufRead + Unpin + ?Sized>(
    reader: &mut R,
    max_len: usize,
    wait: Duration,
) -> Result<String, HeadError> {
    let mut buf = Vec::with_capacity(128);
    let (start, end) = timeout(wait, read_line_into_buf(reader, &mut buf, max_len))
        .await
        .map_err(|_| HeadError::Timeout)??;
    buf.truncate(end);
    debug_assert_eq!(start, 0);
    String::from_utf8(buf).map_err(|_| HeadError::Protocol("400 Bad Request", "non-utf8 header\n"))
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

fn format_u64_ascii(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut pos = buf.len();
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
        return &buf[pos..];
    }
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

pub(crate) const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex_bytes_into(raw: &[u8], out: &mut [u8]) -> Option<()> {
    if raw.len() != out.len() * 2 {
        return None;
    }
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2])?;
        let lo = hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const DEFAULT_SEED: u64 = 0x4779_5e70_2026_0006;
    const DEFAULT_CASES: usize = 400;
    const FUZZ_MAX_BODY: u64 = 64 << 10;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let w = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&w[..chunk.len()]);
            }
        }
    }

    fn fuzz_seed() -> u64 {
        std::env::var("ENOLA_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_SEED)
    }

    fn fuzz_cases(default: usize) -> usize {
        std::env::var("ENOLA_FUZZ_CASES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default)
    }

    fn mutate_http_bytes(rng: &mut SplitMix64, buf: &mut Vec<u8>) {
        match rng.gen_range(6) {
            0 if !buf.is_empty() => {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = rng.gen_range(buf.len());
                    buf[idx] ^= 1u8 << rng.gen_range(8);
                }
            }
            1 if !buf.is_empty() => {
                let cut = rng.gen_range(buf.len());
                buf.truncate(cut);
            }
            2 if !buf.is_empty() => {
                const INJECTS: [&[u8]; 8] = [
                    b"\r\n",
                    b"\n",
                    b"\0",
                    b"%ZZ",
                    b"%00",
                    b"Content-Length: 999999999\r\n",
                    b"Transfer-Encoding: chunked\r\n",
                    b"ffffffffffffffff\r\n",
                ];
                let pos = rng.gen_range(buf.len());
                let ins = INJECTS[rng.gen_range(INJECTS.len())];
                buf.splice(pos..pos, ins.iter().copied());
            }
            3 => {
                let extra = 1 + rng.gen_range(64);
                let old = buf.len();
                buf.resize(old + extra, 0);
                rng.fill_bytes(&mut buf[old..]);
            }
            4 if buf.len() >= 2 => {
                let a = rng.gen_range(buf.len());
                let b = rng.gen_range(buf.len());
                buf.swap(a, b);
            }
            _ => {
                let len = rng.gen_range(512);
                buf.resize(len, 0);
                rng.fill_bytes(buf);
            }
        }
    }

    async fn read_request_head_for_test<R: AsyncBufRead + Unpin>(
        reader: &mut R,
        first_line_timeout: Duration,
        header_timeout: Duration,
    ) -> Result<BodyFraming, HeadError> {
        let mut head_buf = Vec::new();
        let raw = read_raw_head(reader, &mut head_buf, first_line_timeout, header_timeout).await?;
        let mut headers_buf = SmallHeaders::new();
        let mut query_buf = SmallQueryPairs::new();
        let head = parse_raw_head(&head_buf, &raw, &mut headers_buf, &mut query_buf)?;
        Ok(head.framing)
    }

    async fn run_request_parse(raw: &[u8]) {
        let mut reader = BufReader::new(raw);
        let wait = Duration::from_secs(2);
        if let Ok(framing) = read_request_head_for_test(&mut reader, wait, wait).await {
            let mut body = HttpBody::new(&mut reader, framing, wait);
            body.set_max_bytes(FUZZ_MAX_BODY);
            if let Ok(bytes) = body.read_all().await {
                assert!(
                    bytes.len() as u64 <= FUZZ_MAX_BODY,
                    "http body exceeded cap: {}",
                    bytes.len()
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn fuzz_http_request_head_and_body_never_panic_or_smuggle() {
        let seed = fuzz_seed();
        let cases = fuzz_cases(DEFAULT_CASES);
        let mut rng = SplitMix64::new(seed);
        let wait = Duration::from_secs(2);

        // 1. Adversarial protocol & smuggling checks.
        let smuggling = b"POST /v1/events HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut r = BufReader::new(&smuggling[..]);
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let dup_cl =
            b"POST /v1/events HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nabcd";
        let mut r = BufReader::new(&dup_cl[..]);
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let plus_cl = b"POST /v1/events HTTP/1.1\r\nContent-Length: +4\r\n\r\nabcd";
        let mut r = BufReader::new(&plus_cl[..]);
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let dup_te = b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut r = BufReader::new(&dup_te[..]);
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        for bad_pct in [
            b"GET /v1/%ZZ HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /v1/%00 HTTP/1.1\r\n\r\n",
            b"GET /v1/events?q=%2 HTTP/1.1\r\n\r\n",
            b"GET /v1/events?q=%ff%fe HTTP/1.1\r\n\r\n",
        ] {
            let mut r = BufReader::new(bad_pct);
            assert!(
                read_request_head_for_test(&mut r, wait, wait)
                    .await
                    .is_err()
            );
        }

        // Chunk size overflow / >64 KiB / bad terminator / trailer flood.
        for bad_chunked in [
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"
                .as_slice(),
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\nabcd",
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        ] {
            let mut r = BufReader::new(bad_chunked);
            if let Ok(framing) = read_request_head_for_test(&mut r, wait, wait).await {
                let mut body = HttpBody::new(&mut r, framing, wait);
                body.set_max_bytes(FUZZ_MAX_BODY);
                assert!(body.read_all().await.is_err());
            }
        }

        // Header count flood, total header bytes flood, line bytes flood, and trailer flood.
        let mut many_headers = b"GET /v1/status HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many_headers.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
        }
        many_headers.extend_from_slice(b"\r\n");
        let mut r = BufReader::new(many_headers.as_slice());
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let mut huge_line = b"GET /".to_vec();
        huge_line.resize(MAX_LINE_BYTES + 64, b'a');
        huge_line.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let mut r = BufReader::new(huge_line.as_slice());
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let mut huge_headers = b"GET /v1/status HTTP/1.1\r\n".to_vec();
        let big_val = "v".repeat(2_000);
        for i in 0..20 {
            huge_headers.extend_from_slice(format!("X-Big-{i}: {big_val}\r\n").as_bytes());
        }
        huge_headers.extend_from_slice(b"\r\n");
        let mut r = BufReader::new(huge_headers.as_slice());
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        let mut trailer_flood =
            b"POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for i in 0..20 {
            trailer_flood.extend_from_slice(format!("X-T-{i}: {}\r\n", "t".repeat(600)).as_bytes());
        }
        trailer_flood.extend_from_slice(b"\r\n");
        let mut r = BufReader::new(trailer_flood.as_slice());
        let framing = read_request_head_for_test(&mut r, wait, wait)
            .await
            .unwrap();
        let mut body = HttpBody::new(&mut r, framing, wait);
        body.set_max_bytes(FUZZ_MAX_BODY);
        assert!(body.read_all().await.is_err());

        // Split invalid UTF-8 across adjacent header lines must still be rejected.
        let split_utf8 = b"GET /v1/status HTTP/1.1\r\nX-A: \xc3\r\n\xa9: v\r\n\r\n";
        let mut r = BufReader::new(split_utf8.as_slice());
        assert!(
            read_request_head_for_test(&mut r, wait, wait)
                .await
                .is_err()
        );

        // 2. Randomized mutations of valid HTTP/1.1 seeds + arbitrary random byte streams.
        let seeds: [&[u8]; 4] = [
            b"GET /v1/events?source=app&text=hello+world%21&limit=10 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok123\r\nConnection: keep-alive\r\n\r\n",
            b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\nExpect: 100-continue\r\n\r\n{\"body\":\"hi\"}",
            b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trail: ok\r\n\r\n",
            b"HEAD /v1/files/0123456789abcdef HTTP/1.0\r\nHost: localhost\r\n\r\n",
        ];

        for case in 0..cases {
            let mut raw = if case % 3 == 0 {
                let len = rng.gen_range(512);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            } else {
                let mut v = seeds[case % seeds.len()].to_vec();
                mutate_http_bytes(&mut rng, &mut v);
                v
            };
            if raw.len() > (128 << 10) {
                raw.truncate(128 << 10);
            }
            run_request_parse(&raw).await;
        }
    }

    struct CountingWriter {
        writes: usize,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn borrowed_head_and_percent_decode_cow_handle_overflow_and_case() {
        assert!(matches!(
            percent_decode_cow("/v1/events", false),
            Some(Cow::Borrowed("/v1/events"))
        ));
        assert!(matches!(
            percent_decode_cow("a+b", false),
            Some(Cow::Borrowed("a+b"))
        ));
        assert_eq!(
            percent_decode_cow("a+b%21", true),
            Some(Cow::Owned("a b!".to_owned()))
        );
        assert!(percent_decode_cow("abc\0def", false).is_none());
        assert!(percent_decode_cow("abc%00def", false).is_none());

        let mut req = b"GET /v1/events?".to_vec();
        for i in 0..12 {
            if i > 0 {
                req.push(b'&');
            }
            req.extend_from_slice(format!("k{i}=v{i}").as_bytes());
        }
        req.extend_from_slice(b" HTTP/1.1\r\n");
        for i in 0..20 {
            req.extend_from_slice(format!("X-Hdr-{i}: Val-{i}\r\n").as_bytes());
        }
        req.extend_from_slice(b"AuThOrIzAtIoN: BeArEr secret-tok\r\n\r\n");

        let mut reader = BufReader::new(req.as_slice());
        let mut head_buf = Vec::new();
        let wait = Duration::from_secs(2);
        let raw = read_raw_head(&mut reader, &mut head_buf, wait, wait)
            .await
            .unwrap();
        let mut hbuf = SmallHeaders::new();
        let mut qbuf = SmallQueryPairs::new();
        let head = parse_raw_head(&head_buf, &raw, &mut hbuf, &mut qbuf).unwrap();
        assert_eq!(head.method, "GET");
        assert!(matches!(head.path, Cow::Borrowed("/v1/events")));
        assert_eq!(head.headers().len(), 21);
        assert_eq!(head.query().len(), 12);
        assert_eq!(head.header("x-hdr-19"), Some("Val-19"));
        assert_eq!(head.query_param("k11"), Some("v11"));
        assert_eq!(head.bearer_token(), Some("secret-tok"));
    }

    #[tokio::test]
    async fn coalesced_writer_batches_small_bodies_and_splits_large_bodies() {
        let wait = Duration::from_secs(2);
        let mut cw = CountingWriter {
            writes: 0,
            bytes: Vec::new(),
        };
        let cancel = CancellationToken::new();
        let mut resp_buf = Vec::new();
        {
            let mut writer =
                HttpWriter::new(&mut cw, &mut resp_buf, true, false, wait, &cancel, None);
            writer
                .write_response_parts(
                    "200 OK",
                    "application/json; charset=utf-8",
                    &[("X-Enola-Query-Ns", "42")],
                    br#"{"ok":true}"#,
                    false,
                )
                .await
                .unwrap();
        }
        assert_eq!(cw.writes, 1, "small response must coalesce into one write");
        assert!(
            String::from_utf8(cw.bytes)
                .unwrap()
                .ends_with("X-Enola-Query-Ns: 42\r\n\r\n{\"ok\":true}")
        );

        let large_body = vec![b'x'; COALESCE_BODY_MAX_BYTES + 128];
        let mut cw_large = CountingWriter {
            writes: 0,
            bytes: Vec::new(),
        };
        {
            let mut writer = HttpWriter::new(
                &mut cw_large,
                &mut resp_buf,
                true,
                false,
                wait,
                &cancel,
                None,
            );
            writer
                .write_response_parts(
                    "200 OK",
                    "application/octet-stream",
                    &[],
                    &large_body,
                    false,
                )
                .await
                .unwrap();
        }
        assert_eq!(
            cw_large.writes, 2,
            "large body > 64 KiB should write headers and body separately"
        );
        assert!(cw_large.bytes.ends_with(&large_body));

        let mut cw_head = CountingWriter {
            writes: 0,
            bytes: Vec::new(),
        };
        {
            let mut writer =
                HttpWriter::new(&mut cw_head, &mut resp_buf, true, true, wait, &cancel, None);
            writer
                .write_response_parts(
                    "200 OK",
                    "application/json; charset=utf-8",
                    &[],
                    br#"{"hidden":1}"#,
                    false,
                )
                .await
                .unwrap();
        }
        assert_eq!(cw_head.writes, 1);
        let head_text = String::from_utf8(cw_head.bytes).unwrap();
        assert!(head_text.contains("Content-Length: 12\r\n"));
        assert!(head_text.ends_with("\r\n\r\n"));
    }

    struct EchoKeepAliveHandler;

    impl HttpHandler for EchoKeepAliveHandler {
        async fn handle<'a, 'b>(
            &'a self,
            head: RequestHead<'a>,
            _body: &'a mut HttpBody<'b>,
            writer: &'a mut HttpWriter<'b>,
        ) -> bool {
            let reply = format!(
                "{}:{}:{}",
                head.method,
                head.path,
                head.header("x-id").unwrap_or("")
            );
            writer
                .write_response_parts(
                    "200 OK",
                    "text/plain; charset=utf-8",
                    &[],
                    reply.as_bytes(),
                    false,
                )
                .await
                .is_ok()
        }
    }

    #[tokio::test]
    async fn keep_alive_serve_halves_reuses_connection_across_multiple_requests() {
        let (mut client, server) = tokio::io::duplex(16 << 10);
        let (r, w) = tokio::io::split(server);
        let cfg = HttpServerConfig::new("127.0.0.1:0".parse().unwrap());
        let cancel = CancellationToken::new();
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.try_acquire_owned().ok();
        let task = tokio::spawn(async move {
            serve_halves(r, w, Arc::new(EchoKeepAliveHandler), &cfg, cancel, permit).await;
        });

        let batch = concat!(
            "GET /one HTTP/1.1\r\nHost: localhost\r\nX-Id: 1\r\n\r\n",
            "GET /two%20path HTTP/1.1\r\nHost: localhost\r\nX-Id: 2\r\n\r\n",
            "GET /three HTTP/1.1\r\nHost: localhost\r\nX-Id: 3\r\nConnection: close\r\n\r\n",
        );
        client.write_all(batch.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let mut all = Vec::new();
        client.read_to_end(&mut all).await.unwrap();
        task.await.unwrap();

        let text = String::from_utf8(all).unwrap();
        assert!(text.contains("GET:/one:1"));
        assert!(text.contains("GET:/two path:2"));
        assert!(text.contains("GET:/three:3"));
        assert_eq!(text.matches("HTTP/1.1 200 OK\r\n").count(), 3);
    }
}
