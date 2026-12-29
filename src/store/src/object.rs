use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bus::{
    BusClient, ClientError, HelloOptions, NodePublicKey, NodeSecret, ObjectError, ObjectHandler,
    PeerRole,
};
use kernel::NodeId;
use parking_lot::Mutex;
use ring::hmac;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::cache::ShardedArcCache;
use crate::index::hash_bytes_u64;
use crate::manifest::{LeaseStore, ManifestError, PartitionLease};
use crate::wal::sync_dir;

const MAX_KEY_BYTES: usize = 512;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_GET_CHUNK_BYTES: u32 = 4 << 20;
const STREAM_IO_BUF_BYTES: usize = 64 << 10;
const MAX_HTTP_HEADER_BYTES: usize = 64 << 10;
const MAX_HTTP_LINE_BYTES: usize = 8 << 10;
const MAX_HTTP_BODY_BYTES: usize = 256 << 20;
const R2_SINGLE_PUT_LIMIT: u64 = 64 << 20;
const R2_MULTIPART_PART_BYTES: usize = 16 << 20;
const R2_POOL_MAX_IDLE: usize = 16;
const R2_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const R2_MAX_RETRIES: u32 = 3;
const R2_RETRY_BASE_MS: u64 = 50;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObjectBackendError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("conditional put failed precondition")]
    PreconditionFailed,
    #[error("object checksum mismatch")]
    ChecksumMismatch,
    #[error("invalid object key: {0}")]
    InvalidKey(String),
    #[error("object io failed")]
    Io(#[from] io::Error),
    #[error("peer bus client failed")]
    Bus(#[from] ClientError),
    #[error("remote http status {status}: {body}")]
    Http { status: u16, body: String },
    #[error("object request timed out")]
    Timeout,
    #[error("object backend unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObjectKey(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PutCondition {
    Always,
    IfNoneMatch,
    IfMatch(String),
}

#[async_trait]
pub trait ObjectBackend: Send + Sync + 'static {
    fn name(&self) -> &str;

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError>;

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let owned = path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || fs::read(owned))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))??;
        if bytes.len() as u64 != size {
            return Err(ObjectBackendError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file size changed while reading object",
            )));
        }
        self.put(key, &bytes, sha256).await
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        match condition {
            PutCondition::Always => self.put(key, bytes, sha256).await,
            PutCondition::IfNoneMatch | PutCondition::IfMatch(_) => {
                Err(ObjectBackendError::Unavailable(
                    "conditional puts are not supported by this backend".to_owned(),
                ))
            }
        }
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError>;

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError>;

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let (bytes, _) = self.get_all(key).await?;
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if actual != expected_sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        Ok(bytes.len() as u64)
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError>;

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError>;
}

struct CachedOpenFile {
    key: String,
    file: File,
}

struct LocalFsInner {
    root: PathBuf,
    open_files: ShardedArcCache<u64, CachedOpenFile>,
    io_lock: Mutex<()>,
    next_tmp: AtomicU64,
}

pub struct LocalFsBackend {
    name: String,
    inner: Arc<LocalFsInner>,
}

pub struct LocalObjectHandler {
    backend: Arc<LocalFsBackend>,
    allowed_prefixes: Option<Arc<[String]>>,
}

#[derive(Clone)]
pub struct PeerNodeConfig {
    pub name: String,
    pub node_id: NodeId,
    pub addr: SocketAddr,
    pub server_key: NodePublicKey,
    pub secret: Arc<NodeSecret>,
    pub timeout: Duration,
}

struct PeerClientSlot {
    generation: u64,
    client: Option<BusClient>,
}

pub struct PeerNodeBackend {
    config: PeerNodeConfig,
    client: AsyncMutex<PeerClientSlot>,
}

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

pub struct CloudflareR2Backend {
    config: R2Config,
    endpoint: ParsedEndpoint,
    tls_config: Option<Arc<ClientConfig>>,
    pool: AsyncMutex<VecDeque<PooledConn>>,
    jitter_counter: AtomicU64,
}

pub struct R2LeaseStore {
    backend: Arc<dyn ObjectBackend>,
    runtime: tokio::runtime::Handle,
}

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

impl ObjectKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for ObjectKey {
    type Error = ObjectBackendError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        validate_object_key(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl TryFrom<String> for ObjectKey {
    type Error = ObjectBackendError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        validate_object_key(&value)?;
        Ok(Self(value))
    }
}

impl From<ObjectKey> for String {
    fn from(value: ObjectKey) -> Self {
        value.0
    }
}

impl AsRef<str> for ObjectKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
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

impl LocalFsInner {
    fn resolve(&self, key: &ObjectKey) -> PathBuf {
        self.root.join(key.as_str())
    }

    fn temp_path(&self, final_path: &Path) -> PathBuf {
        let pid = std::process::id();
        let seq = self.next_tmp.fetch_add(1, Ordering::Relaxed);
        let file_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("obj");
        final_path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"))
    }

    fn open_cached(&self, key: &ObjectKey) -> Result<Arc<CachedOpenFile>, ObjectBackendError> {
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        let _guard = self.io_lock.lock();
        if let Some(entry) = self.open_files.get(hash, hash)
            && entry.key == key.as_str()
        {
            return Ok(entry);
        }
        let path = self.resolve(key);
        let file = File::open(&path).map_err(|err| map_not_found(err, key))?;
        let arc = Arc::new(CachedOpenFile {
            key: key.as_str().to_owned(),
            file,
        });
        self.open_files.insert(hash, hash, Arc::clone(&arc));
        Ok(arc)
    }

    fn write_atomic_locked(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        let target = self.resolve(key);
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.temp_path(&target);
        let write_res = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(ObjectBackendError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(ObjectBackendError::Io(err));
        }
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        self.open_files.remove(hash, hash);
        Ok(ObjectMeta {
            size: bytes.len() as u64,
            etag: Some(hex_encode(&sha256)),
        })
    }

    fn copy_file_atomic_sync(
        &self,
        key: &ObjectKey,
        src_path: &Path,
        expected_size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let target = self.resolve(key);
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.temp_path(&target);
        let copy_res = (|| -> Result<u64, ObjectBackendError> {
            let mut src = File::open(src_path)?;
            let mut dst = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
            let mut total = 0u64;
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                hasher.update(&buf[..n]);
                dst.write_all(&buf[..n])?;
            }
            if total != expected_size {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source file size changed during local copy",
                )));
            }
            let actual: [u8; 32] = hasher.finalize().into();
            if actual != sha256 {
                return Err(ObjectBackendError::ChecksumMismatch);
            }
            dst.sync_all()?;
            Ok(total)
        })();
        let total = match copy_res {
            Ok(total) => total,
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
        };
        let _guard = self.io_lock.lock();
        if let Err(err) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(ObjectBackendError::Io(err));
        }
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        self.open_files.remove(hash, hash);
        Ok(ObjectMeta {
            size: total,
            etag: Some(hex_encode(&sha256)),
        })
    }

    fn verify_sha256_sync(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let path = self.resolve(key);
        let mut file = File::open(&path).map_err(|err| map_not_found(err, key))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_IO_BUF_BYTES];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != expected_sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        Ok(total)
    }

    fn get_range_sync(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let entry = self.open_cached(key)?;
        let file_len = entry.file.metadata()?.len();
        if offset >= file_len {
            return Ok(Vec::new());
        }
        let available = file_len.saturating_sub(offset);
        let to_read = usize::try_from(available.min(u64::from(len))).unwrap_or(0);
        let mut buf = vec![0u8; to_read];
        read_exact_at_file(&entry.file, offset, &mut buf)?;
        Ok(buf)
    }

    fn head_sync(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let path = self.resolve(key);
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(ObjectMeta {
                size: meta.len(),
                etag: None,
            })),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ObjectBackendError::Io(err)),
        }
    }

    fn delete_sync(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let _guard = self.io_lock.lock();
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        self.open_files.remove(hash, hash);
        let path = self.resolve(key);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = sync_dir(parent);
                }
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ObjectBackendError::Io(err)),
        }
    }
}

impl LocalFsBackend {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ObjectBackendError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self {
            name: "local-fs".to_owned(),
            inner: Arc::new(LocalFsInner {
                root,
                open_files: ShardedArcCache::with_capacity(64),
                io_lock: Mutex::new(()),
                next_tmp: AtomicU64::new(1),
            }),
        })
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    pub fn get_range_sync(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.inner.get_range_sync(key, offset, len)
    }

    pub fn head_sync(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.inner.head_sync(key)
    }

    pub fn delete_sync(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.inner.delete_sync(key)
    }
}

#[async_trait]
impl ObjectBackend for LocalFsBackend {
    fn name(&self) -> &str {
        &self.name
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        let data = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let _guard = inner.io_lock.lock();
            inner.write_atomic_locked(&key, &data, sha256)
        })
        .await
        .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        let src_path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            inner.copy_file_atomic_sync(&key, &src_path, size, sha256)
        })
        .await
        .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        let data = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let _guard = inner.io_lock.lock();
            let target = inner.resolve(&key);
            match condition {
                PutCondition::Always => {}
                PutCondition::IfNoneMatch => {
                    if target.exists() {
                        return Err(ObjectBackendError::PreconditionFailed);
                    }
                }
                PutCondition::IfMatch(expected) => {
                    let existing = match fs::read(&target) {
                        Ok(existing) => existing,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            return Err(ObjectBackendError::PreconditionFailed);
                        }
                        Err(err) => return Err(ObjectBackendError::Io(err)),
                    };
                    let cur_digest: [u8; 32] = Sha256::digest(&existing).into();
                    let cur_etag = hex_encode(&cur_digest);
                    if strip_etag_quotes(&expected) != cur_etag {
                        return Err(ObjectBackendError::PreconditionFailed);
                    }
                }
            }
            inner.write_atomic_locked(&key, &data, sha256)
        })
        .await
        .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        tokio::task::spawn_blocking(move || inner.get_range_sync(&key, offset, len))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        tokio::task::spawn_blocking(move || {
            let path = inner.resolve(&key);
            let bytes = fs::read(&path).map_err(|err| map_not_found(err, &key))?;
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            Ok((bytes, Some(hex_encode(&digest))))
        })
        .await
        .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        tokio::task::spawn_blocking(move || inner.verify_sha256_sync(&key, expected_sha256))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        tokio::task::spawn_blocking(move || inner.head_sync(&key))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        tokio::task::spawn_blocking(move || inner.delete_sync(&key))
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))?
    }
}

impl LocalObjectHandler {
    pub fn new(backend: Arc<LocalFsBackend>) -> Self {
        Self {
            backend,
            allowed_prefixes: None,
        }
    }

    pub fn with_allowed_prefixes(backend: Arc<LocalFsBackend>, prefixes: Vec<String>) -> Self {
        Self {
            backend,
            allowed_prefixes: Some(prefixes.into()),
        }
    }

    fn check_key(&self, key: &ObjectKey) -> Result<(), ObjectError> {
        if let Some(prefixes) = &self.allowed_prefixes {
            let raw = key.as_str();
            let allowed = prefixes.iter().any(|p| raw.starts_with(p.as_str()));
            if !allowed {
                return Err(ObjectError::Failed(format!(
                    "object key {raw} is outside allowed prefixes"
                )));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ObjectHandler for LocalObjectHandler {
    async fn put(
        &self,
        key: String,
        total_size: u64,
        sha256: [u8; 32],
        mut chunks: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        self.check_key(&obj_key)?;
        let inner = Arc::clone(&self.backend.inner);
        tokio::task::spawn_blocking(move || -> Result<(), ObjectError> {
            let target = inner.resolve(&obj_key);
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| ObjectError::Failed(e.to_string()))?;
            }
            let tmp = inner.temp_path(&target);
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| ObjectError::Failed(e.to_string()))?;
            let mut hasher = Sha256::new();
            let mut seen = 0u64;
            while let Some(chunk) = chunks.blocking_recv() {
                seen = seen.saturating_add(chunk.len() as u64);
                if seen > total_size {
                    let _ = fs::remove_file(&tmp);
                    return Err(ObjectError::Failed(
                        "object stream exceeded declared total size".to_owned(),
                    ));
                }
                hasher.update(&chunk);
                if let Err(err) = file.write_all(&chunk) {
                    let _ = fs::remove_file(&tmp);
                    return Err(ObjectError::Failed(err.to_string()));
                }
            }
            if seen != total_size {
                let _ = fs::remove_file(&tmp);
                return Err(ObjectError::Failed(
                    "object stream ended before declared total size".to_owned(),
                ));
            }
            let digest: [u8; 32] = hasher.finalize().into();
            if digest != sha256 {
                let _ = fs::remove_file(&tmp);
                return Err(ObjectError::ChecksumMismatch);
            }
            if let Err(err) = file.sync_all() {
                let _ = fs::remove_file(&tmp);
                return Err(ObjectError::Failed(err.to_string()));
            }
            drop(file);
            let _guard = inner.io_lock.lock();
            if let Err(err) = fs::rename(&tmp, &target) {
                let _ = fs::remove_file(&tmp);
                return Err(ObjectError::Failed(err.to_string()));
            }
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = sync_dir(parent);
            }
            let hash = hash_bytes_u64(obj_key.as_str().as_bytes());
            inner.open_files.remove(hash, hash);
            Ok(())
        })
        .await
        .map_err(|error| ObjectError::Failed(error.to_string()))?
    }

    async fn get_range(&self, key: &str, offset: u64, len: u32) -> Result<Vec<u8>, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        self.check_key(&obj_key)?;
        let inner = Arc::clone(&self.backend.inner);
        tokio::task::spawn_blocking(move || inner.get_range_sync(&obj_key, offset, len))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        self.check_key(&obj_key)?;
        let inner = Arc::clone(&self.backend.inner);
        let meta = tokio::task::spawn_blocking(move || inner.head_sync(&obj_key))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)?;
        Ok(meta.map(|m| m.size))
    }

    async fn delete(&self, key: &str) -> Result<bool, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        self.check_key(&obj_key)?;
        let inner = Arc::clone(&self.backend.inner);
        tokio::task::spawn_blocking(move || inner.delete_sync(&obj_key))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)
    }
}

impl PeerNodeBackend {
    pub fn new(config: PeerNodeConfig) -> Self {
        Self {
            config,
            client: AsyncMutex::new(PeerClientSlot {
                generation: 0,
                client: None,
            }),
        }
    }

    pub const fn node_id(&self) -> NodeId {
        self.config.node_id
    }

    async fn connect(&self) -> Result<(u64, BusClient), ObjectBackendError> {
        timeout(self.config.timeout, async {
            let mut slot = self.client.lock().await;
            if let Some(existing) = slot.client.as_ref()
                && !existing.is_closed()
            {
                return Ok((slot.generation, existing.clone()));
            }
            let hello = HelloOptions {
                node_id: self
                    .config
                    .secret
                    .node_id()
                    .map_err(|error| ObjectBackendError::Unavailable(error.to_string()))?,
                role: PeerRole::StoragePeer,
                instance: None,
                manifest: None,
            };
            let connected = BusClient::connect_mtls(
                self.config.addr,
                &self.config.secret,
                self.config.server_key,
                hello,
            )
            .await?;
            slot.generation = slot.generation.saturating_add(1);
            slot.client = Some(connected.clone());
            Ok((slot.generation, connected))
        })
        .await
        .map_err(|_| ObjectBackendError::Timeout)?
    }

    async fn invalidate(&self, expected_gen: u64) {
        let mut slot = self.client.lock().await;
        if slot.generation == expected_gen
            && let Some(old) = slot.client.take()
        {
            old.close();
        }
    }

    async fn get_range_single_chunk(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        for attempt in 0..2 {
            let (generation, client) = self.connect().await?;
            let outcome = timeout(
                self.config.timeout,
                client.object_get_range(key.as_str(), offset, len),
            )
            .await;
            match outcome {
                Ok(Ok(bytes)) => return Ok(bytes),
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(ObjectBackendError::Timeout);
                }
            }
        }
        Err(ObjectBackendError::Timeout)
    }

    fn upload_timeout_for(&self, size: u64) -> Duration {
        let extra_secs = size / (1 << 20);
        self.config
            .timeout
            .saturating_add(Duration::from_secs(extra_secs.min(600)))
    }
}

#[async_trait]
impl ObjectBackend for PeerNodeBackend {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn put(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        let op_timeout = self.upload_timeout_for(bytes.len() as u64);
        for attempt in 0..2 {
            let (generation, client) = self.connect().await?;
            let outcome = timeout(op_timeout, client.object_put(key.as_str(), bytes, sha256)).await;
            match outcome {
                Ok(Ok(())) => {
                    return Ok(ObjectMeta {
                        size: bytes.len() as u64,
                        etag: Some(hex_encode(&sha256)),
                    });
                }
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(ObjectBackendError::Timeout);
                }
            }
        }
        Err(ObjectBackendError::Timeout)
    }

    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let op_timeout = self.upload_timeout_for(size);
        for attempt in 0..2 {
            let (generation, client) = self.connect().await?;
            let outcome = timeout(
                op_timeout,
                client.object_put_file(key.as_str(), path, size, sha256),
            )
            .await;
            match outcome {
                Ok(Ok(())) => {
                    return Ok(ObjectMeta {
                        size,
                        etag: Some(hex_encode(&sha256)),
                    });
                }
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(ObjectBackendError::Timeout);
                }
            }
        }
        Err(ObjectBackendError::Timeout)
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
        if len <= PEER_GET_CHUNK_BYTES {
            return self.get_range_single_chunk(key, offset, len).await;
        }
        let mut out = Vec::with_capacity((len as usize).min(16 << 20));
        let mut cursor = offset;
        let mut remaining = len;
        while remaining > 0 {
            let want = remaining.min(PEER_GET_CHUNK_BYTES);
            let chunk = self.get_range_single_chunk(key, cursor, want).await?;
            if chunk.is_empty() {
                break;
            }
            let got = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&chunk);
            cursor = cursor.saturating_add(u64::from(got));
            remaining = remaining.saturating_sub(got);
            if got < want {
                break;
            }
        }
        Ok(out)
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let Some(meta) = self.head(key).await? else {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        };
        if meta.size > MAX_HTTP_BODY_BYTES as u64 {
            return Err(ObjectBackendError::Unavailable(
                "peer object exceeds maximum in-memory size".to_owned(),
            ));
        }
        let total = usize::try_from(meta.size).unwrap_or(0);
        let mut out = Vec::with_capacity(total.min(16 << 20));
        let mut offset = 0u64;
        while offset < meta.size {
            let rem = meta.size.saturating_sub(offset);
            let want = u32::try_from(rem.min(u64::from(PEER_GET_CHUNK_BYTES)))
                .unwrap_or(PEER_GET_CHUNK_BYTES);
            let chunk = self.get_range_single_chunk(key, offset, want).await?;
            if chunk.is_empty() {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer object truncated during read",
                )));
            }
            offset = offset.saturating_add(chunk.len() as u64);
            out.extend_from_slice(&chunk);
        }
        Ok((out, None))
    }

    async fn verify_sha256(
        &self,
        key: &ObjectKey,
        expected_sha256: [u8; 32],
    ) -> Result<u64, ObjectBackendError> {
        let Some(meta) = self.head(key).await? else {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        };
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < meta.size {
            let rem = meta.size.saturating_sub(offset);
            let want = u32::try_from(rem.min(u64::from(PEER_GET_CHUNK_BYTES)))
                .unwrap_or(PEER_GET_CHUNK_BYTES);
            let chunk = self.get_range_single_chunk(key, offset, want).await?;
            if chunk.is_empty() {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer object truncated during verification",
                )));
            }
            hasher.update(&chunk);
            offset = offset.saturating_add(chunk.len() as u64);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != expected_sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        Ok(offset)
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        for attempt in 0..2 {
            let (generation, client) = self.connect().await?;
            let outcome = timeout(self.config.timeout, client.object_head(key.as_str())).await;
            match outcome {
                Ok(Ok(size)) => {
                    return Ok(size.map(|len| ObjectMeta {
                        size: len,
                        etag: None,
                    }));
                }
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(ObjectBackendError::Timeout);
                }
            }
        }
        Err(ObjectBackendError::Timeout)
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        for attempt in 0..2 {
            let (generation, client) = self.connect().await?;
            let outcome = timeout(self.config.timeout, client.object_delete(key.as_str())).await;
            match outcome {
                Ok(Ok(existed)) => return Ok(existed),
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(ObjectBackendError::Timeout);
                }
            }
        }
        Err(ObjectBackendError::Timeout)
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
            config,
            endpoint,
            tls_config,
            pool: AsyncMutex::new(VecDeque::new()),
            jitter_counter: AtomicU64::new(1),
        })
    }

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

    async fn acquire_stream(&self) -> Result<(R2Stream, bool), ObjectBackendError> {
        let now = Instant::now();
        {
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

    async fn send_signed(
        &self,
        method: &str,
        key: &ObjectKey,
        query: &str,
        extra_headers: &[(&str, String)],
        body: &[u8],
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
                self.execute_pooled(method == "HEAD", &raw_request, body),
            )
            .await
            .map_err(|_| ObjectBackendError::Timeout)?;

            match res {
                Ok(resp) if is_retryable_status(resp.status) && attempt + 1 < R2_MAX_RETRIES => {
                    sleep(self.backoff_delay(attempt)).await;
                    last_err = Some(ObjectBackendError::Http {
                        status: resp.status,
                        body: String::from_utf8_lossy(&resp.body).into_owned(),
                    });
                }
                Ok(resp) => return Ok(resp),
                Err(err) if is_retryable_error(&err) && attempt + 1 < R2_MAX_RETRIES => {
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
    ) -> Result<HttpResponse, ObjectBackendError> {
        let (mut stream, reused) = self.acquire_stream().await?;
        match exchange_http(&mut stream, is_head, headers_bytes, body).await {
            Ok(resp) => {
                if !resp.close_connection {
                    self.return_stream(stream).await;
                }
                Ok(resp)
            }
            Err(err) if reused && is_retryable_error(&err) => {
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
            let outcome = timeout(op_timeout, async {
                let mut stream = self.connect_fresh().await?;
                exchange_http_file_body(&mut stream, &raw_request, path, size).await
            })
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
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let init_resp = self.send_signed("POST", key, "uploads=", &[], &[]).await?;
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
            .upload_multipart_parts(key, path, size, &encoded_uid)
            .await;
        match result {
            Ok(meta) => Ok(meta),
            Err(err) => {
                let abort_q = format!("uploadId={encoded_uid}");
                let _ = self.send_signed("DELETE", key, &abort_q, &[], &[]).await;
                Err(err)
            }
        }
    }

    async fn upload_multipart_parts(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
        encoded_uid: &str,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let mut offset = 0u64;
        let mut part_num = 1u32;
        let mut etags: Vec<(u32, String)> = Vec::new();
        while offset < size {
            let want = usize::try_from((size - offset).min(R2_MULTIPART_PART_BYTES as u64))
                .unwrap_or(R2_MULTIPART_PART_BYTES);
            let owned = path.to_path_buf();
            let read_off = offset;
            let part_bytes = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
                let file = File::open(&owned)?;
                let mut buf = vec![0u8; want];
                read_exact_at_file(&file, read_off, &mut buf)?;
                Ok(buf)
            })
            .await
            .map_err(|err| ObjectBackendError::Unavailable(err.to_string()))??;
            let query = format!("partNumber={part_num}&uploadId={encoded_uid}");
            let resp = self
                .send_signed("PUT", key, &query, &[], &part_bytes)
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
            etags.push((part_num, etag));
            offset = offset.saturating_add(part_bytes.len() as u64);
            part_num = part_num.saturating_add(1);
        }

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
            .send_signed("POST", key, &complete_q, &[], xml.as_bytes())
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
}

#[async_trait]
impl ObjectBackend for CloudflareR2Backend {
    fn name(&self) -> &str {
        &self.config.name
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
            self.put_file_single(key, path, size, sha256).await
        } else {
            self.put_file_multipart(key, path, size).await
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
        let mut extra = Vec::new();
        match condition {
            PutCondition::Always => {}
            PutCondition::IfNoneMatch => extra.push(("if-none-match", "*".to_owned())),
            PutCondition::IfMatch(etag) => extra.push(("if-match", etag)),
        }
        let resp = self.send_signed("PUT", key, "", &extra, bytes).await?;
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
        let resp = self.send_signed("GET", key, "", &extra, &[]).await?;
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
        let resp = self.send_signed("GET", key, "", &[], &[]).await?;
        match resp.status {
            200 => Ok((resp.body, resp.etag)),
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
            let mut stream = self.connect_fresh().await?;
            stream.write_all(&raw_request).await?;
            stream.flush().await?;
            let mut reader = BufReader::new(&mut stream);
            let head = read_http_head(&mut reader).await?;
            if head.status == 404 {
                return Err(ObjectBackendError::NotFound(key.to_string()));
            }
            if head.status != 200 {
                return Err(ObjectBackendError::Http {
                    status: head.status,
                    body: String::new(),
                });
            }
            let (total, actual) = hash_http_body_streaming(&mut reader, &head).await?;
            if actual != expected_sha256 {
                return Err(ObjectBackendError::ChecksumMismatch);
            }
            Ok(total)
        })
        .await
        .map_err(|_| ObjectBackendError::Timeout)?
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let resp = self.send_signed("HEAD", key, "", &[], &[]).await?;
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
        let resp = self.send_signed("DELETE", key, "", &[], &[]).await?;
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
        run_object_async(&self.runtime, self.get_async(partition_id))?
    }

    fn acquire_or_promote(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError> {
        run_object_async(
            &self.runtime,
            self.acquire_or_promote_async(partition_id, holder, expected_etag),
        )?
    }
}

fn run_object_async<F, T>(handle: &tokio::runtime::Handle, fut: F) -> Result<T, ManifestError>
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    if let Ok(current) = tokio::runtime::Handle::try_current() {
        if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return Ok(tokio::task::block_in_place(|| handle.block_on(fut)));
        }
        let h = handle.clone();
        return std::thread::scope(|scope| {
            scope
                .spawn(move || h.block_on(fut))
                .join()
                .map_err(|_| ManifestError::Io(io::Error::other("lease async bridge panicked")))
        });
    }
    Ok(handle.block_on(fut))
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn validate_object_key(key: &str) -> Result<(), ObjectBackendError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(ObjectBackendError::InvalidKey(key.to_owned()));
    }
    if key.starts_with('/') || key.ends_with('/') || key.contains("//") || key.contains('\\') {
        return Err(ObjectBackendError::InvalidKey(key.to_owned()));
    }
    if key.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(ObjectBackendError::InvalidKey(key.to_owned()));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ObjectBackendError::InvalidKey(key.to_owned()));
        }
    }
    Ok(())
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
        return Err(ObjectBackendError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "file size changed during streaming http put",
        )));
    }
    if !write_aborted {
        let _ = stream.flush().await;
    }

    let mut reader = BufReader::new(stream);
    let head = read_http_head(&mut reader).await?;
    if head.status == 204 || head.status == 304 {
        return Ok(HttpResponse {
            status: head.status,
            etag: head.etag,
            content_length: head.content_length,
            close_connection: true,
            body: Vec::new(),
        });
    }
    let (resp_body, _) = read_http_body(&mut reader, &head).await?;
    Ok(HttpResponse {
        status: head.status,
        etag: head.etag,
        content_length: head.content_length,
        close_connection: true,
        body: resp_body,
    })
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
        let body = read_chunked_body(reader).await?;
        return Ok((body, false));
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
) -> Result<(u64, [u8; 32]), ObjectBackendError> {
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
                drain_chunk_trailers(reader).await?;
                break;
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
        return Ok((total, hasher.finalize().into()));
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
        return Ok((total, hasher.finalize().into()));
    }

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().into()))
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
) -> Result<Vec<u8>, ObjectBackendError> {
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
            drain_chunk_trailers(reader).await?;
            break;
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
    Ok(out)
}

async fn drain_chunk_trailers<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<(), ObjectBackendError> {
    loop {
        let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            return Ok(());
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
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]).to_ascii_uppercase());
            out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]).to_ascii_uppercase());
        }
    }
    out
}

fn uri_encode_component(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for byte in val.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]).to_ascii_uppercase());
            out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]).to_ascii_uppercase());
        }
    }
    out
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]));
    }
    out
}

fn strip_etag_quotes(etag: &str) -> &str {
    etag.trim().trim_matches('"')
}

fn map_not_found(err: io::Error, key: &ObjectKey) -> ObjectBackendError {
    if err.kind() == io::ErrorKind::NotFound {
        ObjectBackendError::NotFound(key.to_string())
    } else {
        ObjectBackendError::Io(err)
    }
}

fn map_client_error(error: ClientError, key: &ObjectKey) -> ObjectBackendError {
    match error {
        ClientError::Remote { code: 404, .. } => ObjectBackendError::NotFound(key.to_string()),
        other => ObjectBackendError::Bus(other),
    }
}

fn map_backend_to_handler_err(error: ObjectBackendError) -> ObjectError {
    match error {
        ObjectBackendError::NotFound(missing) => ObjectError::NotFound(missing),
        ObjectBackendError::ChecksumMismatch => ObjectError::ChecksumMismatch,
        other => ObjectError::Failed(other.to_string()),
    }
}

#[cfg(unix)]
fn read_exact_at_file(file: &File, offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut pos = offset;
    while !buf.is_empty() {
        let n = file.read_at(buf, pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read on object file",
            ));
        }
        pos += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_at_file(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_key_validation_blocks_path_traversal() {
        assert!(ObjectKey::try_from("blocks/L2/b0a/00000001.eblk").is_ok());
        assert!(ObjectKey::try_from("").is_err());
        assert!(ObjectKey::try_from("/leading").is_err());
        assert!(ObjectKey::try_from("a/../b").is_err());
        assert!(ObjectKey::try_from("a//b").is_err());
        assert!(ObjectKey::try_from("a\\b").is_err());
    }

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
    }

    #[tokio::test]
    async fn local_fs_open_files_clock_cache_resists_cold_scan_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalFsBackend::new(dir.path()).unwrap();
        assert_eq!(backend.inner.open_files.capacity(), 64);

        let mut hot_keys = Vec::new();
        for idx in 0..32u32 {
            let key = ObjectKey::try_from(format!("hot/obj-{idx:03}.bin")).unwrap();
            let data = format!("hot-payload-{idx:03}").into_bytes();
            let sha: [u8; 32] = Sha256::digest(&data).into();
            backend.put(&key, &data, sha).await.unwrap();
            assert_eq!(backend.get_range_sync(&key, 0, 64).unwrap(), data);
            assert_eq!(backend.get_range_sync(&key, 0, 64).unwrap(), data);
            hot_keys.push((key, data));
        }

        let mut cold_keys = Vec::new();
        for idx in 0..240u32 {
            let key = ObjectKey::try_from(format!("cold/scan-{idx:03}.bin")).unwrap();
            let data = format!("cold-payload-{idx:03}").into_bytes();
            let sha: [u8; 32] = Sha256::digest(&data).into();
            backend.put(&key, &data, sha).await.unwrap();
            assert_eq!(backend.get_range_sync(&key, 0, 64).unwrap(), data);
            cold_keys.push(key);
        }

        let hot_cached = hot_keys
            .iter()
            .filter(|(k, _)| {
                let h = hash_bytes_u64(k.as_str().as_bytes());
                backend
                    .inner
                    .open_files
                    .get(h, h)
                    .is_some_and(|e| e.key == k.as_str())
            })
            .count();
        assert!(
            hot_cached >= 24,
            "expected hot open_files to survive cold scan via CLOCK+Ghost, got {hot_cached}/32"
        );

        let (first_key, _) = &hot_keys[0];
        let updated = b"updated-hot-payload-000".to_vec();
        let updated_sha: [u8; 32] = Sha256::digest(&updated).into();
        backend.put(first_key, &updated, updated_sha).await.unwrap();
        assert_eq!(backend.get_range_sync(first_key, 0, 64).unwrap(), updated);

        assert!(backend.delete_sync(first_key).unwrap());
        assert!(backend.get_range_sync(first_key, 0, 64).is_err());
        assert_eq!(cold_keys.len(), 240);
    }
}
