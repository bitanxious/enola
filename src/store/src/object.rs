use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::cache::ShardedArcCache;
use crate::index::hash_bytes_u64;
use crate::manifest::{LeaseStore, ManifestError, PartitionLease};

const MAX_KEY_BYTES: usize = 512;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_GET_CHUNK_BYTES: u32 = 4 << 20;
const MAX_HTTP_HEADER_BYTES: usize = 64 << 10;
const MAX_HTTP_BODY_BYTES: usize = 256 << 20;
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

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError>;

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError>;
}

struct CachedOpenFile {
    key: String,
    file: File,
}

pub struct LocalFsBackend {
    name: String,
    root: PathBuf,
    open_files: ShardedArcCache<u64, CachedOpenFile, 8>,
    cond_lock: Mutex<()>,
    next_tmp: AtomicU64,
}

pub struct LocalObjectHandler {
    backend: Arc<LocalFsBackend>,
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

pub struct PeerNodeBackend {
    config: PeerNodeConfig,
    client: AsyncMutex<Option<BusClient>>,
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

pub struct CloudflareR2Backend {
    config: R2Config,
    endpoint: ParsedEndpoint,
    tls_config: Option<Arc<ClientConfig>>,
}

pub struct R2LeaseStore {
    backend: Arc<dyn ObjectBackend>,
    runtime: tokio::runtime::Handle,
}

struct HttpResponse {
    status: u16,
    etag: Option<String>,
    body: Vec<u8>,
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

impl LocalFsBackend {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ObjectBackendError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self {
            name: "local-fs".to_owned(),
            root,
            open_files: ShardedArcCache::new(true),
            cond_lock: Mutex::new(()),
            next_tmp: AtomicU64::new(1),
        })
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve(&self, key: &ObjectKey) -> PathBuf {
        self.root.join(key.as_str())
    }

    fn temp_path(&self, final_path: &Path) -> PathBuf {
        let seq = self.next_tmp.fetch_add(1, Ordering::Relaxed);
        let file_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("obj");
        final_path.with_file_name(format!(".{file_name}.tmp.{seq}"))
    }

    fn open_cached(&self, key: &ObjectKey) -> Result<Arc<CachedOpenFile>, ObjectBackendError> {
        let hash = hash_bytes_u64(key.as_str().as_bytes());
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

    fn write_atomic_sync(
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
        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &target)?;
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        self.open_files.remove(hash, hash);
        Ok(ObjectMeta {
            size: bytes.len() as u64,
            etag: Some(hex_encode(&sha256)),
        })
    }

    pub fn get_range_sync(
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

    pub fn head_sync(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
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

    pub fn delete_sync(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let hash = hash_bytes_u64(key.as_str().as_bytes());
        self.open_files.remove(hash, hash);
        let path = self.resolve(key);
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ObjectBackendError::Io(err)),
        }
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
        self.write_atomic_sync(key, bytes, sha256)
    }

    async fn put_conditional(
        &self,
        key: &ObjectKey,
        bytes: &[u8],
        sha256: [u8; 32],
        condition: PutCondition,
    ) -> Result<ObjectMeta, ObjectBackendError> {
        let _guard = self.cond_lock.lock();
        let target = self.resolve(key);
        match condition {
            PutCondition::Always => {}
            PutCondition::IfNoneMatch => {
                if target.exists() {
                    return Err(ObjectBackendError::PreconditionFailed);
                }
            }
            PutCondition::IfMatch(expected) => {
                let existing = match fs::read(&target) {
                    Ok(data) => data,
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
        self.write_atomic_sync(key, bytes, sha256)
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        self.get_range_sync(key, offset, len)
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let path = self.resolve(key);
        let bytes = fs::read(&path).map_err(|err| map_not_found(err, key))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Ok((bytes, Some(hex_encode(&digest))))
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        self.head_sync(key)
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        self.delete_sync(key)
    }
}

impl LocalObjectHandler {
    pub fn new(backend: Arc<LocalFsBackend>) -> Self {
        Self { backend }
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
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || -> Result<(), ObjectError> {
            let target = backend.resolve(&obj_key);
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| ObjectError::Failed(e.to_string()))?;
            }
            let tmp = backend.temp_path(&target);
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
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
            file.sync_all()
                .map_err(|e| ObjectError::Failed(e.to_string()))?;
            drop(file);
            fs::rename(&tmp, &target).map_err(|e| ObjectError::Failed(e.to_string()))?;
            let hash = hash_bytes_u64(obj_key.as_str().as_bytes());
            backend.open_files.remove(hash, hash);
            Ok(())
        })
        .await
        .map_err(|error| ObjectError::Failed(error.to_string()))?
    }

    async fn get_range(&self, key: &str, offset: u64, len: u32) -> Result<Vec<u8>, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.get_range_sync(&obj_key, offset, len))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        let backend = Arc::clone(&self.backend);
        let meta = tokio::task::spawn_blocking(move || backend.head_sync(&obj_key))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)?;
        Ok(meta.map(|m| m.size))
    }

    async fn delete(&self, key: &str) -> Result<bool, ObjectError> {
        let obj_key =
            ObjectKey::try_from(key).map_err(|error| ObjectError::Failed(error.to_string()))?;
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.delete_sync(&obj_key))
            .await
            .map_err(|error| ObjectError::Failed(error.to_string()))?
            .map_err(map_backend_to_handler_err)
    }
}

impl PeerNodeBackend {
    pub fn new(config: PeerNodeConfig) -> Self {
        Self {
            config,
            client: AsyncMutex::new(None),
        }
    }

    pub const fn node_id(&self) -> NodeId {
        self.config.node_id
    }

    async fn connect(&self) -> Result<BusClient, ObjectBackendError> {
        let mut slot = self.client.lock().await;
        if let Some(existing) = slot.as_ref()
            && !existing.is_closed()
        {
            return Ok(existing.clone());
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
        let connected = timeout(
            self.config.timeout,
            BusClient::connect_mtls(
                self.config.addr,
                &self.config.secret,
                self.config.server_key,
                hello,
            ),
        )
        .await
        .map_err(|_| ObjectBackendError::Timeout)??;
        *slot = Some(connected.clone());
        Ok(connected)
    }

    async fn invalidate(&self) {
        let mut slot = self.client.lock().await;
        if let Some(old) = slot.take() {
            old.close();
        }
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
        let client = self.connect().await?;
        let outcome = timeout(
            self.config.timeout,
            client.object_put(key.as_str(), bytes, sha256),
        )
        .await
        .map_err(|_| ObjectBackendError::Timeout)?;
        match outcome {
            Ok(()) => Ok(ObjectMeta {
                size: bytes.len() as u64,
                etag: Some(hex_encode(&sha256)),
            }),
            Err(error) => {
                if matches!(error, ClientError::Transport(_)) {
                    self.invalidate().await;
                }
                Err(map_client_error(error, key))
            }
        }
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ObjectBackendError> {
        let client = self.connect().await?;
        let outcome = timeout(
            self.config.timeout,
            client.object_get_range(key.as_str(), offset, len),
        )
        .await
        .map_err(|_| ObjectBackendError::Timeout)?;
        match outcome {
            Ok(bytes) => Ok(bytes),
            Err(error) => {
                if matches!(error, ClientError::Transport(_)) {
                    self.invalidate().await;
                }
                Err(map_client_error(error, key))
            }
        }
    }

    async fn get_all(
        &self,
        key: &ObjectKey,
    ) -> Result<(Vec<u8>, Option<String>), ObjectBackendError> {
        let Some(meta) = self.head(key).await? else {
            return Err(ObjectBackendError::NotFound(key.to_string()));
        };
        let total = usize::try_from(meta.size).unwrap_or(0);
        let mut out = Vec::with_capacity(total);
        let mut offset = 0u64;
        while offset < meta.size {
            let rem = meta.size.saturating_sub(offset);
            let want = u32::try_from(rem.min(u64::from(PEER_GET_CHUNK_BYTES)))
                .unwrap_or(PEER_GET_CHUNK_BYTES);
            let chunk = self.get_range(key, offset, want).await?;
            if chunk.is_empty() {
                break;
            }
            offset = offset.saturating_add(chunk.len() as u64);
            out.extend_from_slice(&chunk);
        }
        Ok((out, None))
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let client = self.connect().await?;
        let outcome = timeout(self.config.timeout, client.object_head(key.as_str()))
            .await
            .map_err(|_| ObjectBackendError::Timeout)?;
        match outcome {
            Ok(size) => Ok(size.map(|len| ObjectMeta {
                size: len,
                etag: None,
            })),
            Err(error) => {
                if matches!(error, ClientError::Transport(_)) {
                    self.invalidate().await;
                }
                Err(map_client_error(error, key))
            }
        }
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let client = self.connect().await?;
        let outcome = timeout(self.config.timeout, client.object_delete(key.as_str()))
            .await
            .map_err(|_| ObjectBackendError::Timeout)?;
        match outcome {
            Ok(existed) => Ok(existed),
            Err(error) => {
                if matches!(error, ClientError::Transport(_)) {
                    self.invalidate().await;
                }
                Err(map_client_error(error, key))
            }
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
            config,
            endpoint,
            tls_config,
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

    async fn send_signed(
        &self,
        method: &str,
        key: &ObjectKey,
        extra_headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<HttpResponse, ObjectBackendError> {
        let now = OffsetDateTime::now_utc();
        let uri = self.canonical_uri(key);
        let payload_hash = hex_encode(&Sha256::digest(body));
        let raw_request = build_signed_http_request(
            method,
            &uri,
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            &self.config.secret_access_key,
            now,
            &payload_hash,
            extra_headers,
            body.len(),
        );
        timeout(
            self.config.timeout,
            self.execute_raw(method == "HEAD", &raw_request, body),
        )
        .await
        .map_err(|_| ObjectBackendError::Timeout)?
    }

    async fn execute_raw(
        &self,
        is_head: bool,
        headers_bytes: &[u8],
        body: &[u8],
    ) -> Result<HttpResponse, ObjectBackendError> {
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port)).await?;
        let _ = tcp.set_nodelay(true);
        if let Some(tls_cfg) = &self.tls_config {
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let server_name = ServerName::try_from(self.endpoint.host.clone())
                .map_err(|error| ObjectBackendError::Unavailable(error.to_string()))?;
            let mut tls = connector.connect(server_name, tcp).await?;
            exchange_http(&mut tls, is_head, headers_bytes, body).await
        } else {
            let mut stream = tcp;
            exchange_http(&mut stream, is_head, headers_bytes, body).await
        }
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
        let resp = self.send_signed("PUT", key, &extra, bytes).await?;
        match resp.status {
            200 | 201 | 204 => Ok(ObjectMeta {
                size: bytes.len() as u64,
                etag: resp.etag.or_else(|| Some(hex_encode(&sha256))),
            }),
            412 => Err(ObjectBackendError::PreconditionFailed),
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
        let resp = self.send_signed("GET", key, &extra, &[]).await?;
        match resp.status {
            200 | 206 => Ok(resp.body),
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
        let resp = self.send_signed("GET", key, &[], &[]).await?;
        match resp.status {
            200 => Ok((resp.body, resp.etag)),
            404 => Err(ObjectBackendError::NotFound(key.to_string())),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        let resp = self.send_signed("HEAD", key, &[], &[]).await?;
        match resp.status {
            200 => {
                let size = resp.body.try_into().ok().map_or(0, u64::from_be_bytes);
                Ok(Some(ObjectMeta {
                    size,
                    etag: resp.etag,
                }))
            }
            404 => Ok(None),
            status => Err(ObjectBackendError::Http {
                status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            }),
        }
    }

    async fn delete(&self, key: &ObjectKey) -> Result<bool, ObjectBackendError> {
        let resp = self.send_signed("DELETE", key, &[], &[]).await?;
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
                    PutCondition::IfMatch(expected.to_owned()),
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
        lease.etag = meta.etag.unwrap_or_else(|| hex_encode(&sha256));
        Ok(lease)
    }
}

impl LeaseStore for R2LeaseStore {
    fn get(&self, partition_id: u16) -> Result<Option<PartitionLease>, ManifestError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.runtime.block_on(self.get_async(partition_id)))
        } else {
            self.runtime.block_on(self.get_async(partition_id))
        }
    }

    fn acquire_or_promote(
        &self,
        partition_id: u16,
        holder: NodeId,
        expected_etag: Option<&str>,
    ) -> Result<PartitionLease, ManifestError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| {
                self.runtime.block_on(self.acquire_or_promote_async(
                    partition_id,
                    holder,
                    expected_etag,
                ))
            })
        } else {
            self.runtime.block_on(self.acquire_or_promote_async(
                partition_id,
                holder,
                expected_etag,
            ))
        }
    }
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
    let (host, port) = if let Some(bracket_end) = authority.rfind(']') {
        let h = &authority[1..bracket_end];
        let after = &authority[bracket_end + 1..];
        let p = if let Some(port_s) = after.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| ObjectBackendError::Unavailable("invalid port".to_owned()))?
        } else {
            default_port
        };
        (h.to_owned(), p)
    } else if let Some(colon) = authority.rfind(':') {
        let h = &authority[..colon];
        let p = authority[colon + 1..]
            .parse::<u16>()
            .map_err(|_| ObjectBackendError::Unavailable("invalid port".to_owned()))?;
        (h.to_owned(), p)
    } else {
        (authority.to_owned(), default_port)
    };
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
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
    host_header: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    now: OffsetDateTime,
    payload_sha256_hex: &str,
    extra_headers: &[(&str, String)],
    content_length: usize,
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
        "",
        &headers,
        payload_sha256_hex,
        &date_stamp,
        &amz_date,
        region,
        "s3",
        access_key,
        secret_key,
    );

    let mut req = format!("{method} {canonical_uri} HTTP/1.1\r\n");
    for (name, val) in &headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(val);
        req.push_str("\r\n");
    }
    if content_length > 0 || method == "PUT" {
        let _ = write!(req, "content-length: {content_length}\r\n");
    }
    req.push_str("authorization: ");
    req.push_str(&authorization);
    req.push_str("\r\nconnection: close\r\n\r\n");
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
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| ObjectBackendError::Unavailable("malformed http status line".to_owned()))?;

    let mut received_header_len = status_line.len();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut etag: Option<String> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        received_header_len = received_header_len.saturating_add(n);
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
                    content_length = val.parse::<usize>().ok();
                }
                "transfer-encoding" => {
                    if val.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                }
                "etag" => {
                    etag = Some(val.to_owned());
                }
                _ => {}
            }
        }
    }

    if is_head {
        let len_u64 = content_length.unwrap_or(0) as u64;
        return Ok(HttpResponse {
            status,
            etag,
            body: len_u64.to_be_bytes().to_vec(),
        });
    }

    let resp_body = if is_chunked {
        read_chunked_body(&mut reader).await?
    } else if let Some(clen) = content_length {
        if clen > MAX_HTTP_BODY_BYTES {
            return Err(ObjectBackendError::Unavailable(
                "http body exceeds maximum size".to_owned(),
            ));
        }
        let mut buf = vec![0u8; clen];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await?;
        buf
    };

    Ok(HttpResponse {
        status,
        etag,
        body: resp_body,
    })
}

async fn read_chunked_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, ObjectBackendError> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let size_str = line.trim().split(';').next().unwrap_or("");
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| ObjectBackendError::Unavailable("invalid chunked size".to_owned()))?;
        if chunk_len == 0 {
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
}
