//! Object storage abstraction, local filesystem backend, and peer/R2 backends.

mod peer;
mod r2;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bus::ClientError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::ShardedArcCache;
use crate::index::hash_bytes_u64;
use crate::wal::sync_dir;

pub use peer::{LocalObjectHandler, PeerNodeBackend, PeerNodeConfig};
pub use r2::{CloudflareR2Backend, R2Config, R2LeaseStore};

const MAX_KEY_BYTES: usize = 512;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_IO_BUF_BYTES: usize = 64 << 10;
const MAX_HTTP_BODY_BYTES: usize = 256 << 20;

pub(crate) use crate::manifest::hex_encode;

/// Errors returned by object storage backends.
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
    #[error("object protocol error: {0}")]
    Protocol(String),
    #[error("object request timed out")]
    Timeout,
    #[error("object backend unavailable: {0}")]
    Unavailable(String),
}

/// Validated relative object path safe against traversal and control bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObjectKey(String);

/// Object size and optional entity tag returned by backend metadata operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub etag: Option<String>,
}

/// Precondition applied to conditional object writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PutCondition {
    Always,
    IfNoneMatch,
    IfMatch(String),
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

/// Local filesystem-backed [`ObjectBackend`] with atomic writes and cached open file descriptors.
pub struct LocalFsBackend {
    name: String,
    inner: Arc<LocalFsInner>,
}

/// Async object storage interface implemented by local, peer, and R2 backends.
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

    /// Fetches `key` only when its entity tag differs from `etag`, returning `Ok(None)` when unchanged.
    async fn get_if_none_match(
        &self,
        key: &ObjectKey,
        etag: &str,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, ObjectBackendError> {
        let (bytes, cur_etag) = self.get_all(key).await?;
        if cur_etag
            .as_deref()
            .is_some_and(|cur| strip_etag_quotes(cur) == strip_etag_quotes(etag))
        {
            return Ok(None);
        }
        Ok(Some((bytes, cur_etag)))
    }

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
