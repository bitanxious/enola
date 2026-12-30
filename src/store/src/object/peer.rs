//! Peer-to-peer object storage over ENOBUS.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bus::{
    BusClient, ClientError, HelloOptions, NodePublicKey, NodeSecret, ObjectError, ObjectHandler,
    PeerRole,
};
use kernel::NodeId;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::index::hash_bytes_u64;
use crate::wal::sync_dir;

use super::{
    LocalFsBackend, MAX_HTTP_BODY_BYTES, ObjectBackend, ObjectBackendError, ObjectKey, ObjectMeta,
    hex_encode,
};

const PEER_GET_CHUNK_BYTES: u32 = 4 << 20;
const PEER_RANGE_PIPELINE: usize = 8;

type ChunkFetchOutcome = (u64, u32, Result<Vec<u8>, ObjectBackendError>);

#[derive(Debug, Clone, Copy)]
struct PeerChunkPlan {
    start_offset: u64,
    total_len: u64,
    total_chunks: u64,
}

/// Serves local filesystem objects to peer nodes over ENOBUS.
pub struct LocalObjectHandler {
    backend: Arc<LocalFsBackend>,
    allowed_prefixes: Option<Arc<[String]>>,
}

/// Connection and identity settings for a remote peer object backend.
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
    client: BusClient,
}

struct PeerNodeInner {
    config: PeerNodeConfig,
    active: ArcSwapOption<PeerClientSlot>,
    connect_mu: AsyncMutex<()>,
    next_gen: AtomicU64,
}

/// [`ObjectBackend`] client backed by a remote storage peer over ENOBUS mTLS.
pub struct PeerNodeBackend {
    inner: Arc<PeerNodeInner>,
}

impl PeerChunkPlan {
    const fn new(start_offset: u64, total_len: u64) -> Self {
        let chunk_u64 = PEER_GET_CHUNK_BYTES as u64;
        Self {
            start_offset,
            total_len,
            total_chunks: total_len.div_ceil(chunk_u64),
        }
    }

    fn get(self, idx: u64) -> Option<(u64, u32)> {
        if idx >= self.total_chunks {
            return None;
        }
        let chunk_u64 = u64::from(PEER_GET_CHUNK_BYTES);
        let rel = idx.checked_mul(chunk_u64)?;
        let offset = self.start_offset.checked_add(rel)?;
        let remaining = self.total_len.saturating_sub(rel);
        let want = u32::try_from(remaining.min(chunk_u64)).unwrap_or(PEER_GET_CHUNK_BYTES);
        Some((offset, want))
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

impl PeerNodeInner {
    async fn connect(&self) -> Result<(u64, BusClient), ObjectBackendError> {
        if let Some(slot) = self.active.load().as_deref()
            && !slot.client.is_closed()
        {
            return Ok((slot.generation, slot.client.clone()));
        }
        timeout(self.config.timeout, async {
            let _guard = self.connect_mu.lock().await;
            if let Some(slot) = self.active.load().as_deref()
                && !slot.client.is_closed()
            {
                return Ok((slot.generation, slot.client.clone()));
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
            let generation = self
                .next_gen
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            self.active.store(Some(Arc::new(PeerClientSlot {
                generation,
                client: connected.clone(),
            })));
            Ok((generation, connected))
        })
        .await
        .map_err(|_| ObjectBackendError::Timeout)?
    }

    async fn invalidate(&self, expected_gen: u64) {
        let _guard = self.connect_mu.lock().await;
        if let Some(current) = self.active.load().as_deref()
            && current.generation == expected_gen
            && let Some(old) = self.active.swap(None)
        {
            old.client.close();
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
                Ok(Ok(bytes)) => {
                    if bytes.len() > len as usize {
                        return Err(ObjectBackendError::Protocol(format!(
                            "peer returned oversized range chunk: requested {len} bytes, got {}",
                            bytes.len()
                        )));
                    }
                    return Ok(bytes);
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

    fn upload_timeout_for(&self, size: u64) -> Duration {
        let extra_secs = size / (1 << 20);
        self.config
            .timeout
            .saturating_add(Duration::from_secs(extra_secs.min(600)))
    }
}

impl PeerNodeBackend {
    pub fn new(config: PeerNodeConfig) -> Self {
        Self {
            inner: Arc::new(PeerNodeInner {
                config,
                active: ArcSwapOption::empty(),
                connect_mu: AsyncMutex::new(()),
                next_gen: AtomicU64::new(0),
            }),
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.inner.config.node_id
    }
}

#[async_trait]
impl ObjectBackend for PeerNodeBackend {
    fn name(&self) -> &str {
        &self.inner.config.name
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
        let op_timeout = self.inner.upload_timeout_for(bytes.len() as u64);
        for attempt in 0..2 {
            let (generation, client) = self.inner.connect().await?;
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
                        self.inner.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.inner.invalidate(generation).await;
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
        let op_timeout = self.inner.upload_timeout_for(size);
        for attempt in 0..2 {
            let (generation, client) = self.inner.connect().await?;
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
                        self.inner.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.inner.invalidate(generation).await;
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
            return self.inner.get_range_single_chunk(key, offset, len).await;
        }

        let plan = PeerChunkPlan::new(offset, u64::from(len));
        let mut set: JoinSet<ChunkFetchOutcome> = JoinSet::new();
        let mut completed: BTreeMap<u64, Result<(u32, Vec<u8>), ObjectBackendError>> =
            BTreeMap::new();
        let mut out = Vec::with_capacity((len as usize).min(16 << 20));
        let mut next_spawn = 0u64;
        let mut next_emit = 0u64;
        let mut stop_spawning = false;
        let mut first_short_idx: Option<u64> = None;

        while next_spawn < plan.total_chunks
            && (next_spawn - next_emit) < PEER_RANGE_PIPELINE as u64
        {
            let Some((off, want)) = plan.get(next_spawn) else {
                stop_spawning = true;
                break;
            };
            spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
            next_spawn += 1;
        }

        while let Some(joined) = set.join_next().await {
            let (idx, want, res) = match joined {
                Ok(tuple) => tuple,
                Err(err) => {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    return Err(ObjectBackendError::Unavailable(err.to_string()));
                }
            };
            if first_short_idx.is_some_and(|short_idx| idx > short_idx) {
                continue;
            }
            match res {
                Ok(bytes) if bytes.len() > want as usize => {
                    stop_spawning = true;
                    completed.insert(
                        idx,
                        Err(ObjectBackendError::Protocol(format!(
                            "peer returned oversized range chunk: requested {want} bytes, got {}",
                            bytes.len()
                        ))),
                    );
                }
                Ok(bytes) => {
                    if bytes.len() < want as usize {
                        stop_spawning = true;
                        let short_idx = first_short_idx.map_or(idx, |prev| prev.min(idx));
                        first_short_idx = Some(short_idx);
                        if let Some(after_short) = short_idx.checked_add(1) {
                            let _ = completed.split_off(&after_short);
                        }
                    }
                    completed.insert(idx, Ok((want, bytes)));
                }
                Err(err) => {
                    stop_spawning = true;
                    completed.insert(idx, Err(err));
                }
            }
            while let Some(entry) = completed.remove(&next_emit) {
                match entry {
                    Ok((c_want, chunk)) => {
                        let got = chunk.len();
                        out.extend_from_slice(&chunk);
                        next_emit += 1;
                        if got < c_want as usize {
                            set.abort_all();
                            while set.join_next().await.is_some() {}
                            return Ok(out);
                        }
                    }
                    Err(err) => {
                        set.abort_all();
                        while set.join_next().await.is_some() {}
                        return Err(err);
                    }
                }
            }
            while !stop_spawning
                && next_spawn < plan.total_chunks
                && (next_spawn - next_emit) < PEER_RANGE_PIPELINE as u64
            {
                let Some((off, want)) = plan.get(next_spawn) else {
                    stop_spawning = true;
                    break;
                };
                spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
                next_spawn += 1;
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
        if meta.size == 0 {
            return Ok((Vec::new(), None));
        }
        let total = usize::try_from(meta.size).unwrap_or(0);
        if meta.size <= u64::from(PEER_GET_CHUNK_BYTES) {
            let want = u32::try_from(meta.size).unwrap_or(PEER_GET_CHUNK_BYTES);
            let chunk = self.inner.get_range_single_chunk(key, 0, want).await?;
            if chunk.len() != total {
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer object truncated during read",
                )));
            }
            return Ok((chunk, None));
        }

        let plan = PeerChunkPlan::new(0, meta.size);
        let mut out = Vec::with_capacity(total);
        let mut set: JoinSet<ChunkFetchOutcome> = JoinSet::new();
        let mut completed: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut next_spawn = 0u64;
        let mut next_emit = 0u64;

        while next_spawn < plan.total_chunks
            && (next_spawn - next_emit) < PEER_RANGE_PIPELINE as u64
        {
            let Some((off, want)) = plan.get(next_spawn) else {
                break;
            };
            spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
            next_spawn += 1;
        }

        while let Some(joined) = set.join_next().await {
            let (idx, want, res) = match joined {
                Ok(tuple) => tuple,
                Err(err) => {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    return Err(ObjectBackendError::Unavailable(err.to_string()));
                }
            };
            let chunk = match res {
                Ok(bytes) => bytes,
                Err(err) => {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    return Err(err);
                }
            };
            if chunk.len() != want as usize {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(ObjectBackendError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer object truncated during read",
                )));
            }
            completed.insert(idx, chunk);
            while let Some(data) = completed.remove(&next_emit) {
                out.extend_from_slice(&data);
                next_emit += 1;
            }
            while next_spawn < plan.total_chunks
                && (next_spawn - next_emit) < PEER_RANGE_PIPELINE as u64
            {
                let Some((off, want)) = plan.get(next_spawn) else {
                    break;
                };
                spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
                next_spawn += 1;
            }
        }
        if out.len() != total {
            return Err(ObjectBackendError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer object truncated during read",
            )));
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
        let mut hashed_bytes = 0u64;
        if meta.size > 0 {
            let plan = PeerChunkPlan::new(0, meta.size);
            let mut set: JoinSet<ChunkFetchOutcome> = JoinSet::new();
            let mut completed: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            let mut next_spawn = 0u64;
            let mut next_chunk = 0u64;

            while next_spawn < plan.total_chunks
                && (next_spawn - next_chunk) < PEER_RANGE_PIPELINE as u64
            {
                let Some((off, want)) = plan.get(next_spawn) else {
                    break;
                };
                spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
                next_spawn += 1;
            }

            while let Some(joined) = set.join_next().await {
                let (idx, want, res) = match joined {
                    Ok(tuple) => tuple,
                    Err(err) => {
                        set.abort_all();
                        while set.join_next().await.is_some() {}
                        return Err(ObjectBackendError::Unavailable(err.to_string()));
                    }
                };
                let chunk = match res {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        set.abort_all();
                        while set.join_next().await.is_some() {}
                        return Err(err);
                    }
                };
                if chunk.len() != want as usize {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    return Err(ObjectBackendError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer object truncated during verification",
                    )));
                }
                completed.insert(idx, chunk);
                while let Some(data) = completed.remove(&next_chunk) {
                    hasher.update(&data);
                    hashed_bytes = hashed_bytes.saturating_add(data.len() as u64);
                    next_chunk += 1;
                }
                while next_spawn < plan.total_chunks
                    && (next_spawn - next_chunk) < PEER_RANGE_PIPELINE as u64
                {
                    let Some((off, want)) = plan.get(next_spawn) else {
                        break;
                    };
                    spawn_range_chunk(&mut set, &self.inner, key, next_spawn, off, want);
                    next_spawn += 1;
                }
            }
        }
        if hashed_bytes != meta.size {
            return Err(ObjectBackendError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer object truncated during verification",
            )));
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != expected_sha256 {
            return Err(ObjectBackendError::ChecksumMismatch);
        }
        Ok(hashed_bytes)
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectBackendError> {
        for attempt in 0..2 {
            let (generation, client) = self.inner.connect().await?;
            let outcome =
                timeout(self.inner.config.timeout, client.object_head(key.as_str())).await;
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
                        self.inner.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.inner.invalidate(generation).await;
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
            let (generation, client) = self.inner.connect().await?;
            let outcome = timeout(
                self.inner.config.timeout,
                client.object_delete(key.as_str()),
            )
            .await;
            match outcome {
                Ok(Ok(existed)) => return Ok(existed),
                Ok(Err(error)) => {
                    let retryable = matches!(error, ClientError::Transport(_));
                    if retryable {
                        self.inner.invalidate(generation).await;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(map_client_error(error, key));
                }
                Err(_) => {
                    self.inner.invalidate(generation).await;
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

fn spawn_range_chunk(
    set: &mut JoinSet<ChunkFetchOutcome>,
    inner: &Arc<PeerNodeInner>,
    key: &ObjectKey,
    idx: u64,
    offset: u64,
    want: u32,
) {
    let inner = Arc::clone(inner);
    let key = key.clone();
    set.spawn(async move {
        let res = inner.get_range_single_chunk(&key, offset, want).await;
        (idx, want, res)
    });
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn peer_chunk_plan_handles_u64_max_in_constant_memory() {
        let plan = PeerChunkPlan::new(0, u64::MAX);
        assert_eq!(
            plan.total_chunks,
            u64::MAX.div_ceil(u64::from(PEER_GET_CHUNK_BYTES))
        );
        assert_eq!(plan.get(0), Some((0, PEER_GET_CHUNK_BYTES)));
        assert_eq!(
            plan.get(1),
            Some((u64::from(PEER_GET_CHUNK_BYTES), PEER_GET_CHUNK_BYTES))
        );
        let last = plan.total_chunks - 1;
        let (last_off, last_want) = plan.get(last).unwrap();
        assert_eq!(last_off + u64::from(last_want), u64::MAX);
        assert_eq!(plan.get(plan.total_chunks), None);

        let overflowing = PeerChunkPlan::new(u64::MAX - 10, u64::from(PEER_GET_CHUNK_BYTES) * 2);
        assert_eq!(
            overflowing.get(0),
            Some((u64::MAX - 10, PEER_GET_CHUNK_BYTES))
        );
        assert_eq!(overflowing.get(1), None);
    }

    struct EdgeCaseObjectHandler {
        data: Vec<u8>,
        oversized_key: String,
        fail_past_eof: bool,
    }

    #[async_trait]
    impl ObjectHandler for EdgeCaseObjectHandler {
        async fn put(
            &self,
            _key: String,
            _total_size: u64,
            _sha256: [u8; 32],
            _chunks: mpsc::Receiver<Vec<u8>>,
        ) -> Result<(), ObjectError> {
            Ok(())
        }

        async fn get_range(
            &self,
            key: &str,
            offset: u64,
            len: u32,
        ) -> Result<Vec<u8>, ObjectError> {
            if key == self.oversized_key {
                return Ok(vec![0xabu8; (len as usize) + 1]);
            }
            let off = usize::try_from(offset).unwrap_or(usize::MAX);
            if off >= self.data.len() {
                if self.fail_past_eof {
                    return Err(ObjectError::Failed("offset beyond eof".to_owned()));
                }
                return Ok(Vec::new());
            }
            // Delay the partial chunk slightly so speculative past-EOF chunks fail first!
            let end = off.saturating_add(len as usize).min(self.data.len());
            if end - off < len as usize {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok(self.data[off..end].to_vec())
        }

        async fn head(&self, _key: &str) -> Result<Option<u64>, ObjectError> {
            Ok(Some(self.data.len() as u64))
        }

        async fn delete(&self, _key: &str) -> Result<bool, ObjectError> {
            Ok(false)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_get_range_ignores_speculative_errors_after_short_read_and_rejects_oversized() {
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv4Addr};

        use bus::{BusServer, PeerPolicy, RelayReceiverConfig, TrustedPeers};
        use kernel::{
            Capabilities, Config, JournalReader, JournalWriter, Kernel, MemoryFiles, MemoryJournal,
            MemoryState, Registry,
        };
        use parking_lot::RwLock;

        let server_secret = NodeSecret::generate().unwrap();
        let client_secret = Arc::new(NodeSecret::generate().unwrap());
        let server_pub = server_secret.public_key().unwrap();
        let client_pub = client_secret.public_key().unwrap();

        let journal = Arc::new(MemoryJournal::default());
        let cfg: Config = "[kernel]\nflushMs = 10\nshutdownMs = 500\n"
            .parse()
            .unwrap();
        let kernel_handle = Kernel::new(
            server_pub.node_id(),
            Registry::default(),
            cfg,
            Arc::clone(&journal) as Arc<dyn JournalWriter>,
            Arc::clone(&journal) as Arc<dyn JournalReader>,
            Arc::new(MemoryState::default()),
            Arc::new(MemoryFiles::default()),
        )
        .unwrap()
        .start();

        let trusted: TrustedPeers = Arc::new(RwLock::new(HashMap::from([(
            client_pub,
            PeerPolicy {
                public_key: client_pub,
                role: PeerRole::StoragePeer,
                capabilities: Capabilities::NONE,
            },
        )])));
        // 5 MiB payload: chunk 0 = 4 MiB, chunk 1 = 1 MiB (short!), chunks 2..3 fail past EOF.
        let payload = vec![0x7au8; (PEER_GET_CHUNK_BYTES as usize) + (1 << 20)];
        let handler = Arc::new(EdgeCaseObjectHandler {
            data: payload.clone(),
            oversized_key: "bad/oversized".to_owned(),
            fail_past_eof: true,
        });
        let (bus_handle, addr) = BusServer::new(
            kernel_handle.client(),
            trusted,
            RelayReceiverConfig::default(),
        )
        .with_object_handler(handler)
        .start(
            None,
            Some((
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                &server_secret,
            )),
        )
        .await
        .unwrap();

        let peer = PeerNodeBackend::new(PeerNodeConfig {
            name: "edge-peer".to_owned(),
            node_id: server_pub.node_id(),
            addr: addr.unwrap(),
            server_key: server_pub,
            secret: client_secret,
            timeout: Duration::from_secs(5),
        });

        let ok_key = ObjectKey::try_from("ok/short").unwrap();
        let got = peer
            .get_range(&ok_key, 0, PEER_GET_CHUNK_BYTES * 4)
            .await
            .unwrap();
        assert_eq!(got, payload);

        let bad_key = ObjectKey::try_from("bad/oversized").unwrap();
        let err = peer.get_range(&bad_key, 0, 1_024).await.unwrap_err();
        assert!(matches!(err, ObjectBackendError::Protocol(_)));

        let err_multi = peer
            .get_range(&bad_key, 0, PEER_GET_CHUNK_BYTES * 2)
            .await
            .unwrap_err();
        assert!(matches!(err_multi, ObjectBackendError::Protocol(_)));

        bus_handle.stop().await;
        kernel_handle.stop().await.unwrap();
    }
}
