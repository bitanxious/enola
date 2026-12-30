use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use kernel::CodecError;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};

use crate::CHAT_1;
use crate::chat::Chat;
use crate::model::{Decoder, Encoder, build_decoder, build_encoder};
use crate::table::{Table, TableError};

const DEFAULT_CACHE_CAPACITY: usize = 32;
const MAX_DICT_FILE_BYTES: u64 = 32 << 20;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DictStoreError {
    #[error("dictionary io failed")]
    Io(#[from] io::Error),
    #[error("dictionary table invalid")]
    Table(#[from] TableError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DictId(pub [u8; 8]);

pub trait DictFetcher: Send + Sync + 'static {
    fn fetch(&self, id: DictId) -> Option<Vec<u8>>;
}

pub(crate) struct CompiledDict {
    pub(crate) id: DictId,
    raw: Arc<[u8]>,
    pub(crate) decoder: Decoder,
    encoder: OnceLock<Option<Encoder>>,
    last_used: AtomicU64,
}

struct DictCache {
    capacity: usize,
    entries: HashMap<DictId, Arc<CompiledDict>>,
}

struct SingleflightGuard<'a> {
    in_flight: &'a Mutex<HashMap<DictId, Arc<Mutex<()>>>>,
    id: DictId,
    slot: Arc<Mutex<()>>,
}

pub struct DictStore {
    dir: Option<PathBuf>,
    snapshot: ArcSwap<HashMap<DictId, Arc<CompiledDict>>>,
    tick: AtomicU64,
    cache: Mutex<DictCache>,
    in_flight: Mutex<HashMap<DictId, Arc<Mutex<()>>>>,
    fetcher: RwLock<Option<Arc<dyn DictFetcher>>>,
}

impl DictId {
    pub fn of(table_bytes: &[u8]) -> Self {
        let digest = Sha256::digest(table_bytes);
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest[..8]);
        Self(id)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    pub fn filename(self) -> String {
        format!("{self}.dict")
    }
}

impl From<[u8; 8]> for DictId {
    fn from(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }
}

impl From<DictId> for [u8; 8] {
    fn from(id: DictId) -> Self {
        id.0
    }
}

impl fmt::Display for DictId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for DictId {
    type Err = TableError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 16 || !s.is_ascii() {
            return Err(TableError::Invalid("dict id hex"));
        }
        let mut bytes = [0u8; 8];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let chunk = &s[i * 2..i * 2 + 2];
            *slot =
                u8::from_str_radix(chunk, 16).map_err(|_| TableError::Invalid("dict id hex"))?;
        }
        Ok(Self(bytes))
    }
}

impl CompiledDict {
    pub(crate) fn encoder(&self) -> Option<&Encoder> {
        self.encoder
            .get_or_init(|| {
                let table = Table::parse_any(&self.raw).ok()?;
                build_encoder(&table).ok()
            })
            .as_ref()
    }

    fn touch(&self, tick: u64) {
        self.last_used.store(tick, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn encoder_initialized(&self) -> bool {
        self.encoder.get().is_some()
    }
}

impl Drop for SingleflightGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.in_flight.lock();
        if map
            .get(&self.id)
            .is_some_and(|current| Arc::ptr_eq(current, &self.slot))
        {
            map.remove(&self.id);
        }
    }
}

impl DictCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
        }
    }

    fn insert(&mut self, dict: Arc<CompiledDict>) {
        let id = dict.id;
        if !self.entries.contains_key(&id)
            && self.entries.len() >= self.capacity
            && let Some(evict_id) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used.load(Ordering::Relaxed))
                .map(|(&key, _)| key)
        {
            self.entries.remove(&evict_id);
        }
        self.entries.insert(id, dict);
    }
}

impl Default for DictStore {
    fn default() -> Self {
        Self::in_memory(DEFAULT_CACHE_CAPACITY)
    }
}

impl DictStore {
    pub fn in_memory(capacity: usize) -> Self {
        Self {
            dir: None,
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            tick: AtomicU64::new(0),
            cache: Mutex::new(DictCache::new(capacity)),
            in_flight: Mutex::new(HashMap::new()),
            fetcher: RwLock::new(None),
        }
    }

    pub fn open(dir: impl Into<PathBuf>, capacity: usize) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: Some(dir),
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            tick: AtomicU64::new(0),
            cache: Mutex::new(DictCache::new(capacity)),
            in_flight: Mutex::new(HashMap::new()),
            fetcher: RwLock::new(None),
        })
    }

    fn next_tick(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    fn insert_and_publish(&self, dict: Arc<CompiledDict>) {
        dict.touch(self.next_tick());
        let mut cache = self.cache.lock();
        cache.insert(dict);
        self.snapshot.store(Arc::new(cache.entries.clone()));
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    pub fn set_fetcher(&self, fetcher: Arc<dyn DictFetcher>) {
        *self.fetcher.write() = Some(fetcher);
    }

    pub fn register_bytes(&self, bytes: &[u8]) -> Result<DictId, TableError> {
        let (id, compiled) = compile_dict(bytes, self.next_tick())?;
        if let Some(dir) = &self.dir {
            let _ = write_dict_atomic(dir, id, bytes);
        }
        self.insert_and_publish(Arc::new(compiled));
        Ok(id)
    }

    pub fn register_bytes_persisted(
        &self,
        bytes: &[u8],
    ) -> Result<(DictId, Option<PathBuf>), DictStoreError> {
        let (id, compiled) = compile_dict(bytes, self.next_tick())?;
        let path = if let Some(dir) = &self.dir {
            Some(write_dict_atomic(dir, id, bytes)?)
        } else {
            None
        };
        self.insert_and_publish(Arc::new(compiled));
        Ok((id, path))
    }

    pub fn get_raw(&self, id: DictId) -> Option<Vec<u8>> {
        if let Some(hit) = self.snapshot.load().get(&id) {
            return Some(hit.raw.to_vec());
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(id.filename());
            if let Ok(bytes) = read_bounded_regular_file(&path, MAX_DICT_FILE_BYTES)
                && DictId::of(&bytes) == id
            {
                return Some(bytes);
            }
        }
        None
    }

    pub fn contains(&self, id: DictId) -> bool {
        if self.snapshot.load().contains_key(&id) {
            return true;
        }
        self.dir.as_ref().is_some_and(|dir| {
            read_bounded_regular_file(&dir.join(id.filename()), MAX_DICT_FILE_BYTES)
                .is_ok_and(|bytes| DictId::of(&bytes) == id)
        })
    }

    pub fn load_chat_1(&self) -> Result<Chat, TableError> {
        if let Some(dir) = &self.dir {
            let path = dir.join("chat-1.bin");
            if let Ok(bytes) = read_bounded_regular_file(&path, MAX_DICT_FILE_BYTES) {
                return Chat::with_table(CHAT_1, "chat-1", &bytes);
            }
        }
        #[cfg(feature = "builtin-chat-1")]
        {
            Chat::first()
        }
        #[cfg(not(feature = "builtin-chat-1"))]
        {
            Err(TableError::Invalid("chat-1 dictionary not found"))
        }
    }

    pub(crate) fn resolve(&self, id: DictId) -> Result<Arc<CompiledDict>, CodecError> {
        if let Some(hit) = self.snapshot.load().get(&id) {
            hit.touch(self.next_tick());
            return Ok(Arc::clone(hit));
        }

        let slot = {
            let mut map = self.in_flight.lock();
            Arc::clone(map.entry(id).or_insert_with(|| Arc::new(Mutex::new(()))))
        };
        let _slot_lock = slot.lock();
        let _cleanup = SingleflightGuard {
            in_flight: &self.in_flight,
            id,
            slot: Arc::clone(&slot),
        };

        if let Some(hit) = self.snapshot.load().get(&id) {
            hit.touch(self.next_tick());
            return Ok(Arc::clone(hit));
        }

        if let Some(dir) = &self.dir {
            let path = dir.join(id.filename());
            if let Ok(bytes) = read_bounded_regular_file(&path, MAX_DICT_FILE_BYTES)
                && DictId::of(&bytes) == id
                && let Ok((_, compiled)) = compile_dict(&bytes, self.next_tick())
            {
                let arc = Arc::new(compiled);
                self.insert_and_publish(Arc::clone(&arc));
                return Ok(arc);
            }
        }

        let fetcher = self.fetcher.read().clone();
        if let Some(bytes) = fetcher.and_then(|f| f.fetch(id))
            && DictId::of(&bytes) == id
            && let Ok((_, compiled)) = compile_dict(&bytes, self.next_tick())
        {
            if let Some(dir) = &self.dir {
                let _ = write_dict_atomic(dir, id, &bytes);
            }
            let arc = Arc::new(compiled);
            self.insert_and_publish(Arc::clone(&arc));
            return Ok(arc);
        }

        Err(CodecError::MissingDictionary(id.0))
    }
}

fn compile_dict(bytes: &[u8], tick: u64) -> Result<(DictId, CompiledDict), TableError> {
    let table = Table::parse_any(bytes)?;
    let decoder = build_decoder(&table)?;
    let id = DictId::of(bytes);
    Ok((
        id,
        CompiledDict {
            id,
            raw: Arc::from(bytes),
            decoder,
            encoder: OnceLock::new(),
            last_used: AtomicU64::new(tick),
        },
    ))
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds maximum size",
        ));
    }
    let file = File::open(path)?;
    let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(64 << 10));
    file.take(max_bytes + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds maximum size",
        ));
    }
    Ok(out)
}

fn write_file_atomic(final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = final_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn write_dict_atomic(dir: &Path, id: DictId, bytes: &[u8]) -> io::Result<PathBuf> {
    let final_path = dir.join(id.filename());
    if let Ok(existing) = read_bounded_regular_file(&final_path, MAX_DICT_FILE_BYTES)
        && DictId::of(&existing) == id
    {
        return Ok(final_path);
    }
    write_file_atomic(&final_path, bytes)?;
    Ok(final_path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::train::{TrainConfig, train_chat_dict};

    struct SlowCountingFetcher {
        target: DictId,
        bytes: Vec<u8>,
        calls: AtomicUsize,
    }

    impl DictFetcher for SlowCountingFetcher {
        fn fetch(&self, id: DictId) -> Option<Vec<u8>> {
            if id != self.target {
                return None;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
            Some(self.bytes.clone())
        }
    }

    fn sample_dict(tag: &str) -> Vec<u8> {
        let corpus = format!("{{\"tag\":\"{tag}\",\"msg\":\"hello enola chat\"}}\n").repeat(80);
        train_chat_dict(&[corpus.as_bytes()], &TrainConfig::default()).unwrap()
    }

    #[test]
    fn lazy_encoder_init_and_lru_respects_lock_free_touches() {
        let a = sample_dict("alpha");
        let b = sample_dict("beta");
        let c = sample_dict("gamma");

        let store = DictStore::in_memory(2);
        let id_a = store.register_bytes(&a).unwrap();
        let id_b = store.register_bytes(&b).unwrap();

        let compiled_a = store.resolve(id_a).unwrap();
        assert!(!compiled_a.encoder_initialized());
        assert!(compiled_a.encoder().is_some());
        assert!(compiled_a.encoder_initialized());

        // `resolve(id_a)` bumped `id_a`'s atomic LRU timestamp above `id_b`,
        // so inserting `id_c` must evict `id_b` and retain `id_a`.
        let id_c = store.register_bytes(&c).unwrap();
        assert!(store.contains(id_a));
        assert!(store.contains(id_c));
        assert!(!store.contains(id_b));
    }

    #[test]
    fn concurrent_singleflight_resolve_fetches_once_and_cleans_up() {
        let dict_bytes = sample_dict("singleflight");
        let dict_id = DictId::of(&dict_bytes);
        let store = Arc::new(DictStore::in_memory(4));
        let fetcher = Arc::new(SlowCountingFetcher {
            target: dict_id,
            bytes: dict_bytes,
            calls: AtomicUsize::new(0),
        });
        store.set_fetcher(Arc::clone(&fetcher) as Arc<dyn DictFetcher>);

        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    store.resolve(dict_id).unwrap()
                })
            })
            .collect();

        let resolved: Vec<Arc<CompiledDict>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        for item in &resolved {
            assert!(Arc::ptr_eq(&resolved[0], item));
            assert!(!item.encoder_initialized());
        }
        assert!(store.in_flight.lock().is_empty());
    }
}
