use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use kernel::CodecError;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};

use crate::CHAT_1;
use crate::chat::Chat;
use crate::model::{Decoder, Encoder, build};
use crate::table::{Table, TableError};

const DEFAULT_CACHE_CAPACITY: usize = 32;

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
    pub(crate) encoder: Encoder,
    pub(crate) decoder: Decoder,
}

struct CacheEntry {
    dict: Arc<CompiledDict>,
    raw: Arc<[u8]>,
    last_used: u64,
}

struct DictCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<DictId, CacheEntry>,
}

pub struct DictStore {
    dir: Option<PathBuf>,
    cache: Mutex<DictCache>,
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

impl DictCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, id: DictId) -> Option<Arc<CompiledDict>> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(&id)?;
        entry.last_used = tick;
        Some(Arc::clone(&entry.dict))
    }

    fn get_raw(&self, id: DictId) -> Option<Vec<u8>> {
        self.entries.get(&id).map(|entry| entry.raw.to_vec())
    }

    fn insert(&mut self, id: DictId, dict: Arc<CompiledDict>, raw: Arc<[u8]>) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.entries.contains_key(&id)
            && self.entries.len() >= self.capacity
            && let Some(evict_id) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(&key, _)| key)
        {
            self.entries.remove(&evict_id);
        }
        self.entries.insert(
            id,
            CacheEntry {
                dict,
                raw,
                last_used: tick,
            },
        );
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
            cache: Mutex::new(DictCache::new(capacity)),
            fetcher: RwLock::new(None),
        }
    }

    pub fn open(dir: impl Into<PathBuf>, capacity: usize) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: Some(dir),
            cache: Mutex::new(DictCache::new(capacity)),
            fetcher: RwLock::new(None),
        })
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    pub fn set_fetcher(&self, fetcher: Arc<dyn DictFetcher>) {
        *self.fetcher.write() = Some(fetcher);
    }

    pub fn register_bytes(&self, bytes: &[u8]) -> Result<DictId, TableError> {
        let (id, compiled) = compile_dict(bytes)?;
        if let Some(dir) = &self.dir {
            let _ = write_dict_atomic(dir, id, bytes);
        }
        self.cache
            .lock()
            .insert(id, Arc::new(compiled), Arc::from(bytes));
        Ok(id)
    }

    pub fn register_bytes_persisted(
        &self,
        bytes: &[u8],
    ) -> Result<(DictId, Option<PathBuf>), DictStoreError> {
        let (id, compiled) = compile_dict(bytes)?;
        let path = if let Some(dir) = &self.dir {
            Some(write_dict_atomic(dir, id, bytes)?)
        } else {
            None
        };
        self.cache
            .lock()
            .insert(id, Arc::new(compiled), Arc::from(bytes));
        Ok((id, path))
    }

    pub fn get_raw(&self, id: DictId) -> Option<Vec<u8>> {
        if let Some(raw) = self.cache.lock().get_raw(id) {
            return Some(raw);
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(id.filename());
            if let Ok(bytes) = fs::read(path)
                && DictId::of(&bytes) == id
            {
                return Some(bytes);
            }
        }
        None
    }

    pub fn contains(&self, id: DictId) -> bool {
        if self.cache.lock().entries.contains_key(&id) {
            return true;
        }
        self.dir
            .as_ref()
            .is_some_and(|dir| dir.join(id.filename()).exists())
    }

    pub fn load_chat_1(&self) -> Result<Chat, TableError> {
        if let Some(dir) = &self.dir {
            let path = dir.join("chat-1.bin");
            if let Ok(bytes) = fs::read(path) {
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
        if let Some(hit) = self.cache.lock().get(id) {
            return Ok(hit);
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(id.filename());
            if let Ok(bytes) = fs::read(path)
                && DictId::of(&bytes) == id
                && let Ok((_, compiled)) = compile_dict(&bytes)
            {
                let arc = Arc::new(compiled);
                self.cache
                    .lock()
                    .insert(id, Arc::clone(&arc), Arc::from(bytes));
                return Ok(arc);
            }
        }
        let fetched = {
            let guard = self.fetcher.read();
            guard.as_ref().and_then(|fetcher| fetcher.fetch(id))
        };
        if let Some(bytes) = fetched
            && DictId::of(&bytes) == id
            && let Ok((_, compiled)) = compile_dict(&bytes)
        {
            if let Some(dir) = &self.dir {
                let _ = write_dict_atomic(dir, id, &bytes);
            }
            let arc = Arc::new(compiled);
            self.cache
                .lock()
                .insert(id, Arc::clone(&arc), Arc::from(bytes));
            return Ok(arc);
        }
        Err(CodecError::MissingDictionary(id.0))
    }
}

fn compile_dict(bytes: &[u8]) -> Result<(DictId, CompiledDict), TableError> {
    let table = Table::parse_any(bytes)?;
    let (encoder, decoder) = build(&table)?;
    let id = DictId::of(bytes);
    Ok((
        id,
        CompiledDict {
            id,
            encoder,
            decoder,
        },
    ))
}

fn write_dict_atomic(dir: &Path, id: DictId, bytes: &[u8]) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let final_path = dir.join(id.filename());
    if final_path.exists() {
        return Ok(final_path);
    }
    let tmp_path = dir.join(format!(".{id}.tmp"));
    fs::write(&tmp_path, bytes)?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}
