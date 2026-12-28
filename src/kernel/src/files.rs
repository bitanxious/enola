use std::collections::HashMap;
use std::fmt;
use std::io::{self, Cursor as IoCursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::codec::{Codec, CodecId, Raw};
use crate::journal::{StorageError, blocking};

const HASH_BYTES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileHash([u8; HASH_BYTES]);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MediaHint {
    #[default]
    Auto,
    Photo,
    Video,
    Audio,
    Document,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub hash: FileHash,
    pub raw_size: u64,
    pub packed_size: u64,
    pub codec: CodecId,
    pub is_exact: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedFile {
    pub hash: FileHash,
    pub packed_size: u64,
    pub is_new: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedFile {
    pub bytes: Vec<u8>,
    pub meta: FileMeta,
}

pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

pub struct FileReader {
    meta: FileMeta,
    inner: Box<dyn ReadSeek>,
}

#[derive(Debug, Default)]
pub struct MemoryFiles {
    files: Mutex<HashMap<FileHash, Vec<u8>>>,
}

pub trait Files: Send + Sync + 'static {
    fn exists(&self, hash: &FileHash) -> Result<Option<FileMeta>, StorageError>;

    fn put_stream(&self, reader: &mut dyn Read, hint: MediaHint)
    -> Result<SavedFile, StorageError>;

    fn open(&self, hash: &FileHash) -> Result<Option<FileReader>, StorageError>;

    fn put_bytes(&self, bytes: &[u8], hint: MediaHint) -> Result<SavedFile, StorageError> {
        let mut cursor = IoCursor::new(bytes);
        self.put_stream(&mut cursor, hint)
    }

    fn get_bytes(&self, hash: &FileHash) -> Result<Option<LoadedFile>, StorageError> {
        let Some(mut reader) = self.open(hash)? else {
            return Ok(None);
        };
        let meta = reader.meta();
        let cap = usize::try_from(meta.raw_size).unwrap_or(0);
        let mut bytes = Vec::with_capacity(cap);
        reader
            .read_to_end(&mut bytes)
            .map_err(|source| StorageError::Failed {
                action: "read a file",
                source: Box::new(source),
            })?;
        Ok(Some(LoadedFile { bytes, meta }))
    }
}

#[async_trait]
pub(crate) trait FilesExt {
    async fn save_bytes(&self, file: Vec<u8>, hint: MediaHint) -> Result<SavedFile, StorageError>;

    async fn read_bytes(&self, hash: FileHash) -> Result<Option<LoadedFile>, StorageError>;

    async fn check_exists(&self, hash: FileHash) -> Result<Option<FileMeta>, StorageError>;

    async fn open_reader(&self, hash: FileHash) -> Result<Option<FileReader>, StorageError>;
}

impl FileHash {
    pub fn of(file: &[u8]) -> Self {
        Self(Sha256::digest(file).into())
    }

    pub const fn as_bytes(&self) -> &[u8; HASH_BYTES] {
        &self.0
    }
}

impl From<[u8; HASH_BYTES]> for FileHash {
    fn from(bytes: [u8; HASH_BYTES]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for FileHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl fmt::Debug for FileHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "FileHash({self})")
    }
}

impl FileReader {
    pub fn new(meta: FileMeta, inner: Box<dyn ReadSeek>) -> Self {
        Self { meta, inner }
    }

    pub const fn meta(&self) -> FileMeta {
        self.meta
    }
}

impl Read for FileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Seek for FileReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl Files for MemoryFiles {
    fn exists(&self, hash: &FileHash) -> Result<Option<FileMeta>, StorageError> {
        Ok(self.files.lock().get(hash).map(|bytes| FileMeta {
            hash: *hash,
            raw_size: bytes.len() as u64,
            packed_size: bytes.len() as u64,
            codec: Raw.id(),
            is_exact: true,
        }))
    }

    fn put_stream(
        &self,
        reader: &mut dyn Read,
        _hint: MediaHint,
    ) -> Result<SavedFile, StorageError> {
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|source| StorageError::Failed {
                action: "read stream",
                source: Box::new(source),
            })?;
        let hash = FileHash::of(&bytes);
        let packed_size = bytes.len() as u64;
        let before = self.files.lock().insert(hash, bytes);
        Ok(SavedFile {
            hash,
            packed_size,
            is_new: before.is_none(),
        })
    }

    fn open(&self, hash: &FileHash) -> Result<Option<FileReader>, StorageError> {
        let Some(bytes) = self.files.lock().get(hash).cloned() else {
            return Ok(None);
        };
        let meta = FileMeta {
            hash: *hash,
            raw_size: bytes.len() as u64,
            packed_size: bytes.len() as u64,
            codec: Raw.id(),
            is_exact: true,
        };
        Ok(Some(FileReader::new(meta, Box::new(IoCursor::new(bytes)))))
    }
}

#[async_trait]
impl FilesExt for Arc<dyn Files> {
    async fn save_bytes(&self, file: Vec<u8>, hint: MediaHint) -> Result<SavedFile, StorageError> {
        let files = Self::clone(self);
        blocking("save a file", move || files.put_bytes(&file, hint)).await
    }

    async fn read_bytes(&self, hash: FileHash) -> Result<Option<LoadedFile>, StorageError> {
        let files = Self::clone(self);
        blocking("read a file", move || files.get_bytes(&hash)).await
    }

    async fn check_exists(&self, hash: FileHash) -> Result<Option<FileMeta>, StorageError> {
        let files = Self::clone(self);
        blocking("check a file", move || files.exists(&hash)).await
    }

    async fn open_reader(&self, hash: FileHash) -> Result<Option<FileReader>, StorageError> {
        let files = Self::clone(self);
        blocking("open a file", move || files.open(&hash)).await
    }
}
