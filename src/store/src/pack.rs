use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, IoSlice, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kernel::{CodecError, CodecId, FileHash, FileMeta};
use sha2::{Digest, Sha256};

use crate::index::splitmix64;
use crate::manifest::PackId;
use crate::wal::sync_dir;

pub const PACK_MAGIC: &[u8; 8] = b"ENOFIL\0\x02";
pub const IDX_MAGIC: &[u8; 8] = b"ENOIDX\0\x02";
pub const CHUNK_MAGIC: &[u8; 8] = b"ENOCHK\0\x02";

pub const FLAG_CHUNKED: u16 = 1 << 0;
pub const FLAG_CLOSE_COPY: u16 = 1 << 1;
pub const FLAG_CHUNK_MEMBER: u16 = 1 << 2;

static NEXT_IDX_TMP: AtomicU64 = AtomicU64::new(1);

pub const DEFAULT_PACK_TARGET_BYTES: u64 = 1 << 30;
pub const DEFAULT_LARGE_BLOB_THRESHOLD: usize = 16 << 20;
pub const DEFAULT_CHUNK_SIZE: usize = 4 << 20;

const PACK_HEADER_BYTES: usize = 20;
const PACK_RECORD_HEADER_BYTES: usize = 60;
const PACK_FOOTER_ENTRY_BYTES: usize = 60;
const PACK_TRAILER_BYTES: usize = 32;
const PACK_RECOVER_BUF_BYTES: usize = 1 << 20;
const PACK_TAIL_READ_BYTES: usize = 64 << 10;
const IDX_HEADER_BYTES: usize = 20;
const IDX_ENTRY_BYTES: usize = 68;
const IDX_OPEN_READ_BYTES: usize = 64 << 10;
const INTERP_WINDOW_ENTRIES: usize = 240;
const MAX_BLOOM_WORDS: usize = 1 << 24;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PackError {
    #[error("pack io failed")]
    Io(#[from] io::Error),
    #[error("pack file {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: &'static str },
    #[error("pack file {path} is already sealed")]
    AlreadySealed { path: PathBuf },
    #[error("blob size {0} exceeds pack record limit")]
    TooLarge(usize),
    #[error("pack codec error: {0}")]
    Codec(#[from] CodecError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLocation {
    pub hash: FileHash,
    pub pack_id: PackId,
    pub data_offset: u64,
    pub raw_size: u64,
    pub packed_size: u32,
    pub codec: CodecId,
    pub flags: u16,
    pub crc32c: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPackSummary {
    pub pack_id: PackId,
    pub entry_count: u32,
    pub size_bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub hash: FileHash,
    pub raw_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkManifest {
    pub raw_size: u64,
    pub chunk_size: u32,
    pub chunks: Vec<ChunkRef>,
}

pub struct ActivePackWriter {
    pack_id: PackId,
    path: PathBuf,
    file: File,
    cursor: u64,
    entries: Vec<BlobLocation>,
    sync_per_blob: bool,
    hasher: Option<Sha256>,
    has_unsynced: bool,
}

#[derive(Debug, Clone)]
pub struct ShardBloom {
    words: Box<[u64]>,
    mask: usize,
}

pub struct ShardTableReader {
    gen_id: u64,
    path: PathBuf,
    file: File,
    entry_count: usize,
    entries_offset: u64,
    entries_crc: u32,
    bloom: ShardBloom,
}

impl BlobLocation {
    pub const fn is_chunked(self) -> bool {
        self.flags & FLAG_CHUNKED != 0
    }

    pub const fn is_exact(self) -> bool {
        self.flags & FLAG_CLOSE_COPY == 0
    }

    pub const fn to_file_meta(self) -> FileMeta {
        FileMeta {
            hash: self.hash,
            raw_size: self.raw_size,
            packed_size: self.packed_size as u64,
            codec: self.codec,
            is_exact: self.is_exact(),
        }
    }
}

impl ChunkManifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.chunks.len() * 36);
        out.extend_from_slice(CHUNK_MAGIC);
        out.extend_from_slice(&self.raw_size.to_be_bytes());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        let count = u32::try_from(self.chunks.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(chunk.hash.as_bytes());
            out.extend_from_slice(&chunk.raw_len.to_be_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 24 || &bytes[0..8] != CHUNK_MAGIC {
            return None;
        }
        let raw_size = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
        let chunk_size = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        if chunk_size == 0 {
            return None;
        }
        let count = u32::from_be_bytes(bytes[20..24].try_into().ok()?) as usize;
        let expected_len = 24usize.checked_add(count.checked_mul(36)?)?;
        if bytes.len() != expected_len {
            return None;
        }
        let mut chunks = Vec::with_capacity(count);
        for idx in 0..count {
            let base = 24 + idx * 36;
            let raw_hash: [u8; 32] = bytes[base..base + 32].try_into().ok()?;
            let raw_len = u32::from_be_bytes(bytes[base + 32..base + 36].try_into().ok()?);
            chunks.push(ChunkRef {
                hash: FileHash::from(raw_hash),
                raw_len,
            });
        }
        Some(Self {
            raw_size,
            chunk_size,
            chunks,
        })
    }
}

impl ActivePackWriter {
    pub fn create(
        path: impl Into<PathBuf>,
        pack_id: PackId,
        sync_per_blob: bool,
    ) -> Result<Self, PackError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        let mut header = [0u8; PACK_HEADER_BYTES];
        header[0..8].copy_from_slice(PACK_MAGIC);
        header[8..16].copy_from_slice(&pack_id.0.to_be_bytes());
        file.write_all(&header)?;
        file.sync_all()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }
        let mut hasher = Sha256::new();
        hasher.update(header);
        Ok(Self {
            pack_id,
            path,
            file,
            cursor: PACK_HEADER_BYTES as u64,
            entries: Vec::new(),
            sync_per_blob,
            hasher: Some(hasher),
            has_unsynced: false,
        })
    }

    pub fn open_recover(
        path: impl Into<PathBuf>,
        pack_id: PackId,
        sync_per_blob: bool,
    ) -> Result<Self, PackError> {
        let path = path.into();
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len < PACK_HEADER_BYTES as u64 {
            return Err(PackError::Corrupt {
                path,
                reason: "pack shorter than header",
            });
        }
        let mut reader = BufReader::with_capacity(PACK_RECOVER_BUF_BYTES, file);
        let mut header = [0u8; PACK_HEADER_BYTES];
        reader.read_exact(&mut header)?;
        if &header[0..8] != PACK_MAGIC {
            return Err(PackError::Corrupt {
                path,
                reason: "invalid pack magic",
            });
        }
        let header_id = u64::from_be_bytes(header[8..16].try_into().unwrap_or([0; 8]));
        if header_id != pack_id.0 {
            return Err(PackError::Corrupt {
                path,
                reason: "pack id mismatch",
            });
        }

        let (entries, pos, need_truncate) =
            scan_pack_records(&mut reader, &path, pack_id, file_len)?;
        let mut file = reader.into_inner();
        if need_truncate {
            file.set_len(pos)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(pos))?;
        Ok(Self {
            pack_id,
            path,
            file,
            cursor: pos,
            entries,
            sync_per_blob,
            hasher: None,
            has_unsynced: false,
        })
    }

    pub const fn pack_id(&self) -> PackId {
        self.pack_id
    }

    pub const fn size_bytes(&self) -> u64 {
        self.cursor
    }

    pub const fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[BlobLocation] {
        &self.entries
    }

    pub const fn has_unsynced(&self) -> bool {
        self.has_unsynced
    }

    pub fn sync_data_if_dirty(&mut self) -> Result<(), PackError> {
        if self.has_unsynced {
            self.file.sync_data()?;
            self.has_unsynced = false;
        }
        Ok(())
    }

    pub fn append(
        &mut self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed_bytes: &[u8],
    ) -> Result<BlobLocation, PackError> {
        self.append_with_sync(
            hash,
            raw_size,
            codec,
            flags,
            packed_bytes,
            self.sync_per_blob,
        )
    }

    pub fn append_with_sync(
        &mut self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed_bytes: &[u8],
        sync: bool,
    ) -> Result<BlobLocation, PackError> {
        let data_crc = crc32c::crc32c(packed_bytes);
        self.append_with_sync_crc(hash, raw_size, codec, flags, packed_bytes, data_crc, sync)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_with_sync_crc(
        &mut self,
        hash: FileHash,
        raw_size: u64,
        codec: CodecId,
        flags: u16,
        packed_bytes: &[u8],
        data_crc: u32,
        sync: bool,
    ) -> Result<BlobLocation, PackError> {
        let packed_size = u32::try_from(packed_bytes.len())
            .map_err(|_| PackError::TooLarge(packed_bytes.len()))?;
        let mut rec_hdr = [0u8; PACK_RECORD_HEADER_BYTES];
        rec_hdr[0..32].copy_from_slice(hash.as_bytes());
        rec_hdr[32..40].copy_from_slice(&raw_size.to_be_bytes());
        rec_hdr[40..44].copy_from_slice(&packed_size.to_be_bytes());
        rec_hdr[44..46].copy_from_slice(&codec.0.to_be_bytes());
        rec_hdr[46..48].copy_from_slice(&flags.to_be_bytes());
        rec_hdr[48..52].copy_from_slice(&data_crc.to_be_bytes());
        let hdr_crc = crc32c::crc32c(&rec_hdr[..52]);
        rec_hdr[52..56].copy_from_slice(&hdr_crc.to_be_bytes());

        let write_res = (|| -> io::Result<()> {
            write_all_vectored_pair(&mut self.file, &rec_hdr, packed_bytes)?;
            if sync {
                self.file.sync_data()?;
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = self.file.set_len(self.cursor);
            let _ = self.file.seek(SeekFrom::Start(self.cursor));
            let _ = self.file.sync_all();
            return Err(PackError::Io(err));
        }
        if let Some(hasher) = &mut self.hasher {
            hasher.update(rec_hdr);
            if !packed_bytes.is_empty() {
                hasher.update(packed_bytes);
            }
        }
        self.has_unsynced = !sync;
        let data_offset = self.cursor + PACK_RECORD_HEADER_BYTES as u64;
        self.cursor = data_offset + u64::from(packed_size);
        let loc = BlobLocation {
            hash,
            pack_id: self.pack_id,
            data_offset,
            raw_size,
            packed_size,
            codec,
            flags,
            crc32c: data_crc,
        };
        self.entries.push(loc);
        Ok(loc)
    }

    pub fn seal(mut self) -> Result<(SealedPackSummary, Vec<BlobLocation>), PackError> {
        self.entries.sort_unstable_by_key(|entry| entry.hash);
        let footer_offset = self.cursor;
        let mut footer = Vec::with_capacity(self.entries.len() * PACK_FOOTER_ENTRY_BYTES);
        for entry in &self.entries {
            footer.extend_from_slice(entry.hash.as_bytes());
            footer.extend_from_slice(&entry.data_offset.to_be_bytes());
            footer.extend_from_slice(&entry.raw_size.to_be_bytes());
            footer.extend_from_slice(&entry.packed_size.to_be_bytes());
            footer.extend_from_slice(&entry.codec.0.to_be_bytes());
            footer.extend_from_slice(&entry.flags.to_be_bytes());
            footer.extend_from_slice(&entry.crc32c.to_be_bytes());
        }
        let footer_crc = crc32c::crc32c(&footer);
        let entry_count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let mut trailer = [0u8; PACK_TRAILER_BYTES];
        trailer[0..8].copy_from_slice(&footer_offset.to_be_bytes());
        trailer[8..12].copy_from_slice(&entry_count.to_be_bytes());
        trailer[12..16].copy_from_slice(&footer_crc.to_be_bytes());
        trailer[24..32].copy_from_slice(PACK_MAGIC);

        self.file.write_all(&footer)?;
        self.file.write_all(&trailer)?;
        self.file.sync_all()?;
        self.has_unsynced = false;
        self.cursor = footer_offset + footer.len() as u64 + PACK_TRAILER_BYTES as u64;

        let sha256: [u8; 32] = if let Some(mut hasher) = self.hasher.take() {
            hasher.update(&footer);
            hasher.update(trailer);
            hasher.finalize().into()
        } else {
            self.file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::with_capacity(PACK_RECOVER_BUF_BYTES, self.file);
            let mut hasher = Sha256::new();
            let mut remaining = self.cursor;
            while remaining > 0 {
                let chunk = reader.fill_buf()?;
                if chunk.is_empty() {
                    return Err(PackError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected eof hashing pack file",
                    )));
                }
                let take =
                    usize::try_from(remaining.min(chunk.len() as u64)).unwrap_or(chunk.len());
                hasher.update(&chunk[..take]);
                reader.consume(take);
                remaining -= take as u64;
            }
            hasher.finalize().into()
        };
        let summary = SealedPackSummary {
            pack_id: self.pack_id,
            entry_count,
            size_bytes: self.cursor,
            sha256,
        };
        Ok((summary, self.entries))
    }
}

pub fn read_sealed_pack_footer(path: &Path) -> Result<(PackId, Vec<BlobLocation>), PackError> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < (PACK_HEADER_BYTES + PACK_TRAILER_BYTES) as u64 {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "sealed pack too short",
        });
    }
    let mut header = [0u8; PACK_HEADER_BYTES];
    read_exact_at(&file, 0, &mut header)?;
    if &header[0..8] != PACK_MAGIC {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad pack header magic",
        });
    }
    let pack_id = PackId(u64::from_be_bytes(
        header[8..16].try_into().unwrap_or([0; 8]),
    ));

    let avail = len - PACK_HEADER_BYTES as u64;
    let tail_len =
        usize::try_from(avail.min(PACK_TAIL_READ_BYTES as u64)).unwrap_or(PACK_TAIL_READ_BYTES);
    let tail_start = len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    read_exact_at(&file, tail_start, &mut tail)?;

    let trailer = &tail[tail_len - PACK_TRAILER_BYTES..];
    if &trailer[24..32] != PACK_MAGIC {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad pack trailer magic",
        });
    }
    let footer_offset = u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8]));
    let entry_count =
        u32::from_be_bytes([trailer[8], trailer[9], trailer[10], trailer[11]]) as usize;
    let footer_crc = u32::from_be_bytes([trailer[12], trailer[13], trailer[14], trailer[15]]);
    let footer_len = entry_count
        .checked_mul(PACK_FOOTER_ENTRY_BYTES)
        .ok_or_else(|| PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer bounds mismatch",
        })?;
    if footer_offset < PACK_HEADER_BYTES as u64
        || footer_offset.checked_add(footer_len as u64) != Some(len - PACK_TRAILER_BYTES as u64)
    {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer bounds mismatch",
        });
    }
    let footer_owned;
    let footer: &[u8] = if footer_offset >= tail_start {
        let rel = usize::try_from(footer_offset - tail_start)
            .map_err(|_| PackError::TooLarge(usize::MAX))?;
        &tail[rel..rel + footer_len]
    } else {
        let mut buf = vec![0u8; footer_len];
        read_exact_at(&file, footer_offset, &mut buf)?;
        footer_owned = buf;
        &footer_owned
    };
    if crc32c::crc32c(footer) != footer_crc {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer checksum mismatch",
        });
    }
    Ok((
        pack_id,
        decode_pack_footer_entries(footer, entry_count, pack_id),
    ))
}

pub fn read_sealed_pack_footer_bytes(
    bytes: &[u8],
    path: &Path,
) -> Result<(PackId, Vec<BlobLocation>), PackError> {
    if bytes.len() < PACK_HEADER_BYTES + PACK_TRAILER_BYTES {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "sealed pack too short",
        });
    }
    if &bytes[0..8] != PACK_MAGIC {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad pack header magic",
        });
    }
    let pack_id = PackId(u64::from_be_bytes(
        bytes[8..16].try_into().unwrap_or([0; 8]),
    ));
    let trailer = &bytes[bytes.len() - PACK_TRAILER_BYTES..];
    if &trailer[24..32] != PACK_MAGIC {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad pack trailer magic",
        });
    }
    let footer_offset = u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8]));
    let entry_count =
        u32::from_be_bytes([trailer[8], trailer[9], trailer[10], trailer[11]]) as usize;
    let footer_crc = u32::from_be_bytes([trailer[12], trailer[13], trailer[14], trailer[15]]);
    let footer_len = entry_count
        .checked_mul(PACK_FOOTER_ENTRY_BYTES)
        .ok_or_else(|| PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer bounds mismatch",
        })?;
    let expected_end = (bytes.len() - PACK_TRAILER_BYTES) as u64;
    if footer_offset < PACK_HEADER_BYTES as u64
        || footer_offset.checked_add(footer_len as u64) != Some(expected_end)
    {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer bounds mismatch",
        });
    }
    let start = usize::try_from(footer_offset).map_err(|_| PackError::TooLarge(usize::MAX))?;
    let footer = &bytes[start..start + footer_len];
    if crc32c::crc32c(footer) != footer_crc {
        return Err(PackError::Corrupt {
            path: path.to_path_buf(),
            reason: "pack footer checksum mismatch",
        });
    }
    Ok((
        pack_id,
        decode_pack_footer_entries(footer, entry_count, pack_id),
    ))
}

fn decode_pack_footer_entries(
    footer: &[u8],
    entry_count: usize,
    pack_id: PackId,
) -> Vec<BlobLocation> {
    let mut out = Vec::with_capacity(entry_count);
    for chunk in footer.chunks_exact(PACK_FOOTER_ENTRY_BYTES) {
        let raw_hash: [u8; 32] = chunk[0..32].try_into().unwrap_or([0; 32]);
        let data_offset = u64::from_be_bytes(chunk[32..40].try_into().unwrap_or([0; 8]));
        let raw_size = u64::from_be_bytes(chunk[40..48].try_into().unwrap_or([0; 8]));
        let packed_size = u32::from_be_bytes([chunk[48], chunk[49], chunk[50], chunk[51]]);
        let codec = CodecId(u16::from_be_bytes([chunk[52], chunk[53]]));
        let flags = u16::from_be_bytes([chunk[54], chunk[55]]);
        let crc32c = u32::from_be_bytes([chunk[56], chunk[57], chunk[58], chunk[59]]);
        out.push(BlobLocation {
            hash: FileHash::from(raw_hash),
            pack_id,
            data_offset,
            raw_size,
            packed_size,
            codec,
            flags,
            crc32c,
        });
    }
    out
}

impl ShardBloom {
    pub fn build(hashes: impl ExactSizeIterator<Item = FileHash>) -> Self {
        let count = hashes.len();
        let words_needed = (count.saturating_mul(10) / 64)
            .next_power_of_two()
            .clamp(16, MAX_BLOOM_WORDS);
        let mut words = vec![0u64; words_needed];
        let mask = words_needed - 1;
        for hash in hashes {
            let (word_idx, bit_mask) = bloom_probe(&hash, mask);
            words[word_idx] |= bit_mask;
        }
        Self {
            words: words.into_boxed_slice(),
            mask,
        }
    }

    pub fn from_words(words: Vec<u64>) -> Option<Self> {
        if words.is_empty() || !words.len().is_power_of_two() {
            return None;
        }
        let mask = words.len() - 1;
        Some(Self {
            words: words.into_boxed_slice(),
            mask,
        })
    }

    #[inline]
    pub fn might_contain(&self, hash: &FileHash) -> bool {
        let (word_idx, bit_mask) = bloom_probe(hash, self.mask);
        (self.words[word_idx] & bit_mask) == bit_mask
    }

    pub fn word_count(&self) -> usize {
        self.words.len()
    }
}

impl ShardTableReader {
    pub fn open(path: impl Into<PathBuf>, gen_id: u64) -> Result<Self, PackError> {
        let path = path.into();
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        if len < IDX_HEADER_BYTES as u64 {
            return Err(PackError::Corrupt {
                path,
                reason: "shard index shorter than header",
            });
        }
        let initial =
            usize::try_from(len.min(IDX_OPEN_READ_BYTES as u64)).unwrap_or(IDX_OPEN_READ_BYTES);
        let mut buf = vec![0u8; initial];
        read_exact_at(&file, 0, &mut buf)?;
        if &buf[0..8] != IDX_MAGIC {
            return Err(PackError::Corrupt {
                path,
                reason: "bad shard index magic",
            });
        }
        let entry_count = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let bloom_words = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        let entries_crc = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if bloom_words == 0 || bloom_words > MAX_BLOOM_WORDS || !bloom_words.is_power_of_two() {
            return Err(PackError::Corrupt {
                path,
                reason: "invalid shard bloom word count",
            });
        }
        let bloom_bytes_len = bloom_words
            .checked_mul(8)
            .ok_or_else(|| PackError::Corrupt {
                path: path.clone(),
                reason: "shard index size mismatch",
            })?;
        let bloom_end = IDX_HEADER_BYTES
            .checked_add(bloom_bytes_len)
            .ok_or_else(|| PackError::Corrupt {
                path: path.clone(),
                reason: "shard index size mismatch",
            })?;
        let entries_offset = bloom_end as u64;
        let entries_bytes = (entry_count as u64)
            .checked_mul(IDX_ENTRY_BYTES as u64)
            .ok_or_else(|| PackError::Corrupt {
                path: path.clone(),
                reason: "shard index size mismatch",
            })?;
        if entries_offset.checked_add(entries_bytes) != Some(len) {
            return Err(PackError::Corrupt {
                path,
                reason: "shard index size mismatch",
            });
        }
        if bloom_end > initial {
            buf.resize(bloom_end, 0);
            read_exact_at(&file, initial as u64, &mut buf[initial..bloom_end])?;
        }
        let mut words = Vec::with_capacity(bloom_words);
        for chunk in buf[IDX_HEADER_BYTES..bloom_end].chunks_exact(8) {
            words.push(u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])));
        }
        let bloom = ShardBloom::from_words(words).ok_or_else(|| PackError::Corrupt {
            path: path.clone(),
            reason: "invalid shard bloom word count",
        })?;
        Ok(Self {
            gen_id,
            path,
            file,
            entry_count,
            entries_offset,
            entries_crc,
            bloom,
        })
    }

    pub const fn gen_id(&self) -> u64 {
        self.gen_id
    }

    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn lookup(&self, target: &FileHash) -> Result<Option<BlobLocation>, PackError> {
        if self.entry_count == 0 || !self.bloom.might_contain(target) {
            return Ok(None);
        }
        let target_bytes = target.as_bytes();
        let target_slice = target_bytes.as_slice();
        let target_key = hash_suffix(target_bytes);

        let mut lo = 0usize;
        let mut hi = self.entry_count;
        let mut lo_key = 0u64;
        let mut hi_key = u64::MAX;
        let mut iters = 0u8;
        let mut win_buf = [0u8; INTERP_WINDOW_ENTRIES * IDX_ENTRY_BYTES];

        while hi - lo > INTERP_WINDOW_ENTRIES {
            let span = hi - lo;
            let est = if iters < 5 && hi_key > lo_key {
                let clamped = target_key.clamp(lo_key, hi_key);
                let num = u128::from(clamped - lo_key) * (span as u128);
                let den = u128::from(hi_key - lo_key) + 1;
                let offset = usize::try_from(num / den).unwrap_or(span - 1).min(span - 1);
                lo + offset
            } else {
                lo + span / 2
            };
            iters = iters.saturating_add(1);

            let half = INTERP_WINDOW_ENTRIES / 2;
            let win_start = est
                .saturating_sub(half)
                .max(lo)
                .min(hi - INTERP_WINDOW_ENTRIES);
            let win_end = win_start + INTERP_WINDOW_ENTRIES;
            let win_slice = &mut win_buf[..INTERP_WINDOW_ENTRIES * IDX_ENTRY_BYTES];
            read_exact_at(
                &self.file,
                self.entries_offset + (win_start * IDX_ENTRY_BYTES) as u64,
                win_slice,
            )?;

            let first_key = &win_slice[0..32];
            let last_off = (INTERP_WINDOW_ENTRIES - 1) * IDX_ENTRY_BYTES;
            let last_key = &win_slice[last_off..last_off + 32];
            if target_slice < first_key {
                hi = win_start;
                hi_key = hash_suffix(first_key);
            } else if target_slice > last_key {
                lo = win_end;
                lo_key = hash_suffix(last_key);
            } else {
                return Ok(binary_search_idx_slice(win_slice, target_bytes));
            }
        }

        if lo >= hi {
            return Ok(None);
        }
        let rem = hi - lo;
        let win_slice = &mut win_buf[..rem * IDX_ENTRY_BYTES];
        read_exact_at(
            &self.file,
            self.entries_offset + (lo * IDX_ENTRY_BYTES) as u64,
            win_slice,
        )?;
        Ok(binary_search_idx_slice(win_slice, target_bytes))
    }

    pub fn read_all_entries(&self) -> Result<Vec<BlobLocation>, PackError> {
        let mut raw = vec![0u8; self.entry_count * IDX_ENTRY_BYTES];
        if !raw.is_empty() {
            read_exact_at(&self.file, self.entries_offset, &mut raw)?;
        }
        if crc32c::crc32c(&raw) != self.entries_crc {
            return Err(PackError::Corrupt {
                path: self.path.clone(),
                reason: "shard index entries checksum mismatch",
            });
        }
        let mut out = Vec::with_capacity(self.entry_count);
        for chunk in raw.chunks_exact(IDX_ENTRY_BYTES) {
            out.push(decode_idx_entry(chunk));
        }
        Ok(out)
    }

    pub fn verify_crc(&self) -> Result<(), PackError> {
        let mut raw = vec![0u8; self.entry_count * IDX_ENTRY_BYTES];
        if !raw.is_empty() {
            read_exact_at(&self.file, self.entries_offset, &mut raw)?;
        }
        if crc32c::crc32c(&raw) != self.entries_crc {
            return Err(PackError::Corrupt {
                path: self.path.clone(),
                reason: "shard index entries checksum mismatch",
            });
        }
        Ok(())
    }
}

pub fn write_shard_table(path: &Path, entries: &mut Vec<BlobLocation>) -> Result<(), PackError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    entries.sort_unstable_by(|a, b| a.hash.cmp(&b.hash).then_with(|| b.pack_id.cmp(&a.pack_id)));
    entries.dedup_by(|later, kept| later.hash == kept.hash);

    let bloom = ShardBloom::build(entries.iter().map(|e| e.hash));
    let mut entries_raw = Vec::with_capacity(entries.len() * IDX_ENTRY_BYTES);
    for entry in entries.iter() {
        encode_idx_entry(entry, &mut entries_raw);
    }
    let entries_crc = crc32c::crc32c(&entries_raw);

    let pid = std::process::id();
    let seq = NEXT_IDX_TMP.fetch_add(1, Ordering::Relaxed);
    let stem = path.file_name().and_then(|s| s.to_str()).unwrap_or("shard");
    let tmp_path = path.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
    let write_res = (|| -> io::Result<()> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        let mut writer = BufWriter::new(file);
        let mut header = [0u8; IDX_HEADER_BYTES];
        header[0..8].copy_from_slice(IDX_MAGIC);
        let count_u32 = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let words_u32 = u32::try_from(bloom.word_count()).unwrap_or(u32::MAX);
        header[8..12].copy_from_slice(&count_u32.to_be_bytes());
        header[12..16].copy_from_slice(&words_u32.to_be_bytes());
        header[16..20].copy_from_slice(&entries_crc.to_be_bytes());
        writer.write_all(&header)?;
        for &word in &bloom.words {
            writer.write_all(&word.to_le_bytes())?;
        }
        writer.write_all(&entries_raw)?;
        writer.flush()?;
        let inner = writer.into_inner().map_err(io::Error::from)?;
        inner.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PackError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PackError::Io(err));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    Ok(())
}

#[inline]
fn bloom_probe(hash: &FileHash, mask: usize) -> (usize, u64) {
    let b = hash.as_bytes();
    let h1 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let h2 = splitmix64(u64::from_le_bytes([
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    ]));
    let word_idx = usize::try_from(h1 & (mask as u64)).unwrap_or(0);
    let bits = (1u64 << (h2 & 63))
        | (1u64 << ((h2 >> 6) & 63))
        | (1u64 << ((h2 >> 12) & 63))
        | (1u64 << ((h2 >> 18) & 63))
        | (1u64 << ((h2 >> 24) & 63));
    (word_idx, bits)
}

fn write_all_vectored_pair(file: &mut File, head: &[u8], tail: &[u8]) -> io::Result<()> {
    if tail.is_empty() {
        return file.write_all(head);
    }
    let mut head_off = 0usize;
    let mut tail_off = 0usize;
    while head_off < head.len() {
        let slices = [IoSlice::new(&head[head_off..]), IoSlice::new(tail)];
        match file.write_vectored(&slices) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write pack record",
                ));
            }
            Ok(n) => {
                let head_rem = head.len() - head_off;
                if n < head_rem {
                    head_off += n;
                } else {
                    head_off = head.len();
                    tail_off = n - head_rem;
                }
            }
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    if tail_off < tail.len() {
        file.write_all(&tail[tail_off..])?;
    }
    Ok(())
}

#[inline]
fn hash_suffix(hash_bytes: &[u8]) -> u64 {
    u64::from_be_bytes([
        hash_bytes[1],
        hash_bytes[2],
        hash_bytes[3],
        hash_bytes[4],
        hash_bytes[5],
        hash_bytes[6],
        hash_bytes[7],
        hash_bytes[8],
    ])
}

fn encode_idx_entry(entry: &BlobLocation, out: &mut Vec<u8>) {
    out.extend_from_slice(entry.hash.as_bytes());
    out.extend_from_slice(&entry.pack_id.0.to_be_bytes());
    out.extend_from_slice(&entry.data_offset.to_be_bytes());
    out.extend_from_slice(&entry.raw_size.to_be_bytes());
    out.extend_from_slice(&entry.packed_size.to_be_bytes());
    out.extend_from_slice(&entry.codec.0.to_be_bytes());
    out.extend_from_slice(&entry.flags.to_be_bytes());
    out.extend_from_slice(&entry.crc32c.to_be_bytes());
}

fn decode_idx_entry(slice: &[u8]) -> BlobLocation {
    let raw_hash: [u8; 32] = slice[0..32].try_into().unwrap_or([0; 32]);
    let pack_id = PackId(u64::from_be_bytes(
        slice[32..40].try_into().unwrap_or([0; 8]),
    ));
    let data_offset = u64::from_be_bytes(slice[40..48].try_into().unwrap_or([0; 8]));
    let raw_size = u64::from_be_bytes(slice[48..56].try_into().unwrap_or([0; 8]));
    let packed_size = u32::from_be_bytes([slice[56], slice[57], slice[58], slice[59]]);
    let codec = CodecId(u16::from_be_bytes([slice[60], slice[61]]));
    let flags = u16::from_be_bytes([slice[62], slice[63]]);
    let crc32c = u32::from_be_bytes([slice[64], slice[65], slice[66], slice[67]]);
    BlobLocation {
        hash: FileHash::from(raw_hash),
        pack_id,
        data_offset,
        raw_size,
        packed_size,
        codec,
        flags,
        crc32c,
    }
}

fn binary_search_idx_slice(slice: &[u8], target: &[u8; 32]) -> Option<BlobLocation> {
    let count = slice.len() / IDX_ENTRY_BYTES;
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * IDX_ENTRY_BYTES;
        match slice[off..off + 32].cmp(target) {
            std::cmp::Ordering::Equal => {
                return Some(decode_idx_entry(&slice[off..off + IDX_ENTRY_BYTES]));
            }
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

fn scan_pack_records(
    reader: &mut BufReader<File>,
    path: &Path,
    pack_id: PackId,
    file_len: u64,
) -> Result<(Vec<BlobLocation>, u64, bool), PackError> {
    let mut entries = Vec::new();
    let mut pos = PACK_HEADER_BYTES as u64;
    let mut rec_hdr = [0u8; PACK_RECORD_HEADER_BYTES];
    let mut body = Vec::new();
    let mut need_truncate = false;
    while pos < file_len {
        let rem = file_len - pos;
        if rem < PACK_RECORD_HEADER_BYTES as u64 {
            need_truncate = true;
            break;
        }
        reader.read_exact(&mut rec_hdr)?;
        let expected_hdr_crc =
            u32::from_be_bytes([rec_hdr[52], rec_hdr[53], rec_hdr[54], rec_hdr[55]]);
        if crc32c::crc32c(&rec_hdr[..52]) != expected_hdr_crc {
            if is_sealed_footer_at(reader.get_ref(), file_len, pos)? {
                return Err(PackError::AlreadySealed {
                    path: path.to_path_buf(),
                });
            }
            if rec_hdr.iter().all(|&b| b == 0) {
                need_truncate = true;
                break;
            }
            return Err(PackError::Corrupt {
                path: path.to_path_buf(),
                reason: "record header checksum mismatch",
            });
        }
        let loc = decode_record_header(&rec_hdr, pack_id, pos);
        let Some(next_pos) = loc.data_offset.checked_add(u64::from(loc.packed_size)) else {
            need_truncate = true;
            break;
        };
        if next_pos > file_len {
            need_truncate = true;
            break;
        }
        body.resize(loc.packed_size as usize, 0);
        if loc.packed_size > 0 {
            reader.read_exact(&mut body)?;
        }
        if crc32c::crc32c(&body) != loc.crc32c {
            return Err(PackError::Corrupt {
                path: path.to_path_buf(),
                reason: "record body checksum mismatch",
            });
        }
        entries.push(loc);
        pos = next_pos;
    }
    Ok((entries, pos, need_truncate))
}

fn decode_record_header(
    rec_hdr: &[u8; PACK_RECORD_HEADER_BYTES],
    pack_id: PackId,
    pos: u64,
) -> BlobLocation {
    let raw_hash: [u8; 32] = rec_hdr[0..32].try_into().unwrap_or([0; 32]);
    let raw_size = u64::from_be_bytes(rec_hdr[32..40].try_into().unwrap_or([0; 8]));
    let packed_size = u32::from_be_bytes([rec_hdr[40], rec_hdr[41], rec_hdr[42], rec_hdr[43]]);
    let codec = CodecId(u16::from_be_bytes([rec_hdr[44], rec_hdr[45]]));
    let flags = u16::from_be_bytes([rec_hdr[46], rec_hdr[47]]);
    let crc32c = u32::from_be_bytes([rec_hdr[48], rec_hdr[49], rec_hdr[50], rec_hdr[51]]);
    BlobLocation {
        hash: FileHash::from(raw_hash),
        pack_id,
        data_offset: pos + PACK_RECORD_HEADER_BYTES as u64,
        raw_size,
        packed_size,
        codec,
        flags,
        crc32c,
    }
}

fn is_sealed_footer_at(file: &File, file_len: u64, pos: u64) -> Result<bool, io::Error> {
    if file_len < PACK_TRAILER_BYTES as u64 {
        return Ok(false);
    }
    let mut trailer = [0u8; PACK_TRAILER_BYTES];
    read_exact_at(file, file_len - PACK_TRAILER_BYTES as u64, &mut trailer)?;
    if &trailer[24..32] != PACK_MAGIC {
        return Ok(false);
    }
    let footer_offset = u64::from_be_bytes(trailer[0..8].try_into().unwrap_or([0; 8]));
    Ok(footer_offset == pos)
}

#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut pos = offset;
    while !buf.is_empty() {
        let n = file.read_at(buf, pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected eof in pack or index file",
            ));
        }
        pos += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::hash_file_path_streaming;

    #[test]
    fn pack_seal_footer_and_recovery_work_and_detect_bit_rot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p0000000000000001.pack");
        let mut writer = ActivePackWriter::create(&path, PackId(1), false).unwrap();
        let b1 = b"first blob payload";
        let b2 = b"second blob payload with more bytes";
        let loc1 = writer
            .append(FileHash::of(b1), b1.len() as u64, CodecId(0), 0, b1)
            .unwrap();
        let loc2 = writer
            .append(FileHash::of(b2), b2.len() as u64, CodecId(0), 0, b2)
            .unwrap();
        drop(writer);

        let mut raw = fs::read(&path).unwrap();
        raw.extend_from_slice(&[0xaa; 19]);
        fs::write(&path, &raw).unwrap();

        let reopened = ActivePackWriter::open_recover(&path, PackId(1), false).unwrap();
        assert_eq!(reopened.entry_count(), 2);
        let (summary, entries) = reopened.seal().unwrap();
        assert_eq!(summary.entry_count, 2);
        assert_eq!(entries.len(), 2);

        let (read_id, footer) = read_sealed_pack_footer(&path).unwrap();
        assert_eq!(read_id, PackId(1));
        assert!(footer.contains(&loc1));
        assert!(footer.contains(&loc2));
    }

    #[test]
    fn shard_index_bloom_and_interpolation_search_find_all_entries() {
        let dir = tempfile::tempdir().unwrap();
        let idx_path = dir.path().join("t00000001.idx");
        let mut entries = Vec::new();
        for i in 0..2_000u64 {
            let mut hash_bytes = *FileHash::of(&i.to_be_bytes()).as_bytes();
            hash_bytes[0] = 0x2a;
            entries.push(BlobLocation {
                hash: FileHash::from(hash_bytes),
                pack_id: PackId(1 + (i % 5)),
                data_offset: i * 128,
                raw_size: 100,
                packed_size: 80,
                codec: CodecId(1),
                flags: 0,
                crc32c: u32::try_from(i).unwrap(),
            });
        }
        write_shard_table(&idx_path, &mut entries).unwrap();
        let reader = ShardTableReader::open(&idx_path, 1).unwrap();
        assert_eq!(reader.entry_count(), entries.len());
        for entry in &entries {
            assert_eq!(reader.lookup(&entry.hash).unwrap(), Some(*entry));
        }
        let mut absent = *FileHash::of(b"not-present").as_bytes();
        absent[0] = 0x2a;
        assert_eq!(reader.lookup(&FileHash::from(absent)).unwrap(), None);
    }

    #[test]
    fn chunk_manifest_round_trips() {
        let manifest = ChunkManifest {
            raw_size: 10_000_000,
            chunk_size: 4 << 20,
            chunks: vec![
                ChunkRef {
                    hash: FileHash::of(b"c0"),
                    raw_len: 4 << 20,
                },
                ChunkRef {
                    hash: FileHash::of(b"c1"),
                    raw_len: 4 << 20,
                },
                ChunkRef {
                    hash: FileHash::of(b"c2"),
                    raw_len: 1_611_392,
                },
            ],
        };
        let encoded = manifest.encode();
        assert_eq!(ChunkManifest::decode(&encoded), Some(manifest));
    }

    #[test]
    fn incremental_pack_sha256_matches_streaming_hash_across_fresh_rollback_and_recovery() {
        let dir = tempfile::tempdir().unwrap();

        let fresh_path = dir.path().join("p000000000000000a.pack");
        let mut fresh = ActivePackWriter::create(&fresh_path, PackId(10), true).unwrap();
        assert!(!fresh.has_unsynced());
        fresh
            .append_with_sync(FileHash::of(b""), 0, CodecId(0), 0, b"", false)
            .unwrap();
        assert!(fresh.has_unsynced());
        fresh.sync_data_if_dirty().unwrap();
        assert!(!fresh.has_unsynced());
        let big = vec![0x5au8; 131_072];
        fresh
            .append_with_sync(
                FileHash::of(&big),
                big.len() as u64,
                CodecId(0),
                FLAG_CHUNK_MEMBER,
                &big,
                false,
            )
            .unwrap();
        assert!(fresh.has_unsynced());
        fresh
            .append_with_sync(FileHash::of(b"tail"), 4, CodecId(0), 0, b"tail", true)
            .unwrap();
        assert!(!fresh.has_unsynced());
        let (summary_fresh, _) = fresh.seal().unwrap();
        let (disk_len, disk_sha) = hash_file_path_streaming(&fresh_path).unwrap();
        assert_eq!(summary_fresh.size_bytes, disk_len);
        assert_eq!(summary_fresh.sha256, disk_sha);

        let rollback_path = dir.path().join("p000000000000000b.pack");
        let mut rb = ActivePackWriter::create(&rollback_path, PackId(11), false).unwrap();
        rb.append(FileHash::of(b"before"), 6, CodecId(0), 0, b"before")
            .unwrap();
        let saved_rw = rb.file.try_clone().unwrap();
        rb.file = File::open(&rollback_path).unwrap();
        assert!(
            rb.append(FileHash::of(b"must-fail"), 9, CodecId(0), 0, b"must-fail")
                .is_err()
        );
        rb.file = saved_rw;
        rb.file.seek(SeekFrom::Start(rb.cursor)).unwrap();
        rb.append(FileHash::of(b"after"), 5, CodecId(0), 0, b"after")
            .unwrap();
        let (summary_rb, entries_rb) = rb.seal().unwrap();
        assert_eq!(entries_rb.len(), 2);
        let (rb_len, rb_sha) = hash_file_path_streaming(&rollback_path).unwrap();
        assert_eq!(summary_rb.size_bytes, rb_len);
        assert_eq!(summary_rb.sha256, rb_sha);

        let recover_path = dir.path().join("p000000000000000c.pack");
        let mut rec = ActivePackWriter::create(&recover_path, PackId(12), false).unwrap();
        rec.append(FileHash::of(b"r1"), 2, CodecId(0), 0, b"r1")
            .unwrap();
        rec.append(FileHash::of(b""), 0, CodecId(0), 0, b"")
            .unwrap();
        rec.append(FileHash::of(b"r3-more"), 7, CodecId(0), 0, b"r3-more")
            .unwrap();
        drop(rec);
        let mut raw = fs::read(&recover_path).unwrap();
        raw.extend_from_slice(&[0u8; 60]);
        fs::write(&recover_path, &raw).unwrap();
        let mut recovered =
            ActivePackWriter::open_recover(&recover_path, PackId(12), true).unwrap();
        assert_eq!(recovered.entry_count(), 3);
        recovered
            .append(
                FileHash::of(b"r4-post-crash"),
                13,
                CodecId(0),
                0,
                b"r4-post-crash",
            )
            .unwrap();
        let (summary_rec, entries_rec) = recovered.seal().unwrap();
        assert_eq!(entries_rec.len(), 4);
        let (rec_len, rec_sha) = hash_file_path_streaming(&recover_path).unwrap();
        assert_eq!(summary_rec.size_bytes, rec_len);
        assert_eq!(summary_rec.sha256, rec_sha);
    }

    #[test]
    fn deferred_sha_recovery_and_large_footer_tail_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p0000000000000099.pack");
        let mut writer = ActivePackWriter::create(&path, PackId(99), false).unwrap();
        let mut expected = Vec::with_capacity(1_350);
        // 1,300 entries => footer is 78,000 bytes > 64 KiB, exercising fallback read.
        for i in 0..1_300u32 {
            let payload = format!("blob-{i:04}");
            let bytes = payload.as_bytes();
            let loc = writer
                .append(
                    FileHash::of(bytes),
                    bytes.len() as u64,
                    CodecId(0),
                    0,
                    bytes,
                )
                .unwrap();
            expected.push(loc);
        }
        drop(writer);

        // Append torn trailing partial record header to force truncation on recover.
        let mut raw = fs::read(&path).unwrap();
        raw.extend_from_slice(&[0xfe; 23]);
        fs::write(&path, &raw).unwrap();

        let mut recovered = ActivePackWriter::open_recover(&path, PackId(99), false).unwrap();
        assert!(recovered.hasher.is_none());
        assert_eq!(recovered.entry_count(), 1_300);

        for i in 1_300..1_350u32 {
            let payload = format!("post-recover-{i:04}");
            let bytes = payload.as_bytes();
            let loc = recovered
                .append(
                    FileHash::of(bytes),
                    bytes.len() as u64,
                    CodecId(0),
                    0,
                    bytes,
                )
                .unwrap();
            expected.push(loc);
        }
        let (summary, sealed_entries) = recovered.seal().unwrap();
        assert_eq!(summary.entry_count, 1_350);
        assert_eq!(sealed_entries.len(), 1_350);

        let (disk_len, disk_sha) = hash_file_path_streaming(&path).unwrap();
        assert_eq!(summary.size_bytes, disk_len);
        assert_eq!(summary.sha256, disk_sha);

        let (read_id, footer_entries) = read_sealed_pack_footer(&path).unwrap();
        assert_eq!(read_id, PackId(99));
        assert_eq!(footer_entries, sealed_entries);
        expected.sort_unstable_by_key(|e| e.hash);
        assert_eq!(footer_entries, expected);

        // Also verify empty sealed pack hits single-read fast path cleanly.
        let empty_path = dir.path().join("p000000000000009a.pack");
        let empty_writer = ActivePackWriter::create(&empty_path, PackId(100), false).unwrap();
        drop(empty_writer);
        let empty_rec = ActivePackWriter::open_recover(&empty_path, PackId(100), false).unwrap();
        let (empty_summary, empty_entries) = empty_rec.seal().unwrap();
        assert!(empty_entries.is_empty());
        let (empty_len, empty_sha) = hash_file_path_streaming(&empty_path).unwrap();
        assert_eq!(empty_summary.size_bytes, empty_len);
        assert_eq!(empty_summary.sha256, empty_sha);
        let (empty_id, empty_footer) = read_sealed_pack_footer(&empty_path).unwrap();
        assert_eq!(empty_id, PackId(100));
        assert!(empty_footer.is_empty());
    }

    #[test]
    fn shard_table_guarded_interpolation_handles_large_and_heavily_skewed_keys() {
        let dir = tempfile::tempdir().unwrap();
        let idx_path = dir.path().join("t00000002.idx");

        // Build 6,000 heavily skewed keys clustered near 0x00 and 0xff suffixes so interpolation
        // misses initially and triggers guarded fallback + narrowing.
        let mut entries = Vec::with_capacity(6_000);
        for i in 0..6_000u64 {
            let mut raw = [0u8; 32];
            raw[0] = 0x7f;
            let suffix = if i < 5_800 {
                // Tightly clustered at the low end.
                i * 3
            } else {
                // Clustered at the very high end.
                u64::MAX - (6_000 - i) * 7
            };
            raw[1..9].copy_from_slice(&suffix.to_be_bytes());
            raw[9..17].copy_from_slice(&i.to_be_bytes());
            entries.push(BlobLocation {
                hash: FileHash::from(raw),
                pack_id: PackId(10 + (i % 7)),
                data_offset: i * 64,
                raw_size: 64,
                packed_size: 64,
                codec: CodecId(0),
                flags: 0,
                crc32c: u32::try_from(i).unwrap(),
            });
        }
        write_shard_table(&idx_path, &mut entries).unwrap();
        let reader = ShardTableReader::open(&idx_path, 2).unwrap();
        assert_eq!(reader.entry_count(), 6_000);

        for idx in [0usize, 1, 239, 240, 241, 2_900, 5_799, 5_800, 5_998, 5_999] {
            let e = entries[idx];
            assert_eq!(reader.lookup(&e.hash).unwrap(), Some(e));
        }
        // Exhaustively verify every 17th entry plus absent keys in both gaps and extremes.
        for e in entries.iter().step_by(17) {
            assert_eq!(reader.lookup(&e.hash).unwrap(), Some(*e));
        }
        for absent_suffix in [0u64, 1, 2, 100_000, u64::MAX / 2, u64::MAX] {
            let mut raw = [0u8; 32];
            raw[0] = 0x7f;
            raw[1..9].copy_from_slice(&absent_suffix.to_be_bytes());
            raw[31] = 0xff;
            assert_eq!(reader.lookup(&FileHash::from(raw)).unwrap(), None);
        }

        // Also test > 64 KiB bloom tail read path (8,192 words = 65,536 B bloom + 20 B header > 64 KiB).
        let big_idx = dir.path().join("t00000003.idx");
        let mut big_entries = Vec::with_capacity(55_000);
        for i in 0..55_000u64 {
            let mut raw = *FileHash::of(&i.to_le_bytes()).as_bytes();
            raw[0] = 0x11;
            big_entries.push(BlobLocation {
                hash: FileHash::from(raw),
                pack_id: PackId(3),
                data_offset: i * 32,
                raw_size: 32,
                packed_size: 32,
                codec: CodecId(0),
                flags: 0,
                crc32c: u32::try_from(i).unwrap(),
            });
        }
        write_shard_table(&big_idx, &mut big_entries).unwrap();
        let big_reader = ShardTableReader::open(&big_idx, 3).unwrap();
        assert!(big_reader.bloom.word_count() * 8 + IDX_HEADER_BYTES > IDX_OPEN_READ_BYTES);
        for idx in [0usize, 100, 12_345, 54_999] {
            let e = big_entries[idx];
            assert_eq!(big_reader.lookup(&e.hash).unwrap(), Some(e));
        }

        // Reject bloom_words exceeding MAX_BLOOM_WORDS sanity cap.
        let bad_idx = dir.path().join("t00000004.idx");
        let mut bad_hdr = [0u8; IDX_HEADER_BYTES];
        bad_hdr[0..8].copy_from_slice(IDX_MAGIC);
        let over_cap = u32::try_from(MAX_BLOOM_WORDS).unwrap() << 1;
        bad_hdr[12..16].copy_from_slice(&over_cap.to_be_bytes());
        fs::write(&bad_idx, bad_hdr).unwrap();
        assert!(matches!(
            ShardTableReader::open(&bad_idx, 4),
            Err(PackError::Corrupt { .. })
        ));
    }
}
