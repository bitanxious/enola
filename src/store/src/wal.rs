use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IoSlice, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    DedupKey, Event, InstanceName, Key, Kind, MAX_PAYLOAD_BYTES, NodeId, Origin, Payload, Sequence,
    StoredEvent, Stream, Timestamp,
};

pub const WAL_MAGIC: &[u8; 8] = b"ENOLOG\0\x02";

const FRAME_HEADER_BYTES: usize = 8;
pub(crate) const FRAME_BATCH_META_BYTES: usize = 12;
const FRAME_PREFIX_BYTES: usize = FRAME_HEADER_BYTES + FRAME_BATCH_META_BYTES;
pub(crate) const MAX_FRAME_BYTES: usize = 64 << 20;
const WRITE_VECTORED_BATCH: usize = 64;
const SLAB_PAYLOAD_MAX: usize = 4_096;
const FLAG_ORIGIN: u8 = 1 << 0;
const FLAG_PARENT: u8 = 1 << 1;
const FLAG_DEDUP_KEY: u8 = 1 << 2;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WalError {
    #[error("wal io failed")]
    Io(#[from] io::Error),
    #[error("wal file {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: &'static str },
    #[error("wal frame of {0} bytes exceeds limit")]
    FrameTooLarge(usize),
}

#[derive(Debug, Clone)]
pub struct WalEntry {
    pub wal_id: u64,
    pub path: PathBuf,
    pub events: Vec<StoredEvent>,
}

#[derive(Debug, Clone)]
pub(crate) struct PreEncodedChunk {
    pub bytes: Vec<u8>,
    pub crc32c: u32,
    pub event_count: u32,
}

pub(crate) struct StandbyWal {
    expected_wal_id: u64,
    tmp_path: Option<PathBuf>,
    file: Option<File>,
}

pub struct ActiveWal {
    dir: PathBuf,
    wal_id: u64,
    path: PathBuf,
    file: File,
    size: u64,
}

impl StandbyWal {
    pub(crate) fn prepare(dir: &Path, expected_wal_id: u64) -> Result<Self, WalError> {
        let tmp_path = standby_wal_path(dir, expected_wal_id);
        let mut guard = Self {
            expected_wal_id,
            tmp_path: Some(tmp_path.clone()),
            file: None,
        };
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(WAL_MAGIC)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(WAL_MAGIC.len() as u64))?;
        guard.file = Some(file);
        Ok(guard)
    }

    pub(crate) const fn expected_wal_id(&self) -> u64 {
        self.expected_wal_id
    }
}

impl Drop for StandbyWal {
    fn drop(&mut self) {
        let _ = self.file.take();
        if let Some(tmp_path) = self.tmp_path.take() {
            let _ = fs::remove_file(tmp_path);
        }
    }
}

impl ActiveWal {
    pub fn open_all(dir: &Path, min_wal_id: u64) -> Result<(Vec<WalEntry>, Self), WalError> {
        Self::open_unsealed(dir, min_wal_id, &HashSet::new())
    }

    pub fn open_unsealed(
        dir: &Path,
        min_wal_id: u64,
        skip_wal_ids: &HashSet<u64>,
    ) -> Result<(Vec<WalEntry>, Self), WalError> {
        fs::create_dir_all(dir)?;
        let mut files = list_wal_files(dir)?;
        files.sort_by_key(|(id, _)| *id);

        let mut recovered = Vec::with_capacity(files.len());
        let total = files.len();
        let mut reusable_last: Option<(u64, PathBuf, File, u64)> = None;
        for (idx, (wal_id, path)) in files.iter().enumerate() {
            let is_last = idx + 1 == total;
            if skip_wal_ids.contains(wal_id) {
                recovered.push(WalEntry {
                    wal_id: *wal_id,
                    path: path.clone(),
                    events: Vec::new(),
                });
                continue;
            }
            let (events, file, offset) = read_wal_file_inner(path, is_last)?;
            recovered.push(WalEntry {
                wal_id: *wal_id,
                path: path.clone(),
                events,
            });
            if is_last && *wal_id >= min_wal_id {
                reusable_last = Some((*wal_id, path.clone(), file, offset));
            }
        }

        let active = if let Some((wal_id, path, mut file, size)) = reusable_last {
            file.seek(SeekFrom::Start(size))?;
            Self {
                dir: dir.to_path_buf(),
                wal_id,
                path,
                file,
                size,
            }
        } else {
            Self::create_new(dir, min_wal_id.max(1))?
        };
        Ok((recovered, active))
    }

    pub const fn wal_id(&self) -> u64 {
        self.wal_id
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn append(&mut self, first: Sequence, events: &[Event]) -> Result<u64, WalError> {
        if events.is_empty() {
            return Ok(self.size);
        }
        let chunk = pre_encode_events(events)?;
        self.append_vectored(first, &[&chunk])
    }

    pub(crate) fn append_vectored(
        &mut self,
        first: Sequence,
        chunks: &[&PreEncodedChunk],
    ) -> Result<u64, WalError> {
        if chunks.is_empty() {
            return Ok(self.size);
        }
        let mut body_len = FRAME_BATCH_META_BYTES;
        let mut total_count = 0u32;
        for chunk in chunks {
            body_len = body_len
                .checked_add(chunk.bytes.len())
                .ok_or(WalError::FrameTooLarge(usize::MAX))?;
            total_count = total_count
                .checked_add(chunk.event_count)
                .ok_or(WalError::FrameTooLarge(body_len))?;
        }
        if total_count == 0 {
            return Ok(self.size);
        }
        if body_len > MAX_FRAME_BYTES {
            return Err(WalError::FrameTooLarge(body_len));
        }
        let body_len_u32 =
            u32::try_from(body_len).map_err(|_| WalError::FrameTooLarge(body_len))?;

        let mut prefix = [0u8; FRAME_PREFIX_BYTES];
        prefix[0..4].copy_from_slice(&body_len_u32.to_be_bytes());
        prefix[8..16].copy_from_slice(&first.get().to_be_bytes());
        prefix[16..20].copy_from_slice(&total_count.to_be_bytes());
        let mut crc = crc32c::crc32c(&prefix[FRAME_HEADER_BYTES..FRAME_PREFIX_BYTES]);
        for chunk in chunks {
            crc = crc32c::crc32c_combine(crc, chunk.crc32c, chunk.bytes.len());
        }
        prefix[4..8].copy_from_slice(&crc.to_be_bytes());
        self.commit_vectored_frame(&prefix, chunks, body_len, write_all_vectored)
    }

    fn commit_vectored_frame(
        &mut self,
        prefix: &[u8],
        chunks: &[&PreEncodedChunk],
        body_len: usize,
        write_fn: impl FnOnce(&mut File, &[u8], &[&PreEncodedChunk]) -> io::Result<()>,
    ) -> Result<u64, WalError> {
        if let Err(err) =
            write_fn(&mut self.file, prefix, chunks).and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(self.size);
            let _ = self.file.seek(SeekFrom::Start(self.size));
            let _ = self.file.sync_all();
            return Err(WalError::Io(err));
        }
        let total_written = FRAME_HEADER_BYTES.saturating_add(body_len);
        self.size = self.size.saturating_add(total_written as u64);
        Ok(self.size)
    }

    pub fn rotate(&mut self) -> Result<(u64, PathBuf), WalError> {
        self.rotate_with_standby(None)
    }

    pub(crate) fn rotate_with_standby(
        &mut self,
        standby: Option<StandbyWal>,
    ) -> Result<(u64, PathBuf), WalError> {
        self.file.sync_all()?;
        let next_id = self.wal_id.saturating_add(1);
        let next = match standby {
            Some(mut ready) if ready.expected_wal_id == next_id => {
                Self::activate_standby(&self.dir, &mut ready)?
            }
            _ => Self::create_new(&self.dir, next_id)?,
        };
        let old = std::mem::replace(self, next);
        drop(old.file);
        Ok((old.wal_id, old.path))
    }

    fn activate_standby(dir: &Path, standby: &mut StandbyWal) -> Result<Self, WalError> {
        let wal_id = standby.expected_wal_id;
        let path = wal_path(dir, wal_id);
        let Some(tmp_path) = standby.tmp_path.as_ref() else {
            return Self::create_new(dir, wal_id);
        };
        #[cfg(not(unix))]
        let _ = standby.file.take();
        fs::rename(tmp_path, &path)?;
        standby.tmp_path = None;
        let open_res = (|| -> io::Result<File> {
            sync_dir(dir)?;
            #[cfg(unix)]
            let file = if let Some(file) = standby.file.take() {
                file
            } else {
                let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
                file.seek(SeekFrom::Start(WAL_MAGIC.len() as u64))?;
                file
            };
            #[cfg(not(unix))]
            let file = {
                let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
                file.seek(SeekFrom::Start(WAL_MAGIC.len() as u64))?;
                file
            };
            Ok(file)
        })();
        let file = match open_res {
            Ok(file) => file,
            Err(err) => {
                let _ = standby.file.take();
                let _ = fs::remove_file(&path);
                let _ = sync_dir(dir);
                return Err(WalError::Io(err));
            }
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            wal_id,
            path,
            file,
            size: WAL_MAGIC.len() as u64,
        })
    }

    fn create_new(dir: &Path, wal_id: u64) -> Result<Self, WalError> {
        let path = wal_path(dir, wal_id);
        let tmp_path = dir.join(format!(".{wal_id:020}.elog.tmp"));
        let create_res = (|| -> io::Result<()> {
            let mut tmp = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            tmp.write_all(WAL_MAGIC)?;
            tmp.sync_all()?;
            Ok(())
        })();
        if let Err(err) = create_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::Io(err));
        }
        let open_res = (|| -> io::Result<File> {
            sync_dir(dir)?;
            let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
            file.seek(SeekFrom::Start(WAL_MAGIC.len() as u64))?;
            Ok(file)
        })();
        let file = match open_res {
            Ok(file) => file,
            Err(err) => {
                let _ = fs::remove_file(&path);
                let _ = sync_dir(dir);
                return Err(WalError::Io(err));
            }
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            wal_id,
            path,
            file,
            size: WAL_MAGIC.len() as u64,
        })
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

pub fn wal_path(dir: &Path, wal_id: u64) -> PathBuf {
    dir.join(format!("{wal_id:020}.elog"))
}

fn standby_wal_path(dir: &Path, wal_id: u64) -> PathBuf {
    dir.join(format!(".standby.{wal_id:020}.elog.tmp"))
}

pub(crate) fn pre_encode_events(events: &[Event]) -> Result<PreEncodedChunk, WalError> {
    if events.is_empty() {
        return Err(WalError::Corrupt {
            path: PathBuf::new(),
            reason: "empty wal batch",
        });
    }
    let event_count =
        u32::try_from(events.len()).map_err(|_| WalError::FrameTooLarge(events.len()))?;
    let max_chunk_bytes = MAX_FRAME_BYTES - FRAME_BATCH_META_BYTES;
    let approx: usize = events
        .iter()
        .map(|e| e.payload.as_ref().len().saturating_add(96))
        .fold(0usize, usize::saturating_add);
    let mut bytes = Vec::with_capacity(approx.min(max_chunk_bytes));
    for event in events {
        write_bytes16(&mut bytes, event.source.as_bytes())?;
        write_bytes16(&mut bytes, event.kind.as_bytes())?;
        bytes.extend_from_slice(&event.version.to_be_bytes());
        write_bytes16(&mut bytes, event.stream.as_bytes())?;
        if let Some(key) = &event.key {
            write_bytes16(&mut bytes, key.as_bytes())?;
        } else {
            bytes.extend_from_slice(&0u16.to_be_bytes());
        }
        bytes.extend_from_slice(&event.at.as_millis().to_be_bytes());
        bytes.extend_from_slice(&event.ingested_at.as_millis().to_be_bytes());
        let mut flags = 0u8;
        if event.origin.is_some() {
            flags |= FLAG_ORIGIN;
        }
        if event.parent.is_some() {
            flags |= FLAG_PARENT;
        }
        if event.dedup_key.is_some() {
            flags |= FLAG_DEDUP_KEY;
        }
        bytes.push(flags);
        if let Some(origin) = event.origin {
            bytes.extend_from_slice(origin.node.as_bytes());
            bytes.extend_from_slice(&origin.sequence.get().to_be_bytes());
        }
        if let Some(parent) = event.parent {
            bytes.extend_from_slice(parent.node.as_bytes());
            bytes.extend_from_slice(&parent.sequence.get().to_be_bytes());
        }
        if let Some(dedup) = event.dedup_key {
            bytes.extend_from_slice(dedup.as_bytes());
        }
        let payload = event.payload.as_ref();
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(WalError::FrameTooLarge(payload.len()));
        }
        let plen =
            u32::try_from(payload.len()).map_err(|_| WalError::FrameTooLarge(payload.len()))?;
        bytes.extend_from_slice(&plen.to_be_bytes());
        bytes.extend_from_slice(payload);
        if bytes.len() > max_chunk_bytes {
            return Err(WalError::FrameTooLarge(
                bytes.len().saturating_add(FRAME_BATCH_META_BYTES),
            ));
        }
    }
    let crc32c = crc32c::crc32c(&bytes);
    Ok(PreEncodedChunk {
        bytes,
        crc32c,
        event_count,
    })
}

fn write_all_vectored<W: Write>(
    writer: &mut W,
    prefix: &[u8],
    chunks: &[&PreEncodedChunk],
) -> io::Result<()> {
    let total_parts = 1 + chunks.len();
    let mut part_idx = 0usize;
    let mut part_off = 0usize;
    let mut iov = [IoSlice::new(&[]); WRITE_VECTORED_BATCH];

    while part_idx < total_parts {
        let mut n_iov = 0usize;
        let mut cur_idx = part_idx;
        let mut cur_off = part_off;
        while cur_idx < total_parts && n_iov < WRITE_VECTORED_BATCH {
            let slice = if cur_idx == 0 {
                prefix
            } else {
                chunks[cur_idx - 1].bytes.as_slice()
            };
            if cur_off < slice.len() {
                iov[n_iov] = IoSlice::new(&slice[cur_off..]);
                n_iov += 1;
            }
            cur_idx += 1;
            cur_off = 0;
        }
        if n_iov == 0 {
            break;
        }
        match writer.write_vectored(&iov[..n_iov]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole vectored wal frame",
                ));
            }
            Ok(mut written) => {
                while written > 0 && part_idx < total_parts {
                    let slice = if part_idx == 0 {
                        prefix
                    } else {
                        chunks[part_idx - 1].bytes.as_slice()
                    };
                    let rem = slice.len().saturating_sub(part_off);
                    if written >= rem {
                        written -= rem;
                        part_idx += 1;
                        part_off = 0;
                    } else {
                        part_off += written;
                        written = 0;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn list_wal_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>, WalError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("elog") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && let Ok(id) = stem.parse::<u64>()
        {
            out.push((id, path));
        }
    }
    Ok(out)
}

fn read_wal_file_inner(
    path: &Path,
    allow_tail_truncate: bool,
) -> Result<(Vec<StoredEvent>, File, u64), WalError> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(allow_tail_truncate)
        .open(path)?;
    let total_len = file.metadata()?.len();
    if total_len < WAL_MAGIC.len() as u64 {
        if allow_tail_truncate && total_len == 0 {
            file.seek(SeekFrom::Start(0))?;
            file.write_all(WAL_MAGIC)?;
            file.sync_all()?;
            return Ok((Vec::new(), file, WAL_MAGIC.len() as u64));
        }
        return Err(WalError::Corrupt {
            path: path.to_path_buf(),
            reason: "missing wal magic header",
        });
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if &magic != WAL_MAGIC {
        return Err(WalError::Corrupt {
            path: path.to_path_buf(),
            reason: "bad wal magic header",
        });
    }

    let mut events = Vec::new();
    let mut offset = WAL_MAGIC.len() as u64;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    let mut body = Vec::new();
    while offset < total_len {
        let remaining = total_len - offset;
        if remaining < FRAME_HEADER_BYTES as u64 {
            if allow_tail_truncate {
                truncate_tail(&mut file, offset)?;
                break;
            }
            return Err(WalError::Corrupt {
                path: path.to_path_buf(),
                reason: "truncated frame header",
            });
        }
        file.read_exact(&mut header)?;
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let expected_crc = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if allow_tail_truncate && len == 0 && expected_crc == 0 {
            let mut rest = Vec::new();
            file.read_to_end(&mut rest)?;
            if rest.iter().all(|&b| b == 0) {
                truncate_tail(&mut file, offset)?;
                break;
            }
            return Err(WalError::Corrupt {
                path: path.to_path_buf(),
                reason: "malformed batch payload",
            });
        }
        if len > MAX_FRAME_BYTES {
            return Err(WalError::Corrupt {
                path: path.to_path_buf(),
                reason: "frame length exceeds limit",
            });
        }
        if remaining < FRAME_HEADER_BYTES as u64 + len as u64 {
            if allow_tail_truncate {
                truncate_tail(&mut file, offset)?;
                break;
            }
            return Err(WalError::Corrupt {
                path: path.to_path_buf(),
                reason: "truncated frame body",
            });
        }
        body.resize(len, 0);
        file.read_exact(&mut body)?;
        if crc32c::crc32c(&body) != expected_crc {
            return Err(WalError::Corrupt {
                path: path.to_path_buf(),
                reason: "frame checksum mismatch",
            });
        }
        decode_batch(&body, &mut events).ok_or_else(|| WalError::Corrupt {
            path: path.to_path_buf(),
            reason: "malformed batch payload",
        })?;
        offset += FRAME_HEADER_BYTES as u64 + len as u64;
    }
    Ok((events, file, offset))
}

fn truncate_tail(file: &mut File, offset: u64) -> Result<(), WalError> {
    file.set_len(offset)?;
    file.sync_all()?;
    Ok(())
}

fn write_bytes16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WalError> {
    let len = u16::try_from(bytes.len()).map_err(|_| WalError::FrameTooLarge(bytes.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_batch(body: &[u8], out: &mut Vec<StoredEvent>) -> Option<()> {
    let mut at = 0usize;
    let first_raw = read_u64(body, &mut at)?;
    let first = Sequence::new(NonZeroU64::new(first_raw)?);
    let count = read_u32(body, &mut at)? as usize;
    out.reserve(count.min(4_096));
    let start_idx = out.len();
    let mut slab = Vec::with_capacity(body.len().min(64 << 10));
    let mut slab_slots: Vec<(usize, usize, usize)> = Vec::new();
    for offset in 0..count {
        let source = InstanceName::try_from(read_str16(body, &mut at)?).ok()?;
        let kind = Kind::try_from(read_str16(body, &mut at)?).ok()?;
        let version = read_u16(body, &mut at)?;
        let stream = Stream::try_from(read_str16(body, &mut at)?).ok()?;
        let key_len = read_u16(body, &mut at)? as usize;
        let key = if key_len == 0 {
            None
        } else {
            let text = std::str::from_utf8(take(body, &mut at, key_len)?).ok()?;
            Some(Key::try_from(text).ok()?)
        };
        let event_at = Timestamp::from_millis(read_i64(body, &mut at)?);
        let ingested_at = Timestamp::from_millis(read_i64(body, &mut at)?);
        let flags = take(body, &mut at, 1)?[0];
        let origin = if flags & FLAG_ORIGIN != 0 {
            Some(read_origin(body, &mut at)?)
        } else {
            None
        };
        let parent = if flags & FLAG_PARENT != 0 {
            Some(read_origin(body, &mut at)?)
        } else {
            None
        };
        let dedup_key = if flags & FLAG_DEDUP_KEY != 0 {
            let bytes: [u8; 16] = take(body, &mut at, 16)?.try_into().ok()?;
            Some(DedupKey::from(bytes))
        } else {
            None
        };
        let plen = read_u32(body, &mut at)? as usize;
        if plen > MAX_PAYLOAD_BYTES {
            return None;
        }
        let pbytes = take(body, &mut at, plen)?;
        let payload = if plen <= SLAB_PAYLOAD_MAX {
            let s_start = slab.len();
            slab.extend_from_slice(pbytes);
            slab_slots.push((start_idx + offset, s_start, plen));
            Payload::default()
        } else {
            Payload::from(pbytes)
        };
        out.push(StoredEvent {
            sequence: first.plus(offset as u64),
            event: Event {
                source,
                kind,
                version,
                stream,
                key,
                at: event_at,
                ingested_at,
                origin,
                parent,
                dedup_key,
                payload,
            },
        });
    }
    if !slab_slots.is_empty() {
        let shared: Arc<[u8]> = Arc::from(slab);
        for (idx, s_start, plen) in slab_slots {
            out[idx].event.payload =
                Payload::from_shared_slice(Arc::clone(&shared), s_start, plen)?;
        }
    }
    (at == body.len()).then_some(())
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    let slice = bytes.get(*at..end)?;
    *at = end;
    Some(slice)
}

fn read_u16(bytes: &[u8], at: &mut usize) -> Option<u16> {
    Some(u16::from_be_bytes(take(bytes, at, 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_be_bytes(take(bytes, at, 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    Some(u64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

fn read_i64(bytes: &[u8], at: &mut usize) -> Option<i64> {
    Some(i64::from_be_bytes(take(bytes, at, 8)?.try_into().ok()?))
}

fn read_str16<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = read_u16(bytes, at)? as usize;
    std::str::from_utf8(take(bytes, at, len)?).ok()
}

fn read_origin(bytes: &[u8], at: &mut usize) -> Option<Origin> {
    let node: [u8; 16] = take(bytes, at, 16)?.try_into().ok()?;
    let seq = Sequence::new(NonZeroU64::new(read_u64(bytes, at)?)?);
    Some(Origin {
        node: NodeId::from(node),
        sequence: seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(at: i64, text: &str) -> Event {
        Event {
            source: InstanceName::try_from("collector").unwrap(),
            kind: Kind::try_from("post").unwrap(),
            version: 1,
            stream: Stream::try_from("room").unwrap(),
            key: Some(Key::try_from("k1").unwrap()),
            at: Timestamp::from_millis(at),
            ingested_at: Timestamp::from_millis(at + 25),
            origin: Some(Origin {
                node: NodeId::from_public_key(b"edge"),
                sequence: Sequence::FIRST,
            }),
            parent: Some(Origin {
                node: NodeId::from_public_key(b"raw"),
                sequence: Sequence::new(NonZeroU64::new(7).unwrap()),
            }),
            dedup_key: Some(DedupKey::of(b"dedup")),
            payload: Payload::from(text.as_bytes()),
        }
    }

    #[test]
    fn wal_truncates_partial_tail_but_rejects_bit_rot() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let (_, mut active) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        active
            .append(Sequence::FIRST, &[sample_event(100, "hello")])
            .unwrap();
        let path = active.path().to_path_buf();
        drop(active);

        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0, 0, 0, 50, 1, 2, 3]).unwrap();
        drop(file);

        let (entries, _) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].events.len(), 1);
        assert_eq!(entries[0].events[0].event.payload.as_ref(), b"hello");

        let mut raw = fs::read(&path).unwrap();
        let mid = raw.len() - 3;
        raw[mid] ^= 0x55;
        fs::write(&path, raw).unwrap();
        assert!(matches!(
            ActiveWal::open_all(&wal_dir, 1),
            Err(WalError::Corrupt { .. })
        ));
    }

    #[test]
    fn vectored_append_matches_single_append_bit_for_bit() {
        for chunk_count in [1usize, 2, 17, 100] {
            let dir_single = tempfile::tempdir().unwrap();
            let dir_vec = tempfile::tempdir().unwrap();
            let (_, mut wal_single) =
                ActiveWal::open_all(&dir_single.path().join("wal"), 1).unwrap();
            let (_, mut wal_vec) = ActiveWal::open_all(&dir_vec.path().join("wal"), 1).unwrap();

            let mut all_events = Vec::new();
            let mut chunks = Vec::with_capacity(chunk_count);
            for c in 0..chunk_count {
                let mut batch = Vec::new();
                if c == 0 {
                    let mut empty_ev = sample_event(10, "");
                    empty_ev.key = None;
                    empty_ev.origin = None;
                    empty_ev.parent = None;
                    empty_ev.dedup_key = None;
                    batch.push(empty_ev);
                } else if c == chunk_count - 1 && chunk_count <= 2 {
                    let mut max_ev = sample_event(20, "");
                    max_ev.payload = Payload::from(vec![b'x'; MAX_PAYLOAD_BYTES]);
                    batch.push(max_ev);
                } else {
                    for j in 0..=(c % 3) {
                        let ts = i64::try_from(c * 100 + j).unwrap();
                        batch.push(sample_event(ts, &format!("chunk-{c}-row-{j}")));
                    }
                }
                chunks.push(pre_encode_events(&batch).unwrap());
                all_events.extend(batch);
            }

            let refs: Vec<&PreEncodedChunk> = chunks.iter().collect();
            let seq = Sequence::new(NonZeroU64::new(42).unwrap());
            let sz_single = wal_single.append(seq, &all_events).unwrap();
            let sz_vec = wal_vec.append_vectored(seq, &refs).unwrap();
            assert_eq!(sz_single, sz_vec);

            let raw_single = fs::read(wal_single.path()).unwrap();
            let raw_vec = fs::read(wal_vec.path()).unwrap();
            assert_eq!(raw_single, raw_vec);

            drop(wal_single);
            drop(wal_vec);
            let (rec_single, _) = ActiveWal::open_all(&dir_single.path().join("wal"), 1).unwrap();
            let (rec_vec, _) = ActiveWal::open_all(&dir_vec.path().join("wal"), 1).unwrap();
            assert_eq!(rec_single[0].events, rec_vec[0].events);
        }
    }

    #[test]
    fn write_all_vectored_handles_short_writes_interrupted_and_write_zero() {
        struct ShortWriter {
            buf: Vec<u8>,
            step_pattern: [usize; 4],
            calls: usize,
            return_zero: bool,
        }

        impl Write for ShortWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.write_vectored(&[IoSlice::new(buf)])
            }

            fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                assert!(bufs.len() <= WRITE_VECTORED_BATCH);
                self.calls += 1;
                if self.return_zero {
                    return Ok(0);
                }
                if self.calls.is_multiple_of(5) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                let mut budget = self.step_pattern[self.calls % self.step_pattern.len()];
                let mut wrote = 0usize;
                for slice in bufs {
                    if budget == 0 {
                        break;
                    }
                    let take = slice.len().min(budget);
                    self.buf.extend_from_slice(&slice[..take]);
                    wrote += take;
                    budget -= take;
                }
                Ok(wrote)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let chunks: Vec<PreEncodedChunk> = (0..100usize)
            .map(|i| {
                pre_encode_events(&[sample_event(i64::try_from(i).unwrap(), &format!("p{i}"))])
                    .unwrap()
            })
            .collect();
        let refs: Vec<&PreEncodedChunk> = chunks.iter().collect();
        let prefix = [0xABu8; FRAME_PREFIX_BYTES];

        let mut expected = Vec::new();
        expected.extend_from_slice(&prefix);
        for c in &chunks {
            expected.extend_from_slice(&c.bytes);
        }

        let mut writer = ShortWriter {
            buf: Vec::new(),
            step_pattern: [1, 3, 7, 13],
            calls: 0,
            return_zero: false,
        };
        write_all_vectored(&mut writer, &prefix, &refs).unwrap();
        assert_eq!(writer.buf, expected);

        let mut zero_writer = ShortWriter {
            buf: Vec::new(),
            step_pattern: [1, 1, 1, 1],
            calls: 0,
            return_zero: true,
        };
        let err = write_all_vectored(&mut zero_writer, &prefix, &refs).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn append_vectored_rejects_oversized_frame_without_modifying_file() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let (_, mut wal) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        let before = wal.size();

        let big = PreEncodedChunk {
            bytes: vec![0u8; MAX_FRAME_BYTES / 2],
            crc32c: 0,
            event_count: 1,
        };
        let err = wal
            .append_vectored(Sequence::FIRST, &[&big, &big, &big])
            .unwrap_err();
        assert!(matches!(err, WalError::FrameTooLarge(_)));
        assert_eq!(wal.size(), before);
        assert_eq!(fs::metadata(wal.path()).unwrap().len(), before);
    }

    #[test]
    fn standby_wal_drop_cleans_tmp_and_crash_preserves_torn_tail_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let (_, mut active) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        active
            .append(Sequence::FIRST, &[sample_event(100, "committed")])
            .unwrap();

        let tmp2 = standby_wal_path(&wal_dir, 2);
        {
            let standby = StandbyWal::prepare(&wal_dir, 2).unwrap();
            assert_eq!(standby.expected_wal_id(), 2);
            assert!(tmp2.exists());
        }
        assert!(!tmp2.exists());

        let orphan_standby = StandbyWal::prepare(&wal_dir, 2).unwrap();
        let standby_bytes = fs::read(&tmp2).unwrap();
        drop(orphan_standby);
        fs::write(&tmp2, standby_bytes).unwrap();
        assert!(tmp2.exists());

        let active_path = active.path().to_path_buf();
        drop(active);
        let mut f = OpenOptions::new().append(true).open(&active_path).unwrap();
        f.write_all(&[0, 0, 0, 99, 9, 8, 7]).unwrap();
        drop(f);

        let (entries, mut reopened) =
            ActiveWal::open_unsealed(&wal_dir, 1, &HashSet::new()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].events.len(), 1);
        assert_eq!(entries[0].events[0].event.payload.as_ref(), b"committed");
        assert_eq!(reopened.wal_id(), 1);

        let stale = StandbyWal::prepare(&wal_dir, 99).unwrap();
        let stale_path = standby_wal_path(&wal_dir, 99);
        assert!(stale_path.exists());
        let (old_id, _) = reopened.rotate_with_standby(Some(stale)).unwrap();
        assert_eq!(old_id, 1);
        assert_eq!(reopened.wal_id(), 2);
        assert!(!stale_path.exists());

        let ready = StandbyWal::prepare(&wal_dir, 3).unwrap();
        let ready_tmp = standby_wal_path(&wal_dir, 3);
        assert!(ready_tmp.exists());
        let (old_id2, _) = reopened.rotate_with_standby(Some(ready)).unwrap();
        assert_eq!(old_id2, 2);
        assert_eq!(reopened.wal_id(), 3);
        assert!(!ready_tmp.exists());
        reopened
            .append(
                Sequence::new(NonZeroU64::new(2).unwrap()),
                &[sample_event(200, "after-standby-rotate")],
            )
            .unwrap();
        drop(reopened);

        let (final_entries, _) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        let payloads: Vec<&[u8]> = final_entries
            .iter()
            .flat_map(|e| e.events.iter().map(|s| s.event.payload.as_ref()))
            .collect();
        assert_eq!(
            payloads,
            vec![b"committed".as_slice(), b"after-standby-rotate".as_slice()]
        );
    }

    #[test]
    fn append_vectored_mid_write_failure_rolls_back_and_accepts_next_append() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let (_, mut wal) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        wal.append(Sequence::FIRST, &[sample_event(100, "before-failure")])
            .unwrap();
        let size_before = wal.size();
        let raw_before = fs::read(wal.path()).unwrap();

        let failing_chunk = pre_encode_events(&[sample_event(200, "partial-write-body")]).unwrap();
        let prefix = [0x5Au8; FRAME_PREFIX_BYTES];
        let body_len = FRAME_BATCH_META_BYTES + failing_chunk.bytes.len();
        let err = wal
            .commit_vectored_frame(&prefix, &[&failing_chunk], body_len, |file, p, cs| {
                file.write_all(&p[..12])?;
                file.write_all(&cs[0].bytes[..10])?;
                Err(io::Error::other("simulated mid-write io error"))
            })
            .unwrap_err();
        assert!(matches!(err, WalError::Io(_)));
        assert_eq!(wal.size(), size_before);
        assert_eq!(fs::metadata(wal.path()).unwrap().len(), size_before);
        assert_eq!(wal.file.stream_position().unwrap(), size_before);
        assert_eq!(fs::read(wal.path()).unwrap(), raw_before);

        let next_chunk = pre_encode_events(&[sample_event(300, "after-rollback")]).unwrap();
        let seq2 = Sequence::new(NonZeroU64::new(2).unwrap());
        wal.append_vectored(seq2, &[&next_chunk]).unwrap();
        drop(wal);

        let (entries, _) = ActiveWal::open_all(&wal_dir, 1).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].events.len(), 2);
        assert_eq!(
            entries[0].events[0].event.payload.as_ref(),
            b"before-failure"
        );
        assert_eq!(
            entries[0].events[1].event.payload.as_ref(),
            b"after-rollback"
        );
    }
}
