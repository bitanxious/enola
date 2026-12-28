use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::{
    DedupKey, Event, InstanceName, Key, Kind, MAX_PAYLOAD_BYTES, NodeId, Origin, Payload, Sequence,
    StoredEvent, Stream, Timestamp,
};

pub const WAL_MAGIC: &[u8; 8] = b"ENOLOG\0\x02";

const FRAME_HEADER_BYTES: usize = 8;
const MAX_FRAME_BYTES: usize = 64 << 20;
const SCRATCH_RETENTION_CAP: usize = 4 << 20;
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

pub struct ActiveWal {
    dir: PathBuf,
    wal_id: u64,
    path: PathBuf,
    file: File,
    size: u64,
    scratch: Vec<u8>,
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
                scratch: Vec::with_capacity(64 << 10),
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

    pub fn append(&mut self, first: Sequence, events: &[Event]) -> Result<u64, WalError> {
        if events.is_empty() {
            return Ok(self.size);
        }
        self.scratch.clear();
        self.scratch.resize(FRAME_HEADER_BYTES, 0);
        encode_batch_into(first, events, &mut self.scratch)?;
        let body = &self.scratch[FRAME_HEADER_BYTES..];
        let len = u32::try_from(body.len()).map_err(|_| WalError::FrameTooLarge(body.len()))?;
        let crc = crc32c::crc32c(body);
        self.scratch[0..4].copy_from_slice(&len.to_be_bytes());
        self.scratch[4..8].copy_from_slice(&crc.to_be_bytes());
        if let Err(err) = self
            .file
            .write_all(&self.scratch)
            .and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(self.size);
            let _ = self.file.seek(SeekFrom::Start(self.size));
            let _ = self.file.sync_all();
            return Err(WalError::Io(err));
        }
        self.size = self.size.saturating_add(self.scratch.len() as u64);
        if self.scratch.capacity() > SCRATCH_RETENTION_CAP {
            self.scratch.clear();
            self.scratch.shrink_to(SCRATCH_RETENTION_CAP);
        }
        Ok(self.size)
    }

    pub fn rotate(&mut self) -> Result<(u64, PathBuf), WalError> {
        self.file.sync_all()?;
        let old_id = self.wal_id;
        let old_path = self.path.clone();
        let next = Self::create_new(&self.dir, old_id.saturating_add(1))?;
        *self = next;
        Ok((old_id, old_path))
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
        sync_dir(dir)?;
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        file.seek(SeekFrom::Start(WAL_MAGIC.len() as u64))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            wal_id,
            path,
            file,
            size: WAL_MAGIC.len() as u64,
            scratch: Vec::with_capacity(64 << 10),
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

fn encode_batch_into(first: Sequence, events: &[Event], out: &mut Vec<u8>) -> Result<(), WalError> {
    out.reserve(12 + events.len() * 128);
    let body_start = out.len();
    out.extend_from_slice(&first.get().to_be_bytes());
    let count = u32::try_from(events.len()).map_err(|_| WalError::FrameTooLarge(events.len()))?;
    out.extend_from_slice(&count.to_be_bytes());
    for event in events {
        write_str16(out, event.source.as_ref())?;
        write_str16(out, event.kind.as_ref())?;
        out.extend_from_slice(&event.version.to_be_bytes());
        write_str16(out, event.stream.as_ref())?;
        if let Some(key) = &event.key {
            write_str16(out, key.as_ref())?;
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out.extend_from_slice(&event.at.as_millis().to_be_bytes());
        out.extend_from_slice(&event.ingested_at.as_millis().to_be_bytes());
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
        out.push(flags);
        if let Some(origin) = event.origin {
            out.extend_from_slice(origin.node.as_bytes());
            out.extend_from_slice(&origin.sequence.get().to_be_bytes());
        }
        if let Some(parent) = event.parent {
            out.extend_from_slice(parent.node.as_bytes());
            out.extend_from_slice(&parent.sequence.get().to_be_bytes());
        }
        if let Some(dedup) = event.dedup_key {
            out.extend_from_slice(dedup.as_bytes());
        }
        let payload = event.payload.as_ref();
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(WalError::FrameTooLarge(payload.len()));
        }
        let plen =
            u32::try_from(payload.len()).map_err(|_| WalError::FrameTooLarge(payload.len()))?;
        out.extend_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(payload);
    }
    let body_len = out.len() - body_start;
    if body_len > MAX_FRAME_BYTES {
        return Err(WalError::FrameTooLarge(body_len));
    }
    Ok(())
}

fn write_str16(out: &mut Vec<u8>, text: &str) -> Result<(), WalError> {
    let len = u16::try_from(text.len()).map_err(|_| WalError::FrameTooLarge(text.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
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
}
