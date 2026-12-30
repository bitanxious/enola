//! Versioned snapshot bundles, Ed25519 audit chains, zero-copy archive branching, and O(delta) sync.

#[cfg(feature = "mesh")]
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "mesh")]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::{
    ManifestDb, ManifestError, ManifestSnapshot, REPLICA_BIT_LOCAL, SegmentId, hex_encode,
};
#[cfg(feature = "mesh")]
use crate::object::{ObjectBackend, ObjectBackendError, ObjectKey};
use crate::wal::sync_dir;

pub const SNAPSHOT_FILTERS_MAGIC: &[u8; 8] = b"ENOFILT1";
pub const MAX_SNAPSHOT_FILTERS_RAW_BYTES: usize = 256 << 20;
pub const SNAPSHOT_SIG_DOMAIN: &[u8] = b"enola-snapshot-v1\0";
pub const SNAPSHOT_DICT_PREFIX: &str = "dicts/";
pub const SNAPSHOT_BLOCK_PREFIX: &str = "blocks/";
pub const SNAPSHOT_PACK_PREFIX: &str = "files/packs/";
pub const SNAPSHOT_META_PREFIX: &str = "snapshots/";
pub const DEFAULT_LATEST_SNAPSHOT_KEY: &str = "snapshots/latest.json";

const MAX_SNAPSHOT_REL_PATH_BYTES: usize = 512;
const COPY_BUF_BYTES: usize = 256 << 10;
#[cfg(feature = "mesh")]
const DEFAULT_SYNC_CONCURRENCY: usize = 8;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Errors returned by snapshot bundle, branching, and delta-sync operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SnapshotError {
    #[error("snapshot io failed")]
    Io(#[from] io::Error),
    #[error("snapshot manifest failed")]
    Manifest(#[from] ManifestError),
    #[error("snapshot json serialization failed")]
    Json(#[from] serde_json::Error),
    #[error("invalid snapshot relative path: {0}")]
    InvalidPath(String),
    #[error("refusing to traverse or modify symlink at {0}")]
    Symlink(PathBuf),
    #[error("corrupt snapshot filters bundle: {0}")]
    CorruptFilters(&'static str),
    #[error("snapshot filters exceed maximum raw size of {limit} bytes")]
    FiltersTooLarge { limit: usize },
    #[error("checksum mismatch for {path}")]
    ChecksumMismatch { path: String },
    #[error("size mismatch for {path}: expected {expected}, got {actual}")]
    SizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("snapshot signature file is missing")]
    MissingSignature,
    #[error("snapshot signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("snapshot audit chain broken: expected prev {expected}, found {actual:?}")]
    BrokenChain {
        expected: String,
        actual: Option<String>,
    },
    #[error("latest snapshot pointer mismatch for {path}: {reason}")]
    PointerMismatch { path: String, reason: &'static str },
    #[error("refusing snapshot rollback from generation {existing} to {incoming}")]
    Rollback { existing: u64, incoming: u64 },
    #[error("cross-device hard link from {src} to {dst} (pass allow_cross_device_copy to copy)")]
    CrossDeviceHardLink { src: PathBuf, dst: PathBuf },
    #[error("target manifest already exists at {0}; pass force to overwrite")]
    TargetExists(PathBuf),
    #[error("{0}")]
    Unsupported(String),
    #[cfg(feature = "mesh")]
    #[error("remote object storage failed")]
    Object(#[from] ObjectBackendError),
}

/// Pointer stored at `snapshots/latest.json` referencing the newest committed snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestSnapshotPointer {
    pub generation: u64,
    pub epoch: u64,
    pub snapshot_rel_path: String,
    pub snapshot_sha256: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters_sha256: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_sha256: Option<[u8; 32]>,
}

/// Summary returned after creating or verifying a versioned snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBundleReport {
    pub generation: u64,
    pub epoch: u64,
    pub snapshot_sha256: [u8; 32],
    pub filters_sha256: Option<[u8; 32]>,
    pub segments: usize,
    pub packs: usize,
    pub dicts: usize,
    pub filters: usize,
    pub signed: bool,
    pub prev_checkpoint_sha256: Option<[u8; 32]>,
    pub snapshot_path: PathBuf,
    pub filters_path: Option<PathBuf>,
    pub sig_path: Option<PathBuf>,
    pub latest_path: Option<PathBuf>,
}

/// Signature callback signing a 32-byte `snapshot.json` SHA-256 digest into a 64-byte Ed25519 signature.
pub type SnapshotSigner<'a> = &'a dyn Fn(&[u8; 32]) -> Result<[u8; 64], SnapshotError>;

/// Options controlling zero-copy archive branching.
#[derive(Debug, Clone, Copy, Default)]
pub struct BranchOptions {
    pub allow_cross_device_copy: bool,
    pub hybrid_readonly_remote: bool,
    pub force: bool,
}

/// Summary returned after creating a zero-copy archive branch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchReport {
    pub generation: u64,
    pub max_assigned_seq: u64,
    pub segments_linked: usize,
    pub segments_copied: usize,
    pub segments_remote_only: usize,
    pub packs_linked: usize,
    pub packs_copied: usize,
    pub packs_remote_only: usize,
    pub dicts_linked: usize,
    pub dicts_copied: usize,
    pub dicts_remote_only: usize,
    pub delete_remote_allowed: bool,
}

/// Options controlling O(delta) snapshot synchronization from remote object storage.
#[cfg(feature = "mesh")]
#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub latest_key: String,
    pub snapshot_public_key: Option<[u8; 32]>,
    pub concurrency: usize,
    pub delete_remote_allowed: bool,
}

#[cfg(feature = "mesh")]
impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            latest_key: DEFAULT_LATEST_SNAPSHOT_KEY.to_owned(),
            snapshot_public_key: None,
            concurrency: DEFAULT_SYNC_CONCURRENCY,
            delete_remote_allowed: false,
        }
    }
}

/// Summary returned after an O(delta) snapshot sync.
#[cfg(feature = "mesh")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub from_generation: Option<u64>,
    pub to_generation: u64,
    pub objects_downloaded: usize,
    pub bytes_downloaded: u64,
    pub objects_reused: usize,
    pub objects_removed: usize,
}

#[derive(Clone, Copy)]
enum LinkOutcome {
    Linked,
    Copied,
    RemoteOnly,
}

/// Computes `SHA256(b"enola-snapshot-v1\0" || SHA256(snapshot_json))` signed by `snapshot.sig`.
pub fn snapshot_signature_digest(snapshot_json: &[u8]) -> [u8; 32] {
    let json_sha: [u8; 32] = Sha256::digest(snapshot_json).into();
    snapshot_signature_digest_from_sha(&json_sha)
}

/// Computes `SHA256(b"enola-snapshot-v1\0" || snapshot_json_sha256)`.
pub fn snapshot_signature_digest_from_sha(snapshot_json_sha256: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_SIG_DOMAIN);
    hasher.update(snapshot_json_sha256);
    hasher.finalize().into()
}

/// Verifies an Ed25519 snapshot signature over `snapshot_json_sha256` using `ring`.
#[cfg(feature = "mesh")]
pub fn verify_ed25519_snapshot_sig(
    public_key: &[u8; 32],
    snapshot_json_sha256: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), SnapshotError> {
    let digest = snapshot_signature_digest_from_sha(snapshot_json_sha256);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&digest, signature)
        .map_err(|_| SnapshotError::InvalidSignature("ed25519 verification failed".to_owned()))
}

/// Validates a snapshot relative path against traversal, prefix escape, drive prefixes, and control bytes.
pub fn validate_snapshot_rel_path(
    rel_path: &str,
    expected_prefix: &str,
) -> Result<(), SnapshotError> {
    if !matches!(
        expected_prefix,
        SNAPSHOT_DICT_PREFIX | SNAPSHOT_BLOCK_PREFIX | SNAPSHOT_PACK_PREFIX | SNAPSHOT_META_PREFIX
    ) {
        return Err(SnapshotError::InvalidPath(format!(
            "unsupported snapshot prefix {expected_prefix:?}"
        )));
    }
    if rel_path.is_empty() || rel_path.len() > MAX_SNAPSHOT_REL_PATH_BYTES {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    }
    if rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("//")
        || rel_path.contains('\\')
    {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    }
    if rel_path.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    }
    let mut segments = rel_path.split('/');
    let Some(first_seg) = segments.next() else {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    };
    if first_seg.is_empty() || first_seg == "." || first_seg == ".." || first_seg.contains(':') {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    }
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
        }
    }
    if !rel_path.starts_with(expected_prefix) || rel_path.len() <= expected_prefix.len() {
        return Err(SnapshotError::InvalidPath(format!(
            "{rel_path:?} must stay under {expected_prefix:?}"
        )));
    }
    let path = Path::new(rel_path);
    if path.components().next().is_none()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(SnapshotError::InvalidPath(rel_path.to_owned()));
    }
    Ok(())
}

/// Validates every relative path referenced by `snapshot`.
pub fn validate_snapshot_paths(snapshot: &ManifestSnapshot) -> Result<(), SnapshotError> {
    for dict in &snapshot.dicts {
        validate_snapshot_rel_path(&dict.rel_path, SNAPSHOT_DICT_PREFIX)?;
    }
    for seg in &snapshot.segments {
        validate_snapshot_rel_path(&seg.rel_path, SNAPSHOT_BLOCK_PREFIX)?;
    }
    for pack in &snapshot.packs {
        validate_snapshot_rel_path(&pack.rel_path, SNAPSHOT_PACK_PREFIX)?;
    }
    if let Some(filters_rel) = &snapshot.filters_rel_path {
        validate_snapshot_rel_path(filters_rel, SNAPSHOT_META_PREFIX)?;
        if snapshot.filters_sha256.is_none() {
            return Err(SnapshotError::CorruptFilters(
                "snapshot filters_rel_path missing required filters_sha256",
            ));
        }
    } else if snapshot.filters_sha256.is_some() {
        return Err(SnapshotError::CorruptFilters(
            "snapshot filters_sha256 present without filters_rel_path",
        ));
    }
    Ok(())
}

/// Verifies that an unsigned [`LatestSnapshotPointer`] exactly matches the verified [`ManifestSnapshot`].
pub(crate) fn verify_pointer_matches_snapshot(
    pointer: &LatestSnapshotPointer,
    snapshot: &ManifestSnapshot,
    path: &str,
) -> Result<(), SnapshotError> {
    if snapshot.generation != pointer.generation {
        return Err(SnapshotError::PointerMismatch {
            path: path.to_owned(),
            reason: "generation mismatch",
        });
    }
    if snapshot.epoch != pointer.epoch {
        return Err(SnapshotError::PointerMismatch {
            path: path.to_owned(),
            reason: "epoch mismatch",
        });
    }
    if snapshot.filters_sha256 != pointer.filters_sha256 {
        return Err(SnapshotError::PointerMismatch {
            path: path.to_owned(),
            reason: "filters_sha256 mismatch",
        });
    }
    if snapshot.filters_rel_path != pointer.filters_rel_path {
        return Err(SnapshotError::PointerMismatch {
            path: path.to_owned(),
            reason: "filters_rel_path mismatch",
        });
    }
    if snapshot.prev_checkpoint_sha256 != pointer.prev_checkpoint_sha256 {
        return Err(SnapshotError::PointerMismatch {
            path: path.to_owned(),
            reason: "prev_checkpoint_sha256 mismatch",
        });
    }
    Ok(())
}

/// Validates every relative path referenced by `pointer`.
pub fn validate_latest_pointer_paths(pointer: &LatestSnapshotPointer) -> Result<(), SnapshotError> {
    validate_snapshot_rel_path(&pointer.snapshot_rel_path, SNAPSHOT_META_PREFIX)?;
    if let Some(filters_rel) = &pointer.filters_rel_path {
        validate_snapshot_rel_path(filters_rel, SNAPSHOT_META_PREFIX)?;
    }
    if let Some(sig_rel) = &pointer.sig_rel_path {
        validate_snapshot_rel_path(sig_rel, SNAPSHOT_META_PREFIX)?;
    }
    Ok(())
}

/// Ensures no existing path component under `root` along `path` is a symlink.
pub fn ensure_no_symlink_under(root: &Path, path: &Path) -> Result<(), SnapshotError> {
    let rel = path.strip_prefix(root).map_err(|_| {
        SnapshotError::InvalidPath(format!(
            "path {} escapes root {}",
            path.display(),
            root.display()
        ))
    })?;
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(seg) = component else {
            return Err(SnapshotError::InvalidPath(path.display().to_string()));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SnapshotError::Symlink(cur));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(SnapshotError::Io(err)),
        }
    }
    Ok(())
}

/// Creates `dir` under `root` component-by-component while rejecting symlinks.
pub fn create_dir_all_no_symlink(root: &Path, dir: &Path) -> Result<(), SnapshotError> {
    let rel = dir.strip_prefix(root).map_err(|_| {
        SnapshotError::InvalidPath(format!(
            "directory {} escapes root {}",
            dir.display(),
            root.display()
        ))
    })?;
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(seg) = component else {
            return Err(SnapshotError::InvalidPath(dir.display().to_string()));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SnapshotError::Symlink(cur));
                }
                if !meta.file_type().is_dir() {
                    return Err(SnapshotError::Io(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("expected directory at {}", cur.display()),
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if meta.file_type().is_symlink() {
                        return Err(SnapshotError::Symlink(cur));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(SnapshotError::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("expected directory at {}", cur.display()),
                        )));
                    }
                }
                Err(create_err) => return Err(SnapshotError::Io(create_err)),
            },
            Err(err) => return Err(SnapshotError::Io(err)),
        }
    }
    Ok(())
}

/// Reads a regular, non-symlink file located under `root/rel_path`.
pub fn read_regular_file_under(root: &Path, rel_path: &str) -> Result<Vec<u8>, SnapshotError> {
    let abs = root.join(rel_path);
    ensure_no_symlink_under(root, &abs)?;
    let meta = fs::symlink_metadata(&abs)?;
    if !meta.file_type().is_file() {
        return Err(SnapshotError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to read non-regular file {}", abs.display()),
        )));
    }
    let mut file = File::open(&abs)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(SnapshotError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to read non-regular file {}", abs.display()),
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Atomically writes `bytes` to `path` via temp file + fsync + rename, rejecting symlink targets.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), SnapshotError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SnapshotError::Symlink(path.to_path_buf()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(SnapshotError::Io(err)),
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(err));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = sync_dir(parent);
    }
    Ok(())
}

/// Atomically writes `bytes` to `root/rel_path` while enforcing symlink-free directories.
pub fn write_file_atomic_under(
    root: &Path,
    rel_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, SnapshotError> {
    let abs = root.join(rel_path);
    if let Some(parent) = abs.parent() {
        create_dir_all_no_symlink(root, parent)?;
    }
    ensure_no_symlink_under(root, &abs)?;
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_dir()
    {
        return Err(SnapshotError::Io(io::Error::new(
            io::ErrorKind::IsADirectory,
            format!("refusing to overwrite directory {}", abs.display()),
        )));
    }
    write_file_atomic(&abs, bytes)?;
    Ok(abs)
}

/// Encodes segment filter blobs into the `ENOFILT1` zstd-compressed format with trailing CRC32C.
pub fn encode_filters_zst(filters: &[(SegmentId, Vec<u8>)]) -> Result<Vec<u8>, SnapshotError> {
    let mut sorted: Vec<(SegmentId, &[u8])> = filters
        .iter()
        .map(|(id, blob)| (*id, blob.as_slice()))
        .collect();
    sorted.sort_unstable_by_key(|(id, _)| *id);
    sorted.dedup_by_key(|(id, _)| *id);

    let count = u32::try_from(sorted.len())
        .map_err(|_| SnapshotError::CorruptFilters("too many filter entries"))?;
    let total_raw = sorted.iter().try_fold(16usize, |acc, (_, blob)| {
        acc.checked_add(12)?.checked_add(blob.len())
    });
    let Some(total_raw) = total_raw else {
        return Err(SnapshotError::FiltersTooLarge {
            limit: MAX_SNAPSHOT_FILTERS_RAW_BYTES,
        });
    };
    if total_raw > MAX_SNAPSHOT_FILTERS_RAW_BYTES {
        return Err(SnapshotError::FiltersTooLarge {
            limit: MAX_SNAPSHOT_FILTERS_RAW_BYTES,
        });
    }

    let mut raw = Vec::with_capacity(total_raw);
    raw.extend_from_slice(SNAPSHOT_FILTERS_MAGIC);
    raw.extend_from_slice(&count.to_be_bytes());
    for (seg_id, blob) in sorted {
        let len = u32::try_from(blob.len())
            .map_err(|_| SnapshotError::CorruptFilters("filter blob exceeds u32"))?;
        raw.extend_from_slice(&seg_id.0.to_be_bytes());
        raw.extend_from_slice(&len.to_be_bytes());
        raw.extend_from_slice(blob);
    }
    let crc = crc32c::crc32c(&raw);
    raw.extend_from_slice(&crc.to_be_bytes());

    zstd::bulk::compress(&raw, 3).map_err(SnapshotError::Io)
}

/// Verifies optional SHA-256, decompresses with a bounded 256 MiB cap, verifies CRC32C,
/// and decodes an `ENOFILT1` filter bundle.
pub fn decode_filters_zst(
    compressed: &[u8],
    expected_sha256: Option<[u8; 32]>,
) -> Result<Vec<(SegmentId, Vec<u8>)>, SnapshotError> {
    if let Some(expected) = expected_sha256 {
        let actual: [u8; 32] = Sha256::digest(compressed).into();
        if actual != expected {
            return Err(SnapshotError::ChecksumMismatch {
                path: "snapshot.filters.zst".to_owned(),
            });
        }
    }
    let decoder = zstd::stream::read::Decoder::new(compressed)?;
    let cap_u64 = (MAX_SNAPSHOT_FILTERS_RAW_BYTES as u64).saturating_add(1);
    let mut limited = decoder.take(cap_u64);
    let mut raw = Vec::new();
    limited.read_to_end(&mut raw)?;
    if raw.len() > MAX_SNAPSHOT_FILTERS_RAW_BYTES {
        return Err(SnapshotError::FiltersTooLarge {
            limit: MAX_SNAPSHOT_FILTERS_RAW_BYTES,
        });
    }
    parse_filters_raw(&raw)
}

fn parse_filters_raw(raw: &[u8]) -> Result<Vec<(SegmentId, Vec<u8>)>, SnapshotError> {
    if raw.len() < 16 {
        return Err(SnapshotError::CorruptFilters("truncated filter bundle"));
    }
    if &raw[..8] != SNAPSHOT_FILTERS_MAGIC {
        return Err(SnapshotError::CorruptFilters("invalid ENOFILT1 magic"));
    }
    let payload_end = raw.len() - 4;
    let stored_crc = u32::from_be_bytes([
        raw[payload_end],
        raw[payload_end + 1],
        raw[payload_end + 2],
        raw[payload_end + 3],
    ]);
    if crc32c::crc32c(&raw[..payload_end]) != stored_crc {
        return Err(SnapshotError::CorruptFilters(
            "filter bundle crc32c mismatch",
        ));
    }
    let count = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count.min(4_096));
    let mut prev_id: Option<u64> = None;
    for _ in 0..count {
        if pos.saturating_add(12) > payload_end {
            return Err(SnapshotError::CorruptFilters("truncated filter header"));
        }
        let seg_id = u64::from_be_bytes([
            raw[pos],
            raw[pos + 1],
            raw[pos + 2],
            raw[pos + 3],
            raw[pos + 4],
            raw[pos + 5],
            raw[pos + 6],
            raw[pos + 7],
        ]);
        let len =
            u32::from_be_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]) as usize;
        pos += 12;
        if let Some(prev) = prev_id
            && seg_id <= prev
        {
            return Err(SnapshotError::CorruptFilters(
                "filter entries not strictly sorted by seg_id",
            ));
        }
        prev_id = Some(seg_id);
        let Some(end) = pos.checked_add(len) else {
            return Err(SnapshotError::CorruptFilters("filter length overflow"));
        };
        if end > payload_end {
            return Err(SnapshotError::CorruptFilters("truncated filter blob"));
        }
        out.push((SegmentId(seg_id), raw[pos..end].to_vec()));
        pos = end;
    }
    if pos != payload_end {
        return Err(SnapshotError::CorruptFilters(
            "unexpected trailing bytes in filter bundle",
        ));
    }
    Ok(out)
}

/// Writes a versioned snapshot bundle under `output_root/snapshots/gen-{generation:016x}/`
/// plus `output_root/snapshots/latest.json`, optionally signing `snapshot.json`'s SHA-256.
pub fn write_snapshot_bundle(
    manifest: &ManifestDb,
    output_root: &Path,
    prev_checkpoint_override: Option<[u8; 32]>,
    signer: Option<SnapshotSigner<'_>>,
) -> Result<SnapshotBundleReport, SnapshotError> {
    fs::create_dir_all(output_root)?;
    let data = manifest.snapshot_with_filters()?;
    let mut snapshot = data.snapshot;
    let filters_zst = encode_filters_zst(&data.segment_filters)?;
    let filters_sha256: [u8; 32] = Sha256::digest(&filters_zst).into();

    let gen_dir = format!("snapshots/gen-{:016x}", snapshot.generation);
    let snapshot_rel = format!("{gen_dir}/snapshot.json");
    let filters_rel = format!("{gen_dir}/snapshot.filters.zst");
    let sig_rel = format!("{gen_dir}/snapshot.sig");

    snapshot.filters_rel_path = Some(filters_rel.clone());
    snapshot.filters_sha256 = Some(filters_sha256);
    snapshot.prev_checkpoint_sha256 = prev_checkpoint_override.or(data.last_snapshot_sha256);
    validate_snapshot_paths(&snapshot)?;

    let snapshot_json = serde_json::to_vec_pretty(&snapshot)?;
    let snapshot_sha256: [u8; 32] = Sha256::digest(&snapshot_json).into();

    let filters_path = write_file_atomic_under(output_root, &filters_rel, &filters_zst)?;
    let snapshot_path = write_file_atomic_under(output_root, &snapshot_rel, &snapshot_json)?;
    let (sig_path, sig_rel_opt) = if let Some(sign_fn) = signer {
        let sig = sign_fn(&snapshot_sha256)?;
        let path = write_file_atomic_under(output_root, &sig_rel, &sig)?;
        (Some(path), Some(sig_rel))
    } else {
        (None, None)
    };

    let pointer = LatestSnapshotPointer {
        generation: snapshot.generation,
        epoch: snapshot.epoch,
        snapshot_rel_path: snapshot_rel,
        snapshot_sha256,
        filters_rel_path: Some(filters_rel),
        filters_sha256: Some(filters_sha256),
        sig_rel_path: sig_rel_opt,
        prev_checkpoint_sha256: snapshot.prev_checkpoint_sha256,
    };
    validate_latest_pointer_paths(&pointer)?;
    let pointer_json = serde_json::to_vec_pretty(&pointer)?;
    let latest_path =
        write_file_atomic_under(output_root, DEFAULT_LATEST_SNAPSHOT_KEY, &pointer_json)?;
    let _ = manifest.set_last_snapshot_sha256(snapshot_sha256);

    Ok(SnapshotBundleReport {
        generation: snapshot.generation,
        epoch: snapshot.epoch,
        snapshot_sha256,
        filters_sha256: Some(filters_sha256),
        segments: snapshot.segments.len(),
        packs: snapshot.packs.len(),
        dicts: snapshot.dicts.len(),
        filters: data.segment_filters.len(),
        signed: sig_path.is_some(),
        prev_checkpoint_sha256: snapshot.prev_checkpoint_sha256,
        snapshot_path,
        filters_path: Some(filters_path),
        sig_path,
        latest_path: Some(latest_path),
    })
}

/// Publishes a versioned snapshot bundle directly to a remote [`ObjectBackend`],
/// uploading `snapshot.filters.zst`, `snapshot.json`, optional `snapshot.sig`, and `latest.json` last.
#[cfg(feature = "mesh")]
pub async fn publish_snapshot_bundle(
    manifest: &ManifestDb,
    backend: &Arc<dyn ObjectBackend>,
    prev_checkpoint_override: Option<[u8; 32]>,
    signer: Option<SnapshotSigner<'_>>,
) -> Result<LatestSnapshotPointer, SnapshotError> {
    let data = manifest.snapshot_with_filters()?;
    let mut snapshot = data.snapshot;
    let filters_zst = encode_filters_zst(&data.segment_filters)?;
    let filters_sha256: [u8; 32] = Sha256::digest(&filters_zst).into();

    let gen_dir = format!("snapshots/gen-{:016x}", snapshot.generation);
    let snapshot_rel = format!("{gen_dir}/snapshot.json");
    let filters_rel = format!("{gen_dir}/snapshot.filters.zst");
    let sig_rel = format!("{gen_dir}/snapshot.sig");

    snapshot.filters_rel_path = Some(filters_rel.clone());
    snapshot.filters_sha256 = Some(filters_sha256);
    snapshot.prev_checkpoint_sha256 = prev_checkpoint_override.or(data.last_snapshot_sha256);
    validate_snapshot_paths(&snapshot)?;

    let snapshot_json = serde_json::to_vec_pretty(&snapshot)?;
    let snapshot_sha256: [u8; 32] = Sha256::digest(&snapshot_json).into();

    let filters_key = ObjectKey::try_from(filters_rel.as_str())?;
    backend
        .put(&filters_key, &filters_zst, filters_sha256)
        .await?;

    let snap_key = ObjectKey::try_from(snapshot_rel.as_str())?;
    backend
        .put(&snap_key, &snapshot_json, snapshot_sha256)
        .await?;

    let sig_rel_opt = if let Some(sign_fn) = signer {
        let sig = sign_fn(&snapshot_sha256)?;
        let sig_sha: [u8; 32] = Sha256::digest(sig).into();
        let sig_key = ObjectKey::try_from(sig_rel.as_str())?;
        backend.put(&sig_key, &sig, sig_sha).await?;
        Some(sig_rel)
    } else {
        None
    };

    let pointer = LatestSnapshotPointer {
        generation: snapshot.generation,
        epoch: snapshot.epoch,
        snapshot_rel_path: snapshot_rel,
        snapshot_sha256,
        filters_rel_path: Some(filters_rel),
        filters_sha256: Some(filters_sha256),
        sig_rel_path: sig_rel_opt,
        prev_checkpoint_sha256: snapshot.prev_checkpoint_sha256,
    };
    validate_latest_pointer_paths(&pointer)?;
    let pointer_json = serde_json::to_vec_pretty(&pointer)?;
    let pointer_sha: [u8; 32] = Sha256::digest(&pointer_json).into();
    let latest_key = ObjectKey::try_from(DEFAULT_LATEST_SNAPSHOT_KEY)?;
    backend.put(&latest_key, &pointer_json, pointer_sha).await?;
    let _ = manifest.set_last_snapshot_sha256(snapshot_sha256);
    Ok(pointer)
}

/// Verifies a snapshot bundle directory (or root containing `snapshots/latest.json`) using a
/// caller-supplied Ed25519 signature verifier.
pub fn verify_snapshot_bundle_with<V>(
    bundle_or_root: &Path,
    public_key: Option<&[u8; 32]>,
    verify_sig: V,
) -> Result<SnapshotBundleReport, SnapshotError>
where
    V: Fn(&[u8; 32], &[u8; 32], &[u8; 64]) -> Result<(), SnapshotError>,
{
    let (bundle_dir, latest_ptr, latest_path) = resolve_bundle_dir(bundle_or_root)?;
    let snapshot_path = bundle_dir.join("snapshot.json");
    let snapshot_json = read_regular_file_under(&bundle_dir, "snapshot.json")?;
    let snapshot_sha256: [u8; 32] = Sha256::digest(&snapshot_json).into();

    if let Some(ref ptr) = latest_ptr
        && ptr.snapshot_sha256 != snapshot_sha256
    {
        return Err(SnapshotError::ChecksumMismatch {
            path: snapshot_path.display().to_string(),
        });
    }

    let (signed, sig_path) =
        verify_bundle_signature(&bundle_dir, &snapshot_sha256, public_key, &verify_sig)?;

    let snapshot: ManifestSnapshot = serde_json::from_slice(&snapshot_json)?;
    validate_snapshot_paths(&snapshot)?;
    if let Some(ref ptr) = latest_ptr {
        verify_pointer_matches_snapshot(ptr, &snapshot, &snapshot_path.display().to_string())?;
    }

    let (filters_count, filters_path) = verify_bundle_filters(&bundle_dir, &snapshot)?;

    Ok(SnapshotBundleReport {
        generation: snapshot.generation,
        epoch: snapshot.epoch,
        snapshot_sha256,
        filters_sha256: snapshot.filters_sha256,
        segments: snapshot.segments.len(),
        packs: snapshot.packs.len(),
        dicts: snapshot.dicts.len(),
        filters: filters_count,
        signed,
        prev_checkpoint_sha256: snapshot.prev_checkpoint_sha256,
        snapshot_path,
        filters_path,
        sig_path,
        latest_path,
    })
}

/// Verifies a snapshot bundle directory using built-in `ring` Ed25519 verification when `mesh` is enabled.
pub fn verify_snapshot_bundle(
    bundle_or_root: &Path,
    public_key: Option<&[u8; 32]>,
) -> Result<SnapshotBundleReport, SnapshotError> {
    verify_snapshot_bundle_with(bundle_or_root, public_key, default_ed25519_verifier)
}

/// Verifies every `gen-*` snapshot bundle in `chain_dir` and checks `prev_checkpoint_sha256` continuity.
pub fn verify_snapshot_chain_with<V>(
    chain_dir: &Path,
    public_key: Option<&[u8; 32]>,
    verify_sig: V,
) -> Result<Vec<SnapshotBundleReport>, SnapshotError>
where
    V: Fn(&[u8; 32], &[u8; 32], &[u8; 64]) -> Result<(), SnapshotError>,
{
    let snapshots_dir = if chain_dir.join("snapshots").is_dir() {
        chain_dir.join("snapshots")
    } else {
        chain_dir.to_path_buf()
    };
    let mut gen_dirs = Vec::new();
    for entry in fs::read_dir(&snapshots_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("gen-"))
        {
            gen_dirs.push(entry.path());
        }
    }
    if gen_dirs.is_empty() {
        return Err(SnapshotError::Unsupported(format!(
            "no gen-* snapshot bundles found under {}",
            snapshots_dir.display()
        )));
    }
    let mut reports = Vec::with_capacity(gen_dirs.len());
    for dir in gen_dirs {
        reports.push(verify_snapshot_bundle_with(&dir, public_key, &verify_sig)?);
    }
    reports.sort_by_key(|r| r.generation);
    for pair in reports.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if curr.prev_checkpoint_sha256 != Some(prev.snapshot_sha256) {
            return Err(SnapshotError::BrokenChain {
                expected: hex_encode(&prev.snapshot_sha256),
                actual: curr.prev_checkpoint_sha256.map(|h| hex_encode(&h)),
            });
        }
    }
    let latest_file = snapshots_dir.join("latest.json");
    if fs::symlink_metadata(&latest_file).is_ok() {
        let raw = read_regular_file_under(&snapshots_dir, "latest.json")?;
        let ptr: LatestSnapshotPointer = serde_json::from_slice(&raw)?;
        validate_latest_pointer_paths(&ptr)?;
        if let Some(last) = reports.last()
            && (ptr.generation != last.generation
                || ptr.epoch != last.epoch
                || ptr.snapshot_sha256 != last.snapshot_sha256
                || ptr.filters_sha256 != last.filters_sha256
                || ptr.prev_checkpoint_sha256 != last.prev_checkpoint_sha256)
        {
            return Err(SnapshotError::ChecksumMismatch {
                path: latest_file.display().to_string(),
            });
        }
    }
    Ok(reports)
}

/// Verifies a directory of chained snapshot bundles using built-in `ring` Ed25519 verification (`mesh`).
pub fn verify_snapshot_chain(
    chain_dir: &Path,
    public_key: Option<&[u8; 32]>,
) -> Result<Vec<SnapshotBundleReport>, SnapshotError> {
    verify_snapshot_chain_with(chain_dir, public_key, default_ed25519_verifier)
}

fn default_ed25519_verifier(
    public_key: &[u8; 32],
    snapshot_json_sha256: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), SnapshotError> {
    #[cfg(feature = "mesh")]
    {
        verify_ed25519_snapshot_sig(public_key, snapshot_json_sha256, signature)
    }
    #[cfg(not(feature = "mesh"))]
    {
        let _ = (public_key, snapshot_json_sha256, signature);
        Err(SnapshotError::Unsupported(
            "ed25519 verification requires mesh feature or verify_snapshot_bundle_with".to_owned(),
        ))
    }
}

fn resolve_bundle_dir(
    bundle_or_root: &Path,
) -> Result<(PathBuf, Option<LatestSnapshotPointer>, Option<PathBuf>), SnapshotError> {
    if fs::symlink_metadata(bundle_or_root.join("snapshot.json")).is_ok() {
        return Ok((bundle_or_root.to_path_buf(), None, None));
    }
    let (latest_rel, latest_path) =
        if fs::symlink_metadata(bundle_or_root.join(DEFAULT_LATEST_SNAPSHOT_KEY)).is_ok() {
            (
                DEFAULT_LATEST_SNAPSHOT_KEY,
                bundle_or_root.join(DEFAULT_LATEST_SNAPSHOT_KEY),
            )
        } else if fs::symlink_metadata(bundle_or_root.join("latest.json")).is_ok() {
            ("latest.json", bundle_or_root.join("latest.json"))
        } else {
            return Err(SnapshotError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no snapshot.json or latest.json under {}",
                    bundle_or_root.display()
                ),
            )));
        };
    let raw = read_regular_file_under(bundle_or_root, latest_rel)?;
    let ptr: LatestSnapshotPointer = serde_json::from_slice(&raw)?;
    validate_latest_pointer_paths(&ptr)?;
    let root = if latest_path.ends_with(DEFAULT_LATEST_SNAPSHOT_KEY) {
        bundle_or_root
    } else {
        bundle_or_root.parent().unwrap_or(bundle_or_root)
    };
    let snap_abs = root.join(&ptr.snapshot_rel_path);
    ensure_no_symlink_under(root, &snap_abs)?;
    let bundle_dir = snap_abs
        .parent()
        .ok_or_else(|| SnapshotError::InvalidPath(ptr.snapshot_rel_path.clone()))?
        .to_path_buf();
    Ok((bundle_dir, Some(ptr), Some(latest_path)))
}

fn verify_bundle_filters(
    bundle_dir: &Path,
    snapshot: &ManifestSnapshot,
) -> Result<(usize, Option<PathBuf>), SnapshotError> {
    let Some(expected_sha) = snapshot.filters_sha256 else {
        if snapshot.filters_rel_path.is_some() {
            return Err(SnapshotError::CorruptFilters(
                "snapshot filters_rel_path missing required filters_sha256",
            ));
        }
        return Ok((0, None));
    };
    let filters_file = bundle_dir.join("snapshot.filters.zst");
    let bytes = read_regular_file_under(bundle_dir, "snapshot.filters.zst")?;
    let entries = decode_filters_zst(&bytes, Some(expected_sha))?;
    Ok((entries.len(), Some(filters_file)))
}

fn verify_bundle_signature<V>(
    bundle_dir: &Path,
    snapshot_sha256: &[u8; 32],
    public_key: Option<&[u8; 32]>,
    verify_sig: &V,
) -> Result<(bool, Option<PathBuf>), SnapshotError>
where
    V: Fn(&[u8; 32], &[u8; 32], &[u8; 64]) -> Result<(), SnapshotError>,
{
    let sig_file = bundle_dir.join("snapshot.sig");
    let sig_bytes = match read_regular_file_under(bundle_dir, "snapshot.sig") {
        Ok(bytes) => Some(bytes),
        Err(SnapshotError::Io(err)) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let Some(raw) = sig_bytes else {
        if public_key.is_some() {
            return Err(SnapshotError::MissingSignature);
        }
        return Ok((false, None));
    };
    let sig: [u8; 64] = raw.try_into().map_err(|_| {
        SnapshotError::InvalidSignature("signature file must be exactly 64 bytes".to_owned())
    })?;
    if let Some(pk) = public_key {
        verify_sig(pk, snapshot_sha256, &sig)?;
    }
    Ok((true, Some(sig_file)))
}

/// Creates a zero-copy hardlink branch of `src_dir` + `manifest` into `target_dir`.
///
/// Never copies live `manifest.db-wal` or `manifest.db-shm`; captures a consistent deferred
/// read snapshot and seeds a fresh `target_dir/manifest.db`.
pub fn branch_from_manifest(
    src_dir: &Path,
    manifest: &ManifestDb,
    target_dir: &Path,
    options: BranchOptions,
    min_max_assigned_seq: Option<u64>,
) -> Result<BranchReport, SnapshotError> {
    fs::create_dir_all(target_dir)?;
    prepare_clean_target_manifest(target_dir, options.force)?;

    let mut data = manifest.snapshot_with_filters()?;
    if let Some(min_seq) = min_max_assigned_seq {
        let cur = data.snapshot.max_assigned_seq.unwrap_or(0);
        data.snapshot.max_assigned_seq = Some(cur.max(min_seq));
    }
    validate_snapshot_paths(&data.snapshot)?;

    let mut report = BranchReport {
        generation: data.snapshot.generation,
        max_assigned_seq: data.snapshot.max_assigned_seq.unwrap_or(0),
        ..BranchReport::default()
    };
    let mut any_remote_replica = false;

    for dict in &data.snapshot.dicts {
        if dict.replicas & !REPLICA_BIT_LOCAL != 0 {
            any_remote_replica = true;
        }
        match link_or_copy_object(src_dir, target_dir, &dict.rel_path, dict.replicas, options)? {
            LinkOutcome::Linked => report.dicts_linked += 1,
            LinkOutcome::Copied => report.dicts_copied += 1,
            LinkOutcome::RemoteOnly => report.dicts_remote_only += 1,
        }
    }
    for seg in &data.snapshot.segments {
        if seg.replicas & !REPLICA_BIT_LOCAL != 0 {
            any_remote_replica = true;
        }
        match link_or_copy_object(src_dir, target_dir, &seg.rel_path, seg.replicas, options)? {
            LinkOutcome::Linked => report.segments_linked += 1,
            LinkOutcome::Copied => report.segments_copied += 1,
            LinkOutcome::RemoteOnly => report.segments_remote_only += 1,
        }
    }
    for pack in &data.snapshot.packs {
        if pack.replicas & !REPLICA_BIT_LOCAL != 0 {
            any_remote_replica = true;
        }
        match link_or_copy_object(src_dir, target_dir, &pack.rel_path, pack.replicas, options)? {
            LinkOutcome::Linked => report.packs_linked += 1,
            LinkOutcome::Copied => report.packs_copied += 1,
            LinkOutcome::RemoteOnly => report.packs_remote_only += 1,
        }
    }

    let any_remote_only = report.segments_remote_only > 0
        || report.packs_remote_only > 0
        || report.dicts_remote_only > 0;
    let delete_remote_allowed =
        !options.hybrid_readonly_remote && !any_remote_replica && !any_remote_only;
    report.delete_remote_allowed = delete_remote_allowed;

    let dst_manifest = ManifestDb::open(
        &target_dir.join("manifest.db"),
        data.snapshot.partition,
        data.snapshot.epoch.max(1),
    )?;
    dst_manifest.seed_from_snapshot(
        &data.snapshot,
        &data.segment_filters,
        &data.segment_pack_refs,
        delete_remote_allowed,
    )?;
    Ok(report)
}

/// Opens `src_dir/manifest.db` and creates a zero-copy archive branch in `target_dir`.
pub fn branch_from_data_dir(
    src_dir: &Path,
    target_dir: &Path,
    options: BranchOptions,
) -> Result<BranchReport, SnapshotError> {
    let manifest = ManifestDb::open_existing(src_dir.join("manifest.db"))?;
    branch_from_manifest(src_dir, &manifest, target_dir, options, None)
}

#[cfg(feature = "mesh")]
struct DeltaItem {
    rel_path: String,
    sha256: [u8; 32],
    size_bytes: u64,
}

#[cfg(feature = "mesh")]
struct DeltaPlan {
    reused: usize,
    direct: Vec<DeltaItem>,
    staged: Vec<DeltaItem>,
    desired_objects: HashMap<String, ([u8; 32], u64)>,
}

#[cfg(feature = "mesh")]
struct StagingDirGuard {
    path: PathBuf,
}

#[cfg(feature = "mesh")]
impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Synchronizes `target_dir` to the newest remote snapshot by transferring strictly `G2 \ G1`
/// verified by SHA-256 and `size_bytes`, staging colliding paths atomically, then reconciling
/// `manifest.db` (including `segment_pack_refs`) and pruning `G1 \ G2`.
#[cfg(feature = "mesh")]
pub async fn sync_snapshot_delta(
    backend: Arc<dyn ObjectBackend>,
    target_dir: &Path,
    options: SyncOptions,
) -> Result<SyncReport, SnapshotError> {
    validate_sync_target_root(target_dir)?;
    let target_snap = fetch_and_verify_remote_snapshot(&backend, &options).await?;

    let manifest_path = target_dir.join("manifest.db");
    let existing_snap = if manifest_path.exists() {
        let db = ManifestDb::open_existing(&manifest_path)?;
        Some(db.snapshot()?)
    } else {
        None
    };
    if let Some(ref cur) = existing_snap
        && target_snap.generation < cur.generation
    {
        return Err(SnapshotError::Rollback {
            existing: cur.generation,
            incoming: target_snap.generation,
        });
    }

    let filters = fetch_remote_snapshot_filters(&backend, &target_snap).await?;
    let mut existing_objects = HashMap::new();
    if let Some(ref cur) = existing_snap {
        collect_snapshot_objects(cur, &mut existing_objects);
    }
    let plan = plan_delta_objects(target_dir, &existing_objects, &target_snap);
    let staging = if plan.staged.is_empty() {
        None
    } else {
        Some(create_staging_dir(target_dir)?)
    };

    let (objects_downloaded, bytes_downloaded) = transfer_planned_objects(
        backend,
        target_dir,
        staging.as_ref().map(|g| g.path.as_path()),
        &plan,
        options.concurrency.clamp(1, 32),
    )
    .await?;

    if let Some(ref guard) = staging {
        promote_staged_objects(&guard.path, target_dir, &plan.staged)?;
    }

    let reconciled = mark_snapshot_local_replicas(&target_snap);
    let manifest = ManifestDb::open(
        &manifest_path,
        reconciled.partition,
        reconciled.epoch.max(1),
    )?;
    manifest.seed_from_snapshot(
        &reconciled,
        &filters,
        &reconciled.segment_pack_refs,
        options.delete_remote_allowed,
    )?;

    let objects_removed = prune_stale_objects(target_dir, &existing_objects, &plan.desired_objects);
    Ok(SyncReport {
        from_generation: existing_snap.map(|s| s.generation),
        to_generation: reconciled.generation,
        objects_downloaded,
        bytes_downloaded,
        objects_reused: plan.reused,
        objects_removed,
    })
}

#[cfg(feature = "mesh")]
fn validate_sync_target_root(target_dir: &Path) -> Result<(), SnapshotError> {
    fs::create_dir_all(target_dir)?;
    for rel in [
        "manifest.db",
        "manifest.db-wal",
        "manifest.db-shm",
        "dicts",
        "blocks",
        "files",
        "files/packs",
    ] {
        ensure_no_symlink_under(target_dir, &target_dir.join(rel))?;
    }
    Ok(())
}

#[cfg(feature = "mesh")]
async fn fetch_and_verify_remote_snapshot(
    backend: &Arc<dyn ObjectBackend>,
    options: &SyncOptions,
) -> Result<ManifestSnapshot, SnapshotError> {
    let latest_key = ObjectKey::try_from(options.latest_key.as_str())?;
    let (latest_raw, _) = backend.get_all(&latest_key).await?;
    let pointer: LatestSnapshotPointer = serde_json::from_slice(&latest_raw)?;
    validate_latest_pointer_paths(&pointer)?;

    let snap_key = ObjectKey::try_from(pointer.snapshot_rel_path.as_str())?;
    let (snap_raw, _) = backend.get_all(&snap_key).await?;
    let snap_sha: [u8; 32] = Sha256::digest(&snap_raw).into();
    if snap_sha != pointer.snapshot_sha256 {
        return Err(SnapshotError::ChecksumMismatch {
            path: pointer.snapshot_rel_path,
        });
    }

    if let Some(pk) = options.snapshot_public_key {
        let sig_rel = pointer
            .sig_rel_path
            .as_deref()
            .ok_or(SnapshotError::MissingSignature)?;
        let sig_key = ObjectKey::try_from(sig_rel)?;
        let (sig_raw, _) = backend.get_all(&sig_key).await?;
        let sig: [u8; 64] = sig_raw.try_into().map_err(|_| {
            SnapshotError::InvalidSignature("signature must be 64 bytes".to_owned())
        })?;
        verify_ed25519_snapshot_sig(&pk, &snap_sha, &sig)?;
    }

    let target_snap: ManifestSnapshot = serde_json::from_slice(&snap_raw)?;
    validate_snapshot_paths(&target_snap)?;
    verify_pointer_matches_snapshot(&pointer, &target_snap, &pointer.snapshot_rel_path)?;
    Ok(target_snap)
}

#[cfg(feature = "mesh")]
async fn fetch_remote_snapshot_filters(
    backend: &Arc<dyn ObjectBackend>,
    snapshot: &ManifestSnapshot,
) -> Result<Vec<(SegmentId, Vec<u8>)>, SnapshotError> {
    let Some(filters_rel) = snapshot.filters_rel_path.as_deref() else {
        return Ok(Vec::new());
    };
    let expected_sha = snapshot
        .filters_sha256
        .ok_or(SnapshotError::CorruptFilters(
            "snapshot filters_rel_path missing required filters_sha256",
        ))?;
    let f_key = ObjectKey::try_from(filters_rel)?;
    let (f_raw, _) = backend.get_all(&f_key).await?;
    decode_filters_zst(&f_raw, Some(expected_sha))
}

#[cfg(feature = "mesh")]
fn plan_delta_objects(
    target_dir: &Path,
    existing_objects: &HashMap<String, ([u8; 32], u64)>,
    target_snap: &ManifestSnapshot,
) -> DeltaPlan {
    let mut desired_objects = HashMap::new();
    collect_snapshot_objects(target_snap, &mut desired_objects);

    let mut direct = Vec::new();
    let mut staged = Vec::new();
    let mut reused = 0usize;
    for (rel_path, &(sha256, size_bytes)) in &desired_objects {
        let in_g1 = existing_objects
            .get(rel_path)
            .is_some_and(|&(prev_sha, prev_size)| prev_sha == sha256 && prev_size == size_bytes);
        let abs = target_dir.join(rel_path);
        let existing_meta = fs::symlink_metadata(&abs).ok();
        let present_ok = in_g1
            && ensure_no_symlink_under(target_dir, &abs).is_ok()
            && existing_meta
                .as_ref()
                .is_some_and(|m| m.file_type().is_file() && m.len() == size_bytes);
        if present_ok {
            reused += 1;
            continue;
        }
        let item = DeltaItem {
            rel_path: rel_path.clone(),
            sha256,
            size_bytes,
        };
        if existing_objects.contains_key(rel_path) || existing_meta.is_some() {
            staged.push(item);
        } else {
            direct.push(item);
        }
    }
    DeltaPlan {
        reused,
        direct,
        staged,
        desired_objects,
    }
}

#[cfg(feature = "mesh")]
fn create_staging_dir(target_dir: &Path) -> Result<StagingDirGuard, SnapshotError> {
    let pid = std::process::id();
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = target_dir.join(format!(".enola-sync-stage-{pid}-{seq}"));
    fs::create_dir(&path)?;
    Ok(StagingDirGuard { path })
}

#[cfg(feature = "mesh")]
async fn transfer_planned_objects(
    backend: Arc<dyn ObjectBackend>,
    target_dir: &Path,
    staging_dir: Option<&Path>,
    plan: &DeltaPlan,
    concurrency: usize,
) -> Result<(usize, u64), SnapshotError> {
    let mut tasks = Vec::with_capacity(plan.direct.len() + plan.staged.len());
    for item in &plan.direct {
        tasks.push((
            target_dir.to_path_buf(),
            item.rel_path.clone(),
            item.sha256,
            item.size_bytes,
        ));
    }
    if let Some(stage_root) = staging_dir {
        for item in &plan.staged {
            tasks.push((
                stage_root.to_path_buf(),
                item.rel_path.clone(),
                item.sha256,
                item.size_bytes,
            ));
        }
    }
    download_delta_objects(backend, tasks, concurrency).await
}

#[cfg(feature = "mesh")]
fn promote_staged_objects(
    staging_dir: &Path,
    target_dir: &Path,
    staged: &[DeltaItem],
) -> Result<(), SnapshotError> {
    for item in staged {
        let src = staging_dir.join(&item.rel_path);
        let dst = target_dir.join(&item.rel_path);
        if let Some(parent) = dst.parent() {
            create_dir_all_no_symlink(target_dir, parent)?;
        }
        ensure_no_symlink_under(target_dir, &dst)?;
        if let Ok(meta) = fs::symlink_metadata(&dst)
            && meta.file_type().is_dir()
        {
            return Err(SnapshotError::Io(io::Error::new(
                io::ErrorKind::IsADirectory,
                format!("refusing to overwrite directory {}", dst.display()),
            )));
        }
        fs::rename(&src, &dst)?;
        if let Some(parent) = dst.parent() {
            let _ = sync_dir(parent);
        }
    }
    Ok(())
}

#[cfg(feature = "mesh")]
fn mark_snapshot_local_replicas(snapshot: &ManifestSnapshot) -> ManifestSnapshot {
    let mut reconciled = snapshot.clone();
    for dict in &mut reconciled.dicts {
        dict.replicas |= REPLICA_BIT_LOCAL;
    }
    for seg in &mut reconciled.segments {
        seg.replicas |= REPLICA_BIT_LOCAL;
    }
    for pack in &mut reconciled.packs {
        pack.replicas |= REPLICA_BIT_LOCAL;
    }
    reconciled
}

#[cfg(feature = "mesh")]
fn prune_stale_objects(
    target_dir: &Path,
    existing_objects: &HashMap<String, ([u8; 32], u64)>,
    desired_objects: &HashMap<String, ([u8; 32], u64)>,
) -> usize {
    let mut objects_removed = 0usize;
    let desired_keys: HashSet<&str> = desired_objects.keys().map(String::as_str).collect();
    for stale_rel in existing_objects.keys() {
        if desired_keys.contains(stale_rel.as_str()) {
            continue;
        }
        let abs = target_dir.join(stale_rel);
        if ensure_no_symlink_under(target_dir, &abs).is_ok()
            && fs::symlink_metadata(&abs)
                .ok()
                .is_some_and(|m| m.file_type().is_file())
            && fs::remove_file(&abs).is_ok()
        {
            objects_removed += 1;
        }
    }
    objects_removed
}

#[cfg(feature = "mesh")]
fn collect_snapshot_objects(snap: &ManifestSnapshot, out: &mut HashMap<String, ([u8; 32], u64)>) {
    for d in &snap.dicts {
        out.insert(d.rel_path.clone(), (d.sha256, d.size_bytes));
    }
    for s in &snap.segments {
        out.insert(s.rel_path.clone(), (s.sha256, s.size_bytes));
    }
    for p in &snap.packs {
        out.insert(p.rel_path.clone(), (p.sha256, p.size_bytes));
    }
}

#[cfg(feature = "mesh")]
async fn download_delta_objects(
    backend: Arc<dyn ObjectBackend>,
    items: Vec<(PathBuf, String, [u8; 32], u64)>,
    concurrency: usize,
) -> Result<(usize, u64), SnapshotError> {
    if items.is_empty() {
        return Ok((0, 0));
    }
    let mut set: tokio::task::JoinSet<Result<u64, SnapshotError>> = tokio::task::JoinSet::new();
    let mut pending = items.into_iter();

    let spawn_one = |set: &mut tokio::task::JoinSet<Result<u64, SnapshotError>>,
                     dst_root: PathBuf,
                     rel_path: String,
                     sha256: [u8; 32],
                     expected_size: u64| {
        let b = Arc::clone(&backend);
        set.spawn(async move {
            let key = ObjectKey::try_from(rel_path.as_str())?;
            let (bytes, _) = b.get_all(&key).await?;
            let actual_len = bytes.len() as u64;
            if actual_len != expected_size {
                return Err(SnapshotError::SizeMismatch {
                    path: rel_path,
                    expected: expected_size,
                    actual: actual_len,
                });
            }
            let actual_sha: [u8; 32] = Sha256::digest(&bytes).into();
            if actual_sha != sha256 {
                return Err(SnapshotError::ChecksumMismatch { path: rel_path });
            }
            tokio::task::spawn_blocking(move || {
                write_file_atomic_under(&dst_root, &rel_path, &bytes)
            })
            .await
            .map_err(|err| SnapshotError::Io(io::Error::other(err.to_string())))??;
            Ok(actual_len)
        });
    };

    for (dst_root, rel, sha, size) in pending.by_ref().take(concurrency) {
        spawn_one(&mut set, dst_root, rel, sha, size);
    }

    let mut count = 0usize;
    let mut total_bytes = 0u64;
    while let Some(joined) = set.join_next().await {
        let res = match joined {
            Ok(inner) => inner,
            Err(err) => Err(SnapshotError::Io(io::Error::other(err.to_string()))),
        };
        match res {
            Ok(n) => {
                count += 1;
                total_bytes = total_bytes.saturating_add(n);
            }
            Err(err) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(err);
            }
        }
        if let Some((dst_root, rel, sha, size)) = pending.next() {
            spawn_one(&mut set, dst_root, rel, sha, size);
        }
    }
    Ok((count, total_bytes))
}

fn prepare_clean_target_manifest(target_dir: &Path, force: bool) -> Result<(), SnapshotError> {
    for rel in [
        "manifest.db",
        "manifest.db-wal",
        "manifest.db-shm",
        "dicts",
        "blocks",
        "files",
        "files/packs",
    ] {
        ensure_no_symlink_under(target_dir, &target_dir.join(rel))?;
    }
    let manifest_path = target_dir.join("manifest.db");
    if manifest_path.exists() {
        if !force {
            return Err(SnapshotError::TargetExists(manifest_path));
        }
        let _ = fs::remove_file(&manifest_path);
        let _ = fs::remove_file(target_dir.join("manifest.db-wal"));
        let _ = fs::remove_file(target_dir.join("manifest.db-shm"));
    }
    Ok(())
}

fn link_or_copy_object(
    src_dir: &Path,
    target_dir: &Path,
    rel_path: &str,
    replicas: u64,
    options: BranchOptions,
) -> Result<LinkOutcome, SnapshotError> {
    let src_abs = src_dir.join(rel_path);
    ensure_no_symlink_under(src_dir, &src_abs)?;
    let meta = match fs::symlink_metadata(&src_abs) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound && replicas & REPLICA_BIT_LOCAL == 0 => {
            return Ok(LinkOutcome::RemoteOnly);
        }
        Err(err) => return Err(SnapshotError::Io(err)),
    };
    if !meta.file_type().is_file() {
        return Err(SnapshotError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to branch non-regular file {}", src_abs.display()),
        )));
    }
    let dst_abs = target_dir.join(rel_path);
    if let Some(parent) = dst_abs.parent() {
        create_dir_all_no_symlink(target_dir, parent)?;
    }
    ensure_no_symlink_under(target_dir, &dst_abs)?;
    if let Ok(dst_meta) = fs::symlink_metadata(&dst_abs) {
        if dst_meta.file_type().is_symlink() {
            return Err(SnapshotError::Symlink(dst_abs));
        }
        if options.force && dst_meta.file_type().is_file() {
            fs::remove_file(&dst_abs)?;
        }
    }
    match fs::hard_link(&src_abs, &dst_abs) {
        Ok(()) => Ok(LinkOutcome::Linked),
        Err(err) if is_cross_device_error(&err) => {
            if !options.allow_cross_device_copy {
                return Err(SnapshotError::CrossDeviceHardLink {
                    src: src_abs,
                    dst: dst_abs,
                });
            }
            copy_file_atomic(&src_abs, &dst_abs)?;
            Ok(LinkOutcome::Copied)
        }
        Err(err) => Err(SnapshotError::Io(err)),
    }
}

fn is_cross_device_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<(), SnapshotError> {
    let pid = std::process::id();
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = dst.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = dst.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
    let copy_res = (|| -> io::Result<()> {
        let mut reader = File::open(src)?;
        let mut writer = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(err));
    }
    if let Some(parent) = dst.parent() {
        let _ = sync_dir(parent);
    }
    Ok(())
}
