//! One-chunk streaming: verify, decrypt (AES-128 CTR64LE), SHA-256, and write
//! final files at validated offsets. Exactly one chunk per call; the caller
//! retries with a fresh token.

use super::manifest::{ChunkPlan, Fragment};
use super::{hex_lower, DropError, DropResult};
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

type Aes128Ctr64Le = ctr::Ctr64LE<Aes128>;

const READ_BUFFER: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct WrittenFragment {
    pub path: String,
    pub start: u64,
    pub length: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug)]
pub struct ChunkResult {
    pub verified_bytes: u64,
    pub written: Vec<WrittenFragment>,
}

#[derive(Clone)]
pub struct FragmentDigest {
    pub path: String,
    pub start: u64,
    pub length: u64,
    pub sha256: [u8; 32],
}

fn disk(e: std::io::Error) -> DropError {
    DropError::Disk(e.to_string())
}

fn unsafe_path(msg: impl Into<String>) -> DropError {
    DropError::UnsafePath(msg.into())
}

/// Resolve a validated relative path under `root`, rejecting symlinks in every
/// component so a manifest can never write outside the install folder.
fn resolve_contained(root: &Path, rel: &str, create_dirs: bool) -> DropResult<PathBuf> {
    let root = root
        .canonicalize()
        .map_err(|_| DropError::Disk("install root is unavailable".into()))?;
    let mut cur = root.clone();
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || part == "." || part == ".." {
            return Err(unsafe_path("path has a relative segment"));
        }
        let next = cur.join(part);
        if parts.peek().is_none() {
            if let Ok(meta) = std::fs::symlink_metadata(&next) {
                if meta.file_type().is_symlink() {
                    return Err(unsafe_path("target path is a symlink"));
                }
            }
            if !next.starts_with(&root) {
                return Err(unsafe_path("path escapes the install folder"));
            }
            return Ok(next);
        }
        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(unsafe_path("path component is a symlink"));
                }
                if !meta.is_dir() {
                    return Err(DropError::Disk("path component is not a folder".into()));
                }
            }
            Err(_) => {
                if create_dirs {
                    std::fs::create_dir(&next).map_err(disk)?;
                } else {
                    return Err(DropError::Disk("path component is missing".into()));
                }
            }
        }
        cur = next;
    }
    Err(unsafe_path("empty path"))
}

struct ActiveWrite {
    file: File,
    hasher: Sha256,
    path: String,
    start: u64,
    length: u64,
    consumed: u64,
}

fn open_active(root: &Path, fragment: &Fragment) -> DropResult<ActiveWrite> {
    let target = resolve_contained(root, &fragment.path, true)?;
    // Other chunks may already own bytes in this file, so never truncate it.
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&target)
        .map_err(disk)?;
    file.seek(SeekFrom::Start(fragment.start)).map_err(disk)?;
    Ok(ActiveWrite {
        file,
        hasher: Sha256::new(),
        path: fragment.path.clone(),
        start: fragment.start,
        length: fragment.length,
        consumed: 0,
    })
}

fn read_some<R: Read>(reader: &mut R, buf: &mut [u8]) -> DropResult<usize> {
    loop {
        match reader.read(buf) {
            Ok(0) => return Ok(0),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DropError::Network(e.to_string())),
        }
    }
}

/// Stream exactly one chunk from `reader`, decrypting and writing its final
/// fragments. Success is returned only after the whole plaintext digest
/// matches and every written file is synced to disk.
pub fn stream_chunk<R: Read>(
    chunk: &ChunkPlan,
    root: &Path,
    reader: &mut R,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64),
) -> DropResult<ChunkResult> {
    if chunk.length == 0 {
        return Err(DropError::Integrity("chunk is empty".into()));
    }
    let spans = chunk.spans();
    let mut cipher = Aes128Ctr64Le::new_from_slices(&chunk.key, &chunk.iv)
        .map_err(|_| DropError::Manifest("chunk key or iv is invalid".into()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; READ_BUFFER];
    let mut written: Vec<WrittenFragment> = Vec::new();
    let mut span_idx = 0usize;
    let mut active: Option<ActiveWrite> = None;
    let mut pos = 0u64;

    while pos < chunk.length {
        if cancel.load(Ordering::Relaxed) {
            return Err(DropError::Cancelled);
        }
        let want = ((chunk.length - pos).min(buf.len() as u64)) as usize;
        let n = read_some(reader, &mut buf[..want])?;
        if n == 0 {
            return Err(DropError::Integrity("chunk ended early".into()));
        }
        cipher.apply_keystream(&mut buf[..n]);
        hasher.update(&buf[..n]);

        let mut off = 0usize;
        while off < n {
            while span_idx < spans.len() {
                let (abs_start, abs_end, _) = &spans[span_idx];
                let abs = pos + off as u64;
                if abs >= *abs_end {
                    span_idx += 1;
                    continue;
                }
                if abs < *abs_start {
                    return Err(DropError::Integrity("fragment boundary mismatch".into()));
                }
                break;
            }
            if span_idx >= spans.len() {
                return Err(DropError::Integrity("chunk has extra bytes".into()));
            }
            let (_abs_start, abs_end, fragment) = &spans[span_idx];
            let abs = pos + off as u64;
            let take = ((*abs_end - abs).min((n - off) as u64)) as usize;
            if fragment.write && take > 0 {
                if active.is_none() {
                    active = Some(open_active(root, fragment)?);
                }
                let writer = active.as_mut().expect("writer just opened");
                writer.file.write_all(&buf[off..off + take]).map_err(disk)?;
                writer.hasher.update(&buf[off..off + take]);
                writer.consumed += take as u64;
            }
            off += take;
            if pos + off as u64 == *abs_end {
                if let Some(writer) = active.take() {
                    writer.file.sync_all().map_err(disk)?;
                    let digest = writer.hasher.finalize();
                    let mut sha = [0u8; 32];
                    sha.copy_from_slice(&digest);
                    written.push(WrittenFragment {
                        path: writer.path,
                        start: writer.start,
                        length: writer.length,
                        sha256: sha,
                    });
                }
                span_idx += 1;
            }
        }
        pos += n as u64;
        progress(pos);
    }

    while span_idx < spans.len() {
        let (abs_start, abs_end, _) = &spans[span_idx];
        if abs_start != abs_end {
            return Err(DropError::Integrity(
                "chunk ended with pending bytes".into(),
            ));
        }
        span_idx += 1;
    }
    if active.is_some() {
        return Err(DropError::Integrity("chunk ended mid-fragment".into()));
    }

    let digest = hasher.finalize();
    if digest.as_slice() != chunk.digest {
        return Err(DropError::Integrity(format!(
            "chunk SHA-256 mismatch (got {})",
            hex_lower(&digest)
        )));
    }
    Ok(ChunkResult {
        verified_bytes: chunk.length,
        written,
    })
}

/// Re-hash the fragments a previous run recorded for a chunk. A chunk whose
/// non-written fragments were dropped cannot be re-hashed as a whole, so this
/// validates exactly the bytes that were persisted.
pub fn validate_chunk(root: &Path, fragment_digests: &[FragmentDigest]) -> DropResult<bool> {
    let mut buf = vec![0u8; READ_BUFFER];
    for expected in fragment_digests {
        let target = match resolve_contained(root, &expected.path, false) {
            Ok(p) => p,
            Err(DropError::UnsafePath(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let mut file = match File::open(&target) {
            Ok(f) => f,
            Err(_) => return Ok(false),
        };
        let len = file.metadata().map_err(disk)?.len();
        if expected.start.saturating_add(expected.length) > len {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(expected.start)).map_err(disk)?;
        let mut hasher = Sha256::new();
        let mut left = expected.length;
        while left > 0 {
            let want = (left.min(buf.len() as u64)) as usize;
            let n = file.read(&mut buf[..want]).map_err(disk)?;
            if n == 0 {
                return Ok(false);
            }
            hasher.update(&buf[..n]);
            left -= n as u64;
        }
        if hasher.finalize().as_slice() != expected.sha256 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verify every final file has the exact planned length.
pub fn verify_files(files: &[super::manifest::FilePlan], root: &Path) -> DropResult<bool> {
    for file in files {
        let target = match resolve_contained(root, &file.path, false) {
            Ok(p) => p,
            Err(DropError::UnsafePath(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        match std::fs::metadata(&target) {
            Ok(meta) if meta.len() == file.size => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}
