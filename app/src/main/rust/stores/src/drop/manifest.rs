//! Strict validation of a Drop install manifest into a download/install plan.
//!
//! The manifest is fully validated before any file is created. A plan is bound
//! to one manifest fingerprint; resumed jobs must match it.

use super::{hex_lower, parse_hex32, DropError, DropResult};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

/// One contiguous run of bytes inside a chunk that lands in a final game file.
#[derive(Clone)]
pub struct Fragment {
    pub path: String,
    /// Byte offset of this run inside the final file.
    pub start: u64,
    pub length: u64,
    pub permissions: u32,
    /// True when this chunk's manifest version owns `path` in `fileList`.
    pub write: bool,
}

/// One encrypted chunk. `length` is the sum of its fragment lengths and is the
/// exact number of plaintext bytes a download must produce.
#[derive(Clone)]
pub struct ChunkPlan {
    pub version_id: String,
    pub chunk_id: String,
    pub key: [u8; 16],
    pub iv: [u8; 16],
    pub digest: [u8; 32],
    pub length: u64,
    pub fragments: Vec<Fragment>,
}

impl ChunkPlan {
    /// Absolute fragment boundaries inside the chunk plaintext, in order.
    pub fn spans(&self) -> Vec<(u64, u64, &Fragment)> {
        let mut out = Vec::with_capacity(self.fragments.len());
        let mut at = 0u64;
        for f in &self.fragments {
            out.push((at, at + f.length, f));
            at += f.length;
        }
        out
    }
}

#[derive(Clone)]
pub struct FilePlan {
    pub path: String,
    pub size: u64,
    pub version_id: String,
}

pub struct InstallPlan {
    pub fingerprint: String,
    /// Bytes of plaintext that end up in the installed files.
    pub install_bytes: u64,
    /// Bytes the depot will serve (ciphertext length equals plaintext length).
    pub download_bytes: u64,
    pub chunks: Vec<ChunkPlan>,
    pub files: Vec<FilePlan>,
    /// Sizes the server declared, kept for a visible mismatch warning.
    pub declared_install_bytes: Option<u64>,
    pub declared_download_bytes: Option<u64>,
    pub versions: Vec<String>,
}

impl InstallPlan {
    pub fn chunk(&self, version_id: &str, chunk_id: &str) -> Option<&ChunkPlan> {
        self.chunks
            .iter()
            .find(|c| c.version_id == version_id && c.chunk_id == chunk_id)
    }
}

impl fmt::Debug for InstallPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallPlan")
            .field("fingerprint", &self.fingerprint)
            .field("install_bytes", &self.install_bytes)
            .field("download_bytes", &self.download_bytes)
            .field("chunks", &self.chunks.len())
            .field("files", &self.files.len())
            .field("versions", &self.versions)
            .finish()
    }
}

fn manifest_err(msg: impl Into<String>) -> DropError {
    DropError::Manifest(msg.into())
}

fn as_u64(v: &serde_json::Value, what: &str) -> DropResult<u64> {
    v.as_u64()
        .ok_or_else(|| manifest_err(format!("{what} is not a non-negative integer")))
}

fn as_string<'a>(v: &'a serde_json::Value, what: &str) -> DropResult<&'a str> {
    v.as_str()
        .ok_or_else(|| manifest_err(format!("{what} is not a string")))
}

fn fixed16(v: &serde_json::Value, what: &str) -> DropResult<[u8; 16]> {
    let arr = v
        .as_array()
        .ok_or_else(|| manifest_err(format!("{what} is not an array")))?;
    if arr.len() != 16 {
        return Err(manifest_err(format!("{what} must hold 16 bytes")));
    }
    let mut out = [0u8; 16];
    for (i, item) in arr.iter().enumerate() {
        let n = item
            .as_u64()
            .ok_or_else(|| manifest_err(format!("{what} contains a non-integer")))?;
        if n > 255 {
            return Err(manifest_err(format!("{what} contains a byte above 255")));
        }
        out[i] = n as u8;
    }
    Ok(out)
}

fn checked_add(a: u64, b: u64, what: &str) -> DropResult<u64> {
    a.checked_add(b)
        .ok_or_else(|| manifest_err(format!("{what} overflows a 64-bit size")))
}

/// Validate and normalize a path from `fileList` or a fragment. Rejects the
/// escapes and ambiguities listed in the integration spec.
pub fn normalize_path(raw: &str) -> DropResult<String> {
    if raw.is_empty() {
        return Err(DropError::UnsafePath("empty path".into()));
    }
    if raw.len() > 4096 {
        return Err(DropError::UnsafePath("path is too long".into()));
    }
    if raw.contains('\0') {
        return Err(DropError::UnsafePath("path contains NUL".into()));
    }
    if raw.contains('\\') {
        return Err(DropError::UnsafePath("path contains a backslash".into()));
    }
    if raw.starts_with('/') {
        return Err(DropError::UnsafePath("path is absolute".into()));
    }
    if raw.len() >= 2 && raw.as_bytes()[1] == b':' {
        return Err(DropError::UnsafePath("path has a drive letter".into()));
    }
    if raw.contains(':') {
        return Err(DropError::UnsafePath("path contains a colon".into()));
    }
    let mut normalized = String::with_capacity(raw.len());
    for (i, segment) in raw.split('/').enumerate() {
        if i > 0 {
            normalized.push('/');
        }
        if segment.is_empty() {
            return Err(DropError::UnsafePath("path has an empty segment".into()));
        }
        if segment == "." || segment == ".." {
            return Err(DropError::UnsafePath("path has a relative segment".into()));
        }
        if segment.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
            return Err(DropError::UnsafePath("path has a control character".into()));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(DropError::UnsafePath(
                "path segment ends with a dot or space".into(),
            ));
        }
        let base = segment.split('.').next().unwrap_or(segment);
        if is_reserved_name(base) {
            return Err(DropError::UnsafePath(format!(
                "path uses the reserved name {base}"
            )));
        }
        if is_reserved_marker(segment) {
            return Err(DropError::UnsafePath(
                "path uses a name DroidDeck reserves".into(),
            ));
        }
        normalized.push_str(segment);
    }
    Ok(normalized)
}

fn is_reserved_name(base: &str) -> bool {
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) || is_numbered(&upper, "COM")
        || is_numbered(&upper, "LPT")
}

fn is_numbered(name: &str, prefix: &str) -> bool {
    name.len() == prefix.len() + 1
        && name.starts_with(prefix)
        && name.as_bytes()[prefix.len()].is_ascii_digit()
        && name.as_bytes()[prefix.len()] != b'0'
}

fn is_reserved_marker(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".chunks"
        || lower == ".gog_chunks"
        || lower.starts_with(".droiddeck")
        || lower.ends_with(".bhtmp")
        || lower.ends_with(".droiddeck-part")
}

pub fn parse_manifest(input: &str) -> DropResult<InstallPlan> {
    if input.len() > MAX_MANIFEST_BYTES {
        return Err(manifest_err("manifest is too large"));
    }
    let root: serde_json::Value =
        serde_json::from_str(input).map_err(|_| manifest_err("manifest is not valid JSON"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| manifest_err("manifest is not a JSON object"))?;

    let manifests = obj
        .get("manifests")
        .and_then(|v| v.as_object())
        .ok_or_else(|| manifest_err("manifest has no manifests object"))?;
    if manifests.is_empty() {
        return Err(manifest_err("manifest lists no versions"));
    }

    let file_list_obj = obj
        .get("fileList")
        .and_then(|v| v.as_object())
        .ok_or_else(|| manifest_err("manifest has no fileList"))?;

    let mut file_list: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_ci: BTreeSet<String> = BTreeSet::new();
    for (raw_path, version) in file_list_obj {
        let path = normalize_path(raw_path)?;
        if !seen_ci.insert(path.to_ascii_lowercase()) {
            return Err(DropError::UnsafePath(
                "fileList paths collide ignoring case".into(),
            ));
        }
        let version = version
            .as_str()
            .ok_or_else(|| manifest_err("fileList version is not a string"))?;
        if !manifests.contains_key(version) {
            return Err(manifest_err(format!(
                "fileList refers to unknown version {version}"
            )));
        }
        file_list.insert(path, version.to_string());
    }

    let mut versions: Vec<String> = manifests.keys().cloned().collect();
    versions.sort();

    let mut chunks: Vec<ChunkPlan> = Vec::new();
    let mut download_bytes = 0u64;
    let mut canonical = Canonical::new();

    for version_id in &versions {
        let version = manifests
            .get(version_id)
            .and_then(|v| v.as_object())
            .ok_or_else(|| manifest_err("a manifest version is not an object"))?;
        let key = fixed16(
            version
                .get("key")
                .ok_or_else(|| manifest_err("manifest version has no key"))?,
            "manifest key",
        )?;
        let declared_version = version
            .get("version")
            .map(|v| as_string(v, "manifest version id"))
            .transpose()?;
        if let Some(declared) = declared_version {
            if declared != version_id {
                return Err(manifest_err("manifest version key does not match its id"));
            }
        }
        let version_size = version
            .get("size")
            .map(|v| as_u64(v, "manifest version size"))
            .transpose()?;
        canonical.version(version_id, &key, version_size);

        let chunk_map = version
            .get("chunks")
            .and_then(|v| v.as_object())
            .ok_or_else(|| manifest_err("manifest version has no chunks"))?;
        let mut chunk_ids: Vec<String> = chunk_map.keys().cloned().collect();
        chunk_ids.sort();
        for chunk_id in &chunk_ids {
            let chunk = chunk_map
                .get(chunk_id)
                .and_then(|v| v.as_object())
                .ok_or_else(|| manifest_err("chunk is not an object"))?;
            let iv = fixed16(
                chunk
                    .get("iv")
                    .ok_or_else(|| manifest_err("chunk has no iv"))?,
                "chunk iv",
            )?;
            let checksum = chunk
                .get("checksum")
                .and_then(|v| v.as_str())
                .ok_or_else(|| manifest_err("chunk has no checksum"))?;
            let digest = parse_hex32(checksum)
                .ok_or_else(|| manifest_err("chunk checksum is not 64 hex characters"))?;
            let files = chunk
                .get("files")
                .and_then(|v| v.as_array())
                .ok_or_else(|| manifest_err("chunk has no files list"))?;
            let mut fragments = Vec::with_capacity(files.len());
            let mut length = 0u64;
            for file in files {
                let file = file
                    .as_object()
                    .ok_or_else(|| manifest_err("chunk file entry is not an object"))?;
                let raw_path = file
                    .get("filename")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| manifest_err("chunk fragment has no filename"))?;
                let path = normalize_path(raw_path)?;
                let start = as_u64(
                    file.get("start")
                        .ok_or_else(|| manifest_err("chunk fragment has no start"))?,
                    "fragment start",
                )?;
                let frag_len = as_u64(
                    file.get("length")
                        .ok_or_else(|| manifest_err("chunk fragment has no length"))?,
                    "fragment length",
                )?;
                checked_add(start, frag_len, "fragment end")?;
                let permissions = file
                    .get("permissions")
                    .map(|v| as_u64(v, "fragment permissions"))
                    .transpose()?
                    .unwrap_or(0) as u32;
                length = checked_add(length, frag_len, "chunk length")?;
                let write = file_list.get(&path) == Some(version_id);
                canonical.fragment(&path, start, frag_len, permissions);
                fragments.push(Fragment {
                    path,
                    start,
                    length: frag_len,
                    permissions,
                    write,
                });
            }
            canonical.chunk(&iv, &digest);
            download_bytes = checked_add(download_bytes, length, "download size")?;
            chunks.push(ChunkPlan {
                version_id: version_id.clone(),
                chunk_id: chunk_id.clone(),
                key,
                iv,
                digest,
                length,
                fragments,
            });
        }
    }

    let files = validate_files(&file_list, &chunks)?;
    let install_bytes = files
        .iter()
        .try_fold(0u64, |acc, f| checked_add(acc, f.size, "install size"))?;

    let declared_install_bytes = obj
        .get("installSize")
        .map(|v| as_u64(v, "installSize"))
        .transpose()?;
    let declared_download_bytes = obj
        .get("downloadSize")
        .map(|v| as_u64(v, "downloadSize"))
        .transpose()?;

    let fingerprint = hex_lower(&canonical.finish());
    Ok(InstallPlan {
        fingerprint,
        install_bytes,
        download_bytes,
        chunks,
        files,
        declared_install_bytes,
        declared_download_bytes,
        versions,
    })
}

/// Every final file must be covered exactly, with no gaps or overlaps, by the
/// fragments of the version that `fileList` assigns to it.
fn validate_files(
    file_list: &BTreeMap<String, String>,
    chunks: &[ChunkPlan],
) -> DropResult<Vec<FilePlan>> {
    let mut intervals: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    for path in file_list.keys() {
        intervals.insert(path.as_str(), Vec::new());
    }
    for chunk in chunks {
        for fragment in &chunk.fragments {
            if !fragment.write {
                continue;
            }
            let end = checked_add(fragment.start, fragment.length, "file fragment end")?;
            intervals
                .entry(fragment.path.as_str())
                .or_default()
                .push((fragment.start, end));
        }
    }
    let mut out = Vec::with_capacity(file_list.len());
    for (path, version) in file_list {
        let mut spans = intervals
            .remove(path.as_str())
            .ok_or_else(|| manifest_err("unreachable file list entry"))?;
        spans.sort_by_key(|s| s.0);
        let mut expected = 0u64;
        for (start, end) in &spans {
            if *start != expected {
                return Err(manifest_err(format!(
                    "file {path} has a gap or overlap at offset {expected}"
                )));
            }
            expected = *end;
        }
        if spans.is_empty() && expected != 0 {
            return Err(manifest_err("unreachable"));
        }
        out.push(FilePlan {
            path: path.clone(),
            size: expected,
            version_id: version.clone(),
        });
    }
    Ok(out)
}

/// Canonical, deterministic byte serialization used for the manifest
/// fingerprint. Object key order never matters; chunk file order does.
struct Canonical {
    hasher: Sha256,
}

impl Canonical {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn tag(&mut self, tag: &str) {
        self.hasher.update((tag.len() as u64).to_le_bytes());
        self.hasher.update(tag.as_bytes());
    }

    fn num(&mut self, n: u64) {
        self.hasher.update(n.to_le_bytes());
    }

    fn version(&mut self, id: &str, key: &[u8; 16], size: Option<u64>) {
        self.tag("V");
        self.tag(id);
        self.hasher.update(key);
        match size {
            Some(n) => {
                self.tag("s");
                self.num(n);
            }
            None => self.tag("n"),
        }
    }

    fn chunk(&mut self, iv: &[u8; 16], digest: &[u8; 32]) {
        self.tag("C");
        self.hasher.update(iv);
        self.hasher.update(digest);
    }

    fn fragment(&mut self, path: &str, start: u64, length: u64, permissions: u32) {
        self.tag("F");
        self.tag(path);
        self.num(start);
        self.num(length);
        self.num(permissions as u64);
    }

    fn finish(mut self) -> [u8; 32] {
        self.tag("END");
        let out = self.hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        bytes
    }
}
