//! Drop store protocol support: install-manifest validation and encrypted chunk
//! streaming. This is DroidDeck's own implementation of the publicly documented
//! Drop client/depot interfaces; no Drop source code is used. See
//! `docs/development/drop-cleanroom.md`.

pub mod download;
pub mod ffi;
pub mod manifest;

#[cfg(test)]
mod tests;

use std::fmt;

/// A typed failure from the Drop engine. The code is what crosses JNI; the
/// message is already free of keys, tokens and absolute host paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropError {
    Manifest(String),
    UnsafePath(String),
    Integrity(String),
    Network(String),
    Auth(String),
    Disk(String),
    Cancelled,
    Unsupported(String),
    Io(String),
}

impl DropError {
    pub fn code(&self) -> &'static str {
        match self {
            DropError::Manifest(_) => "MANIFEST",
            DropError::UnsafePath(_) => "UNSAFE_PATH",
            DropError::Integrity(_) => "INTEGRITY",
            DropError::Network(_) => "NETWORK",
            DropError::Auth(_) => "AUTH",
            DropError::Disk(_) => "DISK",
            DropError::Cancelled => "CANCELLED",
            DropError::Unsupported(_) => "UNSUPPORTED",
            DropError::Io(_) => "IO",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            DropError::Manifest(m)
            | DropError::UnsafePath(m)
            | DropError::Integrity(m)
            | DropError::Network(m)
            | DropError::Auth(m)
            | DropError::Disk(m)
            | DropError::Unsupported(m)
            | DropError::Io(m) => m,
            DropError::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for DropError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for DropError {}

pub type DropResult<T> = Result<T, DropError>;

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(text.as_bytes()[i * 2])?;
        let lo = hex_nibble(text.as_bytes()[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
