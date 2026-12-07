use super::download::{self, FragmentDigest};
use super::manifest::{normalize_path, parse_manifest};
use super::DropError;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

type Aes128Ctr64Le = ctr::Ctr64LE<aes::Aes128>;

static DIRS: AtomicU32 = AtomicU32::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "droiddeck-drop-{}-{}-{}",
        std::process::id(),
        tag,
        DIRS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("temp root");
    path
}

fn key() -> Vec<u8> {
    (1u8..=16).collect()
}

fn iv() -> Vec<u8> {
    (101u8..=116).collect()
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn encrypt(plain: &[u8]) -> Vec<u8> {
    let mut cipher = Aes128Ctr64Le::new_from_slices(&key(), &iv()).expect("cipher");
    let mut out = plain.to_vec();
    cipher.apply_keystream(&mut out);
    out
}

fn encrypt_with(key: &[u8; 16], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let mut cipher = Aes128Ctr64Le::new_from_slices(key, iv).expect("cipher");
    let mut out = plain.to_vec();
    cipher.apply_keystream(&mut out);
    out
}

#[test]
fn ctr64le_matches_independent_reference_vector() {
    // AES-128-CTR with a 64-bit little-endian counter in the first eight IV
    // bytes. Reference produced with Python `cryptography` (AES-ECB over
    // LE(counter)||iv[8..]); the IV starts at u64::MAX so block 1 carries.
    let key: [u8; 16] = std::array::from_fn(|i| i as u8);
    let iv = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    let plain: Vec<u8> = (0..40).collect();
    let expected =
        "d19bc79b4d076c96a21290e725bc142f818d8c683c5e363f59eccbead31ab217ade4808ec61c0736";
    let actual = encrypt_with(&key, &iv, &plain);
    assert_eq!(
        actual
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        expected
    );

    let mut back = actual;
    let mut cipher = Aes128Ctr64Le::new_from_slices(&key, &iv).unwrap();
    cipher.apply_keystream(&mut back);
    assert_eq!(back, plain);
}

fn single_chunk_manifest(plain: &[u8], path: &str) -> String {
    json!({
        "manifests": {
            "v1": {
                "version": "v1",
                "size": plain.len(),
                "key": key(),
                "chunks": {
                    "c1": {
                        "iv": iv(),
                        "checksum": hex_digest(plain),
                        "files": [{
                            "filename": path,
                            "start": 0,
                            "length": plain.len(),
                            "permissions": 0o644,
                        }]
                    }
                }
            }
        },
        "fileList": { path: "v1" },
        "installSize": plain.len(),
        "downloadSize": plain.len(),
    })
    .to_string()
}

#[test]
fn rejects_unsafe_paths() {
    for bad in [
        "",
        "/etc/passwd",
        "../game.bin",
        "a/../../b",
        "a//b",
        "a/./b",
        "C:/game.bin",
        "a\\b",
        "a/b:stream",
        "CON",
        "con.txt",
        "aux",
        "COM1",
        "LPT9",
        "trailing.",
        "trailing ",
        ".droiddeck",
        ".chunks",
        "x.bhtmp",
        "bad\u{7f}name",
        "nul\0byte",
    ] {
        assert!(
            normalize_path(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

#[test]
fn accepts_plain_paths() {
    assert_eq!(normalize_path("game/bin/app").unwrap(), "game/bin/app");
    assert_eq!(normalize_path("data.bin").unwrap(), "data.bin");
    assert_eq!(normalize_path("a/console.bin").unwrap(), "a/console.bin");
    assert_eq!(normalize_path("COM10/x").unwrap(), "COM10/x");
}

#[test]
fn parses_and_sums_sizes() {
    let a = b"hello world";
    let plan = parse_manifest(&single_chunk_manifest(a, "a.bin")).expect("parse");
    assert_eq!(plan.chunks.len(), 1);
    assert_eq!(plan.install_bytes, a.len() as u64);
    assert_eq!(plan.download_bytes, a.len() as u64);
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].path, "a.bin");
    assert_eq!(plan.fingerprint.len(), 64);
}

#[test]
fn fingerprint_ignores_object_key_order() {
    let a = b"payload";
    let one = single_chunk_manifest(a, "x.bin");
    let value: serde_json::Value = serde_json::from_str(&one).unwrap();
    let reordered = json!({
        "downloadSize": value["downloadSize"],
        "fileList": value["fileList"],
        "manifests": value["manifests"],
        "installSize": value["installSize"],
    })
    .to_string();
    let p1 = parse_manifest(&one).unwrap();
    let p2 = parse_manifest(&reordered).unwrap();
    assert_eq!(p1.fingerprint, p2.fingerprint);
}

#[test]
fn rejects_gap_and_overlap() {
    let a = b"abcd";
    let mut value: serde_json::Value =
        serde_json::from_str(&single_chunk_manifest(a, "a.bin")).unwrap();
    value["manifests"]["v1"]["chunks"]["c1"]["files"][0]["start"] = json!(1);
    value["manifests"]["v1"]["chunks"]["c1"]["files"][0]["length"] = json!(3);
    let err = parse_manifest(&value.to_string()).unwrap_err();
    assert!(matches!(err, DropError::Manifest(_)), "{err:?}");

    let mut value: serde_json::Value =
        serde_json::from_str(&single_chunk_manifest(a, "a.bin")).unwrap();
    value["manifests"]["v1"]["chunks"]["c1"]["files"] = json!([
        { "filename": "a.bin", "start": 0, "length": 3, "permissions": 0 },
        { "filename": "a.bin", "start": 1, "length": 3, "permissions": 0 },
    ]);
    let err = parse_manifest(&value.to_string()).unwrap_err();
    assert!(matches!(err, DropError::Manifest(_)), "{err:?}");
}

#[test]
fn rejects_case_colliding_file_list() {
    let a = b"abcd";
    let mut value: serde_json::Value =
        serde_json::from_str(&single_chunk_manifest(a, "Game.bin")).unwrap();
    value["fileList"]["game.bin"] = json!("v1");
    let err = parse_manifest(&value.to_string()).unwrap_err();
    assert!(matches!(err, DropError::UnsafePath(_)), "{err:?}");
}

#[test]
fn splits_one_chunk_across_two_files() {
    let plain = b"AAABBB";
    let manifest = json!({
        "manifests": {
            "v1": {
                "version": "v1",
                "key": key(),
                "chunks": {
                    "c1": {
                        "iv": iv(),
                        "checksum": hex_digest(plain),
                        "files": [
                            { "filename": "a.bin", "start": 0, "length": 3, "permissions": 0o644 },
                            { "filename": "b.bin", "start": 0, "length": 3, "permissions": 0o644 },
                        ]
                    }
                }
            }
        },
        "fileList": { "a.bin": "v1", "b.bin": "v1" },
    })
    .to_string();
    let plan = parse_manifest(&manifest).unwrap();
    let spans = plan.chunks[0].spans();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].0, 0);
    assert_eq!(spans[0].1, 3);
    assert_eq!(spans[1].0, 3);
    assert_eq!(spans[1].1, 6);
    assert_eq!(plan.install_bytes, 6);
}

#[test]
fn streams_and_decrypts_a_chunk() {
    let plain: Vec<u8> = (0..=255u16).cycle().take(70_000).map(|b| b as u8).collect();
    let manifest = single_chunk_manifest(&plain, "game/data.bin");
    let plan = parse_manifest(&manifest).unwrap();
    let chunk = &plan.chunks[0];
    let cipher_text = encrypt(&plain);
    let root = temp_root("stream");

    let cancel = AtomicBool::new(false);
    let mut seen = 0u64;
    let mut reader = std::io::Cursor::new(cipher_text);
    let result =
        download::stream_chunk(chunk, &root, &mut reader, &cancel, &mut |done| seen = done)
            .expect("stream");

    assert_eq!(seen, plain.len() as u64);
    assert_eq!(result.written.len(), 1);
    let written = std::fs::read(root.join("game/data.bin")).unwrap();
    assert_eq!(written, plain);
    assert_eq!(result.written[0].sha256, Sha256::digest(&plain).as_slice());

    let digests = vec![FragmentDigest {
        path: "game/data.bin".into(),
        start: 0,
        length: plain.len() as u64,
        sha256: result.written[0].sha256,
    }];
    assert!(download::validate_chunk(&root, &digests).unwrap());
    assert!(download::verify_files(&plan.files, &root).unwrap());

    let mut bad = digests.clone();
    bad[0].sha256[0] ^= 0xff;
    assert!(!download::validate_chunk(&root, &bad).unwrap());

    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn rejects_corrupt_ciphertext() {
    let plain = b"exactly this content, nothing else".repeat(100);
    let manifest = single_chunk_manifest(&plain, "data.bin");
    let plan = parse_manifest(&manifest).unwrap();
    let mut cipher_text = encrypt(&plain);
    cipher_text[10] ^= 0x01;
    let root = temp_root("corrupt");
    let cancel = AtomicBool::new(false);
    let mut reader = std::io::Cursor::new(cipher_text);
    let err = download::stream_chunk(&plan.chunks[0], &root, &mut reader, &cancel, &mut |_| {})
        .unwrap_err();
    assert!(matches!(err, DropError::Integrity(_)), "{err:?}");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn refuses_symlink_escape() {
    let plain = b"data".to_vec();
    let manifest = single_chunk_manifest(&plain, "escape/secret.bin");
    let plan = parse_manifest(&manifest).unwrap();
    let root = temp_root("symlink");
    let outside = temp_root("outside");
    std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
    let cipher_text = encrypt(&plain);
    let cancel = AtomicBool::new(false);
    let mut reader = std::io::Cursor::new(cipher_text);
    let err = download::stream_chunk(&plan.chunks[0], &root, &mut reader, &cancel, &mut |_| {})
        .unwrap_err();
    assert!(matches!(err, DropError::UnsafePath(_)), "{err:?}");
    assert!(!outside.join("secret.bin").exists());
    std::fs::remove_dir_all(&root).ok();
    std::fs::remove_dir_all(&outside).ok();
}

#[test]
fn two_versions_with_the_same_chunk_id_stay_distinct() {
    let one = b"abcd";
    let two = b"efgh";
    let manifest = json!({
        "manifests": {
            "v1": {
                "version": "v1",
                "size": one.len(),
                "key": key(),
                "chunks": {
                    "c": {
                        "iv": iv(),
                        "checksum": hex_digest(one),
                        "files": [{ "filename": "game.bin", "start": 0, "length": one.len(), "permissions": 0o644 }]
                    }
                }
            },
            "v2": {
                "version": "v2",
                "size": two.len(),
                "key": key(),
                "chunks": {
                    "c": {
                        "iv": iv(),
                        "checksum": hex_digest(two),
                        "files": [{ "filename": "game.bin", "start": 0, "length": two.len(), "permissions": 0o644 }]
                    }
                }
            }
        },
        "fileList": { "game.bin": "v2" },
        "installSize": two.len(),
        "downloadSize": one.len() + two.len(),
    })
    .to_string();
    let plan = parse_manifest(&manifest).expect("parse");
    assert_eq!(plan.chunks.len(), 2);
    assert!(!plan.chunk("v1", "c").unwrap().fragments[0].write);
    assert!(plan.chunk("v2", "c").unwrap().fragments[0].write);
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].path, "game.bin");
    assert_eq!(plan.files[0].version_id, "v2");
}

#[test]
fn fingerprint_tracks_key_iv_and_version() {
    let base: serde_json::Value =
        serde_json::from_str(&single_chunk_manifest(b"abcd", "game.bin")).unwrap();
    let base = parse_manifest(&base.to_string()).unwrap().fingerprint;

    let mut changed_key = base_json();
    changed_key["manifests"]["v1"]["key"][0] = json!(99);
    assert_ne!(
        base,
        parse_manifest(&changed_key.to_string())
            .unwrap()
            .fingerprint
    );

    let mut changed_iv = base_json();
    changed_iv["manifests"]["v1"]["chunks"]["c1"]["iv"][0] = json!(99);
    assert_ne!(
        base,
        parse_manifest(&changed_iv.to_string()).unwrap().fingerprint
    );

    let mut changed_version = base_json();
    let renamed = changed_version["manifests"]
        .as_object_mut()
        .unwrap()
        .remove("v1")
        .unwrap();
    changed_version["manifests"]["v2"] = renamed;
    changed_version["manifests"]["v2"]["version"] = json!("v2");
    changed_version["fileList"]["game.bin"] = json!("v2");
    assert_ne!(
        base,
        parse_manifest(&changed_version.to_string())
            .unwrap()
            .fingerprint
    );
}

fn base_json() -> serde_json::Value {
    serde_json::from_str(&single_chunk_manifest(b"abcd", "game.bin")).unwrap()
}
