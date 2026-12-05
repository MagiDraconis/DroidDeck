//! JNI surface for the Drop engine. Every entry point is panic-guarded and
//! returns JSON (or a handle) so Kotlin never sees a Rust panic across FFI.

use super::download::{self, FragmentDigest};
use super::manifest::{self, InstallPlan};
use super::{DropError, DropResult};
use jni::objects::{JClass, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use serde_json::json;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

struct PlanHandle {
    plan: InstallPlan,
    root: PathBuf,
    cancel: AtomicBool,
}

static HANDLES: OnceLock<Mutex<HashMap<i64, Arc<PlanHandle>>>> = OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn handles() -> &'static Mutex<HashMap<i64, Arc<PlanHandle>>> {
    HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_handles() -> std::sync::MutexGuard<'static, HashMap<i64, Arc<PlanHandle>>> {
    handles().lock().unwrap_or_else(|e| e.into_inner())
}

fn read_string(env: &mut JNIEnv, value: &JString) -> String {
    if value.is_null() {
        return String::new();
    }
    env.get_string(value)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn new_string(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn guarded(f: impl FnOnce() -> String) -> String {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| error_json(&DropError::Io("internal Drop error".into())))
}

fn error_json(err: &DropError) -> String {
    json!({ "ok": false, "code": err.code(), "message": err.message() }).to_string()
}

fn result_json(result: DropResult<String>) -> String {
    match result {
        Ok(text) => text,
        Err(err) => error_json(&err),
    }
}

fn summary_json(plan: &InstallPlan) -> String {
    let mut warnings: Vec<String> = Vec::new();
    if let Some(declared) = plan.declared_install_bytes {
        if declared != plan.install_bytes {
            warnings.push(format!(
                "manifest installSize {declared} differs from computed {}",
                plan.install_bytes
            ));
        }
    }
    if let Some(declared) = plan.declared_download_bytes {
        if declared > plan.download_bytes {
            warnings.push(format!(
                "manifest downloadSize {declared} exceeds chunk total {}",
                plan.download_bytes
            ));
        }
    }
    json!({
        "ok": true,
        "fingerprint": plan.fingerprint,
        "installBytes": plan.install_bytes,
        "downloadBytes": plan.download_bytes,
        "versions": plan.versions,
        "warnings": warnings,
    })
    .to_string()
}

fn plan_detail_json(plan: &InstallPlan) -> String {
    let chunks: Vec<_> = plan
        .chunks
        .iter()
        .map(|chunk| {
            let fragments: Vec<_> = chunk
                .fragments
                .iter()
                .map(|f| {
                    json!({
                        "path": f.path,
                        "start": f.start,
                        "length": f.length,
                        "permissions": f.permissions,
                        "write": f.write,
                    })
                })
                .collect();
            json!({
                "version": chunk.version_id,
                "chunk": chunk.chunk_id,
                "length": chunk.length,
                "digest": super::hex_lower(&chunk.digest),
                "fragments": fragments,
            })
        })
        .collect();
    let files: Vec<_> = plan
        .files
        .iter()
        .map(|f| json!({ "path": f.path, "size": f.size, "version": f.version_id }))
        .collect();
    json!({ "ok": true, "chunks": chunks, "files": files }).to_string()
}

fn handle(id: jlong) -> Option<Arc<PlanHandle>> {
    lock_handles().get(&id).cloned()
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeOpenPlan(
    mut env: JNIEnv,
    _class: JClass,
    manifest: JString,
    root: JString,
) -> jstring {
    let text = read_string(&mut env, &manifest);
    let root_text = read_string(&mut env, &root);
    let out = guarded(|| {
        result_json((|| {
            let plan = manifest::parse_manifest(&text)?;
            let root_path = PathBuf::from(&root_text);
            std::fs::create_dir_all(&root_path).map_err(|e| DropError::Disk(e.to_string()))?;
            let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mut body = summary_json(&plan);
            let handle = PlanHandle {
                plan,
                root: root_path,
                cancel: AtomicBool::new(false),
            };
            lock_handles().insert(id, Arc::new(handle));
            let mut value: serde_json::Value =
                serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
            if let Some(map) = value.as_object_mut() {
                map.insert("handle".into(), json!(id));
            }
            body = value.to_string();
            Ok(body)
        })())
    });
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativePlanSummary(
    mut env: JNIEnv,
    _class: JClass,
    id: jlong,
) -> jstring {
    let out = guarded(|| match handle(id) {
        Some(h) => plan_detail_json(&h.plan),
        None => error_json(&DropError::Io("unknown Drop plan".into())),
    });
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeDownloadChunk(
    mut env: JNIEnv,
    _class: JClass,
    id: jlong,
    version: JString,
    chunk_id: JString,
    url: JString,
    authorization: JString,
) -> jstring {
    let version = read_string(&mut env, &version);
    let chunk_id = read_string(&mut env, &chunk_id);
    let url = read_string(&mut env, &url);
    let authorization = read_string(&mut env, &authorization);
    let out = guarded(|| {
        result_json((|| {
            let h = handle(id).ok_or_else(|| DropError::Io("unknown Drop plan".into()))?;
            let chunk = h
                .plan
                .chunk(&version, &chunk_id)
                .ok_or_else(|| DropError::Manifest("chunk is not part of the plan".into()))?
                .clone();
            let client = reqwest::blocking::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(30))
                .timeout(std::time::Duration::from_secs(1800))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| DropError::Network(e.to_string()))?;
            let mut request = client.get(&url);
            if !authorization.is_empty() {
                request = request.header("Authorization", &authorization);
            }
            let mut response = request
                .send()
                .map_err(|e| DropError::Network(e.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                if status == reqwest::StatusCode::UNAUTHORIZED
                    || status == reqwest::StatusCode::FORBIDDEN
                {
                    return Err(DropError::Auth(format!(
                        "chunk request was refused with HTTP {}",
                        status.as_u16()
                    )));
                }
                return Err(DropError::Network(format!(
                    "chunk request failed with HTTP {}",
                    status.as_u16()
                )));
            }
            let result =
                download::stream_chunk(&chunk, &h.root, &mut response, &h.cancel, &mut |_| {})?;
            let written: Vec<_> = result
                .written
                .iter()
                .map(|f| {
                    json!({
                        "path": f.path,
                        "start": f.start,
                        "length": f.length,
                        "sha256": super::hex_lower(&f.sha256),
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "verifiedBytes": result.verified_bytes,
                "written": written,
            })
            .to_string())
        })())
    });
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeValidateChunk(
    mut env: JNIEnv,
    _class: JClass,
    id: jlong,
    digests: JString,
) -> jstring {
    let text = read_string(&mut env, &digests);
    let out = guarded(|| {
        result_json((|| {
            let h = handle(id).ok_or_else(|| DropError::Io("unknown Drop plan".into()))?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|_| DropError::Manifest("fragment digests are not JSON".into()))?;
            let entries = value
                .as_array()
                .ok_or_else(|| DropError::Manifest("fragment digests are not a list".into()))?;
            let mut expected = Vec::with_capacity(entries.len());
            for entry in entries {
                let path = entry
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DropError::Manifest("digest has no path".into()))?;
                let start = entry
                    .get("start")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| DropError::Manifest("digest has no start".into()))?;
                let length = entry
                    .get("length")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| DropError::Manifest("digest has no length".into()))?;
                let sha = entry
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .and_then(super::parse_hex32)
                    .ok_or_else(|| DropError::Manifest("digest has no sha256".into()))?;
                expected.push(FragmentDigest {
                    path: path.to_string(),
                    start,
                    length,
                    sha256: sha,
                });
            }
            let valid = download::validate_chunk(&h.root, &expected)?;
            Ok(json!({ "ok": true, "valid": valid }).to_string())
        })())
    });
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeVerifyFiles(
    mut env: JNIEnv,
    _class: JClass,
    id: jlong,
) -> jstring {
    let out = guarded(|| {
        result_json((|| {
            let h = handle(id).ok_or_else(|| DropError::Io("unknown Drop plan".into()))?;
            let valid = download::verify_files(&h.plan.files, &h.root)?;
            Ok(json!({ "ok": true, "valid": valid }).to_string())
        })())
    });
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeCancel(
    _env: JNIEnv,
    _class: JClass,
    id: jlong,
) {
    if let Some(h) = handle(id) {
        h.cancel.store(true, Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_droiddeck_launcher_stores_drop_DropNative_nativeClosePlan(
    _env: JNIEnv,
    _class: JClass,
    id: jlong,
) {
    if let Some(h) = lock_handles().remove(&id) {
        h.cancel.store(true, Ordering::Relaxed);
    }
}
