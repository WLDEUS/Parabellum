//! Messages échangés avec le worker d'analyse (traité comme hostile) et contrôle des chemins qu'il donne.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_daemon::scanworker::client::{attach_allowed, path_allowed};
use pb_daemon::scanworker::{FromWorker, ToWorker};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const ROOT: &str = "/srv/scan/root";
const MOUNT: &str = "/srv/scan/work/mnt";

/// Le message contient un nombre hors de la plage de f32.
fn overflows_f32(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_f64().is_some_and(|x| !(x as f32).is_finite()),
        Value::Array(a) => a.iter().any(overflows_f32),
        Value::Object(o) => o.values().any(overflows_f32),
        _ => false,
    }
}

/// Un message accepté se réencode, et ce réencodage est stable. La comparaison
/// se limite aux messages dont les nombres tiennent dans un f32.
fn roundtrip<T: DeserializeOwned + Serialize>(data: &[u8]) -> Option<T> {
    let msg: T = serde_json::from_slice(data).ok()?;
    if serde_json::from_slice(data).is_ok_and(|v: Value| overflows_f32(&v)) {
        return Some(msg);
    }
    let first: Value = serde_json::to_value(&msg).expect("message accepté non réencodable");
    let line = serde_json::to_vec(&msg).expect("message accepté non réencodable");
    assert!(!line.contains(&b'\n'));
    let again: T = serde_json::from_slice(&line).expect("message réencodé refusé");
    assert_eq!(serde_json::to_value(&again).expect("réencodage"), first);
    Some(msg)
}

fn check_report_path(path: &str) {
    if !path_allowed(path, &[PathBuf::from(ROOT)]) {
        return;
    }
    let top = path.split("!/").next().unwrap_or(path);
    assert!(top.starts_with('/'), "chemin relatif accepté");
    let parts: Vec<&str> = top
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    assert!(!parts.contains(&".."), "`..` accepté");
    let root: Vec<&str> = ROOT.split('/').filter(|c| !c.is_empty()).collect();
    assert!(parts.starts_with(&root), "chemin hors racine accepté");
}

fn check_image(image: &Path) {
    if !attach_allowed(image, &[PathBuf::from(ROOT)], Path::new(MOUNT)) {
        return;
    }
    assert!(image.is_absolute(), "image relative acceptée");
    assert!(
        !image.components().any(|c| c == Component::ParentDir),
        "`..` accepté"
    );
}

fuzz_target!(|data: &[u8]| {
    if let Ok(path) = std::str::from_utf8(data) {
        check_report_path(path);
    }
    check_image(Path::new(OsStr::from_bytes(data)));

    match roundtrip::<FromWorker>(data) {
        Some(FromWorker::Report { report, .. } | FromWorker::CachePut { report, .. }) => {
            check_report_path(&report.path);
        }
        Some(FromWorker::Attach { image, .. }) => check_image(&image),
        _ => {}
    }
    let _ = roundtrip::<ToWorker>(data);
});
