//! Manifeste de la base de menaces et comparaison de versions.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_core::db::{DbManifest, DB_FORMAT};
use pb_updater::version::{
    client_satisfies, compare_db_versions, compare_release_versions, normalize_release_version,
    parse_db_version,
};

fn check_versions(a: &str, b: &str) {
    let _ = parse_db_version(a);
    assert_eq!(
        compare_db_versions(a, b),
        compare_db_versions(b, a).map(std::cmp::Ordering::reverse)
    );
    assert_eq!(
        compare_release_versions(a, b),
        compare_release_versions(b, a).reverse()
    );
    if let Some(n) = normalize_release_version(a) {
        assert!(compare_release_versions(a, &n).is_eq());
        assert_eq!(normalize_release_version(&n), Some(n));
    }
    let _ = client_satisfies(a, b);
}

fn check_manifest(m: &DbManifest) {
    if m.validate().is_err() {
        return;
    }
    assert_eq!(m.format, DB_FORMAT);
    assert!(!m.version.is_empty() && !m.version.contains('/') && !m.version.contains(".."));
    for (path, digest) in &m.files {
        assert!(!path.starts_with('/'));
        assert!(path.split('/').all(|c| !c.is_empty() && c != ".."));
        assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = serde_json::from_slice::<DbManifest>(data) {
        check_manifest(&m);
        check_versions(&m.version, &m.min_client_version);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let (a, b) = text.split_once('\n').unwrap_or((text, text));
        check_versions(a, b);
    }
});
