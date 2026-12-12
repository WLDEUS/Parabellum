//! The unprivileged scan worker for real: `parabellumd --scan-worker` started by `WorkerEngine`.

use pb_core::config::Config;
use pb_core::model::*;
use pb_core::paths::Paths;
use pb_daemon::backends::{ScanEngine, ScanOpts};
use pb_daemon::scanworker::client::{isolation_status, set_worker_exe, WorkerEngine};
use std::io::Write;
use std::sync::atomic::AtomicBool;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn root() -> (tempfile::TempDir, Paths) {
    let t = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(t.path());
    pb_daemon::setup::prepare_dirs(&paths, false).unwrap();
    let sig = paths.signatures_dir();
    std::fs::create_dir_all(&sig).unwrap();
    for (name, bytes) in [
        (
            "builtin.yar",
            &include_bytes!("../../../signatures/builtin.yar")[..],
        ),
        (
            "macho_patterns.json",
            &include_bytes!("../../../signatures/macho_patterns.json")[..],
        ),
        (
            "script_patterns.json",
            &include_bytes!("../../../signatures/script_patterns.json")[..],
        ),
    ] {
        std::fs::write(sig.join(name), bytes).unwrap();
    }
    set_worker_exe(env!("CARGO_BIN_EXE_parabellumd"));
    (t, paths)
}

fn manual(cfg: &Config) -> ScanOpts {
    ScanOpts {
        origin: ScanOrigin::Manual,
        use_clamav: false,
        recursive: true,
        ..ScanOpts::realtime(cfg)
    }
}

#[test]
fn worker_scans_files_trees_and_containers() {
    let (_t, paths) = root();
    let mut cfg = Config::default();
    cfg.scan.isolation = "user".into();
    let w = WorkerEngine::start(&paths, &cfg).expect("worker starts");
    let st = isolation_status();
    assert_eq!(st.mode, "user");
    assert!(st.worker_uid.is_some());

    let data = tempfile::tempdir().unwrap();
    let eicar = data.path().join("eicar.com");
    std::fs::write(&eicar, EICAR).unwrap();
    let r = w.scan_file(&eicar, &cfg, &manual(&cfg));
    assert_eq!(r.verdict, Verdict::Malicious, "{r:?}");
    assert_eq!(r.path, eicar.to_string_lossy());

    // A zip member is unpacked in the worker and rolls up into the container.
    let zip_path = data.path().join("x.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut z = zip::ZipWriter::new(f);
        z.start_file("inner/eicar.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(EICAR).unwrap();
        z.finish().unwrap();
    }
    let r = w.scan_file(&zip_path, &cfg, &manual(&cfg));
    assert_eq!(r.verdict, Verdict::Malicious, "{r:?}");

    std::fs::write(data.path().join("clean.txt"), b"hello").unwrap();
    let mut seen = Vec::new();
    let cancel = AtomicBool::new(false);
    w.scan_tree(
        &[data.path().to_path_buf()],
        &cfg,
        &manual(&cfg),
        &cancel,
        &mut |r| {
            seen.push(r);
            true
        },
    );
    let top: Vec<_> = seen.iter().filter(|r| !r.path.contains("!/")).collect();
    assert_eq!(top.len(), 3, "{seen:#?}");
    assert!(seen
        .iter()
        .all(|r| r.path.starts_with(&*data.path().to_string_lossy())));
    assert_eq!(
        seen.iter()
            .filter(|r| r.verdict == Verdict::Malicious && !r.path.contains("!/"))
            .count(),
        2
    );

    // RPCs.
    let h = pb_engine::sha256_file(&eicar).unwrap();
    let _ = w.lookup_hash(&h);
    assert!(w.supports_hash_lookup());
    assert!(!w.is_trusted_team("ABCDE12345"));
    let d = Detection {
        engine: DetectionEngine::HashDb,
        name: "x".into(),
        severity: Severity::High,
        confidence: 1.0,
        details: None,
    };
    assert!(w.is_signature_grade(&d, None));

    // Configuration changes reach the worker: an excluded folder is no longer scanned.
    let mut cfg2 = cfg.clone();
    cfg2.scan.exclude_paths = vec![data.path().to_string_lossy().into_owned()];
    let mut n = 0;
    w.scan_tree(
        &[data.path().to_path_buf()],
        &cfg2,
        &manual(&cfg2),
        &cancel,
        &mut |_| {
            n += 1;
            true
        },
    );
    assert_eq!(n, 0);
}

#[test]
fn sink_stop_cancels_the_tree_scan() {
    let (_t, paths) = root();
    let mut cfg = Config::default();
    cfg.scan.isolation = "user".into();
    let w = WorkerEngine::start(&paths, &cfg).expect("worker starts");
    let data = tempfile::tempdir().unwrap();
    for i in 0..300 {
        std::fs::write(
            data.path().join(format!("f{i}.sh")),
            format!("#!/bin/sh\necho {i}\n"),
        )
        .unwrap();
    }
    let cancel = AtomicBool::new(false);
    let mut n = 0;
    w.scan_tree(
        &[data.path().to_path_buf()],
        &cfg,
        &manual(&cfg),
        &cancel,
        &mut |_| {
            n += 1;
            n < 5
        },
    );
    assert!(n < 300, "stopped early, got {n}");
    // The worker is still usable afterwards.
    let f = data.path().join("f1.sh");
    assert!(w.scan_file(&f, &cfg, &manual(&cfg)).error.is_none());
}
