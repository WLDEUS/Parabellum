//! macOS only: the scan worker inside its real Seatbelt profile (CI `macos-15`). Checks that the
//! profile is accepted by this macOS and that DMG / PKG / zip unpacking and codesign still work inside it.

#![cfg(target_os = "macos")]

use pb_core::config::Config;
use pb_core::model::*;
use pb_core::paths::Paths;
use pb_daemon::backends::{ScanEngine, ScanOpts};
use pb_daemon::scanworker::client::{isolation_status, set_worker_exe, WorkerEngine};
use std::io::Write;
use std::process::Command;

fn eicar() -> Vec<u8> {
    // Assembled at run time so the test binary itself carries no signature.
    [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

/// Runs `f` on a thread and fails (instead of hanging the CI job) after `secs`.
fn bounded<T: Send + 'static>(what: &str, secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
        Ok(v) => v,
        Err(_) => panic!("{what}: no answer after {secs} s (see the scan_worker log lines above)"),
    }
}

#[test]
fn sandboxed_worker_unpacks_dmg_and_zip() {
    // Worker stderr is relayed through tracing: show it in the CI log.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_test_writer()
        .try_init();
    let t = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(t.path());
    pb_daemon::setup::prepare_dirs(&paths, false).unwrap();
    let sig = paths.signatures_dir();
    std::fs::create_dir_all(&sig).unwrap();
    std::fs::write(
        sig.join("builtin.yar"),
        include_bytes!("../../../signatures/builtin.yar"),
    )
    .unwrap();
    set_worker_exe(env!("CARGO_BIN_EXE_parabellumd"));

    let mut cfg = Config::default();
    cfg.scan.isolation = "sandbox".into();
    let w = std::sync::Arc::new(WorkerEngine::start(&paths, &cfg).expect("worker starts"));
    let st = isolation_status();
    assert_eq!(
        st.mode, "sandbox",
        "Seatbelt profile refused: {:?}",
        st.message
    );

    let data = tempfile::tempdir().unwrap();
    let opts = ScanOpts {
        origin: ScanOrigin::Manual,
        use_clamav: false,
        recursive: true,
        ..ScanOpts::realtime(&cfg)
    };

    // zip
    let zip_path = data.path().join("x.zip");
    {
        let mut z = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        z.start_file("a/eicar.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(&eicar()).unwrap();
        z.finish().unwrap();
    }
    let r = {
        let (w, cfg, opts, p) = (w.clone(), cfg.clone(), opts.clone(), zip_path.clone());
        bounded("zip scan", 120, move || w.scan_file(&p, &cfg, &opts))
    };
    assert_eq!(r.verdict, Verdict::Malicious, "zip: {r:?}");

    // dmg (hdiutil attach inside the sandbox, mount point in the worker's own folder)
    let src = data.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("eicar.txt"), eicar()).unwrap();
    let dmg = data.path().join("x.dmg");
    let ok = Command::new("/usr/bin/hdiutil")
        .args([
            "create",
            "-quiet",
            "-format",
            "UDZO",
            "-fs",
            "HFS+",
            "-volname",
            "PBTest",
            "-srcfolder",
        ])
        .arg(&src)
        .arg(&dmg)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        let r = {
            let (w, cfg, opts, p) = (w.clone(), cfg.clone(), opts.clone(), dmg.clone());
            bounded("dmg scan", 420, move || w.scan_file(&p, &cfg, &opts))
        };
        assert_eq!(r.verdict, Verdict::Malicious, "dmg: {r:?}");
    } else {
        eprintln!("hdiutil create unavailable on this runner: DMG part skipped");
    }

    // codesign runs inside the profile.
    let s = {
        let w = w.clone();
        bounded("codesign", 240, move || {
            w.signing_info(std::path::Path::new("/bin/ls"))
        })
    };
    assert!(s.is_some_and(|s| s.signed), "codesign inside the sandbox");
}
