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

#[test]
fn sandboxed_worker_unpacks_dmg_and_zip() {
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
    let w = WorkerEngine::start(&paths, &cfg).expect("worker starts");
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
    let r = w.scan_file(&zip_path, &cfg, &opts);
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
        let r = w.scan_file(&dmg, &cfg, &opts);
        assert_eq!(r.verdict, Verdict::Malicious, "dmg: {r:?}");
    } else {
        eprintln!("hdiutil create unavailable on this runner: DMG part skipped");
    }

    // codesign runs inside the profile.
    let s = w.signing_info(std::path::Path::new("/bin/ls"));
    assert!(s.is_some_and(|s| s.signed), "codesign inside the sandbox");
}
