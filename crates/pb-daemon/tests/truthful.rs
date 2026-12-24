//! What the daemon says when something underneath fails: a refused alert, a truncated threat base and a
//! protection switched off behind travel mode's back must all be visible.

use pb_cli::client::Client;
use pb_core::config::{Config, VpnMode};
use pb_core::db::{DbManifest, DbStats, DB_FORMAT, MANIFEST_FILE};
use pb_core::ipc::*;
use pb_core::model::*;
use pb_core::paths::Paths;
use pb_daemon::backends::{NullDns, NullMonitors};
use pb_daemon::daemon::{start, Daemon, DaemonOptions};
use pb_daemon::status::{ISSUE_DB_INCOMPLETE, ISSUE_STORE};
use pb_daemon::travel::{Settings, Snapshot, STATE_FILE};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Dev-mode daemon with the real engine, worker, quarantine and updater. `prepare` runs before it starts.
async fn daemon(root: &Path, prepare: impl FnOnce(&Paths)) -> Daemon {
    let paths = Paths::with_root(root);
    pb_daemon::setup::prepare_dirs(&paths, false).unwrap();
    pb_daemon::scanworker::client::set_worker_exe(env!("CARGO_BIN_EXE_parabellumd"));
    let sig = paths.signatures_dir();
    std::fs::create_dir_all(&sig).unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures");
    for name in [
        "builtin.yar",
        "macho_patterns.json",
        "script_patterns.json",
        "heuristics.json",
    ] {
        std::fs::copy(repo.join(name), sig.join(name)).unwrap();
    }
    prepare(&paths);
    let mut backends = pb_daemon::adapters::production(&paths);
    backends.dns = Arc::new(NullDns);
    backends.monitors = Arc::new(NullMonitors);
    start(DaemonOptions {
        paths,
        dev_mode: true,
        backends,
        start_monitors: false,
        start_scheduler: false,
        access: None,
    })
    .await
    .expect("daemon starts")
}

async fn call<T>(d: &Daemon, req: Request) -> T
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    let sock = d.ctx().paths.socket.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = Client::connect(&sock, Some(Duration::from_secs(30))).unwrap();
        c.call(req).unwrap()
    })
    .await
    .unwrap()
}

async fn status(d: &Daemon) -> StatusInfo {
    call(d, Request::Status).await
}

fn has(st: &StatusInfo, issue: &str) -> bool {
    st.issues.iter().any(|i| i == issue)
}

/// Scan `path` through the command line client, until it is finished.
async fn scan(d: &Daemon, path: &Path) {
    use pb_cli::{run, Cli, Output};
    let args: Vec<String> = vec![
        "parabellum".into(),
        "--socket".into(),
        d.ctx().paths.socket.display().to_string(),
        "scan".into(),
        path.display().to_string(),
    ];
    let (code, err) = tokio::task::spawn_blocking(move || {
        let cli = Cli::try_parse_args(args).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            &cli,
            &mut Output {
                out: &mut out,
                err: &mut err,
                progress: false,
                is_root: true,
            },
        );
        (code, String::from_utf8_lossy(&err).into_owned())
    })
    .await
    .unwrap();
    assert_eq!(code, 1, "threat found: {err}");
}

async fn alerts(d: &Daemon) -> Vec<Alert> {
    let ctx = d.ctx().clone();
    ctx.store.run(|s| s.list_alerts(100, false)).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_alert_is_still_shown() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let d = daemon(root.path(), |_| {}).await;
    assert!(!has(&status(&d).await, ISSUE_STORE));
    let mut events = d.ctx().bus.subscribe();

    // Stands in for a full disk: the database refuses every new alert.
    let sql = rusqlite::Connection::open(d.ctx().paths.state_db()).unwrap();
    sql.busy_timeout(Duration::from_secs(10)).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER refuse BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();

    let eicar = data.path().join("eicar.com");
    std::fs::write(&eicar, EICAR).unwrap();
    scan(&d, &eicar).await;
    assert!(!eicar.exists(), "quarantined");

    let (mut quarantined, mut shown) = (None, None);
    let end = Instant::now() + Duration::from_secs(10);
    while (quarantined.is_none() || shown.is_none()) && Instant::now() < end {
        match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            Ok(Ok(DaemonEvent::Quarantined(q))) => quarantined = Some(q),
            Ok(Ok(DaemonEvent::Alert(a))) => shown = Some(a),
            _ => {}
        }
    }
    let q = quarantined.expect("quarantine published");
    let shown = shown.expect("alert published although the database refused it");
    assert_eq!(shown.quarantine_id.as_deref(), Some(q.id.as_str()));

    assert_eq!(alerts(&d).await, vec![shown.clone()]);
    let st = status(&d).await;
    assert!(has(&st, ISSUE_STORE), "{:?}", st.issues);
    assert_eq!((st.open_alerts, st.open_threats), (1, 1));
    assert_ne!(st.protection, ProtectionState::Active);

    // The database accepts writes again: same alert, same id, now in the table.
    sql.execute_batch("DROP TRIGGER refuse;").unwrap();
    let st = status(&d).await;
    assert!(!has(&st, ISSUE_STORE), "{:?}", st.issues);
    assert_eq!(st.open_alerts, 1);
    let id: i64 = sql
        .query_row("SELECT id FROM alerts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(id, shown.id);
    assert_eq!(alerts(&d).await, vec![shown]);
    d.shutdown().await;
}

/// Install and activate a bundle announcing `announced` malware hashes, holding `hashes`.
fn install_bundle(paths: &Paths, hashes: &[u8], announced: u64) {
    let version = "2026.12.22.1";
    let b = paths.db_versions_dir().join(version);
    std::fs::create_dir_all(b.join("hashes")).unwrap();
    std::fs::write(b.join("hashes/malware.sha256"), hashes).unwrap();
    let manifest = DbManifest {
        format: DB_FORMAT,
        version: version.into(),
        built_at: pb_core::now_ts(),
        min_client_version: "0.1.0".into(),
        sources: vec![],
        files: Default::default(),
        stats: DbStats {
            malware_hashes: announced,
            ..Default::default()
        },
    };
    std::fs::write(
        b.join(MANIFEST_FILE),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&b, paths.db_current()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_hash_base_is_reported() {
    let root = tempfile::tempdir().unwrap();
    let d = daemon(root.path(), |p| install_bundle(p, &[1u8; 7], 900_000)).await;
    let st = status(&d).await;
    assert_eq!(st.db.version.as_deref(), Some("2026.12.22.1"));
    assert_eq!(st.db.malware_hashes, 0);
    assert!(has(&st, ISSUE_DB_INCOMPLETE), "{:?}", st.issues);
    d.shutdown().await;

    let root = tempfile::tempdir().unwrap();
    let d = daemon(root.path(), |p| install_bundle(p, &[1u8; 32], 1)).await;
    let st = status(&d).await;
    assert_eq!(st.db.malware_hashes, 1);
    assert!(!has(&st, ISSUE_DB_INCOMPLETE), "{:?}", st.issues);
    d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_status_follows_dns_switched_off() {
    let root = tempfile::tempdir().unwrap();
    let before = Settings {
        vpn_mode: VpnMode::Off,
        kill_switch: false,
        dns: false,
        firewall: Some(false),
        stealth: None,
        block_all: None,
        ..Settings::default()
    };
    // Enabled earlier with DNS blocking; the configuration now has it off.
    let snapshot = Snapshot {
        since: 1,
        automatic: false,
        high_risk: false,
        network_id: None,
        network: None,
        before,
        applied: Settings {
            dns: true,
            firewall: Some(true),
            ..before
        },
        warnings: vec![],
        pending_dns: false,
        pending_kill_switch: false,
        exceptions: None,
    };
    let d = daemon(root.path(), |p| {
        let f = p.state_dir().join(STATE_FILE);
        std::fs::write(f, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    })
    .await;
    assert!(!Config::default().dns.enabled);
    let st: TravelStatus = call(&d, Request::TravelStatus).await;
    assert!(st.active);
    assert!(!st.changes.iter().any(|c| c.id == "dns"), "{st:?}");
    assert!(
        st.warnings.iter().any(|w| w.contains("Blocage DNS")),
        "{st:?}"
    );
    d.shutdown().await;
}
