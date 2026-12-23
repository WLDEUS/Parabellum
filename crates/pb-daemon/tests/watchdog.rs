//! Watchdog, crash streak and safe mode: an in-process daemon with short limits, and the real binary.

use pb_cli::client::Client;
use pb_cli::{run, Cli, Output};
use pb_core::model::*;
use pb_core::paths::Paths;
use pb_daemon::backends::{Backends, NullDns, NullMonitors};
use pb_daemon::daemon::watchdog::{Limits, Watchdog};
use pb_daemon::daemon::{start_safe, start_watched, Daemon, DaemonOptions, Lifetime};
use pb_daemon::setup;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Beats fast; every limit stays long unless the test shortens it.
fn limits() -> Limits {
    Limits {
        tick: Duration::from_millis(50),
        heartbeat: Duration::from_millis(100),
        ..Limits::default()
    }
}

fn options(root: &Path) -> DaemonOptions {
    let paths = Paths::with_root(root);
    setup::prepare_dirs(&paths, false).unwrap();
    // Production backends as in e2e.rs, minus what needs detection data.
    let mut backends = Backends::unavailable();
    backends.quarantine = pb_daemon::adapters::production(&paths).quarantine;
    backends.dns = Arc::new(NullDns);
    backends.monitors = Arc::new(NullMonitors);
    DaemonOptions {
        paths,
        dev_mode: true,
        backends,
        start_monitors: false,
        start_scheduler: false,
        access: None,
    }
}

async fn daemon(root: &Path, limits: Limits) -> Daemon {
    start_watched(options(root), Watchdog::spawn(limits, None))
        .await
        .expect("daemon starts")
}

async fn supervise(d: &mut Daemon) -> String {
    tokio::time::timeout(Duration::from_secs(40), d.supervise())
        .await
        .expect("the supervisor did not notice")
}

/// `parabellum --json <args>` against `sock`.
fn cli<T: serde::de::DeserializeOwned>(sock: &Path, args: &[&str]) -> T {
    let mut v = vec!["parabellum", "--json", "--socket", sock.to_str().unwrap()];
    v.extend_from_slice(args);
    let cli = Cli::try_parse_args(v.iter().map(|s| s.to_string())).expect("valid command line");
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
    assert_eq!(code, 0, "{args:?}: {}", String::from_utf8_lossy(&err));
    serde_json::from_slice(&out).unwrap()
}

async fn alerts(d: &Daemon) -> Vec<Alert> {
    let sock = d.ctx().paths.socket.clone();
    tokio::task::spawn_blocking(move || cli(&sock, &["alerts"]))
        .await
        .unwrap()
}

fn count(alerts: &[Alert], title: &str) -> usize {
    alerts.iter().filter(|a| a.title.contains(title)).count()
}

/// Lets the threads blocked by a test go, even when it fails (the runtime waits for its workers).
struct Release(Arc<AtomicBool>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Blocks its worker inside one poll until released.
async fn blocks(released: Arc<AtomicBool>) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    while !released.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_task_is_reported_and_daemon_shuts_down() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = daemon(
        tmp.path(),
        Limits {
            worker_stall: Duration::from_secs(1),
            ..limits()
        },
    )
    .await;
    let release = Release(Arc::default());
    d.spawn_followed("tâche piégée", Lifetime::Once, blocks(release.0.clone()));
    let message = supervise(&mut d).await;
    assert!(message.starts_with("tâche piégée"), "{message}");
    assert!(
        d.watchdog().take_exposed_freeze(),
        "must not lead to safe mode"
    );
    assert!(!d.watchdog().take_exposed_freeze(), "taken back once");
    let paths = d.ctx().paths.clone();
    setup::write_crash_note(&paths, &message).unwrap();
    // The worker is still blocked: the stop must not wait for it.
    tokio::time::timeout(Duration::from_secs(40), d.shutdown())
        .await
        .expect("shutdown blocked by a frozen task");
    drop(release);

    let d = daemon(tmp.path(), limits()).await;
    let a = alerts(&d).await;
    let incident = a
        .iter()
        .find(|a| a.title.contains("redémarré après une erreur interne"))
        .expect("incident alert");
    assert!(incident.message.contains("tâche piégée"), "{incident:?}");
    assert!(!paths.state_dir().join("crash-note").exists());
    d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_lived_task_that_returns_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = daemon(tmp.path(), limits()).await;
    d.adopt_task(tokio::spawn(async {}));
    d.adopt_forever("boucle sans fin", tokio::spawn(async {}));
    let message = supervise(&mut d).await;
    assert_eq!(message, "boucle sans fin : arrêt inattendu");
    assert!(!d.watchdog().take_exposed_freeze(), "counted as a crash");
    d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_blocking_scan_is_not_a_freeze() {
    let tmp = tempfile::tempdir().unwrap();
    let mut d = daemon(
        tmp.path(),
        Limits {
            runtime_stall: Duration::from_secs(2),
            worker_stall: Duration::from_secs(2),
            dispatcher_stall: Duration::from_secs(2),
            ..limits()
        },
    )
    .await;
    let release = Release(Arc::default());
    let released = release.0.clone();
    d.spawn_followed("analyse", Lifetime::Once, async move {
        let _ = tokio::task::spawn_blocking(move || {
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .await;
    });
    // Keeps a worker busy without a pause, in very short polls.
    d.spawn_followed("occupée", Lifetime::Forever, async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let early = tokio::time::timeout(Duration::from_secs(9), d.supervise()).await;
    assert!(early.is_err(), "false alarm: {early:?}");
    drop(release);
    d.shutdown().await;
}

#[test]
fn frozen_runtime_triggers_forced_stop() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let release = Release(Arc::default());
    let (tx, rx) = std::sync::mpsc::channel();
    let _watchdog = rt.block_on(async {
        let w = Watchdog::spawn(
            Limits {
                runtime_stall: Duration::from_secs(1),
                ..limits()
            },
            Some(Box::new(move |reason, _| {
                tx.send(reason.to_string()).unwrap()
            })),
        );
        for _ in 0..2 {
            tokio::spawn(blocks(release.0.clone()));
        }
        w
    });
    let reason = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the forced stop was not called");
    assert!(reason.starts_with("service figé"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rolled_back_update_raises_one_alert() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Paths::with_root(tmp.path()).state_dir();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("update-rolled-back"), "9.8.7\n1766361600\n").unwrap();
    std::fs::write(state.join("update-failed-version"), "9.8.7\n").unwrap();
    for _ in 0..2 {
        let d = daemon(tmp.path(), limits()).await;
        let a = alerts(&d).await;
        assert_eq!(count(&a, "Mise à jour annulée"), 1);
        assert!(a[0].message.contains("9.8.7") && a[0].message.contains(pb_core::VERSION));
        assert!(!state.join("update-rolled-back").exists());
        assert!(state.join("update-failed-version").exists());
        d.shutdown().await;
    }
}

/// The database itself is the problem: safe mode still answers, and keeps the notes for a later start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn safe_mode_starts_without_a_database() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = options(tmp.path());
    let paths = opts.paths.clone();
    std::fs::create_dir(paths.state_db()).unwrap();
    std::fs::write(paths.state_dir().join("update-rolled-back"), "9.8.7\n1\n").unwrap();
    setup::write_crash_note(&paths, "base bloquée").unwrap();
    let mut d = start_safe(opts, Watchdog::spawn(limits(), None))
        .await
        .expect("safe mode starts");
    let a = alerts(&d).await;
    for title in ["mode sans échec", "Mise à jour annulée", "erreur interne"] {
        assert_eq!(count(&a, title), 1, "{title}");
    }
    assert!(paths.state_dir().join("update-rolled-back").exists());
    assert!(paths.state_dir().join("crash-note").exists());

    let sock = paths.socket.clone();
    let status: StatusInfo = tokio::task::spawn_blocking(move || cli(&sock, &["status"]))
        .await
        .unwrap();
    assert_eq!(status.protection, ProtectionState::Degraded);
    // What a threat DB update does: the engine stays out.
    assert!(!pb_daemon::scheduler::reload_engine(d.ctx()).await);
    assert!(d.ctx().state().engine_error.is_some());

    // A requested scan ends, as cancelled: never "finished", which would count as a done scan.
    let id = pb_daemon::jobs::submit(
        d.ctx(),
        pb_daemon::jobs::JobSpec {
            paths: vec!["/x".into()],
            roots: vec!["/x".into()],
            opts: pb_daemon::backends::ScanOpts::realtime(&d.ctx().config()),
            report_only: true,
        },
    )
    .await
    .unwrap();
    let job = d.ctx().jobs.get(&id);
    let deadline = Instant::now() + Duration::from_secs(20);
    while d.ctx().jobs.get(&id).is_some() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(d.ctx().jobs.get(&id).is_none(), "job still queued");
    if let Some(job) = job {
        assert_eq!(job.summary().errors, 1);
        assert_eq!(job.state(), JobState::Cancelled);
    }
    let quiet = tokio::time::timeout(Duration::from_secs(6), d.supervise()).await;
    assert!(quiet.is_err(), "{quiet:?}");
    d.shutdown().await;
}

/// A real `parabellumd`, killed when dropped.
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(paths: &Paths) -> Process {
    Process(
        Command::new(env!("CARGO_BIN_EXE_parabellumd"))
            .env(pb_core::paths::ROOT_ENV, &paths.root)
            .env_remove(pb_core::paths::SOCKET_ENV)
            .env_remove("XPC_SERVICE_NAME")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// [`spawn`], then wait until the socket answers.
fn launch(paths: &Paths) -> Process {
    let mut p = spawn(paths);
    let deadline = Instant::now() + Duration::from_secs(60);
    while Client::connect(&paths.socket, Some(Duration::from_secs(5))).is_err() {
        assert!(p.0.try_wait().unwrap().is_none(), "the daemon exited");
        assert!(Instant::now() < deadline, "the socket never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    p
}

fn terminate(mut p: Process) {
    // SAFETY: plain signal to our own child, not reaped yet.
    unsafe {
        libc::kill(p.0.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = p.0.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            return;
        }
        assert!(Instant::now() < deadline, "SIGTERM ignored");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn five_crashes_lead_to_safe_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(tmp.path());
    let marker = paths.state_dir().join("safe-mode");
    for i in 0..5 {
        let p = launch(&paths);
        assert!(!marker.exists(), "safe mode too early (start {i})");
        drop(p); // SIGKILL
    }
    let p = launch(&paths);
    // Written before the socket opens.
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        format!("{}\n", pb_core::VERSION)
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let a: Vec<Alert> = cli(&paths.socket, &["alerts"]);
        if count(&a, "mode sans échec") == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "no safe-mode alert: {a:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    terminate(p);
    assert_eq!(setup::crash_streak(&paths), 0);
    let p = launch(&paths);
    assert!(!marker.exists(), "normal start after a requested stop");
    terminate(p);
}

/// Safe mode failed as well: the next start waits 30 s, and a requested stop does not have to.
#[test]
fn sigterm_ends_the_wait_before_safe_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(tmp.path());
    setup::prepare_dirs(&paths, false).unwrap();
    setup::set_crash_streak(&paths, 6);
    let p = spawn(&paths);
    let start = Instant::now();
    while setup::crash_streak(&paths) != 7 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "start not counted"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(!paths.socket.exists(), "no wait before safe mode");
    let asked = Instant::now();
    terminate(p);
    assert!(asked.elapsed() < Duration::from_secs(15));
    assert_eq!(setup::crash_streak(&paths), 0);
}

/// A normal start that fails while the streak cannot be written either (full disk): safe mode at once,
/// otherwise the daemon would restart forever without ever answering the app.
#[test]
fn failed_start_that_cannot_be_counted_goes_to_safe_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(tmp.path());
    setup::prepare_dirs(&paths, false).unwrap();
    // Folders in the way stand in for failing writes.
    std::fs::create_dir(paths.state_dir().join("crash-streak")).unwrap();
    std::fs::create_dir(paths.state_db()).unwrap();
    let p = launch(&paths);
    assert!(paths.state_dir().join("safe-mode").exists());
    terminate(p);
}

/// A stop asked during the start-up is a requested stop: exit code 0, nothing counted.
#[test]
fn sigterm_during_start_is_a_clean_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(tmp.path());
    setup::prepare_dirs(&paths, false).unwrap();
    let p = spawn(&paths);
    let start = Instant::now();
    while setup::crash_streak(&paths) != 1 {
        assert!(start.elapsed() < Duration::from_secs(20), "never started");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The handlers are installed right after the count.
    std::thread::sleep(Duration::from_millis(100));
    terminate(p);
    assert_eq!(setup::crash_streak(&paths), 0);
}

/// Full disk: the alert only lives in memory, so the notes it comes from are kept for the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notes_are_kept_until_their_alert_is_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = options(tmp.path()).paths;
    drop(pb_daemon::store::Store::open(&paths.state_db()).unwrap());
    let sql = |text: &str| {
        let db = rusqlite::Connection::open(paths.state_db()).unwrap();
        db.execute_batch(text).unwrap();
    };
    sql("CREATE TRIGGER full BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'full'); END;");
    let notes = ["update-rolled-back", "crash-note"].map(|n| paths.state_dir().join(n));
    std::fs::write(&notes[0], "9.8.7\n1\n").unwrap();
    setup::write_crash_note(&paths, "tâche figée").unwrap();
    for refused in [true, false] {
        if !refused {
            sql("DROP TRIGGER full;");
        }
        let d = daemon(tmp.path(), limits()).await;
        let a = alerts(&d).await;
        assert_eq!(count(&a, "Mise à jour annulée"), 1, "refused: {refused}");
        assert_eq!(count(&a, "erreur interne"), 1, "refused: {refused}");
        for n in &notes {
            assert_eq!(n.exists(), refused, "{}", n.display());
        }
        d.shutdown().await;
    }
}
