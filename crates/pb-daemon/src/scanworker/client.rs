//! Daemon side of the scan worker: [`WorkerEngine`] implements [`ScanEngine`] by forwarding scans to
//! `parabellumd --scan-worker` (see the module doc of [`super`]).
//!
//! - **Who runs the worker**: the console user (so it can read what that user downloads), `nobody`
//!   when nobody is logged in. A new console user gets a new worker.
//! - **What it cannot read**: a file the worker is refused is never handed to root's parsers when the
//!   refusal could be attacker-made (`chmod 000` on one's own file): the daemon hashes it and checks
//!   the hash only. Root-owned files the worker cannot read (writing them already took root) go to the
//!   in-process engine, loaded only the first time it is needed.
//! - **Crashes**: requests of a worker that died are retried once on a fresh worker; a file that
//!   crashes it twice is reported as suspicious (`Evasion.ScannerCrash`) and never retried as root.
//!   Restarts are rate-limited ([`MAX_RESTARTS`] per [`RESTART_WINDOW`]).
//! - **Startup**: `sandbox` falls back to `user` if the Seatbelt profile cannot be applied (before any
//!   file is read), and the loader falls back to the in-process engine only if no worker starts at all.

use super::{
    read_line, write_msg, FromWorker, ToWorker, WorkerInfo, EXIT_ISOLATION_FAILED, WORKER_ARG,
};
use crate::adapters::{EngineAdapter, EngineLoaderImpl};
use crate::backends::{BackendError, ReportSink, ScanEngine, ScanOpts};
use pb_core::config::{Config, ISOLATION_SANDBOX, ISOLATION_USER};
use pb_core::model::*;
use pb_core::paths::Paths;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Engine load (YARA-X compilation on a cold cache) can take a while.
const READY_TIMEOUT: Duration = Duration::from_secs(180);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SIGNING_TIMEOUT: Duration = Duration::from_secs(180);
/// A single-file scan (a 4 GB DMG mounted and walked) may legitimately take long; beyond this the
/// worker is considered stuck, killed, and the file reported (`Evasion.ScannerCrash` after a retry).
const SCAN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const MAX_RESTARTS: usize = 6;
pub const RESTART_WINDOW: Duration = Duration::from_secs(600);

/// How scans are isolated right now (status view).
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
pub struct IsolationStatus {
    /// Requested `scan.isolation`.
    pub requested: String,
    /// Effective: `sandbox`, `user`, `off`.
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_uid: Option<u32>,
    pub restarts: u32,
    /// Files whose verdict comes from their hash only (worker refused, not root-owned).
    pub hash_only: u64,
    /// Root-owned files scanned inside the daemon.
    pub in_daemon: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Dernier échec de chargement du moteur « en process » (fichiers root illisibles par le worker) :
    /// posé à l'échec, effacé au prochain chargement réussi. Tant qu'il est posé, ces fichiers ne sont
    /// vérifiés que par leur empreinte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inproc_error: Option<String>,
}

static STATUS: OnceLock<Mutex<IsolationStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<IsolationStatus> {
    STATUS.get_or_init(|| {
        Mutex::new(IsolationStatus {
            requested: ISOLATION_SANDBOX.into(),
            mode: "off".into(),
            ..Default::default()
        })
    })
}

fn update_status(f: impl FnOnce(&mut IsolationStatus)) {
    f(&mut status_cell().lock().unwrap_or_else(|e| e.into_inner()));
}

/// Current isolation state.
pub fn isolation_status() -> IsolationStatus {
    status_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The loader could not start any worker: scans run in the daemon.
pub fn note_fallback(err: &BackendError) {
    update_status(|s| {
        s.mode = "off".into();
        s.worker_uid = None;
        s.message = Some(format!("analyse isolée indisponible : {err}"));
    });
}

/// The configuration a worker gets: only what the engine reads (no tokens, passwords, API keys).
pub fn worker_config(cfg: &Config) -> Config {
    Config {
        scan: cfg.scan.clone(),
        ml: cfg.ml.clone(),
        ..Config::default()
    }
}

/// `report_path` (`<file>` or `<container>!/<member>`) is one of `roots` or inside one.
pub fn path_allowed(report_path: &str, roots: &[PathBuf]) -> bool {
    let top = report_path.split("!/").next().unwrap_or(report_path);
    let p = Path::new(top);
    p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && roots.iter().any(|r| p.starts_with(r))
}

/// An error string that means "permission denied" (`os error 13` / `EPERM`).
pub fn is_permission_error(err: &str) -> bool {
    err.contains("os error 13")
        || err.contains("os error 1)")
        || err.contains("Permission denied")
        || err.contains("Operation not permitted")
}

struct Conn {
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    pending: Mutex<HashMap<u64, mpsc::Sender<FromWorker>>>,
    alive: AtomicBool,
    uid: u32,
    gid: u32,
    home: Option<PathBuf>,
    cfg_sent: Mutex<String>,
    /// From the worker's `Ready`: disk images may only be mounted under `<work_dir>/mnt`.
    work_dir: Mutex<Option<PathBuf>>,
    /// Detach targets of the images attached for this worker (detached if it dies).
    attached: Mutex<Vec<Vec<String>>>,
    /// Roots of the scan requests in flight: the only images the worker may ask to attach, besides
    /// images inside its own `mnt/` (audit 2026-12, SBX-1).
    scan_roots: Mutex<HashMap<u64, Vec<PathBuf>>>,
    /// `hdiutil attach` threads running for this worker (audit 2026-12, SBX-3).
    attaching: std::sync::atomic::AtomicUsize,
}

/// Concurrent `hdiutil attach` asked by one worker (it attaches one image at a time; a flood means a
/// broken or hostile worker).
const MAX_ATTACHING: usize = 4;

/// Largest clean report a worker may store in the verdict cache.
const MAX_CACHED_REPORT: usize = 64 * 1024;

/// Work folder announced by the worker: `<tmp>/parabellum-scan-<uid>-<id>` and nothing else
/// (audit 2026-12, SBX-2: a worker could otherwise move the allowed mount root anywhere).
pub fn work_dir_ok(dir: &Path, uid: u32) -> bool {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    let prefix = format!("parabellum-scan-{uid}-");
    dir.parent() == Some(base.as_path())
        && dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.len() > prefix.len()
                && n.starts_with(&prefix)
                && n[prefix.len()..].bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// An image the worker may have attached: inside a root of a request in flight, or inside its `mnt/`
/// (an image found in an image).
pub fn attach_allowed(image: &Path, roots: &[PathBuf], mount_root: &Path) -> bool {
    let s = image.to_string_lossy();
    image.starts_with(mount_root) || path_allowed(&s, roots)
}

impl Conn {
    fn run_as(&self) -> Option<(u32, u32)> {
        // SAFETY: geteuid has no preconditions.
        (unsafe { libc::geteuid() } == 0).then_some((self.uid, self.gid))
    }

    /// `hdiutil attach` for the worker, as its user, outside its sandbox.
    fn attach_for_worker(
        &self,
        image: &Path,
        mount_root: &Path,
    ) -> Result<pb_engine::diskimage::DiskMount, String> {
        let expected = self
            .work_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|w| w.join("mnt"));
        if expected.as_deref() != Some(mount_root) {
            return Err("point de montage refusé".into());
        }
        if !image.is_absolute()
            || image
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("chemin d'image refusé".into());
        }
        let roots: Vec<PathBuf> = self
            .scan_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flatten()
            .cloned()
            .collect();
        if !attach_allowed(image, &roots, mount_root) {
            return Err("image hors de l'analyse en cours".into());
        }
        let m = pb_engine::diskimage::hdiutil_attach(
            image,
            mount_root,
            self.run_as(),
            self.home.as_deref(),
            None,
        )?;
        if m.mounts.iter().any(|p| !p.starts_with(mount_root)) {
            for t in m.detach_targets() {
                if pb_engine::diskimage::hdiutil_detach(&t, self.run_as()) {
                    break;
                }
            }
            return Err("point de montage inattendu".into());
        }
        self.attached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(m.detach_targets());
        Ok(m)
    }

    /// Detach an image this worker had attached (any of its targets names it).
    fn detach_for_worker(&self, target: &str) {
        let set = {
            let mut a = self.attached.lock().unwrap_or_else(|e| e.into_inner());
            match a.iter().position(|s| s.iter().any(|t| t == target)) {
                Some(i) => a.remove(i),
                None => return,
            }
        };
        for t in set {
            if pb_engine::diskimage::hdiutil_detach(&t, self.run_as()) {
                break;
            }
        }
    }

    fn detach_all(&self) {
        let sets = std::mem::take(&mut *self.attached.lock().unwrap_or_else(|e| e.into_inner()));
        for set in sets {
            for t in set {
                if pb_engine::diskimage::hdiutil_detach(&t, self.run_as()) {
                    break;
                }
            }
        }
    }
}

impl Conn {
    fn send(&self, msg: &ToWorker) -> Result<(), String> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err("processus d'analyse arrêté".into());
        }
        match msg {
            ToWorker::ScanFile { id, path, .. } => {
                self.scan_roots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(*id, vec![path.clone()]);
            }
            ToWorker::ScanTree { id, roots, .. } => {
                self.scan_roots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(*id, roots.clone());
            }
            _ => {}
        }
        let mut w = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        write_msg(&mut *w, msg).map_err(|e| {
            self.alive.store(false, Ordering::SeqCst);
            format!("processus d'analyse injoignable : {e}")
        })
    }

    fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let mut c = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = c.kill();
        let _ = c.wait();
    }

    fn register(&self, id: u64) -> mpsc::Receiver<FromWorker> {
        let (tx, rx) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        rx
    }

    fn unregister(&self, id: u64) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.scan_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let c = self.child.get_mut().unwrap_or_else(|e| e.into_inner());
        let _ = c.kill();
        let _ = c.wait();
        self.detach_all();
    }
}

/// Everything the reader thread needs besides the connection.
#[derive(Clone)]
struct Shared {
    store: Arc<Mutex<Option<crate::store::Store>>>,
}

enum Outcome {
    Reports,
    /// The worker died (or stopped answering) during the request.
    Crashed(String),
    Failed(String),
}

/// A lazily loaded value dropped after `idle` without use (the in-daemon engine, like clamd).
///
/// Après un échec de chargement, aucun nouvel essai avant `retry_after` (le chargement se fait sous le
/// verrou : sans ce délai, chaque fichier root d'une analyse complète relancerait une compilation).
struct IdleSlot<T> {
    inner: Mutex<SlotInner<T>>,
}

struct SlotInner<T> {
    value: Option<T>,
    last_used: Option<Instant>,
    idle: Duration,
    last_failure: Option<Instant>,
}

impl<T> Default for IdleSlot<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(SlotInner {
                value: None,
                last_used: None,
                idle: Duration::from_secs(600),
                last_failure: None,
            }),
        }
    }
}

impl<T: Clone> IdleSlot<T> {
    /// The value (loaded on demand); counts as a use. `None` if the load fails or if the last failure
    /// is more recent than `retry_after` at `now` (no new attempt then). The isolation status carries
    /// the failure (`inproc_error`) until a load succeeds.
    fn get_or_load_at(
        &self,
        now: Instant,
        idle: Duration,
        retry_after: Duration,
        load: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.idle = idle;
        if g.value.is_none() {
            if g.last_failure
                .is_some_and(|t| now.saturating_duration_since(t) < retry_after)
            {
                return None;
            }
            match load() {
                Ok(v) => {
                    g.value = Some(v);
                    g.last_failure = None;
                    update_status(|s| s.inproc_error = None);
                }
                Err(e) => {
                    g.last_failure = Some(now);
                    update_status(|s| {
                        s.inproc_error = Some(format!(
                            "moteur en process indisponible ({e}) : fichiers root illisibles par l'analyse isolée vérifiés par empreinte seulement"
                        ));
                    });
                }
            }
        }
        if g.value.is_some() {
            g.last_used = Some(now);
        }
        g.value.clone()
    }

    /// The value if loaded; does not count as a use.
    fn peek(&self) -> Option<T> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .value
            .clone()
    }
}

impl<U> IdleSlot<Arc<U>> {
    /// Drops the value if unused for `idle` at `now` and no clone is alive (an analysis in
    /// progress keeps it). Returns whether it was dropped.
    fn reap_at(&self, now: Instant) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.value.as_ref().is_some_and(|v| Arc::strong_count(v) > 1) {
            // Long analysis still running: counts as use.
            g.last_used = Some(now);
            return false;
        }
        let expired = g.value.is_some()
            && g.last_used
                .is_none_or(|t| now.saturating_duration_since(t) >= g.idle);
        if expired {
            g.value = None;
            g.last_used = None;
        }
        expired
    }
}

fn spawn_inproc_reaper(slot: std::sync::Weak<IdleSlot<Arc<EngineAdapter>>>) {
    std::thread::Builder::new()
        .name("inproc-engine-reaper".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(30));
            let Some(s) = slot.upgrade() else { break };
            if s.reap_at(Instant::now()) {
                tracing::info!("in-daemon engine unloaded (idle)");
            }
        })
        .ok();
}

/// [`ScanEngine`] backed by the unprivileged worker.
pub struct WorkerEngine {
    paths: Paths,
    exe: PathBuf,
    /// Effective mode for new workers (`sandbox` may have been downgraded to `user`).
    mode: Mutex<String>,
    conn: Mutex<Option<Arc<Conn>>>,
    restarts: Mutex<VecDeque<Instant>>,
    info: Mutex<WorkerInfo>,
    shared: Shared,
    allowlist: Mutex<Vec<String>>,
    inproc: Arc<IdleSlot<Arc<EngineAdapter>>>,
    next_id: AtomicU64,
}

fn worker_ids() -> (u32, u32, Option<PathBuf>) {
    // SAFETY: geteuid / getegid have no preconditions.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if euid != 0 {
        return (euid, egid, std::env::var_os("HOME").map(PathBuf::from));
    }
    if let Some(u) = pb_monitor::console_user().filter(|u| u.uid != 0) {
        return (u.uid, u.gid, Some(u.home));
    }
    // Nobody logged in.
    match crate::clamd::nobody_ids() {
        Some((u, g)) => (u, g, None),
        None => (u32::MAX - 1, u32::MAX - 1, None),
    }
}

static WORKER_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Tests: the `parabellumd` binary to start as worker (default: the running executable).
pub fn set_worker_exe(path: impl Into<PathBuf>) {
    let _ = WORKER_EXE.set(path.into());
}

impl WorkerEngine {
    /// Starts the first worker (blocking until it has loaded the engine).
    pub fn start(paths: &Paths, cfg: &Config) -> Result<Self, BackendError> {
        let exe = match WORKER_EXE.get() {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| {
                BackendError::Failed(format!("binaire du daemon introuvable : {e}"))
            })?,
        };
        let requested = cfg.scan.isolation.clone();
        let mode = if requested == ISOLATION_SANDBOX && !cfg!(target_os = "macos") {
            ISOLATION_USER.to_string()
        } else {
            requested.clone()
        };
        let w = Self {
            paths: paths.clone(),
            exe,
            mode: Mutex::new(mode),
            conn: Mutex::new(None),
            restarts: Mutex::new(VecDeque::new()),
            info: Mutex::new(WorkerInfo::default()),
            shared: Shared {
                store: Arc::new(Mutex::new(None)),
            },
            allowlist: Mutex::new(Vec::new()),
            inproc: Arc::new(IdleSlot::default()),
            next_id: AtomicU64::new(1),
        };
        update_status(|s| {
            s.requested = requested;
            s.message = None;
        });
        spawn_inproc_reaper(Arc::downgrade(&w.inproc));
        let c = w.spawn(cfg).map_err(BackendError::Failed)?;
        *w.conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
        Ok(w)
    }

    fn spawn(&self, cfg: &Config) -> Result<Arc<Conn>, String> {
        let mode = self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match self.spawn_mode(cfg, &mode) {
            Ok(c) => Ok(c),
            Err((code, e)) if code == Some(EXIT_ISOLATION_FAILED) && mode == ISOLATION_SANDBOX => {
                tracing::error!(error = %e, "Seatbelt profile refused: worker runs unprivileged without it");
                *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = ISOLATION_USER.into();
                update_status(|s| {
                    s.message = Some(format!(
                        "profil Seatbelt refusé ({e}) : analyse non privilégiée sans bac à sable"
                    ));
                });
                self.spawn_mode(cfg, ISOLATION_USER).map_err(|(_, e)| e)
            }
            Err((_, e)) => Err(e),
        }
    }

    fn spawn_mode(&self, cfg: &Config, mode: &str) -> Result<Arc<Conn>, (Option<i32>, String)> {
        let (uid, gid, home) = worker_ids();
        let mut cmd = Command::new(&self.exe);
        cmd.arg(WORKER_ARG)
            .arg("--uid")
            .arg(uid.to_string())
            .arg("--gid")
            .arg(gid.to_string())
            .arg("--isolation")
            .arg(mode)
            .arg("--root")
            .arg(&self.paths.root);
        if let Some(s) = crate::clamd::socket_path() {
            cmd.arg("--clamd-socket").arg(s);
        }
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(h) = &home {
            cmd.env("HOME", h);
        }
        if let Ok(l) = std::env::var("RUST_LOG") {
            cmd.env("RUST_LOG", l);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| (None, format!("lancement du processus d'analyse : {e}")))?;
        let stdin = child.stdin.take().ok_or((None, "stdin".to_string()))?;
        let stdout = child.stdout.take().ok_or((None, "stdout".to_string()))?;
        if let Some(err) = child.stderr.take() {
            std::thread::Builder::new()
                .name("scan-worker-log".into())
                .spawn(move || {
                    for line in BufReader::new(err).lines().map_while(Result::ok) {
                        let line: String = line.chars().take(1000).collect();
                        tracing::info!(target: "scan_worker", "{line}");
                    }
                })
                .ok();
        }
        let conn = Arc::new(Conn {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            pending: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            uid,
            gid,
            home: home.clone(),
            cfg_sent: Mutex::new(String::new()),
            work_dir: Mutex::new(None),
            attached: Mutex::new(Vec::new()),
            scan_roots: Mutex::new(HashMap::new()),
            attaching: std::sync::atomic::AtomicUsize::new(0),
        });
        // The worker loads its engine with the first message: the (scrubbed) configuration.
        let wc = worker_config(cfg);
        let json = serde_json::to_string(&wc).unwrap_or_default();
        conn.send(&ToWorker::Config {
            config: Box::new(wc),
        })
        .map_err(|e| (None, e))?;
        *conn.cfg_sent.lock().unwrap_or_else(|e| e.into_inner()) = json;

        let (ready_tx, ready_rx) = mpsc::channel::<WorkerInfo>();
        let reader_conn = Arc::downgrade(&conn);
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("scan-worker-io".into())
            .spawn(move || reader_loop(stdout, reader_conn, shared, ready_tx))
            .map_err(|e| (None, format!("thread : {e}")))?;

        match ready_rx.recv_timeout(READY_TIMEOUT) {
            Ok(info) => {
                if info.uid == 0 {
                    conn.kill();
                    return Err((
                        None,
                        "le processus d'analyse est resté root : refusé".into(),
                    ));
                }
                for w in &info.warnings {
                    tracing::warn!(warning = %w, "engine (worker)");
                }
                tracing::info!(uid = info.uid, sandboxed = info.sandboxed, db = ?info.db.version, "scan worker ready");
                let hashes = self
                    .allowlist
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if !hashes.is_empty() {
                    let _ = conn.send(&ToWorker::Allowlist { hashes });
                }
                let effective = if info.sandboxed {
                    ISOLATION_SANDBOX
                } else {
                    ISOLATION_USER
                };
                update_status(|s| {
                    s.mode = effective.into();
                    s.worker_uid = Some(info.uid);
                });
                *self.info.lock().unwrap_or_else(|e| e.into_inner()) = info;
                Ok(conn)
            }
            Err(_) => {
                // Gone before Ready: read its exit code (isolation failure is reported distinctly).
                let code = {
                    let mut c = conn.child.lock().unwrap_or_else(|e| e.into_inner());
                    let deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match c.try_wait() {
                            Ok(Some(st)) => break st.code(),
                            _ if Instant::now() > deadline => break None,
                            _ => std::thread::sleep(Duration::from_millis(50)),
                        }
                    }
                };
                conn.kill();
                Err((
                    code,
                    match code {
                        Some(EXIT_ISOLATION_FAILED) => "isolation impossible".to_string(),
                        Some(c) => {
                            format!("le processus d'analyse s'est arrêté au démarrage (code {c})")
                        }
                        None => "le processus d'analyse n'a pas répondu".to_string(),
                    },
                ))
            }
        }
    }

    /// A live connection for the current console user, (re)started if needed.
    fn connection(&self, cfg: &Config) -> Result<Arc<Conn>, String> {
        let mut g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let want_uid = worker_ids().0;
        if let Some(c) = g.as_ref() {
            let idle = c
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            if c.alive.load(Ordering::SeqCst) && (c.uid == want_uid || !idle) {
                let c = c.clone();
                drop(g);
                self.sync_config(&c, cfg)?;
                return Ok(c);
            }
            if c.alive.load(Ordering::SeqCst) {
                tracing::info!(
                    old = c.uid,
                    new = want_uid,
                    "console user changed: new scan worker"
                );
                c.kill();
            }
        }
        *g = None;
        {
            let mut r = self.restarts.lock().unwrap_or_else(|e| e.into_inner());
            while r.front().is_some_and(|t| t.elapsed() > RESTART_WINDOW) {
                r.pop_front();
            }
            if r.len() >= MAX_RESTARTS {
                let msg =
                    "processus d'analyse arrêté trop souvent : nouvel essai dans quelques minutes";
                update_status(|s| s.message = Some(msg.into()));
                return Err(msg.into());
            }
            r.push_back(Instant::now());
        }
        update_status(|s| s.restarts = s.restarts.saturating_add(1));
        let c = self.spawn(cfg)?;
        *g = Some(c.clone());
        Ok(c)
    }

    fn sync_config(&self, c: &Conn, cfg: &Config) -> Result<(), String> {
        let wc = worker_config(cfg);
        let json = serde_json::to_string(&wc).unwrap_or_default();
        let mut sent = c.cfg_sent.lock().unwrap_or_else(|e| e.into_inner());
        if *sent != json {
            c.send(&ToWorker::Config {
                config: Box::new(wc),
            })?;
            *sent = json;
        }
        Ok(())
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// One scan request; collects the reports until `Done`.
    #[allow(clippy::too_many_arguments)]
    fn run_scan(
        &self,
        cfg: &Config,
        build: impl Fn(u64) -> ToWorker,
        roots: &[PathBuf],
        cancel: Option<&AtomicBool>,
        on_report: &mut dyn FnMut(ScanReport) -> bool,
    ) -> Outcome {
        let c = match self.connection(cfg) {
            Ok(c) => c,
            Err(e) => return Outcome::Failed(e),
        };
        let id = self.id();
        let rx = c.register(id);
        if let Err(e) = c.send(&build(id)) {
            c.unregister(id);
            return Outcome::Crashed(e);
        }
        let started = Instant::now();
        let mut cancel_sent = false;
        let result = loop {
            if !cancel_sent && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                let _ = c.send(&ToWorker::Cancel { id });
                cancel_sent = true;
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(FromWorker::Report { report, .. }) => {
                    if !path_allowed(&report.path, roots) {
                        tracing::error!(path = %report.path, "scan worker reported a path that was not asked: dropped");
                        continue;
                    }
                    if !on_report(*report) && !cancel_sent {
                        let _ = c.send(&ToWorker::Cancel { id });
                        cancel_sent = true;
                    }
                }
                Ok(FromWorker::Done { .. }) => break Outcome::Reports,
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let limit = if roots.len() == 1 && cancel.is_none() {
                        SCAN_TIMEOUT
                    } else {
                        Duration::MAX
                    };
                    if started.elapsed() > limit {
                        c.kill();
                        break Outcome::Crashed("délai dépassé".into());
                    }
                    if !c.alive.load(Ordering::SeqCst) {
                        break Outcome::Crashed("processus d'analyse arrêté".into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Outcome::Crashed("processus d'analyse arrêté".into())
                }
            }
        };
        c.unregister(id);
        result
    }

    fn rpc(
        &self,
        cfg: Option<&Config>,
        build: impl Fn(u64) -> ToWorker,
        timeout: Duration,
    ) -> Option<FromWorker> {
        let c = match cfg {
            Some(cfg) => self.connection(cfg).ok()?,
            None => {
                let g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                match g.as_ref() {
                    Some(c) if c.alive.load(Ordering::SeqCst) => c.clone(),
                    _ => {
                        drop(g);
                        self.connection(&Config::default()).ok()?
                    }
                }
            }
        };
        let id = self.id();
        let rx = c.register(id);
        let r = c
            .send(&build(id))
            .ok()
            .and_then(|_| rx.recv_timeout(timeout).ok());
        c.unregister(id);
        r
    }

    fn inproc(&self, cfg: &Config) -> Option<Arc<EngineAdapter>> {
        let idle = Duration::from_secs(u64::from(cfg.scan.clamd_idle_minutes.max(1)) * 60);
        self.inproc
            .get_or_load_at(Instant::now(), idle, crate::clamd::RETRY_AFTER, || {
                match EngineLoaderImpl::load_adapter(&self.paths, cfg) {
                    Ok(a) => {
                        tracing::info!(
                            "in-daemon engine loaded for root-owned files the worker cannot read"
                        );
                        if let Some(s) = self
                            .shared
                            .store
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                        {
                            a.set_verdict_store(s);
                        }
                        a.set_local_allowlist(
                            &self.allowlist.lock().unwrap_or_else(|e| e.into_inner()),
                        );
                        Ok(a)
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "in-daemon engine unavailable");
                        Err(e.to_string())
                    }
                }
            })
    }

    /// Verdict from the hash only (file the worker may not read, not owned by root).
    fn hash_only(&self, path: &Path, cfg: &Config, reason: &str) -> ScanReport {
        let note =
            format!("illisible pour l'analyse isolée ({reason}) : empreinte vérifiée seulement");
        self.hash_checked(path, cfg, &note)
    }

    /// Root-owned item the in-daemon engine could not analyse (load failed or retry delay running).
    fn inproc_unavailable(&self, path: &Path, cfg: &Config) -> ScanReport {
        self.hash_checked(path, cfg, INPROC_UNAVAILABLE)
    }

    fn hash_checked(&self, path: &Path, cfg: &Config, note: &str) -> ScanReport {
        update_status(|s| s.hash_only += 1);
        hash_report(path, note, |h| {
            match self.rpc(
                Some(cfg),
                |id| ToWorker::LookupHash {
                    id,
                    sha256: h.to_string(),
                },
                RPC_TIMEOUT,
            ) {
                Some(FromWorker::Hash { detection, .. }) => detection,
                _ => None,
            }
        })
    }

    fn crash_report(path: &Path, why: &str) -> ScanReport {
        ScanReport {
            path: path.to_string_lossy().into_owned(),
            verdict: Verdict::Suspicious,
            score: 0.5,
            detections: vec![Detection {
                engine: DetectionEngine::Heuristic,
                name: "Evasion.ScannerCrash".into(),
                severity: Severity::Medium,
                confidence: 0.5,
                details: Some(format!(
                    "ce fichier a arrêté deux fois le processus d'analyse isolé ({why}) : à examiner, pas analysé en root"
                )),
            }],
            error: Some(format!("analyse interrompue : {why}")),
            ..Default::default()
        }
    }

    /// Re-routes a worker refusal (see the module doc).
    fn reroute(
        &self,
        report: ScanReport,
        path: &Path,
        cfg: &Config,
        opts: &ScanOpts,
    ) -> ScanReport {
        let refused = report.error.as_deref().is_some_and(is_permission_error)
            && report.sha256.is_none()
            && report.detections.is_empty();
        if !refused {
            return report;
        }
        let owner_root = std::fs::symlink_metadata(path).is_ok_and(|m| m.uid() == 0);
        if owner_root {
            if let Some(a) = self.inproc(cfg) {
                update_status(|s| s.in_daemon += 1);
                return a.scan_file(path, cfg, opts);
            }
            return self.inproc_unavailable(path, cfg);
        }
        self.hash_only(path, cfg, "accès refusé")
    }
}

/// Note d'un élément root que le moteur en process n'a pas pu analyser (empreinte vérifiée seulement).
const INPROC_UNAVAILABLE: &str =
    "moteur en process indisponible : non analysé, empreinte vérifiée seulement";

/// Rapport fondé sur l'empreinte seule : SHA-256 du fichier, puis `lookup` (base d'empreintes du
/// moteur). Empreinte connue : `Malicious`. Sinon le verdict reste `Clean` **avec** `error` posé : la
/// convention existante pour « non analysé » (fichier illisible, analyse interrompue), comptée en
/// erreur et conservée dans le rapport de job, jamais traitée comme menace par `process_report`. Le
/// `sha256` est toujours rempli quand le fichier a pu être lu (liste de blocage locale, VirusTotal,
/// « Autoriser »). Un dossier ou un fichier illisible donne seulement l'erreur.
fn hash_report(
    path: &Path,
    note: &str,
    lookup: impl FnOnce(&str) -> Option<Detection>,
) -> ScanReport {
    let started = Instant::now();
    let mut r = ScanReport {
        path: path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let md = std::fs::symlink_metadata(path);
    if let Ok(m) = &md {
        r.size = m.len();
    }
    if md.as_ref().is_ok_and(|m| m.is_dir()) {
        r.size = 0;
        r.error = Some(format!("{note} (dossier)"));
    } else {
        match pb_engine::sha256_file(path) {
            Ok(h) => {
                if let Some(d) = lookup(&h) {
                    r.verdict = Verdict::Malicious;
                    r.score = 1.0;
                    r.detections.push(d);
                }
                r.sha256 = Some(h);
                r.error = Some(note.to_string());
            }
            Err(e) => r.error = Some(format!("{note} ; cannot read: {e}")),
        }
    }
    r.duration_ms = started.elapsed().as_millis() as u64;
    r
}

fn reader_loop(
    stdout: std::process::ChildStdout,
    conn: std::sync::Weak<Conn>,
    shared: Shared,
    ready: mpsc::Sender<WorkerInfo>,
) {
    let mut r = BufReader::with_capacity(256 * 1024, stdout);
    let mut buf = Vec::new();
    let mut ready = Some(ready);
    loop {
        match read_line(&mut r, &mut buf) {
            Ok(Some(())) => {}
            Ok(None) => break,
            Err(e) => {
                tracing::error!(error = %e, "scan worker protocol error: worker dropped");
                break;
            }
        }
        let msg: FromWorker = match serde_json::from_slice(&buf) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "scan worker sent an invalid message: worker dropped");
                break;
            }
        };
        let Some(c) = conn.upgrade() else { break };
        match msg {
            FromWorker::Ready { info } => {
                {
                    // First Ready only, and only a folder shaped like the worker's own.
                    let mut wd = c.work_dir.lock().unwrap_or_else(|e| e.into_inner());
                    if wd.is_none() {
                        match info.work_dir.as_deref() {
                            Some(d) if work_dir_ok(d, c.uid) => *wd = Some(d.to_path_buf()),
                            Some(d) => {
                                tracing::error!(dir = %d.display(), "scan worker announced an unexpected work folder: disk images disabled")
                            }
                            None => {}
                        }
                    }
                }
                if let Some(tx) = ready.take() {
                    let _ = tx.send(*info);
                }
            }
            FromWorker::Attach {
                rid,
                image,
                mount_root,
            } => {
                // hdiutil takes seconds: never block the reader, but bound the threads.
                if c.attaching.fetch_add(1, Ordering::SeqCst) >= MAX_ATTACHING {
                    c.attaching.fetch_sub(1, Ordering::SeqCst);
                    let _ = c.send(&ToWorker::Attached {
                        rid,
                        mount: None,
                        error: Some("trop d'images en cours de montage".into()),
                    });
                    continue;
                }
                let c2 = c.clone();
                std::thread::spawn(move || {
                    let (mount, error) = match c2.attach_for_worker(&image, &mount_root) {
                        Ok(m) => (Some(m), None),
                        Err(e) => {
                            tracing::warn!(image = %image.display(), error = %e, "disk image not attached for the worker");
                            (None, Some(e))
                        }
                    };
                    c2.attaching.fetch_sub(1, Ordering::SeqCst);
                    let _ = c2.send(&ToWorker::Attached { rid, mount, error });
                });
            }
            FromWorker::Detach { target } => {
                let c2 = c.clone();
                std::thread::spawn(move || c2.detach_for_worker(&target));
            }
            FromWorker::CacheGet { rid, key } => {
                let report = if key.len() <= 512 {
                    shared
                        .store
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(|s| s.verdict_get(&key).ok().flatten())
                        .and_then(|j| serde_json::from_str::<ScanReport>(&j).ok())
                } else {
                    None
                };
                let _ = c.send(&ToWorker::CacheReply { rid, report });
            }
            FromWorker::CachePut { key, report } => {
                // Only clean verdicts are ever cached by the engine; anything else is refused here.
                if key.len() <= 512
                    && report.verdict == Verdict::Clean
                    && report.detections.is_empty()
                {
                    if let (Some(s), Ok(json)) = (
                        shared
                            .store
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref(),
                        serde_json::to_string(&report),
                    ) {
                        // A clean report is a few hundred bytes: a huge one is a worker filling
                        // root's database (audit 2026-12, SBX-4).
                        if json.len() <= MAX_CACHED_REPORT {
                            let _ = s.verdict_put(&key, &json, pb_core::now_ts());
                        }
                    }
                }
            }
            other => {
                let id = match &other {
                    FromWorker::Report { id, .. }
                    | FromWorker::Done { id }
                    | FromWorker::Signing { id, .. }
                    | FromWorker::Bool { id, .. }
                    | FromWorker::Hash { id, .. } => *id,
                    _ => continue,
                };
                let tx = c
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(other);
                }
            }
        }
    }
    if let Some(c) = conn.upgrade() {
        c.alive.store(false, Ordering::SeqCst);
        c.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let _ = c.child.lock().unwrap_or_else(|e| e.into_inner()).kill();
        c.detach_all();
    }
}

impl ScanEngine for WorkerEngine {
    fn scan_file(&self, path: &Path, cfg: &Config, opts: &ScanOpts) -> ScanReport {
        let lease = crate::clamd::lease(cfg, opts);
        let roots = [path.to_path_buf()];
        let mut last = String::new();
        for attempt in 0..2 {
            let mut got: Option<ScanReport> = None;
            let outcome = self.run_scan(
                cfg,
                |id| ToWorker::ScanFile {
                    id,
                    path: path.to_path_buf(),
                    opts: opts.clone(),
                    clamd_socket: lease.socket(),
                },
                &roots,
                None,
                &mut |r| {
                    got = Some(r);
                    true
                },
            );
            match outcome {
                Outcome::Reports => {
                    let r = got.unwrap_or_else(|| ScanReport {
                        path: path.to_string_lossy().into_owned(),
                        error: Some("aucun résultat du processus d'analyse".into()),
                        ..Default::default()
                    });
                    return self.reroute(r, path, cfg, opts);
                }
                Outcome::Failed(e) => {
                    return ScanReport {
                        path: path.to_string_lossy().into_owned(),
                        error: Some(e),
                        ..Default::default()
                    }
                }
                Outcome::Crashed(e) => {
                    tracing::warn!(path = %path.display(), attempt, error = %e, "scan worker died during a scan");
                    last = e;
                }
            }
        }
        Self::crash_report(path, &last)
    }

    fn scan_tree(
        &self,
        roots: &[PathBuf],
        cfg: &Config,
        opts: &ScanOpts,
        cancel: &AtomicBool,
        sink: ReportSink<'_>,
    ) {
        let lease = crate::clamd::lease(cfg, opts);
        let mut refused_root: Vec<PathBuf> = Vec::new();
        let mut stop = false;
        let outcome = self.run_scan(
            cfg,
            |id| ToWorker::ScanTree {
                id,
                roots: roots.to_vec(),
                opts: opts.clone(),
                clamd_socket: lease.socket(),
            },
            roots,
            Some(cancel),
            &mut |r| {
                if r.error.as_deref().is_some_and(is_permission_error)
                    && r.sha256.is_none()
                    && !r.path.contains("!/")
                {
                    let p = PathBuf::from(&r.path);
                    if std::fs::symlink_metadata(&p).is_ok_and(|m| m.uid() == 0) {
                        refused_root.push(p);
                        return true;
                    }
                    if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                        let h = self.hash_only(&p, cfg, "accès refusé");
                        if !sink(h) {
                            stop = true;
                            return false;
                        }
                        return true;
                    }
                }
                if !sink(r) {
                    stop = true;
                    return false;
                }
                true
            },
        );
        match outcome {
            Outcome::Reports => {}
            Outcome::Failed(e) | Outcome::Crashed(e) => {
                tracing::error!(error = %e, "tree scan in the worker interrupted");
                for root in roots {
                    if !sink(ScanReport {
                        path: root.to_string_lossy().into_owned(),
                        error: Some(format!("analyse interrompue : {e}")),
                        ..Default::default()
                    }) {
                        return;
                    }
                }
            }
        }
        if stop || cancel.load(Ordering::Relaxed) || refused_root.is_empty() {
            return;
        }
        // Root-owned folders / files the console user cannot open (system areas of a full scan).
        if let Some(a) = self.inproc(cfg) {
            update_status(|s| s.in_daemon += refused_root.len() as u64);
            a.scan_tree(&refused_root, cfg, opts, cancel, sink);
        } else {
            for p in &refused_root {
                if cancel.load(Ordering::Relaxed) || !sink(self.inproc_unavailable(p, cfg)) {
                    return;
                }
            }
        }
    }

    fn signing_info(&self, path: &Path) -> Option<SigningInfo> {
        match self.rpc(
            None,
            |id| ToWorker::Signing {
                id,
                path: path.to_path_buf(),
            },
            SIGNING_TIMEOUT,
        ) {
            Some(FromWorker::Signing { info, .. }) => info,
            _ => None,
        }
    }

    fn is_trusted_team(&self, team_id: &str) -> bool {
        matches!(
            self.rpc(
                None,
                |id| ToWorker::TrustedTeam {
                    id,
                    team_id: team_id.to_string()
                },
                RPC_TIMEOUT
            ),
            Some(FromWorker::Bool { value: true, .. })
        )
    }

    fn lookup_hash(&self, sha256: &str) -> Option<Detection> {
        match self.rpc(
            None,
            |id| ToWorker::LookupHash {
                id,
                sha256: sha256.to_string(),
            },
            RPC_TIMEOUT,
        ) {
            Some(FromWorker::Hash { detection, .. }) => detection,
            _ => None,
        }
    }

    fn supports_hash_lookup(&self) -> bool {
        true
    }

    fn db_status(&self) -> DbStatus {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .clone()
    }

    fn clamav_available(&self) -> bool {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clamav_available
            || crate::clamd::socket_path().is_some_and(|_| {
                [
                    "/opt/homebrew/sbin/clamd",
                    "/usr/local/sbin/clamd",
                    "/usr/local/clamav/sbin/clamd",
                ]
                .iter()
                .any(|p| Path::new(p).is_file())
            })
    }

    fn ml_loaded(&self) -> bool {
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ml_loaded
    }

    fn is_signature_grade(&self, d: &Detection, signing: Option<&SigningInfo>) -> bool {
        match self.rpc(
            None,
            |id| ToWorker::SignatureGrade {
                id,
                detection: d.clone(),
                signing: signing.cloned(),
            },
            RPC_TIMEOUT,
        ) {
            Some(FromWorker::Bool { value, .. }) => value,
            // Worker unavailable: the conservative engine rule (an untrusted signer).
            _ => pb_engine::scoring::is_signature_grade(d, false),
        }
    }

    fn set_local_allowlist(&self, sha256_hex: &[String]) {
        *self.allowlist.lock().unwrap_or_else(|e| e.into_inner()) = sha256_hex.to_vec();
        if let Some(c) = self.conn.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            let _ = c.send(&ToWorker::Allowlist {
                hashes: sha256_hex.to_vec(),
            });
        }
        if let Some(a) = self.inproc.peek() {
            a.set_local_allowlist(sha256_hex);
        }
    }

    fn set_verdict_store(&self, store: crate::store::Store) {
        *self.shared.store.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
    }
}

impl Drop for WorkerEngine {
    fn drop(&mut self) {
        if let Some(c) = self
            .conn
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            c.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_or_load<T: Clone>(
        slot: &IdleSlot<T>,
        idle: Duration,
        load: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        slot.get_or_load_at(Instant::now(), idle, crate::clamd::RETRY_AFTER, load)
    }

    /// `inproc_error` vit dans le statut global : les tests du slot qui le posent ou l'effacent
    /// ne doivent pas tourner en parallèle.
    static STATUS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn inproc_engine_unloads_when_idle() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let mut loads = 0;
        let v = get_or_load(&slot, idle, || {
            loads += 1;
            Ok(Arc::new(7))
        });
        assert_eq!(v.as_deref(), Some(&7));
        drop(v);
        // Still in use: kept.
        assert!(!slot.reap_at(Instant::now()));
        assert_eq!(slot.peek().as_deref(), Some(&7));
        // Idle for long enough: unloaded.
        assert!(slot.reap_at(Instant::now() + idle + Duration::from_secs(1)));
        assert!(slot.peek().is_none());
        // Reloaded on demand.
        let v = get_or_load(&slot, idle, || {
            loads += 1;
            Ok(Arc::new(8))
        });
        assert_eq!(v.as_deref(), Some(&8));
        assert_eq!(loads, 2);
    }

    #[test]
    fn inproc_slot_kept_while_a_clone_is_alive() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let held = get_or_load(&slot, idle, || Ok(Arc::new(1))).unwrap();
        let late = Instant::now() + idle + Duration::from_secs(1);
        assert!(!slot.reap_at(late));
        assert!(slot.peek().is_some());
        drop(held);
        // The long analysis counted as a use: a full idle period must pass again.
        assert!(!slot.reap_at(late));
        assert!(slot.reap_at(late + idle + Duration::from_secs(1)));
    }

    /// Échec de chargement : statut posé, pas de nouvel essai pendant `RETRY_AFTER`, puis essai,
    /// succès et statut effacé.
    #[test]
    fn inproc_load_failure_sets_status_and_waits_before_retrying() {
        let _status = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: IdleSlot<Arc<u32>> = IdleSlot::default();
        let idle = Duration::from_secs(600);
        let retry = crate::clamd::RETRY_AFTER;
        let t0 = Instant::now();
        let mut loads = 0;
        let v = slot.get_or_load_at(t0, idle, retry, || {
            loads += 1;
            Err("règles illisibles".into())
        });
        assert!(v.is_none());
        assert!(isolation_status()
            .inproc_error
            .is_some_and(|e| e.contains("règles illisibles")));
        // Pendant le délai : aucun essai (le chargement serait relancé pour chaque fichier root).
        let v = slot.get_or_load_at(t0 + retry - Duration::from_secs(1), idle, retry, || {
            loads += 1;
            Ok(Arc::new(1))
        });
        assert!(v.is_none());
        assert_eq!(loads, 1);
        assert!(isolation_status().inproc_error.is_some());
        // Délai écoulé : nouvel essai, réussi, statut effacé.
        let v = slot.get_or_load_at(t0 + retry, idle, retry, || {
            loads += 1;
            Ok(Arc::new(2))
        });
        assert_eq!(v.as_deref(), Some(&2));
        assert_eq!(loads, 2);
        assert!(isolation_status().inproc_error.is_none());
        // Le message de statut général (refus Seatbelt, repli…) n'est pas touché par ce chemin.
    }

    #[test]
    fn inproc_fallback_known_hash_is_malicious_with_sha256() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("payload");
        std::fs::write(&f, b"x").unwrap();
        let mut asked = None;
        let r = hash_report(&f, INPROC_UNAVAILABLE, |h| {
            asked = Some(h.to_string());
            Some(Detection {
                engine: DetectionEngine::HashDb,
                name: "Test.Known".into(),
                severity: Severity::High,
                confidence: 1.0,
                details: None,
            })
        });
        let sha = pb_engine::sha256_file(&f).unwrap();
        assert_eq!(asked.as_deref(), Some(sha.as_str()));
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(r.detections.len(), 1);
    }

    /// Empreinte inconnue : « non analysé » visible (erreur, sha256), ni menace ni alerte Quarantaine.
    #[tokio::test]
    async fn inproc_fallback_unknown_hash_is_not_a_threat_nor_silent() {
        use crate::actions::{process_report, ReportContext};
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("sudoers");
        std::fs::write(&f, b"root ALL=(ALL) ALL\n").unwrap();
        let r = hash_report(&f, INPROC_UNAVAILABLE, |_| None);
        assert!(r.detections.is_empty());
        assert!(r.sha256.is_some());
        let err = r.error.clone().unwrap();
        assert!(err.contains("non analysé"), "{err}");
        // Visible dans le rapport de job : jobs.rs garde tout rapport non Clean ou avec erreur.
        assert!(r.verdict != Verdict::Clean || r.error.is_some());

        let ctx = Arc::new(crate::ctx::Ctx::new(
            Paths::with_root(d.path()),
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        for rc in [
            ReportContext::realtime(),
            ReportContext {
                origin: ScanOrigin::FullScan,
                job_id: Some("j".into()),
                exec: None,
            },
        ] {
            let v = process_report(&ctx, r.clone(), &rc, &f).await;
            assert_eq!(v, Verdict::Clean, "pas de menace comptée");
        }
        let alerts = ctx.store.run(|s| s.list_alerts(100, true)).await.unwrap();
        assert!(alerts.is_empty(), "aucune alerte (ni bouton Quarantaine)");

        // Dossier root non parcouru : erreur seulement.
        let r = hash_report(d.path(), INPROC_UNAVAILABLE, |_| None);
        assert!(r.sha256.is_none() && r.detections.is_empty());
        assert!(r.error.is_some_and(|e| e.contains("non analysé")));
    }

    #[test]
    fn work_dir_must_be_the_workers_own() {
        let base = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        assert!(work_dir_ok(&base.join("parabellum-scan-501-0123abcd"), 501));
        // Another user's, another place, a crafted name, nothing after the prefix.
        assert!(!work_dir_ok(&base.join("parabellum-scan-0-0123abcd"), 501));
        assert!(!work_dir_ok(
            Path::new("/Users/q/Library/parabellum-scan-501-ab"),
            501
        ));
        assert!(!work_dir_ok(&base.join("parabellum-scan-501-../x"), 501));
        assert!(!work_dir_ok(&base.join("parabellum-scan-501-"), 501));
        assert!(!work_dir_ok(Path::new("/"), 501));
    }

    #[test]
    fn attach_only_what_is_being_scanned() {
        let roots = vec![PathBuf::from("/Users/q/Downloads/a.dmg")];
        let mnt = Path::new("/private/tmp/parabellum-scan-501-ab/mnt");
        assert!(attach_allowed(
            Path::new("/Users/q/Downloads/a.dmg"),
            &roots,
            mnt
        ));
        assert!(attach_allowed(&mnt.join("img-1/inner.dmg"), &roots, mnt));
        assert!(!attach_allowed(
            Path::new("/Users/q/Documents/Secret.dmg"),
            &roots,
            mnt
        ));
        assert!(!attach_allowed(
            Path::new("/Users/q/Downloads/a.dmg"),
            &[],
            mnt
        ));
    }

    #[test]
    fn report_paths_must_belong_to_the_request() {
        let roots = vec![PathBuf::from("/Users/q/Downloads")];
        assert!(path_allowed("/Users/q/Downloads/a.dmg", &roots));
        assert!(path_allowed("/Users/q/Downloads/a.dmg!/x/evil", &roots));
        assert!(path_allowed("/Users/q/Downloads", &roots));
        assert!(!path_allowed("/etc/sudoers", &roots));
        assert!(!path_allowed(
            "/Users/q/Downloads/../../../etc/sudoers",
            &roots
        ));
        assert!(!path_allowed("/Users/q/DownloadsX/a", &roots));
        assert!(!path_allowed("relative/a", &roots));
        assert!(!path_allowed("/etc/sudoers!//Users/q/Downloads/a", &roots));
    }

    #[test]
    fn permission_errors() {
        assert!(is_permission_error(
            "cannot read: Permission denied (os error 13)"
        ));
        assert!(is_permission_error(
            "cannot access: Operation not permitted (os error 1)"
        ));
        assert!(!is_permission_error("zip: invalid archive"));
    }

    #[test]
    fn worker_config_has_no_secrets() {
        let mut cfg = Config::default();
        cfg.privacy.virustotal_api_key = Some("secret-vt".into());
        let w = worker_config(&cfg);
        let json = serde_json::to_string(&w).unwrap();
        assert!(!json.contains("secret-vt"));
        assert_eq!(w.scan, cfg.scan);
    }
}
