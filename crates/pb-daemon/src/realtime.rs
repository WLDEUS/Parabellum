//! Real-time pipeline: consumes [`MonitorEvent`]s from pb-monitor.
//!
//! - `FileActivity` → per-path debounce (quiet 2 s, max delay 30 s) → single-file scan (no ClamAV unless
//!   `scan.clamav_realtime`, in which case clean files are batched into a `downloads` job with ClamAV).
//! - `ProcessExec` → skip platform / trusted binaries, cache by cdhash, scan the executable; a signature hit
//!   kills the process (if still the same image) before quarantine. An image deleted or swapped right
//!   after exec raises « image exécutée disparue ou remplacée » ([`image_change`]).
//! - `Persistence` / `Device` → ordered worker tasks ([`crate::persistence`], [`crate::devices`]).
//! - `MonitorHealth` → watcher flags in the status.

use crate::actions::{self, ExecInfo, ReportContext};
use crate::backends::ScanOpts;
use crate::ctx::Ctx;
use crate::jobs::{self, JobSpec};
use crate::store::StatField;
use crate::system::{QosGuard, ScanPriority};
use pb_core::events::{EsProcessInfo, MonitorEvent};
use pb_core::model::*;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// A path is scanned once no event arrived for this long…
pub const DEBOUNCE_QUIET: Duration = Duration::from_secs(2);
/// …or at the latest this long after its first event (a file being written for minutes).
pub const DEBOUNCE_MAX_DELAY: Duration = Duration::from_secs(30);
/// Paths tracked by the debouncer at once (beyond: the oldest are flushed immediately).
pub const DEBOUNCE_CAP: usize = 10_000;
/// Real-time scans waiting for a slot (beyond: dropped with a warning; FSEvents storms).
pub const MAX_PENDING_SCANS: usize = 20_000;
/// Downloads batch flushed after this delay or this many files.
pub const BATCH_DELAY: Duration = Duration::from_secs(60);
pub const BATCH_MAX: usize = 100;
/// Exec verdict cache size.
pub const EXEC_CACHE_MAX: usize = 4_096;
/// One « image exécutée disparue ou remplacée » alert per (path, CDHash, gone / replaced) within this
/// window (build loops).
pub const VANISHED_ALERT_WINDOW: Duration = Duration::from_secs(3600);
const VANISHED_SEEN_MAX: usize = 1_024;

/// ES `codesigning_flags`.
pub const CS_VALID: u32 = 0x1;
pub const CS_ADHOC: u32 = 0x2;

/// Per-path debouncer (pure, time passed in).
#[derive(Debug)]
pub struct Debouncer {
    quiet: Duration,
    max_delay: Duration,
    cap: usize,
    entries: HashMap<PathBuf, (Instant, Instant)>,
}

impl Debouncer {
    pub fn new(quiet: Duration, max_delay: Duration, cap: usize) -> Self {
        Self {
            quiet,
            max_delay,
            cap: cap.max(1),
            entries: HashMap::new(),
        }
    }

    /// Record an event for `path`. Returns paths that must be flushed right away because of the cap.
    pub fn touch(&mut self, path: PathBuf, now: Instant) -> Vec<PathBuf> {
        let mut evicted = Vec::new();
        if !self.entries.contains_key(&path) && self.entries.len() >= self.cap {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (first, _))| *first)
                .map(|(p, _)| p.clone())
            {
                self.entries.remove(&oldest);
                evicted.push(oldest);
            }
        }
        self.entries
            .entry(path)
            .and_modify(|(_, last)| *last = now)
            .or_insert((now, now));
        evicted
    }

    fn due(&self, first: Instant, last: Instant) -> Instant {
        (last + self.quiet).min(first + self.max_delay)
    }

    /// Earliest instant at which some path becomes ready.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.entries.values().map(|(f, l)| self.due(*f, *l)).min()
    }

    /// Remove and return the paths ready at `now`.
    pub fn take_ready(&mut self, now: Instant) -> Vec<PathBuf> {
        let ready: Vec<PathBuf> = self
            .entries
            .iter()
            .filter(|(_, (f, l))| self.due(*f, *l) <= now)
            .map(|(p, _)| p.clone())
            .collect();
        for p in &ready {
            self.entries.remove(p);
        }
        ready
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// State shared by the dispatcher and the scan tasks it spawns.
#[derive(Default)]
pub struct RealtimeShared {
    exec_cache: Mutex<HashMap<String, (Verdict, u64, Instant)>>,
    /// Last « image disparue ou remplacée » alert per [`vanished_key`].
    vanished_seen: Mutex<HashMap<String, Instant>>,
    batch: Mutex<Vec<PathBuf>>,
    pending: AtomicUsize,
}

impl RealtimeShared {
    fn exec_cached(&self, key: &str, generation: u64) -> Option<Verdict> {
        let g = self.exec_cache.lock().unwrap_or_else(|e| e.into_inner());
        g.get(key)
            .filter(|(_, gen, at)| *gen == generation && at.elapsed() < Duration::from_secs(86_400))
            .map(|v| v.0)
    }

    fn exec_remember(&self, key: String, verdict: Verdict, generation: u64) {
        let mut g = self.exec_cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= EXEC_CACHE_MAX {
            g.retain(|_, (_, gen, at)| {
                *gen == generation && at.elapsed() < Duration::from_secs(3600)
            });
            if g.len() >= EXEC_CACHE_MAX {
                g.clear();
            }
        }
        g.insert(key, (verdict, generation, Instant::now()));
    }

    /// Whether a vanished-image alert for `key` ([`vanished_key`]) may be raised now (and record it).
    fn vanished_first_seen(&self, key: &str, now: Instant) -> bool {
        let mut g = self.vanished_seen.lock().unwrap_or_else(|e| e.into_inner());
        if g.get(key)
            .is_some_and(|at| now.saturating_duration_since(*at) < VANISHED_ALERT_WINDOW)
        {
            return false;
        }
        if g.len() >= VANISHED_SEEN_MAX {
            g.retain(|_, at| now.saturating_duration_since(*at) < VANISHED_ALERT_WINDOW);
            if g.len() >= VANISHED_SEEN_MAX {
                g.clear();
            }
        }
        g.insert(key.to_string(), now);
        true
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Dispatcher task: runs until the monitor channel closes or shutdown.
pub async fn run_dispatcher(ctx: Arc<Ctx>, mut rx: mpsc::Receiver<MonitorEvent>) {
    let shared = Arc::new(RealtimeShared::default());
    let mut deb = Debouncer::new(DEBOUNCE_QUIET, DEBOUNCE_MAX_DELAY, DEBOUNCE_CAP);
    let mut shutdown = ctx.shutdown_rx();
    let (ptx, prx) = mpsc::channel(1024);
    let (dtx, drx) = mpsc::channel(1024);
    tokio::spawn(crate::persistence::run_worker(ctx.clone(), prx));
    tokio::spawn(crate::devices::run_worker(ctx.clone(), drx));
    loop {
        let deadline = deb.next_deadline();
        tokio::select! {
            ev = rx.recv() => match ev {
                None => break,
                Some(MonitorEvent::FileActivity { path, from, source, process }) => {
                    let cfg = ctx.config();
                    if !cfg.realtime.enabled {
                        continue;
                    }
                    crate::guard::on_file(&ctx, &path, from.as_deref(), source, process.as_ref());
                    crate::intel::on_file(&ctx, &path, process.as_ref());
                    let p = PathBuf::from(path);
                    if !p.is_absolute() || ctx.is_excluded(&p, &cfg) {
                        continue;
                    }
                    if pb_monitor::has_skipped_component(&p, &cfg.scan.watch_skip_dirs) {
                        continue;
                    }
                    // Temp folders churn all day: only what could run or unpack is worth a scan there.
                    if in_temp_folder(&p)
                        && !under_explicit_watch(&p, &cfg, ctx.console_home().as_deref())
                        && !temp_file_is_risky(&p)
                    {
                        continue;
                    }
                    for evicted in deb.touch(p, Instant::now()) {
                        spawn_file_scan(&ctx, &shared, evicted);
                    }
                }
                Some(MonitorEvent::ProcessExec {
                    target,
                    args,
                    parent,
                    cwd,
                }) => {
                    let cfg = ctx.config();
                    if cfg.realtime.enabled {
                        crate::guard::on_exec(&ctx, &target, &args, parent.as_ref());
                        crate::intel::on_exec(&ctx, &target, parent.as_ref());
                    }
                    if cfg.realtime.enabled && cfg.realtime.scan_on_exec {
                        if let Some(script) = pb_core::inert::disguised_script(&target.path, &args, cwd.as_deref())
                        {
                            spawn_script_scan(&ctx, &shared, target.clone(), PathBuf::from(script));
                        }
                        if !target.is_platform_binary {
                            spawn_exec_scan(&ctx, &shared, target);
                        }
                    }
                }
                Some(MonitorEvent::Persistence { item, change }) => {
                    if ptx.send((item, change)).await.is_err() {
                        tracing::error!("persistence worker gone");
                    }
                }
                Some(MonitorEvent::Device(ev)) => {
                    if dtx.send(ev).await.is_err() {
                        tracing::error!("device worker gone");
                    }
                }
                Some(MonitorEvent::MonitorHealth { monitor, ok, message }) => {
                    apply_health(&ctx, &monitor, ok, &message);
                }
            },
            _ = sleep_until_opt(deadline) => {
                for p in deb.take_ready(Instant::now()) {
                    spawn_file_scan(&ctx, &shared, p);
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    tracing::info!("real-time dispatcher stopped");
}

/// Update watcher flags from a `MonitorHealth` event.
pub fn apply_health(ctx: &Ctx, monitor: &str, ok: bool, message: &str) {
    if ok {
        tracing::info!(monitor, message, "monitor healthy");
    } else {
        tracing::warn!(monitor, message, "monitor unhealthy");
    }
    let name = monitor.to_ascii_lowercase();
    {
        let mut st = ctx.state();
        if name.contains("fsevent") {
            st.health.fsevents = ok;
        } else if name.contains("eslogger") || name.contains("endpoint") {
            st.health.eslogger = ok;
        } else if name.contains("persist") {
            st.health.persistence_monitor = ok;
        } else if name.contains("device") || name.contains("volume") {
            st.health.device_monitor = ok;
        }
    }
    ctx.status_dirty.notify_one();
}

fn spawn_file_scan(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>, path: PathBuf) {
    if shared.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_SCANS {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        tracing::warn!(path = %path.display(), "real-time backlog full, event dropped");
        return;
    }
    let (ctx, shared) = (ctx.clone(), shared.clone());
    tokio::spawn(async move {
        scan_file_realtime(&ctx, &shared, path).await;
        shared.pending.fetch_sub(1, Ordering::SeqCst);
    });
}

fn mtime_secs(md: &std::fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `/tmp`, `/private/tmp` and the per-user temp folders under `/private/var/folders`.
pub fn in_temp_folder(path: &Path) -> bool {
    [
        "/private/tmp",
        "/tmp",
        "/private/var/folders",
        "/var/folders",
    ]
    .iter()
    .any(|t| path.starts_with(t))
}

/// A watched folder that is not a temp root itself (`/tmp`, `/private/tmp`, `$TMPDIR`) contains `path`:
/// a folder you chose to watch inside a temp area is scanned in full.
fn under_explicit_watch(path: &Path, cfg: &pb_core::config::Config, home: Option<&Path>) -> bool {
    cfg.scan.watch_paths.iter().any(|w| {
        let w = w.trim();
        if w.is_empty() || w.starts_with("$TMPDIR") {
            return false;
        }
        let dir = match home {
            Some(h) => pb_core::expand_user_path(w, h),
            None if w.starts_with('~') => return false,
            None => PathBuf::from(w),
        };
        let temp_root = [
            "/tmp",
            "/private/tmp",
            "/var/folders",
            "/private/var/folders",
        ]
        .iter()
        .any(|t| dir == Path::new(t));
        !temp_root && path.starts_with(&dir)
    })
}

/// Executable, script, archive, installer, disk image… (path, mode and magic bytes only).
fn temp_file_is_risky(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => pb_engine::filetype::is_risky(path, m.permissions().mode()),
        _ => false,
    }
}

/// Downloaded from the Internet (`com.apple.quarantine` extended attribute set by browsers, Mail,
/// AirDrop…): these files skip the real-time queue.
pub fn has_quarantine_flag(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: valid NUL-terminated strings; a NULL value buffer only asks for the size.
        let n = unsafe {
            libc::getxattr(
                c.as_ptr(),
                c"com.apple.quarantine".as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        n >= 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

async fn scan_one(ctx: &Arc<Ctx>, path: &Path) -> Option<ScanReport> {
    // Downloads (quarantine flag) also have a slot of their own, so a backlog of other files (a build,
    // an unzip in Documents) never delays the verdict on what just came from the Internet.
    let _permit = if has_quarantine_flag(path) {
        tokio::select! {
            p = ctx.download_slot.clone().acquire_owned() => p.ok()?,
            p = ctx.realtime_slots.clone().acquire_owned() => p.ok()?,
        }
    } else {
        ctx.realtime_slots.clone().acquire_owned().await.ok()?
    };
    let cfg = ctx.config();
    let engine = ctx.engine();
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let _qos = QosGuard::enter(ScanPriority::Utility, cfg.energy.background_qos);
        engine.scan_file(&p, &cfg, &ScanOpts::realtime(&cfg))
    })
    .await
    .ok()
}

async fn record_history(
    ctx: &Arc<Ctx>,
    report: &ScanReport,
    md: &std::fs::Metadata,
    verdict: Verdict,
) {
    ctx.bump_stat(StatField::FilesScanned, 1).await;
    let Some(sha) = report.sha256.clone() else {
        return;
    };
    let (path, size, mtime) = (report.path.clone(), md.len(), mtime_secs(md));
    if let Err(e) = ctx
        .store
        .run(move |s| s.record_file(&path, &sha, size, mtime, verdict, pb_core::now_ts()))
        .await
    {
        tracing::warn!(error = %e, "cannot record file history");
    }
}

/// Scan one file that settled after file activity.
pub async fn scan_file_realtime(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>, path: PathBuf) {
    let cfg = ctx.config();
    if !cfg.realtime.enabled || ctx.is_shutting_down() {
        return;
    }
    let Ok(md) = tokio::fs::symlink_metadata(&path).await else {
        return; // gone already (temporary file)
    };
    let is_app = md.is_dir() && path.extension().map(|e| e == "app").unwrap_or(false);
    if !(md.is_file() && md.len() > 0) && !is_app {
        return;
    }
    let Some(report) = scan_one(ctx, &path).await else {
        return;
    };
    if let Some(err) = &report.error {
        tracing::debug!(path = %path.display(), error = %err, "real-time scan error");
    }
    let verdict =
        actions::process_report(ctx, report.clone(), &ReportContext::realtime(), &path).await;
    record_history(ctx, &report, &md, verdict).await;
    if cfg.scan.clamav_realtime
        && verdict == Verdict::Clean
        && report.sha256.is_some()
        && md.is_file()
    {
        add_to_batch(ctx, shared, path).await;
    }
}

async fn add_to_batch(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>, path: PathBuf) {
    let (flush_now, schedule) = {
        let mut b = shared.batch.lock().unwrap_or_else(|e| e.into_inner());
        if !b.contains(&path) {
            b.push(path);
        }
        (b.len() >= BATCH_MAX, b.len() == 1)
    };
    if flush_now {
        flush_batch(ctx, shared).await;
    } else if schedule {
        let (ctx, shared) = (ctx.clone(), shared.clone());
        tokio::spawn(async move {
            tokio::time::sleep(BATCH_DELAY).await;
            flush_batch(&ctx, &shared).await;
        });
    }
}

async fn flush_batch(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>) {
    let files: Vec<PathBuf> =
        std::mem::take(&mut *shared.batch.lock().unwrap_or_else(|e| e.into_inner()));
    if files.is_empty() {
        return;
    }
    let spec = JobSpec {
        report_only: false,
        paths: files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        roots: files,
        opts: ScanOpts {
            origin: ScanOrigin::Downloads,
            use_clamav: true,
            recursive: false,
            only_risky_types: false,
            inert_text: false,
            allowed_devices: Vec::new(),
            skip_dataless: false,
        },
    };
    if let Err(e) = jobs::submit(ctx, spec).await {
        tracing::warn!(error = %e.message, "cannot queue downloads batch");
    }
}

fn spawn_exec_scan(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>, target: EsProcessInfo) {
    if shared.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_SCANS {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let (ctx, shared) = (ctx.clone(), shared.clone());
    tokio::spawn(async move {
        scan_exec(&ctx, &shared, target).await;
        shared.pending.fetch_sub(1, Ordering::SeqCst);
    });
}

fn spawn_script_scan(
    ctx: &Arc<Ctx>,
    shared: &Arc<RealtimeShared>,
    interpreter: EsProcessInfo,
    script: PathBuf,
) {
    if shared.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_SCANS {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let (ctx, shared) = (ctx.clone(), shared.clone());
    tokio::spawn(async move {
        scan_script_exec(&ctx, &shared, interpreter, script).await;
        shared.pending.fetch_sub(1, Ordering::SeqCst);
    });
}

/// An inert-looking file (`.json`, `.md`, `.yar`…) handed to an interpreter: full scan, pattern rules
/// included, and the interpreter process is killed on a signature hit (it is running that file).
pub async fn scan_script_exec(
    ctx: &Arc<Ctx>,
    shared: &Arc<RealtimeShared>,
    interpreter: EsProcessInfo,
    script: PathBuf,
) {
    let cfg = ctx.config();
    if !script.is_absolute() || ctx.is_excluded(&script, &cfg) {
        return;
    }
    let Ok(md) = tokio::fs::metadata(&script).await else {
        return;
    };
    if !md.is_file() || md.len() == 0 {
        return;
    }
    let key = script_key(&script, &md);
    let generation = ctx.engine_generation();
    if shared.exec_cached(&key, generation) == Some(Verdict::Clean) {
        return;
    }
    let report = {
        let Ok(_permit) = ctx.realtime_slots.clone().acquire_owned().await else {
            return;
        };
        let engine = ctx.engine();
        let (p, c) = (script.clone(), cfg.clone());
        let mut opts = ScanOpts::realtime(&cfg);
        opts.inert_text = true;
        match tokio::task::spawn_blocking(move || {
            let _qos = QosGuard::enter(ScanPriority::Utility, c.energy.background_qos);
            engine.scan_file(&p, &c, &opts)
        })
        .await
        {
            Ok(r) => r,
            Err(_) => return,
        }
    };
    let mut killed = false;
    let signature_hit = report.verdict == Verdict::Malicious
        && actions::signature_grade(ctx.engine().as_ref(), &report);
    if signature_hit && cfg.realtime.kill_malicious_processes && !ctx.is_paused(pb_core::now_ts()) {
        match crate::system::kill_if_path(interpreter.pid, Path::new(&interpreter.path)) {
            Ok(k) => killed = k,
            Err(e) => tracing::warn!(pid = interpreter.pid, error = %e, "cannot kill interpreter"),
        }
        if killed {
            tracing::warn!(pid = interpreter.pid, script = %script.display(), "interpreter running a malicious file killed");
        }
    }
    let rc = ReportContext {
        origin: ScanOrigin::Realtime,
        job_id: None,
        exec: Some(ExecInfo {
            pid: interpreter.pid,
            killed,
        }),
    };
    let verdict = actions::process_report(ctx, report.clone(), &rc, &script).await;
    // Un rapport en erreur (« non analysé », empreinte seule) n'est pas un verdict à garder 24 h.
    if report.sha256.is_some() && report.error.is_none() {
        shared.exec_remember(key, verdict, generation);
    }
    record_history(ctx, &report, &md, verdict).await;
}

/// Version of a file for the exec caches: dev, inode, size, mtime and ctime (ns). `touch -r` / `utimes`
/// put an mtime back but not the ctime (set by the kernel on every write or attribute change), and a file
/// renamed over the path has another inode (audit AN-5).
fn file_version(md: &std::fs::Metadata) -> String {
    format!(
        "{}:{}:{}:{}.{:09}:{}.{:09}",
        md.dev(),
        md.ino(),
        md.len(),
        md.mtime(),
        md.mtime_nsec(),
        md.ctime(),
        md.ctime_nsec()
    )
}

/// Cache key of a script handed to an interpreter: path + [`file_version`].
fn script_key(script: &Path, md: &std::fs::Metadata) -> String {
    format!("script:{}:{}", script.display(), file_version(md))
}

/// CDHash cache key of an executed image, when ES gives one.
fn cdhash_key(target: &EsProcessInfo) -> Option<String> {
    target
        .cdhash
        .as_deref()
        .filter(|c| !c.is_empty())
        .map(|c| format!("cd:{}", c.to_ascii_lowercase()))
}

/// Cache key of an executed image: cdhash when ES gives it, else path + [`file_version`].
fn exec_key(target: &EsProcessInfo, md: &std::fs::Metadata) -> String {
    cdhash_key(target).unwrap_or_else(|| format!("p:{}:{}", target.path, file_version(md)))
}

/// What became of an executed image between exec and our look at its path (audit AN-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageChange {
    /// Nothing at the path any more: the image cannot be scanned nor quarantined.
    Gone,
    /// Another file (other dev / inode than the ES exec event) sits at the path: scanning it says
    /// nothing about what runs.
    Replaced,
}

/// Compare the stat of the path now with the image ES saw at exec. `None`: same file, or unknown (stat
/// error other than « absent », or no dev / inode in the event).
pub fn image_change(
    target: &EsProcessInfo,
    now: &std::io::Result<std::fs::Metadata>,
) -> Option<ImageChange> {
    match now {
        Err(e) => matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
        .then_some(ImageChange::Gone),
        Ok(md) => match (target.image_dev, target.image_ino) {
            (Some(dev), Some(ino)) if (md.dev(), md.ino()) != (dev, ino) => {
                Some(ImageChange::Replaced)
            }
            _ => None,
        },
    }
}

/// Severity of the « image exécutée disparue ou remplacée » alert, `None` when no alert is due.
///
/// Rule (false positives): Apple binaries never get here, and teams of the trusted list are skipped
/// by `scan_exec` before any check (their updaters replace their own binaries). Any other image —
/// unsigned, ad hoc or signed by a Team ID that is not trusted (a Developer ID costs a dropper little) —
/// follows one rule: replaced → medium (the file scanned is not the one running); gone → medium, low
/// in the temp folders where compilers (`go run`) and installers run then delete scratch binaries.
pub fn vanished_image_severity(target: &EsProcessInfo, change: ImageChange) -> Option<Severity> {
    if target.is_platform_binary {
        return None;
    }
    Some(match change {
        ImageChange::Replaced => Severity::Medium,
        ImageChange::Gone if in_temp_folder(Path::new(&target.path)) => Severity::Low,
        ImageChange::Gone => Severity::Medium,
    })
}

/// The « image exécutée disparue ou remplacée » alert (no quarantine: the image is not on disk).
pub fn vanished_image_alert(
    target: &EsProcessInfo,
    change: ImageChange,
    severity: Severity,
) -> Alert {
    let cd = target
        .cdhash
        .as_deref()
        .map(|c| format!(" CDHash de l'image lancée : {}.", c.to_ascii_lowercase()))
        .unwrap_or_default();
    let (title, what) = match change {
        ImageChange::Gone => (
            "Image exécutée disparue",
            "a été supprimé juste après son lancement : il n'a pas pu être analysé ni mis en quarantaine",
        ),
        ImageChange::Replaced => (
            "Image exécutée remplacée",
            "a été remplacé par un autre fichier juste après son lancement : le fichier présent n'est pas celui qui s'exécute",
        ),
    };
    let mut a = actions::alert(
        AlertKind::Suspicious,
        severity,
        title,
        format!(
            "Le programme {} (processus {}) {what}. Vérifiez ce processus s'il vous est inconnu.{cd}",
            target.path, target.pid
        ),
    );
    a.path = Some(target.path.clone());
    a.process_pid = Some(target.pid);
    a.process_path = Some(target.path.clone());
    a
}

/// Throttle key of a vanished-image alert: path, CDHash of the image that ran and gone / replaced, so
/// a harmless alert at a path never hides, within the window, the one for another image there.
fn vanished_key(target: &EsProcessInfo, change: ImageChange) -> String {
    let kind = match change {
        ImageChange::Gone => "gone",
        ImageChange::Replaced => "replaced",
    };
    let cd = target.cdhash.as_deref().unwrap_or("").to_ascii_lowercase();
    format!("{kind}:{cd}:{}", target.path)
}

/// Same dev / inode as at exec, but the bytes now at the path are not the image ES reported (rewritten
/// in place right after exec): the clean verdict is about another program. Only for a CDHash event, a
/// complete scan and a file small enough for [`pb_engine::content_matches_cdhash`] to read it whole.
fn rewritten_in_place(
    already_changed: bool,
    has_cdhash: bool,
    content_matches: bool,
    verdict: Verdict,
    report_ok: bool,
    size: u64,
) -> bool {
    !already_changed
        && has_cdhash
        && !content_matches
        && verdict == Verdict::Clean
        && report_ok
        && size <= pb_engine::IN_MEMORY_LIMIT
}

async fn report_vanished_image(
    ctx: &Arc<Ctx>,
    shared: &RealtimeShared,
    target: &EsProcessInfo,
    change: ImageChange,
) {
    tracing::warn!(pid = target.pid, path = %target.path, ?change, "executed image gone or replaced");
    let Some(severity) = vanished_image_severity(target, change) else {
        return;
    };
    if !shared.vanished_first_seen(&vanished_key(target, change), Instant::now()) {
        return;
    }
    let key = match change {
        ImageChange::Gone => "exec-image-gone",
        ImageChange::Replaced => "exec-image-replaced",
    };
    actions::raise_alert(
        ctx,
        vanished_image_alert(target, change, severity),
        Some(key.into()),
    )
    .await;
}

/// Scan a just-executed binary; kill it on a signature hit.
pub async fn scan_exec(ctx: &Arc<Ctx>, shared: &Arc<RealtimeShared>, target: EsProcessInfo) {
    let cfg = ctx.config();
    let path = PathBuf::from(&target.path);
    if target.is_platform_binary || !path.is_absolute() || ctx.is_excluded(&path, &cfg) {
        return;
    }
    let valid = target.codesigning_flags & CS_VALID != 0;
    let adhoc = target.codesigning_flags & CS_ADHOC != 0;
    if valid && !adhoc {
        if let Some(team) = target.team_id.as_deref().filter(|t| !t.is_empty()) {
            if ctx.engine().is_trusted_team(team) {
                return;
            }
        }
    }
    let generation = ctx.engine_generation();
    // An image already scanned clean under this CDHash needs nothing more, even if its file is gone.
    if cdhash_key(&target)
        .is_some_and(|k| shared.exec_cached(&k, generation) == Some(Verdict::Clean))
    {
        return;
    }
    let now = tokio::fs::metadata(&path).await;
    let change = image_change(&target, &now);
    if let Some(change) = change {
        report_vanished_image(ctx, shared, &target, change).await;
    }
    let Ok(md) = now else {
        return;
    };
    let key = exec_key(&target, &md);
    if shared.exec_cached(&key, generation) == Some(Verdict::Clean) {
        return;
    }
    let Some(report) = scan_one(ctx, &path).await else {
        return;
    };
    let mut killed = false;
    let signature_hit = report.verdict == Verdict::Malicious
        && actions::signature_grade(ctx.engine().as_ref(), &report);
    if signature_hit && cfg.realtime.kill_malicious_processes && !ctx.is_paused(pb_core::now_ts()) {
        let allowed = match report.sha256.clone() {
            Some(sha) => ctx
                .store
                .run(move |s| s.allowlist_contains(&sha))
                .await
                .unwrap_or(false),
            None => false,
        };
        if !allowed {
            match crate::system::kill_if_path(target.pid, &path) {
                Ok(k) => killed = k,
                Err(e) => {
                    tracing::warn!(pid = target.pid, error = %e, "cannot kill malicious process")
                }
            }
            if killed {
                tracing::warn!(pid = target.pid, path = %path.display(), "malicious process killed");
            }
        }
    }
    let rc = ReportContext {
        origin: ScanOrigin::Realtime,
        job_id: None,
        exec: Some(ExecInfo {
            pid: target.pid,
            killed,
        }),
    };
    let verdict = actions::process_report(ctx, report.clone(), &rc, &path).await;
    // The verdict comes from re-reading the path; the key may be the CDHash of the image that ran. A
    // benign file renamed over the path right after exec would otherwise whitelist the malware's
    // CDHash for a day (audit FILE-5): cache by CDHash only when the scanned bytes are that image.
    let cacheable = match (&report.sha256, key.strip_prefix("cd:")) {
        (Some(sha), Some(cd)) => {
            let (p, sha, cd) = (path.clone(), sha.clone(), cd.to_string());
            let matches = tokio::task::spawn_blocking(move || {
                pb_engine::content_matches_cdhash(&p, &sha, &cd)
            })
            .await
            .unwrap_or(false);
            if rewritten_in_place(
                change.is_some(),
                true,
                matches,
                verdict,
                report.error.is_none(),
                md.len(),
            ) {
                report_vanished_image(ctx, shared, &target, ImageChange::Replaced).await;
            }
            matches
        }
        (Some(_), None) => true,
        (None, _) => false,
    };
    if cacheable && report.error.is_none() {
        shared.exec_remember(key, verdict, generation);
    }
    record_history(ctx, &report, &md, verdict).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_quiet_and_max_delay() {
        let t0 = Instant::now();
        let mut d = Debouncer::new(Duration::from_secs(2), Duration::from_secs(30), 100);
        assert!(d.next_deadline().is_none());
        d.touch("/a".into(), t0);
        assert_eq!(d.next_deadline(), Some(t0 + Duration::from_secs(2)));
        assert!(d.take_ready(t0 + Duration::from_secs(1)).is_empty());
        d.touch("/a".into(), t0 + Duration::from_secs(1));
        assert!(d.take_ready(t0 + Duration::from_secs(2)).is_empty());
        assert_eq!(
            d.take_ready(t0 + Duration::from_secs(3)),
            vec![PathBuf::from("/a")]
        );
        assert!(d.is_empty());

        // A file written continuously is still scanned after 30 s.
        let mut t = t0;
        d.touch("/b".into(), t);
        let mut got = vec![];
        for _ in 0..40 {
            t += Duration::from_secs(1);
            d.touch("/b".into(), t);
            got.extend(d.take_ready(t));
            if !got.is_empty() {
                break;
            }
        }
        assert_eq!(got, vec![PathBuf::from("/b")]);
        assert!(t - t0 <= Duration::from_secs(30));
    }

    #[test]
    fn debounce_cap_evicts_oldest() {
        let t0 = Instant::now();
        let mut d = Debouncer::new(Duration::from_secs(2), Duration::from_secs(30), 2);
        assert!(d.touch("/a".into(), t0).is_empty());
        assert!(d
            .touch("/b".into(), t0 + Duration::from_millis(1))
            .is_empty());
        assert!(d
            .touch("/b".into(), t0 + Duration::from_millis(2))
            .is_empty());
        assert_eq!(
            d.touch("/c".into(), t0 + Duration::from_millis(3)),
            vec![PathBuf::from("/a")]
        );
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn exec_cache_generations() {
        let s = RealtimeShared::default();
        s.exec_remember("k".into(), Verdict::Clean, 1);
        assert_eq!(s.exec_cached("k", 1), Some(Verdict::Clean));
        assert_eq!(s.exec_cached("k", 2), None);
        assert_eq!(s.exec_cached("x", 1), None);
    }

    /// AN-5: a script rewritten at the same size with its mtime put back (`touch -r`, `utimes`) or a file
    /// renamed over the path must not hit the clean verdict cached for the old version.
    #[test]
    fn exec_cache_key_includes_inode_and_ctime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.json");
        std::fs::write(&path, b"{\"a\": 1}").unwrap();
        let md0 = std::fs::metadata(&path).unwrap();
        let k0 = script_key(&path, &md0);
        assert!(
            k0.contains(&format!(":{}:{}:", md0.dev(), md0.ino())),
            "{k0}"
        );
        assert!(
            k0.ends_with(&format!(":{}.{:09}", md0.ctime(), md0.ctime_nsec())),
            "{k0}"
        );

        // Same inode, same size, mtime restored: only the ctime tells the versions apart.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&path, b"{\"b\": 2}").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(md0.modified().unwrap()).unwrap();
        drop(f);
        let md1 = std::fs::metadata(&path).unwrap();
        assert_eq!((md1.ino(), md1.len()), (md0.ino(), md0.len()));
        assert_eq!(md1.modified().unwrap(), md0.modified().unwrap());
        assert_eq!(mtime_secs(&md1), mtime_secs(&md0));
        assert_ne!(script_key(&path, &md1), k0);

        // Another file renamed over the path: other inode.
        let other = dir.path().join("other.json");
        std::fs::write(&other, b"{\"c\": 3}").unwrap();
        std::fs::rename(&other, &path).unwrap();
        let md2 = std::fs::metadata(&path).unwrap();
        assert_ne!(md2.ino(), md0.ino());
        assert_ne!(script_key(&path, &md2), k0);

        // Unsigned executable (no CDHash): same rule.
        let t = EsProcessInfo {
            path: path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert_ne!(exec_key(&t, &md1), exec_key(&t, &md0));
        assert!(exec_key(&t, &md2).contains(&format!(":{}:", md2.ino())));
        let signed = EsProcessInfo {
            cdhash: Some("ABCD".into()),
            ..t.clone()
        };
        assert_eq!(exec_key(&signed, &md0), "cd:abcd");
    }

    fn exec_event(path: &Path) -> EsProcessInfo {
        let md = std::fs::metadata(path).unwrap();
        EsProcessInfo {
            pid: 4242,
            path: path.to_string_lossy().into_owned(),
            cdhash: Some("98C4FF44079AA2402973634BE3356FB3032594C1".into()),
            codesigning_flags: CS_VALID | CS_ADHOC,
            image_dev: Some(md.dev()),
            image_ino: Some(md.ino()),
            ..Default::default()
        }
    }

    /// AN-7: an executable deleted or swapped right after exec raises an alert instead of a silent return.
    #[test]
    fn exec_image_gone_or_replaced_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload");
        std::fs::write(&path, b"\xcf\xfa\xed\xfe image").unwrap();
        let target = exec_event(&path);

        // Still the image that ran: nothing to say.
        assert_eq!(image_change(&target, &std::fs::metadata(&path)), None);

        // Replaced (rename over the path, as a dropper swapping in a benign file would).
        let benign = dir.path().join("benign");
        std::fs::write(&benign, b"#!/bin/sh\necho hi\n").unwrap();
        std::fs::rename(&benign, &path).unwrap();
        let change = image_change(&target, &std::fs::metadata(&path));
        assert_eq!(change, Some(ImageChange::Replaced));
        let sev = vanished_image_severity(&target, ImageChange::Replaced).unwrap();
        assert_eq!(sev, Severity::Medium);
        let a = vanished_image_alert(&target, ImageChange::Replaced, sev);
        assert_eq!(
            (a.kind, a.severity),
            (AlertKind::Suspicious, Severity::Medium)
        );
        assert_eq!(a.title, "Image exécutée remplacée");
        assert_eq!(a.path.as_deref(), Some(target.path.as_str()));
        assert_eq!(a.process_pid, Some(4242));
        assert!(a
            .message
            .contains("98c4ff44079aa2402973634be3356fb3032594c1"));
        assert!(a.quarantine_id.is_none());

        // Gone.
        std::fs::remove_file(&path).unwrap();
        let change = image_change(&target, &std::fs::metadata(&path));
        assert_eq!(change, Some(ImageChange::Gone));
        let a = vanished_image_alert(&target, ImageChange::Gone, Severity::Medium);
        assert_eq!(a.title, "Image exécutée disparue");
        assert!(a.message.contains("supprimé"));

        // Unknown identity in the event: a file at the path is not called « replaced ».
        std::fs::write(&path, b"x").unwrap();
        let no_stat = EsProcessInfo {
            image_dev: None,
            image_ino: None,
            ..target.clone()
        };
        assert_eq!(image_change(&no_stat, &std::fs::metadata(&path)), None);

        // A Team ID that is not trusted (trusted ones never get here) follows the unsigned rule; Apple
        // binaries are left alone; temp scratch binaries are low.
        let dev_signed = EsProcessInfo {
            codesigning_flags: CS_VALID,
            team_id: Some("ABCDE12345".into()),
            ..target.clone()
        };
        assert_eq!(
            vanished_image_severity(&dev_signed, ImageChange::Gone),
            vanished_image_severity(&target, ImageChange::Gone)
        );
        assert_eq!(
            vanished_image_severity(&dev_signed, ImageChange::Replaced),
            Some(Severity::Medium)
        );
        let dev_signed_tmp = EsProcessInfo {
            path: "/private/tmp/x/payload".into(),
            ..dev_signed.clone()
        };
        assert_eq!(
            vanished_image_severity(&dev_signed_tmp, ImageChange::Gone),
            Some(Severity::Low)
        );
        let apple = EsProcessInfo {
            is_platform_binary: true,
            ..target.clone()
        };
        assert_eq!(vanished_image_severity(&apple, ImageChange::Gone), None);
        let scratch = EsProcessInfo {
            path: "/private/var/folders/xy/T/go-build1/b001/exe/main".into(),
            ..target.clone()
        };
        assert_eq!(
            vanished_image_severity(&scratch, ImageChange::Gone),
            Some(Severity::Low)
        );
        let home = EsProcessInfo {
            path: "/Users/q/.local/bin/payload".into(),
            ..target.clone()
        };
        assert_eq!(
            vanished_image_severity(&home, ImageChange::Gone),
            Some(Severity::Medium)
        );

        // One alert per (path, CDHash, gone / replaced) and window.
        let s = RealtimeShared::default();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(60);
        let k = vanished_key;
        assert!(s.vanished_first_seen(&k(&home, ImageChange::Gone), t0));
        assert!(!s.vanished_first_seen(&k(&home, ImageChange::Gone), t1));
        // Same path, another image (the real payload after a harmless one): alerted.
        let payload = EsProcessInfo {
            cdhash: Some("00112233445566778899AABBCCDDEEFF00112233".into()),
            ..home.clone()
        };
        assert!(s.vanished_first_seen(&k(&payload, ImageChange::Gone), t1));
        // Same path and image, replaced instead of gone: alerted.
        assert!(s.vanished_first_seen(&k(&home, ImageChange::Replaced), t1));
        assert!(s.vanished_first_seen(&k(&target, ImageChange::Gone), t0));
        assert!(s.vanished_first_seen(&k(&home, ImageChange::Gone), t0 + VANISHED_ALERT_WINDOW));
        // CDHash case does not matter.
        let lower = EsProcessInfo {
            cdhash: home.cdhash.as_deref().map(str::to_ascii_lowercase),
            ..home.clone()
        };
        assert_eq!(k(&lower, ImageChange::Gone), k(&home, ImageChange::Gone));
    }

    /// AN-7: rewritten in place (same dev / inode) with bytes that are not the image ES reported.
    #[test]
    fn exec_image_rewritten_in_place_is_replaced() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload");
        std::fs::write(&path, b"\xcf\xfa\xed\xfe image").unwrap();
        let target = exec_event(&path);
        // Rewritten in place: same inode, so the stat check sees nothing…
        std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
        let md = std::fs::metadata(&path).unwrap();
        assert_eq!(image_change(&target, &Ok(md.clone())), None);
        // …but the bytes do not carry the exec CDHash.
        let sha = hex::encode(sha2::Sha256::digest(std::fs::read(&path).unwrap()));
        let cd = target.cdhash.clone().unwrap();
        let matches = pb_engine::content_matches_cdhash(&path, &sha, &cd);
        assert!(!matches);
        assert!(rewritten_in_place(
            false,
            true,
            matches,
            Verdict::Clean,
            true,
            md.len()
        ));
        // Not twice (already gone / replaced), not without CDHash, not when the bytes are the image,
        // not on a detection (the malware alert says it), not on a partial scan or a file too big to be
        // read whole.
        assert!(!rewritten_in_place(
            true,
            true,
            false,
            Verdict::Clean,
            true,
            10
        ));
        assert!(!rewritten_in_place(
            false,
            false,
            false,
            Verdict::Clean,
            true,
            10
        ));
        assert!(!rewritten_in_place(
            false,
            true,
            true,
            Verdict::Clean,
            true,
            10
        ));
        assert!(!rewritten_in_place(
            false,
            true,
            false,
            Verdict::Malicious,
            true,
            10
        ));
        assert!(!rewritten_in_place(
            false,
            true,
            false,
            Verdict::Clean,
            false,
            10
        ));
        let big = pb_engine::IN_MEMORY_LIMIT + 1;
        assert!(!rewritten_in_place(
            false,
            true,
            false,
            Verdict::Clean,
            true,
            big
        ));
        assert_eq!(
            vanished_image_severity(&target, ImageChange::Replaced),
            Some(Severity::Medium)
        );
    }
}
