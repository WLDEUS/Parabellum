//! On-demand `clamd` (macguard's "loaded on demand, unloaded after 10 idle minutes").
//!
//! `clamscan` reloads the whole ClamAV database (~1 GB, 10–20 s) for every batch of 256 files, which is
//! why ClamAV used to stay off for real-time events and full scans. This module keeps one `clamd`
//! loaded while scans need it:
//!
//! - started on the first scan that wants ClamAV ([`lease`]), as `nobody`, under its own Seatbelt
//!   profile (`sandbox-exec`, see `scanworker::sandbox::clamd_profile`) when `scan.isolation =
//!   "sandbox"`; files are *streamed* to it (`INSTREAM`), so it never opens a user file;
//! - stopped after `scan.clamd_idle_minutes` without a lease, at daemon shutdown, and before the local
//!   model (Ollama) starts ([`release_for_ollama`]) so the two never sit in RAM together;
//! - a failure to start is retried after [`RETRY_AFTER`]; meanwhile scans fall back to `clamscan`.
//!
//! Its folder (socket, config, merged database links) is outside the daemon's root-only tree so that
//! the unprivileged scan worker can reach the socket: `/private/var/run/parabellum-clamd` (macOS).

use pb_core::config::Config;
use pb_core::paths::Paths;
use serde::Serialize;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::backends::ScanOpts;

/// Candidate clamd binaries (Homebrew on Apple silicon first).
const CANDIDATES: &[&str] = &[
    "/opt/homebrew/sbin/clamd",
    "/opt/homebrew/bin/clamd",
    "/usr/local/clamav/sbin/clamd",
    "/usr/local/sbin/clamd",
    "/usr/sbin/clamd",
];
const SYSTEM_DIR: &str = "/private/var/run/parabellum-clamd";
/// Loading ~1 GB of signatures takes 10–60 s on Apple silicon; give it some margin.
const START_TIMEOUT: Duration = Duration::from_secs(180);
/// After a failed start, scans use `clamscan` for this long before clamd is tried again.
pub const RETRY_AFTER: Duration = Duration::from_secs(300);
const REAP_PERIOD: Duration = Duration::from_secs(30);

/// What the status view shows.
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
pub struct ClamdStatus {
    /// `stopped`, `starting`, `running`, `failed`, `absent` (clamd not installed), `off`
    /// (`scan.clamav_engine = "clamscan"`).
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Scans using it right now.
    pub leases: usize,
    /// Unix time it was last used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<i64>,
    /// Running under its Seatbelt profile.
    pub sandboxed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

struct Running {
    child: Child,
    sandboxed: bool,
}

#[derive(Default)]
struct Inner {
    running: Option<Running>,
    leases: usize,
    last_used: Option<Instant>,
    last_failure: Option<Instant>,
    idle: Duration,
}

/// The process-wide manager ([`init`]).
pub struct ClamdManager {
    dir: PathBuf,
    official_db: PathBuf,
    bundle_db: PathBuf,
    inner: Mutex<Inner>,
    /// Serialises starts without blocking [`status`] while one runs.
    start: Mutex<()>,
    status: Mutex<ClamdStatus>,
}

static MANAGER: OnceLock<ClamdManager> = OnceLock::new();

/// Sets up the manager (daemon start). Kills a clamd left behind by a previous daemon instance.
pub fn init(paths: &Paths, root: bool) {
    let dir = if root && cfg!(target_os = "macos") {
        PathBuf::from(SYSTEM_DIR)
    } else {
        paths.root.join("run").join("clamd")
    };
    let m = ClamdManager {
        dir,
        official_db: paths.clamav_db_dir(),
        bundle_db: paths.db_current().join("clamav"),
        inner: Mutex::new(Inner {
            idle: Duration::from_secs(600),
            ..Default::default()
        }),
        start: Mutex::new(()),
        status: Mutex::new(ClamdStatus {
            state: "stopped".into(),
            ..Default::default()
        }),
    };
    m.kill_stale();
    if MANAGER.set(m).is_ok() {
        std::thread::Builder::new()
            .name("clamd-reaper".into())
            .spawn(|| loop {
                std::thread::sleep(REAP_PERIOD);
                if let Some(m) = MANAGER.get() {
                    m.reap_idle();
                }
            })
            .ok();
    }
}

/// The clamd socket the worker may connect to (fixed for the daemon's lifetime).
pub fn socket_path() -> Option<PathBuf> {
    MANAGER.get().map(|m| m.socket())
}

/// Current state.
pub fn status(cfg: &Config) -> ClamdStatus {
    if !cfg.scan.uses_clamd() {
        return ClamdStatus {
            state: "off".into(),
            ..Default::default()
        };
    }
    match MANAGER.get() {
        Some(m) => {
            let mut s = m.status.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if s.state == "stopped" && find_binary().is_none() {
                s.state = "absent".into();
            }
            s
        }
        None => ClamdStatus {
            state: "stopped".into(),
            ..Default::default()
        },
    }
}

/// Stops clamd (daemon shutdown).
pub fn shutdown() {
    if let Some(m) = MANAGER.get() {
        m.stop("arrêt du daemon");
    }
}

/// Called before the local model starts: unloads clamd when no scan uses it. `false` = a scan is
/// using it right now (the caller should postpone the model).
pub fn release_for_ollama() -> bool {
    let Some(m) = MANAGER.get() else {
        return true;
    };
    let busy = m.inner.lock().unwrap_or_else(|e| e.into_inner()).leases > 0;
    if busy {
        return false;
    }
    m.stop("libère la mémoire pour le modèle local");
    true
}

/// Keeps clamd loaded while held; [`Lease::socket`] is `None` when ClamAV is not wanted for this scan,
/// clamd is not in use (`clamscan`), not installed, or failed to start (then `clamscan` is used).
pub struct Lease {
    socket: Option<PathBuf>,
}

impl Lease {
    pub fn none() -> Self {
        Self { socket: None }
    }
    pub fn socket(&self) -> Option<PathBuf> {
        self.socket.clone()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.socket.is_some() {
            if let Some(m) = MANAGER.get() {
                let mut g = m.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.leases = g.leases.saturating_sub(1);
                g.last_used = Some(Instant::now());
                drop(g);
                m.refresh_status();
            }
        }
    }
}

/// A lease for one scan (blocking: may wait for clamd to load its database).
pub fn lease(cfg: &Config, opts: &ScanOpts) -> Lease {
    if !opts.use_clamav || !cfg.scan.uses_clamd() {
        return Lease::none();
    }
    let Some(m) = MANAGER.get() else {
        return Lease::none();
    };
    match m.acquire(cfg) {
        Some(s) => Lease { socket: Some(s) },
        None => Lease::none(),
    }
}

fn find_binary() -> Option<PathBuf> {
    CANDIDATES.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// uid/gid of `nobody` (root only).
pub(crate) fn nobody_ids() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    // SAFETY: a zeroed passwd is a valid out-value (plain integers and pointers).
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid pointers for the duration of the call.
    let rc = unsafe {
        libc::getpwnam_r(
            c"nobody".as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some((pwd.pw_uid, pwd.pw_gid))
}

/// Identité de clamd (fonction pure) : rien à changer hors root ; en root, `nobody` obligatoire
/// (jamais uid ni gid 0), sinon refus de démarrer.
pub(crate) fn clamd_ids(
    euid: u32,
    nobody: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>, String> {
    if euid != 0 {
        return Ok(None);
    }
    match nobody {
        Some(ids) if ids.0 != 0 && ids.1 != 0 => Ok(Some(ids)),
        _ => Err("compte nobody introuvable : refus de lancer clamd en root".into()),
    }
}

/// `clamd.conf` for the merged database folder.
pub fn render_config(dir: &Path, cfg: &Config) -> String {
    let mb = cfg.scan.max_file_size_mb.clamp(1, 4000);
    let scan_mb = cfg.scan.archive_max_total_mb.clamp(mb, 4000);
    format!(
        "# Generated by Parabellum, rewritten at every start.\n\
         Foreground yes\n\
         LocalSocket {sock}\n\
         LocalSocketMode 666\n\
         FixStaleSocket yes\n\
         DatabaseDirectory {db}\n\
         TemporaryDirectory {tmp}\n\
         LogSyslog no\n\
         LogTime no\n\
         StreamMaxLength {mb}M\n\
         MaxFileSize {mb}M\n\
         MaxScanSize {scan_mb}M\n\
         MaxRecursion {rec}\n\
         MaxFiles {files}\n\
         MaxThreads 4\n\
         MaxQueue 64\n\
         ReadTimeout 120\n\
         CommandReadTimeout 30\n\
         IdleTimeout 60\n\
         SelfCheck 3600\n\
         ConcurrentDatabaseReload no\n\
         BytecodeTimeout 10000\n",
        sock = dir.join("sock").join("clamd.sock").display(),
        db = dir.join("db").display(),
        tmp = dir.join("tmp").display(),
        rec = (cfg.scan.archive_max_depth * 4).clamp(4, 100),
        files = cfg.scan.archive_max_entries.clamp(100, 100_000),
    )
}

fn ensure_dir(p: &Path, mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(std::io::Error::other(format!(
                "{} : pas un dossier",
                p.display()
            )))
        }
        Ok(_) => {}
        Err(_) => std::fs::create_dir_all(p)?,
    }
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    if let Some((u, g)) = owner {
        std::os::unix::fs::chown(p, Some(u), Some(g))?;
    }
    Ok(())
}

/// Recreates `db/` as hard links to the signature files of both databases (clamd takes one directory,
/// Parabellum has two: freshclam's and the bundle's `clamav/`). Hard links, not symlinks: `nobody`
/// could not traverse the daemon's private folders to follow a symlink. The files are public
/// signatures; they are made world-readable (`0644`), never writable.
fn link_databases(db: &Path, sources: &[&Path]) -> std::io::Result<usize> {
    if db.exists() {
        std::fs::remove_dir_all(db)?;
    }
    std::fs::create_dir_all(db)?;
    std::fs::set_permissions(db, std::fs::Permissions::from_mode(0o755))?;
    let mut n = 0;
    for src in sources {
        let Ok(rd) = std::fs::read_dir(src) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let s = name.to_string_lossy();
            let known = [
                ".cvd", ".cld", ".cud", ".hdb", ".hsb", ".ndb", ".ldb", ".cdb", ".fp", ".sfp",
                ".ign2", ".yar", ".yara", ".pdb", ".gdb", ".wdb", ".cfg", ".crb", ".mdb", ".msb",
                ".idb", ".cat", ".ftm", ".info", ".imp", ".ign",
            ];
            if !known.iter().any(|k| s.ends_with(k)) || s.starts_with('.') {
                continue;
            }
            if !e.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let target = db.join(&name);
            if target.exists() {
                // Same file name in both: the official one (listed first) wins.
                continue;
            }
            let mode = e.metadata()?.permissions().mode();
            if mode & 0o044 != 0o044 {
                std::fs::set_permissions(
                    e.path(),
                    std::fs::Permissions::from_mode((mode | 0o444) & 0o755 & !0o111),
                )?;
            }
            if std::fs::hard_link(e.path(), &target).is_err() {
                // Another volume (development root): a private copy.
                std::fs::copy(e.path(), &target)?;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))?;
            }
            n += 1;
        }
    }
    Ok(n)
}

impl ClamdManager {
    fn socket(&self) -> PathBuf {
        self.dir.join("sock").join("clamd.sock")
    }

    fn pidfile(&self) -> PathBuf {
        self.dir.join("clamd.pid")
    }

    fn set_status(&self, f: impl FnOnce(&mut ClamdStatus)) {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut s);
    }

    fn refresh_status(&self) {
        let (leases, last_used) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.leases, g.last_used)
        };
        let ago = last_used.map(|t| pb_core::now_ts() - t.elapsed().as_secs() as i64);
        self.set_status(|s| {
            s.leases = leases;
            s.last_used = ago;
        });
    }

    fn acquire(&self, cfg: &Config) -> Option<PathBuf> {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.idle = Duration::from_secs(u64::from(cfg.scan.clamd_idle_minutes.max(1)) * 60);
            if g.running
                .as_mut()
                .is_some_and(|r| matches!(r.child.try_wait(), Ok(None)))
            {
                g.leases += 1;
                drop(g);
                self.refresh_status();
                return Some(self.socket());
            }
            g.running = None;
            if g.last_failure.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
                return None;
            }
        }
        let _one = self.start.lock().unwrap_or_else(|e| e.into_inner());
        // Another caller may have started it while we waited.
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.running
                .as_mut()
                .is_some_and(|r| matches!(r.child.try_wait(), Ok(None)))
            {
                g.leases += 1;
                drop(g);
                self.refresh_status();
                return Some(self.socket());
            }
            if g.last_failure.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
                return None;
            }
        }
        let sandbox_wanted = cfg.scan.isolation == pb_core::config::ISOLATION_SANDBOX
            && cfg!(target_os = "macos")
            && Path::new("/usr/bin/sandbox-exec").is_file();
        let mut attempt = self.start_process(cfg, sandbox_wanted);
        if attempt.is_err() && sandbox_wanted {
            tracing::warn!(error = ?attempt.as_ref().err(), "clamd did not start in its sandbox: retrying without it");
            attempt = self.start_process(cfg, false);
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match attempt {
            Ok(r) => {
                let sandboxed = r.sandboxed;
                g.running = Some(r);
                g.leases += 1;
                g.last_failure = None;
                drop(g);
                let version = pb_engine::clamd::version(&self.socket());
                tracing::info!(?version, sandboxed, "clamd loaded");
                self.set_status(|s| {
                    s.state = "running".into();
                    s.version = version;
                    s.sandboxed = sandboxed;
                    s.message = None;
                });
                self.refresh_status();
                Some(self.socket())
            }
            Err(e) => {
                g.last_failure = Some(Instant::now());
                drop(g);
                tracing::error!(error = %e, "clamd unavailable: clamscan is used for now");
                self.set_status(|s| {
                    s.state = if find_binary().is_none() {
                        "absent"
                    } else {
                        "failed"
                    }
                    .into();
                    s.message = Some(e);
                });
                None
            }
        }
    }

    fn start_process(&self, cfg: &Config, sandbox: bool) -> Result<Running, String> {
        let bin = find_binary().ok_or("clamd n'est pas installé (brew install clamav)")?;
        // AN-1 : en root, clamd tourne toujours en nobody ; sans ce compte, refus de démarrer.
        // SAFETY: geteuid has no preconditions.
        let ids = clamd_ids(unsafe { libc::geteuid() }, nobody_ids())?;
        self.set_status(|s| {
            s.state = "starting".into();
            s.message = None;
        });
        // The folder and db/ stay root's; clamd (nobody) only owns its socket folder and tmp/.
        let root_ids = ids.map(|_| (0, 0));
        ensure_dir(&self.dir, 0o755, root_ids).map_err(|e| format!("dossier clamd : {e}"))?;
        ensure_dir(&self.dir.join("sock"), 0o755, ids)
            .map_err(|e| format!("dossier clamd : {e}"))?;
        ensure_dir(&self.dir.join("tmp"), 0o700, ids)
            .map_err(|e| format!("dossier clamd : {e}"))?;
        let db = self.dir.join("db");
        let n = link_databases(&db, &[&self.official_db, &self.bundle_db])
            .map_err(|e| format!("base ClamAV : {e}"))?;
        if n == 0 {
            return Err("aucune signature ClamAV (freshclam n'a pas encore tourné)".into());
        }
        let conf = self.dir.join("clamd.conf");
        std::fs::write(&conf, render_config(&self.dir, cfg))
            .map_err(|e| format!("clamd.conf : {e}"))?;
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o644)).ok();
        let _ = std::fs::remove_file(self.socket());
        let conf_arg = format!("--config-file={}", conf.display());
        let mut cmd = if sandbox {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p")
                .arg(crate::scanworker::sandbox::clamd_profile(
                    &self.dir,
                    &self.socket(),
                ))
                .arg(&bin)
                .arg(&conf_arg);
            c
        } else {
            let mut c = Command::new(&bin);
            c.arg(&conf_arg);
            c
        };
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some((u, g)) = ids {
            use std::os::unix::process::CommandExt;
            cmd.uid(u).gid(g);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("lancement de clamd : {e}"))?;
        for out in [
            child
                .stdout
                .take()
                .map(|o| Box::new(o) as Box<dyn std::io::Read + Send>),
            child
                .stderr
                .take()
                .map(|o| Box::new(o) as Box<dyn std::io::Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            std::thread::Builder::new()
                .name("clamd-log".into())
                .spawn(move || {
                    for line in BufReader::new(out)
                        .lines()
                        .map_while(Result::ok)
                        .take(100_000)
                    {
                        let line: String = line.chars().take(400).collect();
                        tracing::info!(target: "clamd", "{line}");
                    }
                })
                .ok();
        }
        let _ = std::fs::write(self.pidfile(), format!("{}\n", child.id()));
        let started = Instant::now();
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!("clamd s'est arrêté au démarrage ({st})"));
            }
            if pb_engine::clamd::ping(&self.socket()) {
                return Ok(Running {
                    child,
                    sandboxed: sandbox,
                });
            }
            if started.elapsed() > START_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err("clamd n'a pas chargé sa base à temps".into());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn stop(&self, why: &str) {
        let r = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.running.take()
        };
        if let Some(mut r) = r {
            tracing::info!(reason = why, "clamd unloaded");
            // SAFETY: plain signal to our own child.
            unsafe {
                libc::kill(r.child.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if matches!(r.child.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = r.child.kill();
            let _ = r.child.wait();
            let _ = std::fs::remove_file(self.pidfile());
            let _ = std::fs::remove_file(self.socket());
        }
        self.set_status(|s| {
            if s.state == "running" || s.state == "starting" {
                s.state = "stopped".into();
            }
        });
    }

    fn reap_idle(&self) {
        let idle = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(r) = g.running.as_mut() else {
                return;
            };
            if !matches!(r.child.try_wait(), Ok(None)) {
                g.running = None;
                drop(g);
                tracing::warn!("clamd exited on its own");
                self.set_status(|s| s.state = "stopped".into());
                return;
            }
            g.leases == 0 && g.last_used.is_none_or(|t| t.elapsed() >= g.idle)
        };
        if idle {
            self.stop("inactif");
        }
    }

    /// A clamd recorded in our pidfile by a daemon that was killed.
    fn kill_stale(&self) {
        let Ok(s) = std::fs::read_to_string(self.pidfile()) else {
            return;
        };
        let Ok(pid) = s.trim().parse::<i32>() else {
            return;
        };
        if pid > 1 && process_is_clamd(pid) {
            tracing::warn!(pid, "stopping a clamd left by a previous daemon");
            // SAFETY: signal to a process verified to be clamd.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        let _ = std::fs::remove_file(self.pidfile());
    }
}

fn process_is_clamd(pid: i32) -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: valid buffer and size.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        n > 0 && String::from_utf8_lossy(&buf[..n as usize]).ends_with("/clamd")
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .is_ok_and(|p| p.file_name().is_some_and(|n| n == "clamd"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamd_never_runs_as_root() {
        let nobody = Some((4294967294, 4294967294));
        assert_eq!(clamd_ids(0, nobody), Ok(nobody));
        assert!(clamd_ids(0, None).is_err());
        assert!(clamd_ids(0, Some((0, 0))).is_err());
        assert!(clamd_ids(0, Some((65534, 0))).is_err());
        assert_eq!(clamd_ids(501, None), Ok(None));
    }

    #[test]
    fn config_limits() {
        let mut cfg = Config::default();
        cfg.scan.max_file_size_mb = 200;
        let c = render_config(Path::new("/private/var/run/parabellum-clamd"), &cfg);
        assert!(c.contains("LocalSocket /private/var/run/parabellum-clamd/sock/clamd.sock\n"));
        assert!(c.contains("StreamMaxLength 200M\n"));
        assert!(c.contains("DatabaseDirectory /private/var/run/parabellum-clamd/db\n"));
        cfg.scan.max_file_size_mb = 100_000;
        assert!(render_config(Path::new("/x"), &cfg).contains("StreamMaxLength 4000M\n"));
    }

    #[test]
    fn merged_database_links() {
        let t = tempfile::tempdir().unwrap();
        let (a, b, db) = (t.path().join("a"), t.path().join("b"), t.path().join("db"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("main.cvd"), b"x").unwrap();
        std::fs::write(a.join("daily.cld"), b"x").unwrap();
        std::fs::write(b.join("parabellum.hsb"), b"x").unwrap();
        std::fs::write(b.join("main.cvd"), b"dup").unwrap();
        std::fs::write(b.join("notes.txt"), b"x").unwrap();
        std::fs::write(b.join(".hidden.hsb"), b"x").unwrap();
        assert_eq!(link_databases(&db, &[&a, &b]).unwrap(), 3);
        assert_eq!(std::fs::read(db.join("main.cvd")).unwrap(), b"x");
        assert!(!db.join("notes.txt").exists());
        // Rebuilt from scratch every time.
        std::fs::remove_file(b.join("parabellum.hsb")).unwrap();
        assert_eq!(link_databases(&db, &[&a, &b]).unwrap(), 2);
    }

    #[test]
    fn lease_is_empty_without_clamd() {
        let mut cfg = Config::default();
        cfg.scan.clamav_engine = pb_core::config::CLAMAV_ENGINE_CLAMSCAN.into();
        let opts = ScanOpts::realtime(&cfg);
        assert!(lease(&cfg, &opts).socket().is_none());
        assert_eq!(status(&cfg).state, "off");
    }
}
