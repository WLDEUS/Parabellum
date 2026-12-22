//! On-demand `clamd` (macguard's "loaded on demand, unloaded after 10 idle minutes").
//!
//! `clamscan` reloads the whole ClamAV database (~1 GB, 10–20 s) for every batch of 256 files, which is
//! why ClamAV used to stay off for real-time events and full scans. This module keeps one `clamd`
//! loaded while scans need it:
//!
//! - started on the first scan that wants ClamAV ([`lease`]), as `nobody`, under its own Seatbelt
//!   profile (`sandbox-exec`, see `scanworker::sandbox::clamd_profile`) when `scan.isolation =
//!   "sandbox"`; files reach it as open read-only descriptors, or streamed (see `pb_engine::clamd`), so
//!   it never opens a user file by path;
//! - stopped after `scan.clamd_idle_minutes` without a lease, at daemon shutdown, and before the local
//!   model (Ollama) starts ([`release_for_ollama`]) so the two never sit in RAM together;
//! - a failure to start is retried after [`RETRY_AFTER`]; meanwhile scans fall back to `clamscan`.
//!
//! Its folder (socket, config, merged database links) is outside the daemon's root-only tree so that
//! the unprivileged scan worker can reach the socket: `/private/var/run/parabellum-clamd` (macOS).
//! Only clamd, root and the scan worker's user can: the socket's folder is `0700`, with an ACL entry for
//! that user ([`ClamdManager::open_socket_dir`]). The check is on the folder, whose own entry only root
//! can replace, never on the socket: clamd owns what is inside and could swap it for a link.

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
    /// The clamd binary, or a folder on the way to it, can be changed without being root (Homebrew's
    /// `/opt/homebrew` belongs to the user): a program of that user could replace ClamAV by something
    /// that finds nothing.
    #[serde(default)]
    pub binary_replaceable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

struct Running {
    child: Child,
    sandboxed: bool,
    /// `MaxFileSize` it was started with (MB).
    max_file_mb: u64,
}

/// Why clamd did not start.
enum StartError {
    /// clamd itself failed: its Seatbelt profile may be the cause, worth one try without it.
    Clamd(String),
    /// Something around it (account, folder, ACL, database): the sandbox has nothing to do with it.
    Setup(String),
}

impl From<String> for StartError {
    fn from(e: String) -> Self {
        Self::Setup(e)
    }
}

impl From<&str> for StartError {
    fn from(e: &str) -> Self {
        Self::Setup(e.into())
    }
}

/// Outcome of [`ClamdManager::join_running`].
enum Join {
    Leased(PathBuf),
    /// No clamd this scan can use: start one.
    Start,
    /// clamd cannot serve this scan now.
    Clamscan,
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
    /// Users the socket folder is currently open to (empty: not set yet).
    granted: Mutex<Vec<String>>,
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
        granted: Mutex::new(Vec::new()),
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
            let bin = find_binary();
            if s.state == "stopped" && bin.is_none() {
                s.state = "absent".into();
            }
            s.binary_replaceable = bin.is_some_and(|b| replaceable_without_root(&b));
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
    m.unload_unless(|g| g.leases > 0, "libère la mémoire pour le modèle local")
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

/// Can someone other than root change what running `path` executes? Looks at every folder and link on
/// the way, and at the file: each must belong to root and be writable by root only. Unreadable or
/// looping: `true`, nothing proves it is safe. `false` does not cover macOS ACLs, nor the libraries the
/// binary loads.
pub fn replaceable_without_root(path: &Path) -> bool {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    fn names(p: &Path) -> Vec<OsString> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    }
    if !path.is_absolute() {
        return true;
    }
    let mut at = PathBuf::from("/");
    let mut todo: VecDeque<OsString> = names(path).into();
    let mut links = 0;
    loop {
        let Ok(m) = std::fs::symlink_metadata(&at) else {
            return true;
        };
        // The mode of a link means nothing; its owner, and its folder (already checked), do.
        if m.uid() != 0 || (!m.is_symlink() && m.mode() & 0o022 != 0) {
            return true;
        }
        if m.is_symlink() {
            links += 1;
            let Ok(target) = std::fs::read_link(&at) else {
                return true;
            };
            if links > 32 {
                return true;
            }
            at = if target.is_absolute() {
                PathBuf::from("/")
            } else {
                at.parent().unwrap_or(Path::new("/")).to_path_buf()
            };
            for n in names(&target).into_iter().rev() {
                todo.push_front(n);
            }
        }
        match todo.pop_front() {
            None => return false,
            Some(n) if n == ".." => {
                at.pop();
            }
            Some(n) => at.push(n),
        }
    }
}

/// Account name of `uid`.
fn user_name(uid: u32) -> Option<String> {
    // SAFETY: a zeroed passwd is a valid out-value (plain integers and pointers).
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid pointers for the duration of the call.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success pw_name points at a NUL-terminated string inside `buf`.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    name.to_str().ok().map(str::to_owned)
}

/// Users the scan worker runs as, now or at its next start (see `scanworker::client::worker_ids`). root
/// and `nobody`, who owns the folder, need no entry.
fn worker_users() -> Result<Vec<String>, String> {
    let current = pb_monitor::console_user().map(|u| u.uid);
    let running = crate::scanworker::client::isolation_status().worker_uid;
    let nobody = nobody_ids().map(|(u, _)| u);
    let mut v = Vec::new();
    for uid in [current, running].into_iter().flatten() {
        if uid != 0 && Some(uid) != nobody {
            v.push(user_name(uid).ok_or_else(|| format!("compte {uid} introuvable"))?);
        }
    }
    v.sort();
    v.dedup();
    Ok(v)
}

/// ACL entry of [`grant_search`]; `None` for a name `chmod` could read as something else.
fn acl_entry(user: &str) -> Option<String> {
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+' | '\\');
    (!user.is_empty() && user.chars().all(plain)).then(|| format!("user:{user} allow search"))
}

/// Lets `users`, and nobody else beyond its mode, go through `dir` (macOS ACL, replaces the previous
/// one).
fn grant_search(dir: &Path, users: &[String]) -> Result<(), String> {
    let run = |args: &[&str]| -> Result<(), String> {
        let out = Command::new("/bin/chmod")
            .args(args)
            .arg(dir)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("chmod : {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        Err(format!(
            "chmod {} : {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    };
    run(&["-N"])?;
    for u in users {
        let entry = acl_entry(u).ok_or_else(|| format!("nom d'utilisateur inattendu : {u:?}"))?;
        run(&["+a", &entry])?;
    }
    Ok(())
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

/// clamd's `MaxFileSize` / `StreamMaxLength` (MB).
fn max_file_mb(cfg: &Config) -> u64 {
    cfg.scan
        .max_file_size_mb
        .clamp(1, pb_engine::clamd::MAX_FILE_MB)
}

/// `clamd.conf` for the merged database folder. The socket's own mode stays open: access is decided by
/// its folder (module documentation).
pub fn render_config(dir: &Path, cfg: &Config) -> String {
    let mb = max_file_mb(cfg);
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

    /// Opens the socket's folder to the scan worker's user and to nobody else. `start`: apply the ACL
    /// even if the users have not changed.
    ///
    /// Without root everything runs as one user, the folder's `0700` is enough. On error the folder
    /// stays closed and clamd must not be used: the worker could not reach it (`clamscan` instead).
    fn open_socket_dir(&self, start: bool) -> Result<(), String> {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 || !cfg!(target_os = "macos") {
            return Ok(());
        }
        let mut granted = self.granted.lock().unwrap_or_else(|e| e.into_inner());
        let r = worker_users().and_then(|users| {
            if start || *granted != users {
                grant_search(&self.dir.join("sock"), &users)?;
                *granted = users;
            }
            Ok(())
        });
        r.map_err(|e| {
            granted.clear();
            format!("accès au socket de clamd : {e}")
        })
    }

    /// Takes a lease on the running clamd, if there is one this scan can use. `replace` (with the
    /// `start` lock held): an idle clamd whose size limit is too low is stopped.
    fn join_running(&self, cfg: &Config, replace: bool) -> Join {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let alive = g
            .running
            .as_mut()
            .and_then(|r| matches!(r.child.try_wait(), Ok(None)).then_some(r.max_file_mb));
        let Some(limit) = alive else {
            g.running = None;
            return Join::Start;
        };
        if limit < max_file_mb(cfg) {
            // It would skip the files between the two limits and call them clean.
            if g.leases > 0 {
                return Join::Clamscan;
            }
            // Taken under the same lock as the lease count: nobody can join it any more.
            let old = if replace { g.running.take() } else { None };
            drop(g);
            if let Some(old) = old {
                self.end(old, "limite de taille relevée");
            }
            return Join::Start;
        }
        g.leases += 1;
        drop(g);
        if let Err(e) = self.open_socket_dir(false) {
            tracing::error!(error = %e, "clamd not used for this scan: clamscan instead");
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.leases = g.leases.saturating_sub(1);
            drop(g);
            self.set_status(|s| s.message = Some(e));
            return Join::Clamscan;
        }
        self.refresh_status();
        Join::Leased(self.socket())
    }

    fn acquire(&self, cfg: &Config) -> Option<PathBuf> {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.idle = Duration::from_secs(u64::from(cfg.scan.clamd_idle_minutes.max(1)) * 60);
        }
        match self.join_running(cfg, false) {
            Join::Leased(s) => return Some(s),
            Join::Clamscan => return None,
            Join::Start => {}
        }
        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.last_failure.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
                return None;
            }
        }
        let _one = self.start.lock().unwrap_or_else(|e| e.into_inner());
        // Another caller may have started it while we waited.
        match self.join_running(cfg, true) {
            Join::Leased(s) => return Some(s),
            Join::Clamscan => return None,
            Join::Start => {}
        }
        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.last_failure.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
                return None;
            }
        }
        let sandbox_wanted = cfg.scan.isolation == pb_core::config::ISOLATION_SANDBOX
            && cfg!(target_os = "macos")
            && Path::new("/usr/bin/sandbox-exec").is_file();
        let mut attempt = self.start_process(cfg, sandbox_wanted);
        if let (Err(StartError::Clamd(e)), true) = (&attempt, sandbox_wanted) {
            tracing::warn!(error = %e, "clamd did not start in its sandbox: retrying without it");
            attempt = self.start_process(cfg, false);
        }
        let attempt = attempt.map_err(|e| match e {
            StartError::Clamd(e) | StartError::Setup(e) => e,
        });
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

    fn start_process(&self, cfg: &Config, sandbox: bool) -> Result<Running, StartError> {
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
        ensure_dir(&self.dir.join("sock"), 0o700, ids)
            .map_err(|e| format!("dossier clamd : {e}"))?;
        self.open_socket_dir(true)?;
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
            .map_err(|e| StartError::Clamd(format!("lancement de clamd : {e}")))?;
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
                return Err(StartError::Clamd(format!(
                    "clamd s'est arrêté au démarrage ({st})"
                )));
            }
            if pb_engine::clamd::ping(&self.socket()) {
                // Someone may have logged in while the database was loading.
                if let Err(e) = self.open_socket_dir(false) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(StartError::Setup(e));
                }
                return Ok(Running {
                    child,
                    sandboxed: sandbox,
                    max_file_mb: max_file_mb(cfg),
                });
            }
            if started.elapsed() > START_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(StartError::Clamd(
                    "clamd n'a pas chargé sa base à temps".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn stop(&self, why: &str) {
        let r = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.running.take()
        };
        if let Some(r) = r {
            self.end(r, why);
        }
        self.set_stopped();
    }

    fn set_stopped(&self) {
        self.set_status(|s| {
            if s.state == "running" || s.state == "starting" {
                s.state = "stopped".into();
            }
        });
    }

    /// Ends a clamd already taken out of `inner`.
    fn end(&self, mut r: Running, why: &str) {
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

    /// Unloads clamd unless `busy` says so, or a start is under way. `false`: it was kept.
    fn unload_unless(&self, busy: impl FnOnce(&Inner) -> bool, why: &str) -> bool {
        // Not while another thread starts one: ending the old one removes the socket and the pidfile.
        let Ok(_one) = self.start.try_lock() else {
            return false;
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if busy(&g) {
            return false;
        }
        // Taken under the same lock as the check: nobody can lease it any more.
        let old = g.running.take();
        drop(g);
        if let Some(old) = old {
            self.end(old, why);
        }
        self.set_stopped();
        true
    }

    fn reap_idle(&self) {
        {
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
        }
        self.unload_unless(
            |g| g.leases > 0 || g.last_used.is_some_and(|t| t.elapsed() < g.idle),
            "inactif",
        );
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
        assert!(render_config(Path::new("/x"), &cfg).contains("StreamMaxLength 2047M\n"));
    }

    #[test]
    fn replaceable_binaries() {
        // Every folder down to the shell belongs to root on macOS and on the CI's Linux.
        assert!(!replaceable_without_root(Path::new("/bin/sh")));
        assert!(replaceable_without_root(Path::new("/nonexistent/clamd")));
        assert!(replaceable_without_root(Path::new("bin/sh")));
        // Under a world-writable folder (`/tmp`), whoever owns the file.
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("clamd");
        std::fs::write(&bin, b"x").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(replaceable_without_root(&bin));
        // A link anyone can redirect, even to a safe binary.
        let link = t.path().join("link");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        assert!(replaceable_without_root(&link));
        let looped = t.path().join("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        assert!(replaceable_without_root(&looped));
    }

    #[test]
    fn acl_entries() {
        assert_eq!(acl_entry("deus").as_deref(), Some("user:deus allow search"));
        assert!(acl_entry("").is_none());
        assert!(acl_entry("a allow write,delete").is_none());
        assert!(acl_entry("a:b").is_none());
        assert!(acl_entry("a\nb").is_none());
    }

    /// The ACL alone opens the folder: its mode refuses everyone here, the owner included.
    #[cfg(target_os = "macos")]
    #[test]
    fn socket_folder_acl() {
        use std::os::unix::net::{UnixListener, UnixStream};
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root passes everywhere
        }
        // SAFETY: getuid has no preconditions.
        let me = user_name(unsafe { libc::getuid() }).unwrap();
        // Short: a socket path is limited to 104 bytes.
        let t = tempfile::Builder::new()
            .prefix("pbc")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = t.path().join("clamd.sock");
        let _l = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(UnixStream::connect(&sock).is_err());
        grant_search(t.path(), std::slice::from_ref(&me)).unwrap();
        assert!(UnixStream::connect(&sock).is_ok());
        // Replaced, not added to.
        grant_search(t.path(), &[]).unwrap();
        assert!(UnixStream::connect(&sock).is_err());
        assert!(grant_search(t.path(), &["no such user".into()]).is_err());
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// The whole path with the real clamd, when it is installed: closed folder, EICAR found, restart
    /// when the size limit goes up, `clamscan` instead when a scan still uses the old one.
    #[test]
    fn real_clamd() {
        if find_binary().is_none() {
            eprintln!("clamd is not installed: nothing checked");
            return;
        }
        const EICAR: &[u8] =
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let t = tempfile::Builder::new()
            .prefix("pbc")
            .tempdir_in("/tmp")
            .unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = t.path().join("official");
        std::fs::create_dir(&db).unwrap();
        let hex: String = EICAR.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(db.join("t.ndb"), format!("Test.Eicar:0:*:{hex}\n")).unwrap();
        let m = ClamdManager {
            dir: t.path().join("run"),
            official_db: db,
            bundle_db: t.path().join("none"),
            inner: Mutex::default(),
            start: Mutex::default(),
            granted: Mutex::default(),
            status: Mutex::default(),
        };
        let mut cfg = Config::default();
        cfg.scan.max_file_size_mb = 10;
        let sock = m.acquire(&cfg).expect("clamd starts");
        let mode = std::fs::metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        // macOS as root is the only case with an ACL on top.
        assert_eq!(mode & 0o777, 0o700);
        let f = t.path().join("e.com");
        std::fs::write(&f, EICAR).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let no = std::sync::atomic::AtomicBool::new(false);
        let (v, _) = pb_engine::clamd::scan_file(&sock, &f, 10 << 20, &no).unwrap();
        assert_eq!(
            v,
            pb_engine::clamd::ClamdVerdict::Found("Test.Eicar.UNOFFICIAL".into())
        );
        let pid = |m: &ClamdManager| m.inner.lock().unwrap().running.as_ref().unwrap().child.id();
        let first = pid(&m);
        cfg.scan.max_file_size_mb = 20;
        assert!(m.acquire(&cfg).is_none());
        m.inner.lock().unwrap().leases = 0;
        assert!(m.acquire(&cfg).is_some());
        assert_ne!(pid(&m), first);
        // Idle and unused: unloaded; in use: kept.
        m.inner.lock().unwrap().idle = Duration::ZERO;
        m.reap_idle();
        assert!(!m.unload_unless(|g| g.leases > 0, "test"));
        assert!(m.inner.lock().unwrap().running.is_some());
        m.inner.lock().unwrap().leases = 0;
        m.reap_idle();
        assert!(m.inner.lock().unwrap().running.is_none());
        assert!(!sock.exists());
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
