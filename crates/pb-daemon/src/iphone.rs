//! iPhone check: an iPhone backup on this Mac, analysed with MVT (Mobile Verification Toolkit, Amnesty
//! International Security Lab) against the indicator sets shipped in the signed threat DB (`mvt/iocs/`).
//!
//! iOS lets no app inspect the phone itself; a local backup (Finder › "Back up all data to this Mac", or
//! `idevicebackup2 backup --full`) is what MVT reads. iCloud backups are out of reach (they would need the
//! Apple ID password) and are never asked for.
//!
//! MVT is installed by the user (`pipx install mvt` / `uv tool install mvt`, Python ≥ 3.11): Parabellum does
//! not ship it. It is only ever run as the console user (never root), with a clean environment, the update
//! and indicator download checks off (`--disable-update-check --disable-indicator-update-check`) and our
//! bundled sets (`--iocs`), so the Mac downloads nothing.
//!
//! Work directory (as for Zero Breach Toolkit, see `spyware.rs`): `<tmp>/parabellum-mvt-<uuid>/` root
//! `0755` holding `stderr.log` (root) and `work/` (user `0700`: `iocs/` copies, `dec/` = decrypted
//! backup, `out/` = MVT results). An encrypted backup is decrypted into `dec/` with the password passed
//! through `MVT_IOS_BACKUP_PASSWORD` (never on the command line, never written, never logged); the whole
//! directory, decrypted copy included, is removed when the job ends, whatever the outcome.

use crate::actions;
use crate::backends::ScanOpts;
use crate::ctx::Ctx;
use crate::jobs::{self, JobSpec};
use crate::spyware::{read_bounded, read_user_output, tail, work_base, JobCounters, TASKPOLICY};
use crate::store::AlertKey;
use pb_core::db::{MvtMeta, MVT_IOCS_DIR, MVT_META};
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::Semaphore;

/// Backups folder, relative to the user's home.
pub const BACKUP_SUBDIR: &str = "Library/Application Support/MobileSync/Backup";
/// Where `mvt-ios` is looked for: relative = under the console user's home (pipx, uv), then Homebrew.
pub const MVT_CANDIDATES: &[&str] = &[
    ".local/bin/mvt-ios",
    "/opt/homebrew/bin/mvt-ios",
    "/usr/local/bin/mvt-ios",
];
pub const INSTALL_HINT: &str =
    "MVT n'est pas installé : dans le Terminal, « brew install pipx && pipx install mvt » (ou « uv tool install mvt »), puis relance l'analyse";
/// Each MVT step (decryption, check) stops after this.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(90 * 60);
pub const MAX_ALERTS_JSON: u64 = 64 * 1024 * 1024;
pub const MAX_IOCS_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_FINDING_ALERTS: usize = 50;
/// Backup analyses (listing, pre-check of `iphone_check`) running at once; more are refused.
pub const MAX_BACKUP_ANALYSES: usize = 2;
/// A job waits this long for the reading of its backup.
pub const BACKUP_READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_PLIST_BYTES: u64 = 16 * 1024 * 1024;
/// Folder levels followed when sizing a backup.
const MAX_BACKUP_DEPTH: u32 = 16;
/// Free space kept on top of the decrypted copy.
pub const SPACE_MARGIN: u64 = 2 * 1024 * 1024 * 1024;
pub const KV_LAST_RUN: &str = "iphone_last_run";
pub const KEY_ERROR: &str = "mvt:error";
const ENV_PASSWORD: &str = "MVT_IOS_BACKUP_PASSWORD";
const MVT_GLOBAL_ARGS: &[&str] = &["--disable-update-check", "--disable-indicator-update-check"];

/// Backup passwords between `iphone_check` and the job start, by backup id (memory only).
static PASSWORDS: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);

static BACKUP_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_BACKUP_ANALYSES)));

/// Run blocking work on the user's backups on one of the `slots`. The slot travels with the blocking
/// thread: it is freed when the work really ends, even if the request is dropped before.
async fn in_backup_slot<T: Send + 'static>(
    slots: &Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, IpcError> {
    let slot = slots.clone().try_acquire_owned().map_err(|_| {
        IpcError::new(
            ErrorCode::Busy,
            "trop d'analyses de sauvegardes en cours : réessaie dans un instant",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work()
    })
    .await
    .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
}

/// [`in_backup_slot`] for a job: it gives up after `limit` (the thread keeps its slot until it ends).
async fn in_backup_slot_within<T: Send + 'static>(
    slots: &Arc<Semaphore>,
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tokio::time::timeout(limit, in_backup_slot(slots, work))
        .await
        .map_err(|_| "lecture de la sauvegarde trop longue".to_string())?
        .map_err(|e| e.message)
}

fn passwords() -> std::sync::MutexGuard<'static, HashMap<String, String>> {
    PASSWORDS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Backup folder names: the UDID, optionally followed by `-<date>` (archived copies).
pub fn valid_id(id: &str) -> bool {
    (8..=96).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && !id.starts_with('.')
}

// ---------------------------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------------------------

/// A folder of the user's backups, held open. The daemon reads it as root while the user controls every
/// name below the home: each step is an `openat` without following symlinks, into a folder or file
/// that must belong to the user.
struct Dir {
    fd: OwnedFd,
    uid: u32,
}

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

fn openat(at: libc::c_int, name: &CStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated; no O_CREAT, so no mode argument.
    let fd = unsafe { libc::openat(at, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Dir {
    /// `<home>/Library/Application Support/MobileSync/Backup`, one component at a time.
    fn backup_root(home: &Path, uid: u32) -> std::io::Result<Dir> {
        let home = CString::new(home.as_os_str().as_bytes())?;
        let mut dir = Dir::owned(openat(libc::AT_FDCWD, &home, DIR_FLAGS)?, uid)?;
        for part in BACKUP_SUBDIR.split('/') {
            dir = dir.dir(&CString::new(part)?)?;
        }
        Ok(dir)
    }

    fn owned(fd: OwnedFd, uid: u32) -> std::io::Result<Dir> {
        let dir = Dir { fd, uid };
        if dir.stat()?.st_uid != uid {
            return Err(std::io::Error::other("unexpected owner"));
        }
        Ok(dir)
    }

    fn dir(&self, name: &CStr) -> std::io::Result<Dir> {
        Dir::owned(openat(self.fd.as_raw_fd(), name, DIR_FLAGS)?, self.uid)
    }

    /// A regular file of the user with a single link (no hard link to another account's file),
    /// opened without waiting on a FIFO.
    fn file(&self, name: &CStr) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::MetadataExt;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let f = std::fs::File::from(openat(self.fd.as_raw_fd(), name, flags)?);
        let m = f.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != self.uid {
            return Err(std::io::Error::other(
                "not a private regular file of the user",
            ));
        }
        Ok(f)
    }

    fn stat(&self) -> std::io::Result<libc::stat> {
        // SAFETY: stat is a plain C struct, all-zero is valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: open descriptor, valid pointer.
        if unsafe { libc::fstat(self.fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(st)
    }

    /// `lstat` of a child.
    fn stat_child(&self, name: &CStr) -> Option<libc::stat> {
        // SAFETY: stat is a plain C struct, all-zero is valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let (fd, flags) = (self.fd.as_raw_fd(), libc::AT_SYMLINK_NOFOLLOW);
        // SAFETY: open descriptor, NUL-terminated name, valid pointer.
        (unsafe { libc::fstatat(fd, name.as_ptr(), &mut st, flags) } == 0).then_some(st)
    }

    /// Call `f` on each child name until it returns `false`.
    fn for_each(&self, mut f: impl FnMut(&CStr) -> bool) {
        // A new open file description: the read position is not shared with `self.fd`.
        let Ok(fd) = openat(self.fd.as_raw_fd(), c".", DIR_FLAGS) else {
            return;
        };
        let fd = fd.into_raw_fd();
        // SAFETY: `fd` is an open directory; the stream owns it from here.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            // SAFETY: fdopendir failed, the descriptor is still ours.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return;
        }
        loop {
            // SAFETY: valid stream, used by this thread only.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: d_name is NUL-terminated and valid until the next readdir on this stream.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name != c"." && name != c".." && !f(name) {
                break;
            }
        }
        // SAFETY: opened above, closed once.
        unsafe { libc::closedir(stream) };
    }
}

/// A plist of a backup, with its modification time.
fn plist_dict(dir: &Dir, name: &CStr) -> Option<(plist::Dictionary, Option<SystemTime>)> {
    let f = dir.file(name).ok()?;
    let modified = f.metadata().ok()?.modified().ok();
    let mut data = Vec::new();
    f.take(MAX_PLIST_BYTES + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_PLIST_BYTES {
        return None;
    }
    let dict = plist::Value::from_reader(std::io::Cursor::new(data))
        .ok()?
        .into_dictionary()?;
    Some((dict, modified))
}

/// Size of the files under `dir`, without leaving the file system `dev`.
fn dir_size(dir: &Dir, dev: libc::dev_t, depth: u32, budget: &mut u32) -> u64 {
    let mut total = 0u64;
    dir.for_each(|name| {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        let Some(st) = dir.stat_child(name).filter(|st| st.st_dev == dev) else {
            return true;
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => total = total.saturating_add(st.st_size.max(0) as u64),
            libc::S_IFDIR if depth > 0 => {
                // Checked again on the descriptor: the name may have been swapped meanwhile.
                if let Ok(sub) = dir.dir(name) {
                    if sub.stat().is_ok_and(|s| s.st_dev == dev) {
                        total = total.saturating_add(dir_size(&sub, dev, depth - 1, budget));
                    }
                }
            }
            _ => {}
        }
        true
    });
    total
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|x| x.as_secs() as i64)
        .unwrap_or(0)
}

/// Backup `id` of the backups folder, `None` when it is not one (no Info.plist / Manifest.plist).
fn backup_in(root: &Dir, id: &str) -> Option<IphoneBackup> {
    if !valid_id(id) {
        return None;
    }
    let dir = root.dir(&CString::new(id).ok()?).ok()?;
    let (manifest, manifest_date) = plist_dict(&dir, c"Manifest.plist")?;
    let info = plist_dict(&dir, c"Info.plist")
        .map(|(d, _)| d)
        .unwrap_or_default();
    let text = |d: &plist::Dictionary, k: &str| {
        d.get(k)
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .filter(|s| !s.is_empty())
    };
    let last_backup = info
        .get("Last Backup Date")
        .and_then(|v| v.as_date())
        .map(SystemTime::from)
        .or(manifest_date)
        .map(unix_secs)
        .unwrap_or(0);
    let lockdown = manifest
        .get("Lockdown")
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap_or_default();
    let mut budget = 2_000_000;
    let dev = dir.stat().ok()?.st_dev;
    Some(IphoneBackup {
        device_name: text(&info, "Device Name")
            .or_else(|| text(&lockdown, "DeviceName"))
            .unwrap_or_default(),
        product_type: text(&info, "Product Type").or_else(|| text(&lockdown, "ProductType")),
        ios_version: text(&info, "Product Version").or_else(|| text(&lockdown, "ProductVersion")),
        last_backup,
        encrypted: manifest
            .get("IsEncrypted")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false),
        size_bytes: dir_size(&dir, dev, MAX_BACKUP_DEPTH, &mut budget),
        id: id.to_string(),
    })
}

/// One backup of the user `uid`, by folder name.
pub fn read_backup(home: &Path, uid: u32, id: &str) -> Option<IphoneBackup> {
    backup_in(&Dir::backup_root(home, uid).ok()?, id)
}

/// Backups under `<home>/Library/Application Support/MobileSync/Backup`, newest first. Nothing when
/// a folder of that path is a symlink or belongs to another account.
pub fn list_user_backups(home: &Path, uid: u32) -> Vec<IphoneBackup> {
    let mut v = Vec::new();
    match Dir::backup_root(home, uid) {
        Ok(root) => root.for_each(|name| {
            v.extend(name.to_str().ok().and_then(|id| backup_in(&root, id)));
            true
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "iPhone backups folder refused"),
    }
    v.sort_by(|a, b| {
        b.last_backup
            .cmp(&a.last_backup)
            .then_with(|| a.id.cmp(&b.id))
    });
    v
}

#[cfg(test)]
fn list_backups(home: &Path) -> Vec<IphoneBackup> {
    // SAFETY: getuid cannot fail.
    list_user_backups(home, unsafe { libc::getuid() })
}

/// IPC `iphone_backups`.
pub async fn backups(_ctx: &Arc<Ctx>) -> Result<Vec<IphoneBackup>, IpcError> {
    let user = crate::system::console_user().ok_or_else(|| {
        IpcError::new(
            ErrorCode::Unavailable,
            "aucun utilisateur connecté à la console",
        )
    })?;
    in_backup_slot(&BACKUP_SLOTS, move || {
        list_user_backups(&user.home, user.uid)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// MVT and indicators
// ---------------------------------------------------------------------------------------------

/// `mvt-ios` for the console user: first candidate that resolves to a regular executable file owned by
/// the user or root and writable by nobody else (pipx / uv install a symlink into their venv).
pub fn find_mvt(home: &Path, uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    for c in MVT_CANDIDATES {
        let p = if c.starts_with('/') {
            PathBuf::from(c)
        } else {
            home.join(c)
        };
        let Ok(real) = std::fs::canonicalize(&p) else {
            continue;
        };
        let Ok(m) = real.metadata() else { continue };
        if m.is_file()
            && m.mode() & 0o111 != 0
            && m.mode() & 0o022 == 0
            && (m.uid() == uid || m.uid() == 0)
        {
            return Some(p);
        }
    }
    None
}

/// Indicator sets of the installed threat DB (regular files only).
pub fn ioc_files(db: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(db.join(MVT_IOCS_DIR))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().is_some_and(|x| x == "stix2")
                        && p.symlink_metadata().is_ok_and(|m| m.is_file())
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

pub fn read_meta(db: &Path) -> Option<MvtMeta> {
    let data = read_bounded(&db.join(MVT_META), 1024 * 1024).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Bytes available to unprivileged users on the file system holding `path`.
fn free_space(path: &Path) -> Option<u64> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs is a plain C struct, all-zero is valid; `c` is a valid NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers for the duration of the call.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

/// One MVT alert worth raising (`alerts.json`, MEDIUM and above).
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub level: String,
    pub module: String,
    pub message: String,
    pub event_time: String,
    pub indicator: String,
}

/// Parsed `alerts.json`: findings (MEDIUM+), and how many lower-level entries were left out.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Results {
    pub findings: Vec<Finding>,
    pub minor: u64,
}

fn clip(s: &str, n: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() <= n {
        clean
    } else {
        clean.chars().take(n).collect::<String>() + "…"
    }
}

fn indicator_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => clip(s, 300),
        Value::Object(o) => {
            let pick = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("");
            let value = pick("value");
            let name = [pick("ioc_name"), pick("name"), pick("stix2_file_name")]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or("");
            let t = pick("type");
            let mut out = value.to_string();
            if !t.is_empty() {
                out = format!("{out} ({t})");
            }
            if !name.is_empty() {
                out = format!("{out} — {name}");
            }
            if out.trim().is_empty() {
                clip(&v.to_string(), 300)
            } else {
                clip(&out, 300)
            }
        }
        other => clip(&other.to_string(), 300),
    }
}

/// `alerts.json` (MVT ≥ 3: list of {level, module, message, event_time, event, matched_indicator}).
pub fn parse_alerts(data: &[u8]) -> Option<Results> {
    let v: Value = serde_json::from_slice(data).ok()?;
    let mut r = Results::default();
    for a in v.as_array()? {
        let level = a
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        if !matches!(level.as_str(), "MEDIUM" | "HIGH" | "CRITICAL") {
            r.minor += 1;
            continue;
        }
        let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        r.findings.push(Finding {
            level,
            module: clip(&s("module"), 80),
            message: clip(&s("message"), 600),
            event_time: clip(&s("event_time"), 40),
            indicator: a
                .get("matched_indicator")
                .map(indicator_text)
                .unwrap_or_default(),
        });
    }
    // Most serious first.
    let rank = |l: &str| match l {
        "CRITICAL" => 0,
        "HIGH" => 1,
        _ => 2,
    };
    r.findings.sort_by_key(|f| rank(&f.level));
    Some(r)
}

pub fn finding_key(f: &Finding) -> String {
    let mut h = Sha256::new();
    for part in [&f.module, &f.message, &f.event_time, &f.indicator] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    format!("mvt:{}", &hex::encode(h.finalize())[..16])
}

/// Outcome of one check.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Done { results: Results, sets: u64 },
    Error(String),
    Cancelled,
}

/// Alerts (with dedupe key) for an outcome.
pub fn alerts_for(device: &str, o: &Outcome) -> Vec<(Alert, String)> {
    let phone = if device.is_empty() {
        "l'iPhone".to_string()
    } else {
        format!("« {device} »")
    };
    let mut out = Vec::new();
    match o {
        Outcome::Done { results, .. } => {
            for f in results.findings.iter().take(MAX_FINDING_ALERTS) {
                let serious = f.level != "MEDIUM";
                let mut msg = format!(
                    "Sauvegarde de {phone}, module MVT « {} » : {}",
                    f.module, f.message
                );
                if !f.indicator.is_empty() {
                    msg.push_str(&format!("\nIndicateur : {}", f.indicator));
                }
                if !f.event_time.is_empty() {
                    msg.push_str(&format!("\nDate de l'événement : {}", f.event_time));
                }
                msg.push_str(if serious {
                    "\nUne correspondance n'est pas une preuve : seule une analyse par un expert peut confirmer. \
                     Ne réinitialise pas l'iPhone et garde la sauvegarde : contacte l'Amnesty Security Lab ou la \
                     ligne d'assistance d'Access Now (help@accessnow.org). Active le mode Isolement \
                     (Réglages › Confidentialité et sécurité)."
                } else {
                    "\nÉlément inhabituel signalé par MVT, à vérifier (souvent sans gravité)."
                });
                let (kind, severity, title) = if serious {
                    (
                        AlertKind::Malware,
                        Severity::Critical,
                        format!(
                            "iPhone : traces possibles de logiciel espion ({})",
                            f.module
                        ),
                    )
                } else {
                    (
                        AlertKind::Suspicious,
                        Severity::Medium,
                        format!("iPhone : élément suspect ({})", f.module),
                    )
                };
                out.push((actions::alert(kind, severity, title, msg), finding_key(f)));
            }
            if results.findings.len() > MAX_FINDING_ALERTS {
                out.push((
                    actions::alert(
                        AlertKind::Malware,
                        Severity::High,
                        "iPhone : autres correspondances MVT",
                        format!(
                            "{} correspondances supplémentaires : relance « parabellum iphone check » pour le détail",
                            results.findings.len() - MAX_FINDING_ALERTS
                        ),
                    ),
                    "mvt:more".into(),
                ));
            }
        }
        Outcome::Error(e) => out.push((
            actions::alert(
                AlertKind::System,
                Severity::Low,
                "Analyse de l'iPhone impossible",
                e.clone(),
            ),
            KEY_ERROR.into(),
        )),
        Outcome::Cancelled => {}
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

/// Work directory, removed on drop (decrypted backup included).
struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        // remove_dir_all does not follow symlinks planted by the user.
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!(dir = %self.0.display(), error = %e, "cannot remove the iPhone check work dir");
        }
    }
}

struct Prepared {
    wd: WorkDir,
    work: PathBuf,
    iocs: Vec<PathBuf>,
    stderr: std::fs::File,
}

fn prepare(base: &Path, sets: &[PathBuf], uid: u32, gid: u32) -> Result<Prepared, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let dir = base.join(format!("parabellum-mvt-{}", uuid::Uuid::new_v4().simple()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{} : {e}", dir.display()))?;
    let wd = WorkDir(dir.clone());
    let work = dir.join("work");
    let ind = work.join("iocs");
    for d in [&work, &ind, &work.join("dec"), &work.join("out")] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| e.to_string())?;
    }
    let mut iocs = Vec::new();
    let mut total = 0u64;
    for src in sets {
        let Some(name) = src.file_name() else {
            continue;
        };
        let data =
            read_bounded(src, MAX_IOCS_BYTES).map_err(|e| format!("{} : {e}", src.display()))?;
        total += data.len() as u64;
        if total > MAX_IOCS_BYTES {
            return Err("jeux d'indicateurs MVT trop volumineux".into());
        }
        let dst = ind.join(name);
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dst)
            .map_err(|e| format!("{} : {e}", dst.display()))?;
        f.write_all(&data).map_err(|e| e.to_string())?;
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid)).map_err(|e| format!("chown : {e}"))?;
        iocs.push(dst);
    }
    let stderr = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join("stderr.log"))
        .map_err(|e| format!("stderr.log : {e}"))?;
    for d in [&ind, &work.join("dec"), &work.join("out"), &work] {
        std::os::unix::fs::chown(d, Some(uid), Some(gid)).map_err(|e| format!("chown : {e}"))?;
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    Ok(Prepared {
        wd,
        work,
        iocs,
        stderr,
    })
}

struct Runner<'a> {
    ctx: &'a Arc<Ctx>,
    cancel: &'a AtomicBool,
    mvt: PathBuf,
    user: crate::system::ConsoleUser,
    gid: u32,
    work: PathBuf,
    stderr: std::fs::File,
}

enum Step {
    Exit(Option<i32>),
    Cancelled,
}

impl Runner<'_> {
    async fn run(
        &self,
        args: &[std::ffi::OsString],
        password: Option<&str>,
    ) -> Result<Step, String> {
        let path_dirs = {
            let mut v = vec![];
            if let Some(d) = self.mvt.parent() {
                v.push(d.to_string_lossy().into_owned());
            }
            v.extend(
                [
                    "/opt/homebrew/bin",
                    "/usr/local/bin",
                    "/usr/bin",
                    "/bin",
                    "/usr/sbin",
                    "/sbin",
                ]
                .map(String::from),
            );
            v.join(":")
        };
        let background = self.ctx.config().energy.background_qos && Path::new(TASKPOLICY).exists();
        let mut cmd = if cfg!(target_os = "macos") && background {
            let mut c = tokio::process::Command::new(TASKPOLICY);
            c.arg("-b").arg(&self.mvt);
            c
        } else {
            tokio::process::Command::new(&self.mvt)
        };
        let child_stderr = self.stderr.try_clone().map_err(|e| e.to_string())?;
        cmd.args(MVT_GLOBAL_ARGS)
            .args(args)
            .current_dir(&self.work)
            .env_clear()
            .env("HOME", &self.user.home)
            .env("USER", &self.user.name)
            .env("LOGNAME", &self.user.name)
            .env("PATH", path_dirs)
            .env("TMPDIR", &self.work)
            .env("LANG", "en_US.UTF-8")
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(child_stderr))
            .kill_on_drop(true);
        if let Some(pw) = password {
            cmd.env(ENV_PASSWORD, pw);
        }
        pb_identity::run_as(cmd.as_std_mut(), self.user.uid, self.gid);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("lancement de MVT impossible : {e}"))?;
        let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
        loop {
            tokio::select! {
                r = child.wait() => {
                    return Ok(Step::Exit(r.map_err(|e| e.to_string())?.code()));
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if self.cancel.load(Ordering::SeqCst) || self.ctx.is_shutting_down() {
                        let _ = child.kill().await;
                        return Ok(Step::Cancelled);
                    }
                    if tokio::time::Instant::now() >= deadline {
                        let _ = child.kill().await;
                        return Err(format!("délai dépassé ({} min)", STEP_TIMEOUT.as_secs() / 60));
                    }
                }
            }
        }
    }

    fn stderr_tail(&self, password: Option<&str>) -> String {
        let mut t = tail(&self.stderr, 1500);
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            t = t.replace(pw, "***");
        }
        t.lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The console user and the backup of the job (`backup` = the job root).
async fn job_backup(backup: &Path) -> Result<(crate::system::ConsoleUser, IphoneBackup), String> {
    let user = crate::system::console_user().ok_or("aucun utilisateur connecté à la console")?;
    if user.uid == 0 {
        return Err("refus d'exécuter MVT en root".into());
    }
    let missing = "sauvegarde introuvable ou incomplète";
    let id = backup.file_name().and_then(|n| n.to_str()).ok_or(missing)?;
    if backup != user.home.join(BACKUP_SUBDIR).join(id) {
        return Err(missing.into());
    }
    let (home, uid, id) = (user.home.clone(), user.uid, id.to_string());
    let info = in_backup_slot_within(&BACKUP_SLOTS, BACKUP_READ_TIMEOUT, move || {
        read_backup(&home, uid, &id)
    })
    .await?
    .ok_or(missing)?;
    Ok((user, info))
}

/// Check one backup (job body). `backup` = the backup folder (job root).
async fn execute(
    ctx: &Arc<Ctx>,
    backup: &Path,
    user: crate::system::ConsoleUser,
    info: IphoneBackup,
    password: Option<String>,
    cancel: &AtomicBool,
) -> Result<Outcome, String> {
    let gid = crate::system::user_gid(user.uid).ok_or("groupe de l'utilisateur introuvable")?;
    let mvt = find_mvt(&user.home, user.uid).ok_or(INSTALL_HINT)?;
    if info.encrypted && password.as_deref().unwrap_or("").is_empty() {
        return Err("sauvegarde chiffrée : mot de passe de sauvegarde requis".into());
    }
    let sets = ioc_files(&ctx.paths.db_current());
    if sets.is_empty() {
        return Err("indicateurs MVT absents de la base de menaces : lance une mise à jour".into());
    }
    let (uid, sets2) = (user.uid, sets.clone());
    let Prepared {
        wd,
        work,
        iocs,
        stderr,
    } = tokio::task::spawn_blocking(move || prepare(&work_base(), &sets2, uid, gid))
        .await
        .map_err(|e| e.to_string())??;
    let runner = Runner {
        ctx,
        cancel,
        mvt,
        user,
        gid,
        work: work.clone(),
        stderr,
    };
    let os = |s: &str| std::ffi::OsString::from(s);
    let target = if info.encrypted {
        if let Some(free) = free_space(&work) {
            if free < info.size_bytes.saturating_add(SPACE_MARGIN) {
                return Err(format!(
                    "espace disque insuffisant pour déchiffrer la sauvegarde ({} Go libres, ~{} Go nécessaires)",
                    free / 1_000_000_000,
                    (info.size_bytes + SPACE_MARGIN) / 1_000_000_000
                ));
            }
        }
        let dec = work.join("dec");
        let args = vec![
            os("decrypt-backup"),
            os("-d"),
            dec.clone().into_os_string(),
            backup.as_os_str().to_owned(),
        ];
        tracing::info!(backup = %info.id, "MVT: decrypting the iPhone backup");
        match runner.run(&args, password.as_deref()).await? {
            Step::Cancelled => return Ok(Outcome::Cancelled),
            Step::Exit(Some(0)) if dec.join("Manifest.db").is_file() => {}
            Step::Exit(code) => {
                return Err(format!(
                    "déchiffrement impossible (mot de passe de sauvegarde incorrect ?), code {code:?} : {}",
                    runner.stderr_tail(password.as_deref())
                ))
            }
        }
        dec
    } else {
        backup.to_path_buf()
    };
    drop(password);
    let out = work.join("out");
    let mut args = vec![os("check-backup")];
    for f in &iocs {
        args.push(os("--iocs"));
        args.push(f.clone().into_os_string());
    }
    args.extend([
        os("--output"),
        out.clone().into_os_string(),
        target.into_os_string(),
    ]);
    tracing::info!(backup = %info.id, sets = iocs.len(), "MVT: checking the iPhone backup");
    let exit = match runner.run(&args, None).await? {
        Step::Cancelled => return Ok(Outcome::Cancelled),
        Step::Exit(c) => c,
    };
    let path = out.join("alerts.json");
    let data = tokio::task::spawn_blocking(move || read_user_output(&path, uid, MAX_ALERTS_JSON))
        .await
        .map_err(|e| e.to_string())?;
    let results = match data {
        Ok(d) => parse_alerts(&d).ok_or("alerts.json de MVT illisible")?,
        // No alert at all: MVT may not write the file.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && exit == Some(0) => Results::default(),
        Err(e) => {
            return Err(format!(
                "MVT n'a pas produit de résultat (code {exit:?}, {e}) : {}",
                runner.stderr_tail(None)
            ))
        }
    };
    drop(wd);
    Ok(Outcome::Done {
        results,
        sets: iocs.len() as u64,
    })
}

/// Body of an `iphone` job: run, raise alerts, remember the run.
pub async fn scan(ctx: &Arc<Ctx>, backup: &Path, cancel: &AtomicBool) -> JobCounters {
    let id = backup
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let password = passwords().remove(&id);
    let mut device = String::new();
    let o = match job_backup(backup).await {
        Ok((user, info)) => {
            device = info.device_name.clone();
            execute(ctx, backup, user, info, password, cancel)
                .await
                .unwrap_or_else(Outcome::Error)
        }
        Err(e) => Outcome::Error(e),
    };
    let mut c = JobCounters::default();
    match &o {
        Outcome::Done { results, sets } => {
            c.checks = *sets;
            c.threats = results.findings.len() as u64;
        }
        Outcome::Error(e) => {
            tracing::warn!(error = %e, "iPhone check failed");
            c.errors = 1;
            c.failed = true;
        }
        Outcome::Cancelled => c.cancelled = true,
    }
    for (alert, key) in alerts_for(&device, &o) {
        let k2 = key.clone();
        let open = ctx
            .store
            .run(move |s| s.open_alerts_by(AlertKey::Title(&k2)))
            .await
            .unwrap_or_default();
        if open.is_empty() {
            actions::raise_alert(ctx, alert, Some(key)).await;
        }
    }
    if matches!(o, Outcome::Done { .. }) {
        let now = pb_core::now_ts().to_string();
        let _ = ctx.store.run(move |s| s.kv_set(KV_LAST_RUN, &now)).await;
    }
    c
}

/// IPC `iphone_check`: checks what can be checked now, then queues the job.
pub async fn start(
    ctx: &Arc<Ctx>,
    backup_id: String,
    password: Option<String>,
) -> Result<String, IpcError> {
    let bad = |m: &str| IpcError::new(ErrorCode::BadRequest, m);
    if !valid_id(&backup_id) {
        return Err(bad("identifiant de sauvegarde invalide"));
    }
    let user = crate::system::console_user().ok_or_else(|| {
        IpcError::new(
            ErrorCode::Unavailable,
            "aucun utilisateur connecté à la console",
        )
    })?;
    let dir = user.home.join(BACKUP_SUBDIR).join(&backup_id);
    let (id, home, uid, db) = (
        backup_id.clone(),
        user.home.clone(),
        user.uid,
        ctx.paths.db_current(),
    );
    let (info, mvt, sets) = in_backup_slot(&BACKUP_SLOTS, move || {
        (
            read_backup(&home, uid, &id),
            find_mvt(&home, uid),
            ioc_files(&db).len(),
        )
    })
    .await?;
    let info =
        info.ok_or_else(|| IpcError::new(ErrorCode::NotFound, "sauvegarde d'iPhone introuvable"))?;
    let password = password.filter(|p| !p.is_empty());
    if info.encrypted && password.is_none() {
        return Err(bad(
            "sauvegarde chiffrée : indique son mot de passe (celui choisi dans le Finder)",
        ));
    }
    if mvt.is_none() {
        return Err(IpcError::new(ErrorCode::Unavailable, INSTALL_HINT));
    }
    if sets == 0 {
        return Err(IpcError::new(
            ErrorCode::Unavailable,
            "indicateurs MVT pas encore dans la base de menaces : lance une mise à jour",
        ));
    }
    if ctx.jobs.has_active(ScanOrigin::Iphone) {
        return Err(IpcError::new(
            ErrorCode::Busy,
            "une analyse d'iPhone est déjà en cours",
        ));
    }
    let label = if info.device_name.is_empty() {
        "iPhone".to_string()
    } else {
        format!("iPhone « {} »", info.device_name)
    };
    let date = chrono::DateTime::from_timestamp(info.last_backup, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%d/%m/%Y %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "?".into());
    let spec = JobSpec {
        report_only: false,
        paths: vec![format!(
            "{label} : sauvegarde du {date} (MVT, {sets} jeux d'indicateurs)"
        )],
        roots: vec![dir],
        opts: ScanOpts {
            origin: ScanOrigin::Iphone,
            use_clamav: false,
            recursive: false,
            only_risky_types: false,
            inert_text: false,
            allowed_devices: Vec::new(),
            skip_dataless: false,
        },
    };
    // Before submitting: the job may start right away.
    match &password {
        Some(pw) => {
            passwords().insert(backup_id.clone(), pw.clone());
        }
        None => {
            passwords().remove(&backup_id);
        }
    }
    let r = jobs::submit(ctx, spec).await;
    if r.is_err() {
        passwords().remove(&backup_id);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(valid_id("00008110-001A2B3C4D5E801E"));
        assert!(valid_id("00008110-001A2B3C4D5E801E-20261203-154200"));
        for bad in ["", "..", "../../etc", "a/b", ".hidden-folder", "short"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    fn write_backup(root: &Path, id: &str, encrypted: bool) -> PathBuf {
        let d = root.join(id);
        std::fs::create_dir_all(&d).unwrap();
        let mut m = plist::Dictionary::new();
        m.insert("IsEncrypted".into(), plist::Value::Boolean(encrypted));
        plist::Value::Dictionary(m)
            .to_file_xml(d.join("Manifest.plist"))
            .unwrap();
        let mut i = plist::Dictionary::new();
        i.insert(
            "Device Name".into(),
            plist::Value::String("iPhone de Q".into()),
        );
        i.insert(
            "Product Type".into(),
            plist::Value::String("iPhone16,1".into()),
        );
        i.insert(
            "Product Version".into(),
            plist::Value::String("26.1".into()),
        );
        let when = std::time::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        i.insert("Last Backup Date".into(), plist::Value::Date(when.into()));
        plist::Value::Dictionary(i)
            .to_file_xml(d.join("Info.plist"))
            .unwrap();
        std::fs::write(d.join("Manifest.db"), vec![0u8; 1000]).unwrap();
        d
    }

    #[test]
    fn lists_backups() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(BACKUP_SUBDIR);
        write_backup(&root, "00008110-001A2B3C4D5E801E", true);
        std::fs::create_dir_all(root.join("not-a-backup-folder")).unwrap();
        let v = list_backups(home.path());
        assert_eq!(v.len(), 1);
        let b = &v[0];
        assert_eq!(b.device_name, "iPhone de Q");
        assert_eq!(b.product_type.as_deref(), Some("iPhone16,1"));
        assert_eq!(b.ios_version.as_deref(), Some("26.1"));
        assert_eq!(b.last_backup, 1_790_000_000);
        assert!(b.encrypted);
        assert!(b.size_bytes >= 1000);
        assert!(list_backups(Path::new("/nonexistent")).is_empty());
    }

    #[test]
    fn finds_mvt_and_refuses_writable_ones() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        let bin = home.path().join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let venv = home.path().join("venv-mvt");
        std::fs::write(&venv, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&venv, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&venv, bin.join("mvt-ios")).unwrap();
        assert_eq!(find_mvt(home.path(), uid), Some(bin.join("mvt-ios")));
        std::fs::set_permissions(&venv, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_ne!(find_mvt(home.path(), uid), Some(bin.join("mvt-ios")));
    }

    #[test]
    fn parses_mvt_alerts() {
        let data = br#"[
          {"level":"INFORMATIONAL","module":"applications","message":"x","event_time":null,"event":{}},
          {"level":"MEDIUM","module":"shortcuts","message":"Suspicious shortcut","event_time":"2026-11-02 10:00:00","event":{}},
          {"level":"HIGH","module":"safari_history","message":"Malicious URL visited","event_time":"2026-10-01 08:00:00.000000",
           "event":{"url":"https://x"},"matched_indicator":{"value":"bad.example","type":"domain","name":"NSO Group Pegasus"}}
        ]"#;
        let r = parse_alerts(data).unwrap();
        assert_eq!(r.minor, 1);
        assert_eq!(r.findings.len(), 2);
        assert_eq!(r.findings[0].level, "HIGH");
        assert_eq!(
            r.findings[0].indicator,
            "bad.example (domain) — NSO Group Pegasus"
        );
        assert!(parse_alerts(b"{}").is_none());
        assert_eq!(parse_alerts(b"[]").unwrap(), Results::default());

        let o = Outcome::Done {
            results: r,
            sets: 19,
        };
        let alerts = alerts_for("iPhone de Q", &o);
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].0.severity, Severity::Critical);
        assert!(alerts[0].0.title.contains("safari_history"));
        assert!(alerts[0].0.message.contains("bad.example"));
        assert_eq!(alerts[1].0.severity, Severity::Medium);
        assert!(alerts[0].1.starts_with("mvt:"));
        assert_ne!(alerts[0].1, alerts[1].1);
        assert!(alerts_for("", &Outcome::Cancelled).is_empty());
        let e = alerts_for("", &Outcome::Error("boom".into()));
        assert_eq!(e[0].1, KEY_ERROR);
    }

    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    const ID: &str = "00008110-000A1B2C3D4E001E";

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    /// `read_backup` on its own thread: fails the test instead of hanging on a blocking `open`.
    fn read_backup_in_time(home: &Path) -> Option<IphoneBackup> {
        let (tx, rx) = std::sync::mpsc::channel();
        let home = home.to_path_buf();
        std::thread::spawn(move || tx.send(read_backup(&home, me(), ID)));
        rx.recv_timeout(Duration::from_secs(5))
            .expect("read_backup blocked on a FIFO")
    }

    #[test]
    fn fifo_manifest_does_not_block() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(BACKUP_SUBDIR).join(ID);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("Manifest.plist");
        mkfifo(&manifest);
        assert!(read_backup_in_time(home.path()).is_none());
        // It is the open descriptor that is refused.
        assert!(read_bounded(&manifest, 1024).is_err());

        // Same rule for Info.plist: ignored, the backup is still listed.
        std::fs::remove_file(&manifest).unwrap();
        plist::Value::Dictionary(Default::default())
            .to_file_xml(&manifest)
            .unwrap();
        mkfifo(&dir.join("Info.plist"));
        assert_eq!(read_backup_in_time(home.path()).unwrap().device_name, "");
    }

    #[test]
    fn symlinked_folders_are_not_followed() {
        // Each folder from the home down to one backup, replaced by a link to another tree.
        let parts: Vec<&str> = BACKUP_SUBDIR.split('/').chain([ID]).collect();
        for i in 0..parts.len() {
            let home = tempfile::tempdir().unwrap();
            let other = tempfile::tempdir().unwrap();
            write_backup(&home.path().join(BACKUP_SUBDIR), ID, false);
            assert_eq!(list_backups(home.path()).len(), 1);
            let link: PathBuf = parts[..=i].iter().collect();
            let moved = other.path().join("moved");
            std::fs::rename(home.path().join(&link), &moved).unwrap();
            std::os::unix::fs::symlink(&moved, home.path().join(&link)).unwrap();
            assert!(list_backups(home.path()).is_empty(), "{link:?}");
            assert!(read_backup(home.path(), me(), ID).is_none(), "{link:?}");
        }
    }

    #[test]
    fn hard_links_and_other_owners_are_refused() {
        let home = tempfile::tempdir().unwrap();
        let dir = write_backup(&home.path().join(BACKUP_SUBDIR), ID, false);
        assert!(list_user_backups(home.path(), me().wrapping_add(1)).is_empty());
        std::fs::hard_link(dir.join("Info.plist"), home.path().join("info")).unwrap();
        assert_eq!(list_backups(home.path())[0].device_name, "");
        std::fs::hard_link(dir.join("Manifest.plist"), home.path().join("manifest")).unwrap();
        assert!(list_backups(home.path()).is_empty());
    }

    #[test]
    fn size_stays_in_the_backup() {
        let home = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("big"), vec![0u8; 5000]).unwrap();
        let dir = write_backup(&home.path().join(BACKUP_SUBDIR), ID, false);
        let before = read_backup(home.path(), me(), ID).unwrap().size_bytes;
        std::os::unix::fs::symlink(other.path(), dir.join("link")).unwrap();
        std::fs::create_dir(dir.join("ab")).unwrap();
        std::fs::write(dir.join("ab/file"), vec![0u8; 7]).unwrap();
        let after = read_backup(home.path(), me(), ID).unwrap().size_bytes;
        assert_eq!(after, before + 7);

        // Entries of another file system than the one asked for are not counted.
        let root = Dir::backup_root(home.path(), me()).unwrap();
        let elsewhere = root.stat().unwrap().st_dev.wrapping_add(1);
        assert_eq!(dir_size(&root, elsewhere, MAX_BACKUP_DEPTH, &mut 100), 0);
    }

    #[tokio::test]
    async fn job_reading_gives_up_cleanly() {
        let slots = Arc::new(Semaphore::new(1));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let late = in_backup_slot_within(&slots, Duration::from_millis(50), move || {
            let _ = held.recv_timeout(Duration::from_secs(30));
        })
        .await;
        assert!(late.unwrap_err().contains("trop longue"));
        // The thread still runs and keeps its slot.
        let busy = in_backup_slot_within(&slots, Duration::from_secs(5), || ()).await;
        assert!(busy.unwrap_err().contains("trop d'analyses"));
        drop(release);
    }

    #[tokio::test]
    async fn backup_analyses_are_capped() {
        let slots = Arc::new(Semaphore::new(MAX_BACKUP_ANALYSES));
        let mut release = Vec::new();
        for _ in 0..MAX_BACKUP_ANALYSES {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let s = slots.clone();
            let request = tokio::spawn(async move {
                in_backup_slot(&s, move || {
                    let _ = started_tx.send(());
                    let _ = rx.recv_timeout(Duration::from_secs(30));
                })
                .await
            });
            started_rx.await.unwrap();
            // A dropped request does not free the slot: its thread still runs.
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
            release.push(tx);
        }
        let refused = in_backup_slot(&slots, || ()).await.unwrap_err();
        assert_eq!(refused.code, ErrorCode::Busy);
        drop(release);
        let all = slots.acquire_many(MAX_BACKUP_ANALYSES as u32);
        drop(
            tokio::time::timeout(Duration::from_secs(5), all)
                .await
                .expect("slots not freed")
                .unwrap(),
        );
        assert!(in_backup_slot(&slots, || ()).await.is_ok());
    }

    #[test]
    fn prepare_copies_indicators_and_cleans_up() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let set = src.path().join("pegasus.stix2");
        std::fs::write(&set, b"{\"type\":\"bundle\",\"objects\":[]}").unwrap();
        // SAFETY: getuid / getgid cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let p = prepare(base.path(), &[set], uid, gid).unwrap();
        assert_eq!(p.iocs.len(), 1);
        assert!(p.iocs[0].is_file());
        assert!(p.work.join("dec").is_dir() && p.work.join("out").is_dir());
        let dir = p.wd.0.clone();
        std::fs::write(p.work.join("dec/Manifest.db"), b"secret").unwrap();
        drop(p);
        assert!(!dir.exists(), "work dir (decrypted copy) must be gone");
    }
}
