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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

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
/// Free space kept on top of the decrypted copy.
pub const SPACE_MARGIN: u64 = 2 * 1024 * 1024 * 1024;
pub const KV_LAST_RUN: &str = "iphone_last_run";
pub const KEY_ERROR: &str = "mvt:error";
const ENV_PASSWORD: &str = "MVT_IOS_BACKUP_PASSWORD";
const MVT_GLOBAL_ARGS: &[&str] = &["--disable-update-check", "--disable-indicator-update-check"];

/// Backup passwords between `iphone_check` and the job start, by backup id (memory only).
static PASSWORDS: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);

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

fn plist_dict(path: &Path) -> Option<plist::Dictionary> {
    let data = read_bounded(path, 16 * 1024 * 1024).ok()?;
    plist::Value::from_reader(std::io::Cursor::new(data))
        .ok()?
        .into_dictionary()
}

fn dir_size(dir: &Path, budget: &mut u32) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for e in rd.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(m) = e.path().symlink_metadata() else {
            continue;
        };
        if m.is_dir() {
            total += dir_size(&e.path(), budget);
        } else if m.is_file() {
            total += m.len();
        }
    }
    total
}

/// One backup folder, `None` when it is not one (no Info.plist / Manifest.plist).
pub fn read_backup(dir: &Path) -> Option<IphoneBackup> {
    let id = dir.file_name()?.to_str()?.to_string();
    if !valid_id(&id) || !dir.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let manifest = plist_dict(&dir.join("Manifest.plist"))?;
    let info = plist_dict(&dir.join("Info.plist")).unwrap_or_default();
    let text = |d: &plist::Dictionary, k: &str| {
        d.get(k)
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .filter(|s| !s.is_empty())
    };
    let last_backup = info
        .get("Last Backup Date")
        .and_then(|v| v.as_date())
        .map(|d| {
            std::time::SystemTime::from(d)
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_secs() as i64)
                .unwrap_or(0)
        })
        .or_else(|| {
            dir.join("Manifest.plist")
                .metadata()
                .ok()?
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|x| x.as_secs() as i64)
        })
        .unwrap_or(0);
    let lockdown = manifest
        .get("Lockdown")
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap_or_default();
    let mut budget = 2_000_000;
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
        size_bytes: dir_size(dir, &mut budget),
        id,
    })
}

/// Backups under `<home>/Library/Application Support/MobileSync/Backup`, newest first.
pub fn list_backups(home: &Path) -> Vec<IphoneBackup> {
    let root = home.join(BACKUP_SUBDIR);
    let mut v: Vec<IphoneBackup> = std::fs::read_dir(&root)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| read_backup(&e.path()))
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| {
        b.last_backup
            .cmp(&a.last_backup)
            .then_with(|| a.id.cmp(&b.id))
    });
    v
}

/// IPC `iphone_backups`.
pub async fn backups(_ctx: &Arc<Ctx>) -> Result<Vec<IphoneBackup>, IpcError> {
    let user = crate::system::console_user().ok_or_else(|| {
        IpcError::new(
            ErrorCode::Unavailable,
            "aucun utilisateur connecté à la console",
        )
    })?;
    tokio::task::spawn_blocking(move || list_backups(&user.home))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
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
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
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
            .kill_on_drop(true)
            .uid(self.user.uid)
            .gid(self.gid);
        if let Some(pw) = password {
            cmd.env(ENV_PASSWORD, pw);
        }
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

/// Check one backup (job body). `backup` = the backup folder (job root).
pub async fn execute(
    ctx: &Arc<Ctx>,
    backup: &Path,
    password: Option<String>,
    cancel: &AtomicBool,
) -> Outcome {
    match execute_inner(ctx, backup, password, cancel).await {
        Ok(o) => o,
        Err(e) => Outcome::Error(e),
    }
}

async fn execute_inner(
    ctx: &Arc<Ctx>,
    backup: &Path,
    password: Option<String>,
    cancel: &AtomicBool,
) -> Result<Outcome, String> {
    let user = crate::system::console_user().ok_or("aucun utilisateur connecté à la console")?;
    if user.uid == 0 {
        return Err("refus d'exécuter MVT en root".into());
    }
    let gid = crate::system::user_gid(user.uid).ok_or("groupe de l'utilisateur introuvable")?;
    let mvt = find_mvt(&user.home, user.uid).ok_or(INSTALL_HINT)?;
    let b2 = backup.to_path_buf();
    let info = tokio::task::spawn_blocking(move || read_backup(&b2))
        .await
        .map_err(|e| e.to_string())?
        .ok_or("sauvegarde introuvable ou incomplète")?;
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
    let b2 = backup.to_path_buf();
    let device = tokio::task::spawn_blocking(move || read_backup(&b2).map(|b| b.device_name))
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let o = execute(ctx, backup, password, cancel).await;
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
    let (d2, home, uid, db) = (
        dir.clone(),
        user.home.clone(),
        user.uid,
        ctx.paths.db_current(),
    );
    let (info, mvt, sets) = tokio::task::spawn_blocking(move || {
        (read_backup(&d2), find_mvt(&home, uid), ioc_files(&db).len())
    })
    .await
    .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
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
