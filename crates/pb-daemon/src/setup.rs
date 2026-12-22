//! Process setup: directories and permissions, logging, single-instance lock, configuration file.

use pb_core::config::Config;
use pb_core::paths::Paths;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Create every directory of the layout with its permissions. Does **not** touch `tmp/`: it may belong
/// to a live instance until the instance lock is held (see [`wipe_tmp`]).
///
/// Production (root): owned root:wheel, 0755; `quarantine/` and `state/` 0700. Directories outside our
/// own tree (e.g. `/var/run` holding the socket) are only created if missing, never re-permissioned.
pub fn prepare_dirs(paths: &Paths, as_root: bool) -> std::io::Result<()> {
    for dir in paths.all_dirs() {
        let ours = dir.starts_with(&paths.root) || dir.starts_with(&paths.log_dir);
        std::fs::create_dir_all(&dir)?;
        if !ours {
            continue;
        }
        let private = dir == paths.quarantine_dir()
            || dir == paths.state_dir()
            || dir == paths.vpn_dir()
            || dir == paths.privacy_dir()
            || dir == paths.tmp_dir();
        let mode = if private { 0o700 } else { 0o755 };
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))?;
        if as_root {
            std::os::unix::fs::chown(&dir, Some(0), Some(0))?;
        }
    }
    Ok(())
}

/// Wipe what a previous run left in `tmp/` (mounts, staging). Only once the instance lock is held: a
/// second instance started by hand must not destroy the live one's files.
pub fn wipe_tmp(paths: &Paths) -> std::io::Result<()> {
    wipe_dir_contents(&paths.tmp_dir())
}

/// Remove everything under `dir` without crossing filesystem boundaries: an entry living on another
/// device is a leftover mount point (DMG attached by a crashed scan) — it is detached on macOS and
/// otherwise left alone, so we never delete files on a mounted volume.
pub fn wipe_dir_contents(dir: &Path) -> std::io::Result<()> {
    let root_dev = std::fs::symlink_metadata(dir)?.dev();
    wipe_inner(dir, root_dev, 0)
}

fn wipe_inner(dir: &Path, root_dev: u64, depth: u32) -> std::io::Result<()> {
    if depth > 64 {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let md = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.dev() != root_dev {
            tracing::warn!(path = %path.display(), "mount point left in tmp/, detaching");
            detach_mount(&path);
            // Still mounted (detach failed): never descend into it.
            if std::fs::symlink_metadata(&path)
                .map(|m| m.dev() != root_dev)
                .unwrap_or(true)
            {
                continue;
            }
        }
        let md = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.is_dir() {
            wipe_inner(&path, root_dev, depth + 1)?;
            if let Err(e) = std::fs::remove_dir(&path) {
                tracing::warn!(path = %path.display(), error = %e, "cannot remove tmp dir");
            }
        } else if let Err(e) = std::fs::remove_file(&path) {
            tracing::warn!(path = %path.display(), error = %e, "cannot remove tmp file");
        }
    }
    Ok(())
}

fn detach_mount(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let ok = crate::system::run_sync(
            "/usr/bin/hdiutil",
            &[
                std::ffi::OsStr::new("detach"),
                std::ffi::OsStr::new("-force"),
                path.as_os_str(),
            ],
            std::time::Duration::from_secs(30),
        );
        if !ok {
            // Not a disk image (APFS snapshot of an interrupted restore): plain forced unmount.
            let ok = crate::system::run_sync(
                "/sbin/umount",
                &[std::ffi::OsStr::new("-f"), path.as_os_str()],
                std::time::Duration::from_secs(30),
            );
            if !ok {
                tracing::warn!(path = %path.display(), "hdiutil detach and umount failed");
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
}

/// Instance lock for the daemon started by launchd. When an older `parabellumd` still holds the lock —
/// typically one orphaned by a reinstall whose `launchctl bootout` timed out, which launchd no longer
/// tracks — the launchd-managed instance is the authoritative one: the holder is asked to stop (SIGTERM,
/// it releases the lock at the end of its shutdown), then killed after `grace`. Anything else (a manual
/// run, a second launchd attempt racing a live instance of another binary name) keeps the plain error.
pub fn acquire_lock_or_take_over(
    paths: &Paths,
    launched_by_launchd: bool,
    grace: std::time::Duration,
) -> std::io::Result<File> {
    let first = match acquire_lock(paths) {
        Ok(f) => return Ok(f),
        Err(e) => e,
    };
    if !launched_by_launchd {
        return Err(first);
    }
    let holder = std::fs::read_to_string(paths.state_dir().join("daemon.lock"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 1 && *pid != std::process::id() as i32);
    let Some(pid) = holder else {
        return Err(first);
    };
    let is_daemon = crate::system::pid_path(pid)
        .and_then(|p| p.file_name().map(|n| n == "parabellumd"))
        .unwrap_or(false);
    if !is_daemon {
        return Err(first);
    }
    tracing::warn!(
        pid,
        "an orphaned parabellumd holds the instance lock: asking it to stop"
    );
    // SAFETY: plain signal to a pid we just checked is a parabellumd.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let step = std::time::Duration::from_millis(250);
    let deadline = std::time::Instant::now() + grace;
    let mut killed = false;
    loop {
        std::thread::sleep(step);
        if let Ok(f) = acquire_lock(paths) {
            tracing::info!(pid, "instance lock taken over from the orphaned daemon");
            return Ok(f);
        }
        if !killed && std::time::Instant::now() >= deadline {
            let still_daemon = crate::system::pid_path(pid)
                .and_then(|p| p.file_name().map(|n| n == "parabellumd"))
                .unwrap_or(false);
            if still_daemon {
                tracing::warn!(pid, "orphaned parabellumd ignored SIGTERM: killing it");
                // SAFETY: as above.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            killed = true;
        }
        if killed && std::time::Instant::now() >= deadline + std::time::Duration::from_secs(5) {
            return acquire_lock(paths);
        }
    }
}

/// launchd sets `XPC_SERVICE_NAME` to the job label of the processes it starts.
pub fn launched_by_launchd() -> bool {
    std::env::var("XPC_SERVICE_NAME").ok().as_deref() == Some(pb_core::DAEMON_LABEL)
}

/// Exclusive, non-blocking `flock` on `state/daemon.lock`. Keep the returned file alive.
pub fn acquire_lock(paths: &Paths) -> std::io::Result<File> {
    use std::os::fd::AsRawFd;
    let path = paths.state_dir().join("daemon.lock");
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)?;
    // SAFETY: flock on a file descriptor we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(std::io::Error::new(
            e.kind(),
            format!("une autre instance de parabellumd tourne déjà ({e})"),
        ));
    }
    let _ = f.set_len(0);
    let _ = std::io::Write::write_all(&mut &f, format!("{}\n", std::process::id()).as_bytes());
    Ok(f)
}

/// Keeps the non-blocking log writer alive.
pub struct LogGuard {
    _guard: Option<tracing_appender::non_blocking::WorkerGuard>,
}

/// Logging to `paths.log_file()` (daily rotation, 7 files kept) + stderr. `RUST_LOG` filter, default `info`.
pub fn init_logging(paths: &Paths) -> LogGuard {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let log_file = paths.log_file();
    let dir = log_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.log_dir.clone());
    let prefix = log_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("parabellumd")
        .to_string();
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(prefix)
        .filename_suffix("log")
        .max_log_files(7)
        .build(&dir);
    // Under launchd stderr goes to a file nobody rotates: only mirror logs there on a terminal.
    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let stderr_layer = |enabled: bool| {
        enabled.then(|| {
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(false)
        })
    };
    match appender {
        Ok(appender) => {
            let stderr_layer = stderr_layer(tty);
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let file_layer = tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
            LogGuard {
                _guard: Some(guard),
            }
        }
        Err(e) => {
            // No log file: stderr is the only place left.
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer(true))
                .try_init();
            tracing::warn!(error = %e, dir = %dir.display(), "file logging unavailable");
            LogGuard { _guard: None }
        }
    }
}

/// Result of loading `config.toml`.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    /// Set when the file was invalid and a fallback (`.bak`, then defaults) was used.
    pub fallback_error: Option<String>,
}

/// `config.toml.bak` next to the config file.
pub fn backup_path(config_file: &Path) -> PathBuf {
    let mut s = config_file.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

/// Load the configuration: write defaults if absent; on a parse/validation error fall back to the last good
/// copy (`.bak`), then to defaults, and report the error. A good file is copied to `.bak`.
pub fn load_config(paths: &Paths) -> LoadedConfig {
    let file = paths.config_file();
    let bak = backup_path(&file);
    match std::fs::read_to_string(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let config = Config::default();
            if let Err(e) = write_config_file(&file, &config) {
                tracing::warn!(error = %e, "cannot write default config");
            }
            LoadedConfig {
                config,
                fallback_error: None,
            }
        }
        Err(e) => fallback(
            &bak,
            format!("lecture de {} impossible : {e}", file.display()),
        ),
        Ok(text) => match Config::from_toml(&text) {
            Ok(config) => {
                let same = std::fs::read_to_string(&bak)
                    .map(|b| b == text)
                    .unwrap_or(false);
                if !same {
                    if let Err(e) = write_private(&bak, text.as_bytes()) {
                        tracing::warn!(error = %e, "cannot write config backup");
                    }
                }
                LoadedConfig {
                    config,
                    fallback_error: None,
                }
            }
            Err(e) => fallback(&bak, format!("{} invalide : {e}", file.display())),
        },
    }
}

fn fallback(bak: &Path, error: String) -> LoadedConfig {
    tracing::error!(%error, "invalid configuration, falling back");
    if let Ok(text) = std::fs::read_to_string(bak) {
        if let Ok(config) = Config::from_toml(&text) {
            return LoadedConfig {
                config,
                fallback_error: Some(format!("{error} — dernière configuration valide utilisée")),
            };
        }
    }
    LoadedConfig {
        config: Config::default(),
        fallback_error: Some(format!("{error} — valeurs par défaut utilisées")),
    }
}

/// Validate and save atomically (0600: the file may hold API tokens), then refresh `.bak`.
pub fn save_config(paths: &Paths, config: &Config) -> Result<(), pb_core::config::ConfigError> {
    config.validate()?;
    let file = paths.config_file();
    write_config_file(&file, config)?;
    let _ = write_private(&backup_path(&file), config.to_toml()?.as_bytes());
    Ok(())
}

fn write_config_file(file: &Path, config: &Config) -> Result<(), pb_core::config::ConfigError> {
    let text = config.to_toml()?;
    // Unique temporary name: two writers never share (and truncate) the same file.
    let tmp = file.with_extension(format!("toml.tmp-{}", uuid::Uuid::new_v4().simple()));
    write_private(&tmp, text.as_bytes())?;
    if let Err(e) = std::fs::rename(&tmp, file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

// ---------------------------------------------------------------------------------------------
// Crash bookkeeping: small files in `state/`, readable even when the database is the problem
// ---------------------------------------------------------------------------------------------

/// `<unix ts> <message>`: why the previous run stopped by itself.
const CRASH_NOTE: &str = "crash-note";
/// Line 1: starts in a row that did not end well; line 2: version they concern.
const CRASH_STREAK: &str = "crash-streak";
/// Present while the daemon runs in safe mode (one line: the version). The installer reads it.
const SAFE_MODE: &str = "safe-mode";
/// Left by the installer after it put the previous version back. Line 1: version that failed.
const ROLLED_BACK: &str = "update-rolled-back";

/// Failed starts in a row before safe mode.
pub const SAFE_MODE_AFTER: u32 = 5;
/// Longest incident message kept.
pub const CRASH_NOTE_CHARS: usize = 300;
const STREAK_MAX: u32 = 1000;

/// Up to `max` bytes of a regular file; never follows a link, never blocks on a FIFO.
fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut v = Vec::new();
    f.take(max).read_to_end(&mut v)?;
    Ok(v)
}

/// Atomic 0600 write in `state/` (a full disk leaves the old content).
fn write_state(paths: &Paths, name: &str, text: &str) -> std::io::Result<()> {
    let tmp = paths.state_dir().join(format!("{name}.tmp"));
    let r = write_private(&tmp, text.as_bytes())
        .and_then(|()| std::fs::rename(&tmp, paths.state_dir().join(name)));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Remove a file of `state/`; already absent is fine.
fn remove_state(paths: &Paths, name: &str) {
    match std::fs::remove_file(paths.state_dir().join(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            tracing::error!(file = name, error = %e, "cannot remove a state file");
        }
        _ => {}
    }
}

/// Record why the daemon is about to stop by itself; the next start raises an alert.
pub fn write_crash_note(paths: &Paths, message: &str) -> std::io::Result<()> {
    let message: String = message.chars().take(CRASH_NOTE_CHARS).collect();
    write_state(
        paths,
        CRASH_NOTE,
        &format!("{} {message}\n", pb_core::now_ts()),
    )
}

pub(crate) fn read_crash_note(paths: &Paths) -> Option<String> {
    let v = read_bounded(&paths.state_dir().join(CRASH_NOTE), 4096).ok()?;
    Some(String::from_utf8_lossy(&v).trim().to_string())
}

pub(crate) fn clear_crash_note(paths: &Paths) {
    remove_state(paths, CRASH_NOTE)
}

/// Failed starts in a row of this version (0: none, unreadable, or another version).
pub fn crash_streak(paths: &Paths) -> u32 {
    let parse = |v: Vec<u8>| -> Option<u32> {
        let text = String::from_utf8(v).ok()?;
        let mut lines = text.lines();
        let n: u32 = lines.next()?.trim().parse().ok()?;
        (lines.next()?.trim() == pb_core::VERSION).then_some(n.min(STREAK_MAX))
    };
    read_bounded(&paths.state_dir().join(CRASH_STREAK), 256)
        .ok()
        .and_then(parse)
        .unwrap_or(0)
}

/// False when it could not be written (full disk).
pub fn set_crash_streak(paths: &Paths, n: u32) -> bool {
    let text = format!("{}\n{}\n", n.min(STREAK_MAX), pb_core::VERSION);
    match write_state(paths, CRASH_STREAK, &text) {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "cannot record the crash streak");
            false
        }
    }
}

/// Count this start as failed until proven otherwise. Returns the failed starts before it, and whether
/// this one could be recorded.
pub fn begin_start(paths: &Paths) -> (u32, bool) {
    let previous = crash_streak(paths);
    (previous, set_crash_streak(paths, previous + 1))
}

/// Take back the count of [`begin_start`] for this start (nothing to do once the streak is cleared).
pub fn uncount_start(paths: &Paths) {
    match crash_streak(paths) {
        0 => {}
        1 => clear_crash_streak(paths),
        n => {
            set_crash_streak(paths, n - 1);
        }
    }
}

/// Stopped on request, or running well for long enough.
pub fn clear_crash_streak(paths: &Paths) {
    remove_state(paths, CRASH_STREAK)
}

/// Wait before starting when safe mode itself keeps failing.
pub fn retry_delay(previous: u32) -> std::time::Duration {
    let extra = u64::from(previous.saturating_sub(SAFE_MODE_AFTER));
    std::time::Duration::from_secs((30 * extra).min(300))
}

/// Tell the installer (and nobody else) whether this run is in safe mode. Before the socket opens.
pub(crate) fn mark_safe_mode(paths: &Paths, safe: bool) {
    if !safe {
        return remove_state(paths, SAFE_MODE);
    }
    if let Err(e) = write_state(paths, SAFE_MODE, &format!("{}\n", pb_core::VERSION)) {
        tracing::error!(error = %e, "cannot write the safe-mode marker");
    }
}

/// The installer put the previous version back: `Some(version that failed)`, itself `None` when the note
/// cannot be trusted (link, too long, unexpected characters).
pub(crate) fn rolled_back_update(paths: &Paths) -> Option<Option<String>> {
    const MAX: u64 = 4096;
    let path = paths.state_dir().join(ROLLED_BACK);
    std::fs::symlink_metadata(&path).ok()?;
    let version = read_bounded(&path, MAX + 1)
        .ok()
        .filter(|v| v.len() as u64 <= MAX)
        .and_then(|v| String::from_utf8(v).ok())
        .and_then(|t| t.lines().next().map(str::to_string))
        .filter(|v| {
            (1..=64).contains(&v.len())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        });
    Some(version)
}

pub(crate) fn clear_rolled_back_update(paths: &Paths) {
    remove_state(paths, ROLLED_BACK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> (tempfile::TempDir, Paths) {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        prepare_dirs(&paths, false).unwrap();
        (d, paths)
    }

    #[test]
    fn crash_streak_counts_and_resets() {
        let (_d, paths) = state();
        let file = paths.state_dir().join(CRASH_STREAK);
        for n in 0..7 {
            assert_eq!(begin_start(&paths), (n, true));
        }
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text, format!("7\n{}\n", pb_core::VERSION));
        uncount_start(&paths);
        assert_eq!(crash_streak(&paths), 6);
        clear_crash_streak(&paths);
        assert!(!file.exists());
        uncount_start(&paths);
        assert!(!file.exists());
        clear_crash_streak(&paths);
        assert_eq!(begin_start(&paths), (0, true));
        // Another version starts from scratch.
        std::fs::write(&file, "9\n0.0.0-other\n").unwrap();
        assert_eq!(begin_start(&paths), (0, true));
        assert_eq!(crash_streak(&paths), 1);
        // Damaged files count as zero, huge numbers are bounded.
        let v = pb_core::VERSION;
        for bad in ["", "x", "5", "-3\n", "99999999999\n", &format!("5 {v}\n")] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(crash_streak(&paths), 0, "{bad:?}");
        }
        std::fs::write(&file, [0xff, 0xfe, b'\n']).unwrap();
        assert_eq!(crash_streak(&paths), 0);
        std::fs::write(&file, format!("{}\n{v}\n", u32::MAX)).unwrap();
        assert_eq!(crash_streak(&paths), STREAK_MAX);
        // Not writable (a folder in the way): no panic.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(begin_start(&paths), (0, false));
        clear_crash_streak(&paths);
    }

    #[test]
    fn retry_delay_grows_then_stops() {
        let secs = |n| retry_delay(n).as_secs();
        assert_eq!([secs(0), secs(4), secs(5)], [0, 0, 0]);
        assert_eq!([secs(6), secs(7), secs(14)], [30, 60, 270]);
        assert_eq!([secs(15), secs(16), secs(u32::MAX)], [300, 300, 300]);
    }

    #[test]
    fn crash_note_is_bounded() {
        let (_d, paths) = state();
        assert_eq!(read_crash_note(&paths), None);
        write_crash_note(&paths, &"é".repeat(5000)).unwrap();
        let note = read_crash_note(&paths).unwrap();
        let (ts, message) = note.split_once(' ').unwrap();
        assert!(ts.parse::<i64>().unwrap() > 0);
        assert_eq!(message.chars().count(), CRASH_NOTE_CHARS);
        clear_crash_note(&paths);
        assert_eq!(read_crash_note(&paths), None);
    }

    #[test]
    fn hostile_rollback_notes_give_no_version() {
        let (d, paths) = state();
        let file = paths.state_dir().join(ROLLED_BACK);
        assert_eq!(rolled_back_update(&paths), None);
        std::fs::write(&file, "1.2.3-beta+4\n1766361600\n").unwrap();
        assert_eq!(
            rolled_back_update(&paths),
            Some(Some("1.2.3-beta+4".into()))
        );
        let long = "1".repeat(65);
        let huge = format!("1.2.3\n{}", "x".repeat(5000));
        for bad in [
            "",
            "\n1766361600\n",
            "1.2.3 <b>\n",
            "../../etc\n",
            "1.2.3\u{202e}\n",
            &long,
            &huge,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(rolled_back_update(&paths), Some(None), "{bad:?}");
        }
        // A link is neither followed nor its target removed.
        let target = d.path().join("target");
        std::fs::write(&target, "6.6.6\n").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        assert_eq!(rolled_back_update(&paths), Some(None));
        clear_rolled_back_update(&paths);
        assert_eq!(rolled_back_update(&paths), None);
        assert!(target.exists());
    }

    #[test]
    fn dirs_and_permissions() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path().join("pb"));
        std::fs::create_dir_all(paths.tmp_dir().join("sub/deeper")).unwrap();
        std::fs::write(paths.tmp_dir().join("sub/deeper/f"), b"x").unwrap();
        std::fs::write(paths.tmp_dir().join("g"), b"x").unwrap();
        prepare_dirs(&paths, false).unwrap();
        // Not wiped before the instance lock is held.
        assert!(paths.tmp_dir().join("g").exists());
        wipe_tmp(&paths).unwrap();
        for dir in paths.all_dirs() {
            assert!(dir.is_dir(), "{}", dir.display());
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&paths.quarantine_dir()), 0o700);
        assert_eq!(mode(&paths.state_dir()), 0o700);
        assert_eq!(mode(&paths.tmp_dir()), 0o700);
        assert_eq!(mode(&paths.db_dir()), 0o755);
        assert_eq!(std::fs::read_dir(paths.tmp_dir()).unwrap().count(), 0);
    }

    #[test]
    fn lock_is_exclusive() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        prepare_dirs(&paths, false).unwrap();
        let l = acquire_lock(&paths).unwrap();
        assert!(acquire_lock(&paths).is_err());
        // Not started by launchd: never takes over.
        assert!(acquire_lock_or_take_over(&paths, false, std::time::Duration::ZERO).is_err());
        // Holder is this test process (not a `parabellumd`): left alone.
        assert!(acquire_lock_or_take_over(&paths, true, std::time::Duration::ZERO).is_err());
        drop(l);
        assert!(acquire_lock(&paths).is_ok());
    }

    #[test]
    fn config_defaults_backup_and_fallback() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        prepare_dirs(&paths, false).unwrap();
        // Absent: defaults written.
        let l = load_config(&paths);
        assert!(l.fallback_error.is_none());
        assert_eq!(l.config, Config::default());
        assert!(paths.config_file().exists());
        assert_eq!(
            std::fs::metadata(paths.config_file())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Good file: backed up.
        let mut c = Config::default();
        c.dns.enabled = true;
        save_config(&paths, &c).unwrap();
        let l = load_config(&paths);
        assert!(l.config.dns.enabled && l.fallback_error.is_none());
        assert!(backup_path(&paths.config_file()).exists());
        // Broken file: last good copy.
        std::fs::write(paths.config_file(), "[[[ nope").unwrap();
        let l = load_config(&paths);
        assert!(l.config.dns.enabled);
        assert!(l
            .fallback_error
            .as_deref()
            .unwrap()
            .contains("dernière configuration valide"));
        // Broken backup too: defaults.
        std::fs::write(
            backup_path(&paths.config_file()),
            "[ml]\nsuspicious_threshold = 9.0\n",
        )
        .unwrap();
        let l = load_config(&paths);
        assert_eq!(l.config, Config::default());
        assert!(l.fallback_error.unwrap().contains("défaut"));
    }
}
