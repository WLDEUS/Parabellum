//! The Tor client: `parabellum tor-proxy`, as `nobody`, in a Seatbelt profile that leaves it its own folders, TCP
//! towards the Internet and the listening socket it is given as standard input.
//!
//! Folders, in [`pb_core::paths::Paths::tor_dir`] (root, 0711, so that nothing in it can be swapped): `state/` and
//! `run/` (status file) belong to `nobody`. What the client writes there is not trusted.

use crate::sys::{ProcessHandle, SshAccount, System};
use crate::vpnkey::sshd::{ensure_dir, write_file};
use async_trait::async_trait;
use serde::Deserialize;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
const PROFILE_FILE: &str = "client.sb";
const STATE_DIR: &str = "state";
const RUN_DIR: &str = "run";
const STATUS_FILE: &str = "status.json";
const MAX_STATUS: u64 = 4096;
/// Status older than this (or this far in the future): the client no longer writes it.
const STATUS_MAX_AGE: i64 = 20;

/// Starts the Tor client. [`SandboxedClient`] is the only one of the product; tests on a real Mac bring their own,
/// which speaks SOCKS without Tor.
#[async_trait]
pub trait ClientLauncher: Send + Sync + 'static {
    /// Executable whose connections go out directly.
    fn executable(&self) -> &Path;
    /// Where it writes its state.
    fn status_file(&self) -> PathBuf;
    /// `socket`: copy of the listening socket on 127.0.0.1:`port`.
    async fn launch(
        &self,
        sys: &dyn System,
        socket: TcpListener,
        port: u16,
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String>;
}

pub struct SandboxedClient {
    engine: PathBuf,
    dir: PathBuf,
}

impl SandboxedClient {
    pub fn new(engine: &Path, dir: &Path) -> Self {
        Self {
            // The path the kernel reports, which sing-box and Seatbelt compare.
            engine: engine
                .canonicalize()
                .unwrap_or_else(|_| engine.to_path_buf()),
            dir: dir.to_path_buf(),
        }
    }

    fn prepare(&self, account: &SshAccount, port: u16) -> Result<(PathBuf, PathBuf), String> {
        ensure_dir(&self.dir).map_err(|e| e.to_string())?;
        let own = |name: &str| {
            let dir = self.dir.join(name);
            own_dir(&dir, account).map_err(|e| format!("{} : {e}", dir.display()))?;
            Ok::<_, String>(dir)
        };
        let (state, run) = (own(STATE_DIR)?, own(RUN_DIR)?);
        // Written by the previous client.
        match std::fs::remove_file(run.join(STATUS_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(error = %e, "old Tor client status not removed")
            }
            _ => {}
        }
        // Seatbelt compares real paths.
        let real = |p: &Path| {
            p.canonicalize()
                .map_err(|e| format!("{} : {e}", p.display()))
        };
        let text = profile(&self.engine, &[&real(&state)?, &real(&run)?], port);
        let file = self.dir.join(PROFILE_FILE);
        // Read by `sandbox-exec`, which already runs as `nobody`.
        write_file(&file, &text, 0o644, None).map_err(|e| e.to_string())?;
        Ok((state, file))
    }
}

/// Create `dir`, or check it is a real directory, and give it to `account` (0700).
fn own_dir(dir: &Path, account: &SshAccount) -> std::io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    if !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(std::io::Error::other("dossier inattendu"));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    if account.dedicated {
        std::os::unix::fs::lchown(dir, Some(account.uid), Some(account.gid))?;
    }
    Ok(())
}

#[async_trait]
impl ClientLauncher for SandboxedClient {
    fn executable(&self) -> &Path {
        &self.engine
    }

    fn status_file(&self) -> PathBuf {
        self.dir.join(RUN_DIR).join(STATUS_FILE)
    }

    async fn launch(
        &self,
        sys: &dyn System,
        socket: TcpListener,
        port: u16,
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let account = sys.nobody_account()?;
        let (state, profile) = self.prepare(&account, port)?;
        let args = [
            "-f".into(),
            profile.to_string_lossy().into_owned(),
            self.engine.to_string_lossy().into_owned(),
            "tor-proxy".into(),
            "--state-dir".into(),
            state.to_string_lossy().into_owned(),
            "--status-file".into(),
            self.status_file().to_string_lossy().into_owned(),
        ];
        sys.spawn_on_socket(Path::new(SANDBOX_EXEC), &args, log, &account, socket)
            .await
    }
}

fn sbpl_string(p: &Path) -> String {
    let mut out = String::from("\"");
    for c in p.to_string_lossy().chars().filter(|c| !c.is_control()) {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Seatbelt profile of the client (the last matching rule wins). No DNS: neither UDP nor the socket of
/// mDNSResponder. No connection to the services of this Mac either.
fn profile(engine: &Path, dirs: &[&Path], port: u16) -> String {
    let exe = sbpl_string(engine);
    let owned: String = dirs
        .iter()
        .map(|d| format!(" (subpath {})", sbpl_string(d)))
        .collect();
    // Arti checks who can write to the parents of its folder.
    let mut parents: Vec<&Path> = dirs
        .iter()
        .chain([&engine])
        .flat_map(|p| p.ancestors().skip(1))
        .collect();
    parents.sort();
    parents.dedup();
    let parents: String = parents
        .iter()
        .map(|p| format!(" (literal {})", sbpl_string(p)))
        .collect();
    format!(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow signal (target self))\n\
         (allow process-info* (target self))\n\
         (allow sysctl-read)\n\
         (allow process-exec (literal {exe}))\n\
         (allow file-read* (literal {exe}))\n\
         (allow file-read-metadata{parents})\n\
         (allow file-read* file-write*{owned})\n\
         (allow file-read* file-write-data (literal \"/dev/null\"))\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\
         (deny network*)\n\
         (allow network-inbound (local tcp \"localhost:{port}\"))\n\
         (allow network-outbound (remote tcp \"*:*\"))\n\
         (deny network-outbound (remote ip \"localhost:*\"))\n\
         (deny appleevent-send)\n"
    )
}

/// What the client says of itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientStatus {
    pub percent: u8,
    pub ready: bool,
    pub blocked: Option<String>,
}

#[derive(Deserialize)]
struct RawStatus {
    v: u32,
    pid: u32,
    updated: i64,
    percent: u8,
    ready: bool,
    #[serde(default)]
    blocked: Option<String>,
}

/// Read the status file, written by an unprivileged program: bounded, never through a link, `None` when it is
/// invalid, too old, or from another process than `pid`.
pub fn read_status(path: &Path, pid: Option<u32>, now: i64) -> Option<ClientStatus> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() || md.len() > MAX_STATUS {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATUS + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_STATUS {
        return None;
    }
    let raw: RawStatus = serde_json::from_slice(&bytes).ok()?;
    let fresh = now.checked_sub(raw.updated)?.checked_abs()? <= STATUS_MAX_AGE;
    if raw.v != 1 || !fresh || pid.is_some_and(|p| p != raw.pid) {
        return None;
    }
    Some(ClientStatus {
        percent: raw.percent.min(100),
        ready: raw.ready,
        blocked: raw
            .blocked
            .map(|b| clean_text(&b, 200))
            .filter(|b| !b.is_empty()),
    })
}

/// One line of at most `max` characters, without control or invisible formatting characters.
pub(super) fn clean_text(text: &str, max: usize) -> String {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    let spaced: String = text
        .chars()
        .map(|c| if invisible(c) { ' ' } else { c })
        .collect();
    let words: Vec<&str> = spaced.split_whitespace().collect();
    words.join(" ").chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_leaves_only_its_own_folders_and_tcp() {
        let state = Path::new("/L/App \"x\"/tor/state");
        let p = profile(Path::new("/L/bin/parabellum"), &[state], 4050);
        assert_eq!(p.matches('(').count(), p.matches(')').count());
        assert!(p.starts_with("(version 1)\n(deny default)\n"));
        assert!(p.contains(r#"(allow file-read* file-write* (subpath "/L/App \"x\"/tor/state"))"#));
        assert_eq!(p.matches("process-exec").count(), 1);
        assert!(!p.contains("process-fork") && !p.contains("(allow file-read*)"));
        assert!(p.contains("(allow network-inbound (local tcp \"localhost:4050\"))"));
        let at = |s: &str| p.find(s).unwrap();
        assert!(at("(deny network*)") < at("(allow network-outbound (remote tcp"));
        assert!(at("(allow network-outbound") < at("(deny network-outbound (remote ip"));
        assert!(!p.contains("udp") && !p.contains("mDNSResponder"));
    }

    #[test]
    fn hostile_or_stale_status_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("status.json");
        let write = |updated: i64, blocked: &str| {
            let text = format!(
                r#"{{"v":1,"pid":7,"updated":{updated},"percent":250,"ready":true,"blocked":{blocked}}}"#
            );
            std::fs::write(&f, text).unwrap();
        };
        write(1000, "null");
        let ok = ClientStatus {
            percent: 100,
            ready: true,
            blocked: None,
        };
        assert_eq!(read_status(&f, Some(7), 1020), Some(ok.clone()));
        assert_eq!(read_status(&f, None, 1000), Some(ok));
        assert_eq!(read_status(&f, Some(7), 1021), None);
        assert_eq!(read_status(&f, Some(7), 900), None);
        assert_eq!(read_status(&f, Some(8), 1000), None);
        write(i64::MIN, "null");
        assert_eq!(read_status(&f, Some(7), 1000), None);

        let long = "a".repeat(1000);
        write(1000, &format!(r#""\u001b[31m l1\n\u202el2 {long}""#));
        let blocked = read_status(&f, None, 1000).unwrap().blocked.unwrap();
        assert!(blocked.starts_with("[31m l1 l2 aaa"), "{blocked}");
        assert_eq!(blocked.chars().count(), 200);

        write(1000, &format!("\"{}\"", "a".repeat(5000)));
        assert_eq!(read_status(&f, None, 1000), None);
        std::fs::write(&f, "[[[").unwrap();
        assert_eq!(read_status(&f, None, 1000), None);

        // A link, a folder, a pipe (which must not block the daemon).
        write(1000, "null");
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert_eq!(read_status(&link, None, 1000), None);
        assert_eq!(read_status(d.path(), None, 1000), None);
        let pipe = std::ffi::CString::new(d.path().join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: NUL-terminated path, plain mode.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        assert_eq!(read_status(&d.path().join("pipe"), None, 1000), None);
    }
}
