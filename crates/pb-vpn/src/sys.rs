//! System access behind a trait, so the orchestration is testable on Linux with scripted outputs.
//!
//! [`RealSystem`] runs tools with absolute paths, a cleared environment and timeouts; [`System::is_macos`]
//! tells the service whether macOS-only tools (pfctl, scutil, route, arp, ipconfig) may be used at all.

use async_trait::async_trait;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Absolute tool paths (macOS).
pub const PFCTL: &str = "/sbin/pfctl";
pub const SCUTIL: &str = "/usr/sbin/scutil";
pub const ROUTE: &str = "/sbin/route";
pub const NETSTAT: &str = "/usr/sbin/netstat";
pub const ARP: &str = "/usr/sbin/arp";
pub const PING: &str = "/sbin/ping";
pub const IPCONFIG: &str = "/usr/sbin/ipconfig";
pub const IFCONFIG: &str = "/sbin/ifconfig";
pub const LAUNCHCTL: &str = "/bin/launchctl";
pub const PS: &str = "/bin/ps";
pub const SSHD: &str = "/usr/sbin/sshd";
pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
pub const LSOF: &str = "/usr/sbin/lsof";
/// `PATH` given to child processes.
pub const TOOL_PATH_ENV: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// Default timeout of the small system tools.
pub const CMD_TIMEOUT: Duration = Duration::from_secs(10);
/// Captured output cap per stream.
const MAX_OUTPUT: usize = 1024 * 1024;

/// Result of a finished command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    /// Exit code (`None` when killed by a signal).
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    /// stdout + stderr (pfctl and scutil print useful lines on stderr).
    pub fn combined(&self) -> String {
        if self.stderr.is_empty() {
            self.stdout.clone()
        } else if self.stdout.is_empty() {
            self.stderr.clone()
        } else {
            format!("{}\n{}", self.stdout, self.stderr)
        }
    }
}

/// A long-running child process (sing-box).
#[async_trait]
pub trait ProcessHandle: Send + Sync {
    /// Process id (None once reaped).
    fn pid(&self) -> Option<u32>;
    /// `Some(description)` once the process has exited.
    async fn exited(&self) -> Option<String>;
    /// SIGTERM, then SIGKILL after `grace`; reaps the child.
    async fn terminate(&self, grace: Duration);
}

/// Account the VPN-key `sshd` runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAccount {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// Dedicated system account (daemon running as root): every `sshd` process it owns is ours to stop.
    /// False when it is simply the current, unprivileged user (tests, development).
    pub dedicated: bool,
}

/// Everything the VPN service needs from the operating system.
#[async_trait]
pub trait System: Send + Sync + 'static {
    /// macOS tools are available (false on Linux: system steps are skipped).
    fn is_macos(&self) -> bool;
    /// Run `program args…` and capture its output.
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String>;
    /// Same with extra environment variables (secrets go there, never in `args`).
    async fn run_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, String>;
    /// Same, in the console user's bootstrap namespace (`launchctl asuser <uid> program args…`).
    async fn run_as_console_user(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String>;
    /// HTTPS GET, body as text (bounded).
    async fn http_get(&self, url: &str, timeout: Duration) -> Result<String, String>;
    /// Resolve a hostname with the system resolver.
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
    /// Start a long-running process, stdout/stderr appended to `log`.
    async fn spawn(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String>;
    /// Same as [`System::spawn`], running as `account` with no supplementary group when it is dedicated.
    async fn spawn_as(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        account: &SshAccount,
    ) -> Result<Box<dyn ProcessHandle>, String>;
    /// Unprivileged account of the VPN-key `sshd`.
    fn ssh_account(&self) -> Result<SshAccount, String>;
    /// uid of the process listening on exactly 127.0.0.1:`port` (`None`: nobody, or several users).
    async fn tcp_listener_uid(&self, port: u16) -> Option<u32>;
    /// Does process `pid` run the executable `exe`? (stale pid files)
    fn process_runs(&self, pid: i32, exe: &Path) -> bool;
    /// Send a signal.
    fn signal(&self, pid: i32, signal: i32);
}

/// Production implementation.
#[derive(Debug, Clone)]
pub struct RealSystem {
    http: reqwest::Client,
}

impl Default for RealSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl RealSystem {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("Parabellum/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .unwrap_or_default();
        Self { http }
    }
}

/// uid of the logged-in GUI user (owner of `/dev/console`), `None` at the login window / off macOS.
pub fn console_uid() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/dev/console").ok()?.uid();
        (uid != 0).then_some(uid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn clip_output(bytes: &[u8]) -> String {
    let b = if bytes.len() > MAX_OUTPUT {
        &bytes[..MAX_OUTPUT]
    } else {
        bytes
    };
    String::from_utf8_lossy(b).into_owned()
}

async fn run_command(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<CmdOutput, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", TOOL_PATH_ENV)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("{program} : lancement impossible : {e}"))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(CmdOutput {
            status: out.status.code(),
            stdout: clip_output(&out.stdout),
            stderr: clip_output(&out.stderr),
        }),
        Ok(Err(e)) => Err(format!("{program} : {e}")),
        Err(_) => Err(format!(
            "{program} : délai dépassé ({} s)",
            timeout.as_secs()
        )),
    }
}

#[async_trait]
impl System for RealSystem {
    fn is_macos(&self) -> bool {
        cfg!(target_os = "macos")
    }

    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        run_command(program, args, &[], timeout).await
    }

    async fn run_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        run_command(program, args, env, timeout).await
    }

    async fn run_as_console_user(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        let uid = console_uid().ok_or("aucun utilisateur connecté")?;
        let uid_s = uid.to_string();
        let mut full: Vec<&str> = vec!["asuser", &uid_s, program];
        full.extend_from_slice(args);
        run_command(LAUNCHCTL, &full, &[], timeout).await
    }

    async fn http_get(&self, url: &str, timeout: Duration) -> Result<String, String> {
        let resp = self
            .http
            .get(url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > 64 * 1024 {
            return Err("réponse trop grande".into());
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let fut = tokio::net::lookup_host((host, 0u16));
        let addrs = tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .map_err(|_| format!("résolution de {host} : délai dépassé"))?
            .map_err(|e| format!("résolution de {host} : {e}"))?;
        let mut ips: Vec<IpAddr> = Vec::new();
        for a in addrs {
            if !ips.contains(&a.ip()) {
                ips.push(a.ip());
            }
        }
        if ips.is_empty() {
            return Err(format!("{host} : aucune adresse"));
        }
        Ok(ips)
    }

    async fn spawn(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        spawn_process(program, args, log, None)
    }

    async fn spawn_as(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        account: &SshAccount,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        if account.dedicated && (account.uid == 0 || account.gid == 0) {
            return Err("compte sans privilèges attendu".into());
        }
        let ids = account.dedicated.then_some((account.uid, account.gid));
        spawn_process(program, args, log, ids)
    }

    fn ssh_account(&self) -> Result<SshAccount, String> {
        // SAFETY: geteuid(2) has no precondition and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            let (name, gid) = account_of(AccountQuery::Uid(euid))
                .map(|(name, _, gid)| (name, gid))
                .ok_or("compte courant introuvable")?;
            return Ok(SshAccount {
                name,
                uid: euid,
                gid,
                dedicated: false,
            });
        }
        let name = if cfg!(target_os = "macos") {
            c"_sshd"
        } else {
            c"sshd"
        };
        let (name, uid, gid) = account_of(AccountQuery::Name(name))
            .ok_or_else(|| format!("compte système {} introuvable", name.to_string_lossy()))?;
        if uid == 0 || gid == 0 {
            return Err(format!(
                "le compte système {name} a des privilèges : refusé"
            ));
        }
        Ok(SshAccount {
            name,
            uid,
            gid,
            dedicated: true,
        })
    }

    async fn tcp_listener_uid(&self, port: u16) -> Option<u32> {
        if cfg!(target_os = "macos") {
            let sel = format!("-iTCP@127.0.0.1:{port}");
            let args = ["-nP", sel.as_str(), "-sTCP:LISTEN", "-Fu"];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            single_uid(parse_lsof_uids(&out.stdout))
        } else {
            let table = tokio::fs::read_to_string("/proc/net/tcp").await.ok()?;
            single_uid(parse_proc_net_tcp(&table, port))
        }
    }

    fn process_runs(&self, pid: i32, exe: &Path) -> bool {
        if pid <= 1 {
            return false;
        }
        pid_executable(pid).map(|p| p == exe).unwrap_or(false)
    }

    fn signal(&self, pid: i32, signal: i32) {
        if pid > 1 {
            // SAFETY: plain kill(2) on a pid we checked belongs to our binary.
            unsafe {
                libc::kill(pid, signal);
            }
        }
    }
}

/// Start a long-running process; `ids`: uid and gid to switch to (needs root).
fn spawn_process(
    program: &Path,
    args: &[String],
    log: &Path,
    ids: Option<(u32, u32)>,
) -> Result<Box<dyn ProcessHandle>, String> {
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("journal {} : {e}", log.display()))?;
    let err_file = log_file
        .try_clone()
        .map_err(|e| format!("journal {} : {e}", log.display()))?;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", TOOL_PATH_ENV)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(err_file))
        .kill_on_drop(true);
    if let Some((uid, gid)) = ids {
        // std clears the supplementary groups (setgroups(0)) when root sets a uid.
        cmd.uid(uid).gid(gid).current_dir("/");
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("{} : lancement impossible : {e}", program.display()))?;
    Ok(Box::new(RealProcess {
        pid: child.id(),
        child: tokio::sync::Mutex::new(Some(child)),
        exit: std::sync::Mutex::new(None),
    }))
}

enum AccountQuery<'a> {
    Name(&'a std::ffi::CStr),
    Uid(u32),
}

/// `(name, uid, gid)` from the account database.
fn account_of(query: AccountQuery<'_>) -> Option<(String, u32, u32)> {
    // SAFETY: `passwd` is a plain C struct for which all-zero (null pointers) is a valid value.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local, the buffer length is passed, the name is NUL-terminated.
    let rc = unsafe {
        match query {
            AccountQuery::Name(n) => libc::getpwnam_r(
                n.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            ),
            AccountQuery::Uid(u) => {
                libc::getpwuid_r(u, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found)
            }
        }
    };
    if rc != 0 || found.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success `pw_name` points to a NUL-terminated string inside `buf`, still alive.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    Some((name.to_str().ok()?.to_string(), pwd.pw_uid, pwd.pw_gid))
}

/// The only uid of the list; `None` when empty or when several users are involved.
fn single_uid(uids: Vec<u32>) -> Option<u32> {
    let first = *uids.first()?;
    uids.iter().all(|u| *u == first).then_some(first)
}

/// `u<uid>` lines of `lsof -Fu`.
fn parse_lsof_uids(out: &str) -> Vec<u32> {
    out.lines()
        .filter_map(|l| l.strip_prefix('u')?.trim().parse().ok())
        .collect()
}

/// uids of the sockets listening on 127.0.0.1:`port` in `/proc/net/tcp`.
fn parse_proc_net_tcp(table: &str, port: u16) -> Vec<u32> {
    let local = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (*f.get(1)? == local && *f.get(3)? == "0A")
                .then(|| f.get(7)?.parse().ok())
                .flatten()
        })
        .collect()
}

/// Executable path of a pid (macOS `proc_pidpath`, Linux `/proc/<pid>/exe`).
pub fn pid_executable(pid: i32) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 4096];
        // SAFETY: buffer of PROC_PIDPATHINFO_MAXSIZE bytes, length passed.
        let n = unsafe {
            libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32)
        };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
}

struct RealProcess {
    pid: Option<u32>,
    child: tokio::sync::Mutex<Option<tokio::process::Child>>,
    exit: std::sync::Mutex<Option<String>>,
}

#[async_trait]
impl ProcessHandle for RealProcess {
    fn pid(&self) -> Option<u32> {
        if self
            .exit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return None;
        }
        self.pid
    }

    async fn exited(&self) -> Option<String> {
        if let Some(e) = self.exit.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Some(e);
        }
        let mut g = self.child.lock().await;
        let child = g.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                let msg = format!("sing-box s'est arrêté ({status})");
                *self.exit.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                *g = None;
                Some(msg)
            }
            Ok(None) => None,
            Err(e) => Some(format!("sing-box : {e}")),
        }
    }

    async fn terminate(&self, grace: Duration) {
        let mut g = self.child.lock().await;
        let Some(child) = g.as_mut() else {
            return;
        };
        if let Some(pid) = child.id() {
            // SAFETY: our own child, not yet reaped.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        if tokio::time::timeout(grace, child.wait()).await.is_err() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        *self.exit.lock().unwrap_or_else(|e| e.into_inner()) = Some("arrêté".into());
        *g = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_uid_parsers() {
        let addr = |p: u16| format!("{:08X}:{p:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {} 00000000:0000 0A 00000000:00000000 00:00000000 00000000   103        0 1 1\n\
             1: {} 0100007F:9999 01 00000000:00000000 00:00000000 00000000   500        0 2 1\n\
             2: 00000000:42B9 00000000:0000 0A 00000000:00000000 00:00000000 00000000   500        0 3 1\n",
            addr(17080),
            addr(17080)
        );
        assert_eq!(single_uid(parse_proc_net_tcp(&table, 17080)), Some(103));
        assert_eq!(single_uid(parse_proc_net_tcp(&table, 17081)), None);
        assert_eq!(
            single_uid(parse_lsof_uids("p12\nu75\nf5\np13\nu75\n")),
            Some(75)
        );
        assert_eq!(single_uid(parse_lsof_uids("p12\nu75\np13\nu501\n")), None);
        assert_eq!(single_uid(parse_lsof_uids("")), None);
    }

    #[test]
    fn ssh_account_is_never_privileged() {
        if let Ok(a) = RealSystem::new().ssh_account() {
            assert!(a.uid != 0 && !a.name.is_empty());
            // SAFETY: geteuid(2) has no precondition and cannot fail.
            assert_eq!(a.dedicated, unsafe { libc::geteuid() } == 0);
        }
    }
}
