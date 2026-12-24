//! System access behind a trait, so the orchestration is testable on Linux with scripted outputs.
//!
//! [`RealSystem`] runs tools with absolute paths, a cleared environment and timeouts; [`System::is_macos`]
//! tells the service whether macOS-only tools (pfctl, scutil, route, arp, ipconfig) may be used at all.

use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr};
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
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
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

/// Account the VPN-key `sshd`, or the proxy of the guest keys, runs as.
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
    // The defaults below (VPN key) refuse: the test doubles of other features don't need them.
    /// Same with extra environment variables (secrets go there, never in `args`).
    async fn run_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        let _ = (program, args, env, timeout);
        Err("non disponible".into())
    }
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
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let _ = (program, args, log, account);
        Err("non disponible".into())
    }
    /// Same as [`System::spawn_as`], with `socket` as standard input.
    async fn spawn_on_socket(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        account: &SshAccount,
        socket: std::net::TcpListener,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let _ = (program, args, log, account, socket);
        Err("non disponible".into())
    }
    /// Account `nobody` (the current user when the daemon is not root).
    fn nobody_account(&self) -> Result<SshAccount, String> {
        Err("non disponible".into())
    }
    /// Can 127.0.0.1:`port` be opened, TCP and UDP?
    fn port_is_free(&self, port: u16) -> bool {
        let _ = port;
        true
    }
    /// Real executable of a process, `None` when unknown.
    fn process_path(&self, pid: i32) -> Option<PathBuf> {
        let _ = pid;
        None
    }
    /// Unprivileged account of the VPN-key `sshd`.
    fn ssh_account(&self) -> Result<SshAccount, String> {
        Err("non disponible".into())
    }
    /// Unprivileged account of the proxy of the guest keys. As root it shares neither uid nor group with the one of
    /// `sshd`, whose files (host key) it must not read.
    fn guest_account(&self) -> Result<SshAccount, String> {
        Err("non disponible".into())
    }
    /// Bytes an ordinary account may still write on the volume of `dir` (`None`: unknown).
    fn free_space(&self, dir: &Path) -> Option<u64> {
        let _ = dir;
        None
    }
    /// IPv4 networks (first address, prefix length) this Mac has an address in. Default: all of them, refused.
    fn local_networks(&self) -> Vec<(Ipv4Addr, u8)> {
        vec![(Ipv4Addr::UNSPECIFIED, 0)]
    }
    /// uid of the process listening on exactly 127.0.0.1:`port` (`None`: nobody, or several users).
    async fn tcp_listener_uid(&self, port: u16) -> Option<u32> {
        let _ = port;
        None
    }
    /// Processes listening on exactly 127.0.0.1:`port`, 0 for one that cannot be identified (`None`: unknown).
    async fn tcp_listener_pids(&self, port: u16) -> Option<Vec<u32>> {
        let _ = port;
        None
    }
    /// Remote address of the connection accepted on `accept_port` by the very process that listens on
    /// 127.0.0.1:`port` (`None`: unknown or ambiguous).
    async fn tcp_listener_peer(&self, port: u16, accept_port: u16) -> Option<IpAddr> {
        let _ = (port, accept_port);
        None
    }
    /// Remote ports of the connections established with local port `port`, whatever the remote address (`None`:
    /// unknown).
    async fn tcp_peer_ports(&self, port: u16) -> Option<Vec<u16>> {
        let _ = port;
        None
    }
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
        spawn_process(program, args, log, None, std::process::Stdio::null())
    }

    async fn spawn_as(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        account: &SshAccount,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let ids = account_ids(account)?;
        spawn_process(program, args, log, ids, std::process::Stdio::null())
    }

    async fn spawn_on_socket(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        account: &SshAccount,
        socket: std::net::TcpListener,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let stdin = std::process::Stdio::from(std::os::fd::OwnedFd::from(socket));
        spawn_process(program, args, log, account_ids(account)?, stdin)
    }

    fn nobody_account(&self) -> Result<SshAccount, String> {
        unprivileged_account(c"nobody")
    }

    fn port_is_free(&self, port: u16) -> bool {
        let addr = ("127.0.0.1", port);
        std::net::TcpListener::bind(addr).is_ok() && std::net::UdpSocket::bind(addr).is_ok()
    }

    fn process_path(&self, pid: i32) -> Option<PathBuf> {
        pid_executable(pid)
    }

    fn ssh_account(&self) -> Result<SshAccount, String> {
        let name = if cfg!(target_os = "macos") {
            c"_sshd"
        } else {
            c"sshd"
        };
        unprivileged_account(name)
    }

    fn guest_account(&self) -> Result<SshAccount, String> {
        let ssh = self.ssh_account()?;
        if !ssh.dedicated {
            return Ok(ssh);
        }
        // On Linux (development, tests) `nobody` often shares its group with `sshd`.
        let name = if cfg!(target_os = "macos") {
            c"nobody"
        } else {
            c"daemon"
        };
        let guest = dedicated_account(name)?;
        if guest.uid == ssh.uid || guest.gid == ssh.gid {
            return Err(format!(
                "le compte système {} partage les droits de {} : refusé",
                guest.name, ssh.name
            ));
        }
        Ok(guest)
    }

    fn free_space(&self, dir: &Path) -> Option<u64> {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        // SAFETY: `statvfs` is a plain C struct for which all-zero is a valid value.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: NUL-terminated path and a live struct.
        if unsafe { libc::statvfs(dir.as_ptr(), &mut st) } != 0 {
            return None;
        }
        // The types differ between macOS and Linux.
        #[allow(clippy::unnecessary_cast)]
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }

    fn local_networks(&self) -> Vec<(Ipv4Addr, u8)> {
        interface_networks()
    }

    async fn tcp_listener_uid(&self, port: u16) -> Option<u32> {
        if cfg!(target_os = "macos") {
            let sel = format!("-iTCP@127.0.0.1:{port}");
            let args = ["-nP", sel.as_str(), "-sTCP:LISTEN", "-Fu"];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            single(lsof_uids(&out.stdout))
        } else {
            let table = tokio::fs::read_to_string("/proc/net/tcp").await.ok()?;
            single(proc_listeners(&table, port).map(|s| s.uid))
        }
    }

    async fn tcp_listener_pids(&self, port: u16) -> Option<Vec<u32>> {
        if cfg!(target_os = "macos") {
            let sel = format!("-iTCP@127.0.0.1:{port}");
            let args = ["-w", "-nP", sel.as_str(), "-sTCP:LISTEN", "-Fp"];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            let pids: Vec<u32> = lsof_field(&out.stdout, 'p').collect();
            (!pids.is_empty() || lsof_found_nothing(&out)).then_some(pids)
        } else {
            let table = tokio::fs::read_to_string("/proc/net/tcp").await.ok()?;
            let holder = |inode| proc_socket_holder(inode).map_or(0, |(pid, _)| pid);
            Some(
                proc_listeners(&table, port)
                    .map(|s| holder(s.inode))
                    .collect(),
            )
        }
    }

    async fn tcp_listener_peer(&self, port: u16, accept_port: u16) -> Option<IpAddr> {
        if cfg!(target_os = "macos") {
            let sel = format!("-iTCP@127.0.0.1:{port}");
            let args = ["-nP", sel.as_str(), "-sTCP:LISTEN", "-Fp"];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            let pid = single(lsof_field::<u32>(&out.stdout, 'p'))?.to_string();
            let sel = format!("-iTCP:{accept_port}");
            let args = [
                "-nP",
                "-a",
                "-p",
                pid.as_str(),
                sel.as_str(),
                "-sTCP:ESTABLISHED",
                "-Fn",
            ];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            single(parse_lsof_peers(&out.stdout, accept_port))
        } else {
            proc_listener_peer(port, accept_port)
        }
    }

    async fn tcp_peer_ports(&self, port: u16) -> Option<Vec<u16>> {
        if cfg!(target_os = "macos") {
            let sel = format!("-iTCP:{port}");
            let args = ["-w", "-nP", sel.as_str(), "-sTCP:ESTABLISHED", "-Fn"];
            let out = self.run(LSOF, &args, CMD_TIMEOUT).await.ok()?;
            let known = out.success() || lsof_found_nothing(&out);
            known.then(|| lsof_peer_ports(&out.stdout, port).collect())
        } else {
            let v4 = tokio::fs::read_to_string("/proc/net/tcp").await.ok()?;
            let v6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
            let all = parse_proc_net_tcp(&v4).chain(parse_proc_net_tcp(&v6));
            let peers = all.filter(|s| s.established && s.local.1 == port);
            Some(peers.map(|s| s.remote_port).collect())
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

/// System account `name`; the current user when the daemon is not root.
fn unprivileged_account(name: &std::ffi::CStr) -> Result<SshAccount, String> {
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
    dedicated_account(name)
}

/// uid and gid to switch to, `None` when the current user is kept.
fn account_ids(account: &SshAccount) -> Result<Option<(u32, u32)>, String> {
    if account.dedicated && (account.uid == 0 || account.gid == 0) {
        return Err("compte sans privilèges attendu".into());
    }
    Ok(account.dedicated.then_some((account.uid, account.gid)))
}

/// Start a long-running process; `ids`: uid and gid to switch to (needs root).
fn spawn_process(
    program: &Path,
    args: &[String],
    log: &Path,
    ids: Option<(u32, u32)>,
    stdin: std::process::Stdio,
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
        .stdin(stdin)
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(err_file))
        .kill_on_drop(true);
    if let Some((uid, gid)) = ids {
        cmd.current_dir("/");
        pb_identity::run_as(cmd.as_std_mut(), uid, gid);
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

/// A system account made for unprivileged programs (needs root to switch to it).
fn dedicated_account(name: &std::ffi::CStr) -> Result<SshAccount, String> {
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

/// IPv4 networks of the network interfaces. Of a (nearly) universal mask, only the address itself is kept.
fn interface_networks() -> Vec<(Ipv4Addr, u8)> {
    /// IPv4 address behind a `sockaddr`, whatever its family says (macOS leaves it out of masks).
    ///
    /// # Safety
    /// `sa` is null or points to at least a `sockaddr_in`.
    unsafe fn ipv4(sa: *const libc::sockaddr) -> Option<u32> {
        if sa.is_null() {
            return None;
        }
        let sin = std::ptr::read_unaligned(sa.cast::<libc::sockaddr_in>());
        Some(u32::from_be(sin.sin_addr.s_addr))
    }
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs(3) fills `list`, freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut next = list;
    while !next.is_null() {
        // SAFETY: a live entry of the list. The address is only read as IPv4 when its family says so, and the
        // mask of an IPv4 address is stored in a `sockaddr_in`.
        let entry = unsafe {
            let e = &*next;
            next = e.ifa_next;
            if e.ifa_addr.is_null() || i32::from((*e.ifa_addr).sa_family) != libc::AF_INET {
                continue;
            }
            ipv4(e.ifa_addr).map(|a| (a, ipv4(e.ifa_netmask).unwrap_or(u32::MAX)))
        };
        if let Some((address, mask)) = entry {
            let bits = mask.leading_ones();
            let bits = if bits < 8 { 32 } else { bits };
            let network = address & (u32::MAX << (32 - bits));
            let item = (Ipv4Addr::from(network), bits as u8);
            if !out.contains(&item) {
                out.push(item);
            }
        }
    }
    // SAFETY: allocated by getifaddrs, freed once.
    unsafe { libc::freeifaddrs(list) };
    out.sort_unstable();
    out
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

/// The value every item agrees on; `None` when there is none or when they differ.
fn single<T: PartialEq>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let first = items.next()?;
    items.all(|i| i == first).then_some(first)
}

/// Exit code 1 without a message: no such socket.
fn lsof_found_nothing(out: &CmdOutput) -> bool {
    out.status == Some(1) && out.stdout.trim().is_empty() && out.stderr.trim().is_empty()
}

/// Numeric fields of `lsof -F` (one per line, prefixed with their letter).
fn lsof_field<T: std::str::FromStr>(out: &str, field: char) -> impl Iterator<Item = T> + '_ {
    out.lines()
        .filter_map(move |l| l.strip_prefix(field)?.trim().parse().ok())
}

/// uids of `lsof -Fu`. `nobody` (-2) may be printed as a signed number.
fn lsof_uids(out: &str) -> impl Iterator<Item = u32> + '_ {
    lsof_field::<i64>(out, 'u')
        .filter_map(|u| u32::try_from(u).or(i32::try_from(u).map(|u| u as u32)).ok())
}

/// Remote addresses of the `n<local>-><remote>` lines whose local port is `local_port`.
fn parse_lsof_peers(out: &str, local_port: u16) -> impl Iterator<Item = IpAddr> + '_ {
    out.lines().filter_map(move |l| {
        let (local, remote) = l.strip_prefix('n')?.split_once("->")?;
        let port: u16 = local.rsplit_once(':')?.1.parse().ok()?;
        let remote: std::net::SocketAddr = remote.trim().parse().ok()?;
        (port == local_port).then(|| remote.ip().to_canonical())
    })
}

/// Remote ports of the same lines.
fn lsof_peer_ports(out: &str, local_port: u16) -> impl Iterator<Item = u16> + '_ {
    let port = |end: &str| end.trim().rsplit_once(':')?.1.parse::<u16>().ok();
    out.lines().filter_map(move |l| {
        let (local, remote) = l.strip_prefix('n')?.split_once("->")?;
        (port(local)? == local_port).then(|| port(remote))?
    })
}

/// One row of `/proc/net/tcp` or `/proc/net/tcp6`.
struct ProcSocket {
    local: (IpAddr, u16),
    remote: IpAddr,
    remote_port: u16,
    listening: bool,
    established: bool,
    uid: u32,
    inode: u64,
}

fn parse_proc_net_tcp(table: &str) -> impl Iterator<Item = ProcSocket> + '_ {
    // Addresses are printed as 32-bit words in host byte order.
    fn address(text: &str) -> Option<(IpAddr, u16)> {
        let (ip, port) = text.split_once(':')?;
        let mut bytes = Vec::new();
        for i in (0..ip.len()).step_by(8) {
            let word = u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?;
            bytes.extend(word.to_ne_bytes());
        }
        let ip = match bytes.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
            16 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?).to_canonical(),
            _ => return None,
        };
        Some((ip, u16::from_str_radix(port, 16).ok()?))
    }
    table.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (remote, remote_port) = address(f.get(2)?)?;
        Some(ProcSocket {
            local: address(f.get(1)?)?,
            remote,
            remote_port,
            listening: *f.get(3)? == "0A",
            established: *f.get(3)? == "01",
            uid: f.get(7)?.parse().ok()?,
            inode: f.get(9)?.parse().ok()?,
        })
    })
}

/// Sockets listening on exactly 127.0.0.1:`port`.
fn proc_listeners(table: &str, port: u16) -> impl Iterator<Item = ProcSocket> + '_ {
    let local = (IpAddr::from([127, 0, 0, 1]), port);
    parse_proc_net_tcp(table).filter(move |s| s.listening && s.local == local)
}

/// Linux: process holding the socket `inode` (among those whose descriptors we may read), and all its sockets.
fn proc_socket_holder(inode: u64) -> Option<(u32, Vec<u64>)> {
    let sockets_of = |fds: PathBuf| -> Vec<u64> {
        let Ok(entries) = std::fs::read_dir(fds) else {
            return vec![];
        };
        entries
            .flatten()
            .filter_map(|e| {
                let link = std::fs::read_link(e.path()).ok()?;
                let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
                inode.parse().ok()
            })
            .collect()
    };
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
        .map(|(pid, path)| (pid, sockets_of(path.join("fd"))))
        .find(|(_, s)| s.contains(&inode))
}

/// Linux: find the process holding the listening socket, then its connection accepted on `accept_port`.
fn proc_listener_peer(port: u16, accept_port: u16) -> Option<IpAddr> {
    let v4 = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let v6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    let listener = single(proc_listeners(&v4, port).map(|s| s.inode))?;
    let (_, holder) = proc_socket_holder(listener)?;
    let peers = parse_proc_net_tcp(&v4)
        .chain(parse_proc_net_tcp(&v6))
        .filter(|s| s.established && s.local.1 == accept_port && holder.contains(&s.inode))
        .map(|s| s.remote);
    single(peers)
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
    fn listener_parsers() {
        let addr = |ip: [u8; 4], p: u16| format!("{:08X}:{p:04X}", u32::from_ne_bytes(ip));
        let lo = addr([127, 0, 0, 1], 17080);
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {lo} 00000000:0000 0A 00000000:00000000 00:00000000 00000000   103        0 11 1\n\
             1: {lo} {} 01 00000000:00000000 00:00000000 00000000   500        0 12 1\n\
             2: 00000000:42B9 00000000:0000 0A 00000000:00000000 00:00000000 00000000   500        0 13 1\n",
            addr([192, 0, 2, 9], 5555),
        );
        let uid = |port| single(proc_listeners(&table, port).map(|s| s.uid));
        assert_eq!(uid(17080), Some(103));
        assert_eq!(uid(17081), None);
        let connection = parse_proc_net_tcp(&table).nth(1).unwrap();
        assert!(connection.established);
        assert_eq!(connection.remote, IpAddr::from([192, 0, 2, 9]));
        assert_eq!(connection.inode, 12);

        let uids = |out| single(lsof_uids(out));
        assert_eq!(uids("p12\nu-2\np13\nu4294967294\n"), Some(u32::MAX - 1));
        assert_eq!(uids("p12\nu75\nf5\np13\nu75\n"), Some(75));
        assert_eq!(uids("p12\nu75\np13\nu501\n"), None);
        assert_eq!(uids(""), None);

        let peer = |out| single(parse_lsof_peers(out, 8822));
        let one = "p12\nf4\nn192.168.1.2:8822->192.0.2.9:5555\n";
        assert_eq!(peer(one), Some(IpAddr::from([192, 0, 2, 9])));
        assert_eq!(
            peer("p12\nf4\nn[2001:db8::2]:8822->[2001:db8::1]:55\n"),
            "2001:db8::1".parse().ok()
        );
        let ports: Vec<u16> = lsof_peer_ports(
            &format!("{one}n[fe80:4::2]:8822->[fe80:4::1]:77\nn192.168.1.2:999->192.0.2.9:8822\n"),
            8822,
        )
        .collect();
        assert_eq!(ports, [5555, 77]);
        // Outgoing connection to somebody else's port 8822.
        assert_eq!(peer("p12\nf4\nn192.168.1.2:999->192.0.2.9:8822\n"), None);
        assert_eq!(
            peer(&format!("{one}f5\nn192.168.1.2:8822->192.0.2.10:5\n")),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn socket_is_the_standard_input_of_an_unprivileged_process() {
        let sys = RealSystem::new();
        let account = sys.nobody_account().unwrap();
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("log");
        let args = ["-c".into(), "readlink /proc/self/fd/0; id -u".into()];
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sh = Path::new("/bin/sh");
        let p = sys
            .spawn_on_socket(sh, &args, &log, &account, socket)
            .await
            .unwrap();
        while p.exited().await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let out = std::fs::read_to_string(&log).unwrap();
        assert!(out.starts_with("socket:["), "{out}");
        assert_eq!(out.lines().nth(1), Some(account.uid.to_string().as_str()));
        assert_ne!(account.uid, 0);
    }

    #[test]
    fn guest_account_shares_nothing_with_sshd() {
        let sys = RealSystem::new();
        if let (Ok(g), Ok(s)) = (sys.guest_account(), sys.ssh_account()) {
            assert_eq!(g.dedicated, s.dedicated);
            assert!(!g.dedicated || (g.uid != 0 && g.gid != 0 && g.uid != s.uid && g.gid != s.gid));
        }
    }

    #[tokio::test]
    async fn local_facts() {
        let sys = RealSystem::new();
        assert!(sys
            .local_networks()
            .contains(&(Ipv4Addr::new(127, 0, 0, 0), 8)));
        assert!(sys.free_space(Path::new("/")).is_some());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let pids = || async { sys.tcp_listener_pids(port).await };
        assert_eq!(pids().await, Some(vec![std::process::id()]));
        drop(l);
        assert_eq!(pids().await, Some(vec![]));
        assert_eq!(sys.free_space(Path::new("/nonexistent/x")), None);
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
