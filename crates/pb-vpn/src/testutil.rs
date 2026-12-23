//! Scripted [`System`] for unit tests.

use crate::sys::{CmdOutput, ProcessHandle, SshAccount, System, SSH_KEYGEN};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Response = (String, Vec<String>, Result<CmdOutput, String>);

#[derive(Default)]
pub struct FakeSystem {
    macos: bool,
    responses: Mutex<Vec<Response>>,
    calls: Mutex<Vec<(String, Vec<String>)>>,
    http: Mutex<HashMap<String, Result<String, String>>>,
    dns: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub spawned: Mutex<Vec<Arc<FakeProcess>>>,
    /// Responses registered when the next process is spawned (e.g. the TUN interface it creates).
    after_spawn: Mutex<Vec<Response>>,
    pub spawn_error: Mutex<Option<String>>,
    pub running_pids: Mutex<Vec<(i32, PathBuf)>>,
    pub signals: Mutex<Vec<(i32, i32)>>,
    /// uid of the listener of each local port ([`System::tcp_listener_uid`]).
    pub listeners: Mutex<HashMap<u16, u32>>,
    /// Remote address of the session holding each local port ([`System::tcp_listener_peer`]).
    pub peers: Mutex<HashMap<u16, IpAddr>>,
    /// Pretend the daemon is root and `sshd` runs as a dedicated account ([`FAKE_SSH_UID`]).
    pub dedicated: AtomicBool,
    /// The volume is (nearly) full ([`System::free_space`]).
    pub disk_full: AtomicBool,
    /// [`System::local_networks`].
    pub networks: Mutex<Vec<(Ipv4Addr, u8)>>,
    /// Process listening on a local port ([`System::tcp_listener_pids`]); on the port of the guest proxy, by
    /// default, that proxy.
    pub listener_pids: Mutex<HashMap<u16, u32>>,
    /// [`System::tcp_peer_ports`]; `None` = unknown.
    pub peer_ports: Mutex<Option<Vec<u16>>>,
    next_pid: AtomicU32,
}

/// uid of the fake `sshd` account.
pub const FAKE_SSH_UID: u32 = 4075;
/// uid of the fake account of the guest proxy.
pub const FAKE_GUEST_UID: u32 = 4076;
/// Valid public key returned by the fake `ssh-keygen`.
pub const FAKE_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
pub const FAKE_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

impl FakeSystem {
    pub fn macos() -> Arc<Self> {
        Arc::new(Self {
            macos: true,
            next_pid: AtomicU32::new(1000),
            ..Default::default()
        })
    }

    pub fn linux() -> Arc<Self> {
        Arc::new(Self {
            macos: false,
            next_pid: AtomicU32::new(1000),
            ..Default::default()
        })
    }

    /// Answer `program` called with arguments starting with `prefix` (the latest registration wins).
    pub fn respond(&self, program: &str, prefix: &[&str], status: i32, stdout: &str, stderr: &str) {
        self.responses.lock().unwrap().push((
            program.to_string(),
            prefix.iter().map(|s| s.to_string()).collect(),
            Ok(CmdOutput {
                status: Some(status),
                stdout: stdout.into(),
                stderr: stderr.into(),
            }),
        ));
    }

    /// Like [`respond`](Self::respond), but only takes effect once a process has been spawned.
    pub fn respond_after_spawn(
        &self,
        program: &str,
        prefix: &[&str],
        status: i32,
        stdout: &str,
        stderr: &str,
    ) {
        self.after_spawn.lock().unwrap().push((
            program.to_string(),
            prefix.iter().map(|s| s.to_string()).collect(),
            Ok(CmdOutput {
                status: Some(status),
                stdout: stdout.into(),
                stderr: stderr.into(),
            }),
        ));
    }

    #[allow(dead_code)]
    pub fn fail(&self, program: &str, prefix: &[&str], err: &str) {
        self.responses.lock().unwrap().push((
            program.to_string(),
            prefix.iter().map(|s| s.to_string()).collect(),
            Err(err.into()),
        ));
    }

    pub fn http(&self, url: &str, body: Result<&str, &str>) {
        self.http
            .lock()
            .unwrap()
            .insert(url.into(), body.map(str::to_string).map_err(str::to_string));
    }

    pub fn dns(&self, host: &str, ips: &[&str]) {
        self.dns.lock().unwrap().insert(
            host.into(),
            ips.iter().map(|i| i.parse().unwrap()).collect(),
        );
    }

    pub fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }

    pub fn count(&self, program: &str, prefix: &[&str]) -> usize {
        self.calls()
            .iter()
            .filter(|(p, a)| {
                p == program && a.len() >= prefix.len() && a.iter().zip(prefix).all(|(x, y)| x == y)
            })
            .count()
    }

    pub fn last_process(&self) -> Option<Arc<FakeProcess>> {
        self.spawned.lock().unwrap().last().cloned()
    }

    fn lookup(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
        self.calls.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| s.to_string()).collect(),
        ));
        let resp = self.responses.lock().unwrap();
        resp.iter()
            .rev()
            .find(|(p, prefix, _)| {
                p == program
                    && args.len() >= prefix.len()
                    && args.iter().zip(prefix).all(|(a, b)| *a == b)
            })
            .map(|(_, _, r)| r.clone())
            .unwrap_or_else(|| Err(format!("no fake response for {program} {args:?}")))
    }
}

#[async_trait]
impl System for FakeSystem {
    fn is_macos(&self) -> bool {
        self.macos
    }

    async fn run(&self, program: &str, args: &[&str], _t: Duration) -> Result<CmdOutput, String> {
        self.lookup(program, args)
    }

    /// `ssh-keygen` is emulated (unless a response is registered); anything else is a plain [`run`].
    ///
    /// [`run`]: System::run
    async fn run_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        _t: Duration,
    ) -> Result<CmdOutput, String> {
        let scripted = self.lookup(program, args);
        if scripted.is_ok() || program != SSH_KEYGEN {
            return scripted;
        }
        let file = args.last().copied().unwrap_or_default();
        let (status, stdout) = match args.first().copied() {
            Some("-l") => (0, format!("256 {FAKE_FINGERPRINT} no comment (ED25519)\n")),
            // `-y -P ''`: the key must be encrypted; `-y` with the passphrase in `env`: public key.
            Some("-y") if env.is_empty() && !file.ends_with("hote") => (255, String::new()),
            Some("-y") => (0, format!("{FAKE_PUBLIC_KEY}\n")),
            _ => {
                std::fs::write(file, "PRIVATE\n").map_err(|e| e.to_string())?;
                std::fs::write(format!("{file}.pub"), format!("{FAKE_PUBLIC_KEY}\n"))
                    .map_err(|e| e.to_string())?;
                (0, String::new())
            }
        };
        Ok(CmdOutput {
            status: Some(status),
            stdout,
            stderr: String::new(),
        })
    }

    async fn run_as_console_user(
        &self,
        program: &str,
        args: &[&str],
        _t: Duration,
    ) -> Result<CmdOutput, String> {
        self.lookup(&format!("asuser:{program}"), args)
    }

    async fn http_get(&self, url: &str, _t: Duration) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(("http".into(), vec![url.to_string()]));
        self.http
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .unwrap_or_else(|| Err("unreachable".into()))
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        self.dns
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or_else(|| format!("{host} : introuvable"))
    }

    async fn spawn(
        &self,
        program: &Path,
        args: &[String],
        _log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        if let Some(e) = self.spawn_error.lock().unwrap().clone() {
            return Err(e);
        }
        let p = Arc::new(FakeProcess {
            pid: self.next_pid.fetch_add(1, Ordering::SeqCst),
            program: program.to_path_buf(),
            args: args.to_vec(),
            exited: AtomicBool::new(false),
            terminated: AtomicBool::new(false),
        });
        self.spawned.lock().unwrap().push(p.clone());
        let pending: Vec<Response> = self.after_spawn.lock().unwrap().drain(..).collect();
        self.responses.lock().unwrap().extend(pending);
        Ok(Box::new(SharedProcess(p)))
    }

    async fn spawn_as(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        _account: &SshAccount,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        self.spawn(program, args, log).await
    }

    fn ssh_account(&self) -> Result<SshAccount, String> {
        Ok(SshAccount {
            name: "_sshd".into(),
            uid: FAKE_SSH_UID,
            gid: FAKE_SSH_UID,
            dedicated: self.dedicated.load(Ordering::SeqCst),
        })
    }

    fn guest_account(&self) -> Result<SshAccount, String> {
        Ok(SshAccount {
            name: "nobody".into(),
            uid: FAKE_GUEST_UID,
            gid: FAKE_GUEST_UID,
            dedicated: self.dedicated.load(Ordering::SeqCst),
        })
    }

    fn free_space(&self, _dir: &Path) -> Option<u64> {
        let full = self.disk_full.load(Ordering::SeqCst);
        Some(if full { 0 } else { u64::MAX })
    }

    fn local_networks(&self) -> Vec<(Ipv4Addr, u8)> {
        self.networks.lock().unwrap().clone()
    }

    async fn tcp_listener_uid(&self, port: u16) -> Option<u32> {
        self.listeners.lock().unwrap().get(&port).copied()
    }

    async fn tcp_listener_pids(&self, port: u16) -> Option<Vec<u32>> {
        if let Some(pid) = self.listener_pids.lock().unwrap().get(&port) {
            return Some(vec![*pid]);
        }
        let guest = port == crate::vpnkey::guest::GUEST_PORT;
        let all = self.spawned.lock().unwrap();
        let proxies = all.iter().filter(|p| {
            guest
                && !p.exited.load(Ordering::SeqCst)
                && p.args.iter().any(|a| a.ends_with("/invite/sing-box.json"))
        });
        Some(proxies.map(|p| p.pid).collect())
    }

    async fn tcp_listener_peer(&self, port: u16, _accept_port: u16) -> Option<IpAddr> {
        self.peers.lock().unwrap().get(&port).copied()
    }

    async fn tcp_peer_ports(&self, _port: u16) -> Option<Vec<u16>> {
        self.peer_ports.lock().unwrap().clone()
    }

    fn process_runs(&self, pid: i32, exe: &Path) -> bool {
        self.running_pids
            .lock()
            .unwrap()
            .iter()
            .any(|(p, e)| *p == pid && e == exe)
    }

    fn signal(&self, pid: i32, signal: i32) {
        self.signals.lock().unwrap().push((pid, signal));
    }
}

pub struct FakeProcess {
    pub pid: u32,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub exited: AtomicBool,
    pub terminated: AtomicBool,
}

struct SharedProcess(Arc<FakeProcess>);

#[async_trait]
impl ProcessHandle for SharedProcess {
    fn pid(&self) -> Option<u32> {
        (!self.0.exited.load(Ordering::SeqCst)).then_some(self.0.pid)
    }
    async fn exited(&self) -> Option<String> {
        self.0
            .exited
            .load(Ordering::SeqCst)
            .then(|| "sing-box s'est arrêté (exit status: 1)".to_string())
    }
    async fn terminate(&self, _grace: Duration) {
        self.0.terminated.store(true, Ordering::SeqCst);
        self.0.exited.store(true, Ordering::SeqCst);
    }
}
