//! Proxy of the guest keys: a second sing-box, without privileges, that only reaches the public Internet
//! ([`build_guest_config`]).
//!
//! On macOS it is confined by Seatbelt ([`PROFILE`]), and never started without it. It runs as an account that is
//! neither root nor the one of `sshd`, from a directory that holds nothing but its own configuration, and only while a
//! guest key may connect or is connected.

use super::sshd;
use crate::singbox::{build_guest_config, GUEST_REFUSED};
use crate::store::NetworksFile;
use crate::sys::{ProcessHandle, System, CMD_TIMEOUT, PS, SANDBOX_EXEC};
use crate::{fsutil, VpnError};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;

/// Local port of the proxy, outside [`super::store::SOCKS_PORTS`]: the only thing a guest key can open.
pub const GUEST_PORT: u16 = 17090;
/// Below the directory of `sshd`, which the account can traverse.
const DIR: &str = "invite";
/// Its port is [`GUEST_PORT`]; parameters: `ENGINE`, `DIR`.
const PROFILE: &str = include_str!("invite.sb");
const CONFIG: &str = "sing-box.json";
const LOG_FILE: &str = "guest-proxy.log";
const PID_FILE: &str = "guest-proxy.pid";
const STOP_GRACE: Duration = Duration::from_secs(2);
/// How long the port may take to open.
const START_TIMEOUT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(100);
/// Free space under which a login may soon be missing from the log.
const MIN_FREE_SPACE: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct PidRecord {
    pid: i32,
    uid: u32,
}

/// Who holds [`GUEST_PORT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    Closed,
    /// This very process of ours: its account (`nobody` on macOS) is shared with other programs.
    Ours,
    Foreign,
    /// Could not be read.
    Unknown,
}

#[derive(Default)]
pub struct GuestProxy {
    process: Option<Box<dyn ProcessHandle>>,
    /// Ranges the running proxy refuses besides the constant ones.
    refused: Vec<String>,
    /// Guest keys may log in: the proxy runs and holds its port.
    pub ready: bool,
    /// When the port was last looked at.
    pub checked: Option<Instant>,
    pub message: Option<String>,
}

fn covers(range: &str, ip: Ipv4Addr) -> bool {
    let parse = || {
        let (network, bits) = range.split_once('/')?;
        let network: Ipv4Addr = network.parse().ok()?;
        let mask = u32::MAX.checked_shl(32 - bits.parse::<u32>().ok()?);
        Some((u32::from(network), mask.unwrap_or(0)))
    };
    parse().is_some_and(|(network, mask)| u32::from(ip) & mask == network & mask)
}

/// Public addresses of this Mac and of its network: those of its interfaces, and those it was seen with from the
/// Internet (the router may loop them back).
pub fn own_ranges(sys: &dyn System, vpn_dir: &Path) -> Vec<String> {
    let seen = NetworksFile::load(vpn_dir).networks;
    let seen = seen
        .iter()
        .filter_map(|n| Some((n.home_ipv4.as_ref()?.parse::<Ipv4Addr>().ok()?, 32)));
    let mut out: Vec<String> = (sys.local_networks().into_iter().chain(seen))
        .filter(|(ip, _)| !GUEST_REFUSED.iter().any(|r| covers(r, *ip)))
        .map(|(ip, bits)| format!("{ip}/{bits}"))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The log of `sshd`, sole witness of a guest login (it opens no port here), can still be written for a while.
pub fn log_is_reliable(sys: &dyn System, vpn_dir: &Path) -> bool {
    sys.free_space(vpn_dir).is_some_and(|b| b >= MIN_FREE_SPACE)
}

impl GuestProxy {
    pub fn is_running(&self) -> bool {
        self.process.is_some()
    }

    pub fn is_outdated(&self, refused: &[String]) -> bool {
        self.is_running() && self.refused != refused
    }

    pub async fn port(&self, sys: &dyn System) -> Port {
        let own = self.process.as_ref().and_then(|p| p.pid());
        match sys.tcp_listener_pids(GUEST_PORT).await {
            None => Port::Unknown,
            Some(pids) if pids.is_empty() => Port::Closed,
            Some(pids) if pids.iter().all(|p| Some(*p) == own) => Port::Ours,
            Some(_) => Port::Foreign,
        }
    }

    /// Start the proxy and wait for its port.
    pub async fn start(
        &mut self,
        sys: &dyn System,
        binary: &Path,
        vpn_dir: &Path,
        key_dir: &Path,
        refused: Vec<String>,
    ) -> Result<(), VpnError> {
        let account = sys.guest_account().map_err(VpnError::Unavailable)?;
        stop_stale(sys, vpn_dir, key_dir).await;
        let occupied = || {
            VpnError::Failed(format!(
                "le port local {GUEST_PORT} est occupé par un autre programme"
            ))
        };
        match self.port(sys).await {
            Port::Closed => {}
            Port::Unknown => {
                return Err(VpnError::Failed(format!(
                    "impossible de savoir qui tient le port local {GUEST_PORT}"
                )))
            }
            _ => return Err(occupied()),
        }
        sshd::ensure_dir(key_dir)?;
        let dir = key_dir.join(DIR);
        sshd::ensure_dir(&dir)?;
        let config = dir.join(CONFIG);
        let content = build_guest_config(GUEST_PORT, &refused).to_string();
        sshd::write_for_sshd(&config, &content, &account)?;
        let log = vpn_dir.join(LOG_FILE);
        // Only why it could not start: it logs nothing about its use.
        let _ = fsutil::remove(&log);
        let mut args = vec![
            "--disable-color".to_string(),
            "run".to_string(),
            "-c".to_string(),
            config.to_string_lossy().into_owned(),
            "-D".to_string(),
            dir.to_string_lossy().into_owned(),
        ];
        let mut program = binary;
        if sys.is_macos() {
            args.splice(0..0, sandboxed(binary, &dir));
            program = Path::new(SANDBOX_EXEC);
        }
        let process = sys
            .spawn_as(program, &args, &log, &account)
            .await
            .map_err(VpnError::Failed)?;
        let record = PidRecord {
            pid: process.pid().map_or(0, |p| p as i32),
            uid: account.uid,
        };
        let recorded = fsutil::write_json(&vpn_dir.join(PID_FILE), &record);
        self.process = Some(process);
        self.refused = refused;
        if let Err(e) = recorded {
            // After a crash nothing would stop it.
            self.stop(vpn_dir).await;
            return Err(VpnError::Failed(format!("numéro de processus : {e}")));
        }
        let begin = Instant::now();
        loop {
            if let Some(reason) = self.exited(vpn_dir).await {
                return Err(VpnError::Failed(reason));
            }
            match self.port(sys).await {
                Port::Ours => {
                    tracing::info!(port = GUEST_PORT, "guest proxy started");
                    return Ok(());
                }
                Port::Foreign => {
                    self.stop(vpn_dir).await;
                    return Err(occupied());
                }
                Port::Closed | Port::Unknown => {}
            }
            if begin.elapsed() >= START_TIMEOUT {
                self.stop(vpn_dir).await;
                return Err(VpnError::Failed("son port ne s'ouvre pas".into()));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Why the proxy is gone, once.
    pub async fn exited(&mut self, vpn_dir: &Path) -> Option<String> {
        let reason = self.process.as_ref()?.exited().await?;
        self.process = None;
        self.ready = false;
        let _ = fsutil::remove(&vpn_dir.join(PID_FILE));
        let log = std::fs::read(vpn_dir.join(LOG_FILE)).unwrap_or_default();
        let log = String::from_utf8_lossy(&log[log.len().saturating_sub(2048)..]).into_owned();
        let last = log.lines().map(str::trim).rfind(|l| !l.is_empty());
        let detail: String = (last.unwrap_or_default().chars())
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        Some(if detail.is_empty() {
            reason
        } else {
            format!("{reason} : {detail}")
        })
    }

    pub async fn stop(&mut self, vpn_dir: &Path) {
        self.ready = false;
        if let Some(p) = self.process.take() {
            p.terminate(STOP_GRACE).await;
            tracing::info!("guest proxy stopped");
        }
        let _ = fsutil::remove(&vpn_dir.join(PID_FILE));
    }
}

/// Arguments of `sandbox-exec` before those of the proxy. It then becomes the proxy: same process.
fn sandboxed(binary: &Path, dir: &Path) -> Vec<String> {
    // Seatbelt compares real paths.
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut args = vec!["-p".to_string(), PROFILE.to_string()];
    for (name, path) in [("ENGINE", binary), ("DIR", dir)] {
        args.extend(["-D".to_string(), format!("{name}={}", real(path).display())]);
    }
    args.push(binary.to_string_lossy().into_owned());
    args
}

/// Stop the proxy a crashed daemon left behind: the recorded process, if it still has our account and our
/// configuration in its command line. Its executable does not tell, an update may have replaced it.
pub async fn stop_stale(sys: &dyn System, vpn_dir: &Path, key_dir: &Path) {
    let path = vpn_dir.join(PID_FILE);
    if let Ok(Some(r)) = fsutil::read_json::<PidRecord>(&path) {
        let config = key_dir.join(DIR).join(CONFIG);
        let begin = Instant::now();
        loop {
            let running = is_proxy(sys, &r, &config).await;
            if running == Some(false) {
                break;
            }
            let elapsed = begin.elapsed();
            if running.is_none() || elapsed >= 2 * STOP_GRACE {
                // Tried again before the next start.
                return;
            }
            let kill = elapsed >= STOP_GRACE;
            sys.signal(r.pid, if kill { libc::SIGKILL } else { libc::SIGTERM });
            tokio::time::sleep(POLL).await;
        }
    }
    let _ = fsutil::remove(&path);
}

/// `None`: `ps` did not answer.
async fn is_proxy(sys: &dyn System, record: &PidRecord, config: &Path) -> Option<bool> {
    if record.pid <= 1 {
        return Some(false);
    }
    let pid = record.pid.to_string();
    let args = ["-p", pid.as_str(), "-ww", "-o", "uid=,command="];
    let out = sys.run(PS, &args, CMD_TIMEOUT).await.ok()?;
    Some(out.stdout.lines().any(|l| {
        let Some((uid, command)) = l.trim_start().split_once(char::is_whitespace) else {
            return false;
        };
        // `nobody` may be printed as -2.
        let same = uid.parse::<i64>().is_ok_and(|u| u as u32 == record.uid);
        same && command.contains(&format!(" -c {} ", config.display()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeSystem;

    #[test]
    fn port_is_no_key_port() {
        assert!(!super::super::store::SOCKS_PORTS.contains(&GUEST_PORT));
        let listen =
            format!("(allow network-bind network-inbound (local tcp \"localhost:{GUEST_PORT}\"))");
        assert!(PROFILE.contains(&listen));
    }

    #[test]
    fn profile_denies_before_it_allows() {
        let rules: String = (PROFILE.lines().filter(|l| !l.starts_with(';')))
            .flat_map(|l| [l, "\n"])
            .collect();
        assert_eq!(rules.matches('(').count(), rules.matches(')').count());
        let at = |rule: &str| rules.find(rule).unwrap_or_else(|| panic!("{rule}"));
        // The last matching rule wins, and `system.sb` allows a few things.
        let order = [
            "(deny default)",
            "(import \"system.sb\")",
            "(deny process-fork)",
            "(deny file-write*)",
            "(deny network*)",
            "(remote tcp \"*:*\")",
            "(deny network-outbound (remote ip \"localhost:*\"))",
            "(remote tcp \"localhost:53\")",
        ];
        assert!(order.windows(2).all(|w| at(w[0]) < at(w[1])));
        assert!(!rules.contains("(allow file-write*") && !rules.contains("(allow network*)"));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_proxy_is_recognised_without_its_executable() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        let record = PidRecord {
            pid: 77,
            uid: u32::MAX - 1,
        };
        let write = || fsutil::write_json(&d.path().join(PID_FILE), &record).unwrap();
        let ours = "/old/sing-box --disable-color run -c /k/invite/sing-box.json -D /k/invite";
        // `ps` does not answer: unknown, tried again later.
        write();
        stop_stale(sys.as_ref(), d.path(), Path::new("/k")).await;
        assert!(sys.signals.lock().unwrap().is_empty());
        assert!(d.path().join(PID_FILE).exists());
        // Another account, another program: the number was reused.
        for ps in [
            format!(" 501 {ours}\n"),
            "-2 /usr/bin/other\n".into(),
            String::new(),
        ] {
            write();
            sys.respond(PS, &["-p", "77"], 0, &ps, "");
            stop_stale(sys.as_ref(), d.path(), Path::new("/k")).await;
            assert!(sys.signals.lock().unwrap().is_empty(), "{ps}");
            assert!(!d.path().join(PID_FILE).exists());
        }
        write();
        sys.respond(PS, &["-p", "77"], 0, &format!("   -2 {ours}\n"), "");
        stop_stale(sys.as_ref(), d.path(), Path::new("/k")).await;
        let signals = sys.signals.lock().unwrap().clone();
        assert_eq!(signals[0], (77, libc::SIGTERM));
        assert!(signals.contains(&(77, libc::SIGKILL)));
        assert!(d.path().join(PID_FILE).exists(), "tried again later");
    }

    #[test]
    fn own_public_addresses_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        *sys.networks.lock().unwrap() = vec![
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(192, 168, 1, 0), 24),
            (Ipv4Addr::new(9, 9, 8, 0), 23),
        ];
        assert_eq!(own_ranges(sys.as_ref(), d.path()), ["9.9.8.0/23"]);
        let network = r#"{"networks":[{"id":"gw:00:24:d4:a1:b2:c3","name":"x","first_seen":1,"last_seen":1,
            "home_ipv4":"8.8.4.4"}]}"#;
        std::fs::write(d.path().join("networks.json"), network).unwrap();
        assert_eq!(
            own_ranges(sys.as_ref(), d.path()),
            ["8.8.4.4/32", "9.9.8.0/23"]
        );
        assert!(covers("0.0.0.0/0", Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!covers("172.16.0.0/12", Ipv4Addr::new(172, 32, 0, 1)));
    }
}
