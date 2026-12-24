//! [`DnsSupervisor`]: runs dnscrypt-proxy while DNS blocking is enabled, health-checks it, fails open.
//!
//! - Spawns `components/dnscrypt-proxy/dnscrypt-proxy -config dns/dnscrypt-proxy.toml` (only when
//!   `dns.enabled` and the binary exists), restarts it with exponential backoff (1 s → 5 min).
//! - Health check every 30 s (10 s after a failure, 2 s right after a start): one UDP `A` query for
//!   `example.com` to the listen address; NOERROR/NXDOMAIN = healthy.
//! - First healthy answer ⇒ system DNS switched to the proxy ([`DnsManager::apply_system_dns`]).
//! - **Fail-open**: 3 unhealthy checks in a row ⇒ original DNS restored, `running=false` + message;
//!   re-applied automatically once healthy again.
//! - Every 60 s while applied: newly appeared network services are switched too.
//! - Restarts the proxy when the lists (`dns/lists-state.json`) or the binary change (component update),
//!   or when the `[dns]` config section changes (lists rebuilt for custom rules).
//! - On shutdown (or when disabled): original DNS restored, proxy stopped.
//!
//! Private relay (`dns.private_relay`): the proxy runs in [`Mode::Relay`] or [`Mode::Direct`].
//! - System DNS not pointing at us yet ⇒ start in Relay. Otherwise the Mac already depends on the proxy:
//!   it stays Direct until a *trial* (a second, short-lived proxy on another loopback port) has proved that
//!   the relays answer.
//! - Relay checked every 15 s (3 s after a failure). 2 failures in a row (4 before the system DNS is
//!   applied: lists to download), or the proxy exiting ⇒ restarted in Direct at once, system DNS kept; the
//!   fail-open above then applies as usual.
//! - Back to Relay only through a trial: 60 s after the fallback, then with a doubling delay (30 min max).
//!   When Direct does not work either right after the fallback, the network was down: trial as soon as
//!   Direct is healthy, and the delay does not grow.
//! - `relay_active` needs the system DNS read back as ours on every enabled service and as the default
//!   resolver in effect (after each start in Relay mode, then with the 60 s network pass; with every health
//!   check while it is not).
//!
//! Tor mode (`tor.enabled`, docs/TOR-MODE.md): the proxy runs in [`Mode::Tor`], whatever `dns.private_relay`
//! says, and no relay trial ever runs. Its health probe goes through sing-box: as long as the proxy itself
//! runs, a failure only means that the tunnel is not ready, and the system DNS stays on us (the original
//! servers are blocked by pf or taken over by sing-box, restoring them would only lose the lists). The
//! fail-open above is kept for a proxy which is dead or does not start.

use crate::manager::{our_servers, DnsManager, Mode};
use crate::packet::probe;
use crate::proxy_config::parse_listen;
use pb_core::config::{Config, DnsConfig};
use std::borrow::Borrow;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep_until, Instant};

/// Delays and thresholds (production values: `Default`; shortened by the tests).
#[derive(Debug, Clone)]
struct Timings {
    health_interval: Duration,
    health_retry: Duration,
    health_after_start: Duration,
    network_poll: Duration,
    probe_timeout: Duration,
    backoff_min: Duration,
    backoff_max: Duration,
    /// A proxy up this long resets the restart backoff (and, in Relay mode, the trial backoff).
    stable_after: Duration,
    relay_health_interval: Duration,
    relay_health_retry: Duration,
    /// Delay between a fallback and the first trial, doubled up to `trial_delay_max`.
    trial_delay_min: Duration,
    trial_delay_max: Duration,
    /// Longest trial, and pause before each of its probes.
    trial_timeout: Duration,
    trial_poll: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            health_interval: Duration::from_secs(30),
            health_retry: Duration::from_secs(10),
            health_after_start: Duration::from_secs(2),
            network_poll: Duration::from_secs(60),
            probe_timeout: Duration::from_secs(3),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            stable_after: Duration::from_secs(600),
            relay_health_interval: Duration::from_secs(15),
            relay_health_retry: Duration::from_secs(3),
            trial_delay_min: Duration::from_secs(60),
            trial_delay_max: Duration::from_secs(1800),
            trial_timeout: Duration::from_secs(25),
            trial_poll: Duration::from_secs(1),
        }
    }
}

const FAIL_OPEN_AFTER: u32 = 3;
/// Failures in a row before leaving Relay mode, once the system DNS points at us…
const RELAY_FALLBACK_AFTER: u32 = 2;
/// … and before (first start: the resolver and relay lists may have to be downloaded).
const RELAY_FALLBACK_AFTER_COLD: u32 = 4;

const MSG_RELAY_FALLBACK: &str = "Relais DNS injoignables : requêtes chiffrées envoyées directement au résolveur (il voit ton adresse IP), nouvel essai automatique";
const MSG_RELAY_CHECKING: &str = "Vérification des relais DNS…";
const MSG_RELAY_PARTIAL: &str = "Relais DNS en marche, mais le Mac n'utilise pas partout le DNS de Parabellum (VPN, réglage manuel) : une partie des requêtes, ou toutes, ne passent pas par le relais";
const MSG_TOR: &str =
    "Mode Tor actif : les noms de sites passent par lui, le relais DNS ne sert pas";
const MSG_TOR_WAITING: &str = "Mode Tor : en attente du tunnel, nouvel essai automatique";
const MSG_NOT_APPLIED: &str =
    "Impossible de modifier le DNS du système : DNS d'origine utilisés, nouvel essai automatique";
/// Failures of Direct right after a fallback that mean "the network is down", not "the relays are".
const OUTAGE_AFTER: u32 = 2;
/// Trial proxies started before giving up when they exit at once (port taken meanwhile).
const TRIAL_TRIES: u32 = 3;

/// Supervises dnscrypt-proxy. Construct with the shared [`DnsManager`] and run it in its own task.
pub struct DnsSupervisor {
    manager: Arc<DnsManager>,
    timings: Timings,
}

/// Fingerprint of what the running proxy was started with.
#[derive(Debug, Clone, PartialEq)]
struct Generation {
    lists: Option<SystemTime>,
    binary: Option<SystemTime>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

struct Proc {
    child: Child,
    started: Instant,
    generation: Generation,
}

/// The `[dns]` section and `tor.enabled`.
fn settings_of<C: Borrow<Config>>(rx: &watch::Receiver<C>) -> (DnsConfig, bool) {
    let guard = rx.borrow();
    let c: &Config = (*guard).borrow();
    (c.dns.clone(), c.tor.enabled)
}

async fn wait_child(p: &mut Option<Proc>) -> std::io::Result<std::process::ExitStatus> {
    match p {
        Some(p) => p.child.wait().await,
        None => std::future::pending().await,
    }
}

async fn stop(p: &mut Option<Proc>, pidfile: &Path) {
    if let Some(mut proc_) = p.take() {
        let _ = proc_.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), proc_.child.wait()).await;
    }
    crate::pidfile::remove_pidfile(pidfile);
}

/// The supervised child is still running (not exited, not yet reaped).
fn child_alive(p: &mut Option<Proc>) -> bool {
    p.as_mut()
        .is_some_and(|p| matches!(p.child.try_wait(), Ok(None)))
}

/// Last non-empty line of the proxy log (for error messages), bounded.
/// The directory belongs to the proxy user: no symlink, no FIFO, no hard link (to a root-only file).
fn last_log_line(dir: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = crate::querylog::open_untrusted_log(
        &dir.join("dnscrypt-proxy.log"),
        &crate::querylog::log_owners(),
    )?;
    let meta = f.metadata().ok()?;
    let len = meta.len();
    f.seek(SeekFrom::Start(len.saturating_sub(4096))).ok()?;
    let mut buf = Vec::new();
    f.take(4096).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    text.lines()
        .rfind(|l| !l.trim().is_empty())
        .map(|l| l.chars().take(200).collect())
}

/// Longest query-log line kept (longer ones are skipped).
const MAX_QUERY_LINE: usize = 4096;

/// Reads the proxy's stdout until EOF, forwarding query names to `tap` with `try_send` (dropped when
/// the consumer lags). Never blocks on the consumer, so a full pipe can never stall DNS resolution.
pub(crate) async fn drain_query_log<R>(out: R, tap: Option<tokio::sync::mpsc::Sender<String>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut out = out;
    let mut buf = vec![0u8; 64 * 1024];
    let mut line: Vec<u8> = Vec::with_capacity(512);
    let mut skipping = false;
    loop {
        let n = match out.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let Some(tap) = tap.as_ref().filter(|t| !t.is_closed()) else {
            continue; // nobody listening: just drain
        };
        for &b in &buf[..n] {
            if b == b'\n' {
                if !skipping {
                    if let Some(q) = std::str::from_utf8(&line)
                        .ok()
                        .and_then(crate::querylog::query_name)
                    {
                        let _ = tap.try_send(q);
                    }
                }
                line.clear();
                skipping = false;
            } else if !skipping {
                if line.len() >= MAX_QUERY_LINE {
                    skipping = true;
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    }
}

fn proxy_command(bin: &Path, config: &Path, manager: &DnsManager) -> Command {
    let mut c = Command::new(bin);
    c.arg("-config")
        .arg(config)
        .current_dir(manager.dns_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .kill_on_drop(true);
    c
}

#[derive(Debug, PartialEq)]
enum TrialError {
    /// The trial proxy exited by itself: says nothing about the relays.
    Exited,
    Failed(String),
}

/// One trial of the relays: a second proxy, relay-only, on a free loopback port. `Ok` when the port answered
/// two probes in a row while our child was alive.
///
/// The relay configuration skips the network probe, so dnscrypt-proxy binds the port as soon as it starts and
/// exits if another program holds it: a child alive after two pauses of `trial_poll` normally owns the port.
/// This is not a proof (a very slow start could hide a squatter), and need not be: at worst the main proxy is
/// restarted in Relay mode and its own health checks decide.
/// The child is killed at the end, and by `kill_on_drop` when the task is aborted.
async fn relay_trial(m: Arc<DnsManager>, t: Timings) -> Result<(), String> {
    let deadline = Instant::now() + t.trial_timeout;
    for _ in 0..TRIAL_TRIES {
        match trial_once(&m, &t, deadline).await {
            Ok(()) => return Ok(()),
            Err(TrialError::Failed(e)) => return Err(e),
            Err(TrialError::Exited) => tracing::info!("trial proxy exited, trying another port"),
        }
    }
    Err("dnscrypt-proxy s'arrête au démarrage".into())
}

async fn trial_once(m: &DnsManager, t: &Timings, deadline: Instant) -> Result<(), TrialError> {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map_err(|e| TrialError::Failed(format!("aucun port local libre : {e}")))?;
    let config = m
        .write_relay_check_config(port)
        .map_err(|e| TrialError::Failed(e.to_string()))?;
    let bin = m
        .checked_proxy_binary()
        .map_err(|e| TrialError::Failed(e.to_string()))?;
    let mut child = proxy_command(&bin, &config, m)
        .spawn()
        .map_err(|e| TrialError::Failed(format!("lancement de dnscrypt-proxy impossible : {e}")))?;
    let pidfile = m.relay_check_pidfile_path();
    if let Some(pid) = child.id() {
        if let Err(e) = crate::pidfile::write_pidfile(&pidfile, pid) {
            tracing::warn!(error = %e, "cannot write the relay check pidfile");
        }
    }
    let result = poll_trial(&mut child, port, t, deadline).await;
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    crate::pidfile::remove_pidfile(&pidfile);
    result
}

async fn poll_trial(
    child: &mut Child,
    addr: std::net::SocketAddr,
    t: &Timings,
    deadline: Instant,
) -> Result<(), TrialError> {
    let mut in_a_row = 0;
    while Instant::now() < deadline {
        tokio::time::sleep(t.trial_poll).await;
        let healthy = matches!(probe(addr, t.probe_timeout).await, Ok(info) if info.is_healthy());
        if !matches!(child.try_wait(), Ok(None)) {
            return Err(TrialError::Exited);
        }
        in_a_row = if healthy { in_a_row + 1 } else { 0 };
        if in_a_row == 2 {
            return Ok(());
        }
    }
    Err(TrialError::Failed("aucune réponse".into()))
}

/// Relay side of the supervisor: mode of the main proxy, and the trials that lead back to Relay.
struct Relay {
    mode: Mode,
    /// No trial has concluded yet since the relay was asked for (while the Mac already used the proxy).
    checking: bool,
    /// Next trial, once Direct is healthy.
    trial_at: Option<Instant>,
    /// Delay before the trial that follows the next failure.
    delay: Duration,
    /// Just fell back and Direct has not been healthy yet: value of `delay` before that fallback.
    unconfirmed: Option<Duration>,
    /// At most one running trial (aborted, child killed, when dropped).
    trial: JoinSet<Result<(), String>>,
    timings: Timings,
}

impl Relay {
    fn new(timings: Timings) -> Self {
        Self {
            mode: Mode::Direct,
            checking: false,
            trial_at: None,
            delay: timings.trial_delay_min,
            unconfirmed: None,
            trial: JoinSet::new(),
            timings,
        }
    }

    /// The relay has just been asked for (or the proxy is started with it). With the system DNS already
    /// on our proxy, stay Direct and check the relays first.
    fn switch_on(&mut self, dns_applied: bool) {
        self.delay = self.timings.trial_delay_min;
        self.checking = dns_applied;
        self.unconfirmed = None;
        if dns_applied {
            self.mode = Mode::Direct;
            self.trial_at = Some(Instant::now());
        } else {
            self.mode = Mode::Relay;
            self.trial_at = None;
        }
    }

    fn switch_off(&mut self) {
        self.leave_for(Mode::Direct);
    }

    /// Tor mode: neither relay nor trial, until the next `switch_on` / `switch_off`.
    fn switch_tor(&mut self) {
        self.leave_for(Mode::Tor);
    }

    fn leave_for(&mut self, mode: Mode) {
        self.mode = mode;
        self.unconfirmed = None;
        self.checking = false;
        self.trial_at = None;
    }

    /// The relays failed (main proxy or trial): Direct, and another trial later.
    fn failed(&mut self) {
        if self.mode == Mode::Relay {
            self.unconfirmed = Some(self.delay);
        }
        self.mode = Mode::Direct;
        self.checking = false;
        self.trial_at = Some(Instant::now() + self.delay);
        self.delay = (self.delay * 2).min(self.timings.trial_delay_max);
    }

    /// Health of the main proxy in Direct mode: tells a relay failure from a network outage.
    fn direct_checked(&mut self, healthy: bool, failures: u32) {
        if healthy {
            self.unconfirmed = None;
        } else if failures >= OUTAGE_AFTER {
            if let Some(before) = self.unconfirmed.take() {
                tracing::info!(
                    "direct DNS fails too: network outage, relays checked once it is back"
                );
                self.delay = before;
                self.trial_at = Some(Instant::now()); // waits for Direct to be healthy
            }
        }
    }

    /// Stop the running trial, if any, and kill its proxy.
    async fn abort_trial(&mut self, m: &DnsManager) {
        if !self.trial.is_empty() {
            self.trial.shutdown().await;
            crate::pidfile::remove_pidfile(&m.relay_check_pidfile_path());
        }
    }

    /// The proxy is healthy: is the relay really used, and what to tell. `applied`: the system DNS was
    /// switched to us; `verified`: it was read back as ours on every service (checked in Relay mode only).
    fn report(
        &self,
        wanted: bool,
        applied: bool,
        verified: Option<bool>,
    ) -> (bool, Option<String>) {
        if !applied {
            return (false, Some(MSG_NOT_APPLIED.into()));
        }
        if self.mode == Mode::Relay && verified != Some(true) {
            return (false, Some(MSG_RELAY_PARTIAL.into()));
        }
        (self.mode == Mode::Relay, self.message(wanted))
    }

    /// Message to show while everything else is fine.
    fn message(&self, wanted: bool) -> Option<String> {
        match (wanted, self.mode, self.checking) {
            (_, Mode::Tor, _) => Some(MSG_TOR.into()),
            (false, ..) | (_, Mode::Relay, _) => None,
            (true, Mode::Direct, true) => Some(MSG_RELAY_CHECKING.into()),
            (true, Mode::Direct, false) => Some(MSG_RELAY_FALLBACK.into()),
        }
    }
}

impl DnsSupervisor {
    pub fn new(manager: Arc<DnsManager>) -> Self {
        Self {
            manager,
            timings: Timings::default(),
        }
    }

    #[cfg(test)]
    fn with_timings(manager: Arc<DnsManager>, timings: Timings) -> Self {
        Self { manager, timings }
    }

    fn generation(&self) -> Generation {
        Generation {
            lists: mtime(&self.manager.lists_state_path()),
            binary: mtime(&self.manager.proxy_binary()),
        }
    }

    async fn spawn(
        &self,
        dns: &DnsConfig,
        rebuild_lists: bool,
        mode: Mode,
    ) -> Result<Proc, String> {
        let config = self
            .manager
            .prepare(dns, rebuild_lists, mode)
            .await
            .map_err(|e| e.to_string())?;
        let bin: PathBuf = self
            .manager
            .checked_proxy_binary()
            .map_err(|e| e.to_string())?;
        let child = proxy_command(&bin, &config, &self.manager)
            // stdout carries the query log (`[query_log] file = '/dev/stdout'`): always drained.
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("lancement de dnscrypt-proxy impossible : {e}"))?;
        let mut child = child;
        if let Some(out) = child.stdout.take() {
            tokio::spawn(drain_query_log(out, self.manager.query_tap()));
        }
        tracing::info!(pid = child.id(), ?mode, "dnscrypt-proxy started");
        if let Some(pid) = child.id() {
            if let Err(e) = crate::pidfile::write_pidfile(&self.manager.pidfile_path(), pid) {
                tracing::warn!(error = %e, "cannot write the dnscrypt-proxy pidfile");
            }
        }
        Ok(Proc {
            child,
            started: Instant::now(),
            generation: self.generation(),
        })
    }

    /// Run until `shutdown` becomes `true` (or a sender is dropped). Calls
    /// [`DnsManager::recover_on_startup`] first. Restores the original DNS before returning.
    /// `C` is `Config` or `Arc<Config>` (anything that borrows as a [`Config`]).
    pub async fn run<C>(self, mut cfg: watch::Receiver<C>, mut shutdown: watch::Receiver<bool>)
    where
        C: Borrow<Config> + Send + Sync + 'static,
    {
        let m = self.manager.clone();
        let t = self.timings.clone();
        let (initial, _) = settings_of(&cfg);
        let pidfile = m.pidfile_path();
        // An orphan proxy from a killed daemon would hold :53 and answer our health probes.
        if let Some(pid) = crate::pidfile::kill_stale(&pidfile, &m.proxy_binary()).await {
            tracing::warn!(pid, "stale dnscrypt-proxy stopped");
        }
        if let Some(pid) =
            crate::pidfile::kill_stale(&m.relay_check_pidfile_path(), &m.proxy_binary()).await
        {
            tracing::warn!(pid, "stale relay check proxy stopped");
        }
        if let Err(e) = m.recover_on_startup(&initial).await {
            tracing::error!(error = %e, "DNS recovery at startup failed");
        }
        let mut proc_: Option<Proc> = None;
        let mut running_cfg: Option<(DnsConfig, bool)> = None;
        let mut rebuild_lists = false; // at the next start of the proxy
        let mut applied = false; // system DNS currently points at us
        let mut verified: Option<bool> = None; // read back as ours everywhere (Relay mode)
        let mut relay = Relay::new(t.clone());
        let mut last_ok = false; // the current proxy passed its last health check
        let mut failures: u32 = 0;
        let mut backoff = t.backoff_min;
        let mut next_spawn = Instant::now();
        let mut next_health = Instant::now() + t.health_interval;
        let mut next_net = Instant::now() + t.network_poll;

        loop {
            if *shutdown.borrow() {
                break;
            }
            let (dns, tor) = settings_of(&cfg);
            // Refuse a non-loopback / non-53 listen address and a missing or untrusted binary.
            let blocked = if !dns.enabled {
                None
            } else if let Err(e) = our_servers(&dns.listen) {
                Some(e.to_string())
            } else if let Err(e) = m.checked_proxy_binary() {
                Some(e.to_string())
            } else {
                None
            };
            let want = dns.enabled && blocked.is_none();

            if !want {
                if proc_.is_some() || applied || running_cfg.is_some() || m.has_saved_dns() {
                    if let Err(e) = m.restore_system_dns().await {
                        tracing::error!(error = %e, "restoring system DNS failed");
                    }
                    relay.abort_trial(&m).await;
                    relay.switch_off();
                    stop(&mut proc_, &pidfile).await;
                    applied = false;
                    last_ok = false;
                    running_cfg = None;
                    failures = 0;
                    m.set_runtime(|r| r.failed_open = false);
                }
                let reason = blocked.clone();
                m.set_runtime(|r| r.message = reason);
            } else {
                // Lists are rebuilt on the first start (custom rules may have changed while stopped) and
                // whenever something else than the relay switch changed in the [dns] section.
                // Tor mode alone does not change them either.
                let mut rebuild = false;
                match running_cfg.take() {
                    None => {
                        rebuild = true;
                        // After a crash the system DNS may still point at us: as if applied.
                        if tor {
                            relay.switch_tor();
                        } else if dns.private_relay {
                            relay.switch_on(m.has_saved_dns());
                        }
                    }
                    Some((old, old_tor)) if old != dns || old_tor != tor => {
                        rebuild = old
                            != DnsConfig {
                                private_relay: old.private_relay,
                                ..dns.clone()
                            };
                        let was = relay.mode;
                        if !relay.trial.is_empty() {
                            relay.abort_trial(&m).await;
                            relay.trial_at = Some(Instant::now());
                        }
                        if tor {
                            relay.switch_tor();
                        } else if !dns.private_relay {
                            relay.switch_off();
                        } else if !old.private_relay || old_tor {
                            relay.switch_on(applied || m.has_saved_dns());
                        }
                        if rebuild || relay.mode != was {
                            tracing::info!("DNS configuration changed: restarting dnscrypt-proxy");
                            stop(&mut proc_, &pidfile).await;
                            next_spawn = Instant::now();
                            if relay.mode != was {
                                failures = 0;
                            }
                            m.set_runtime(|r| r.relay_active = false);
                        } else if last_ok {
                            let (_, message) = relay.report(dns.private_relay, applied, verified);
                            m.set_runtime(|r| r.message = message);
                        }
                    }
                    Some(_) => {}
                }
                running_cfg = Some((dns.clone(), tor));
                rebuild_lists |= rebuild;
                if proc_.is_none() && Instant::now() >= next_spawn {
                    last_ok = false;
                    verified = None;
                    m.set_runtime(|r| r.relay_active = false);
                    match self.spawn(&dns, rebuild_lists, relay.mode).await {
                        Ok(p) => {
                            proc_ = Some(p);
                            next_health = Instant::now() + t.health_after_start;
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "cannot start dnscrypt-proxy");
                            m.set_runtime(|r| r.message = Some(e));
                            next_spawn = Instant::now() + backoff;
                            backoff = (backoff * 2).min(t.backoff_max);
                        }
                    }
                    rebuild_lists = false;
                }
            }

            let restart_at = if want && proc_.is_none() {
                Some(next_spawn)
            } else {
                None
            };
            // Trials only make sense while Direct works (otherwise the network itself is down).
            let trial_at = relay
                .trial_at
                .filter(|_| want && applied && last_ok && relay.trial.is_empty());
            tokio::select! {
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() { break; }
                }
                r = cfg.changed() => {
                    if r.is_err() { break; }
                }
                status = wait_child(&mut proc_) => {
                    let detail = last_log_line(&m.runtime_dir()).unwrap_or_default();
                    tracing::warn!(?status, %detail, "dnscrypt-proxy exited");
                    let stable = proc_.as_ref().is_some_and(|p| p.started.elapsed() >= t.stable_after);
                    proc_ = None;
                    last_ok = false;
                    if stable { backoff = t.backoff_min; }
                    let stopped = format!("dnscrypt-proxy s'est arrêté ({detail}) — redémarrage");
                    if relay.mode == Mode::Relay {
                        tracing::warn!("dnscrypt-proxy exited in relay mode: falling back to direct encrypted DNS");
                        relay.failed();
                        failures = 0;
                        next_spawn = Instant::now();
                        m.set_runtime(|r| {
                            r.relay_active = false;
                            r.message = Some(if applied { MSG_RELAY_FALLBACK.into() } else { stopped });
                        });
                    } else {
                        next_spawn = Instant::now() + backoff;
                        backoff = (backoff * 2).min(t.backoff_max);
                        next_health = Instant::now();
                        m.set_runtime(|r| r.message = Some(stopped));
                    }
                }
                _ = sleep_until(trial_at.unwrap_or_else(Instant::now)), if trial_at.is_some() => {
                    tracing::info!("checking the private DNS relays");
                    relay.trial_at = None;
                    relay.trial.spawn(relay_trial(m.clone(), t.clone()));
                }
                Some(result) = relay.trial.join_next(), if !relay.trial.is_empty() => {
                    match result.unwrap_or_else(|e| Err(e.to_string())) {
                        Ok(()) => {
                            tracing::info!("private DNS relays answer: restarting dnscrypt-proxy in relay mode");
                            relay.mode = Mode::Relay;
                            relay.checking = false;
                            failures = 0;
                            stop(&mut proc_, &pidfile).await;
                            next_spawn = Instant::now();
                        }
                        Err(reason) => {
                            relay.failed();
                            tracing::warn!(%reason, "private DNS relays do not answer: staying on direct encrypted DNS");
                            if last_ok {
                                let (_, message) = relay.report(true, applied, verified);
                                m.set_runtime(|r| r.message = message);
                            }
                        }
                    }
                }
                _ = sleep_until(restart_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600))), if restart_at.is_some() => {}
                _ = sleep_until(next_health), if want => {
                    // Only our own, still running child counts: an answer from anything else on the
                    // listen address must never make us switch the system DNS.
                    let healthy = match (child_alive(&mut proc_), parse_listen(&dns.listen)) {
                        (true, Ok(addr)) => {
                            let answer = tokio::select! {
                                r = cfg.changed() => {
                                    if r.is_err() { break; }
                                    continue; // applied at once, without waiting for the answer
                                }
                                answer = probe(addr, t.probe_timeout) => answer,
                            };
                            matches!(answer, Ok(info) if info.is_healthy()) && child_alive(&mut proc_)
                        }
                        _ => false,
                    };
                    last_ok = healthy;
                    if healthy {
                        failures = 0;
                        if !applied {
                            match m.apply_system_dns(&dns, false).await {
                                Ok(svcs) => {
                                    applied = true;
                                    tracing::info!(services = ?svcs, "DNS blocking active");
                                }
                                Err(e) => tracing::error!(error = %e, "cannot switch system DNS"),
                            }
                        }
                        if relay.mode == Mode::Direct {
                            relay.direct_checked(true, 0);
                        } else if relay.mode == Mode::Relay && applied && verified != Some(true) {
                            verified = Some(m.system_dns_is_ours(&dns).await);
                        }
                        let (relay_active, message) = relay.report(dns.private_relay, applied, verified);
                        m.set_runtime(|r| {
                            r.failed_open = false;
                            r.message = message;
                            r.relay_active = relay_active;
                        });
                        if proc_.as_ref().is_some_and(|p| p.started.elapsed() >= t.stable_after) {
                            backoff = t.backoff_min;
                            if relay.mode == Mode::Relay {
                                relay.delay = t.trial_delay_min;
                            }
                        }
                        // New lists / new binary: restart to load them (hot reload is off).
                        if proc_.as_ref().is_some_and(|p| p.generation != self.generation()) {
                            tracing::info!("DNS lists or dnscrypt-proxy binary changed: restarting");
                            stop(&mut proc_, &pidfile).await;
                            next_spawn = Instant::now();
                        }
                        next_health = Instant::now() + match relay.mode {
                            Mode::Direct | Mode::Tor => t.health_interval,
                            Mode::Relay => t.relay_health_interval,
                        };
                    } else if relay.mode == Mode::Relay {
                        failures += 1;
                        tracing::warn!(failures, "dnscrypt-proxy health check failed in relay mode");
                        m.set_runtime(|r| r.relay_active = false);
                        let limit = if applied { RELAY_FALLBACK_AFTER } else { RELAY_FALLBACK_AFTER_COLD };
                        if failures >= limit {
                            tracing::warn!("private DNS relays do not answer: falling back to direct encrypted DNS");
                            relay.failed();
                            failures = 0;
                            // The system DNS stays on us: the proxy is back in Direct right away.
                            stop(&mut proc_, &pidfile).await;
                            next_spawn = Instant::now();
                            // Not applied: no query goes through us, the message would be wrong.
                            if applied {
                                m.set_runtime(|r| r.message = Some(MSG_RELAY_FALLBACK.into()));
                            }
                        }
                        next_health = Instant::now() + t.relay_health_retry;
                    } else if relay.mode == Mode::Tor && child_alive(&mut proc_) {
                        // Not a failure of the proxy: neither counted nor followed by the fail-open.
                        tracing::warn!("no answer through the Tor mode tunnel yet");
                        m.set_runtime(|r| r.message = Some(MSG_TOR_WAITING.into()));
                        next_health = Instant::now() + t.health_retry;
                    } else {
                        failures += 1;
                        tracing::warn!(failures, "dnscrypt-proxy health check failed");
                        relay.direct_checked(false, failures);
                        // Saved servers without `applied`: a previous run crashed while the system DNS
                        // pointed at us, the Mac has no DNS either.
                        if failures >= FAIL_OPEN_AFTER && (applied || m.has_saved_dns()) {
                            match m.restore_system_dns().await {
                                Ok(_) => {
                                    applied = false;
                                    m.set_runtime(|r| {
                                        r.failed_open = true;
                                        r.message = Some("dnscrypt-proxy ne répond pas : DNS d'origine restaurés (fail-open), nouvel essai automatique".into());
                                    });
                                }
                                Err(e) => tracing::error!(error = %e, "fail-open restore failed"),
                            }
                        }
                        next_health = Instant::now() + t.health_retry;
                    }
                }
                // Turned off but a service could not be restored: it still points at the stopped proxy.
                _ = tokio::time::sleep(t.network_poll), if !want && m.has_saved_dns() => {}
                _ = sleep_until(next_net), if applied => {
                    if let Err(e) = m.apply_system_dns(&dns, true).await {
                        tracing::warn!(error = %e, "network change pass failed");
                    }
                    if relay.mode == Mode::Relay {
                        // Also catches services changed by someone else: left alone, but reported.
                        verified = Some(m.system_dns_is_ours(&dns).await);
                        if last_ok {
                            let (relay_active, message) = relay.report(dns.private_relay, applied, verified);
                            m.set_runtime(|r| {
                                r.relay_active = relay_active;
                                r.message = message;
                            });
                        }
                    }
                    next_net = Instant::now() + t.network_poll;
                }
            }
        }

        if let Err(e) = m.restore_system_dns().await {
            tracing::error!(error = %e, "restoring system DNS at shutdown failed");
        }
        relay.abort_trial(&m).await;
        stop(&mut proc_, &pidfile).await;
        tracing::info!("DNS supervisor stopped");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::manager::tests::{fake_manager, PORT_53};
    use crate::packet::tests::make_response;
    use crate::system::FakeNet;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[test]
    fn last_log_line_refuses_links() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("dnscrypt-proxy.log");
        std::fs::write(
            &log,
            "first\n[FATAL] listen udp 127.0.0.1:53: bind: address already in use\n\n",
        )
        .unwrap();
        assert_eq!(
            last_log_line(d.path()).as_deref(),
            Some("[FATAL] listen udp 127.0.0.1:53: bind: address already in use")
        );
        let secret = d.path().join("secret");
        std::fs::write(&secret, "root-only line\n").unwrap();
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&secret, &log).unwrap();
        assert_eq!(last_log_line(d.path()), None, "symlink");
        std::fs::remove_file(&log).unwrap();
        std::fs::hard_link(&secret, &log).unwrap();
        assert_eq!(last_log_line(d.path()), None, "hard link");
        std::fs::remove_file(&log).unwrap();
        let c = std::ffi::CString::new(log.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(last_log_line(d.path()), None, "FIFO, without blocking");
    }

    /// Fake "proxy": the supervisor spawns a shell script; the DNS answers come from a UDP responder
    /// running in the test (listen address chosen by the test, port 53 is not needed for the probe path).
    #[tokio::test]
    async fn spawns_applies_and_restores_on_shutdown() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(d.path(), &[("Wi-Fi", &["192.168.1.1"])]);
        let m = Arc::new(m);
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // UDP responder on 127.0.0.1:<port>: apply_system_dns requires port 53, so the supervisor will log
        // the error but the health path is still exercised; use a listen on 127.0.0.1:53 only if free.
        let _port = PORT_53.lock().await;
        let Some(sock) = bind_53().await else {
            return; // not root / port busy: skip (covered by manager tests)
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&make_response(&buf[..n], 0), peer).await;
            }
        });
        let mut config = Config::default();
        config.dns.enabled = true;
        let (cfg_tx, cfg_rx) = watch::channel(config.clone());
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = tokio::spawn(DnsSupervisor::new(m.clone()).run(cfg_rx, sd_rx));
        for _ in 0..100 {
            if net.lock().unwrap().services["Wi-Fi"] == vec!["127.0.0.1".to_string()] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            net.lock().unwrap().services["Wi-Fi"],
            vec!["127.0.0.1".to_string()]
        );
        sd_tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(
            net.lock().unwrap().services["Wi-Fi"],
            vec!["192.168.1.1".to_string()]
        );
        drop(cfg_tx);
    }

    #[tokio::test]
    async fn query_log_is_drained_and_forwarded_lossily() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let mut text = String::new();
        for i in 0..10 {
            text.push_str(&format!(
                "time:1\thost:127.0.0.1\tmessage:Host{i}.Example.com.\ttype:A\treturn:PASS\n"
            ));
        }
        text.push_str(&"x".repeat(MAX_QUERY_LINE + 10));
        text.push_str("\ntime:1\tmessage:last.example.com\n");
        // Consumer never reads during the drain: the reader must still reach EOF (lossy, non-blocking).
        tokio::time::timeout(
            Duration::from_secs(5),
            drain_query_log(text.as_bytes(), Some(tx)),
        )
        .await
        .unwrap();
        assert_eq!(rx.recv().await.as_deref(), Some("host0.example.com"));
        assert_eq!(rx.recv().await.as_deref(), Some("host1.example.com"));
        assert!(
            rx.recv().await.is_none(),
            "the rest was dropped, sender gone"
        );
        drain_query_log(&b"time:1\tmessage:a.b\n"[..], None).await;
    }

    #[tokio::test]
    async fn disabled_config_restores_leftovers_and_exits_on_shutdown() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(d.path(), &[("Wi-Fi", &["127.0.0.1"])]);
        let mut s = crate::system::SavedDns::new();
        s.services.insert("Wi-Fi".into(), vec!["1.1.1.1".into()]);
        crate::system::write_saved(&m.saved_dns_path(), &s).unwrap();
        let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(Config::default()));
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = tokio::spawn(DnsSupervisor::new(Arc::new(m)).run(cfg_rx, sd_rx));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            net.lock().unwrap().services["Wi-Fi"],
            vec!["1.1.1.1".to_string()]
        );
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn refuses_non_loopback_listen_without_spawning() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(d.path(), &[("Wi-Fi", &["192.168.1.1"])]);
        let m = Arc::new(m);
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = Config::default();
        config.dns.enabled = true;
        config.dns.listen = "0.0.0.0:53".into();
        let (_cfg_tx, cfg_rx) = watch::channel(config.clone());
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = tokio::spawn(DnsSupervisor::new(m.clone()).run(cfg_rx, sd_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!m.pidfile_path().exists(), "no proxy spawned");
        let st = m.status(&config.dns).await;
        assert!(st.message.unwrap_or_default().contains("locale"));
        assert!(net.lock().unwrap().set_calls.is_empty());
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kills_a_stale_proxy_at_start() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        let m = Arc::new(m);
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::copy("/bin/sleep", &bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut orphan = tokio::process::Command::new(&bin)
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        crate::pidfile::write_pidfile(&m.pidfile_path(), orphan.id().unwrap()).unwrap();
        let (_cfg_tx, cfg_rx) = watch::channel(Config::default());
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = tokio::spawn(DnsSupervisor::new(m.clone()).run(cfg_rx, sd_rx));
        let status = tokio::time::timeout(Duration::from_secs(5), orphan.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(!status.success(), "stale proxy was signalled");
        assert!(!m.pidfile_path().exists());
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// 127.0.0.1:53, retried while the previous test releases it. The caller skips its test on `None`, which
    /// only happens without the privilege to bind: as root this panics instead, the test must really run.
    async fn bind_53() -> Option<tokio::net::UdpSocket> {
        for _ in 0..50 {
            if let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:53").await {
                return Some(s);
            }
            if !crate::trust::running_as_root() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("cannot bind 127.0.0.1:53 as root");
    }

    fn fast() -> Timings {
        let ms = Duration::from_millis;
        Timings {
            health_interval: ms(200),
            health_retry: ms(100),
            health_after_start: ms(200),
            probe_timeout: ms(300),
            backoff_min: ms(100),
            relay_health_interval: ms(100),
            relay_health_retry: ms(100),
            trial_delay_min: ms(200),
            trial_delay_max: ms(400),
            trial_timeout: ms(1500),
            trial_poll: ms(100),
            network_poll: ms(200),
            ..Timings::default()
        }
    }

    /// Fake proxy: records `<pid> <mode> <listen port>` of the main proxy / of the trial (told apart by
    /// their config file) and every start, then runs `$end`.
    fn install_fake_proxy(m: &DnsManager, end: &str) {
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        let script = r#"#!/bin/sh
case "$2" in *relay-check.toml) kind=trial ;; *) kind=main ;; esac
if grep -q '^\[anonymized_dns\]' "$2"; then mode=relay
elif grep -q '^offline_mode = true' "$2"; then mode=tor; else mode=direct; fi
port=$(sed -n 's/^listen_addresses = .*:\([0-9]*\)".*/\1/p' "$2")
echo "$kind $mode" >> starts
echo "$$ $mode $port" > "$kind.tmp" && mv "$kind.tmp" "$kind"
"#;
        std::fs::write(&bin, format!("{script}{end}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// (pid, mode, port) written by the fake proxy.
    fn marker(dir: &Path, kind: &str) -> Option<(i32, String, u16)> {
        let s = std::fs::read_to_string(dir.join(kind)).ok()?;
        let mut w = s.split_whitespace();
        Some((
            w.next()?.parse().ok()?,
            w.next()?.to_string(),
            w.next()?.parse().ok()?,
        ))
    }

    /// Answers on the port of each trial proxy, as the relays would: only when `up`.
    async fn serve_trials(dir: PathBuf, up: Arc<AtomicBool>) {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let Some((pid, _, port)) = marker(&dir, "trial") else {
                continue;
            };
            let Ok(sock) = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await else {
                continue;
            };
            let mut buf = [0u8; 512];
            while marker(&dir, "trial").is_some_and(|t| t.0 == pid) {
                let recv =
                    tokio::time::timeout(Duration::from_millis(20), sock.recv_from(&mut buf));
                if let Ok(Ok((n, peer))) = recv.await {
                    if up.load(Ordering::SeqCst) {
                        let _ = sock.send_to(&make_response(&buf[..n], 0), peer).await;
                    }
                }
            }
        }
    }

    /// Answers on :53 for the current main proxy; SERVFAIL without network, and in relay mode while the
    /// relays are down.
    async fn serve_main(
        sock: tokio::net::UdpSocket,
        m: Arc<DnsManager>,
        up: Arc<AtomicBool>,
        network: Arc<AtomicBool>,
    ) {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Some((pid, mode, _)) = marker(&m.dns_dir(), "main") else {
                continue;
            };
            if crate::pidfile::read_pidfile(&m.pidfile_path()) != Some(pid) {
                continue; // the marker of the previous proxy
            }
            let ok =
                network.load(Ordering::SeqCst) && (mode != "relay" || up.load(Ordering::SeqCst));
            let resp = make_response(&buf[..n], if ok { 0 } else { 2 });
            let _ = sock.send_to(&resp, peer).await;
        }
    }

    /// A running supervisor with fake proxies, resolvers and relays.
    struct Rig {
        m: Arc<DnsManager>,
        net: Arc<Mutex<FakeNet>>,
        relays_up: Arc<AtomicBool>,
        network: Arc<AtomicBool>,
        config: Config,
        cfg_tx: watch::Sender<Config>,
        sd_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        _servers: JoinSet<()>,
        _dir: tempfile::TempDir,
        _port: tokio::sync::MutexGuard<'static, ()>,
    }

    impl Rig {
        async fn start(private_relay: bool, relays_up: bool) -> Option<Rig> {
            Self::start_with(private_relay, relays_up, true, fast(), |_, _| ()).await
        }

        /// `prepare` runs before the supervisor.
        async fn start_with(
            private_relay: bool,
            relays_up: bool,
            network: bool,
            timings: Timings,
            prepare: impl FnOnce(&DnsManager, &mut FakeNet),
        ) -> Option<Rig> {
            let port = PORT_53.lock().await;
            let sock = bind_53().await?;
            let d = tempfile::tempdir().unwrap();
            let (m, net) = fake_manager(d.path(), &[("Wi-Fi", &["192.168.1.1"])]);
            let m = Arc::new(m);
            install_fake_proxy(&m, "exec sleep 60");
            prepare(&m, &mut net.lock().unwrap());
            let network = Arc::new(AtomicBool::new(network));
            let relays_up = Arc::new(AtomicBool::new(relays_up));
            let mut servers = JoinSet::new();
            servers.spawn(serve_main(
                sock,
                m.clone(),
                relays_up.clone(),
                network.clone(),
            ));
            servers.spawn(serve_trials(m.dns_dir(), relays_up.clone()));
            let mut config = Config::default();
            config.dns.enabled = true;
            config.dns.private_relay = private_relay;
            let (cfg_tx, cfg_rx) = watch::channel(config.clone());
            let (sd_tx, sd_rx) = watch::channel(false);
            let sup = DnsSupervisor::with_timings(m.clone(), timings);
            let task = tokio::spawn(sup.run(cfg_rx, sd_rx));
            Some(Rig {
                m,
                net,
                relays_up,
                network,
                config,
                cfg_tx,
                sd_tx,
                task,
                _servers: servers,
                _dir: d,
                _port: port,
            })
        }

        fn set_relays(&self, up: bool) {
            self.relays_up.store(up, Ordering::SeqCst);
        }

        fn set_network(&self, up: bool) {
            self.network.store(up, Ordering::SeqCst);
        }

        fn set_private_relay(&mut self, on: bool) {
            self.config.dns.private_relay = on;
            self.cfg_tx.send_replace(self.config.clone());
        }

        fn set_tor(&mut self, on: bool) {
            self.config.tor.enabled = on;
            self.cfg_tx.send_replace(self.config.clone());
        }

        async fn status(&self) -> pb_core::model::DnsStatus {
            self.m.status(&self.config.dns).await
        }

        async fn wait_status(
            &self,
            what: &str,
            ok: impl Fn(&pb_core::model::DnsStatus) -> bool,
        ) -> pb_core::model::DnsStatus {
            for _ in 0..400 {
                let st = self.status().await;
                if ok(&st) {
                    return st;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!(
                "never: {what}; {:?}; {:?}",
                self.status().await,
                self.starts()
            );
        }

        /// Every proxy start so far: `main relay`, `main direct`, `trial relay`.
        fn starts(&self) -> Vec<String> {
            std::fs::read_to_string(self.m.dns_dir().join("starts"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        fn applied(&self) -> bool {
            self.net.lock().unwrap().services["Wi-Fi"] == ["127.0.0.1"]
        }

        /// The system DNS was switched to us once and never moved since.
        fn assert_dns_never_left(&self) {
            assert!(self.applied());
            let calls = self.net.lock().unwrap().set_calls.clone();
            assert_eq!(calls.len(), 1, "{calls:?}");
        }

        async fn shutdown(self) {
            self.sd_tx.send_replace(true);
            tokio::time::timeout(Duration::from_secs(5), self.task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                self.net.lock().unwrap().services["Wi-Fi"],
                ["192.168.1.1"],
                "original DNS back"
            );
        }
    }

    async fn assert_dies(pid: i32) {
        for _ in 0..200 {
            // SAFETY: signal 0 only checks for existence.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("process {pid} still running");
    }

    /// Cold start with dead relays: DNS works in direct mode, and the status does not claim a relay.
    #[tokio::test]
    async fn relay_down_falls_back_to_direct() {
        let Some(rig) = Rig::start(true, false).await else {
            return;
        };
        let st = rig
            .wait_status("DNS applied in direct mode", |s| {
                s.running && !s.managed_services.is_empty()
            })
            .await;
        assert!(rig.applied());
        assert!(st.private_relay && !st.relay_active && !st.failed_open);
        assert_eq!(st.message.as_deref(), Some(MSG_RELAY_FALLBACK));
        assert_eq!(rig.starts()[..2], ["main relay", "main direct"]);
        // Trials run and fail: still direct, message kept, DNS untouched, main proxy not restarted.
        let main = marker(&rig.m.dns_dir(), "main").unwrap();
        for _ in 0..100 {
            if rig.starts().iter().filter(|s| *s == "trial relay").count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let starts = rig.starts();
        assert!(starts.len() >= 4, "two trials: {starts:?}");
        assert!(starts[2..].iter().all(|s| s == "trial relay"), "{starts:?}");
        assert_eq!(marker(&rig.m.dns_dir(), "main").unwrap(), main);
        let st = rig.status().await;
        assert!(!st.relay_active);
        assert_eq!(st.message.as_deref(), Some(MSG_RELAY_FALLBACK));
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn healthy_relay_is_active_then_falls_back_and_comes_back() {
        let Some(rig) = Rig::start(true, true).await else {
            return;
        };
        let st = rig.wait_status("relay active", |s| s.relay_active).await;
        assert_eq!(st.message, None);
        assert_eq!(rig.starts(), ["main relay"], "cold start needs no trial");

        rig.set_relays(false);
        rig.wait_status("fallback", |s| {
            !s.relay_active && s.message.as_deref() == Some(MSG_RELAY_FALLBACK)
        })
        .await;
        rig.wait_status("direct healthy", |_| {
            rig.starts().iter().any(|s| s == "trial relay")
        })
        .await;
        assert_eq!(
            rig.starts()[..3],
            ["main relay", "main direct", "trial relay"]
        );

        rig.set_relays(true);
        let st = rig.wait_status("relay back", |s| s.relay_active).await;
        assert_eq!(st.message, None);
        let starts = rig.starts();
        assert_eq!(starts[starts.len() - 2..], ["trial relay", "main relay"]);
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn relay_proxy_exit_falls_back_at_once() {
        let Some(rig) = Rig::start(true, true).await else {
            return;
        };
        rig.wait_status("relay active", |s| s.relay_active).await;
        rig.set_relays(false);
        let (pid, _, _) = marker(&rig.m.dns_dir(), "main").unwrap();
        // SAFETY: plain signal to our own fake proxy.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        rig.wait_status("direct", |s| {
            !s.relay_active && rig.starts().get(1).is_some_and(|s| s == "main direct")
        })
        .await;
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn switching_on_while_applied_checks_the_relays_first() {
        let Some(mut rig) = Rig::start(false, false).await else {
            return;
        };
        let st = rig
            .wait_status("applied", |s| {
                s.running && !s.managed_services.is_empty() && s.message.is_none()
            })
            .await;
        assert!(!st.private_relay && !st.relay_active);
        let main = marker(&rig.m.dns_dir(), "main").unwrap();

        rig.set_private_relay(true);
        rig.wait_status("checking", |s| {
            assert!(!s.relay_active);
            s.message.as_deref() == Some(MSG_RELAY_CHECKING)
        })
        .await;
        rig.wait_status("first trial failed", |s| {
            assert!(!s.relay_active);
            s.message.as_deref() == Some(MSG_RELAY_FALLBACK)
        })
        .await;
        assert_eq!(marker(&rig.m.dns_dir(), "main").unwrap(), main);
        assert!(!rig.starts().iter().any(|s| s == "main relay"));

        rig.set_relays(true);
        rig.wait_status("relay active", |s| s.relay_active).await;
        rig.assert_dns_never_left();

        rig.set_private_relay(false);
        rig.wait_status("direct again", |s| {
            !s.relay_active
                && s.message.is_none()
                && marker(&rig.m.dns_dir(), "main").unwrap().1 == "direct"
        })
        .await;
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn trial_proxy_is_killed_on_switch_off_and_shutdown() {
        let Some(mut rig) = Rig::start(false, false).await else {
            return;
        };
        rig.wait_status("applied", |s| !s.managed_services.is_empty())
            .await;
        let dir = rig.m.dns_dir();
        let pidfile = rig.m.relay_check_pidfile_path();
        rig.set_private_relay(true);
        rig.wait_status("a trial runs", |_| marker(&dir, "trial").is_some())
            .await;
        let (first, _, _) = marker(&dir, "trial").unwrap();
        rig.set_private_relay(false);
        assert_dies(first).await;
        assert!(!pidfile.exists());

        rig.set_private_relay(true);
        rig.wait_status("another trial runs", |_| {
            marker(&dir, "trial").is_some_and(|t| t.0 != first)
        })
        .await;
        let (second, _, _) = marker(&dir, "trial").unwrap();
        rig.sd_tx.send(true).unwrap();
        assert_dies(second).await;
        rig.shutdown().await;
        assert!(!pidfile.exists());
    }

    /// Another local program answering on the port cannot pass for a working relay.
    #[tokio::test]
    async fn trial_needs_a_living_proxy() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        let m = Arc::new(m);
        let mut servers = JoinSet::new();
        servers.spawn(serve_trials(m.dns_dir(), Arc::new(AtomicBool::new(true))));
        install_fake_proxy(&m, "exec sleep 60");
        assert_eq!(relay_trial(m.clone(), fast()).await, Ok(()));
        let (pid, mode, port) = marker(&m.dns_dir(), "trial").unwrap();
        assert_eq!(mode, "relay");
        assert_ne!(port, 53);
        assert_dies(pid).await;
        assert!(!m.relay_check_pidfile_path().exists());

        std::fs::remove_file(m.proxy_binary()).unwrap();
        install_fake_proxy(&m, "exit 0");
        assert!(relay_trial(m.clone(), fast()).await.is_err());
        let starts = std::fs::read_to_string(m.dns_dir().join("starts")).unwrap();
        assert_eq!(starts.lines().count(), 1 + TRIAL_TRIES as usize);

        // Exits twice (port taken), then runs: not a relay failure.
        std::fs::remove_file(m.proxy_binary()).unwrap();
        std::fs::remove_file(m.dns_dir().join("starts")).unwrap();
        install_fake_proxy(&m, "[ $(wc -l < starts) -lt 3 ] && exit 0\nexec sleep 60");
        assert_eq!(relay_trial(m.clone(), fast()).await, Ok(()));
    }

    #[tokio::test]
    async fn relay_active_needs_every_service() {
        let rig = Rig::start_with(true, true, true, fast(), |_, net| {
            net.services.insert("Ethernet".into(), vec![]);
            net.fail_set_for.insert("Ethernet".into());
        })
        .await;
        let Some(rig) = rig else { return };
        let partial = |s: &pb_core::model::DnsStatus| {
            assert!(!s.relay_active);
            s.message.as_deref() == Some(MSG_RELAY_PARTIAL)
        };
        rig.wait_status("one service of two", partial).await;
        assert!(rig.applied());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!rig.status().await.relay_active);

        // The failed service is retried by the periodic pass.
        rig.net.lock().unwrap().fail_set_for.clear();
        let st = rig.wait_status("relay active", |s| s.relay_active).await;
        assert_eq!(st.message, None);
        assert_eq!(rig.starts(), ["main relay"]);

        // A VPN app takes a service over: left alone, but no longer claimed.
        let theirs = vec!["10.8.0.1".to_string()];
        rig.net
            .lock()
            .unwrap()
            .services
            .insert("Ethernet".into(), theirs.clone());
        rig.wait_status("noticed", |s| {
            !s.relay_active && s.message.as_deref() == Some(MSG_RELAY_PARTIAL)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(rig.net.lock().unwrap().services["Ethernet"], theirs);
        assert!(!rig.status().await.relay_active);
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn relay_active_needs_the_effective_resolver() {
        let Some(rig) = Rig::start(true, true).await else {
            return;
        };
        rig.wait_status("relay active", |s| s.relay_active).await;
        rig.net.lock().unwrap().effective = Some(vec!["10.2.0.1".into()]);
        rig.wait_status("VPN noticed", |s| {
            !s.relay_active && s.message.as_deref() == Some(MSG_RELAY_PARTIAL)
        })
        .await;
        rig.net.lock().unwrap().effective = None;
        rig.wait_status("VPN gone", |s| s.relay_active && s.message.is_none())
            .await;
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn failed_restore_is_retried_when_turned_off() {
        let Some(mut rig) = Rig::start(false, true).await else {
            return;
        };
        for _ in 0..400 {
            if rig.applied() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(rig.applied());
        rig.net.lock().unwrap().fail_set = true;
        rig.config.dns.enabled = false;
        rig.cfg_tx.send_replace(rig.config.clone());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(rig.applied(), "still refused");
        rig.net.lock().unwrap().fail_set = false;
        for _ in 0..400 {
            if !rig.applied() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(rig.net.lock().unwrap().services["Wi-Fi"], ["192.168.1.1"]);
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn says_when_the_system_dns_cannot_be_switched() {
        let rig = Rig::start_with(true, false, true, fast(), |_, net| net.fail_set = true).await;
        let Some(rig) = rig else { return };
        let st = rig
            .wait_status("message", |s| s.message.as_deref() == Some(MSG_NOT_APPLIED))
            .await;
        assert!(!st.relay_active && !rig.applied());
        rig.net.lock().unwrap().fail_set = false;
        rig.wait_status("applied in direct mode", |s| {
            s.message.as_deref() == Some(MSG_RELAY_FALLBACK)
        })
        .await;
        assert!(rig.applied());
        rig.shutdown().await;
    }

    /// Without network the relays are not to blame: checked as soon as Direct works, not after the delay.
    #[tokio::test]
    async fn network_outage_does_not_demote_the_relay() {
        let timings = Timings {
            trial_delay_min: Duration::from_secs(600),
            trial_delay_max: Duration::from_secs(1800),
            ..fast()
        };
        let Some(rig) = Rig::start_with(true, true, true, timings, |_, _| ()).await else {
            return;
        };
        rig.wait_status("relay active", |s| s.relay_active).await;
        rig.set_network(false);
        rig.wait_status("fail-open", |s| s.failed_open && !s.relay_active)
            .await;
        assert_eq!(rig.starts(), ["main relay", "main direct"]);
        rig.set_network(true);
        rig.wait_status("relay active again", |s| s.relay_active)
            .await;
        assert_eq!(rig.starts()[2..], ["trial relay", "main relay"]);
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn tor_mode_restarts_the_proxy_both_ways() {
        let Some(mut rig) = Rig::start(false, false).await else {
            return;
        };
        rig.wait_status("applied", |s| {
            !s.managed_services.is_empty() && s.message.is_none()
        })
        .await;
        rig.set_tor(true);
        let st = rig
            .wait_status("Tor mode", |s| s.message.as_deref() == Some(MSG_TOR))
            .await;
        assert!(st.running && !st.relay_active && !st.failed_open);
        assert_eq!(rig.starts(), ["main direct", "main tor"]);
        assert_eq!(
            std::fs::read_to_string(rig.m.dns_dir().join(crate::FORWARDING_RULES_FILE)).unwrap(),
            ". 127.0.0.1:17053\n"
        );
        rig.set_tor(false);
        rig.wait_status("direct again", |s| s.running && s.message.is_none())
            .await;
        assert_eq!(rig.starts(), ["main direct", "main tor", "main direct"]);
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn tor_mode_never_tries_the_relays() {
        // Enabled while a trial is running, the relay being asked for.
        let Some(mut rig) = Rig::start(false, false).await else {
            return;
        };
        rig.wait_status("applied", |s| !s.managed_services.is_empty())
            .await;
        let dir = rig.m.dns_dir();
        rig.set_private_relay(true);
        rig.wait_status("a trial runs", |_| marker(&dir, "trial").is_some())
            .await;
        let (trial, _, _) = marker(&dir, "trial").unwrap();
        rig.set_tor(true);
        rig.wait_status("Tor mode", |s| s.message.as_deref() == Some(MSG_TOR))
            .await;
        assert_dies(trial).await;
        rig.set_relays(true);
        let starts = rig.starts();
        assert_eq!(starts.last().unwrap(), "main tor");
        // The relay switch changes nothing meanwhile, well past every trial delay.
        rig.set_private_relay(false);
        tokio::time::sleep(Duration::from_millis(500)).await;
        rig.set_private_relay(true);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let st = rig.status().await;
        assert!(st.running && st.private_relay && !st.relay_active);
        assert_eq!(st.message.as_deref(), Some(MSG_TOR));
        assert_eq!(rig.starts(), starts);

        // Back to normal: Direct, a trial, then the relay.
        rig.set_tor(false);
        rig.wait_status("relay active", |s| s.relay_active).await;
        assert_eq!(
            rig.starts()[starts.len()..],
            ["main direct", "trial relay", "main relay"]
        );
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    /// sing-box not ready yet: the proxy is left alone, and used as soon as it answers.
    #[tokio::test]
    async fn tor_mode_waits_for_sing_box_without_restarting() {
        let Some(mut rig) = Rig::start(true, true).await else {
            return;
        };
        rig.wait_status("relay active", |s| s.relay_active).await;
        rig.set_network(false);
        rig.set_tor(true);
        rig.wait_status("waiting", |s| s.message.as_deref() == Some(MSG_TOR_WAITING))
            .await;
        // Many more failed probes than `FAIL_OPEN_AFTER`: the system DNS stays on us.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let st = rig.status().await;
        assert!(!st.failed_open);
        assert_eq!(st.message.as_deref(), Some(MSG_TOR_WAITING));
        rig.assert_dns_never_left();
        rig.set_network(true);
        rig.wait_status("Tor mode", |s| s.message.as_deref() == Some(MSG_TOR))
            .await;
        assert_eq!(rig.starts(), ["main relay", "main tor"]);
        rig.assert_dns_never_left();
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn tor_mode_fails_open_when_the_proxy_is_dead() {
        let Some(mut rig) = Rig::start(false, false).await else {
            return;
        };
        rig.set_tor(true);
        rig.wait_status("Tor mode", |s| s.message.as_deref() == Some(MSG_TOR))
            .await;
        assert!(rig.applied());
        std::fs::remove_file(rig.m.proxy_binary()).unwrap();
        install_fake_proxy(&rig.m, "exit 1");
        let (pid, _, _) = marker(&rig.m.dns_dir(), "main").unwrap();
        // SAFETY: plain signal to our own fake proxy.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        rig.wait_status("fail-open", |s| s.failed_open).await;
        assert!(!rig.applied());

        std::fs::remove_file(rig.m.proxy_binary()).unwrap();
        install_fake_proxy(&rig.m, "exec sleep 60");
        rig.wait_status("Tor mode again", |s| {
            !s.failed_open && s.message.as_deref() == Some(MSG_TOR)
        })
        .await;
        assert!(rig.applied());
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn config_change_interrupts_a_silent_probe() {
        let timings = Timings {
            probe_timeout: Duration::from_secs(600),
            ..fast()
        };
        let Some(mut rig) = Rig::start_with(false, false, true, timings, |_, _| ()).await else {
            return;
        };
        rig.wait_status("applied", |s| !s.managed_services.is_empty())
            .await;
        // Without its marker the fake proxy says nothing: the next probe hangs.
        std::fs::remove_file(rig.m.dns_dir().join("main")).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        rig.set_tor(true);
        let tor = rig.wait_status("Tor mode", |s| s.message.as_deref() == Some(MSG_TOR));
        tokio::time::timeout(Duration::from_secs(20), tor)
            .await
            .unwrap();
        rig.shutdown().await;
    }

    /// The previous daemon crashed with the system DNS on the proxy, which never answers now.
    #[tokio::test]
    async fn crash_leftover_is_restored_when_the_proxy_never_answers() {
        for private_relay in [false, true] {
            let rig = Rig::start_with(private_relay, true, false, fast(), |m, net| {
                net.services
                    .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
                let mut s = crate::system::SavedDns::new();
                s.services
                    .insert("Wi-Fi".into(), vec!["192.168.1.1".into()]);
                crate::system::write_saved(&m.saved_dns_path(), &s).unwrap();
            })
            .await;
            let Some(rig) = rig else { return };
            rig.wait_status("fail-open", |s| s.failed_open).await;
            assert_eq!(rig.net.lock().unwrap().services["Wi-Fi"], ["192.168.1.1"]);
            assert_eq!(rig.starts(), ["main direct"], "the Mac depends on it");
            rig.set_network(true);
            rig.wait_status("applied again", |s| !s.failed_open).await;
            assert!(rig.applied());
            rig.shutdown().await;
        }
    }

    #[test]
    fn trial_delay_doubles_up_to_the_maximum() {
        let mut r = Relay::new(Timings::default());
        r.switch_on(false);
        assert_eq!((r.mode, r.trial_at), (Mode::Relay, None));
        let mut delays = Vec::new();
        for _ in 0..7 {
            delays.push(r.delay.as_secs());
            r.failed();
        }
        assert_eq!(delays, [60, 120, 240, 480, 960, 1800, 1800]);
        // Outage: the delay is back to its value before the fallback, once.
        r.switch_on(false);
        r.failed();
        r.direct_checked(false, 1);
        assert_eq!(r.delay.as_secs(), 120, "one failure is not enough");
        r.direct_checked(false, 2);
        assert_eq!(r.delay.as_secs(), 60);
        assert!(r.trial_at.unwrap() <= Instant::now());
        r.failed();
        r.direct_checked(false, 3);
        assert_eq!(r.delay.as_secs(), 120, "a failed trial counts");
        assert_eq!(r.mode, Mode::Direct);
        r.switch_on(true);
        assert_eq!((r.mode, r.delay.as_secs()), (Mode::Direct, 60));
        assert_eq!(r.message(true).as_deref(), Some(MSG_RELAY_CHECKING));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kills_a_stale_trial_proxy_at_start() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        let m = Arc::new(m);
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::copy("/bin/sleep", &bin).unwrap();
        let mut orphan = tokio::process::Command::new(&bin)
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        crate::pidfile::write_pidfile(&m.relay_check_pidfile_path(), orphan.id().unwrap()).unwrap();
        let (_cfg_tx, cfg_rx) = watch::channel(Config::default());
        let (sd_tx, sd_rx) = watch::channel(false);
        let task = tokio::spawn(DnsSupervisor::new(m.clone()).run(cfg_rx, sd_rx));
        let status = tokio::time::timeout(Duration::from_secs(5), orphan.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(!status.success());
        sd_tx.send(true).unwrap();
        task.await.unwrap();
        assert!(!m.relay_check_pidfile_path().exists());
    }
}
