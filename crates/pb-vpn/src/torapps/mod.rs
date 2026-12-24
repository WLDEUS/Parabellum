//! Tor mode for chosen applications (contract: docs/TOR-MODE.md): [`TorApps`] holds the pf rules, runs the Tor client
//! and sing-box, and sends the chosen applications into Tor with no direct way out.
//!
//! - [`TorApps::enable`]: record and rules first ([`guard`]), then the Tor client ([`client`]), then sing-box
//!   ([`config`]), then the rules with its TUN. From there the mode is "proven": only [`TorApps::disable`] opens the
//!   network again. A first activation that does not get there in [`FIRST_START_TIMEOUT`] is undone.
//! - Whatever stops afterwards is started again, for ever, with a growing delay. Without sing-box the whole
//!   Mac is offline; without the Tor client only the chosen applications are.
//! - A stop of the daemon leaves the rules. The next one puts them back first ([`recover`]).
//!
//! ```text
//! recover_tor_guard(&paths, tor_enabled).await;           // first thing at startup, see its documentation
//! let tor = TorApps::new(&paths, &cli_binary, hooks);
//! tokio::spawn(tor.clone().run(shutdown_rx));
//! tor.enable(&config.tor.apps).await;                     // at startup too, if enabled
//! ```

pub mod apps;
pub mod client;
pub mod config;
pub(crate) mod guard;
#[cfg(test)]
mod tests;
mod webkit;

pub use guard::ANCHOR;

use crate::runner::{
    is_recorded_running, record_pid, stop_stale, RunnerState, SingBoxRunner, PID_FILE,
};
use crate::sys::{ProcessHandle, RealSystem, System, CMD_TIMEOUT, LSOF, PS, SCUTIL};
use crate::vpnkey::create::random_hex128;
use crate::{scutil, NetAlert, VpnError};
use apps::{Facts, Known, Process, TorApp};
use client::{clean_text, ClientLauncher, ClientStatus, SandboxedClient};
use guard::Guard;
use pb_core::config::TOR_MAX_APPS;
use pb_core::model::{Severity, TorAppInfo, TorState, TorStatus, TorUncovered, VpnState};
use pb_core::paths::Paths;
use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use webkit::{Budget, Stamp};

/// The first activation must open the tunnel within this delay, else it is undone.
pub const FIRST_START_TIMEOUT: Duration = Duration::from_secs(45);
const STEP: Duration = Duration::from_secs(1);
/// Search for programs started outside the bundles.
const SCAN_EVERY: Duration = Duration::from_secs(5);
const CHECK_RULES_EVERY: Duration = Duration::from_secs(5);
const RULES_RETRY: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A process that ran this long starts again without delay.
const STABLE: Duration = Duration::from_secs(60);
/// Failures in a row before an alert.
const ALERT_AFTER: u32 = 3;
const RULES_ALERT_AFTER: u32 = 2;
const MAX_ALERTED: usize = 256;
const MAX_CLIENT_LOG: u64 = 1024 * 1024;
const CLIENT_LOG: &str = "tor-client.log";
const CLIENT_PID_FILE: &str = "tor-client.pid";
const TUN_IP: &str = "198.18.0.1";
const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
const KILLALL: &str = "/usr/bin/killall";

/// What the service needs from the daemon. Called in the middle of a step: must not call [`TorApps`] back, but for
/// [`TorApps::status`].
pub trait TorHooks: Send + Sync + 'static {
    /// Status changed: push it to subscribed clients.
    fn status_changed(&self, status: &TorStatus);
    /// Raise an alert (sent once per uncovered program and per outage; deduplicated on `key` besides).
    fn alert(&self, alert: NetAlert);
}

/// Folder of the Tor mode's sing-box (configuration, log, pid files): not the VPN's, whose files have the same
/// names.
fn engine_dir(vpn_dir: &Path) -> PathBuf {
    vpn_dir.join("tor")
}

/// Startup, before anything else: the rules of a mode that has worked are put back, `enabled` or not. Those of an
/// activation interrupted before its end are only with `enabled`, otherwise they are removed, as after a release. What
/// a previous daemon left running is stopped, but not a sing-box that would be all that is left to protect.
pub async fn recover(sys: Arc<dyn System>, vpn_dir: &Path, enabled: bool) {
    if !sys.is_macos() {
        return;
    }
    let mut guard = Guard::new(sys.clone(), vpn_dir);
    let mut closed = true;
    if guard.load() {
        let keep = guard.proven() || (enabled && guard.armed());
        closed = !keep;
        for _ in 0..3 {
            let res = if keep {
                guard.apply(None).await
            } else {
                guard.release().await
            };
            match res {
                Ok(()) => {
                    closed = true;
                    break;
                }
                Err(e) => tracing::error!(error = %e, keep, "Tor guard recovery"),
            }
        }
    }
    if closed {
        stop_leftovers(sys.as_ref(), &engine_dir(vpn_dir)).await;
    }
}

/// Uninstallation: give the network back.
pub(crate) async fn release(sys: Arc<dyn System>, vpn_dir: &Path) -> Result<(), VpnError> {
    if !sys.is_macos() {
        return Ok(());
    }
    let mut guard = Guard::new(sys.clone(), vpn_dir);
    guard.load();
    // Also without a record, to be safe.
    guard.release().await?;
    stop_leftovers(sys.as_ref(), &engine_dir(vpn_dir)).await;
    Ok(())
}

async fn stop_leftovers(sys: &dyn System, dir: &Path) {
    stop_stale(sys, &dir.join(PID_FILE)).await;
    stop_stale(sys, &dir.join(CLIENT_PID_FILE)).await;
}

/// Restarts of one process.
#[derive(Default)]
struct Retry {
    failures: u32,
    next: Option<Instant>,
    started: Option<Instant>,
}

impl Retry {
    fn due(&self) -> bool {
        self.next.is_none_or(|t| Instant::now() >= t)
    }

    fn started(&mut self) {
        self.started = Some(Instant::now());
    }

    fn failed(&mut self) {
        self.settle();
        self.started = None;
        self.failures = self.failures.saturating_add(1);
        let delay = Duration::from_secs(1 << (self.failures - 1).min(6)).min(BACKOFF_MAX);
        self.next = Some(Instant::now() + delay);
    }

    /// Forget the failures of a process that has been running for long enough.
    fn settle(&mut self) {
        if self.started.is_some_and(|t| t.elapsed() >= STABLE) {
            self.failures = 0;
        }
    }
}

struct Runtime {
    /// On: every step works towards the tunnel.
    wanted: bool,
    /// The first activation was undone but the rules could not be removed.
    release_pending: bool,
    /// Why the mode is not running, or what is wrong while it is.
    message: Option<String>,
    guard: Guard,
    rules_error: Option<String>,
    rules_retry: Option<Instant>,
    rules_checked: Instant,
    rules_failures: u32,
    /// Undo the activation then, unless the tunnel has opened.
    deadline: Option<Instant>,
    apps: Vec<TorApp>,
    next_slot: u32,
    known: Known,
    /// Running processes and what the disks say of them and of the applications.
    facts: Option<tokio::task::JoinHandle<(Option<Vec<Process>>, Facts)>>,
    /// Search for WebKit in the applications updated meanwhile.
    analysis: Option<tokio::task::JoinHandle<Vec<Analysed>>>,
    /// sing-box runs with outdated settings.
    outdated: bool,
    /// What a previous daemon left running is stopped.
    cleaned: bool,
    /// Held open while the mode is on, so that no other program can take the port.
    socket: Option<TcpListener>,
    client: Option<Box<dyn ProcessHandle>>,
    client_retry: Retry,
    client_error: Option<String>,
    runner: SingBoxRunner,
    /// sing-box was started and has not been seen dead yet.
    engine_on: bool,
    engine_retry: Retry,
    engine_error: Option<String>,
    engine_alerted: bool,
    /// TUN of the running sing-box.
    interface: Option<String>,
    was_connected: bool,
    scanned: Option<Instant>,
    uncovered: Vec<TorUncovered>,
    alerted: HashSet<String>,
}

/// Path, state of the bundle, use of WebKit.
type Analysed = (PathBuf, Stamp, bool);

pub struct TorApps {
    sys: Arc<dyn System>,
    hooks: Arc<dyn TorHooks>,
    launcher: Arc<dyn ClientLauncher>,
    singbox: PathBuf,
    /// Our dnscrypt-proxy (path shared with `pb_dns::proxy_binary`).
    dns_proxy: PathBuf,
    /// Root-only files of sing-box and log of the Tor client.
    dir: PathBuf,
    rt: tokio::sync::Mutex<Runtime>,
    status: std::sync::Mutex<TorStatus>,
    wake: Notify,
    /// Counts the calls that turn the mode off: an activation prepared before one of them is dropped.
    stops: AtomicU64,
}

impl TorApps {
    /// `engine`: the `parabellum` binary, which holds the Tor client.
    pub fn new(paths: &Paths, engine: &Path, hooks: Arc<dyn TorHooks>) -> Arc<Self> {
        let launcher = Arc::new(SandboxedClient::new(engine, &paths.tor_dir()));
        Self::with_system(paths, launcher, hooks, Arc::new(RealSystem::new()))
    }

    /// Same with another Tor client and [`System`] (tests).
    pub fn with_system(
        paths: &Paths,
        launcher: Arc<dyn ClientLauncher>,
        hooks: Arc<dyn TorHooks>,
        sys: Arc<dyn System>,
    ) -> Arc<Self> {
        let vpn_dir = paths.vpn_dir();
        let dir = engine_dir(&vpn_dir);
        Arc::new(Self {
            rt: tokio::sync::Mutex::new(Runtime {
                wanted: false,
                release_pending: false,
                message: None,
                guard: Guard::new(sys.clone(), &vpn_dir),
                rules_error: None,
                rules_retry: None,
                rules_checked: Instant::now(),
                rules_failures: 0,
                deadline: None,
                apps: vec![],
                next_slot: 0,
                known: Known::default(),
                facts: None,
                analysis: None,
                outdated: false,
                cleaned: false,
                socket: None,
                client: None,
                client_retry: Retry::default(),
                client_error: None,
                runner: SingBoxRunner::new(sys.clone(), &dir).with_tun_address(TUN_IP),
                engine_on: false,
                engine_retry: Retry::default(),
                engine_error: None,
                engine_alerted: false,
                interface: None,
                was_connected: false,
                scanned: None,
                uncovered: vec![],
                alerted: HashSet::new(),
            }),
            sys,
            hooks,
            launcher,
            singbox: crate::singbox_binary(paths),
            dns_proxy: paths
                .components_dir()
                .join("dnscrypt-proxy")
                .join("dnscrypt-proxy"),
            dir,
            status: std::sync::Mutex::new(TorStatus::default()),
            wake: Notify::new(),
            stops: AtomicU64::new(0),
        })
    }

    /// Main loop until shutdown. Leaves the rules in place.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            let busy = {
                let mut rt = self.rt.lock().await;
                self.step(&mut rt).await;
                rt.wanted || rt.release_pending
            };
            tokio::select! {
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(STEP), if busy => {}
            }
        }
        self.shutdown().await;
    }

    pub fn status(&self) -> TorStatus {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Check an application before adding it to the list. The path to store is the returned one.
    pub async fn validate_app(&self, path: &Path) -> Result<TorAppInfo, VpnError> {
        let path = path.to_path_buf();
        blocking(move || TorApp::open(&path, &mut Budget::new()).map(|a| a.info())).await
    }

    /// Turn the mode on. The first time, returns once the tunnel is open (Tor itself may still be connecting) or
    /// once everything has been undone. When the mode was already armed (daemon start), returns at once and
    /// never opens the network, whatever fails.
    pub async fn enable(&self, apps: &[String]) -> Result<TorStatus, VpnError> {
        if !self.sys.is_macos() {
            return Err(VpnError::Unavailable(
                "mode Tor indisponible (macOS uniquement)".into(),
            ));
        }
        let stops = self.stops.load(Ordering::SeqCst);
        let resumed = {
            let mut rt = self.rt.lock().await;
            if rt.wanted {
                drop(rt);
                return self.set_apps(apps).await;
            }
            rt.guard.load();
            rt.guard.proven()
        };
        // Reading the applications can take seconds: `disable` must not wait for it.
        let loaded = self.prepare(apps, resumed).await;
        let mut rt = self.rt.lock().await;
        if self.stops.load(Ordering::SeqCst) != stops {
            return Err(cancelled());
        }
        if rt.wanted {
            // Turned on by another call meanwhile.
            drop(rt);
            return self.set_apps(apps).await;
        }
        let ready = match loaded {
            Ok(loaded) => rt.guard.arm().map(|()| loaded),
            Err(e) => Err(e),
        };
        match ready {
            Ok(loaded) => {
                rt.next_slot = 0;
                replace_apps(&mut rt, loaded);
                let places = rt.guard.places();
                for app in &mut rt.apps {
                    if let Some(places) = places.get(app.path.to_string_lossy().as_ref()) {
                        app.restore_places(places);
                    }
                }
                save_places(&mut rt);
            }
            Err(e) => {
                // An activation interrupted before its end must not keep the Mac offline.
                if rt.guard.armed() && !resumed {
                    rt.release_pending = rt.guard.release().await.is_err();
                }
                rt.message = Some(e.to_string());
                self.publish(&mut rt);
                self.wake.notify_one();
                return Err(e);
            }
        }
        rt.wanted = true;
        rt.release_pending = false;
        rt.message = None;
        rt.deadline = (!resumed).then(|| Instant::now() + FIRST_START_TIMEOUT);
        rt.client_retry = Retry::default();
        rt.engine_retry = Retry::default();
        rt.was_connected = false;
        rt.alerted.clear();
        rt.cleaned = false;
        self.wake.notify_one();
        loop {
            self.step(&mut rt).await;
            if !rt.wanted {
                let why = rt.message.clone();
                return Err(why.map_or_else(cancelled, VpnError::Failed));
            }
            if resumed || rt.guard.proven() {
                return Ok(self.status());
            }
            drop(rt);
            tokio::time::sleep(STEP / 2).await;
            rt = self.rt.lock().await;
        }
    }

    /// Checks made before anything is changed.
    async fn prepare(&self, apps: &[String], resumed: bool) -> Result<Vec<TorApp>, VpnError> {
        if resumed {
            return load_apps(apps, vec![], true).await;
        }
        if !self.singbox.is_file() {
            return Err(VpnError::Unavailable("sing-box n'est pas installé".into()));
        }
        if !self.launcher.executable().is_file() {
            return Err(VpnError::Unavailable("client Tor introuvable".into()));
        }
        let out = self
            .sys
            .run(SCUTIL, &["--nc", "list"], CMD_TIMEOUT)
            .await
            .ok()
            .filter(|o| o.success())
            .ok_or_else(|| VpnError::Failed("impossible de vérifier les VPN de macOS".into()))?;
        let vpn = scutil::parse_list(&out.stdout)
            .into_iter()
            .find(|s| s.state == VpnState::Connected);
        match vpn {
            Some(v) => Err(VpnError::Invalid(format!(
                "le VPN « {} » est connecté : déconnectez-le avant d'activer le mode Tor",
                clean_text(&v.name, 100)
            ))),
            None => load_apps(apps, vec![], false).await,
        }
    }

    /// Turn the mode off: the rules go first, the applications then connect directly. On error nothing has
    /// changed.
    pub async fn disable(&self) -> Result<TorStatus, VpnError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        let mut rt = self.rt.lock().await;
        if !rt.guard.armed() {
            rt.guard.load();
        }
        if self.sys.is_macos() && (rt.wanted || rt.guard.armed()) {
            rt.guard.release().await?;
            self.stop_all(&mut rt).await;
            self.flush_dns().await;
        }
        rt.wanted = false;
        rt.release_pending = false;
        rt.message = None;
        self.publish(&mut rt);
        Ok(self.status())
    }

    /// Replace the list while the mode is on (no effect otherwise). The network is cut while sing-box restarts. On
    /// error nothing has changed.
    pub async fn set_apps(&self, apps: &[String]) -> Result<TorStatus, VpnError> {
        let stops = self.stops.load(Ordering::SeqCst);
        let known = {
            let rt = self.rt.lock().await;
            if !rt.wanted {
                return Ok(self.status());
            }
            rt.apps.clone()
        };
        if known.iter().map(|a| a.info().path).eq(apps.iter().cloned()) {
            return Ok(self.status());
        }
        let loaded = load_apps(apps, known, false).await?;
        let mut rt = self.rt.lock().await;
        if !rt.wanted || self.stops.load(Ordering::SeqCst) != stops {
            return Err(cancelled());
        }
        if let Err(e) = rt.guard.apply(None).await {
            // The next step puts back the rules of the running sing-box.
            self.wake.notify_one();
            return Err(e);
        }
        replace_apps(&mut rt, loaded);
        save_places(&mut rt);
        rt.uncovered.clear();
        rt.scanned = None;
        self.stop_engine(&mut rt).await;
        self.step(&mut rt).await;
        Ok(self.status())
    }

    /// Stop sing-box, the rules being already closed; the next step starts it with the current settings.
    async fn stop_engine(&self, rt: &mut Runtime) {
        rt.runner.stop().await;
        rt.engine_on = false;
        rt.interface = None;
        rt.engine_retry = Retry::default();
        rt.outdated = false;
    }

    /// Daemon stop: sing-box and the Tor client stop, the rules stay.
    pub async fn shutdown(&self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
        let mut rt = self.rt.lock().await;
        if !rt.wanted {
            return;
        }
        rt.guard.sync();
        // Without the TUN: its name may be given to another program.
        for left in (0..3).rev() {
            let Err(e) = rt.guard.apply(None).await else {
                break;
            };
            tracing::error!(error = %e, "Tor guard at shutdown");
            if left == 0 {
                self.alert(
                    Severity::High,
                    "Mode Tor arrêté sans coupe-circuit",
                    format!(
                        "{e}. Parabellum s'arrête et les apps choisies peuvent sortir en direct : fermez-les."
                    ),
                    "tor-guard",
                );
            } else {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
        self.stop_all(&mut rt).await;
        rt.wanted = false;
    }

    async fn stop_all(&self, rt: &mut Runtime) {
        self.stop_engine(rt).await;
        if let Some(c) = rt.client.take() {
            c.terminate(crate::runner::STOP_GRACE).await;
        }
        let _ = crate::fsutil::remove(&self.dir.join(CLIENT_PID_FILE));
        rt.socket = None;
        rt.deadline = None;
        rt.rules_error = None;
        rt.rules_retry = None;
        rt.rules_failures = 0;
        rt.engine_error = None;
        rt.engine_alerted = false;
        rt.client_error = None;
        rt.uncovered.clear();
        rt.apps.clear();
        rt.known = Known::default();
        rt.facts = None;
        rt.analysis = None;
        rt.scanned = None;
    }

    /// One step towards the wanted state.
    async fn step(&self, rt: &mut Runtime) {
        if rt.wanted {
            rt.guard.sync();
            self.follow_engine(rt).await;
            self.keep_rules(rt).await;
            if !rt.guard.proven() {
                let late = rt.deadline.is_some_and(|t| Instant::now() >= t);
                if late || rt.rules_error.is_some() {
                    self.give_up(rt).await;
                    self.publish(rt);
                    return;
                }
            }
            let scan = rt.scanned.is_none_or(|t| t.elapsed() >= SCAN_EVERY);
            if scan {
                rt.scanned = Some(Instant::now());
            }
            self.watch_apps(rt, scan).await;
            self.finish_analysis(rt).await;
            if rt.outdated && rt.engine_on {
                self.restart_engine(rt).await;
            }
            if self.no_leftovers(rt).await {
                self.keep_client(rt).await;
                self.keep_engine(rt).await;
            }
        } else if rt.release_pending && rt.rules_retry.is_none_or(|t| Instant::now() >= t) {
            rt.release_pending = rt.guard.release().await.is_err();
            rt.rules_retry = Some(Instant::now() + RULES_RETRY);
        }
        self.publish(rt);
    }

    async fn restart_engine(&self, rt: &mut Runtime) {
        match rt.guard.apply(None).await {
            Ok(()) => self.stop_engine(rt).await,
            // Tried again by the next step.
            Err(e) => tracing::warn!(error = %e, "Tor guard before a restart of sing-box"),
        }
    }

    /// Stop what a previous daemon left. Not while the rules are missing: its sing-box may be all that protects.
    async fn no_leftovers(&self, rt: &mut Runtime) -> bool {
        if !rt.cleaned {
            let engine = self.dir.join(PID_FILE);
            if rt.guard.is_loaded(None) || !is_recorded_running(self.sys.as_ref(), &engine) {
                stop_leftovers(self.sys.as_ref(), &self.dir).await;
                rt.cleaned = true;
            }
        }
        rt.cleaned
    }

    /// The first activation failed: undo everything.
    async fn give_up(&self, rt: &mut Runtime) {
        let cause = rt
            .rules_error
            .clone()
            .or_else(|| rt.engine_error.clone())
            .unwrap_or_else(|| {
                format!(
                    "le tunnel ne s'est pas ouvert en {} s",
                    FIRST_START_TIMEOUT.as_secs()
                )
            });
        let released = rt.guard.release().await;
        self.stop_all(rt).await;
        self.flush_dns().await;
        rt.wanted = false;
        rt.release_pending = released.is_err();
        rt.message = Some(match released {
            Ok(()) => format!("Mode Tor non activé, connexion normale rétablie : {cause}"),
            Err(e) => format!("Mode Tor non activé : {cause}. {e}"),
        });
        tracing::warn!(message = ?rt.message, "Tor mode activation undone");
    }

    /// See whether sing-box is alive and which interface it created.
    async fn follow_engine(&self, rt: &mut Runtime) {
        if !rt.engine_on {
            return;
        }
        let error = match rt.runner.poll().await {
            RunnerState::Running { interface } => {
                rt.interface = Some(interface);
                rt.engine_error = None;
                rt.engine_retry.settle();
                if rt.engine_retry.failures == 0 {
                    rt.engine_alerted = false;
                }
                return;
            }
            RunnerState::Starting => return,
            RunnerState::Failed(e) => e,
            RunnerState::NotRunning => "sing-box arrêté".into(),
        };
        rt.engine_on = false;
        rt.interface = None;
        self.engine_failed(rt, error);
    }

    fn engine_failed(&self, rt: &mut Runtime, error: String) {
        let error = clean_text(&error, 300);
        tracing::warn!(%error, "sing-box (Tor mode) stopped: the network stays blocked");
        rt.engine_retry.failed();
        if rt.guard.proven() && rt.engine_retry.failures >= ALERT_AFTER && !rt.engine_alerted {
            rt.engine_alerted = true;
            self.alert(
                Severity::High,
                "Mode Tor en panne : Internet est bloqué",
                format!(
                    "sing-box ne démarre plus ({error}). Rien ne sort du Mac, pour que les apps choisies ne passent \
                     pas en direct. Nouvel essai automatique ; pour retrouver Internet tout de suite, désactivez le \
                     mode Tor."
                ),
                "tor-engine",
            );
        }
        rt.engine_error = Some(error);
    }

    /// The rules must match the interface of the running sing-box, and still be there.
    async fn keep_rules(&self, rt: &mut Runtime) {
        if rt.rules_checked.elapsed() >= CHECK_RULES_EVERY {
            rt.rules_checked = Instant::now();
            rt.guard.check().await;
        }
        let interface = rt.interface.clone();
        if !rt.guard.is_loaded(interface.as_deref()) {
            if rt.rules_retry.is_some_and(|t| Instant::now() < t) {
                return;
            }
            if let Err(e) = rt.guard.apply(interface.as_deref()).await {
                tracing::error!(error = %e, "Tor guard rules not loaded");
                rt.rules_retry = Some(Instant::now() + RULES_RETRY);
                rt.rules_error = Some(e.to_string());
                rt.rules_failures += 1;
                if rt.guard.proven() && rt.rules_failures == RULES_ALERT_AFTER {
                    self.alert(
                        Severity::High,
                        "Mode Tor : coupe-circuit non vérifié",
                        format!(
                            "{e}. Si le mode Tor s'arrête, les apps choisies pourraient sortir en direct : \
                             fermez-les."
                        ),
                        "tor-guard",
                    );
                }
                return;
            }
            rt.rules_checked = Instant::now();
            if interface.is_some() {
                rt.guard.mark_proven();
                // Fake addresses of the previous sing-box, real ones from before.
                self.flush_dns().await;
            }
        }
        rt.rules_error = None;
        rt.rules_retry = None;
        rt.rules_failures = 0;
    }

    async fn keep_client(&self, rt: &mut Runtime) {
        let log = self.dir.join(CLIENT_LOG);
        if let Some(c) = &rt.client {
            if c.exited().await.is_none() {
                rt.client_retry.settle();
                cap_log(&log);
                return;
            }
            rt.client = None;
            self.client_failed(rt, "le client Tor s'est arrêté".into());
        }
        if !rt.client_retry.due() {
            return;
        }
        match self.launch_client(rt, &log).await {
            Ok(client) => {
                if let Some(pid) = client.pid() {
                    let exe = self.launcher.executable();
                    record_pid(&self.dir.join(CLIENT_PID_FILE), pid, exe);
                }
                rt.client = Some(client);
                rt.client_retry.started();
                tracing::info!("Tor client started");
            }
            Err(e) => self.client_failed(rt, format!("client Tor : {e}")),
        }
    }

    async fn launch_client(
        &self,
        rt: &mut Runtime,
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        cap_log(log);
        let socket = listener(rt).map_err(|e| e.to_string())?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        let copy = socket.try_clone().map_err(|e| e.to_string())?;
        self.launcher
            .launch(self.sys.as_ref(), copy, port, log)
            .await
    }

    fn client_failed(&self, rt: &mut Runtime, error: String) {
        tracing::warn!(%error, "Tor client");
        rt.client_retry.failed();
        if rt.client_retry.failures == ALERT_AFTER {
            self.alert(
                Severity::Medium,
                "Mode Tor : les apps choisies sont bloquées",
                format!("{error} plusieurs fois de suite. Nouvel essai automatique."),
                "tor-client",
            );
        }
        rt.client_error = Some(error);
    }

    async fn keep_engine(&self, rt: &mut Runtime) {
        // Never next to rules that still let the previous interface through. If pf itself fails, a chosen
        // application is better off with sing-box than without.
        let ready = rt.guard.is_loaded(None) || rt.rules_error.is_some();
        if rt.engine_on || !ready || !rt.engine_retry.due() {
            return;
        }
        let port = match listener(rt).and_then(|l| l.local_addr()) {
            Ok(a) => a.port(),
            Err(e) => return self.engine_failed(rt, format!("port du client Tor : {e}")),
        };
        if !self.singbox.is_file() {
            return self.engine_failed(rt, "sing-box n'est pas installé".into());
        }
        if !self.sys.port_is_free(config::DNS_PORT) {
            return self.dns_port_taken(rt).await;
        }
        let secrets: Result<Vec<String>, _> =
            (0..rt.apps.len() + 2).map(|_| random_hex128()).collect();
        let secrets = match secrets {
            Ok(s) => s,
            Err(e) => return self.engine_failed(rt, e.to_string()),
        };
        let dns_proxy = self
            .dns_proxy
            .canonicalize()
            .unwrap_or_else(|_| self.dns_proxy.clone());
        let config = config::build_config(&config::TorConfig {
            apps: &rt.apps,
            client: self.launcher.executable(),
            dns_proxy: &dns_proxy,
            socks_port: port,
            secrets: &secrets,
            fake_range: rt.guard.next_fake_range(),
        });
        match rt.runner.start(&self.singbox, &config).await {
            Ok(()) => {
                rt.engine_on = true;
                rt.outdated = false;
                rt.engine_retry.started();
            }
            Err(e) => self.engine_failed(rt, e.to_string()),
        }
    }

    /// sing-box cannot answer for the names of the sites: the network stays blocked.
    async fn dns_port_taken(&self, rt: &mut Runtime) {
        let port = config::DNS_PORT;
        let (tcp, udp) = (format!("-iTCP:{port}"), format!("-iUDP:{port}"));
        let args = ["-nP", tcp.as_str(), udp.as_str(), "-Fcn"];
        let holder = match self.sys.run(LSOF, &args, CMD_TIMEOUT).await {
            Ok(o) => port_holder(&o.stdout, port),
            Err(_) => None,
        };
        let by = holder.map_or_else(
            || "un autre programme".into(),
            |name| format!("« {} »", clean_text(&name, 100)),
        );
        let error = format!("le port {port}, nécessaire au mode Tor, est occupé par {by}");
        if rt.guard.proven() && !rt.engine_alerted {
            rt.engine_alerted = true;
            self.alert(
                Severity::High,
                "Mode Tor en panne : Internet est bloqué",
                format!(
                    "Impossible de lancer sing-box : {error}. Fermez ce programme : le mode Tor reprendra tout seul. \
                     Pour retrouver Internet tout de suite, désactivez le mode Tor."
                ),
                "tor-dns-port",
            );
        }
        self.engine_failed(rt, error);
    }

    /// Apply the finished search for WebKit. An application that used it stays covered until the mode is turned off
    /// or the application removed: its previous version may still be running.
    async fn finish_analysis(&self, rt: &mut Runtime) {
        let Some(job) = rt.analysis.take_if(|j| j.is_finished()) else {
            return;
        };
        let webkit = |apps: &[TorApp]| apps.iter().any(|a| a.uses_webkit);
        let before = webkit(&rt.apps);
        for (path, stamp, uses_webkit) in job.await.unwrap_or_default() {
            if let Some(app) = rt.apps.iter_mut().find(|a| a.path == path) {
                app.stamp = stamp;
                app.uses_webkit |= uses_webkit;
            }
        }
        rt.outdated |= webkit(&rt.apps) != before;
    }

    /// Look for changes in the chosen applications and in what they run. What must be read from the disks is applied
    /// by a later step; until then, what is known stays.
    async fn watch_apps(&self, rt: &mut Runtime, scan: bool) {
        if let Some(job) = rt.facts.take_if(|j| j.is_finished()) {
            if let Ok((processes, facts)) = job.await {
                self.apply_facts(rt, processes, facts);
            }
        }
        if !scan {
            return;
        }
        let processes = self.processes().await;
        if rt.facts.is_some() {
            return self.apply_facts(rt, processes, Facts::default());
        }
        let apps = rt.apps.iter().map(|a| a.path.clone()).collect();
        let files = rt
            .known
            .to_identify(processes.as_deref().unwrap_or_default(), &rt.apps);
        rt.facts = Some(tokio::task::spawn_blocking(move || {
            (processes, Facts::read(apps, files))
        }));
    }

    async fn processes(&self) -> Option<Vec<Process>> {
        let out = self.sys.run(PS, &apps::PS_ARGS, CMD_TIMEOUT).await.ok()?;
        let mut processes = out.success().then(|| apps::parse_ps(&out.stdout))?;
        for p in &mut processes {
            // `ps` shows the path as it was typed.
            if let Some(real) = self.sys.process_path(p.pid) {
                p.path = real.to_string_lossy().into_owned();
            }
        }
        Some(processes)
    }

    fn apply_facts(&self, rt: &mut Runtime, processes: Option<Vec<Process>>, facts: Facts) {
        let mut changed = Vec::new();
        for new in facts.apps {
            let Some(app) = rt.apps.iter_mut().find(|a| a.path == new.path) else {
                continue;
            };
            app.missing = new.missing;
            let running = processes.as_deref().unwrap_or_default();
            if app.add_place(&new.real.to_string_lossy(), running) {
                tracing::warn!(app = %app.name, place = ?new.real, "chosen application replaced by a link");
                rt.outdated = true;
            }
            if app.stamp != new.stamp {
                changed.push((new.path, new.real, new.stamp));
            }
        }
        if !changed.is_empty() && rt.analysis.is_none() {
            rt.analysis = Some(tokio::task::spawn_blocking(move || {
                let mut budget = Budget::new();
                changed
                    .into_iter()
                    .map(|(path, real, stamp)| {
                        let used = webkit::used_by(&real, &mut budget);
                        (path, stamp, used)
                    })
                    .collect()
            }));
        }
        if let Some(processes) = processes {
            self.follow_processes(rt, &processes, &facts.files);
        }
        save_places(rt);
    }

    /// Look for programs the chosen applications started outside their bundle, and for applications moved while
    /// they run.
    fn follow_processes(
        &self,
        rt: &mut Runtime,
        processes: &[Process],
        files: &HashMap<String, apps::FileId>,
    ) {
        for (app, place) in rt.known.follow(processes, files, &mut rt.apps) {
            rt.outdated = true;
            self.alert(
                Severity::High,
                "Une app protégée a été déplacée pendant qu'elle tournait",
                format!(
                    "« {app} » tourne maintenant depuis {place}. Elle repasse par Tor, mais a pu sortir en direct \
                     pendant quelques secondes. Remettez-la à sa place, ou ajoutez-la de nouveau à la liste."
                ),
                &format!("tor-moved:{place}"),
            );
        }
        rt.uncovered = apps::uncovered(processes, &rt.apps, &rt.known);
        for u in &rt.uncovered {
            if rt.alerted.len() >= MAX_ALERTED || !rt.alerted.insert(u.path.clone()) {
                continue;
            }
            self.alert(
                Severity::Medium,
                "Un programme lancé par une app protégée sort en direct",
                format!(
                    "« {} » a lancé {}, qui n'est pas dans l'app : ce programme ne passe pas par Tor et montre \
                     votre adresse IP.",
                    u.app, u.path
                ),
                &format!("tor-uncovered:{}", u.path),
            );
        }
    }

    async fn flush_dns(&self) {
        for (tool, args) in [
            (DSCACHEUTIL, &["-flushcache"] as &[&str]),
            (KILLALL, &["-HUP", "mDNSResponder"]),
        ] {
            match self.sys.run(tool, args, CMD_TIMEOUT).await {
                Ok(o) if o.success() => {}
                Ok(o) => tracing::warn!(tool, output = %o.combined(), "DNS cache flush"),
                Err(e) => tracing::warn!(tool, error = %e, "DNS cache flush"),
            }
        }
    }

    fn alert(&self, severity: Severity, title: &str, message: String, key: &str) {
        self.hooks.alert(NetAlert {
            severity,
            title: title.into(),
            message,
            network_id: None,
            key: key.into(),
            offer_trust: false,
        });
    }

    fn publish(&self, rt: &mut Runtime) {
        let status = self.compute_status(rt);
        rt.was_connected |= status.state == TorState::Connected;
        let mut current = self.status.lock().unwrap_or_else(|e| e.into_inner());
        if *current == status {
            return;
        }
        *current = status.clone();
        drop(current);
        self.hooks.status_changed(&status);
    }

    fn compute_status(&self, rt: &Runtime) -> TorStatus {
        if !rt.wanted {
            return TorStatus {
                state: if rt.message.is_some() {
                    TorState::Error
                } else {
                    TorState::Off
                },
                message: rt.message.clone(),
                ..Default::default()
            };
        }
        let client = self.client_status(rt);
        let error = rt.rules_error.clone().or_else(|| {
            rt.engine_error
                .clone()
                .filter(|_| rt.engine_retry.failures >= ALERT_AFTER)
        });
        let up = rt.interface.is_some() && client.ready;
        let state = match (&error, up, rt.was_connected) {
            (Some(_), _, _) => TorState::Error,
            (None, true, _) => TorState::Connected,
            (None, false, true) => TorState::Reconnecting,
            (None, false, false) => TorState::Starting,
        };
        let message = error.or_else(|| {
            let blocked = client.blocked.clone().map(|b| format!("Tor : {b}"));
            let stopped = rt.client_error.clone().filter(|_| rt.client.is_none());
            stopped.or(blocked).filter(|_| !up)
        });
        TorStatus {
            enabled: true,
            state,
            percent: client.percent,
            apps: rt.apps.iter().map(TorApp::info).collect(),
            uncovered: rt.uncovered.clone(),
            message,
        }
    }

    fn client_status(&self, rt: &Runtime) -> ClientStatus {
        let Some(c) = &rt.client else {
            return ClientStatus::default();
        };
        client::read_status(&self.launcher.status_file(), c.pid(), pb_core::now_ts())
            .unwrap_or_default()
    }
}

/// The listening socket of the Tor client, opened once.
fn listener(rt: &mut Runtime) -> std::io::Result<&TcpListener> {
    match &mut rt.socket {
        Some(l) => Ok(l),
        none => Ok(none.insert(TcpListener::bind(("127.0.0.1", 0))?)),
    }
}

/// The log is filled by an unprivileged program: emptied when it grows too much.
fn cap_log(path: &Path) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_CLIENT_LOG) {
        let file = std::fs::OpenOptions::new().write(true).open(path);
        if let Err(e) = file.and_then(|f| f.set_len(0)) {
            tracing::warn!(error = %e, "Tor client log");
        }
    }
}

/// Name of the program whose own port is `port` (`lsof -Fcn`: a connection to that port is listed too).
fn port_holder(out: &str, port: u16) -> Option<String> {
    let mut name = None;
    for line in out.lines() {
        if let Some(command) = line.strip_prefix('c') {
            name = Some(command);
        } else if let Some(address) = line.strip_prefix('n') {
            let own = address.split("->").next().unwrap_or_default();
            if own.ends_with(&format!(":{port}")) {
                return name.map(str::to_string);
            }
        }
    }
    None
}

fn cancelled() -> VpnError {
    VpnError::Failed("activation du mode Tor annulée".into())
}

/// An application that stays keeps its circuits; a new one never gets those of another.
fn replace_apps(rt: &mut Runtime, new: Vec<TorApp>) {
    let old = std::mem::replace(&mut rt.apps, new);
    for app in &mut rt.apps {
        match old.iter().find(|o| o.path == app.path) {
            // The current one: it may have changed since the list was read.
            Some(o) => *app = o.clone(),
            None => {
                app.slot = rt.next_slot;
                rt.next_slot += 1;
            }
        }
    }
}

/// Record where the applications were moved, for the next daemon.
fn save_places(rt: &mut Runtime) {
    let moved = rt.apps.iter().filter(|a| !a.places().is_empty());
    let places = moved.map(|a| (a.path.to_string_lossy().into_owned(), a.places().to_vec()));
    rt.guard.set_places(places.collect());
}

/// Open the bundles of `apps`, except the `known` ones. `keep`: accept those that are gone too.
async fn load_apps(
    apps: &[String],
    known: Vec<TorApp>,
    keep: bool,
) -> Result<Vec<TorApp>, VpnError> {
    if apps.is_empty() {
        return Err(VpnError::Invalid(
            "choisissez au moins une app pour le mode Tor".into(),
        ));
    }
    if apps.len() > TOR_MAX_APPS {
        return Err(VpnError::Invalid(format!(
            "{TOR_MAX_APPS} apps au plus dans le mode Tor"
        )));
    }
    let list: Vec<PathBuf> = apps.iter().map(PathBuf::from).collect();
    blocking(move || {
        let mut budget = Budget::new();
        let mut out: Vec<TorApp> = Vec::new();
        for path in list {
            let app = match known.iter().find(|a| a.path == path) {
                Some(a) => a.clone(),
                None if keep => TorApp::open_known(&path, &mut budget)?,
                None => TorApp::open(&path, &mut budget)?,
            };
            if out.iter().any(|a| a.path == app.path) {
                if keep {
                    continue;
                }
                return Err(VpnError::Invalid(format!(
                    "« {} » est déjà dans la liste",
                    app.name
                )));
            }
            out.push(app);
        }
        Ok(out)
    })
    .await
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, VpnError> + Send + 'static,
) -> Result<T, VpnError> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(VpnError::Failed(e.to_string())))
}
