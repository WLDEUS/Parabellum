//! VPN keys: a USB key that, started by a consenting person on their computer, turns it into this Mac's
//! Internet exit.
//!
//! The remote computer runs `ssh -R 127.0.0.1:<socks port>` (remote dynamic forward) towards a dedicated
//! `sshd` started here as an unprivileged account; the result is a SOCKS5 proxy on 127.0.0.1 whose exit is the
//! remote computer (TCP only). That `sshd` accepts nothing but the known keys, and lets each of them do
//! nothing but listen on its own local port. It runs only while a key is valid.
//!
//! A one-time key (`once`) is used up by its first successful login, read in the log of `sshd`: it leaves
//! `authorized_keys` at once, while the session goes on. Its marker file ([`store::arm`]) is removed at the same
//! time: without it the key counts as used, even if `keys.json` cannot be saved. The log is kept while such a
//! key waits, and read again at startup, for a login just before a crash.
//!
//! A guest key goes the other way (`ssh -L`): the computer it is started on browses through [`guest::GuestProxy`], a
//! filtered proxy on this Mac, the only thing its session can reach. It is always a one-time key and never an exit.
//!
//! Adding or using up a key only rewrites `authorized_keys`. A revocation, the expiry of a key that may have a
//! session, a stop and a failure cut every session.
//!
//! [`KeyService`] has its own lock: it never waits for the VPN tunnel.

pub mod create;
pub mod guest;
pub mod sshd;
pub mod store;

use crate::sys::{ProcessHandle, SshAccount, System, SSHD};
use crate::{fsutil, VpnError, VpnService};
use pb_core::model::{VpnKeyBundle, VpnKeyKind, VpnKeyStatus};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use store::{KeyStore, StoredKey};
use tokio::time::Instant;

pub const DEFAULT_DAYS: u32 = 90;
pub const DEFAULT_DAYS_ONCE: u32 = 1;
pub const MAX_DAYS: u32 = 365;
/// Loop period while a key is valid (expiry, listener health, log).
const ACTIVE_PERIOD: Duration = Duration::from_secs(5);
/// While a one-time key waits for its login: how long a second login may slip in.
const WAITING_PERIOD: Duration = Duration::from_secs(1);
const IDLE_PERIOD: Duration = Duration::from_secs(60);
const BACKOFF_MIN: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// `LoginGraceTime` of `sshd` and its random margin: after that, no login accepted earlier is still to be logged.
const DRAIN_TIME: Duration = Duration::from_secs(30);
/// SIGTERM grace, then as long again after SIGKILL before giving up.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// An `sshd` that refuses its configuration or its port exits at once.
const START_CHECK: Duration = Duration::from_millis(300);
/// `last_seen` precision (seconds).
const SEEN_INTERVAL: i64 = 60;

/// The key chosen as VPN exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedKey {
    pub id: String,
    pub label: String,
    /// SOCKS5 proxy on 127.0.0.1.
    pub socks_port: u16,
    pub connected: bool,
    /// Address of the remote computer, while connected.
    pub peer_ip: Option<IpAddr>,
}

/// What to create ([`KeyService::create_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyOptions {
    /// Validity (default: [`DEFAULT_DAYS_ONCE`] for a one-time key, [`DEFAULT_DAYS`] otherwise).
    pub days: Option<u32>,
    pub kind: VpnKeyKind,
    pub once: bool,
}

pub struct KeyService {
    sys: Arc<dyn System>,
    /// Root-only: `keys.json`, log.
    vpn_dir: PathBuf,
    /// Traversable by the `sshd` account: its configuration.
    key_dir: PathBuf,
    /// sing-box, for the guest keys.
    engine: std::sync::Mutex<Option<PathBuf>>,
    state: tokio::sync::Mutex<State>,
    changed: tokio::sync::Notify,
}

struct State {
    store: KeyStore,
    loaded: bool,
    listener: Option<Box<dyn ProcessHandle>>,
    started: Option<Instant>,
    /// Keys (ids) `sshd` accepts; `None` = to be (re)applied.
    applied: Option<BTreeSet<String>>,
    /// Used one-time keys (ids) that may still have a session, and where it comes from.
    open: HashMap<String, Option<SocketAddr>>,
    /// One-time keys (ids) that logged in more than once.
    reused: HashSet<String>,
    /// `sshd` processes may be running.
    dirty: bool,
    /// The rules of the Tor mode are in force: no key is accepted and no session goes on, because their local proxies
    /// would be a way around Tor. Read again at every operation.
    paused: bool,
    /// The daemon is stopping: nothing starts any more.
    closed: bool,
    backoff: Duration,
    next_attempt: Option<Instant>,
    message: Option<String>,
    log: sshd::LogFollower,
    /// The log of the previous runs was read.
    replayed: bool,
    /// When the ports of the waiting keys were last looked at.
    ports_checked: Option<Instant>,
    /// A revocation or a use is missing from `keys.json` (why): saved again at every step.
    unsaved: Option<String>,
    /// `unsaved` holds a revocation.
    unsaved_revocation: bool,
    /// Used one-time keys (ids) with neither their marker removed nor `keys.json` saved: everything is closed.
    unproven: BTreeSet<String>,
    /// The log is full while a one-time key waits: such keys are refused since then, until it can be emptied
    /// without losing a login. The sessions go on.
    draining: Option<Instant>,
    guest: guest::GuestProxy,
    guest_backoff: Duration,
    guest_next_attempt: Option<Instant>,
    /// `sshd` was told to let the guest keys reach their proxy.
    guests_configured: bool,
    /// Guest keys (ids) withdrawn because the log could no longer tell whether they were used.
    unlogged: HashSet<String>,
}

/// What the kill switch must let through for the guest keys ([`KeyService::guest_access`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestAccess {
    pub listen_port: u16,
    /// Account of `sshd`.
    pub uid: u32,
    /// Guests connected right now.
    pub peers: Vec<IpAddr>,
}

/// What the log said about one-time keys.
#[derive(Debug, Default)]
struct Logins {
    /// A key was just used up.
    used: bool,
    /// A key used up earlier logged in again.
    reused: bool,
}

impl State {
    fn is_due(&self) -> bool {
        self.next_attempt.is_none_or(|t| Instant::now() >= t)
    }

    fn retry_later(&mut self, message: String) {
        tracing::warn!(error = %message, "VPN key listener");
        self.message = Some(message);
        self.next_attempt = Some(Instant::now() + self.backoff);
        self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
    }

    /// Keys that may log in: a guest key only while its proxy is ready.
    fn active(&self, now: i64) -> impl Iterator<Item = &StoredKey> {
        let (paused, guests) = (self.paused, self.guest.ready);
        (self.store.active(now)).filter(move |k| !paused && (guests || !k.is_guest()))
    }

    fn accepted(&self, now: i64) -> BTreeSet<String> {
        self.active(now).map(|k| k.id.clone()).collect()
    }

    fn accepts_guests(&self, now: i64) -> bool {
        self.active(now).any(StoredKey::is_guest)
    }

    /// A guest key waits for its login, whether its proxy is ready or not.
    fn guest_waiting(&self, now: i64) -> bool {
        !self.paused && self.store.active(now).any(StoredKey::is_guest)
    }

    /// Guests that may still be connected.
    fn open_guests(&self) -> impl Iterator<Item = &Option<SocketAddr>> {
        (self.open.iter())
            .filter(|(id, _)| self.store.get(id).is_some_and(StoredKey::is_guest))
            .map(|(_, peer)| peer)
    }

    fn guest_failed(&mut self, message: String) {
        tracing::warn!(error = %message, "guest proxy");
        self.guest.message = Some(message);
        self.guest_next_attempt = Some(Instant::now() + self.guest_backoff);
        self.guest_backoff = (self.guest_backoff * 2).min(BACKOFF_MAX);
    }

    /// No login of a waiting key can be missing from the log any more.
    fn drained(&self) -> bool {
        self.draining.is_some_and(|t| t.elapsed() >= DRAIN_TIME)
    }

    fn waiting(&self, now: i64) -> bool {
        self.store.keys.iter().any(|k| k.waiting(now))
    }

    /// A key that expired, was revoked or is paused may still have a session.
    fn must_cut(&self, now: i64) -> bool {
        let valid =
            |id: &String| !self.paused && self.store.get(id).is_some_and(|k| !k.expired(now));
        !self.applied.iter().flatten().all(valid) || !self.open.keys().all(valid)
    }

    /// Note that a one-time key was used.
    fn use_up(&mut self, id: &str, peer: Option<SocketAddr>, now: i64) {
        if let Some(k) = self.store.keys.iter_mut().find(|k| k.id == id) {
            k.used_at = Some(now);
            k.last_seen = Some(now);
            self.open.insert(id.to_string(), peer);
            tracing::info!(%id, "one-time VPN key used");
        }
    }

    fn reset_backoff(&mut self) {
        self.backoff = BACKOFF_MIN;
        self.next_attempt = None;
    }
}

fn save_error(e: std::io::Error) -> VpnError {
    VpnError::Failed(format!("enregistrement des clés VPN : {e}"))
}

/// Who holds the local port of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proxy {
    Down,
    /// Our `sshd`, for a session of this key.
    Up,
    /// Another user's program.
    Foreign,
}

fn unproven_use() -> VpnError {
    VpnError::Failed(
        "l'utilisation d'une clé VPN à usage unique n'a pu être notée nulle part sur le disque : l'accès des \
         clés VPN est fermé, nouvel essai en cours"
            .into(),
    )
}

fn guest_needs_engine(why: &str) -> VpnError {
    VpnError::Unavailable(format!(
        "une clé invité a besoin de sing-box ({why}) : installez-le avec « parabellum components install \
         sing-box », puis recommencez"
    ))
}

fn guest_no_space() -> VpnError {
    VpnError::Unavailable(
        "disque presque plein : une clé invité ne peut pas être acceptée, Parabellum ne pourrait pas noter \
         qu'elle a servi"
            .into(),
    )
}

fn unknown_key() -> VpnError {
    VpnError::NotFound("clé VPN inconnue".into())
}

impl KeyService {
    pub fn new(sys: Arc<dyn System>, vpn_dir: &Path, key_dir: &Path) -> Self {
        Self {
            sys,
            vpn_dir: vpn_dir.to_path_buf(),
            key_dir: key_dir.to_path_buf(),
            engine: std::sync::Mutex::new(None),
            state: tokio::sync::Mutex::new(State {
                store: KeyStore::default(),
                loaded: false,
                listener: None,
                started: None,
                applied: None,
                open: HashMap::new(),
                reused: HashSet::new(),
                dirty: false,
                paused: false,
                closed: false,
                backoff: BACKOFF_MIN,
                next_attempt: None,
                message: None,
                log: sshd::LogFollower::default(),
                replayed: false,
                ports_checked: None,
                unsaved: None,
                unsaved_revocation: false,
                unproven: BTreeSet::new(),
                draining: None,
                guest: guest::GuestProxy::default(),
                guest_backoff: BACKOFF_MIN,
                guest_next_attempt: None,
                guests_configured: false,
                unlogged: HashSet::new(),
            }),
            changed: tokio::sync::Notify::new(),
        }
    }

    async fn lock(&self) -> tokio::sync::MutexGuard<'_, State> {
        let mut st = self.state.lock().await;
        st.paused = crate::torapps::guard::armed_on_disk(&self.vpn_dir);
        if !st.loaded {
            st.loaded = true;
            st.store = KeyStore::load(&self.vpn_dir);
            let now = pb_core::now_ts();
            let mut used = Vec::new();
            for k in st.store.keys.iter_mut().filter(|k| k.once) {
                if k.used_at.is_none() && !store::is_armed(&self.vpn_dir, &k.id) {
                    k.used_at = Some(now);
                    used.push(k.id.clone());
                }
            }
            if !used.is_empty() {
                tracing::warn!(
                    ?used,
                    "one-time VPN keys without their marker: already used"
                );
                self.save_use(&mut st, used);
            }
            // One-time keys used just before a crash. On error: read again before `sshd` starts.
            if let Err(e) = self.read_log(&mut st, now) {
                tracing::warn!(error = %e, "VPN key log of a previous run");
            }
            // Sessions of a previous run are cut before anything else (`recover`, `apply`).
            st.open.clear();
        }
        st
    }

    /// sing-box to run for the guest keys, as checked and installed for the tunnel.
    pub fn set_engine(&self, binary: PathBuf) {
        *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(binary);
    }

    fn engine(&self) -> Option<PathBuf> {
        self.engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn log_path(&self) -> PathBuf {
        self.vpn_dir.join(sshd::LOG_FILE)
    }

    /// Account of `sshd`; its name goes into scripts and configuration files.
    fn account(&self) -> Result<SshAccount, VpnError> {
        let a = self.sys.ssh_account().map_err(VpnError::Unavailable)?;
        let ok = !a.name.is_empty()
            && !a.name.starts_with('-')
            && a.name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(VpnError::Unavailable("nom de compte non géré".into()));
        }
        Ok(a)
    }

    // -----------------------------------------------------------------------------------------
    // Life cycle
    // -----------------------------------------------------------------------------------------

    /// Stop what a crashed daemon left behind (sessions included). [`KeyService::run`] starts afresh.
    pub async fn recover(&self) {
        let mut st = self.lock().await;
        create::remove_stale_scratch(&self.vpn_dir);
        guest::stop_stale(self.sys.as_ref(), &self.vpn_dir, &self.key_dir).await;
        if std::fs::symlink_metadata(&self.key_dir).is_err() {
            return;
        }
        st.dirty = true;
        if let Err(e) = self.close_access(&mut st, pb_core::now_ts()).await {
            tracing::warn!(error = %e, "VPN key sessions of a previous run");
        }
    }

    /// Follow expiry, listener health and logins. Never returns: run it next to the VPN loop, then call
    /// [`KeyService::shutdown`].
    pub async fn run(&self) {
        loop {
            self.tick().await;
            let period = self.period().await;
            tokio::select! {
                _ = self.changed.notified() => {}
                _ = tokio::time::sleep(period) => {}
            }
        }
    }

    async fn period(&self) -> Duration {
        let now = pb_core::now_ts();
        let st = self.lock().await;
        if st.waiting(now) {
            WAITING_PERIOD
        } else if st.store.active(now).count() > 0 || !st.open.is_empty() || st.unsaved.is_some() {
            ACTIVE_PERIOD
        } else {
            IDLE_PERIOD
        }
    }

    /// One reconciliation step.
    pub async fn tick(&self) {
        self.tick_at(pb_core::now_ts()).await
    }

    async fn tick_at(&self, now: i64) {
        let mut st = self.lock().await;
        if st.closed {
            return;
        }
        self.retry_save(&mut st);
        if st.listener.is_some() {
            // Before the log: a login is logged before its port opens.
            let held = self.held_ports(&mut st, now).await;
            self.follow_log(&mut st, now).await;
            self.use_up_held(&mut st, held, now).await;
            self.drain_log(&mut st, now).await;
            self.forget_ended(&mut st).await;
        }
        self.tend_guests(&mut st, now).await;
        self.reconcile(&mut st, now).await;
        self.drop_used(&mut st, now);
    }

    async fn reconcile(&self, st: &mut State, now: i64) {
        let accepted = st.accepted(now);
        let needed = !accepted.is_empty() || (!st.open.is_empty() && !st.paused);
        let settled =
            st.applied.as_ref() == Some(&accepted) && !st.must_cut(now) && (needed || !st.dirty);
        if !settled {
            // Never delay the withdrawal of an expired key; retries of a failure wait.
            if st.applied.is_some() || st.is_due() {
                // The error is in the status message.
                let _ = self.apply(st, now).await;
            }
        } else if needed {
            self.check_listener(st, now).await;
        }
    }

    /// Used one-time keys leave the list by themselves once expired, unless chosen as the exit: the VPN must
    /// not silently move to another one.
    fn drop_used(&self, st: &mut State, now: i64) {
        let done: Vec<String> = (st.store.keys.iter())
            .filter(|k| k.used_at.is_some() && k.expired(now) && !st.open.contains_key(&k.id))
            .filter(|k| st.store.in_use.as_ref() != Some(&k.id))
            .map(|k| k.id.clone())
            .collect();
        if done.is_empty() {
            return;
        }
        for id in &done {
            st.store.remove(id);
            st.reused.remove(id);
            st.unlogged.remove(id);
            let _ = store::disarm(&self.vpn_dir, id);
        }
        if let Err(e) = self.save(st) {
            tracing::warn!(error = %e, "cannot save keys.json");
        }
    }

    /// Cut every session and stop listening, for good.
    pub async fn shutdown(&self) {
        let mut st = self.lock().await;
        st.closed = true;
        self.retry_save(&mut st);
        if let Err(e) = self.close_access(&mut st, pb_core::now_ts()).await {
            tracing::warn!(error = %e, "VPN key listener at shutdown");
        }
        st.guest.stop(&self.vpn_dir).await;
    }

    fn save(&self, st: &mut State) -> std::io::Result<()> {
        st.store.save(&self.vpn_dir)?;
        st.unsaved = None;
        st.unsaved_revocation = false;
        st.unproven.clear();
        Ok(())
    }

    fn retry_save(&self, st: &mut State) {
        if st.unsaved.is_none() {
            return;
        }
        match self.save(st) {
            Ok(()) => tracing::info!("VPN key list saved"),
            Err(e) => st.unsaved = Some(e.to_string()),
        }
        st.unproven
            .retain(|id| store::disarm(&self.vpn_dir, id).is_err());
    }

    /// No key accepted any more, then no session left.
    async fn close_access(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        st.applied = None;
        let removed = fsutil::remove(&self.key_dir.join(sshd::AUTHORIZED_KEYS))
            .map_err(|e| VpnError::Failed(format!("retrait des clés VPN autorisées : {e}")));
        let stopped = self.stop_processes(st).await;
        // Logins up to the very end. On error: read again before `sshd` starts.
        if let Err(e) = self.read_log(st, now) {
            tracing::warn!(error = %e, "VPN key log");
        }
        if stopped.is_ok() {
            st.open.clear();
        }
        removed.and(stopped)
    }

    /// Cut every session (they outlive the listener; the other keys reconnect by themselves) and start again,
    /// if a key remains, with exactly the valid keys.
    async fn apply(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        st.applied = None;
        st.message = None;
        let res = self.restart(st, now).await;
        match &res {
            Ok(()) => st.applied = Some(st.accepted(now)),
            Err(e) => st.retry_later(e.to_string()),
        }
        res
    }

    async fn restart(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        if !st.unproven.is_empty() {
            let _ = self.close_access(st, now).await;
            return Err(unproven_use());
        }
        if st.accepted(now).is_empty() {
            return self.close_access(st, now).await;
        }
        // Keys first: from here on a withdrawn key cannot log in again.
        let written = match self.write_access(st, now) {
            Ok(()) => self.write_config(st, now),
            e => e,
        };
        if written.is_err() {
            let _ = self.close_access(st, now).await;
            return written;
        }
        let stopped = self.stop_processes(st).await;
        // One-time keys used until the cut must not come back with the new listener.
        let read = self.read_log(st, now);
        let mut rewrite = read.as_ref().is_ok_and(|l| l.used);
        if stopped.is_ok() {
            st.open.clear();
            // Nobody writes to the log any more: it is emptied before the new listener starts.
            rewrite |= st.draining.take().is_some();
        }
        let ready = match read {
            _ if !st.unproven.is_empty() => Err(unproven_use()),
            Err(e) if st.waiting(now) => Err(e),
            _ if rewrite => match self.write_access(st, now) {
                Ok(()) => self.write_config(st, now),
                e => e,
            },
            _ => Ok(()),
        };
        if ready.is_err() || st.accepted(now).is_empty() {
            let closed = self.close_access(st, now).await;
            return ready.and(closed);
        }
        self.start_listener(st).await;
        stopped
    }

    /// The keys `sshd` accepts from the next login on.
    fn write_access(&self, st: &State, now: i64) -> Result<(), VpnError> {
        let account = self.account()?;
        sshd::ensure_dir(&self.key_dir)?;
        let accepted = (st.active(now)).filter(|k| !k.once || st.draining.is_none());
        let content = sshd::authorized_keys(accepted);
        sshd::write_for_sshd(
            &self.key_dir.join(sshd::AUTHORIZED_KEYS),
            &content,
            &account,
        )
    }

    fn write_config(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        let account = self.account()?;
        let guests = st.accepts_guests(now);
        let config = sshd::config(&self.key_dir, &account.name, st.store.listen_port, guests)
            .ok_or_else(|| VpnError::Failed("chemin d'installation non géré par sshd".into()))?;
        sshd::write_file(&self.key_dir.join(sshd::CONFIG), &config, 0o444, None)?;
        st.guests_configured = guests;
        Ok(())
    }

    /// Open or close the way to the proxy of the guests for the next logins. On SIGHUP the listener starts afresh
    /// with its new configuration (same process); its sessions go on.
    async fn configure_guests(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        if st.accepts_guests(now) == st.guests_configured {
            return Ok(());
        }
        self.write_config(st, now)?;
        if let Some(pid) = st.listener.as_ref().and_then(|p| p.pid()) {
            self.sys.signal(pid as i32, libc::SIGHUP);
            tokio::time::sleep(START_CHECK).await;
            self.check_exit(st).await;
        }
        Ok(())
    }

    /// Both in the order that never leaves a key with more rights than its own.
    async fn write_both(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        if st.accepts_guests(now) {
            // A guest key has a single login: `sshd` must be ready for it.
            self.configure_guests(st, now).await?;
            self.write_access(st, now)
        } else {
            self.write_access(st, now)?;
            self.configure_guests(st, now).await
        }
    }

    /// Add the new keys and withdraw the used ones without touching the open sessions. If that fails, nobody
    /// gets in any more.
    async fn refresh_access(&self, st: &mut State, now: i64) {
        let accepted = st.accepted(now);
        let State { applied, store, .. } = &mut *st;
        if let Some(applied) = applied {
            // An expired key stays: its session is still to be cut.
            applied.retain(|id| {
                (store.get(id)).is_some_and(|k| k.used_at.is_none() && k.expired(now))
            });
            applied.extend(accepted);
        } else if st.listener.is_none() {
            // Closed. After a cut that failed, on the contrary, `sshd` runs while everything is still to be
            // applied again.
            return;
        }
        let written = if st.unproven.is_empty() {
            self.write_both(st, now).await
        } else {
            Err(unproven_use())
        };
        if let Err(e) = written {
            let _ = self.close_access(st, now).await;
            st.retry_later(e.to_string());
        }
    }

    /// Start `sshd`; a failure is reported in the status and retried later.
    async fn start_listener(&self, st: &mut State) {
        if st.closed {
            return;
        }
        if let Err(e) = self.try_start(st).await {
            st.retry_later(e.to_string());
            return;
        }
        tokio::time::sleep(START_CHECK).await;
        self.check_exit(st).await;
    }

    async fn try_start(&self, st: &mut State) -> Result<(), VpnError> {
        let account = self.account()?;
        let log = self.log_path();
        // Everything was read, unless a session survived.
        st.log.keep = !st.unproven.is_empty() || st.dirty;
        st.log
            .restart(&log)
            .map_err(|e| VpnError::Failed(format!("journal de la clé VPN : {e}")))?;
        let args = [
            "-D".to_string(),
            "-e".to_string(),
            "-f".to_string(),
            self.key_dir
                .join(sshd::CONFIG)
                .to_string_lossy()
                .into_owned(),
        ];
        st.dirty = true;
        let p = self
            .sys
            .spawn_as(Path::new(SSHD), &args, &log, &account)
            .await
            .map_err(VpnError::Failed)?;
        st.listener = Some(p);
        st.started = Some(Instant::now());
        st.message = None;
        tracing::info!(port = st.store.listen_port, "VPN key listener started");
        Ok(())
    }

    /// Notice a listener that exited. Returns true while it runs.
    async fn check_exit(&self, st: &mut State) -> bool {
        let exited = match &st.listener {
            None => return false,
            Some(p) => p.exited().await.is_some(),
        };
        if exited {
            st.listener = None;
            let reason = sshd::exit_reason(&self.log_path(), st.store.listen_port);
            st.retry_later(format!("l'écoute des clés VPN s'est arrêtée : {reason}"));
        }
        !exited
    }

    async fn check_listener(&self, st: &mut State, now: i64) {
        if self.check_exit(st).await {
            if st.started.is_some_and(|t| t.elapsed() >= BACKOFF_MAX) {
                st.reset_backoff();
            }
            return;
        }
        if st.is_due() {
            // Sessions of the listener that died would keep the local ports: cut them too.
            let _ = self.apply(st, now).await;
        }
    }

    /// Stop the listener and every session; an error when one of them survives (or may have).
    async fn stop_processes(&self, st: &mut State) -> Result<(), VpnError> {
        if !st.dirty {
            return Ok(());
        }
        let config = self.key_dir.join(sshd::CONFIG);
        let listener = st.listener.as_ref().and_then(|p| p.pid()).map(|p| p as i32);
        let begin = Instant::now();
        // Before the listener dies: its sessions are then only linked to it by the account.
        let account = self.account();
        let mut known = HashSet::new();
        if let Ok(a) = &account {
            if let Ok(found) = sshd::processes(self.sys.as_ref(), a, listener, &config).await {
                known = found;
            }
        }
        for pid in known.iter().filter(|p| Some(**p) != listener) {
            self.sys.signal(*pid, libc::SIGTERM);
        }
        if let Some(p) = &st.listener {
            p.terminate(STOP_GRACE).await;
        }
        st.listener = None;
        st.started = None;
        let account = account?;
        let failed = |detail: &str| {
            VpnError::Failed(format!(
                "une connexion ouverte avec une clé VPN n'a pas pu être coupée ({detail}) : \
                 débranchez l'ordinateur distant ou redémarrez ce Mac"
            ))
        };
        loop {
            let mut left = sshd::alive(self.sys.as_ref(), &account, &known, &config)
                .await
                .map_err(|e| failed(&e))?;
            if left.is_empty() {
                st.dirty = false;
                return Ok(());
            }
            let elapsed = begin.elapsed();
            if elapsed >= 2 * STOP_GRACE {
                return Err(failed("processus sshd toujours actif"));
            }
            for pid in left.drain() {
                if elapsed >= STOP_GRACE {
                    self.sys.signal(pid, libc::SIGKILL);
                } else if known.insert(pid) {
                    self.sys.signal(pid, libc::SIGTERM);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Proxy of the guests
    // -----------------------------------------------------------------------------------------

    /// Run the proxy while a guest key may connect or is connected, and accept such keys only while it is ready.
    async fn tend_guests(&self, st: &mut State, now: i64) {
        if st.closed {
            return;
        }
        let waiting = st.guest_waiting(now);
        let was_ready = st.guest.ready;
        if !waiting && (st.paused || st.open_guests().next().is_none()) {
            st.guest.ready = false;
            if was_ready {
                self.refresh_access(st, now).await;
            }
            if st.guest.is_running() {
                st.guest.stop(&self.vpn_dir).await;
            }
            st.guest.message = None;
            st.guest_backoff = BACKOFF_MIN;
            st.guest_next_attempt = None;
            return;
        }
        if waiting && !guest::log_is_reliable(self.sys.as_ref(), &self.vpn_dir) {
            // With a guest connected, the proxy must still be looked after.
            if was_ready || st.open_guests().next().is_some() {
                self.withdraw_unlogged(st, now).await;
            } else {
                st.guest.message = Some(guest_no_space().to_string());
            }
            return;
        }
        let foreign = self.check_guest_proxy(st).await;
        if st.guest.ready != was_ready {
            self.refresh_access(st, now).await;
        }
        if foreign && st.open_guests().next().is_some() {
            // The guest would now talk to somebody else's program.
            let _ = self.apply(st, now).await;
        }
    }

    /// Update `st.guest.ready`, (re)starting the proxy if needed. Returns true when another program holds its port.
    async fn check_guest_proxy(&self, st: &mut State) -> bool {
        let sys = self.sys.as_ref();
        if let Some(reason) = st.guest.exited(&self.vpn_dir).await {
            st.guest_failed(format!(
                "le mandataire des clés invité s'est arrêté : {reason}"
            ));
        }
        let recent = (st.guest.checked).is_some_and(|t| t.elapsed() < ACTIVE_PERIOD);
        if st.guest.ready && recent {
            return false;
        }
        st.guest.checked = Some(Instant::now());
        let refused = guest::own_ranges(sys, &self.vpn_dir);
        if st.guest.is_outdated(&refused) {
            tracing::info!("addresses of this Mac changed: restarting the guest proxy");
            st.guest.stop(&self.vpn_dir).await;
        }
        let due = st.guest_next_attempt.is_none_or(|t| Instant::now() >= t);
        if !st.guest.is_running() && due {
            let started = match self.engine() {
                Some(engine) => {
                    (st.guest)
                        .start(sys, &engine, &self.vpn_dir, &self.key_dir, refused)
                        .await
                }
                None => Err(VpnError::Unavailable("sing-box est absent".into())),
            };
            match started {
                Ok(()) => {}
                Err(e) => st.guest_failed(format!(
                    "clés invité refusées, leur mandataire ne démarre pas : {e}"
                )),
            }
        }
        let port = st.guest.port(sys).await;
        st.guest.ready = st.guest.is_running() && port == guest::Port::Ours;
        if st.guest.ready {
            st.guest_next_attempt = None;
            st.guest.message = None;
        }
        port == guest::Port::Foreign
    }

    /// A guest opens no port here: only the log tells that its key was used. Once the disk is too full for `sshd` to
    /// write it, the waiting guest keys count as used.
    async fn withdraw_unlogged(&self, st: &mut State, now: i64) {
        let ids: Vec<String> = (st.store.active(now))
            .filter(|k| k.is_guest())
            .map(|k| k.id.clone())
            .collect();
        for id in &ids {
            // In doubt it is connected, until no session is left; cut like any other when the key expires.
            st.use_up(id, None, now);
            st.unlogged.insert(id.clone());
        }
        self.save_use(st, ids);
        self.refresh_access(st, now).await;
    }

    /// A key may connect or is connected, or may be after a restart, or something of them still runs: each opens a
    /// local proxy without a password, a way out for any program.
    pub async fn in_service(&self) -> bool {
        let st = self.lock().await;
        let waiting = st.store.active(pb_core::now_ts()).next().is_some();
        let running = st.dirty || !st.open.is_empty() || st.guest.is_running();
        waiting || running || st.unsaved_revocation
    }

    /// `None` when no guest key may connect or is connected.
    pub async fn guest_access(&self) -> Option<GuestAccess> {
        let st = self.lock().await;
        let account = self.account().ok()?;
        let peers: Vec<_> = st.open_guests().collect();
        let used = !peers.is_empty() || st.accepts_guests(pb_core::now_ts());
        (used && st.listener.is_some() && account.uid != 0).then(|| GuestAccess {
            listen_port: st.store.listen_port,
            uid: account.uid,
            peers: (peers.iter().copied().flatten())
                .map(|p| p.ip().to_canonical())
                .collect(),
        })
    }

    // -----------------------------------------------------------------------------------------
    // Sessions
    // -----------------------------------------------------------------------------------------

    /// Note the logins since the last call; a used one-time key is refused from now on.
    async fn follow_log(&self, st: &mut State, now: i64) {
        match self.read_log(st, now) {
            Ok(l) if l.reused => {
                st.reset_backoff();
                let _ = self.apply(st, now).await;
            }
            Ok(l) if l.used => self.refresh_access(st, now).await,
            Ok(_) => {}
            Err(e) if st.waiting(now) => {
                // Nothing would tell that the key was used.
                let _ = self.close_access(st, now).await;
                st.retry_later(e.to_string());
            }
            Err(e) => tracing::warn!(error = %e, "VPN key log unreadable"),
        }
    }

    /// Read the new lines of the log into the store and save it. The caller updates `sshd`.
    fn read_log(&self, st: &mut State, now: i64) -> Result<Logins, VpnError> {
        let account = self.account()?;
        // Sessions of previous runs are over: only the use of one-time keys matters.
        let replay = !st.replayed;
        // Once a key is used up, its marker tells: whoever fills the log cannot hinder an open session.
        st.log.keep = replay || !st.unproven.is_empty() || (st.waiting(now) && !st.drained());
        let lines = match st.log.new_lines(&self.log_path()) {
            Ok(l) => l,
            // `sshd` never ran.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && st.listener.is_none() => vec![],
            Err(e) => {
                return Err(VpnError::Failed(format!("journal de la clé VPN : {e}")));
            }
        };
        st.replayed = true;
        let mut just_used = HashSet::new();
        let mut logins = Logins::default();
        for line in lines {
            if let Some(peer) = sshd::parse_ended(&line, &account.name) {
                st.open.retain(|_, p| *p != Some(peer));
                continue;
            }
            let Some((fingerprint, peer)) = sshd::parse_login(&line, &account.name) else {
                continue;
            };
            let known = st.store.keys.iter().find(|k| k.fingerprint == fingerprint);
            let Some(k) = known else {
                continue;
            };
            let id = k.id.clone();
            if !k.once {
                if !replay {
                    self.seen(st, &id, now);
                }
            } else if k.used_at.is_none() {
                st.use_up(&id, peer, now);
                just_used.insert(id);
            } else if !replay || just_used.contains(&id) {
                tracing::warn!(%id, "one-time VPN key used twice");
                // Unknown origin: only the cut ends both sessions.
                st.open.insert(id.clone(), None);
                st.reused.insert(id);
                logins.reused = true;
            }
        }
        if !just_used.is_empty() {
            logins.used = true;
            self.save_use(st, just_used);
        }
        Ok(logins)
    }

    /// Either of the marker and `keys.json` is enough for the keys to be refused after a crash. Without both,
    /// the caller closes everything ([`KeyService::refresh_access`], [`KeyService::restart`]).
    fn save_use(&self, st: &mut State, ids: impl IntoIterator<Item = String>) {
        for id in ids {
            if let Err(e) = store::disarm(&self.vpn_dir, &id) {
                tracing::warn!(%id, error = %e, "marker of a used one-time VPN key not removed");
                st.unproven.insert(id);
            }
        }
        if let Err(e) = self.save(st) {
            tracing::warn!(error = %e, "use of a one-time VPN key not saved");
            st.unsaved = Some(e.to_string());
        }
    }

    /// Empty a log that grew too much while a one-time key waits, without missing its login nor cutting the
    /// sessions: anyone who reaches the port can fill the log.
    async fn drain_log(&self, st: &mut State, now: i64) {
        if st.draining.is_none() {
            if st.log.is_full() && st.waiting(now) {
                st.draining = Some(Instant::now());
                self.refresh_access(st, now).await;
            }
        } else if !st.waiting(now) || (st.drained() && !st.log.is_full()) {
            st.draining = None;
            self.refresh_access(st, now).await;
        }
    }

    /// Waiting one-time keys whose local port is open: they logged in. A guest key has none
    /// ([`KeyService::withdraw_unlogged`]).
    async fn held_ports(&self, st: &mut State, now: i64) -> Vec<String> {
        let mut held = Vec::new();
        let Ok(account) = self.account() else {
            return held;
        };
        let recent = st
            .ports_checked
            .is_some_and(|t| t.elapsed() < ACTIVE_PERIOD);
        if recent || !st.waiting(now) {
            return held;
        }
        st.ports_checked = Some(Instant::now());
        for k in (st.store.keys.iter()).filter(|k| k.waiting(now) && !k.is_guest()) {
            // Also while a failed cut is retried. A port kept by a former key uses this one up for nothing,
            // which is the safe side.
            if self.sys.tcp_listener_uid(k.socks_port).await == Some(account.uid) {
                held.push(k.id.clone());
            }
        }
        held
    }

    /// Those the log does not mention (full disk) are used all the same.
    async fn use_up_held(&self, st: &mut State, held: Vec<String>, now: i64) {
        let mut used = Vec::new();
        for id in held {
            if st.store.get(&id).is_some_and(|k| k.waiting(now)) {
                st.use_up(&id, None, now);
                used.push(id);
            }
        }
        if !used.is_empty() {
            self.save_use(st, used);
            self.refresh_access(st, now).await;
        }
    }

    /// Notice the end of sessions the log says nothing about (lost connections): no port held, and no process
    /// left but the listener. In doubt they count as open, and are cut when their key expires.
    async fn forget_ended(&self, st: &mut State) {
        let Some(listener) = st.listener.as_ref().and_then(|p| p.pid()) else {
            return;
        };
        let Ok(account) = self.account() else {
            return;
        };
        if st.open.is_empty() {
            return;
        }
        // The connection tells for a guest, whose proxy must not outlive its session.
        if st.open_guests().any(Option::is_some) {
            if let Some(ports) = self.sys.tcp_peer_ports(st.store.listen_port).await {
                let State { open, store, .. } = &mut *st;
                open.retain(|id, peer| {
                    let guest = store.get(id).is_some_and(StoredKey::is_guest);
                    !guest || peer.is_none_or(|p| ports.contains(&p.port()))
                });
            }
        }
        for id in st.open.keys() {
            let key = st.store.get(id).filter(|k| !k.is_guest());
            let port = key.map(|k| k.socks_port);
            if let Some(port) = port {
                if self.sys.tcp_listener_uid(port).await == Some(account.uid) {
                    return;
                }
            }
        }
        let listener = listener as i32;
        let config = self.key_dir.join(sshd::CONFIG);
        let found = sshd::processes(self.sys.as_ref(), &account, Some(listener), &config).await;
        // The listener itself must be seen, or the list says nothing.
        if found.is_ok_and(|f| f == HashSet::from([listener])) {
            st.open.clear();
        }
    }

    fn seen(&self, st: &mut State, id: &str, now: i64) {
        let Some(k) = st.store.keys.iter_mut().find(|k| k.id == id) else {
            return;
        };
        if k.last_seen
            .is_some_and(|t| (0..SEEN_INTERVAL).contains(&(now - t)))
        {
            return;
        }
        k.last_seen = Some(now);
        if let Err(e) = self.save(st) {
            tracing::warn!(error = %e, "cannot save keys.json");
        }
    }

    /// State of the local port of this key. It must be held by the `sshd` account: a local program squatting
    /// it does not count.
    async fn proxy(&self, st: &State, key: &StoredKey, now: i64) -> Proxy {
        let Ok(account) = self.account() else {
            return Proxy::Down;
        };
        if key.expired(now) {
            return Proxy::Down;
        }
        if key.is_guest() {
            let up = st.listener.is_some() && st.open.contains_key(&key.id);
            return if up { Proxy::Up } else { Proxy::Down };
        }
        let accepted = (st.applied.as_ref())
            .is_some_and(|a| a.contains(&key.id) || st.open.contains_key(&key.id));
        match self.sys.tcp_listener_uid(key.socks_port).await {
            None => Proxy::Down,
            Some(uid) if uid != account.uid => Proxy::Foreign,
            Some(_) if st.listener.is_some() && accepted => Proxy::Up,
            Some(_) => Proxy::Down,
        }
    }

    /// Address of the session that holds the port, not of the latest login: a second computer logging in with
    /// the same key gets no port and must not pass for the exit.
    async fn peer(&self, st: &State, key: &StoredKey) -> Option<IpAddr> {
        if key.is_guest() {
            let peer = st.open.get(&key.id).copied().flatten();
            return peer.map(|p| p.ip().to_canonical());
        }
        self.sys
            .tcp_listener_peer(key.socks_port, st.store.listen_port)
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Operations
    // -----------------------------------------------------------------------------------------

    pub async fn status(&self) -> VpnKeyStatus {
        let now = pb_core::now_ts();
        let mut st = self.lock().await;
        if self.check_exit(&mut st).await {
            self.follow_log(&mut st, now).await;
        }
        let listening = st.listener.is_some();
        let mut messages: Vec<String> = st.message.iter().cloned().collect();
        if st.paused && st.store.active(now).next().is_some() {
            messages.push("les clés VPN sont en pause pendant le mode Tor".into());
        }
        if let Some(e) = &st.unsaved {
            let what = if st.unsaved_revocation {
                "une clé VPN révoquée serait de nouveau acceptée après un redémarrage"
            } else {
                "une clé VPN à usage unique a servi et reste refusée"
            };
            messages.push(format!(
                "{what} : enregistrement impossible, nouvel essai en cours ({e})"
            ));
        }
        for k in st.store.keys.iter().filter(|k| st.reused.contains(&k.id)) {
            messages.push(format!(
                "la clé à usage unique « {} » a servi deux fois : toutes les connexions ont été coupées et \
                 elle est refusée. Si vous ne l'avez pas lancée deux fois, quelqu'un d'autre a cette clé et \
                 son code",
                k.label
            ));
        }
        messages.extend(st.guest.message.clone());
        for k in (st.store.keys.iter()).filter(|k| st.unlogged.contains(&k.id)) {
            messages.push(format!(
                "la clé invité « {} » a été retirée : le disque est presque plein et Parabellum ne pourrait plus \
                 savoir si elle a servi. Libérez de l'espace, puis créez une autre clé",
                k.label
            ));
        }
        let mut keys = Vec::new();
        for k in st.store.keys.clone() {
            let proxy = self.proxy(&st, &k, now).await;
            if proxy == Proxy::Foreign {
                messages.push(format!(
                    "le port local {} est occupé par un autre programme : la clé « {} » ne peut pas se \
                     connecter",
                    k.socks_port, k.label
                ));
            }
            let connected = proxy == Proxy::Up;
            if connected {
                self.seen(&mut st, &k.id, now);
            }
            let stored = st.store.get(&k.id).unwrap_or(&k);
            let mut info = stored.info(st.store.in_use.as_ref() == Some(&k.id));
            info.connected = connected;
            if connected {
                info.peer_ip = self.peer(&st, &k).await.map(|ip| ip.to_string());
            }
            keys.push(info);
        }
        VpnKeyStatus {
            listening,
            listen_port: st.store.listen_port,
            message: (!messages.is_empty()).then(|| messages.join(" ; ")),
            keys,
        }
    }

    /// The key chosen as VPN exit, and whether its proxy can be used right now.
    pub async fn selected(&self) -> Option<SelectedKey> {
        let now = pb_core::now_ts();
        let mut st = self.lock().await;
        let key = st.store.get(st.store.in_use.as_deref()?)?.clone();
        if self.check_exit(&mut st).await {
            self.follow_log(&mut st, now).await;
        }
        let connected = self.proxy(&st, &key, now).await == Proxy::Up;
        let peer_ip = if connected {
            self.peer(&st, &key).await
        } else {
            None
        };
        Some(SelectedKey {
            peer_ip,
            id: key.id,
            label: key.label,
            socks_port: key.socks_port,
            connected,
        })
    }

    /// Choose (or stop choosing) the key used as VPN exit.
    pub async fn select(&self, id: Option<&str>) -> Result<(), VpnError> {
        let mut st = self.lock().await;
        if let Some(id) = id {
            let now = pb_core::now_ts();
            let k = st.store.get(id).ok_or_else(unknown_key)?;
            if k.expired(now) {
                return Err(VpnError::Invalid("cette clé VPN a expiré".into()));
            }
            if k.kind == VpnKeyKind::Guest {
                return Err(VpnError::Invalid(
                    "une clé invité ne peut pas servir de sortie au VPN".into(),
                ));
            }
            if k.used_at.is_some() && self.proxy(&st, k, now).await != Proxy::Up {
                return Err(VpnError::Invalid(
                    "cette clé VPN à usage unique a déjà servi et n'est plus connectée".into(),
                ));
            }
        }
        let before = std::mem::replace(&mut st.store.in_use, id.map(str::to_string));
        if let Err(e) = self.save(&mut st) {
            st.store.in_use = before;
            return Err(save_error(e));
        }
        Ok(())
    }

    /// Create a key. The passphrase and the private key exist only in the returned bundle.
    pub async fn create(
        &self,
        label: &str,
        addresses: &[String],
        days: Option<u32>,
    ) -> Result<VpnKeyBundle, VpnError> {
        let options = KeyOptions {
            days,
            ..Default::default()
        };
        self.create_with(label, addresses, options).await
    }

    /// [`KeyService::create`], with the kind of key and one-time use.
    pub async fn create_with(
        &self,
        label: &str,
        addresses: &[String],
        options: KeyOptions,
    ) -> Result<VpnKeyBundle, VpnError> {
        let KeyOptions { days, kind, once } = options;
        let guest = kind == VpnKeyKind::Guest;
        let once = once || guest;
        if guest && self.engine().is_none() {
            return Err(guest_needs_engine("il est absent"));
        }
        let label = store::clean_label(label).ok_or_else(|| {
            VpnError::Invalid(
                "nom de clé invalide : 1 à 32 lettres, chiffres, espaces, « - » ou « _ »".into(),
            )
        })?;
        let days = days.unwrap_or(if once {
            DEFAULT_DAYS_ONCE
        } else {
            DEFAULT_DAYS
        });
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(VpnError::Invalid(format!(
                "durée invalide : 1 à {MAX_DAYS} jours"
            )));
        }
        let mut st = self.lock().await;
        if st.closed {
            return Err(VpnError::Unavailable("Parabellum s'arrête".into()));
        }
        let addresses = create::parse_addresses(addresses, st.store.listen_port)?;
        if guest && !guest::log_is_reliable(self.sys.as_ref(), &self.vpn_dir) {
            return Err(guest_no_space());
        }
        let free_port = if guest { Some(0) } else { st.store.free_port() };
        let socks_port = match free_port {
            Some(p) if st.store.keys.len() < store::MAX_KEYS => p,
            _ => {
                return Err(VpnError::Invalid(format!(
                    "{} clés VPN au maximum : révoquez-en une",
                    store::MAX_KEYS
                )))
            }
        };
        let account = self.account()?;
        let host = self.host_key(&account, st.store.keys.is_empty()).await?;
        let passphrase = create::random_passphrase()?;
        let generated = create::generate_key(self.sys.as_ref(), &self.vpn_dir, &passphrase).await?;
        let mut id = create::random_id()?;
        while st.store.get(&id).is_some() {
            id = create::random_id()?;
        }
        let now = pb_core::now_ts();
        let key = StoredKey {
            id,
            label,
            public_key: generated.public.clone(),
            fingerprint: generated.fingerprint.clone(),
            socks_port,
            created_at: now,
            expires_at: now + i64::from(days) * 86_400,
            last_seen: None,
            kind,
            once,
            used_at: None,
        };
        if once {
            store::arm(&self.vpn_dir, &key.id).map_err(save_error)?;
        }
        st.store.keys.push(key.clone());
        if let Err(e) = self.save(&mut st) {
            st.store.remove(&key.id);
            let _ = store::disarm(&self.vpn_dir, &key.id);
            return Err(save_error(e));
        }
        st.reset_backoff();
        if guest {
            st.guest_next_attempt = None;
            st.guest_backoff = BACKOFF_MIN;
            self.tend_guests(&mut st, now).await;
        }
        // The key exists: a listener problem is reported by the status and retried.
        if self.check_exit(&mut st).await && st.applied.is_some() && !st.must_cut(now) {
            self.refresh_access(&mut st, now).await;
        } else {
            let _ = self.apply(&mut st, now).await;
        }
        drop(st);
        self.changed.notify_one();
        tracing::info!(id = %key.id, "VPN key created");
        let files = if guest {
            create::guest_files(&generated, &host, &addresses, &account.name)
        } else {
            create::usb_files(
                &generated,
                &host,
                &addresses,
                socks_port,
                &account.name,
                once,
            )
        };
        Ok(VpnKeyBundle {
            files,
            key: key.info(false),
            passphrase,
            addresses: addresses.iter().map(ToString::to_string).collect(),
        })
    }

    /// Public host key, generated once: the USB keys only trust this one.
    async fn host_key(&self, account: &SshAccount, may_replace: bool) -> Result<String, VpnError> {
        sshd::ensure_dir(&self.key_dir)?;
        let path = self.key_dir.join(sshd::HOST_KEY);
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            let private = create::read_small(&path.to_string_lossy())?;
            let public = create::host_public_key(self.sys.as_ref(), &self.vpn_dir, &private).await;
            if let Some(public) = public {
                // Same content: puts the expected owner and mode back.
                sshd::write_for_sshd(&path, &private, account)?;
                return Ok(public);
            }
            if !may_replace {
                return Err(VpnError::Failed(
                    "clé d'hôte illisible : révoquez toutes les clés VPN pour en créer une nouvelle"
                        .into(),
                ));
            }
        }
        let (private, public) = create::generate_host_key(self.sys.as_ref(), &self.vpn_dir).await?;
        sshd::write_for_sshd(&path, &private, account)?;
        let line = format!("{public}\n");
        sshd::write_file(&self.key_dir.join(sshd::HOST_KEY_PUB), &line, 0o444, None)?;
        Ok(public)
    }

    /// Forget a key and cut every session: the other keys reconnect, except a one-time key. An error means the
    /// key may still be usable, and says how.
    pub async fn revoke(&self, id: &str) -> Result<(), VpnError> {
        let mut st = self.lock().await;
        if !st.store.remove(id) {
            return Err(unknown_key());
        }
        st.reused.remove(id);
        st.unlogged.remove(id);
        // For a one-time key, enough to refuse it even if the list cannot be saved.
        let _ = store::disarm(&self.vpn_dir, id);
        // Cut it now even if the list cannot be saved.
        let saved = self.save(&mut st).map_err(|e| {
            st.unsaved = Some(e.to_string());
            st.unsaved_revocation = true;
            VpnError::Failed(format!(
                "la révocation n'a pas pu être enregistrée ({e}) : nouvel essai en cours ; d'ici là, un \
                 redémarrage de Parabellum accepterait de nouveau la clé"
            ))
        });
        st.reset_backoff();
        let now = pb_core::now_ts();
        let applied = self.apply(&mut st, now).await;
        // The proxy of the guests may have become useless.
        self.tend_guests(&mut st, now).await;
        drop(st);
        self.changed.notify_one();
        tracing::info!(%id, "VPN key revoked");
        match (applied, saved) {
            (Err(cut), Err(save)) => Err(VpnError::Failed(format!("{cut} ; {save}"))),
            (cut, save) => cut.and(save),
        }
    }
}

impl VpnService {
    /// [`VpnService::key_create`], with the kind of key and one-time use.
    pub async fn key_create_with(
        &self,
        label: &str,
        addresses: &[String],
        options: KeyOptions,
    ) -> Result<VpnKeyBundle, VpnError> {
        let guest = options.kind == VpnKeyKind::Guest;
        if guest {
            let engine = self.hooks.ensure_singbox().await;
            self.keys
                .set_engine(engine.map_err(|e| guest_needs_engine(&e.to_string()))?);
        }
        let bundle = if addresses.is_empty() {
            let home: Vec<String> = self.home_address().await.into_iter().collect();
            self.keys.create_with(label, &home, options).await
        } else {
            self.keys.create_with(label, addresses, options).await
        };
        if guest {
            // The kill switch must let the guest in.
            self.wake.notify_one();
        }
        bundle
    }
}

#[cfg(test)]
mod tests;
