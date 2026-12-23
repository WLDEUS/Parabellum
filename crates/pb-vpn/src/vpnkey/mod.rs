//! VPN keys: a USB key that, started by a consenting person on their computer, turns it into this Mac's
//! Internet exit.
//!
//! The remote computer runs `ssh -R 127.0.0.1:<socks port>` (remote dynamic forward) towards a dedicated
//! `sshd` started here as an unprivileged account; the result is a SOCKS5 proxy on 127.0.0.1 whose exit is the
//! remote computer (TCP only). That `sshd` accepts nothing but the known keys, and lets each of them do
//! nothing but listen on its own local port. It runs only while a key is valid.
//!
//! [`KeyService`] has its own lock: it never waits for the VPN tunnel.

pub mod create;
pub mod sshd;
pub mod store;

use crate::sys::{ProcessHandle, SshAccount, System, SSHD};
use crate::{fsutil, VpnError};
use pb_core::model::{VpnKeyBundle, VpnKeyStatus};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use store::{KeyStore, StoredKey};
use tokio::time::Instant;

pub const DEFAULT_DAYS: u32 = 90;
pub const MAX_DAYS: u32 = 365;
/// Loop period while a key is valid (expiry, listener health, log).
const ACTIVE_PERIOD: Duration = Duration::from_secs(5);
const IDLE_PERIOD: Duration = Duration::from_secs(60);
const BACKOFF_MIN: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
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

pub struct KeyService {
    sys: Arc<dyn System>,
    /// Root-only: `keys.json`, log.
    vpn_dir: PathBuf,
    /// Traversable by the `sshd` account: its configuration.
    key_dir: PathBuf,
    state: tokio::sync::Mutex<State>,
    changed: tokio::sync::Notify,
}

struct State {
    store: KeyStore,
    loaded: bool,
    listener: Option<Box<dyn ProcessHandle>>,
    started: Option<Instant>,
    /// Keys (ids) the running configuration accepts; `None` = to be (re)applied.
    applied: Option<Vec<String>>,
    /// `sshd` processes may be running.
    dirty: bool,
    /// The daemon is stopping: nothing starts any more.
    closed: bool,
    backoff: Duration,
    next_attempt: Option<Instant>,
    message: Option<String>,
    log: sshd::LogFollower,
    /// A revocation is missing from `keys.json` (why): saved again at every step.
    unsaved: Option<String>,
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

fn unknown_key() -> VpnError {
    VpnError::NotFound("clé VPN inconnue".into())
}

impl KeyService {
    pub fn new(sys: Arc<dyn System>, vpn_dir: &Path, key_dir: &Path) -> Self {
        Self {
            sys,
            vpn_dir: vpn_dir.to_path_buf(),
            key_dir: key_dir.to_path_buf(),
            state: tokio::sync::Mutex::new(State {
                store: KeyStore::default(),
                loaded: false,
                listener: None,
                started: None,
                applied: None,
                dirty: false,
                closed: false,
                backoff: BACKOFF_MIN,
                next_attempt: None,
                message: None,
                log: sshd::LogFollower::default(),
                unsaved: None,
            }),
            changed: tokio::sync::Notify::new(),
        }
    }

    async fn lock(&self) -> tokio::sync::MutexGuard<'_, State> {
        let mut st = self.state.lock().await;
        if !st.loaded {
            st.loaded = true;
            st.store = KeyStore::load(&self.vpn_dir);
        }
        st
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
        if std::fs::symlink_metadata(&self.key_dir).is_err() {
            return;
        }
        st.dirty = true;
        if let Err(e) = self.close_access(&mut st).await {
            tracing::warn!(error = %e, "VPN key sessions of a previous run");
        }
    }

    /// Follow expiry, listener health and logins. Never returns: run it next to the VPN loop, then call
    /// [`KeyService::shutdown`].
    pub async fn run(&self) {
        loop {
            self.tick().await;
            let busy = {
                let st = self.lock().await;
                let active = st.store.active(pb_core::now_ts()).count() > 0;
                active || st.unsaved.is_some()
            };
            let period = if busy { ACTIVE_PERIOD } else { IDLE_PERIOD };
            tokio::select! {
                _ = self.changed.notified() => {}
                _ = tokio::time::sleep(period) => {}
            }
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
        let active: Vec<String> = st.store.active(now).map(|k| k.id.clone()).collect();
        if st.applied.as_ref() != Some(&active) {
            // Never delay the withdrawal of an expired key; retries of a failure wait.
            if st.applied.is_some() || st.is_due() {
                // The error is in the status message.
                let _ = self.apply(&mut st, now).await;
            }
            return;
        }
        if active.is_empty() {
            return;
        }
        self.check_listener(&mut st).await;
        self.follow_log(&mut st, now);
    }

    /// Cut every session and stop listening, for good.
    pub async fn shutdown(&self) {
        let mut st = self.lock().await;
        st.closed = true;
        self.retry_save(&mut st);
        if let Err(e) = self.close_access(&mut st).await {
            tracing::warn!(error = %e, "VPN key listener at shutdown");
        }
    }

    fn save(&self, st: &mut State) -> std::io::Result<()> {
        st.store.save(&self.vpn_dir)?;
        st.unsaved = None;
        Ok(())
    }

    fn retry_save(&self, st: &mut State) {
        if st.unsaved.is_none() {
            return;
        }
        match self.save(st) {
            Ok(()) => tracing::info!("VPN key revocation saved"),
            Err(e) => st.unsaved = Some(e.to_string()),
        }
    }

    /// No key accepted any more, then no session left.
    async fn close_access(&self, st: &mut State) -> Result<(), VpnError> {
        st.applied = None;
        let removed = fsutil::remove(&self.key_dir.join(sshd::AUTHORIZED_KEYS))
            .map_err(|e| VpnError::Failed(format!("retrait des clés VPN autorisées : {e}")));
        let stopped = self.stop_processes(st).await;
        removed.and(stopped)
    }

    /// Make `sshd` accept exactly the valid keys: rewrite its files, cut every session (they outlive the
    /// listener; the other keys reconnect by themselves), start again if a key remains.
    async fn apply(&self, st: &mut State, now: i64) -> Result<(), VpnError> {
        st.applied = None;
        st.message = None;
        let active: Vec<StoredKey> = st.store.active(now).cloned().collect();
        let res = if active.is_empty() {
            self.close_access(st).await
        } else {
            let written = self.write_config(st.store.listen_port, &active);
            if written.is_err() {
                let _ = self.close_access(st).await;
                written
            } else {
                let stopped = self.stop_processes(st).await;
                self.start_listener(st).await;
                stopped
            }
        };
        match &res {
            Ok(()) => st.applied = Some(active.into_iter().map(|k| k.id).collect()),
            Err(e) => st.retry_later(e.to_string()),
        }
        res
    }

    fn write_config(&self, port: u16, keys: &[StoredKey]) -> Result<(), VpnError> {
        let account = self.account()?;
        sshd::ensure_dir(&self.key_dir)?;
        // Keys first: from here on a withdrawn key cannot log in again.
        let path = self.key_dir.join(sshd::AUTHORIZED_KEYS);
        let content = sshd::authorized_keys(keys.iter());
        sshd::write_for_sshd(&path, &content, &account)?;
        let ports: Vec<u16> = keys.iter().map(|k| k.socks_port).collect();
        let config = sshd::config(&self.key_dir, &account.name, port, &ports)
            .ok_or_else(|| VpnError::Failed("chemin d'installation non géré par sshd".into()))?;
        sshd::write_file(&self.key_dir.join(sshd::CONFIG), &config, 0o444, None)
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

    async fn check_listener(&self, st: &mut State) {
        if self.check_exit(st).await {
            if st.started.is_some_and(|t| t.elapsed() >= BACKOFF_MAX) {
                st.reset_backoff();
            }
            return;
        }
        if st.is_due() {
            // Sessions of the listener that died would keep the local ports.
            match self.stop_processes(st).await {
                Ok(()) => self.start_listener(st).await,
                Err(e) => st.retry_later(e.to_string()),
            }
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
    // Sessions
    // -----------------------------------------------------------------------------------------

    /// Note the logins since the last call.
    fn follow_log(&self, st: &mut State, now: i64) {
        let Ok(account) = self.account() else {
            return;
        };
        let lines = match st.log.new_lines(&self.log_path()) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, "VPN key log unreadable");
                return;
            }
        };
        for line in lines {
            let Some(fingerprint) = sshd::parse_accepted(&line, &account.name) else {
                continue;
            };
            let known = st.store.keys.iter().find(|k| k.fingerprint == fingerprint);
            let Some(id) = known.map(|k| k.id.clone()) else {
                continue;
            };
            self.seen(st, &id, now);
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
        let accepted = st.applied.as_ref().is_some_and(|a| a.contains(&key.id));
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
        let listening = self.check_exit(&mut st).await;
        if listening {
            self.follow_log(&mut st, now);
        }
        let mut messages: Vec<String> = st.message.iter().cloned().collect();
        if let Some(e) = &st.unsaved {
            messages.push(format!(
                "une clé VPN révoquée serait de nouveau acceptée après un redémarrage : \
                 enregistrement impossible, nouvel essai en cours ({e})"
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
        let running = self.check_exit(&mut st).await;
        if running {
            self.follow_log(&mut st, now);
        }
        let connected = running && self.proxy(&st, &key, now).await == Proxy::Up;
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
            let k = st.store.get(id).ok_or_else(unknown_key)?;
            if k.expired(pb_core::now_ts()) {
                return Err(VpnError::Invalid("cette clé VPN a expiré".into()));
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
        let label = store::clean_label(label).ok_or_else(|| {
            VpnError::Invalid(
                "nom de clé invalide : 1 à 32 lettres, chiffres, espaces, « - » ou « _ »".into(),
            )
        })?;
        let days = days.unwrap_or(DEFAULT_DAYS);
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
        let socks_port = match st.store.free_port() {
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
        };
        st.store.keys.push(key.clone());
        if let Err(e) = self.save(&mut st) {
            st.store.remove(&key.id);
            return Err(save_error(e));
        }
        st.reset_backoff();
        // The key exists: a listener problem is reported by the status and retried.
        let _ = self.apply(&mut st, now).await;
        drop(st);
        self.changed.notify_one();
        tracing::info!(id = %key.id, "VPN key created");
        Ok(VpnKeyBundle {
            files: create::usb_files(&generated, &host, &addresses, socks_port, &account.name),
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

    /// Forget a key and cut its session. An error means the key may still be usable, and says how.
    pub async fn revoke(&self, id: &str) -> Result<(), VpnError> {
        let mut st = self.lock().await;
        if !st.store.remove(id) {
            return Err(unknown_key());
        }
        // Cut it now even if the list cannot be saved.
        let saved = self.save(&mut st).map_err(|e| {
            st.unsaved = Some(e.to_string());
            VpnError::Failed(format!(
                "la révocation n'a pas pu être enregistrée ({e}) : nouvel essai en cours ; d'ici là, un \
                 redémarrage de Parabellum accepterait de nouveau la clé"
            ))
        });
        st.reset_backoff();
        let applied = self.apply(&mut st, pb_core::now_ts()).await;
        drop(st);
        self.changed.notify_one();
        tracing::info!(%id, "VPN key revoked");
        match (applied, saved) {
            (Err(cut), Err(save)) => Err(VpnError::Failed(format!("{cut} ; {save}"))),
            (cut, save) => cut.and(save),
        }
    }
}

#[cfg(test)]
mod tests;
