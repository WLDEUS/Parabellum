//! [`DnsManager`]: lists, proxy configuration, system DNS switching (with saved originals) and status.

use crate::lists::{render_name_file, ListBuilder};
use crate::packet::probe;
use crate::proxy_config::{
    parse_listen, render, render_relay_check, tor_forwarding_rules, ProxyConfigParams, Upstream,
};
use crate::system::{
    is_ours, is_unknown_service_error, load_saved, write_saved, Backend, SavedDns, SavedState,
};
use crate::{querylog, DnsError};
use crate::{
    ALLOWED_NAMES_FILE, BLOCKED_LOG_FILE, BLOCKED_NAMES_FILE, FORWARDING_RULES_FILE,
    LISTS_STATE_FILE, PROXY_CONFIG_FILE, RUNTIME_DIR, SAVED_DNS_FILE,
};
use pb_core::cache::TtlCell;
use pb_core::config::DnsConfig;
use pb_core::model::DnsStatus;
use pb_core::paths::Paths;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Unprivileged account dnscrypt-proxy switches to after binding port 53 (macOS, when run as root).
pub const PROXY_USER: &str = "nobody";

/// `dns/lists-state.json`: summary of the last list build (read by `status`, watched by the supervisor).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListsState {
    pub built_at: i64,
    pub blocked: u64,
    pub allowed: u64,
    pub list_version: Option<String>,
    pub truncated: bool,
}

/// How the proxy reaches the resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Encrypted, straight to `dns.upstream_servers` (they see our IP address).
    Direct,
    /// Through relays only (`dns.private_relay`).
    Relay,
    /// No resolver: everything goes to the sing-box of the Tor mode (`tor.enabled`).
    Tor,
}

/// Live information shared with the supervisor.
#[derive(Debug, Clone, Default)]
pub(crate) struct RuntimeInfo {
    pub(crate) message: Option<String>,
    pub(crate) failed_open: bool,
    pub(crate) listen: Option<String>,
    /// Last health check: healthy, in relay mode, with the system DNS applied.
    pub(crate) relay_active: bool,
}

/// System-wide DNS blocking manager. Share it in an `Arc` with the [`crate::DnsSupervisor`].
pub struct DnsManager {
    paths: Paths,
    backend: Backend,
    proxy_user: Option<String>,
    switch_lock: tokio::sync::Mutex<()>,
    /// Saved services which could not be pointed at the proxy: retried by the periodic pass.
    unset: std::sync::Mutex<BTreeSet<String>>,
    runtime: std::sync::Mutex<RuntimeInfo>,
    /// Ancestors checked by the trust policy stop here (`/` in production; a temp dir in tests).
    trust_boundary: PathBuf,
    /// `queries_blocked_24h` (tails up to 64 MB of query logs): recomputed at most once a minute.
    blocked_24h: TtlCell<Option<u64>>,
    /// Serializes `blocked_24h` refreshes (v2-new review #5).
    blocked_24h_refresh: tokio::sync::Mutex<()>,
    /// Listen address whose last probe answered: a healthy proxy is not re-probed for a few seconds
    /// (failed probes are never cached, so a toggle sees the proxy come up at once).
    probe_ok: TtlCell<String>,
    /// Intelligence: receives every query name logged by the proxy (bounded, lossy).
    query_tap: std::sync::Mutex<Option<tokio::sync::mpsc::Sender<String>>>,
}

/// How long `queries_blocked_24h` is cached.
pub const BLOCKED_COUNT_TTL: Duration = Duration::from_secs(60);
/// How long a successful status probe is trusted.
pub const PROBE_OK_TTL: Duration = Duration::from_secs(5);

impl std::fmt::Debug for DnsManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsManager")
            .field("dns_dir", &self.paths.dns_dir())
            .finish()
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The system DNS servers pointing at our proxy (the listen IP; the port must be 53).
pub fn our_servers(listen: &str) -> Result<Vec<String>, DnsError> {
    let addr: SocketAddr = parse_listen(listen)?;
    if addr.port() != 53 {
        return Err(DnsError::Config(format!(
            "le port d'écoute doit être 53 pour servir de DNS système (actuel : {})",
            addr.port()
        )));
    }
    Ok(vec![addr.ip().to_string()])
}

/// Build the merged lists into `dns_dir` (blocking; call from `spawn_blocking` for big lists).
fn rebuild_lists_at(
    dns_dir: &Path,
    cfg: &DnsConfig,
    bundle_dir: Option<&Path>,
) -> Result<ListsState, DnsError> {
    std::fs::create_dir_all(dns_dir)?;
    let mut b = ListBuilder::new();
    let mut list_version = None;
    if let Some(dir) = bundle_dir {
        for (enabled, file) in [
            (cfg.block_malware, "malware.txt"),
            (cfg.block_ads, "ads.txt"),
            (cfg.block_trackers, "trackers.txt"),
        ] {
            if enabled {
                b.add_file(&dir.join("dns").join(file), false)?;
            }
        }
        b.add_file(&dir.join("dns").join("allowlist.txt"), true)?;
        list_version = bundle_version(dir);
    }
    // Intelligence: high-confidence domain-model verdicts (file present only when blocking is opted in).
    let ml = dns_dir.join(crate::ML_BLOCKED_FILE);
    if ml.is_file() {
        b.add_file(&ml, false)?;
    }
    b.add_entries(&cfg.custom_block, false);
    b.add_entries(&cfg.custom_allow, true);
    let truncated = b.truncated();
    let merged = b.finish();
    crate::fsutil::atomic_write(
        &dns_dir.join(BLOCKED_NAMES_FILE),
        render_name_file("bloqués", &merged.blocked).as_bytes(),
        0o644,
    )?;
    crate::fsutil::atomic_write(
        &dns_dir.join(ALLOWED_NAMES_FILE),
        render_name_file("autorisés", &merged.allowed).as_bytes(),
        0o644,
    )?;
    let st = ListsState {
        built_at: pb_core::now_ts(),
        blocked: merged.blocked.len() as u64,
        allowed: merged.allowed.len() as u64,
        list_version,
        truncated,
    };
    let bytes =
        serde_json::to_vec_pretty(&st).map_err(|e| DnsError::Io(std::io::Error::other(e)))?;
    crate::fsutil::atomic_write(&dns_dir.join(LISTS_STATE_FILE), &bytes, 0o644)?;
    if truncated {
        tracing::warn!(
            "DNS lists truncated at {} entries",
            crate::lists::MAX_ENTRIES
        );
    }
    tracing::info!(
        blocked = st.blocked,
        allowed = st.allowed,
        "DNS lists rebuilt"
    );
    Ok(st)
}

/// `version` of the bundle manifest (`<bundle>/manifest.json`), bounded read.
fn bundle_version(dir: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(dir.join(pb_core::db::MANIFEST_FILE)).ok()?;
    let mut buf = Vec::new();
    f.take(32 * 1024 * 1024).read_to_end(&mut buf).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    v.get("version")?.as_str().map(str::to_string)
}

impl DnsManager {
    /// Manager for the real system (macOS `networksetup`; no-op backend elsewhere).
    pub fn new(paths: Paths) -> Self {
        let proxy_user = (cfg!(target_os = "macos") && is_root()).then(|| PROXY_USER.to_string());
        Self::with_backend(paths, Backend::system(), proxy_user)
    }

    pub(crate) fn with_backend(paths: Paths, backend: Backend, proxy_user: Option<String>) -> Self {
        Self {
            paths,
            backend,
            proxy_user,
            switch_lock: tokio::sync::Mutex::new(()),
            unset: std::sync::Mutex::new(BTreeSet::new()),
            runtime: std::sync::Mutex::new(RuntimeInfo::default()),
            trust_boundary: PathBuf::from("/"),
            blocked_24h: TtlCell::new(BLOCKED_COUNT_TTL),
            blocked_24h_refresh: tokio::sync::Mutex::new(()),
            probe_ok: TtlCell::new(PROBE_OK_TTL),
            query_tap: std::sync::Mutex::new(None),
        }
    }

    /// Intelligence: send every query name the proxy logs to `tx` (names are dropped, never queued
    /// without bound, when the receiver is slow: DNS resolution never waits for the consumer).
    pub fn set_query_tap(&self, tx: tokio::sync::mpsc::Sender<String>) {
        *self.query_tap.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
    }

    pub(crate) fn query_tap(&self) -> Option<tokio::sync::mpsc::Sender<String>> {
        self.query_tap
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn set_trust_boundary(&mut self, b: &Path) {
        self.trust_boundary = b.to_path_buf();
    }

    /// `dns/dnscrypt-proxy.pid` (root-owned directory, written by the supervisor).
    pub fn pidfile_path(&self) -> PathBuf {
        self.dns_dir().join(crate::PIDFILE)
    }

    /// The proxy binary, checked: present and — when running as root — root-owned and not writable by
    /// group/others along its whole path. Returns the canonical path to execute.
    pub fn checked_proxy_binary(&self) -> Result<PathBuf, DnsError> {
        let bin = self.proxy_binary();
        if !bin.is_file() {
            return Err(DnsError::ProxyMissing);
        }
        let info = crate::trust::inspect_binary_under(&bin, &self.trust_boundary)?;
        if crate::trust::running_as_root() && !info.trusted {
            return Err(DnsError::Untrusted(format!(
                "{} : {}",
                bin.display(),
                info.reasons.join(" ; ")
            )));
        }
        Ok(info.canonical)
    }

    /// `dns/relay-check.pid`: pid of the trial proxy.
    pub(crate) fn relay_check_pidfile_path(&self) -> PathBuf {
        self.dns_dir().join(crate::RELAY_CHECK_PIDFILE)
    }

    // ----- paths -----

    pub fn dns_dir(&self) -> PathBuf {
        self.paths.dns_dir()
    }
    /// `components/dnscrypt-proxy/dnscrypt-proxy` (installed by pb-updater).
    pub fn proxy_binary(&self) -> PathBuf {
        crate::proxy_binary(&self.paths)
    }
    pub fn proxy_config_path(&self) -> PathBuf {
        self.dns_dir().join(PROXY_CONFIG_FILE)
    }
    pub fn saved_dns_path(&self) -> PathBuf {
        self.dns_dir().join(SAVED_DNS_FILE)
    }
    pub fn runtime_dir(&self) -> PathBuf {
        self.dns_dir().join(RUNTIME_DIR)
    }
    pub(crate) fn lists_state_path(&self) -> PathBuf {
        self.dns_dir().join(LISTS_STATE_FILE)
    }

    pub(crate) fn set_runtime(&self, f: impl FnOnce(&mut RuntimeInfo)) {
        let mut g = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut g);
    }

    fn runtime(&self) -> RuntimeInfo {
        self.runtime
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Last list build summary.
    pub fn lists_state(&self) -> Option<ListsState> {
        let bytes = std::fs::read(self.lists_state_path()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Network services whose DNS we changed (keys of `saved-dns.json`).
    pub fn managed_services(&self) -> Vec<String> {
        match load_saved(&self.saved_dns_path()) {
            SavedState::Present(s) => s.services.keys().cloned().collect(),
            _ => Vec::new(),
        }
    }

    /// The previous DNS servers are saved (even unreadable): the system DNS may point at the proxy, possibly
    /// since a run that crashed.
    pub(crate) fn has_saved_dns(&self) -> bool {
        load_saved(&self.saved_dns_path()) != SavedState::Absent
    }

    // ----- lists & config -----

    /// Merge the bundle lists (`<bundle>/dns/{malware,ads,trackers}.txt` per `block_*`, minus
    /// `dns/allowlist.txt`) with `custom_block` / `custom_allow`, write `dns/blocked-names.txt` and
    /// `dns/allowed-names.txt`. Returns the number of blocked patterns. CPU/IO heavy for big lists: call it
    /// from `spawn_blocking`. The supervisor restarts dnscrypt-proxy when it sees the new lists.
    pub fn rebuild_lists(
        &self,
        cfg: &DnsConfig,
        bundle_dir: Option<&Path>,
    ) -> Result<u64, DnsError> {
        rebuild_lists_at(&self.dns_dir(), cfg, bundle_dir).map(|s| s.blocked)
    }

    fn ensure_runtime_dir(&self) -> Result<(), DnsError> {
        let rt = self.runtime_dir();
        std::fs::create_dir_all(&rt)?;
        crate::fsutil::set_mode(&rt, 0o755)?;
        #[cfg(unix)]
        if let Some(user) = &self.proxy_user {
            if let Some((uid, gid)) = lookup_user(user) {
                std::os::unix::fs::chown(&rt, Some(uid), Some(gid))?;
                // Files created earlier by a root-run proxy must stay writable after the switch.
                if let Ok(rd) = std::fs::read_dir(&rt) {
                    for e in rd.flatten().take(64) {
                        let _ = hand_over_root_file(&e.path(), uid, gid);
                    }
                }
            } else {
                return Err(DnsError::Config(format!("utilisateur {user} introuvable")));
            }
        }
        Ok(())
    }

    /// Prepare `dns/runtime/` and render `dns/dnscrypt-proxy.toml`.
    fn render_proxy_config(&self, cfg: &DnsConfig, mode: Mode) -> Result<String, DnsError> {
        std::fs::create_dir_all(self.dns_dir())?;
        self.ensure_runtime_dir()?;
        let (b, a, fwd, rt) = (
            self.dns_dir().join(BLOCKED_NAMES_FILE),
            self.dns_dir().join(ALLOWED_NAMES_FILE),
            self.dns_dir().join(FORWARDING_RULES_FILE),
            self.runtime_dir(),
        );
        render(&ProxyConfigParams {
            listen: &cfg.listen,
            upstream: match mode {
                Mode::Direct => Upstream::Direct(&cfg.upstream_servers),
                Mode::Relay => Upstream::Relay,
                Mode::Tor => Upstream::Tor(&fwd),
            },
            blocked_names_file: &b,
            allowed_names_file: &a,
            runtime_dir: &rt,
            user_name: self.proxy_user.as_deref(),
        })
    }

    /// Write `dns/dnscrypt-proxy.toml` (and prepare `dns/runtime/`). Returns its path.
    /// Only for the supervisor, right before it spawns the proxy: another writer could swap the mode
    /// under a starting proxy, and `relay_active` would lie.
    pub(crate) fn write_proxy_config(
        &self,
        cfg: &DnsConfig,
        mode: Mode,
    ) -> Result<PathBuf, DnsError> {
        let text = self.render_proxy_config(cfg, mode)?;
        if mode == Mode::Tor {
            crate::fsutil::atomic_write(
                &self.dns_dir().join(FORWARDING_RULES_FILE),
                tor_forwarding_rules().as_bytes(),
                0o644,
            )?;
        }
        let path = self.proxy_config_path();
        crate::fsutil::atomic_write(&path, text.as_bytes(), 0o644)?;
        Ok(path)
    }

    /// Write `dns/relay-check.toml`, the configuration of the trial proxy. Returns its path.
    pub(crate) fn write_relay_check_config(&self, listen: SocketAddr) -> Result<PathBuf, DnsError> {
        self.ensure_runtime_dir()?;
        let text = render_relay_check(
            &listen.to_string(),
            &self.runtime_dir(),
            self.proxy_user.as_deref(),
        )?;
        let path = self.dns_dir().join(crate::RELAY_CHECK_CONFIG_FILE);
        // Read again by the proxy once it runs as `proxy_user`.
        let gid = match &self.proxy_user {
            Some(user) => Some(
                lookup_user(user)
                    .ok_or_else(|| DnsError::Config(format!("utilisateur {user} introuvable")))?
                    .1,
            ),
            None => None,
        };
        write_private(&path, text.as_bytes(), gid)?;
        Ok(path)
    }

    /// Make sure the lists exist (built from `db/current` if missing) and write the proxy config.
    pub(crate) async fn prepare(
        &self,
        cfg: &DnsConfig,
        force_lists: bool,
        mode: Mode,
    ) -> Result<PathBuf, DnsError> {
        self.prepare_lists(cfg, force_lists).await?;
        self.write_proxy_config(cfg, mode)
    }

    async fn prepare_lists(&self, cfg: &DnsConfig, force_lists: bool) -> Result<(), DnsError> {
        if force_lists || !self.dns_dir().join(BLOCKED_NAMES_FILE).exists() {
            let dns_dir = self.dns_dir();
            let cfg2 = cfg.clone();
            let current = self.paths.db_current();
            tokio::task::spawn_blocking(move || {
                let bundle = current.exists().then_some(current);
                rebuild_lists_at(&dns_dir, &cfg2, bundle.as_deref())
            })
            .await
            .map_err(|e| DnsError::Io(std::io::Error::other(e)))??;
        }
        Ok(())
    }

    // ----- system DNS -----

    /// Point every enabled network service at the proxy. Originals are saved to `saved-dns.json` **before**
    /// any change; services already saved keep their recorded originals; current values that are already
    /// ours are recorded as DHCP (never as our loopback address). With `only_new`, services already
    /// managed are left untouched (periodic network-change pass), except those that could never be switched.
    /// Returns the managed services: not a proof that they all use the proxy ([`Self::system_dns_is_ours`]).
    pub(crate) async fn apply_system_dns(
        &self,
        cfg: &DnsConfig,
        only_new: bool,
    ) -> Result<Vec<String>, DnsError> {
        let ours = our_servers(&cfg.listen)?;
        let _g = self.switch_lock.lock().await;
        let services = self.backend.list_services().await?;
        let path = self.saved_dns_path();
        let (mut saved, existed) = match load_saved(&path) {
            SavedState::Present(s) => (s, true),
            SavedState::Absent => (SavedDns::new(), false),
            SavedState::Corrupt => {
                tracing::error!("saved-dns.json is corrupt; keeping it aside");
                let _ = std::fs::rename(&path, path.with_extension("json.corrupt"));
                (SavedDns::new(), false)
            }
        };
        let mut to_set = Vec::new();
        let mut added = false;
        let unset = self.unset.lock().unwrap_or_else(|p| p.into_inner()).clone();
        for svc in &services {
            if saved.services.contains_key(svc) {
                if !only_new || unset.contains(svc) {
                    to_set.push(svc.clone());
                }
                continue;
            }
            let current = match self.backend.get_dns(svc).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(service = %svc, error = %e, "cannot read DNS servers; service skipped");
                    continue;
                }
            };
            let original = if is_ours(&current, &ours) {
                Vec::new()
            } else {
                current
            };
            saved.services.insert(svc.clone(), original);
            to_set.push(svc.clone());
            added = true;
        }
        if added || (!existed && !saved.services.is_empty()) {
            saved.saved_at = pb_core::now_ts();
            write_saved(&path, &saved)?;
        }
        let mut changed = false;
        let mut any_ours = false;
        let mut first_err = None;
        for svc in &to_set {
            let done = match self.backend.get_dns(svc).await {
                Ok(cur) if cur == ours => true,
                _ => match self.backend.set_dns(svc, &ours).await {
                    Ok(()) => {
                        changed = true;
                        true
                    }
                    Err(e) => {
                        tracing::warn!(service = %svc, error = %e, "cannot set DNS servers");
                        first_err.get_or_insert(e);
                        false
                    }
                },
            };
            let mut unset = self.unset.lock().unwrap_or_else(|p| p.into_inner());
            any_ours |= done;
            if done {
                unset.remove(svc);
            } else {
                unset.insert(svc.clone());
            }
        }
        if changed {
            self.backend.flush().await;
            tracing::info!(services = ?to_set, "system DNS pointed at dnscrypt-proxy");
        }
        self.set_runtime(|r| r.listen = Some(cfg.listen.clone()));
        match first_err {
            Some(e) if !any_ours => Err(e),
            _ => Ok(saved.services.keys().cloned().collect()),
        }
    }

    /// Reads the system back: there is at least one enabled network service, every one uses our proxy and
    /// nothing else, and so do the default resolvers in effect (a VPN app replaces those without changing
    /// the services). `false` when something cannot be read.
    pub(crate) async fn system_dns_is_ours(&self, cfg: &DnsConfig) -> bool {
        let Ok(ours) = our_servers(&cfg.listen) else {
            return false;
        };
        let services = match self.backend.list_services().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cannot list network services");
                return false;
            }
        };
        for svc in &services {
            match self.backend.get_dns(svc).await {
                Ok(cur) if cur == ours => {}
                Ok(cur) => {
                    tracing::info!(service = %svc, servers = ?cur, "service not using dnscrypt-proxy");
                    return false;
                }
                Err(e) => {
                    tracing::warn!(service = %svc, error = %e, "cannot read DNS servers");
                    return false;
                }
            }
        }
        if services.is_empty() {
            return false;
        }
        match self.backend.effective_dns().await {
            Ok(cur) if is_ours(&cur, &ours) => true,
            Ok(cur) => {
                tracing::info!(servers = ?cur, "default resolvers are not dnscrypt-proxy (VPN?)");
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the default resolvers");
                false
            }
        }
    }

    /// Restore the original DNS of every managed service (DHCP for empty entries), flush caches and delete
    /// `saved-dns.json`. Does **not** touch the configuration (`dns.enabled` stays as is, so the next start
    /// re-applies): this is the fast path for daemon shutdown (SIGTERM) and for fail-open.
    /// Returns the restored services. A no-op when nothing is saved.
    pub async fn restore_system_dns(&self) -> Result<Vec<String>, DnsError> {
        self.probe_ok.invalidate();
        self.set_runtime(|r| r.relay_active = false);
        let _g = self.switch_lock.lock().await;
        self.unset.lock().unwrap_or_else(|p| p.into_inner()).clear();
        let path = self.saved_dns_path();
        let saved = load_saved(&path);
        if saved == SavedState::Absent {
            return Ok(Vec::new());
        }
        // Disabled services included: one disabled since it was switched still points at the proxy. A
        // listing failure is not "no services": every saved service is then still attempted, and a service
        // is only forgotten once restored or reported as gone.
        let listing = self.backend.list_all_services().await;
        if let Err(e) = &listing {
            tracing::warn!(error = %e, "cannot list network services; restoring every saved service");
        }
        let mut restored = Vec::new();
        let mut failed = SavedDns::new();
        match saved {
            SavedState::Present(s) => {
                for (svc, original) in s.services {
                    match self.backend.set_dns(&svc, &original).await {
                        Ok(()) => restored.push(svc),
                        Err(e)
                            if is_unknown_service_error(&e)
                                || matches!(&listing, Ok(l) if !l.contains(&svc)) =>
                        {
                            tracing::info!(service = %svc, "network service gone: nothing to restore");
                        }
                        Err(e) => {
                            tracing::error!(service = %svc, error = %e, "cannot restore DNS servers");
                            failed.services.insert(svc, original);
                        }
                    }
                }
            }
            SavedState::Corrupt => {
                // Originals unknown: never leave a service pointing at a dead local proxy — back to DHCP.
                // Without the service list nothing can be done: keep the file for the next attempt.
                let services = listing.map_err(|e| {
                    DnsError::Command(format!(
                        "restauration impossible (liste des services) : {e}"
                    ))
                })?;
                let ours = ["127.0.0.1".to_string(), "::1".to_string()];
                for svc in &services {
                    if let Ok(cur) = self.backend.get_dns(svc).await {
                        if is_ours(&cur, &ours) && self.backend.set_dns(svc, &[]).await.is_ok() {
                            restored.push(svc.clone());
                        }
                    }
                }
                let _ = std::fs::rename(&path, path.with_extension("json.corrupt"));
            }
            SavedState::Absent => {}
        }
        self.backend.flush().await;
        if failed.services.is_empty() {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            tracing::info!(services = ?restored, "original system DNS restored");
            Ok(restored)
        } else {
            write_saved(&path, &failed)?;
            Err(DnsError::Command(format!(
                "restauration incomplète : {}",
                failed
                    .services
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
        }
    }

    // ----- high level -----

    /// Validate the configuration (loopback listen address on port 53, trusted proxy binary) and write
    /// the lists + a first `dnscrypt-proxy.toml` if there is none (the supervisor writes its own before each
    /// start, with the mode it chose; an existing file is never touched here). It does **not** touch the system DNS: only the
    /// [`crate::DnsSupervisor`] does, once its *own* dnscrypt-proxy child answers. The caller then
    /// publishes `dns.enabled = true` on the config channel.
    pub async fn enable(&self, cfg: &DnsConfig) -> Result<DnsStatus, DnsError> {
        self.probe_ok.invalidate();
        our_servers(&cfg.listen)?;
        self.checked_proxy_binary()?;
        self.prepare_lists(cfg, false).await?;
        let text = self.render_proxy_config(cfg, Mode::Direct)?;
        create_if_absent(&self.proxy_config_path(), text.as_bytes())?;
        let mut on = cfg.clone();
        on.enabled = true;
        self.set_runtime(|r| {
            r.message = Some("Activation en cours (démarrage de dnscrypt-proxy)…".into());
            r.listen = Some(cfg.listen.clone());
        });
        Ok(self.status(&on).await)
    }

    /// Restore the system DNS. The caller sets `dns.enabled = false` in the config (the supervisor then
    /// stops the proxy).
    pub async fn disable(&self) -> Result<DnsStatus, DnsError> {
        self.restore_system_dns().await?;
        self.set_runtime(|r| {
            r.message = None;
            r.failed_open = false;
        });
        let listen = self
            .runtime()
            .listen
            .unwrap_or_else(|| DnsConfig::default().listen);
        Ok(self
            .status(&DnsConfig {
                enabled: false,
                listen,
                ..DnsConfig::default()
            })
            .await)
    }

    /// Current status (cheap: a local UDP probe of at most 700 ms when enabled — skipped for a few seconds
    /// after a successful one —, small file reads, and a blocked-queries count cached for a minute).
    pub async fn status(&self, cfg: &DnsConfig) -> DnsStatus {
        let ls = self.lists_state().unwrap_or_default();
        let rt = self.runtime();
        let running = if cfg.enabled {
            match parse_listen(&cfg.listen) {
                Ok(addr) => self.probe_cached(&cfg.listen, addr).await,
                Err(_) => false,
            }
        } else {
            false
        };
        let managed_services = self.managed_services();
        DnsStatus {
            enabled: cfg.enabled,
            private_relay: cfg.private_relay,
            relay_active: cfg.enabled
                && cfg.private_relay
                && running
                && rt.relay_active
                && !managed_services.is_empty(),
            running,
            listen: cfg.listen.clone(),
            blocked_domains: ls.blocked,
            list_version: ls.list_version,
            queries_blocked_24h: self.blocked_queries_24h().await,
            managed_services,
            message: if cfg.enabled { rt.message } else { None },
            failed_open: cfg.enabled && rt.failed_open,
            paused_until: None,
        }
    }

    /// Probe `addr`; a success is remembered for [`PROBE_OK_TTL`] (per listen address).
    async fn probe_cached(&self, listen: &str, addr: SocketAddr) -> bool {
        if self.probe_ok.get().as_deref() == Some(listen) {
            return true;
        }
        let generation = self.probe_ok.generation();
        let ok = probe(addr, Duration::from_millis(700)).await.is_ok();
        if ok {
            self.probe_ok.put(generation, listen.to_string());
        }
        ok
    }

    /// Blocked queries of the last 24 h, from the query logs (off the async workers, cached).
    async fn blocked_queries_24h(&self) -> Option<u64> {
        let dir = self.runtime_dir();
        // Single flight: concurrent status calls wait for one tail instead of each starting one.
        let _refresh = self.blocked_24h_refresh.lock().await;
        self.blocked_24h
            .get_or_refresh(|| async move {
                let since = pb_core::now_ts() - 86_400;
                tokio::task::spawn_blocking(move || {
                    querylog::count_blocked_since(&dir, BLOCKED_LOG_FILE, since)
                })
                .await
                .unwrap_or(None)
            })
            .await
    }

    /// Crash safety at daemon start: if DNS blocking is disabled (or the proxy binary is missing) but
    /// `saved-dns.json` exists, the previous run died while the system DNS pointed at us — restore it.
    pub async fn recover_on_startup(&self, cfg: &DnsConfig) -> Result<(), DnsError> {
        if load_saved(&self.saved_dns_path()) == SavedState::Absent {
            return Ok(());
        }
        if !cfg.enabled {
            tracing::warn!("saved DNS found while DNS blocking is disabled: restoring");
            self.restore_system_dns().await?;
        } else if !self.proxy_binary().is_file() {
            tracing::warn!("dnscrypt-proxy missing: restoring the original DNS (fail-open)");
            self.restore_system_dns().await?;
            self.set_runtime(|r| {
                r.failed_open = true;
                r.message = Some("dnscrypt-proxy absent : DNS d'origine restaurés".into());
            });
        }
        Ok(())
    }
}

/// Create `path` with `data`; a file already there (even one created meanwhile) is left alone.
fn create_if_absent(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut f) => {
            f.write_all(data)?;
            crate::fsutil::set_mode(path, 0o644)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Write `path` for root and, with `gid`, for that group (mode 0640, otherwise 0600). Never readable by
/// anybody else, not even while it is written. Not atomic: its only reader is started afterwards.
fn write_private(path: &Path, data: &[u8], gid: Option<u32>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    if let Some(gid) = gid {
        std::os::unix::fs::fchown(&f, None, Some(gid))?;
        crate::fsutil::set_mode(path, 0o640)?;
    }
    Ok(())
}

/// uid/gid of a user (`getpwnam_r`).
#[cfg(unix)]
pub(crate) fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: `passwd` is plain old data; zeroed is a valid initial value for an out-parameter.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the duration of the call; buf length is passed correctly.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    Some((pwd.pw_uid, pwd.pw_gid))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::system::FakeNet;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// Held by every test which binds 127.0.0.1:53, or expects nobody to answer there.
    pub(crate) static PORT_53: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub(crate) fn fake_manager(
        root: &Path,
        services: &[(&str, &[&str])],
    ) -> (DnsManager, Arc<Mutex<FakeNet>>) {
        let paths = Paths::with_root(root);
        for d in paths.all_dirs() {
            std::fs::create_dir_all(d).unwrap();
        }
        let net = Arc::new(Mutex::new(FakeNet {
            services: services
                .iter()
                .map(|(n, s)| (n.to_string(), s.iter().map(|x| x.to_string()).collect()))
                .collect::<BTreeMap<_, _>>(),
            ..Default::default()
        }));
        (
            {
                let mut m = DnsManager::with_backend(paths, Backend::Fake(net.clone()), None);
                m.set_trust_boundary(root);
                m
            },
            net,
        )
    }

    fn saved(m: &DnsManager) -> SavedDns {
        match load_saved(&m.saved_dns_path()) {
            SavedState::Present(s) => s,
            o => panic!("{o:?}"),
        }
    }

    #[tokio::test]
    async fn saved_dns_state_machine() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(
            d.path(),
            &[
                ("Wi-Fi", &["192.168.1.1"]),
                ("Ethernet", &[]),
                ("VPN", &["127.0.0.1"]),
            ],
        );
        let cfg = DnsConfig {
            enabled: true,
            ..Default::default()
        };

        let managed = m.apply_system_dns(&cfg, false).await.unwrap();
        assert_eq!(managed, vec!["Ethernet", "VPN", "Wi-Fi"]);
        let s = saved(&m);
        assert_eq!(s.services["Wi-Fi"], vec!["192.168.1.1"]);
        assert_eq!(s.services["Ethernet"], Vec::<String>::new());
        assert_eq!(
            s.services["VPN"],
            Vec::<String>::new(),
            "our own 127.0.0.1 is never saved as an original"
        );
        for v in net.lock().unwrap().services.values() {
            assert_eq!(v, &vec!["127.0.0.1".to_string()]);
        }
        assert_eq!(net.lock().unwrap().flushes, 1);

        // Re-applying never overwrites the saved originals with our values.
        m.apply_system_dns(&cfg, false).await.unwrap();
        assert_eq!(saved(&m).services["Wi-Fi"], vec!["192.168.1.1"]);

        // A new service appears: only it is saved and switched.
        net.lock()
            .unwrap()
            .services
            .insert("iPhone USB".into(), vec!["10.0.0.1".into()]);
        let calls_before = net.lock().unwrap().set_calls.len();
        m.apply_system_dns(&cfg, true).await.unwrap();
        assert_eq!(saved(&m).services["iPhone USB"], vec!["10.0.0.1"]);
        assert_eq!(net.lock().unwrap().set_calls.len(), calls_before + 1);
        assert_eq!(
            m.status(&DnsConfig::default()).await.managed_services.len(),
            4
        );

        // Restore: originals back (DHCP = empty), file deleted; a vanished service is skipped.
        net.lock().unwrap().services.remove("VPN");
        let restored = m.restore_system_dns().await.unwrap();
        assert_eq!(restored, vec!["Ethernet", "Wi-Fi", "iPhone USB"]);
        {
            let n = net.lock().unwrap();
            assert_eq!(n.services["Wi-Fi"], vec!["192.168.1.1"]);
            assert_eq!(n.services["Ethernet"], Vec::<String>::new());
            assert_eq!(n.services["iPhone USB"], vec!["10.0.0.1"]);
        }
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);
        // Idempotent.
        assert!(m.restore_system_dns().await.unwrap().is_empty());
    }

    /// A failed service listing must never be taken for "no services" (Mac left on 127.0.0.1 with the
    /// originals lost), and a service disabled since it was switched gets its DNS back too.
    #[tokio::test]
    async fn restore_survives_listing_failure_and_disabled_services() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(
            d.path(),
            &[("Wi-Fi", &["192.168.1.1"]), ("Ethernet", &["9.9.9.9"])],
        );
        let cfg = DnsConfig {
            enabled: true,
            ..Default::default()
        };
        m.apply_system_dns(&cfg, false).await.unwrap();

        // Listing and setting both fail: error, nothing forgotten.
        {
            let mut n = net.lock().unwrap();
            n.fail_list = true;
            n.fail_set = true;
        }
        assert!(m.restore_system_dns().await.is_err());
        let s = saved(&m);
        assert_eq!(s.services["Wi-Fi"], vec!["192.168.1.1"]);
        assert_eq!(s.services["Ethernet"], vec!["9.9.9.9"]);

        // Listing still fails but setting works: every saved service is restored anyway.
        net.lock().unwrap().fail_set = false;
        let restored = m.restore_system_dns().await.unwrap();
        assert_eq!(restored, vec!["Ethernet", "Wi-Fi"]);
        assert_eq!(net.lock().unwrap().services["Wi-Fi"], vec!["192.168.1.1"]);
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);

        // Disabled after being switched: restored as well; a vanished one is dropped.
        net.lock().unwrap().fail_list = false;
        net.lock()
            .unwrap()
            .services
            .insert("USB LAN".into(), vec!["10.0.0.1".into()]);
        m.apply_system_dns(&cfg, false).await.unwrap();
        {
            let mut n = net.lock().unwrap();
            n.disabled.insert("Wi-Fi".into());
            n.services.remove("USB LAN");
        }
        assert_eq!(m.backend.list_services().await.unwrap(), vec!["Ethernet"]);
        let restored = m.restore_system_dns().await.unwrap();
        assert_eq!(restored, vec!["Ethernet", "Wi-Fi"]);
        assert_eq!(net.lock().unwrap().services["Wi-Fi"], vec!["192.168.1.1"]);
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);

        // Corrupt file + listing failure: error, file kept for the next attempt.
        std::fs::write(m.saved_dns_path(), b"{not json").unwrap();
        net.lock().unwrap().fail_list = true;
        assert!(m.restore_system_dns().await.is_err());
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Corrupt);
        net.lock().unwrap().fail_list = false;
        m.restore_system_dns().await.unwrap();
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);
    }

    #[tokio::test]
    async fn recovery_and_corrupt_state() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(
            d.path(),
            &[("Wi-Fi", &["127.0.0.1"]), ("Ethernet", &["9.9.9.9"])],
        );
        let cfg = DnsConfig::default(); // disabled
                                        // Crash left the system pointed at us with a saved file.
        let mut s = SavedDns::new();
        s.services
            .insert("Wi-Fi".into(), vec!["192.168.1.254".into()]);
        write_saved(&m.saved_dns_path(), &s).unwrap();
        m.recover_on_startup(&cfg).await.unwrap();
        assert_eq!(net.lock().unwrap().services["Wi-Fi"], vec!["192.168.1.254"]);
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);

        // Corrupt file: services still pointing at loopback go back to DHCP, others untouched.
        net.lock()
            .unwrap()
            .services
            .insert("Wi-Fi".into(), vec!["127.0.0.1".into()]);
        std::fs::write(m.saved_dns_path(), b"garbage").unwrap();
        m.restore_system_dns().await.unwrap();
        assert_eq!(net.lock().unwrap().services["Wi-Fi"], Vec::<String>::new());
        assert_eq!(net.lock().unwrap().services["Ethernet"], vec!["9.9.9.9"]);

        // Enabled but binary missing: fail-open on startup.
        let mut s = SavedDns::new();
        s.services.insert("Ethernet".into(), vec!["9.9.9.9".into()]);
        write_saved(&m.saved_dns_path(), &s).unwrap();
        m.recover_on_startup(&DnsConfig {
            enabled: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);

        // Port other than 53 cannot be used as system DNS.
        assert!(our_servers("127.0.0.1:5353").is_err());
        assert!(m
            .apply_system_dns(
                &DnsConfig {
                    listen: "127.0.0.1:5353".into(),
                    ..Default::default()
                },
                false
            )
            .await
            .is_err());
        // enable() without the proxy binary is refused.
        assert!(matches!(
            m.enable(&DnsConfig::default()).await,
            Err(DnsError::ProxyMissing)
        ));
    }

    #[tokio::test]
    async fn rebuilds_lists_from_bundle_and_custom() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        let bundle = d.path().join("bundle");
        std::fs::create_dir_all(bundle.join("dns")).unwrap();
        std::fs::write(
            bundle.join("manifest.json"),
            br#"{"version":"2026.10.25.1"}"#,
        )
        .unwrap();
        std::fs::write(
            bundle.join("dns/malware.txt"),
            "evil.example\nx.evil.example\n",
        )
        .unwrap();
        std::fs::write(bundle.join("dns/ads.txt"), "ads.example\n").unwrap();
        std::fs::write(bundle.join("dns/trackers.txt"), "t.example\n").unwrap();
        std::fs::write(bundle.join("dns/allowlist.txt"), "ok.ads.example\n").unwrap();
        let cfg = DnsConfig {
            block_trackers: false,
            custom_block: vec!["mine.example".into()],
            custom_allow: vec!["*.mine.example".into()],
            ..Default::default()
        };
        let n = m.rebuild_lists(&cfg, Some(&bundle)).unwrap();
        assert_eq!(
            n, 2,
            "evil.example + ads.example (custom block fully allowed, trackers off)"
        );
        let blocked = std::fs::read_to_string(m.dns_dir().join(BLOCKED_NAMES_FILE)).unwrap();
        assert!(blocked.contains("\nevil.example\n") && blocked.contains("\nads.example\n"));
        assert!(!blocked.contains("t.example") && !blocked.contains("mine.example"));
        let allowed = std::fs::read_to_string(m.dns_dir().join(ALLOWED_NAMES_FILE)).unwrap();
        assert!(allowed.contains("\nok.ads.example\n"));
        let st = m.status(&cfg).await;
        assert_eq!(st.blocked_domains, 2);
        assert_eq!(st.list_version.as_deref(), Some("2026.10.25.1"));
        assert!(!st.running && st.queries_blocked_24h.is_none());
        let p = m.write_proxy_config(&cfg, Mode::Direct).unwrap();
        let text = std::fs::read_to_string(p).unwrap();
        assert!(text.contains("blocked-names.txt") && !text.contains("user_name"));
        assert!(m.runtime_dir().is_dir());
    }

    #[tokio::test]
    async fn failed_services_are_retried_and_foreign_changes_noticed() {
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(d.path(), &[]);
        let cfg = DnsConfig::default();
        assert!(!m.system_dns_is_ours(&cfg).await, "no service at all");
        {
            let mut n = net.lock().unwrap();
            n.services
                .insert("Wi-Fi".into(), vec!["192.168.1.1".into()]);
            n.services.insert("Ethernet".into(), vec![]);
            n.fail_set_for.insert("Ethernet".into());
        }
        m.apply_system_dns(&cfg, false).await.unwrap();
        assert!(!m.system_dns_is_ours(&cfg).await, "one of two");
        net.lock().unwrap().fail_set_for.clear();
        m.apply_system_dns(&cfg, true).await.unwrap();
        assert!(m.system_dns_is_ours(&cfg).await, "retried");
        // A VPN app replaces the resolvers in effect; the services still show ours.
        for theirs in [vec!["10.2.0.1".to_string()], vec![]] {
            net.lock().unwrap().effective = Some(theirs);
            assert!(!m.system_dns_is_ours(&cfg).await);
        }
        net.lock().unwrap().effective = None;
        // After a crash: one service already ours, the other refuses. Still applied.
        {
            let mut n = net.lock().unwrap();
            n.services.insert("Ethernet".into(), vec![]);
            n.fail_set_for.insert("Ethernet".into());
        }
        m.apply_system_dns(&cfg, false).await.unwrap();
        net.lock().unwrap().fail_set_for.clear();
        m.apply_system_dns(&cfg, true).await.unwrap();
        assert!(m.system_dns_is_ours(&cfg).await);
        // Changed by someone else: noticed, not fought.
        let theirs = vec!["10.8.0.1".to_string()];
        net.lock()
            .unwrap()
            .services
            .insert("Wi-Fi".into(), theirs.clone());
        m.apply_system_dns(&cfg, true).await.unwrap();
        assert!(!m.system_dns_is_ours(&cfg).await);
        assert_eq!(net.lock().unwrap().services["Wi-Fi"], theirs);
        net.lock().unwrap().fail_list = true;
        assert!(!m.system_dns_is_ours(&cfg).await);
    }

    #[test]
    fn relay_check_config_is_private() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let (mut m, _net) = fake_manager(d.path(), &[]);
        let listen = "127.0.0.1:40123".parse().unwrap();
        let md = std::fs::metadata(m.write_relay_check_config(listen).unwrap()).unwrap();
        assert_eq!(md.mode() & 0o777, 0o600);
        if crate::trust::running_as_root() {
            m.proxy_user = Some(PROXY_USER.into());
            let md = std::fs::metadata(m.write_relay_check_config(listen).unwrap()).unwrap();
            assert_eq!(md.mode() & 0o777, 0o640);
            assert_eq!(
                (md.uid(), md.gid()),
                (0, lookup_user(PROXY_USER).unwrap().1)
            );
        }
    }

    #[tokio::test]
    async fn enable_only_prepares_and_refuses_non_loopback() {
        let _port = PORT_53.lock().await;
        let d = tempfile::tempdir().unwrap();
        let (m, net) = fake_manager(d.path(), &[("Wi-Fi", &["192.168.1.1"])]);
        let bin = m.proxy_binary();
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let st = m
            .enable(&DnsConfig {
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(st.enabled && !st.running);
        assert!(m.proxy_config_path().is_file() && m.dns_dir().join(BLOCKED_NAMES_FILE).is_file());
        assert!(
            net.lock().unwrap().set_calls.is_empty(),
            "enable() never touches the system DNS"
        );
        assert_eq!(load_saved(&m.saved_dns_path()), SavedState::Absent);

        // The file of a supervised proxy is never overwritten (its mode would no longer be the one in use).
        let cfg = DnsConfig {
            enabled: true,
            private_relay: true,
            ..Default::default()
        };
        m.write_proxy_config(&cfg, Mode::Relay).unwrap();
        let st = m.enable(&cfg).await.unwrap();
        assert!(st.private_relay && !st.relay_active);
        let text = std::fs::read_to_string(m.proxy_config_path()).unwrap();
        assert!(text.contains("[anonymized_dns]"));

        for bad in [
            "0.0.0.0:53",
            "192.168.1.10:53",
            "[::]:53",
            "10.0.0.1:53",
            "[fe80::1]:53",
            "localhost:53",
        ] {
            assert!(our_servers(bad).is_err(), "{bad}");
            let cfg = DnsConfig {
                enabled: true,
                listen: bad.into(),
                ..Default::default()
            };
            assert!(
                matches!(m.enable(&cfg).await, Err(DnsError::Config(_))),
                "{bad}"
            );
        }
        assert_eq!(our_servers("127.0.0.1:53").unwrap(), vec!["127.0.0.1"]);
        assert_eq!(our_servers("[::1]:53").unwrap(), vec!["::1"]);

        // A group/world-writable binary is refused when running as root.
        if crate::trust::running_as_root() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
            }
            assert!(matches!(
                m.checked_proxy_binary(),
                Err(DnsError::Untrusted(_))
            ));
        }
    }

    // ----- speed: status caches -----

    #[tokio::test]
    async fn status_caches_blocked_count_and_healthy_probe() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        std::fs::create_dir_all(m.runtime_dir()).unwrap();
        let now = pb_core::now_ts();
        let line =
            |t: i64| format!("time:{t}\thost:127.0.0.1\tqname:ads.example\tmessage:ads.example\n");
        let log = m.runtime_dir().join(BLOCKED_LOG_FILE);
        std::fs::write(&log, line(now - 10)).unwrap();
        // A resolver answering every query.
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen = srv.local_addr().unwrap().to_string();
        let resolver = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = srv.recv_from(&mut buf).await {
                let resp = crate::packet::tests::make_response(&buf[..n], 0);
                let _ = srv.send_to(&resp, peer).await;
            }
        });
        let cfg = DnsConfig {
            enabled: true,
            listen,
            ..Default::default()
        };
        let st = m.status(&cfg).await;
        assert!(st.running);
        assert_eq!(st.queries_blocked_24h, Some(1));

        // New log lines and a dead resolver: both answers still come from the caches.
        std::fs::write(&log, format!("{}{}", line(now - 10), line(now - 5))).unwrap();
        resolver.abort();
        let _ = resolver.await;
        let st = m.status(&cfg).await;
        assert!(st.running, "a healthy probe is trusted for PROBE_OK_TTL");
        assert_eq!(st.queries_blocked_24h, Some(1), "count cached");

        // Restoring the system DNS (disable / fail-open) drops the probe cache; failures are never cached.
        m.restore_system_dns().await.unwrap();
        let started = std::time::Instant::now();
        assert!(!m.status(&cfg).await.running);
        assert!(!m.status(&cfg).await.running);
        assert!(started.elapsed() < Duration::from_secs(3));

        // The count is recomputed once its cache expires.
        m.blocked_24h.invalidate();
        assert_eq!(m.status(&cfg).await.queries_blocked_24h, Some(2));
    }

    #[tokio::test]
    async fn status_probe_cache_is_per_listen_address() {
        let d = tempfile::tempdir().unwrap();
        let (m, _net) = fake_manager(d.path(), &[]);
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good = srv.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = srv.recv_from(&mut buf).await {
                let resp = crate::packet::tests::make_response(&buf[..n], 0);
                let _ = srv.send_to(&resp, peer).await;
            }
        });
        // A port nobody listens on.
        let dead = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().to_string()
        };
        let on = |listen: &str| DnsConfig {
            enabled: true,
            listen: listen.to_string(),
            ..Default::default()
        };
        assert!(m.status(&on(&good)).await.running);
        assert!(!m.status(&on(&dead)).await.running);
        assert!(m.status(&on(&good)).await.running);
    }
}

/// Gives a file left by a root-run proxy to the proxy's user. The directory is writable by that user, so
/// what is in it is untrusted: a hard link planted there to a root file (`/etc/sudoers`, our own daemon)
/// would otherwise be handed over by root (`chown` follows hard links, macOS has no protected_hardlinks).
/// Opened without following links, checked on the open descriptor (regular file, a single link, still
/// owned by root), changed through that descriptor: no race between the check and the change.
#[cfg(unix)]
pub(crate) fn hand_over_root_file(path: &Path, uid: u32, gid: u32) -> std::io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let md = f.metadata()?;
    if !md.file_type().is_file() || md.nlink() != 1 || md.uid() != 0 {
        return Ok(false);
    }
    std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
    Ok(true)
}

#[cfg(test)]
mod hardlink_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn hard_links_and_symlinks_are_never_handed_over() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"root file").unwrap();
        let link = d.path().join("runtime-hardlink");
        std::fs::hard_link(&victim, &link).unwrap();
        let sym = d.path().join("runtime-symlink");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        let me = std::fs::metadata(&victim).unwrap().uid();
        // nlink == 2: refused whoever owns it.
        assert!(!hand_over_root_file(&link, me, me).unwrap());
        // Symlink: not followed (ELOOP).
        assert!(hand_over_root_file(&sym, me, me).is_err());
        // A lone file is handed over only when root owns it.
        let lone = d.path().join("lone");
        std::fs::write(&lone, b"x").unwrap();
        let owner = std::fs::metadata(&lone).unwrap().uid();
        assert_eq!(
            hand_over_root_file(&lone, owner, owner).unwrap(),
            owner == 0
        );
    }
}
