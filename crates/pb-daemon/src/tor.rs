//! Tor mode for chosen applications (docs/TOR-MODE.md): glue between the daemon and [`pb_vpn::torapps::TorApps`].
//!
//! `tor.enabled` is saved before the service starts and taken back when it does not: dnscrypt-proxy follows it, and
//! without sing-box behind it the Mac has no names. The other way round, the service lets the network go before
//! `tor.enabled` is erased. Only [`disable`] opens a mode that has worked once.
//!
//! The VPN and DNS blocking are checked under `config_write`, and [`Tor::exclusion`] for a VPN brought up by hand
//! and the VPN keys, which the configuration does not show. Lock order: `op`, `arming`, `exclusion`, `config_write`.

use crate::ctx::Ctx;
use pb_core::config::{Config, VpnMode, TOR_MAX_APPS};
use pb_core::ipc::{DaemonEvent, ErrorCode, IpcError};
use pb_core::model::*;
use pb_core::paths::Paths;
use pb_vpn::torapps::{TorApps, TorHooks};
use pb_vpn::{NetAlert, VpnError, VpnHooks};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

/// Reading an application: a dead network share would block for ever.
const VALIDATE_TIMEOUT: Duration = Duration::from_secs(10);
/// The service undoes a first activation by itself after 45 s.
const ENABLE_TIMEOUT: Duration = Duration::from_secs(90);
const APPLY_TIMEOUT: Duration = Duration::from_secs(60);
/// Wait for another command on the Tor mode.
const OP_WAIT: Duration = Duration::from_secs(3);
/// How long [`disable`] follows an activation to make sure it gives up.
const STOP_WAIT: Duration = Duration::from_secs(5);
const RESUME_RETRY: Duration = Duration::from_secs(15);
const INFO_REFRESH: Duration = Duration::from_secs(30);
const MAX_PATH: usize = 1024;

pub const MSG_NEEDS_DNS: &str =
    "le mode Tor a besoin du blocage DNS : désactivez d'abord le mode Tor";
pub const MSG_NO_VPN: &str = "le mode Tor et le VPN s'excluent : désactivez d'abord le mode Tor";
const MSG_VPN_KEYS: &str =
    "une clé VPN est encore valable ou connectée, et une app choisie pourrait s'en servir pour éviter Tor : révoquez vos \
     clés VPN avant d'activer le mode Tor";
pub const MSG_SAFE_MODE: &str =
    "Parabellum est en mode sans échec : Internet reste coupé pour que les apps choisies ne sortent pas en direct. \
     Pour rendre Internet, désactivez le mode Tor ; les apps choisies se connecteront alors en direct.";
const MSG_CLOSED: &str =
    "Le mode Tor ne peut pas reprendre (configuration perdue ou abîmée) et Internet reste coupé. Pour le rendre, \
     désactivez le mode Tor ; les apps choisies se connecteront alors en direct.";
const MSG_RESUMING: &str = "Le mode Tor redémarre : Internet est coupé jusque-là.";
const MSG_DNS_KEPT: &str = "Le blocage DNS, activé avec le mode Tor, reste activé.";

/// Part of [`Ctx`].
pub struct Tor {
    service: OnceLock<Arc<TorApps>>,
    safe_mode: AtomicBool,
    /// Held by every command but [`disable`] and [`status`].
    op: Mutex<()>,
    /// Held from the moment `tor.enabled` is saved to the end of an activation, undone or not.
    arming: Mutex<()>,
    /// Held while a VPN is brought up or a VPN key created, or while the Tor mode checks that there is none.
    pub(crate) exclusion: Mutex<()>,
    /// Counts the calls of [`disable`]: an activation begun before gives up.
    stops: AtomicU64,
    /// DNS blocking was turned on by [`enable`].
    dns_added: AtomicBool,
    /// One application read at a time.
    reading: Arc<Mutex<()>>,
    infos: StdMutex<Infos>,
    changed: Notify,
    /// Is this program safe to start? Replaced by tests, which do not run as root.
    engine_check: StdMutex<EngineCheck>,
}

type EngineCheck = fn(&Path) -> Result<(), IpcError>;

/// What is known of the applications while the service is stopped.
#[derive(Default)]
struct Infos {
    by_path: HashMap<String, TorAppInfo>,
    at: Option<Instant>,
}

impl Default for Tor {
    fn default() -> Self {
        Self {
            service: OnceLock::new(),
            safe_mode: AtomicBool::new(false),
            op: Mutex::new(()),
            arming: Mutex::new(()),
            exclusion: Mutex::new(()),
            stops: AtomicU64::new(0),
            dns_added: AtomicBool::new(false),
            reading: Arc::default(),
            infos: StdMutex::default(),
            changed: Notify::new(),
            engine_check: StdMutex::new(check_engine),
        }
    }
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn bad(m: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::BadRequest, m)
}

fn unavailable(m: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::Unavailable, m)
}

fn cancelled() -> IpcError {
    IpcError::new(ErrorCode::Internal, "activation du mode Tor annulée")
}

struct Hooks {
    ctx: Weak<Ctx>,
}

impl TorHooks for Hooks {
    fn status_changed(&self, _: &TorStatus) {
        // `publish_loop` completes it: the service forgets its applications once stopped.
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.tor.changed.notify_one();
        }
    }

    fn alert(&self, alert: NetAlert) {
        if let Some(ctx) = self.ctx.upgrade() {
            tokio::spawn(async move { crate::vpn::raise_net_alert(&ctx, alert).await });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Rules shared with the VPN, DNS blocking and the settings
// ---------------------------------------------------------------------------------------------

/// What [`Config::validate`] refuses too, in words meant for the user.
pub fn check_config(cfg: &Config) -> Result<(), IpcError> {
    if cfg.tor.enabled && !cfg.dns.enabled {
        return Err(bad(MSG_NEEDS_DNS));
    }
    if cfg.tor.enabled && cfg.vpn.mode != VpnMode::Off {
        return Err(bad(MSG_NO_VPN));
    }
    Ok(())
}

/// The VPN stays off with the Tor mode, also when only its rules are left.
pub fn refuse_vpn(ctx: &Ctx) -> Result<(), IpcError> {
    if excludes_vpn(ctx) {
        return Err(bad(MSG_NO_VPN));
    }
    Ok(())
}

/// The Tor mode is on, or its rules are left without the configuration that goes with them.
pub fn excludes_vpn(ctx: &Ctx) -> bool {
    ctx.config().tor.enabled || guard_armed(ctx)
}

/// The rules of the Tor mode are in force, or will be again at the next start.
pub fn guard_armed(ctx: &Ctx) -> bool {
    pb_vpn::tor_guard_armed(&ctx.paths)
}

/// For `pb_vpn::recover_tor_guard`, before the daemon loads its configuration. True when in doubt. It only decides for
/// an activation interrupted before its end: a mode that has worked stays closed anyway.
pub fn wanted_at_start(paths: &Paths) -> bool {
    match std::fs::read_to_string(paths.config_file()) {
        Ok(text) => Config::from_toml(&text).map_or(true, |c| c.tor.enabled),
        // Never written: the defaults.
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

// ---------------------------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------------------------

/// Prepare the service, without starting anything. In safe mode it can only be turned off.
pub fn init(ctx: &Arc<Ctx>, safe_mode: bool) {
    let hooks = Arc::new(Hooks {
        ctx: Arc::downgrade(ctx),
    });
    let engine = ctx.paths.bin_dir().join("parabellum");
    ctx.tor.safe_mode.store(safe_mode, Ordering::SeqCst);
    let _ = ctx
        .tor
        .service
        .set(TorApps::new(&ctx.paths, &engine, hooks));
}

/// Main loop of the service, until the shutdown.
pub async fn run(ctx: Arc<Ctx>) {
    if let Some(svc) = ctx.tor.service.get().cloned() {
        svc.run(ctx.shutdown_rx()).await;
    }
}

/// Daemon stop: sing-box and the Tor client stop, the rules stay.
pub async fn shutdown(ctx: &Ctx) {
    let Some(svc) = ctx.tor.service.get() else {
        return;
    };
    if tokio::time::timeout(Duration::from_secs(10), svc.shutdown())
        .await
        .is_err()
    {
        tracing::error!("Tor mode shutdown timed out");
    }
}

/// Start again a mode that was on. One that has worked stays closed until it is back, however long it takes.
pub async fn resume(ctx: Arc<Ctx>) {
    let Ok(svc) = service(&ctx) else { return };
    if !ctx.config().tor.enabled {
        if guard_armed(&ctx) {
            raise(
                &ctx,
                "Mode Tor : Internet est coupé",
                MSG_CLOSED.into(),
                "tor-closed",
            )
            .await;
        }
        return;
    }
    let mut stop = ctx.shutdown_rx();
    loop {
        let error = {
            let arming = ctx.tor.arming.lock().await;
            let cfg = ctx.config();
            if !cfg.tor.enabled {
                return;
            }
            let Err(e) = start_service(&svc, &cfg.tor.apps).await else {
                // `op` comes before `arming`.
                drop(arming);
                return catch_up(&ctx, &svc, cfg.tor.apps.clone()).await;
            };
            if ctx.is_shutting_down() || !ctx.config().tor.enabled {
                return;
            }
            if !guard_armed(&ctx) {
                // An activation interrupted before its end: undone, the network is open.
                let e = give_up(&ctx, e).await;
                raise(
                    &ctx,
                    "Mode Tor désactivé : les apps choisies sortent en direct",
                    e.message,
                    "tor-not-resumed",
                )
                .await;
                return;
            }
            e
        };
        tracing::error!(error = %error.message, "Tor mode not resumed: the network stays closed");
        ctx.tor.changed.notify_one();
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tokio::time::sleep(RESUME_RETRY) => {}
        }
    }
}

/// The list may have changed while the service started with `started`, which [`change_apps`] could not apply.
async fn catch_up(ctx: &Arc<Ctx>, svc: &TorApps, started: Vec<String>) {
    let _op = ctx.tor.op.lock().await;
    let wanted = ctx.config().tor.clone();
    if !wanted.enabled || wanted.apps == started {
        return;
    }
    if let Err(e) = apply_apps(ctx, svc, &wanted.apps, started).await {
        raise(
            ctx,
            "Mode Tor : la liste des apps n'a pas pu être modifiée",
            format!(
                "{}. La liste d'avant est rétablie : une app ajoutée pendant le démarrage sort en direct.",
                e.message.trim_end_matches('.')
            ),
            "tor-list",
        )
        .await;
    }
    ctx.tor.changed.notify_one();
}

async fn raise(ctx: &Arc<Ctx>, title: &str, message: String, key: &str) {
    let alert = NetAlert {
        severity: Severity::High,
        title: title.into(),
        message,
        network_id: None,
        key: key.into(),
        offer_trust: false,
    };
    crate::vpn::raise_net_alert(ctx, alert).await;
}

/// Push [`status`] to the clients whenever it changes.
pub async fn publish_loop(ctx: Arc<Ctx>) {
    let mut stop = ctx.shutdown_rx();
    let mut last = None;
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = ctx.tor.changed.notified() => {}
        }
        let now = status(&ctx);
        if last.as_ref() != Some(&now) {
            ctx.bus.publish(DaemonEvent::Tor(now.clone()));
            last = Some(now);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

fn service(ctx: &Ctx) -> Result<Arc<TorApps>, IpcError> {
    ctx.tor
        .service
        .get()
        .cloned()
        .ok_or_else(|| unavailable("mode Tor non démarré"))
}

fn usable(ctx: &Ctx) -> Result<Arc<TorApps>, IpcError> {
    if ctx.tor.safe_mode.load(Ordering::SeqCst) {
        return Err(unavailable(
            "Parabellum est en mode sans échec : le mode Tor peut seulement être désactivé",
        ));
    }
    service(ctx)
}

async fn take_op(ctx: &Ctx) -> Result<tokio::sync::MutexGuard<'_, ()>, IpcError> {
    tokio::time::timeout(OP_WAIT, ctx.tor.op.lock())
        .await
        .map_err(|_| {
            IpcError::new(
                ErrorCode::Busy,
                "le mode Tor est déjà en cours de modification : réessayez dans un instant",
            )
        })
}

/// `tor_status`. What the service says, completed when it is stopped: applications of the list, network closed by
/// rules nobody looks after.
pub fn status(ctx: &Arc<Ctx>) -> TorStatus {
    let mut s = service(ctx).map(|svc| svc.status()).unwrap_or_default();
    if s.enabled {
        return s;
    }
    let cfg = ctx.config();
    s.apps = known_apps(ctx, &cfg.tor.apps);
    let safe = ctx.tor.safe_mode.load(Ordering::SeqCst);
    let armed = guard_armed(ctx);
    if safe {
        if armed {
            s.enabled = true;
            s.state = TorState::Error;
            s.message = Some(MSG_SAFE_MODE.into());
        } else if cfg.tor.enabled {
            s.state = TorState::Error;
            s.message = Some(
                "Parabellum est en mode sans échec : le mode Tor est arrêté, les apps choisies sortent en direct."
                    .into(),
            );
        }
    } else if cfg.tor.enabled {
        s.enabled = true;
        match &mut s.message {
            Some(m) if armed => {
                s.state = TorState::Error;
                m.push_str(". Internet reste coupé jusqu'au prochain essai, ou jusqu'à ce que vous désactiviez le mode Tor.");
            }
            _ => {
                s.state = TorState::Starting;
                s.message = armed.then(|| MSG_RESUMING.into());
            }
        }
    } else if armed {
        s.enabled = true;
        s.state = TorState::Error;
        s.message.get_or_insert_with(|| MSG_CLOSED.into());
    }
    s
}

/// `tor_enable`.
pub async fn enable(ctx: &Arc<Ctx>) -> Result<TorStatus, IpcError> {
    let svc = usable(ctx)?;
    if ctx.dev_mode {
        return Err(unavailable(
            "mode Tor indisponible sur une instance de développement",
        ));
    }
    let stops = ctx.tor.stops.load(Ordering::SeqCst);
    let _op = take_op(ctx).await?;
    if ctx.config().tor.enabled {
        return Ok(status(ctx));
    }
    check_start(ctx)?;
    check_vpn(ctx).await?;
    // Downloaded while the network is still open.
    crate::vpn::DaemonVpnHooks::new(ctx)
        .ensure_singbox()
        .await
        .map_err(crate::vpn::err)?;
    let check = *lock(&ctx.tor.engine_check);
    check(&ctx.paths.bin_dir().join("parabellum"))?;

    let _arming = ctx.tor.arming.lock().await;
    let apps = save_enabled(ctx, stops).await?;
    let result = start_service(&svc, &apps).await;
    // Whatever the service answered: the user may have turned it off meanwhile.
    if ctx.config().tor.enabled {
        match result {
            Ok(()) => {
                tracing::info!(apps = apps.len(), "Tor mode enabled");
                let mut s = status(ctx);
                if ctx.tor.dns_added.load(Ordering::SeqCst) && s.message.is_none() {
                    s.message =
                        Some("Le blocage DNS a été activé : le mode Tor en a besoin.".into());
                }
                return Ok(s);
            }
            // The rules stay, and the next start of the daemon resumes the mode.
            Err(e) if ctx.is_shutting_down() => return Err(e),
            Err(e) => {
                let _ = svc.disable().await;
                return Err(give_up(ctx, e).await);
            }
        }
    }
    svc.disable().await.map_err(crate::vpn::err)?;
    Err(cancelled())
}

/// What can be checked at once.
fn check_start(ctx: &Ctx) -> Result<(), IpcError> {
    let cfg = ctx.config();
    if cfg.tor.apps.is_empty() {
        return Err(bad("choisissez au moins une app pour le mode Tor"));
    }
    if ctx.panic.status().network_cut {
        return Err(bad(
            "le bouton panique a coupé le réseau : rétablissez-le avant d'activer le mode Tor",
        ));
    }
    if guard_armed(ctx) {
        return Err(bad(
            "le mode Tor coupe déjà Internet : désactivez-le, puis activez-le de nouveau",
        ));
    }
    if cfg.vpn.mode != VpnMode::Off {
        return Err(bad(if ctx.travel.is_active() {
            "le VPN est activé par le mode Voyage ou Haut risque : désactivez ce mode d'abord, le mode Tor et le VPN s'excluent"
        } else {
            "le VPN est activé : mettez-le sur « désactivé » d'abord, le mode Tor et le VPN s'excluent"
        }));
    }
    Ok(())
}

/// No VPN brought up by hand either, nor a VPN key: its local proxy would be a way around Tor (the caller holds `exclusion`, or only wants an early answer).
async fn check_vpn(ctx: &Ctx) -> Result<(), IpcError> {
    // Not started yet: `pb_vpn` pauses the keys as long as the rules of the Tor mode are in force.
    let Some(vpn) = ctx.vpn.get() else {
        return Ok(());
    };
    let s = vpn.status().await;
    if s.wanted || s.state != VpnState::Disconnected {
        return Err(bad(
            "le VPN est connecté : déconnectez-le avant d'activer le mode Tor",
        ));
    }
    if vpn.keys_in_service().await {
        return Err(bad(MSG_VPN_KEYS));
    }
    Ok(())
}

/// Check everything again and save `tor.enabled`, with DNS blocking. Returns the applications.
async fn save_enabled(ctx: &Arc<Ctx>, stops: u64) -> Result<Vec<String>, IpcError> {
    let _exclusion = ctx.tor.exclusion.try_lock().map_err(|_| {
        IpcError::new(
            ErrorCode::Busy,
            "le VPN est en cours de modification : réessayez dans un instant",
        )
    })?;
    let _write = ctx.config_write.lock().await;
    if ctx.tor.stops.load(Ordering::SeqCst) != stops {
        return Err(cancelled());
    }
    check_start(ctx)?;
    check_vpn(ctx).await?;
    let old = ctx.config();
    let mut new = (*old).clone();
    new.tor.enabled = true;
    new.dns.enabled = true;
    if !old.dns.enabled {
        ctx.backends.dns.enable(&new).await?;
    } else if ctx.dns_paused().is_none() && !ctx.backends.dns.status(&old).await.running {
        return Err(unavailable(
            "le blocage DNS ne répond pas, et le mode Tor en a besoin : réessayez dans un instant, ou désactivez et \
             réactivez le blocage DNS",
        ));
    }
    save(ctx, &new)?;
    ctx.tor.dns_added.store(!old.dns.enabled, Ordering::SeqCst);
    ctx.publish_config(new.clone());
    ctx.dns_paused_until.send_replace(None);
    Ok(new.tor.apps)
}

fn save(ctx: &Ctx, cfg: &Config) -> Result<(), IpcError> {
    crate::setup::save_config(&ctx.paths, cfg)
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
}

/// A blocked activation (application on a dead network share) must not leave the Mac without names.
async fn start_service(svc: &TorApps, apps: &[String]) -> Result<(), IpcError> {
    match tokio::time::timeout(ENABLE_TIMEOUT, svc.enable(apps)).await {
        Ok(r) => r.map(|_| ()).map_err(crate::vpn::err),
        Err(_) => Err(unavailable(
            "le mode Tor ne démarre pas : une app de la liste est peut-être sur un disque qui ne répond plus",
        )),
    }
}

/// `tor.enabled = false`, in force even when it cannot be written.
async fn save_disabled(ctx: &Ctx) -> Result<(), IpcError> {
    let _write = ctx.config_write.lock().await;
    let mut cfg = (*ctx.config()).clone();
    if !cfg.tor.enabled {
        return Ok(());
    }
    cfg.tor.enabled = false;
    let saved = save(ctx, &cfg);
    ctx.publish_config(cfg);
    saved
}

/// The activation failed: take the configuration back. Returns the error to report.
async fn give_up(ctx: &Ctx, mut e: IpcError) -> IpcError {
    if let Err(save) = save_disabled(ctx).await {
        tracing::error!(error = %save.message, "Tor mode: configuration not saved");
        e.message.push_str(
            ". De plus, la configuration n'a pas pu être enregistrée : le mode Tor sera réessayé au prochain démarrage",
        );
    }
    if ctx.tor.dns_added.swap(false, Ordering::SeqCst) {
        e.message = format!("{}. {MSG_DNS_KEPT}", e.message.trim_end_matches('.'));
    }
    ctx.tor.changed.notify_one();
    e
}

/// `tor_disable`. Never waits for an activation: it makes it give up.
pub async fn disable(ctx: &Arc<Ctx>) -> Result<TorStatus, IpcError> {
    let svc = service(ctx)?;
    ctx.tor.stops.fetch_add(1, Ordering::SeqCst);
    // On error the rules are still there: `tor.enabled` stays with them.
    svc.disable().await.map_err(crate::vpn::err)?;
    let saved = save_disabled(ctx).await;
    // An activation that had saved `tor.enabled` without having reached the service yet.
    let deadline = Instant::now() + STOP_WAIT;
    while ctx.tor.arming.try_lock().is_err() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        svc.disable().await.map_err(crate::vpn::err)?;
    }
    ctx.tor.changed.notify_one();
    if let Err(e) = saved {
        return Err(IpcError::new(
            e.code,
            format!(
                "Mode Tor désactivé, mais la configuration n'a pas pu être enregistrée ({}) : il se réactivera au \
                 prochain démarrage de Parabellum",
                e.message
            ),
        ));
    }
    tracing::info!("Tor mode disabled");
    let mut s = status(ctx);
    if ctx.tor.dns_added.swap(false, Ordering::SeqCst) && s.message.is_none() {
        s.message = Some(MSG_DNS_KEPT.into());
    }
    Ok(s)
}

/// `tor_add_app`. The path is chosen by the user and read by root: [`TorApps::validate_app`] decides.
pub async fn add_app(ctx: &Arc<Ctx>, path: &str) -> Result<TorStatus, IpcError> {
    let svc = usable(ctx)?;
    if path.len() > MAX_PATH || !path.starts_with('/') {
        return Err(bad("indiquez le chemin complet de l'app"));
    }
    let info = read_app(ctx, &svc, path).await?.map_err(crate::vpn::err)?;
    let _op = take_op(ctx).await?;
    let added = info.path.clone();
    lock(&ctx.tor.infos).by_path.insert(added.clone(), info);
    change_apps(ctx, &svc, move |cfg| {
        if cfg.tor.apps.contains(&added) {
            return Ok(());
        }
        if cfg.tor.apps.len() >= TOR_MAX_APPS {
            return Err(bad(format!("{TOR_MAX_APPS} apps au plus dans le mode Tor")));
        }
        cfg.tor.apps.push(added);
        Ok(())
    })
    .await
}

/// `tor_remove_app`.
pub async fn remove_app(ctx: &Arc<Ctx>, path: &str) -> Result<TorStatus, IpcError> {
    let svc = usable(ctx)?;
    let _op = take_op(ctx).await?;
    let path = path.trim_end_matches('/').to_string();
    change_apps(ctx, &svc, move |cfg| {
        let before = cfg.tor.apps.len();
        cfg.tor.apps.retain(|a| *a != path);
        if cfg.tor.apps.len() == before {
            return Err(IpcError::new(
                ErrorCode::NotFound,
                "cette app n'est pas dans la liste du mode Tor",
            ));
        }
        if cfg.tor.enabled && cfg.tor.apps.is_empty() {
            return Err(bad(
                "c'est la dernière app de la liste : désactivez plutôt le mode Tor",
            ));
        }
        Ok(())
    })
    .await
}

/// Save the list changed by `f`, then apply it if the mode is on. The caller holds `op`.
async fn change_apps(
    ctx: &Arc<Ctx>,
    svc: &TorApps,
    f: impl FnOnce(&mut Config) -> Result<(), IpcError>,
) -> Result<TorStatus, IpcError> {
    let (old, new) = {
        let _write = ctx.config_write.lock().await;
        let old = ctx.config();
        let mut new = (*old).clone();
        f(&mut new)?;
        if new.tor.apps == old.tor.apps {
            return Ok(status(ctx));
        }
        save(ctx, &new)?;
        ctx.publish_config(new.clone());
        (old.tor.apps.clone(), new.tor)
    };
    ctx.tor.changed.notify_one();
    if new.enabled {
        apply_apps(ctx, svc, &new.apps, old).await?;
    }
    Ok(status(ctx))
}

/// Give the list to the running service; put `old` back in the configuration if it refuses: the list must not name
/// an application that goes out directly. The caller holds `op`.
async fn apply_apps(
    ctx: &Ctx,
    svc: &TorApps,
    apps: &[String],
    old: Vec<String>,
) -> Result<(), IpcError> {
    let applied = tokio::time::timeout(APPLY_TIMEOUT, svc.set_apps(apps))
        .await
        .unwrap_or_else(|_| Err(VpnError::Failed("le mode Tor ne répond pas".into())));
    let Err(e) = applied.map_err(crate::vpn::err) else {
        return Ok(());
    };
    let _write = ctx.config_write.lock().await;
    let mut cfg = (*ctx.config()).clone();
    if !cfg.tor.enabled {
        // Turned off meanwhile: there was nothing left to apply.
        return Ok(());
    }
    cfg.tor.apps = old;
    if let Err(e) = save(ctx, &cfg) {
        tracing::error!(error = %e.message, "Tor mode: list not saved");
    }
    ctx.publish_config(cfg);
    Err(e)
}

// ---------------------------------------------------------------------------------------------
// Applications and programs
// ---------------------------------------------------------------------------------------------

/// Read an application, one at a time: the thread of one that never answers is not joined by others. The outer
/// error is that of the wait.
async fn read_app(
    ctx: &Ctx,
    svc: &Arc<TorApps>,
    path: &str,
) -> Result<Result<TorAppInfo, VpnError>, IpcError> {
    let (reading, svc, path) = (ctx.tor.reading.clone(), svc.clone(), path.to_string());
    let read = async move {
        let turn = reading.lock_owned().await;
        // On its own: the turn is only given back once the disk has answered.
        tokio::spawn(async move {
            let _turn = turn;
            svc.validate_app(Path::new(&path)).await
        })
        .await
    };
    match tokio::time::timeout(VALIDATE_TIMEOUT, read).await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(IpcError::new(ErrorCode::Internal, e.to_string())),
        Err(_) => Err(unavailable(
            "l'app ne peut pas être lue : le disque ou le partage réseau ne répond pas",
        )),
    }
}

/// The applications of the list, read again in the background now and then.
fn known_apps(ctx: &Arc<Ctx>, apps: &[String]) -> Vec<TorAppInfo> {
    let mut infos = lock(&ctx.tor.infos);
    if !apps.is_empty() && infos.at.is_none_or(|t| t.elapsed() >= INFO_REFRESH) {
        infos.at = Some(Instant::now());
        if let (Ok(svc), Ok(rt)) = (service(ctx), tokio::runtime::Handle::try_current()) {
            rt.spawn(refresh_infos(ctx.clone(), svc, apps.to_vec()));
        }
    }
    apps.iter()
        .map(|a| infos.by_path.get(a).cloned().unwrap_or_else(|| bare(a)))
        .collect()
}

fn bare(path: &str) -> TorAppInfo {
    let name = Path::new(path).file_stem().unwrap_or_default();
    TorAppInfo {
        path: path.into(),
        name: name.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

async fn refresh_infos(ctx: Arc<Ctx>, svc: Arc<TorApps>, apps: Vec<String>) {
    let mut read = HashMap::new();
    for path in apps {
        let info = match read_app(&ctx, &svc, &path).await {
            Ok(Ok(info)) => info,
            Ok(Err(_)) => TorAppInfo {
                missing: true,
                ..bare(&path)
            },
            // The disk does not answer.
            Err(_) => return,
        };
        read.insert(path, info);
    }
    lock(&ctx.tor.infos).by_path = read;
    ctx.tor.changed.notify_one();
}

/// The Tor client is our CLI, started by root: same policy as dnscrypt-proxy.
fn check_engine(path: &Path) -> Result<(), IpcError> {
    let trust = pb_dns::trust::inspect_binary(path)
        .map_err(|_| unavailable("client Tor introuvable : réinstallez Parabellum"))?;
    if trust.trusted {
        return Ok(());
    }
    Err(unavailable(format!(
        "client Tor modifiable par un autre compte que root ({}) : réinstallez Parabellum",
        trust.reasons.join(" ; ")
    )))
}

#[cfg(test)]
mod tests;
