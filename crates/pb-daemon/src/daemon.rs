//! Daemon lifecycle: start every task, graceful shutdown.

use crate::backends::{
    Backends, MonitorContext, NullEngine, NullEngineLoader, ReportSink, ScanEngine, ScanOpts,
};
use crate::ctx::Ctx;
use crate::ipc::AccessPolicy;
use crate::store::{Store, StoreHealth};
use crate::{actions, baseline, ipc, jobs, realtime, router, scheduler, setup, status};
use pb_core::config::Config;
use pb_core::events::MonitorEvent;
use pb_core::model::*;
use pb_core::paths::Paths;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use watchdog::{Limits, Watchdog};

pub mod watchdog;

/// Capacity of the monitor → daemon event channel.
pub const MONITOR_CHANNEL: usize = 4096;
/// Max time given to tasks to stop.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How to start.
pub struct DaemonOptions {
    pub paths: Paths,
    /// Unprivileged development instance.
    pub dev_mode: bool,
    pub backends: Backends,
    /// Start pb-monitor watchers (off in tests: events are injected with [`Daemon::monitor_sender`]).
    pub start_monitors: bool,
    /// Start scheduled work (updates, battery polling, component bootstrap, DNS stats).
    pub start_scheduler: bool,
    /// Override the access policy (tests); default: [`AccessPolicy::for_mode`]`(dev_mode)`.
    pub access: Option<AccessPolicy>,
}

/// kv: version of the daemon that ran last (detects updates).
pub const KV_LAST_VERSION: &str = "daemon_version";
/// Where older versions noted why they restarted themselves (`<unix ts> <message>`). Now a file, see
/// [`setup::write_crash_note`]; the key is still read once after an update.
pub const KV_CRASH_NOTE: &str = "daemon_crash_note";
/// How often [`Daemon::supervise`] looks at the background tasks.
const SUPERVISE_EVERY: Duration = Duration::from_secs(5);
const SERVER: &str = "serveur IPC";

/// What it means when a task ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// Only ends at shutdown: ending earlier is a failure, even without a panic.
    Forever,
    /// May end whenever its work is done.
    Once,
}

struct Task {
    name: &'static str,
    life: Lifetime,
    handle: JoinHandle<()>,
}

/// Background tasks and the watchdog following them.
struct Tasks {
    watchdog: Watchdog,
    list: Vec<Task>,
}

impl Tasks {
    fn new(watchdog: &Watchdog) -> Self {
        Self {
            watchdog: watchdog.clone(),
            list: Vec::new(),
        }
    }

    fn adopt(&mut self, name: &'static str, life: Lifetime, handle: JoinHandle<()>) {
        self.list.push(Task { name, life, handle });
    }

    /// Spawn a task that may legitimately wait for hours.
    fn spawn<F>(&mut self, name: &'static str, life: Lifetime, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let a = self.watchdog.activity(name, None);
        self.adopt(name, life, tokio::spawn(a.run(fut)));
    }

    /// Spawn a loop that wakes up by itself: `silent_after` without a poll is a freeze.
    fn spawn_loop<F>(&mut self, name: &'static str, silent_after: Duration, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let a = self.watchdog.activity(name, Some(silent_after));
        self.adopt(name, Lifetime::Forever, tokio::spawn(a.run(fut)));
    }
}

/// A running daemon.
pub struct Daemon {
    ctx: Arc<Ctx>,
    monitor_tx: mpsc::Sender<MonitorEvent>,
    server: JoinHandle<()>,
    tasks: Tasks,
    /// Safe mode, or running long enough: the crash streak is not to be cleared (again).
    streak_settled: bool,
}

/// Start the daemon with its own watchdog, which never ends the process.
pub async fn start(opts: DaemonOptions) -> anyhow::Result<Daemon> {
    start_watched(opts, Watchdog::spawn(Limits::default(), None)).await
}

/// Start the daemon (directories, config, store, engine, IPC server, tasks).
pub async fn start_watched(opts: DaemonOptions, watchdog: Watchdog) -> anyhow::Result<Daemon> {
    use Lifetime::{Forever, Once};
    let as_root = !opts.dev_mode && crate::system::is_root();
    setup::prepare_dirs(&opts.paths, as_root)?;
    // The caller holds the instance lock (main acquires it first).
    setup::wipe_tmp(&opts.paths)?;
    let loaded = setup::load_config(&opts.paths);
    let (store, store_health) = Store::open_checked(&opts.paths.state_db())?;
    let now = pb_core::now_ts();
    let interrupted = store.fail_interrupted_jobs(now)?;
    if interrupted > 0 {
        tracing::warn!(
            interrupted,
            "scan jobs interrupted by the previous shutdown"
        );
    }
    if store.kv_get(scheduler::KV_FIRST_RUN)?.is_none() {
        store.kv_set(scheduler::KV_FIRST_RUN, &now.to_string())?;
    }
    let paused = store
        .kv_get_i64(router::KV_PAUSED_UNTIL)?
        .filter(|t| *t > now);

    let last_version = store.kv_get(KV_LAST_VERSION)?;
    store.kv_set(KV_LAST_VERSION, pb_core::VERSION)?;
    let mut c = Ctx::new(
        opts.paths.clone(),
        opts.dev_mode,
        store,
        opts.backends,
        loaded.config.clone(),
    );
    if let Some(a) = opts.access {
        c.access = a;
    }
    let ctx = Arc::new(c);
    if as_root {
        match tokio::task::spawn_blocking(crate::auth::register_admin_right).await {
            Ok(Ok(true)) => tracing::info!(
                right = pb_core::ipc::ADMIN_RIGHT,
                "authorization right registered"
            ),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "cannot register the authorization right"),
            Err(e) => tracing::error!(error = %e, "authorization right task failed"),
        }
    }
    {
        let mut st = ctx.state();
        st.paused_until = paused;
        st.config_error = loaded.fallback_error.clone();
    }
    if let Some(until) = paused {
        router::schedule_resume_notice(ctx.clone(), until);
    }
    report_previous_crash(&ctx, Report::default()).await;
    report_rolled_back_update(&ctx, Report::default()).await;
    report_store_health(&ctx, &store_health).await;
    if let Some(err) = loaded.fallback_error {
        let a = actions::alert(
            AlertKind::System,
            Severity::High,
            "Configuration invalide",
            err,
        );
        actions::raise_alert(&ctx, a, None).await;
    }
    let upd = ctx.backends.updater.clone();
    if let Ok(Some(msg)) = tokio::task::spawn_blocking(move || upd.startup_housekeeping()).await {
        tracing::info!(%msg, "self-update finished");
    }
    // Audit 2026-12 (PERF-1): model runners orphaned by an earlier daemon (up to ~4 GB each).
    {
        let p = ctx.paths.clone();
        let _ =
            tokio::task::spawn_blocking(move || crate::mailagent::reap_ollama_orphans(&p)).await;
    }
    if !scheduler::reload_engine(&ctx).await {
        tracing::warn!("running without a scanning engine (no threat DB yet?)");
    }
    if last_version
        .as_deref()
        .is_some_and(|v| v != pb_core::VERSION)
    {
        let m = ctx.backends.monitors.clone();
        let fda = tokio::task::spawn_blocking(move || m.has_full_disk_access())
            .await
            .unwrap_or(false);
        if !fda {
            let a = actions::alert(
                AlertKind::System,
                Severity::High,
                "Ré-accorder l'accès complet au disque à parabellumd après la mise à jour",
                format!(
                    "Parabellum est passé de la version {} à {} : macOS a retiré l'accès complet au disque. \
                     Réglages Système > Confidentialité et sécurité > Accès complet au disque : réactivez parabellumd.",
                    last_version.as_deref().unwrap_or("?"),
                    pb_core::VERSION
                ),
            );
            actions::raise_alert(&ctx, a, None).await;
        }
    }

    setup::mark_safe_mode(&ctx.paths, false);
    crate::tor::init(&ctx, false);
    let server = serve(&ctx, &watchdog)?;
    watchdog.exposed();

    let limits = watchdog.limits().clone();
    let mut tasks = Tasks::new(&watchdog);
    spawn_core(&mut tasks, &ctx);
    // Tor mode: until its tunnel is back, the rules put back by `main` keep the network closed.
    tasks.spawn("mode Tor", Forever, crate::tor::run(ctx.clone()));
    tasks.spawn("reprise du mode Tor", Once, crate::tor::resume(ctx.clone()));
    baseline::init(&ctx, baseline::Kind::Persistence).await;
    baseline::init(&ctx, baseline::Kind::Devices).await;

    let (monitor_tx, monitor_rx) = mpsc::channel(MONITOR_CHANNEL);
    {
        const NAME: &str = "protection temps réel";
        let dispatcher = watchdog.activity(NAME, None);
        watchdog.watch_queue(monitor_tx.downgrade(), dispatcher.clone());
        let run = realtime::run_dispatcher(ctx.clone(), monitor_rx);
        tasks.adopt(NAME, Forever, tokio::spawn(dispatcher.run(run)));
    }
    if opts.start_monitors {
        let snapshot = ctx
            .store
            .run(|s| s.list_persistence(false))
            .await
            .unwrap_or_default();
        let devices = ctx
            .store
            .run(|s| s.list_devices(None))
            .await
            .unwrap_or_default();
        let mctx = MonitorContext {
            paths: ctx.paths.clone(),
            events: monitor_tx.clone(),
            config: ctx.config_rx(),
            shutdown: ctx.shutdown_rx(),
            persistence_snapshot: snapshot
                .into_iter()
                .filter(|p| p.status != PersistenceStatus::Removed)
                .collect(),
            known_devices: devices,
            console_home: ctx.console_home(),
        };
        for h in ctx.backends.monitors.start(mctx) {
            tasks.adopt("surveillance du système", Forever, h);
        }
    }

    // VPN / kill switch / network guard and privacy services (their system work is macOS-only).
    tasks.adopt("VPN", Forever, crate::vpn::start(&ctx).await);
    tasks.adopt("vie privée", Forever, crate::privacy::start(&ctx));
    if opts.start_monitors {
        let guard = crate::guard::run(ctx.clone());
        // Has nothing to do off macOS and returns at once.
        if cfg!(target_os = "macos") {
            tasks.spawn_loop("garde comportementale", limits.silent_guard, guard);
        } else {
            tasks.spawn("garde comportementale", Once, guard);
        }
    }
    // Intelligence: before the DNS supervisor (the query tap must exist when the proxy starts).
    // `Once`: these two also end when their channel closes, normal for a backend without a query log.
    for h in crate::intel::start(&ctx) {
        tasks.adopt("renseignement", Once, h);
    }
    tasks.spawn("préparation DNS", Once, dns_startup(ctx.clone()));
    if let Some(h) = ctx
        .backends
        .dns
        .start_supervisor(ctx.dns_config_rx(), ctx.shutdown_rx())
    {
        tasks.adopt("superviseur DNS", Forever, h);
    }
    if opts.start_scheduler {
        tasks.spawn("planificateur", Forever, scheduler::run(ctx.clone()));
        tasks.spawn_loop(
            "batterie",
            limits.silent_loop,
            scheduler::battery_loop(ctx.clone()),
        );
        tasks.spawn(
            "installation des composants",
            Once,
            scheduler::bootstrap_components(ctx.clone()),
        );
        tasks.spawn_loop(
            "statistiques DNS",
            limits.silent_loop,
            scheduler::dns_stats_loop(ctx.clone()),
        );
        tasks.spawn(
            "recherche d'espiogiciels",
            Forever,
            crate::spyware::schedule_loop(ctx.clone()),
        );
        tasks.spawn(
            "analyse complète",
            Forever,
            crate::fullscan::schedule_loop(ctx.clone()),
        );
        tasks.spawn(
            "posture de sécurité",
            Forever,
            crate::posture::daily_loop(ctx.clone()),
        );
        // Our own files against the installer's manifest (tripwire on the root folder).
        tasks.spawn(
            "intégrité de Parabellum",
            Once,
            crate::own::integrity_loop(ctx.clone()),
        );
        // speed: first posture answer ready before the app asks.
        tasks.spawn(
            "première posture",
            Once,
            crate::posture::warm_up(ctx.clone()),
        );
        // ----- Local network & permissions audit -----
        tasks.spawn("réseau local", Forever, crate::lan::run_loop(ctx.clone()));
        tasks.spawn(
            "audit des autorisations",
            Forever,
            crate::permissions::periodic_loop(ctx.clone()),
        );
        // GDPR mail agent (idle-time, local model).
        tasks.spawn(
            "agent de courrier",
            Forever,
            crate::mailagent::run_loop(ctx.clone()),
        );
        // Activity report: VPN uptime / leak test sampling, monthly announcement.
        tasks.spawn(
            "rapport mensuel",
            Forever,
            crate::report::monthly_loop(ctx.clone()),
        );
        // Daily report on the Mac's situation (+ local AI summary when idle on mains power).
        tasks.spawn(
            "rapport du jour",
            Forever,
            crate::daily::run_loop(ctx.clone()),
        );
    }
    let c2 = ctx.clone();
    tokio::spawn(async move {
        if let Err(e) = c2.store.run(|s| s.prune(pb_core::now_ts())).await {
            tracing::warn!(error = %e, "store pruning failed");
        }
    });
    watchdog.started();
    Ok(Daemon {
        ctx,
        monitor_tx,
        server,
        tasks,
        streak_settled: false,
    })
}

/// Minimal daemon after [`setup::SAFE_MODE_AFTER`] failed starts in a row: configuration, database, IPC
/// server, status and job queue, so the app still connects and says what is wrong. Nothing that watches,
/// blocks or filters is started, and the original system DNS are put back. A Tor mode that was on stays
/// closed: the app can still turn it off.
pub async fn start_safe(mut opts: DaemonOptions, watchdog: Watchdog) -> anyhow::Result<Daemon> {
    // A threat DB update reloads the engine: it must not come back here, nor clear the error in the status.
    opts.backends.engine_loader = Arc::new(NullEngineLoader);
    let as_root = !opts.dev_mode && crate::system::is_root();
    if let Err(e) = setup::prepare_dirs(&opts.paths, as_root) {
        tracing::error!(error = %e, "safe mode: cannot prepare the folders");
    }
    if let Err(e) = setup::wipe_tmp(&opts.paths) {
        tracing::error!(error = %e, "safe mode: cannot empty tmp/");
    }
    let loaded = setup::load_config(&opts.paths);
    let (store, store_health, in_memory) = match Store::open_checked(&opts.paths.state_db()) {
        Ok((s, h)) => (s, h, false),
        Err(e) => {
            tracing::error!(error = %e, "safe mode: state database unusable, using a temporary one");
            (Store::open_in_memory()?, StoreHealth::Ok, true)
        }
    };
    if let Err(e) = store.fail_interrupted_jobs(pb_core::now_ts()) {
        tracing::warn!(error = %e, "safe mode: interrupted jobs not updated");
    }
    let mut c = Ctx::new(
        opts.paths,
        opts.dev_mode,
        store,
        opts.backends,
        loaded.config,
    );
    if let Some(a) = opts.access {
        c.access = a;
    }
    let ctx = Arc::new(c);
    {
        ctx.swap_engine(Arc::new(NoScan));
        let mut st = ctx.state();
        st.engine_error = Some("mode sans échec".into());
        st.config_error = loaded.fallback_error;
    }
    setup::mark_safe_mode(&ctx.paths, true);
    // A tunnel left by a forced stop would go on without anybody watching it: stopped first, so even a safe
    // mode that fails has done it. The service is only used to clean up, neither run nor offered to the app.
    let vpn = pb_vpn::VpnService::new(ctx.paths.clone(), crate::vpn::DaemonVpnHooks::new(&ctx));
    if tokio::time::timeout(Duration::from_secs(20), vpn.recover_on_startup())
        .await
        .is_err()
    {
        tracing::error!("safe mode: VPN clean-up timed out");
    }
    crate::tor::init(&ctx, true);
    let server = serve(&ctx, &watchdog)?;
    watchdog.exposed();
    let mut tasks = Tasks::new(&watchdog);
    spawn_core(&mut tasks, &ctx);

    let report = Report {
        safe_mode: true,
        in_memory,
    };
    let safe = actions::alert(
        AlertKind::System,
        Severity::High,
        "Parabellum en mode sans échec",
        "Le service s'est arrêté 5 fois de suite. Pour que l'app reste utilisable, il tourne en mode \
         réduit : la protection temps réel, le blocage DNS et le VPN (coupe-réseau compris) sont arrêtés, et les analyses ne \
         fonctionnent pas. Un démarrage normal sera retenté dans 30 minutes ou au redémarrage du Mac. \
         Si ce message revient, installe la dernière version de Parabellum, puis exporte le journal \
         (/Library/Logs/Parabellum) et signale-le.",
    );
    raise_once(&ctx, safe, KEY_SAFE_MODE).await;
    if crate::tor::guard_armed(&ctx) {
        let closed = actions::alert(
            AlertKind::Network,
            Severity::High,
            "Mode Tor : Internet est coupé",
            crate::tor::MSG_SAFE_MODE,
        );
        raise_once(&ctx, closed, KEY_TOR_CLOSED).await;
    }
    report_previous_crash(&ctx, report).await;
    report_rolled_back_update(&ctx, report).await;
    report_store_health(&ctx, &store_health).await;

    // `dns.enabled` stays as it is: the next normal start applies it again.
    match tokio::time::timeout(
        Duration::from_secs(90),
        ctx.backends.dns.restore_system_dns(),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "safe mode: cannot restore the system DNS"),
        Err(_) => tracing::error!("safe mode: system DNS restore timed out"),
    }
    tracing::warn!("running in safe mode");
    watchdog.started();
    Ok(Daemon {
        ctx,
        // No monitor, no dispatcher: events injected here go nowhere.
        monitor_tx: mpsc::channel(1).0,
        server,
        tasks,
        streak_settled: true,
    })
}

/// Engine of safe mode: like [`NullEngine`], but a scan ends as cancelled. "Finished" would record a full
/// scan as done although nothing was looked at.
struct NoScan;

impl ScanEngine for NoScan {
    fn scan_file(&self, path: &Path, cfg: &Config, opts: &ScanOpts) -> ScanReport {
        NullEngine.scan_file(path, cfg, opts)
    }
    fn scan_tree(
        &self,
        roots: &[PathBuf],
        cfg: &Config,
        opts: &ScanOpts,
        cancel: &AtomicBool,
        sink: ReportSink<'_>,
    ) {
        NullEngine.scan_tree(roots, cfg, opts, cancel, sink);
        cancel.store(true, Ordering::Relaxed);
    }
    fn signing_info(&self, _path: &Path) -> Option<SigningInfo> {
        None
    }
    fn is_trusted_team(&self, _team_id: &str) -> bool {
        false
    }
    fn lookup_hash(&self, _sha256: &str) -> Option<Detection> {
        None
    }
    fn db_status(&self) -> DbStatus {
        DbStatus::default()
    }
    fn clamav_available(&self) -> bool {
        false
    }
    fn ml_loaded(&self) -> bool {
        false
    }
}

/// Open the socket and answer on it.
fn serve(ctx: &Arc<Ctx>, watchdog: &Watchdog) -> anyhow::Result<JoinHandle<()>> {
    let listener = ipc::bind(&ctx.paths, ctx.dev_mode)?;
    tracing::info!(socket = %ctx.paths.socket.display(), version = pb_core::VERSION, "parabellumd listening");
    let a = watchdog.activity(SERVER, None);
    Ok(tokio::spawn(a.run(ipc::serve(ctx.clone(), listener))))
}

/// Tasks of every mode, safe mode included.
fn spawn_core(tasks: &mut Tasks, ctx: &Arc<Ctx>) {
    let silent = tasks.watchdog.limits().silent_loop;
    tasks.spawn(
        "file d'analyses",
        Lifetime::Forever,
        jobs::run_jobs(ctx.clone()),
    );
    tasks.spawn_loop("état du service", silent, status::run(ctx.clone()));
    let panic = crate::panic::watch_loop(ctx.clone());
    tasks.spawn("coupure du réseau", Lifetime::Forever, panic);
    let tor = crate::tor::publish_loop(ctx.clone());
    tasks.spawn("état du mode Tor", Lifetime::Forever, tor);
}

/// Prepare DNS blocking files if enabled. Never applies the system DNS itself: the supervisor does, once its
/// own proxy answers (and recovers from a crashed run).
async fn dns_startup(ctx: Arc<Ctx>) {
    ctx.backends.dns.recover_on_startup().await;
    let cfg = ctx.config();
    if cfg.dns.enabled {
        match ctx.backends.dns.enable(&cfg).await {
            Ok(st) => tracing::info!(
                domains = st.blocked_domains,
                "DNS blocking prepared (supervisor applies it)"
            ),
            Err(e) => tracing::warn!(error = %e, "DNS blocking not prepared"),
        }
        ctx.status_dirty.notify_one();
    }
}

impl Daemon {
    pub fn ctx(&self) -> &Arc<Ctx> {
        &self.ctx
    }

    pub fn watchdog(&self) -> &Watchdog {
        &self.tasks.watchdog
    }

    /// Watch one more background task that may end by itself (tests, extra producers).
    pub fn adopt_task(&mut self, task: JoinHandle<()>) {
        self.tasks.adopt("tâche interne", Lifetime::Once, task);
    }

    /// Watch one more background task that must not end before the shutdown.
    pub fn adopt_forever(&mut self, name: &'static str, task: JoinHandle<()>) {
        self.tasks.adopt(name, Lifetime::Forever, task);
    }

    /// Spawn one more task, its polls followed by the watchdog.
    pub fn spawn_followed<F>(&mut self, name: &'static str, life: Lifetime, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(name, life, fut);
    }

    /// Returns only when something is broken, with a short message: a background task (real-time
    /// dispatcher, monitors, jobs, IPC server…) panicked, a [`Lifetime::Forever`] one ended, or the
    /// [`Watchdog`] found a freeze. Before, the task just vanished: the daemon kept answering « protection
    /// active » with a dead watcher. The caller shuts down cleanly and exits non-zero so launchd
    /// (`KeepAlive`) starts a fresh daemon, which raises an alert about it ([`setup::write_crash_note`]).
    /// [`Lifetime::Once`] tasks that end normally are simply dropped from the watch.
    pub async fn supervise(&mut self) -> String {
        let watchdog = self.tasks.watchdog.clone();
        let message = loop {
            tokio::select! {
                m = watchdog.failure() => break m,
                _ = tokio::time::sleep(SUPERVISE_EVERY) => {}
            }
            if let Some(m) = self.ended_task().await {
                break m;
            }
            if !self.streak_settled && watchdog.running_for() >= watchdog.limits().stable {
                self.streak_settled = true;
                setup::clear_crash_streak(&self.ctx.paths);
            }
        };
        watchdog.stopping();
        message
    }

    /// Why a finished task is a failure, if one is.
    async fn ended_task(&mut self) -> Option<String> {
        if self.server.is_finished() {
            let outcome = (&mut self.server).await;
            // Re-arm with a task that never ends so `shutdown` can still abort it.
            self.server = tokio::spawn(std::future::pending());
            if let Some(m) = self.failed(SERVER, Lifetime::Forever, outcome) {
                return Some(m);
            }
        }
        let mut i = 0;
        while i < self.tasks.list.len() {
            if !self.tasks.list[i].handle.is_finished() {
                i += 1;
                continue;
            }
            let t = self.tasks.list.swap_remove(i);
            let outcome = t.handle.await;
            if let Some(m) = self.failed(t.name, t.life, outcome) {
                return Some(m);
            }
        }
        None
    }

    fn failed(
        &self,
        name: &str,
        life: Lifetime,
        outcome: Result<(), tokio::task::JoinError>,
    ) -> Option<String> {
        match outcome {
            Err(e) if e.is_panic() => Some(format!("{name} : {}", panic_message(e))),
            _ if life == Lifetime::Forever && !self.ctx.is_shutting_down() => {
                Some(format!("{name} : arrêt inattendu"))
            }
            _ => None,
        }
    }

    /// Inject monitor events (tests, or extra producers).
    pub fn monitor_sender(&self) -> mpsc::Sender<MonitorEvent> {
        self.monitor_tx.clone()
    }

    /// Stop watchers and tasks (≤ 5 s), restore system DNS (fail-open), flush the store, remove the socket.
    pub async fn shutdown(self) {
        tracing::info!("parabellumd stopping");
        // Kept until the end: a stop that hangs is ended by force.
        let watchdog = self.tasks.watchdog;
        watchdog.stopping();
        let ctx = self.ctx;
        ctx.shutdown.send_replace(true);
        for j in ctx.jobs.active() {
            j.cancel();
        }
        self.server.abort();
        drop(self.monitor_tx);
        let tasks: Vec<_> = self.tasks.list.into_iter().map(|t| t.handle).collect();
        let aborts: Vec<_> = tasks.iter().map(|t| t.abort_handle()).collect();
        if tokio::time::timeout(SHUTDOWN_GRACE, futures::future::join_all(tasks))
            .await
            .is_err()
        {
            tracing::warn!("some tasks did not stop in time, aborting them");
            for a in aborts {
                a.abort();
            }
        }
        if let Some(vpn) = ctx.vpn.get() {
            // Fail open: stop the tunnel and remove the kill switch.
            if tokio::time::timeout(Duration::from_secs(10), vpn.shutdown())
                .await
                .is_err()
            {
                tracing::error!("VPN shutdown timed out");
            }
        }
        crate::tor::shutdown(&ctx).await;
        match tokio::time::timeout(
            Duration::from_secs(10),
            ctx.backends.dns.restore_system_dns(),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(error = %e, "cannot restore system DNS"),
            Err(_) => tracing::error!("restoring system DNS timed out"),
        }
        let store = ctx.store.clone();
        let _ = tokio::task::spawn_blocking(move || store.checkpoint()).await;
        let _ = std::fs::remove_file(&ctx.paths.socket);
        tracing::info!("parabellumd stopped");
    }
}

fn panic_message(e: tokio::task::JoinError) -> String {
    let payload = e.into_panic();
    let text = payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panique sans message".to_string());
    text.chars().take(300).collect()
}

/// Alert for a damaged state database found by [`Store::open_checked`] or the daily check (nothing when
/// healthy). Raised after the repair, so it lands in the repaired database.
pub(crate) async fn report_store_health(ctx: &Arc<Ctx>, health: &StoreHealth) {
    let Some(a) = store_health_alert(health) else {
        return;
    };
    // The daily check finds the same damage every day until the next start: one alert is enough.
    let pending = ctx
        .store
        .run(|s| s.open_alerts_by(crate::store::AlertKey::Title(KEY_STORE_HEALTH)))
        .await
        .unwrap_or_default();
    if pending
        .iter()
        .any(|p| p.title == a.title && p.status == AlertStatus::Open)
    {
        return;
    }
    actions::raise_alert(ctx, a, Some(KEY_STORE_HEALTH.into())).await;
}

/// Dedupe key (`detection` column) of the database-health alerts.
pub const KEY_STORE_HEALTH: &str = "own:store-health";

pub(crate) fn store_health_alert(health: &StoreHealth) -> Option<Alert> {
    let detail = |p: &[String]| {
        let mut v: Vec<&str> = p.iter().map(String::as_str).take(3).collect();
        if p.len() > 3 {
            v.push("…");
        }
        v.join(" ; ")
    };
    let (severity, title, message) = match health {
        StoreHealth::Ok => return None,
        StoreHealth::Reindexed { problems } => (
            Severity::Medium,
            "Base locale réparée",
            format!(
                "La base locale de Parabellum (alertes, historique) avait des index endommagés ({}). \
                 Ils ont été reconstruits automatiquement, aucune donnée perdue.",
                detail(problems)
            ),
        ),
        StoreHealth::Rebuilt {
            problems,
            aside,
            salvaged,
            lost_tables,
        } => (
            Severity::High,
            "Base locale endommagée, reconstruite",
            format!(
                "La base locale de Parabellum était endommagée ({}). Elle a été reconstruite : {} ligne(s) \
                 récupérée(s){}. L'ancienne est gardée dans {} pour analyse. Si cela se reproduit, vérifie \
                 le disque (Utilitaire de disque › S.O.S.).",
                detail(problems),
                salvaged,
                if lost_tables.is_empty() {
                    String::new()
                } else {
                    format!(", pertes possibles dans : {}", lost_tables.join(", "))
                },
                aside.display()
            ),
        ),
        StoreHealth::Damaged { problems } => (
            Severity::High,
            "Base locale endommagée",
            format!(
                "La base locale de Parabellum est endommagée ({}) et n'a pas pu être réparée en place : \
                 certaines listes (alertes…) peuvent ne plus s'afficher. Elle sera reconstruite au prochain \
                 démarrage du service, par exemple au prochain redémarrage du Mac.",
                detail(problems)
            ),
        ),
    };
    Some(actions::alert(AlertKind::System, severity, title, message))
}

/// Dedupe keys (`detection` column) of the alerts raised at start-up.
const KEY_SAFE_MODE: &str = "own:safe-mode";
const KEY_TOR_CLOSED: &str = "own:tor-closed";
const KEY_ROLLED_BACK: &str = "own:update-rolled-back";

/// How the start-up reports are made.
#[derive(Debug, Clone, Copy, Default)]
struct Report {
    safe_mode: bool,
    /// Temporary database: alerts are lost at the next stop, so what they come from is kept.
    in_memory: bool,
}

/// Written to the database: a refused alert (full disk) only lives in memory, with a negative id.
fn stored(alert: Option<Alert>) -> bool {
    alert.is_some_and(|a| a.id > 0)
}

/// Raise `alert` unless the same one is still open. True once it is stored.
async fn raise_once(ctx: &Arc<Ctx>, alert: Alert, key: &'static str) -> bool {
    let pending = ctx
        .store
        .run(move |s| s.open_alerts_by(crate::store::AlertKey::Title(key)))
        .await
        .unwrap_or_default();
    if pending.iter().any(|p| {
        p.status == AlertStatus::Open && p.title == alert.title && p.message == alert.message
    }) {
        return true;
    }
    stored(actions::raise_alert(ctx, alert, Some(key.into())).await)
}

/// Called at start-up: alert about a self-restart recorded by the previous run. The note is only erased
/// once the alert is stored.
async fn report_previous_crash(ctx: &Arc<Ctx>, how: Report) {
    if let Some(note) = setup::read_crash_note(&ctx.paths) {
        if raise_crash_alert(ctx, &note, how).await && !how.in_memory {
            setup::clear_crash_note(&ctx.paths);
        }
    }
    if let Ok(Some(note)) = ctx.store.run(|s| s.kv_get(KV_CRASH_NOTE)).await {
        if raise_crash_alert(ctx, &note, how).await {
            let _ = ctx.store.run(|s| s.kv_delete(KV_CRASH_NOTE)).await;
        }
    }
}

async fn raise_crash_alert(ctx: &Arc<Ctx>, note: &str, how: Report) -> bool {
    let (ts, message) = note.split_once(' ').unwrap_or(("", note));
    let message: String = message.chars().take(setup::CRASH_NOTE_CHARS).collect();
    tracing::error!(
        at = ts,
        message,
        "previous run restarted after an internal error"
    );
    let outcome = if how.safe_mode {
        "Le service a été redémarré en mode sans échec."
    } else {
        "Le service a été redémarré automatiquement et la protection a repris."
    };
    let alert = actions::alert(
        AlertKind::System,
        Severity::High,
        "Parabellum a redémarré après une erreur interne",
        format!(
            "Une tâche interne du service s'est arrêtée sur une erreur ({message}). {outcome} Si ce \
             message revient, exporte le journal (/Library/Logs/Parabellum) et signale-le."
        ),
    );
    stored(actions::raise_alert(ctx, alert, None).await)
}

/// Called at start-up: the installer put the previous version back because the new one did not start.
async fn report_rolled_back_update(ctx: &Arc<Ctx>, how: Report) {
    let Some(version) = setup::rolled_back_update(&ctx.paths) else {
        return;
    };
    let failed = match version {
        Some(v) => format!("La version {v} de Parabellum n'a pas démarré"),
        None => "La dernière mise à jour de Parabellum n'a pas démarré".to_string(),
    };
    let alert = actions::alert(
        AlertKind::System,
        Severity::High,
        "Mise à jour annulée",
        format!(
            "{failed} : la version précédente ({}) a été remise automatiquement. Tes données (réglages, \
             alertes, quarantaine) sont intactes.",
            pb_core::VERSION
        ),
    );
    if raise_once(ctx, alert, KEY_ROLLED_BACK).await && !how.in_memory {
        setup::clear_rolled_back_update(&ctx.paths);
    }
}
