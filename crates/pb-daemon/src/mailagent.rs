//! Mail agent scheduling: runs [`pb_privacy::PrivacyService::agent_run`] when the Mac is idle (no keyboard
//! or mouse input for `mail_agent.idle_minutes`, on mains power if required), at most every
//! `interval_hours` unless asked (`mail_agent_run`).
//!
//! The local model server (Ollama, pinned and signature-checked by `pb-updater`) is started only when a
//! message actually needs a label — not for an empty mailbox — as the `nobody` account, on a random
//! loopback port, and stopped at the end of the run or as soon as you touch the Mac again. Afterwards the
//! Obsidian notes are refreshed by the installed CLI running **as the console user** (the daemon never
//! writes into a home folder).

use crate::ctx::Ctx;
use async_trait::async_trait;
use pb_core::config::Config;
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::{MailAgentState, MailAgentStatus};
use pb_privacy::agent::classify::{Claim, Classification, Classifier, ClassifyInput};
use pb_privacy::agent::ollama::Ollama;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// macOS `nobody`.
const NOBODY_UID: u32 = 0xFFFF_FFFE;
const IOREG: &str = "/usr/sbin/ioreg";
const PMSET: &str = "/usr/bin/pmset";
/// Once running: you are back if the idle time drops under this.
const ACTIVE_AGAIN: Duration = Duration::from_secs(60);

struct Runtime {
    state: MailAgentState,
    requested: bool,
    /// Asked by you right now: no idle / mains-power condition, not stopped when you use the Mac.
    requested_now: bool,
}

static RUNTIME: Mutex<Runtime> = Mutex::new(Runtime {
    state: MailAgentState::Disabled,
    requested: false,
    requested_now: false,
});

fn rt() -> std::sync::MutexGuard<'static, Runtime> {
    RUNTIME.lock().unwrap_or_else(|e| e.into_inner())
}

fn kick() -> &'static tokio::sync::Notify {
    static N: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

fn active(cfg: &Config) -> bool {
    cfg.mail_agent.enabled && cfg.data_removal.enabled
}

/// `mail_agent_status`.
pub async fn status(ctx: &Arc<Ctx>) -> Result<MailAgentStatus, IpcError> {
    let cfg = ctx.config();
    let state = if active(&cfg) {
        rt().state
    } else {
        MailAgentState::Disabled
    };
    let base = MailAgentStatus {
        state,
        model: cfg.mail_agent.local_model().to_string(),
        ollama_installed: pb_updater::ollama_binary(&ctx.paths).is_file(),
        ollama_version: pb_updater::ollama_installed_version(&ctx.paths),
        ..Default::default()
    };
    Ok(crate::privacy::service(ctx)?.agent_status(base).await)
}

/// `mail_agent_run`: run at the next idle moment, without waiting for the interval.
pub async fn request_run(ctx: &Arc<Ctx>) -> Result<MailAgentStatus, IpcError> {
    if !active(&ctx.config()) {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "agent courrier désactivé (Réglages › Effacement : activer l'effacement et l'agent)",
        ));
    }
    rt().requested = true;
    kick().notify_one();
    status(ctx).await
}

// ----- idle & power ---------------------------------------------------------------------------------

/// Seconds since the last keyboard / mouse input (`HIDIdleTime`, ns). Non-macOS: always idle.
pub(crate) async fn idle_seconds() -> Option<u64> {
    if !cfg!(target_os = "macos") {
        return Some(u64::MAX);
    }
    let out = crate::system::run_command(
        IOREG,
        &["-c", "IOHIDSystem", "-d", "4", "-r", "-k", "HIDIdleTime"],
        Duration::from_secs(10),
    )
    .await
    .ok()?;
    parse_idle(&out.stdout)
}

pub fn parse_idle(out: &str) -> Option<u64> {
    out.lines()
        .find(|l| l.contains("\"HIDIdleTime\""))
        .and_then(|l| l.rsplit('=').next())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ns| ns / 1_000_000_000)
}

pub(crate) async fn on_ac_power() -> bool {
    if !cfg!(target_os = "macos") {
        return true;
    }
    match crate::system::run_command(PMSET, &["-g", "ps"], Duration::from_secs(10)).await {
        Ok(o) => parse_ac(&o.stdout),
        Err(_) => false,
    }
}

pub fn parse_ac(out: &str) -> bool {
    out.lines().next().is_some_and(|l| l.contains("'AC Power'"))
}

async fn may_run(cfg: &Config) -> bool {
    let a = &cfg.mail_agent;
    let idle_ok = idle_seconds()
        .await
        .is_some_and(|s| s >= u64::from(a.idle_minutes) * 60);
    idle_ok && (!a.require_ac_power || on_ac_power().await)
}

/// `mail_agent_run_now`: run immediately. During an idle run (which stops when you come back), a
/// foreground run follows right after it.
pub async fn request_run_now(ctx: &Arc<Ctx>) -> Result<MailAgentStatus, IpcError> {
    if !active(&ctx.config()) {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "agent courrier désactivé (Réglages › Effacement : activer l'effacement et l'agent)",
        ));
    }
    {
        let mut r = rt();
        r.requested_now = true;
        // Reported at once: the loop picks it up within a second (`kick` keeps the wake-up if busy).
        r.state = MailAgentState::Running;
    }
    kick().notify_one();
    status(ctx).await
}

// ----- loop -----------------------------------------------------------------------------------------

pub async fn run_loop(ctx: Arc<Ctx>) {
    let mut shutdown = ctx.shutdown_rx();
    // First look a few minutes after start-up.
    let mut wait = Duration::from_secs(180);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = kick().notified() => {}
            r = shutdown.changed() => if r.is_err() || *shutdown.borrow() { return; },
        }
        if ctx.is_shutting_down() {
            return;
        }
        wait = Duration::from_secs(60);
        let cfg = ctx.config();
        if !active(&cfg) {
            rt().state = MailAgentState::Disabled;
            continue;
        }
        {
            let mut r = rt();
            if r.state == MailAgentState::Disabled {
                r.state = MailAgentState::Waiting;
            }
        }
        let Ok(svc) = crate::privacy::service(&ctx) else {
            continue;
        };
        let last = svc
            .agent_status(MailAgentStatus::default())
            .await
            .last_run_at
            .unwrap_or(0);
        let now = rt().requested_now;
        let due = now
            || rt().requested
            || pb_core::now_ts() - last >= i64::from(cfg.mail_agent.interval_hours) * 3600;
        if !due || (!now && !may_run(&cfg).await) {
            continue;
        }
        {
            let mut r = rt();
            r.requested = false;
            r.requested_now = false;
            r.state = MailAgentState::Running;
        }
        let ok = run_once(&ctx, &cfg, !now).await;
        rt().state = if ok {
            MailAgentState::Waiting
        } else {
            MailAgentState::Error
        };
    }
}

/// One run; `false` on failure (recorded in the agent state). `yield_to_user`: stop as soon as you use the
/// Mac again (idle runs); a run you asked for keeps going.
async fn run_once(ctx: &Arc<Ctx>, cfg: &Arc<Config>, yield_to_user: bool) -> bool {
    let Ok(svc) = crate::privacy::service(ctx) else {
        return false;
    };
    let cancel = Arc::new(AtomicBool::new(false));
    // Stop as soon as you are back (or the daemon stops).
    let watcher = {
        let cancel = cancel.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let back = yield_to_user
                    && idle_seconds()
                        .await
                        .is_some_and(|s| s < ACTIVE_AGAIN.as_secs());
                if back || ctx.is_shutting_down() {
                    cancel.store(true, Ordering::SeqCst);
                    return;
                }
            }
        })
    };
    let model = LazyOllama::new(
        ctx.clone(),
        cfg.mail_agent.local_model().to_string(),
        cancel.clone(),
    );
    let res = svc.agent_run(cfg, &model, &cancel).await;
    model.stop().await;
    watcher.abort();
    let ok = match res {
        Ok(r) => {
            tracing::info!(
                fetched = r.fetched,
                matched = r.matched,
                updated = r.updated,
                error = ?r.error,
                "mail agent run"
            );
            r.error.is_none()
        }
        Err(e) => {
            tracing::warn!(error = %e, "mail agent run failed");
            false
        }
    };
    if !cfg.mail_agent.notes_dir.is_empty() {
        write_notes().await;
    }
    ok
}

// ----- Ollama, started on first use ------------------------------------------------------------------

struct Server {
    child: tokio::process::Child,
    /// Process group of `ollama serve` and its model runner (audit 2026-12, PERF-1).
    pgid: Option<u32>,
    client: Ollama,
    /// One model server at a time (mail agent, daily report): released when the server stops.
    _slot: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for Server {
    /// Whatever path drops the handle (error, cancel, daemon stop), the runner never outlives it.
    fn drop(&mut self) {
        if let Some(g) = self.pgid.take() {
            crate::procs::signal_group(g, libc::SIGKILL);
        }
    }
}

/// Folder of every installed Ollama version (`components/ollama`): what [`crate::procs::reap_orphans`]
/// looks under.
pub(crate) fn ollama_root(paths: &pb_core::paths::Paths) -> Option<std::path::PathBuf> {
    pb_updater::ollama_binary(paths)
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
}

/// Stops model runners left behind by an earlier daemon or version (blocking; call off the runtime).
pub(crate) fn reap_ollama_orphans(paths: &pb_core::paths::Paths) -> usize {
    ollama_root(paths).map_or(0, |d| crate::procs::reap_orphans(&d))
}

fn model_slot() -> Arc<tokio::sync::Mutex<()>> {
    static SLOT: std::sync::OnceLock<Arc<tokio::sync::Mutex<()>>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Runs `f` with the local model (installed / pulled if needed, started as `nobody` on loopback, stopped
/// afterwards). `cancel` interrupts a model download when the Mac is used again. Used by the daily
/// report; the mail agent drives [`LazyOllama`] itself.
pub(crate) async fn with_local_model<T, F, Fut>(
    ctx: &Arc<Ctx>,
    cancel: Arc<AtomicBool>,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(Ollama) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let model = ctx.config().mail_agent.local_model().to_string();
    let lazy = LazyOllama::new(ctx.clone(), model, cancel);
    let server = lazy.start().await?;
    let client = server.client.clone();
    *lazy.server.lock().await = Some(server);
    let out = f(client).await;
    lazy.stop().await;
    out
}

const INTERRUPTED: &str = "interrompu : le Mac est de nouveau utilisé";

/// Starts (installing it if needed) the model server the first time a message needs a label.
struct LazyOllama {
    ctx: Arc<Ctx>,
    model: String,
    cancel: Arc<AtomicBool>,
    server: tokio::sync::Mutex<Option<Server>>,
    failed: Mutex<Option<String>>,
}

/// Last DB refresh asked for a missing Ollama pin (Unix seconds).
static LAST_PIN_REFRESH: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
const PIN_REFRESH_EVERY: i64 = 30 * 60;

/// The installed DB predates the Ollama pin (published the same night, after this Mac's daily check):
/// fetch the current DB now instead of failing until tomorrow. At most every 30 minutes.
async fn refresh_db_for_pin(ctx: &Arc<Ctx>) {
    let now = pb_core::now_ts();
    let last = LAST_PIN_REFRESH.load(Ordering::Relaxed);
    if now - last < PIN_REFRESH_EVERY
        || LAST_PIN_REFRESH
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    tracing::info!("Ollama pin missing from the installed DB: checking for a newer DB");
    if let Err(e) = crate::scheduler::run_updates(ctx, pb_core::model::UpdateTarget::Db).await {
        tracing::warn!(error = %e.message, "DB refresh for the Ollama pin skipped");
    }
}

impl LazyOllama {
    fn new(ctx: Arc<Ctx>, model: String, cancel: Arc<AtomicBool>) -> Self {
        Self {
            ctx,
            model,
            cancel,
            server: tokio::sync::Mutex::new(None),
            failed: Mutex::new(None),
        }
    }

    async fn stop(&self) {
        if let Some(mut s) = self.server.lock().await.take() {
            // SIGTERM to the whole group lets Ollama unload the model; SIGKILL whatever is left.
            if let Some(g) = s.pgid {
                crate::procs::signal_group(g, libc::SIGTERM);
            } else {
                let _ = s.child.start_kill();
            }
            if tokio::time::timeout(Duration::from_secs(10), s.child.wait())
                .await
                .is_err()
            {
                let _ = s.child.start_kill();
                let _ = s.child.wait().await;
            }
            drop(s); // SIGKILL to the group (runner included)
            let paths = self.ctx.paths.clone();
            let _ = tokio::task::spawn_blocking(move || reap_ollama_orphans(&paths)).await;
            tracing::info!("ollama stopped");
        }
    }

    /// The running server, started on first use. A start that failed is not tried again during this run.
    async fn client(&self) -> Result<Ollama, String> {
        if let Some(e) = self
            .failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Err(e);
        }
        if self.cancel.load(Ordering::SeqCst) {
            return Err(INTERRUPTED.into());
        }
        let mut guard = self.server.lock().await;
        if guard.is_none() {
            match self.start().await {
                Ok(s) => *guard = Some(s),
                Err(e) => {
                    *self.failed.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.clone());
                    return Err(e);
                }
            }
        }
        guard
            .as_ref()
            .map(|s| s.client.clone())
            .ok_or_else(|| "serveur absent".to_string())
    }

    async fn start(&self) -> Result<Server, String> {
        let slot = model_slot().lock_owned().await;
        // ClamAV's database and the model never sit in RAM together: clamd is unloaded first, and the
        // model waits if a scan is using it right now.
        if !tokio::task::spawn_blocking(crate::clamd::release_for_ollama)
            .await
            .unwrap_or(true)
        {
            return Err("analyse ClamAV en cours : modèle local reporté".into());
        }
        // Audit 2026-12 (PERF-1): runners left by an older daemon go first, and a model of several GB
        // is never loaded on a Mac that already reports memory pressure.
        let p = self.ctx.paths.clone();
        let _ = tokio::task::spawn_blocking(move || reap_ollama_orphans(&p)).await;
        if !crate::procs::memory_allows_model(crate::procs::memory_pressure_level()) {
            return Err("mémoire du Mac sous pression : modèle local reporté".into());
        }
        let paths = &self.ctx.paths;
        if pb_updater::read_ollama_pin(paths).is_none() {
            refresh_db_for_pin(&self.ctx).await;
        }
        pb_updater::install_ollama(paths)
            .await
            .map_err(|e| format!("installation d'Ollama : {e}"))?;
        let bin = pb_updater::ollama_binary(paths);
        let models = paths.components_dir().join("ollama-models");
        let ids = models_dir(&models)?;
        let port = free_port()?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(paths.log_file().with_file_name("ollama.log"))
            .map_err(|e| e.to_string())?;
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.arg("serve")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &models)
            .env("OLLAMA_HOST", format!("127.0.0.1:{port}"))
            .env("OLLAMA_MODELS", &models)
            .env("OLLAMA_KEEP_ALIVE", "5m")
            .env("OLLAMA_NOHISTORY", "1")
            // One model, one request at a time: Ollama otherwise sizes its context for 4 parallel
            // requests and may keep several models loaded (audit 2026-12, PERF-1).
            .env("OLLAMA_MAX_LOADED_MODELS", "1")
            .env("OLLAMA_NUM_PARALLEL", "1")
            .current_dir(&models)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(log))
            .kill_on_drop(true)
            // Own process group: stop() and Drop kill the model runner with it.
            .process_group(0);
        if let Some((uid, gid)) = ids {
            cmd.uid(uid).gid(gid);
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("lancement d'Ollama : {e}"))?;
        let pgid = child.id();
        let client = Ollama::new(port, &self.model)?;
        let mut server = Server {
            child,
            pgid,
            client,
            _slot: slot,
        };
        let ready = async {
            server.client.wait_ready(Duration::from_secs(60)).await?;
            // The port was free a moment ago, not reserved: a local process that bound it first
            // would receive the mails and answer the labels (audit NET-3). The answering listener
            // must be our child.
            let pid = server
                .child
                .id()
                .ok_or("Ollama s'est arrêté au démarrage")?;
            if server
                .child
                .try_wait()
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err("Ollama s'est arrêté au démarrage (port déjà pris ?)".into());
            }
            verify_listener(port, pid).await?;
            if !server.client.has_model().await? {
                tracing::info!(model = %self.model, "pulling the mail agent model");
                // Interrupted (and resumed next time: Ollama keeps the downloaded layers) if you come back.
                tokio::select! {
                    r = server.client.pull() => r?,
                    _ = until_cancelled(&self.cancel) => {
                        return Err(INTERRUPTED.to_string())
                    }
                }
            }
            // The replaced default would keep 2.5 GB for nothing.
            if self.model == pb_core::config::DEFAULT_LOCAL_MODEL {
                server
                    .client
                    .remove(pb_core::config::FORMER_LOCAL_MODEL)
                    .await;
            }
            Ok::<(), String>(())
        };
        match ready.await {
            Ok(()) => Ok(server),
            Err(e) => {
                let _ = server.child.start_kill();
                drop(server); // whole group
                Err(e)
            }
        }
    }
}

#[async_trait]
impl Classifier for LazyOllama {
    fn name(&self) -> String {
        self.model.clone()
    }

    async fn classify(&self, input: &ClassifyInput<'_>) -> Result<Classification, String> {
        let client = self.client().await?;
        tokio::select! {
            r = client.classify(input) => r,
            _ = until_cancelled(&self.cancel) => Err(INTERRUPTED.into()),
        }
    }

    async fn confirm(&self, input: &ClassifyInput<'_>, claim: Claim) -> Result<bool, String> {
        let client = self.client().await?;
        tokio::select! {
            r = client.confirm(input, claim) => r,
            _ = until_cancelled(&self.cancel) => Err(INTERRUPTED.into()),
        }
    }
}

/// Models directory owned by `nobody` (0700) under the root-owned components directory. Returns the ids
/// to run the server as (`None` when the daemon is not root: development).
fn models_dir(dir: &std::path::Path) -> Result<Option<(u32, u32)>, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if !crate::system::is_root() {
        return Ok(None);
    }
    let gid = crate::system::user_gid(NOBODY_UID).unwrap_or(NOBODY_UID);
    let md = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !md.is_dir() {
        return Err("dossier des modèles invalide".into());
    }
    if md.uid() != NOBODY_UID {
        std::os::unix::fs::lchown(dir, Some(NOBODY_UID), Some(gid)).map_err(|e| e.to_string())?;
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    Ok(Some((NOBODY_UID, gid)))
}

async fn until_cancelled(c: &AtomicBool) {
    while !c.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// `lsof -Fp` output: the listening pids.
fn lsof_pids(out: &str) -> Vec<u32> {
    out.lines()
        .filter_map(|l| l.strip_prefix('p')?.trim().parse().ok())
        .collect()
}

/// The only process listening on 127.0.0.1:`port` is `pid`. Without lsof (development off macOS),
/// the child-still-running check above is all there is.
async fn verify_listener(port: u16, pid: u32) -> Result<(), String> {
    const LSOF: &str = "/usr/sbin/lsof";
    if !std::path::Path::new(LSOF).is_file() {
        return Ok(());
    }
    let addr = format!("-iTCP@127.0.0.1:{port}");
    let out = crate::system::run_command(
        LSOF,
        &["-nP", "-a", &addr, "-sTCP:LISTEN", "-Fp"],
        Duration::from_secs(10),
    )
    .await?;
    let pids = lsof_pids(&out.stdout);
    if !pids.is_empty() && pids.iter().all(|p| *p == pid) {
        Ok(())
    } else {
        tracing::warn!(
            port,
            ?pids,
            child = pid,
            "ollama port held by another process"
        );
        Err(format!(
            "le port {port} d'Ollama est tenu par un autre processus : agent mail arrêté"
        ))
    }
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
}

// ----- notes ----------------------------------------------------------------------------------------

/// `parabellum privacy notes` as the console user (installed CLI only).
async fn write_notes() {
    let cli = std::path::Path::new(crate::ipc::CLI_EXECUTABLE);
    if !cli.is_file() {
        return;
    }
    let Some(user) = crate::system::console_user() else {
        return;
    };
    let Some(gid) = crate::system::user_gid(user.uid) else {
        return;
    };
    let mut cmd = tokio::process::Command::new(cli);
    cmd.args(["privacy", "notes"])
        .env_clear()
        .env("HOME", &user.home)
        .env("USER", &user.name)
        .env("LOGNAME", &user.name)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "fr_FR.UTF-8")
        .current_dir(&user.home)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .uid(user.uid)
        .gid(gid);
    match tokio::time::timeout(Duration::from_secs(60), cmd.status()).await {
        Ok(Ok(s)) if s.success() => tracing::debug!("mail agent notes written"),
        Ok(Ok(s)) => tracing::warn!(code = ?s.code(), "mail agent notes failed"),
        Ok(Err(e)) => tracing::warn!(error = %e, "mail agent notes failed"),
        Err(_) => tracing::warn!("mail agent notes timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsof_listener_pids() {
        assert_eq!(lsof_pids("p812\nf3\np90\n"), vec![812, 90]);
        assert!(lsof_pids("").is_empty());
    }

    #[test]
    fn idle_and_power_parsing() {
        let io = "+-o IOHIDSystem  <class IOHIDSystem>\n    {\n      \"HIDIdleTime\" = 742000000000\n    }\n";
        assert_eq!(parse_idle(io), Some(742));
        assert_eq!(parse_idle("nothing"), None);
        assert!(parse_ac(
            "Now drawing from 'AC Power'\n -InternalBattery-0 100%"
        ));
        assert!(!parse_ac("Now drawing from 'Battery Power'\n"));
    }
}
