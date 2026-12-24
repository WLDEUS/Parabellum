//! `parabellumd [--foreground] [--check-config]` — the Parabellum root daemon (LaunchDaemon).

use pb_core::config::Config;
use pb_core::paths::{Paths, ROOT_ENV};
use pb_daemon::daemon::watchdog::{ForceStop, Limits, Watchdog};
use pb_daemon::daemon::{self, DaemonOptions};
use pb_daemon::{adapters, setup, system, tor};
use std::process::ExitCode;
use std::time::Duration;
use tokio::sync::watch;

/// The daemon stopped itself after an internal error.
const EXIT_INTERNAL_ERROR: u8 = 70;
/// Safe mode is over: launchd (`KeepAlive`) tries a normal start.
const EXIT_SAFE_MODE_OVER: u8 = 75;
/// Asked to stop during the start-up: how long it may still take to finish (launchd kills after 20 s).
const STOP_DURING_START: Duration = Duration::from_secs(8);

const USAGE: &str = "Usage : parabellumd [--foreground] [--check-config]\n\
  --foreground    rester au premier plan (comportement par défaut sous launchd)\n\
  --check-config  valider config.toml et quitter\n\
  --version       afficher la version";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    foreground: bool,
    check_config: bool,
    version: bool,
    help: bool,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut a = Args::default();
    for arg in args {
        match arg.as_str() {
            "--foreground" | "-f" => a.foreground = true,
            "--check-config" => a.check_config = true,
            "--version" | "-V" => a.version = true,
            "--help" | "-h" => a.help = true,
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    // Unprivileged scan worker, started by the daemon itself (see `scanworker`).
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some(pb_daemon::scanworker::WORKER_ARG) {
        return match pb_daemon::scanworker::server::parse_args(&raw[1..]) {
            Ok(a) => {
                let filter = tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(std::io::stderr)
                    .with_ansi(false)
                    .without_time()
                    .try_init();
                ExitCode::from(pb_daemon::scanworker::server::run(a).clamp(0, 255) as u8)
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }
    let args = match parse_args(raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.version {
        println!("parabellumd {}", pb_core::VERSION);
        return ExitCode::SUCCESS;
    }
    let paths = Paths::system();
    if args.check_config {
        return match Config::load(&paths.config_file()) {
            Ok(_) => {
                println!("{} : configuration valide", paths.config_file().display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{} : {e}", paths.config_file().display());
                ExitCode::FAILURE
            }
        };
    }
    let dev_mode = std::env::var_os(ROOT_ENV)
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if !system::is_root() && !dev_mode {
        eprintln!("parabellumd doit tourner en root (définir {ROOT_ENV} pour une instance de développement)");
        return ExitCode::FAILURE;
    }
    if !dev_mode {
        // Root daemon: files we create are private unless explicitly opened up.
        // SAFETY: umask has no preconditions.
        unsafe {
            libc::umask(0o077);
        }
    }
    if let Err(e) = setup::prepare_dirs(&paths, !dev_mode) {
        eprintln!("préparation des dossiers impossible : {e}");
        if !dev_mode {
            // Never leave a VPN kill switch from a previous run blocking the network.
            pb_vpn::flush_kill_switch_blocking();
            // Nor the system DNS pointing at a local proxy that will not run.
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async {
                    // The Tor mode, on the contrary, stays closed.
                    pb_vpn::recover_tor_guard(&paths, tor::wanted_at_start(&paths)).await;
                    restore_dns_fail_open(&paths).await;
                });
            }
        }
        return ExitCode::FAILURE;
    }
    let _log = setup::init_logging(&paths);
    // Load behavioural heuristic signatures from the installed data file (shipped in the pkg). A
    // missing file leaves the behaviour guard's stealer heuristics disabled; the daemon still runs.
    if !pb_monitor::sensitive::load_from(&paths.signatures_dir().join("heuristics.json")) {
        tracing::warn!("behavioural heuristics unavailable: stealer heuristics disabled");
    }
    let _lock = match setup::acquire_lock_or_take_over(
        &paths,
        !dev_mode && setup::launched_by_launchd(),
        std::time::Duration::from_secs(20),
    ) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "cannot acquire the instance lock");
            return ExitCode::FAILURE;
        }
    };
    // Counted as failed until a requested stop, a freeze once the app could connect, or 10 minutes of normal
    // running.
    let (failed_starts, recorded) = setup::begin_start(&paths);
    let safe_mode = failed_starts >= setup::SAFE_MODE_AFTER;
    system::lower_process_priority();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .thread_name("parabellumd")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    let (stop, watchdog) = rt.block_on(async {
        // Before anything slow: a SIGTERM during the start-up is a requested stop, not a crash.
        let watchdog = Watchdog::spawn(Limits::default(), Some(force_stop(&paths, dev_mode)));
        let stop = watch_signals(&paths, &watchdog);
        if !dev_mode {
            // First step once the instance lock is held: a Tor mode that was on is closed again before anything
            // goes out. A stop or a failure of this start leaves it closed.
            pb_vpn::recover_tor_guard(&paths, tor::wanted_at_start(&paths)).await;
            // Then the opposite: a kill switch left by a crash must not keep the
            // Mac offline while (or if) the rest of the startup runs.
            pb_vpn::recover_kill_switch(&paths).await;
            // The panic button's cut, on the contrary, outlives the daemon until the Mac restarts.
            pb_vpn::recover_net_cut(&paths).await;
        }
        (stop, watchdog)
    });
    // On-demand clamd (started by the first scan that wants ClamAV, unloaded when idle).
    pb_daemon::clamd::init(&paths, !dev_mode);
    let (code, clean) = rt.block_on(run(
        paths,
        dev_mode,
        safe_mode.then_some(failed_starts),
        recorded,
        stop,
        watchdog.clone(),
    ));
    rt.shutdown_timeout(Duration::from_secs(2));
    if !clean && !dev_mode {
        // The VPN task of an unfinished start may have run until just now: nothing is left to undo its
        // kill switch.
        pb_vpn::flush_kill_switch_blocking();
    }
    // Kept until here: whatever hangs after a stop began is ended by force.
    drop(watchdog);
    code
}

/// Run the daemon until it is told to stop or fails. `safe_mode`: number of failed starts behind it.
/// `recorded`: this start was added to the crash streak. Also returns false when the start never finished
/// (no regular shutdown was possible).
async fn run(
    paths: Paths,
    dev_mode: bool,
    safe_mode: Option<u32>,
    recorded: bool,
    mut stop: watch::Receiver<bool>,
    watchdog: Watchdog,
) -> (ExitCode, bool) {
    let delay = setup::retry_delay(safe_mode.unwrap_or(0));
    if !delay.is_zero() {
        // Safe mode fails too: slow down, with the network already back to normal.
        tracing::error!(
            ?delay,
            "safe mode keeps failing: waiting before the next try"
        );
        let wait = async {
            if !dev_mode {
                restore_dns_fail_open(&paths).await;
            }
            tokio::time::sleep(delay).await;
        };
        tokio::select! {
            _ = stopped(&mut stop) => return (ExitCode::SUCCESS, true),
            _ = wait => {}
        }
    }
    let opts = || DaemonOptions {
        paths: paths.clone(),
        dev_mode,
        backends: adapters::production(&paths),
        start_monitors: true,
        start_scheduler: true,
        access: None,
    };
    let in_safe_mode = std::cell::Cell::new(safe_mode.is_some());
    let start = async {
        if safe_mode.is_some() {
            return daemon::start_safe(opts(), watchdog.clone()).await;
        }
        let r = daemon::start_watched(opts(), watchdog.clone()).await;
        match r {
            // Full disk: the failed starts cannot be counted, so safe mode would never come by itself.
            Err(e) if !recorded => {
                tracing::error!(error = %e, "startup failed and cannot be counted: safe mode");
                in_safe_mode.set(true);
                daemon::start_safe(opts(), watchdog.clone()).await
            }
            r => r,
        }
    };
    tokio::pin!(start);
    let started = tokio::select! {
        r = &mut start => Some(r),
        // Let it finish if it is quick: a regular shutdown undoes everything it set up.
        _ = stopped(&mut stop) => tokio::time::timeout(STOP_DURING_START, &mut start).await.ok(),
    };
    let mut d = match started {
        Some(Ok(d)) => d,
        other => {
            let code = match other {
                Some(Err(e)) => {
                    tracing::error!(error = %e, "startup failed");
                    ExitCode::FAILURE
                }
                _ => {
                    tracing::info!("asked to stop during the startup");
                    ExitCode::SUCCESS
                }
            };
            watchdog.stopping();
            if !dev_mode {
                pb_vpn::recover_kill_switch(&paths).await;
                restore_dns_fail_open(&paths).await;
            }
            return (code, false);
        }
    };
    let safe_mode_over = async {
        match in_safe_mode.get() {
            true => watchdog.ran_for(watchdog.limits().safe_mode).await,
            false => std::future::pending().await,
        }
    };
    let code = tokio::select! {
        biased;
        _ = stopped(&mut stop) => ExitCode::SUCCESS,
        message = d.supervise() => {
            tracing::error!(%message, "internal failure: restarting the daemon");
            if let Err(e) = setup::write_crash_note(&paths, &message) {
                tracing::error!(error = %e, "cannot record the incident");
            }
            if watchdog.take_exposed_freeze() {
                setup::uncount_start(&paths);
            }
            // Non-zero: launchd (KeepAlive) starts a fresh daemon.
            ExitCode::from(EXIT_INTERNAL_ERROR)
        }
        _ = safe_mode_over => {
            tracing::info!("safe mode over: trying a normal start");
            // One more failure brings safe mode back.
            setup::set_crash_streak(&paths, setup::SAFE_MODE_AFTER - 1);
            ExitCode::from(EXIT_SAFE_MODE_OVER)
        }
    };
    d.shutdown().await;
    let _ = tokio::task::spawn_blocking(pb_daemon::clamd::shutdown).await;
    (code, true)
}

/// Last resort of the watchdog, on its own thread: nothing async can be trusted any more. Every step is
/// given a bounded time on a thread of its own, then the process ends whatever happened.
fn force_stop(paths: &Paths, dev_mode: bool) -> ForceStop {
    /// Run `f` on its own thread and wait for it at most `max`.
    fn bounded(max: Duration, f: impl FnOnce() + Send + 'static) {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let spawned = std::thread::Builder::new().spawn(move || {
            f();
            drop(tx);
        });
        if spawned.is_ok() {
            // Disconnected (done or panicked) or timed out.
            let _ = rx.recv_timeout(max);
        }
    }
    let paths = paths.clone();
    Box::new(move |reason, exposed_freeze| {
        let (p, message) = (paths.clone(), reason.to_string());
        bounded(Duration::from_secs(5), move || {
            let _ = setup::write_crash_note(&p, &message);
            if exposed_freeze {
                setup::uncount_start(&p);
            }
            tracing::error!(%message, "forced stop");
        });
        bounded(Duration::from_secs(30), move || {
            if !dev_mode {
                pb_vpn::flush_kill_switch_blocking();
            }
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(restore_dns_fail_open(&paths));
            }
        });
        // SAFETY: ends the process at once, without exit handlers (they could block on a frozen thread).
        unsafe { libc::_exit(i32::from(EXIT_INTERNAL_ERROR)) }
    })
}

/// The proxy will not run (failed startup, forced stop): put the original system DNS back, bounded in time.
/// `dns.enabled` is left as is, so the next successful start re-applies.
async fn restore_dns_fail_open(paths: &Paths) {
    let dns = pb_dns::DnsManager::new(paths.clone());
    match tokio::time::timeout(std::time::Duration::from_secs(90), dns.restore_system_dns()).await {
        Ok(Ok(restored)) if !restored.is_empty() => {
            tracing::warn!(services = ?restored, "original system DNS restored");
        }
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "cannot restore the system DNS"),
        Err(_) => tracing::error!("system DNS restore timed out"),
    }
}

/// Catch SIGTERM / SIGINT from now on. The receiver turns `true` on the first one; by then the stop no
/// longer counts as a failed start and the shutdown deadline is running.
fn watch_signals(paths: &Paths, watchdog: &Watchdog) -> watch::Receiver<bool> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = watch::channel(false);
    let (paths, watchdog) = (paths.clone(), watchdog.clone());
    let listen = |kind, name| {
        signal(kind)
            .map_err(|e| tracing::error!(error = %e, "cannot install the {name} handler"))
            .ok()
    };
    let mut term = listen(SignalKind::terminate(), "SIGTERM");
    let mut int = listen(SignalKind::interrupt(), "SIGINT");
    tokio::spawn(async move {
        async fn next(s: &mut Option<tokio::signal::unix::Signal>) {
            match s {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending().await,
            }
        }
        let name = tokio::select! {
            _ = next(&mut term) => "SIGTERM",
            _ = next(&mut int) => "SIGINT",
        };
        setup::clear_crash_streak(&paths);
        watchdog.stopping();
        tx.send_replace(true);
        tracing::info!("{name} received");
        // Keep the channel open: a closed one must not look like a second signal.
        std::future::pending::<()>().await;
    });
    rx
}

/// Resolves once a stop was requested (never, if the signal task is gone).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        assert_eq!(p(&[]).unwrap(), Args::default());
        assert!(p(&["--foreground"]).unwrap().foreground);
        assert!(p(&["--check-config"]).unwrap().check_config);
        assert!(p(&["--bogus"]).is_err());
    }

    const FORCE_ROOT: &str = "PB_TEST_FORCE_STOP_ROOT";

    /// Not a test by itself: the process ended by [`forced_stop_ends_the_process`].
    #[test]
    fn forced_stop_child() {
        if let Some(root) = std::env::var_os(FORCE_ROOT) {
            force_stop(&Paths::with_root(root), true)("service figé", true);
        }
    }

    #[test]
    fn forced_stop_ends_the_process() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        setup::prepare_dirs(&paths, false).unwrap();
        setup::set_crash_streak(&paths, 3);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::forced_stop_child"])
            .env(FORCE_ROOT, d.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(i32::from(EXIT_INTERNAL_ERROR)));
        let note = std::fs::read_to_string(paths.state_dir().join("crash-note")).unwrap();
        assert!(note.trim_end().ends_with(" service figé"), "{note}");
        assert_eq!(setup::crash_streak(&paths), 2);
    }
}
