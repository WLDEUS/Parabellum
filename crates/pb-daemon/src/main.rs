//! `parabellumd [--foreground] [--check-config]` — the Parabellum root daemon (LaunchDaemon).

use pb_core::config::Config;
use pb_core::paths::{Paths, ROOT_ENV};
use pb_daemon::daemon::{self, DaemonOptions};
use pb_daemon::{adapters, setup, system};
use std::process::ExitCode;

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
                rt.block_on(restore_dns_fail_open(&paths));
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
    if !dev_mode {
        // First step once the instance lock is held: a kill switch left by a crash must not keep the Mac
        // offline while (or if) the rest of the startup runs.
        rt.block_on(pb_vpn::recover_kill_switch(&paths));
    }
    // On-demand clamd (started by the first scan that wants ClamAV, unloaded when idle).
    pb_daemon::clamd::init(&paths, !dev_mode);
    let code = rt.block_on(async move {
        let recovery_paths = paths.clone();
        let backends = adapters::production(&paths);
        let opts = DaemonOptions {
            paths,
            dev_mode,
            backends,
            start_monitors: true,
            start_scheduler: true,
            access: None,
        };
        let d = match daemon::start(opts).await {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(error = %e, "startup failed");
                if !dev_mode {
                    pb_vpn::recover_kill_switch(&recovery_paths).await;
                    restore_dns_fail_open(&recovery_paths).await;
                }
                return ExitCode::FAILURE;
            }
        };
        let mut d = d;
        let crashed = tokio::select! {
            _ = wait_for_signal() => None,
            message = d.supervise() => Some(message),
        };
        if let Some(message) = &crashed {
            tracing::error!(%message, "an internal task panicked: restarting the daemon");
            let note = format!("{} {message}", pb_core::now_ts());
            let _ = d
                .ctx()
                .store
                .run(move |s| s.kv_set(daemon::KV_CRASH_NOTE, &note))
                .await;
        }
        d.shutdown().await;
        let _ = tokio::task::spawn_blocking(pb_daemon::clamd::shutdown).await;
        // Non-zero: launchd (KeepAlive) starts a fresh daemon.
        if crashed.is_some() {
            ExitCode::from(70)
        } else {
            ExitCode::SUCCESS
        }
    });
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    code
}

/// Startup failed: put the original system DNS back (the proxy will not run), bounded in time.
/// `dns.enabled` is left as is, so the next successful start re-applies.
async fn restore_dns_fail_open(paths: &Paths) {
    let dns = pb_dns::DnsManager::new(paths.clone());
    match tokio::time::timeout(std::time::Duration::from_secs(90), dns.restore_system_dns()).await {
        Ok(Ok(restored)) if !restored.is_empty() => {
            tracing::warn!(services = ?restored, "startup failed: original system DNS restored");
        }
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "startup failed: cannot restore the system DNS"),
        Err(_) => tracing::error!("startup failed: system DNS restore timed out"),
    }
}

async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "cannot install SIGTERM handler");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received"),
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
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
}
