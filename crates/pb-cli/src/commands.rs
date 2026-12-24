//! Command execution. Exit codes: 0 OK, 1 threats found / update failed, 2 error.

use crate::cli::*;
use crate::client::{default_socket, Client, ClientError};
use crate::format;
use pb_core::config::Config;
use pb_core::ipc::*;
use pb_core::model::*;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const EXIT_OK: i32 = 0;
pub const EXIT_THREATS: i32 = 1;
pub const EXIT_ERROR: i32 = 2;

/// Max size of a config file given to `config set`.
const MAX_CONFIG_FILE: u64 = 1024 * 1024;
/// Max wait for an update to finish.
const UPDATE_WAIT: Duration = Duration::from_secs(30 * 60);
/// Delay between two looks at a running job: short at first, then doubled up to the maximum.
const POLL_FIRST: Duration = Duration::from_millis(100);
const POLL_MAX: Duration = Duration::from_secs(1);
/// How long the end-of-scan event may trail behind the job list.
const EVENT_GRACE: Duration = Duration::from_secs(1);

/// CLI errors.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// `sudo` followed by the installed CLI: what messages tell the user to type, never a bare name that
/// a PATH lookup would resolve.
macro_rules! sudo_cli {
    () => {
        "sudo \"/Library/Application Support/Parabellum/bin/parabellum\""
    };
}
pub const SUDO_CLI: &str = sudo_cli!();

/// Shown when a protection-weakening command is run without root.
pub const SUDO_MESSAGE: &str = concat!(
    "Commande protégée : relancez-la avec sudo et le chemin complet (",
    sudo_cli!(),
    " …), jamais un « parabellum » trouvé dans le PATH"
);

/// Where output goes.
pub struct Output<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// Show live progress on `err` (it is a terminal).
    pub progress: bool,
    /// Running as root (`sudo`): needed for commands that weaken protection.
    pub is_root: bool,
}

/// Representative request of a command, for the `requires_admin` policy of pb-core.
fn admin_probe(cmd: &Command) -> Option<Request> {
    let none = String::new;
    Some(match cmd {
        Command::Resolve { alert_id, action } => Request::ResolveAlert {
            alert_id: *alert_id,
            action: parse_wire_enum(action)?,
        },
        Command::Quarantine {
            action: Some(QuarantineCmd::Add { .. }),
        } => Request::QuarantinePath { path: none() },
        Command::Quarantine {
            action: Some(QuarantineCmd::Restore { allow, .. }),
        } => Request::Restore {
            entry_id: none(),
            allow: *allow,
        },
        Command::Quarantine {
            action: Some(QuarantineCmd::Delete { .. }),
        } => Request::DeleteQuarantined { entry_id: none() },
        Command::Fp { .. } => Request::ReportFalsePositive {
            sha256: none(),
            path: None,
            note: None,
        },
        Command::Persistence {
            action: Some(_), ..
        } => Request::SetPersistenceStatus {
            item_id: none(),
            status: PersistenceStatus::Approved,
        },
        Command::Devices {
            action: Some(c), ..
        } => Request::SetDeviceTrust {
            device_id: none(),
            trust: match c {
                DevicesCmd::Trust { .. } => DeviceTrust::Trusted,
                DevicesCmd::Block { .. } => DeviceTrust::Blocked,
                DevicesCmd::Forget { .. } => DeviceTrust::Unknown,
            },
        },
        Command::Dns {
            state: DnsAction::Off,
            ..
        } => Request::SetDns { enabled: false },
        Command::Dns {
            state: DnsAction::Pause,
            minutes,
        } => Request::DnsPause { minutes: *minutes },
        Command::Config {
            action: ConfigCmd::Set { .. },
        } => Request::SetConfig {
            config: Config::default(),
            base: None,
        },
        Command::Pause { minutes } => Request::SetProtection {
            paused_minutes: *minutes,
        },
        Command::Components {
            action: Some(ComponentsCmd::Auto { state, .. }),
        } => Request::SetComponentAutoUpdate {
            name: none(),
            auto_update: *state == OnOff::On,
        },
        other => return crate::protect::admin_probe(other),
    })
}

/// The command needs administrator approval (`sudo`).
pub fn needs_admin(cmd: &Command) -> bool {
    admin_probe(cmd)
        .map(|r| r.requires_admin())
        .unwrap_or(false)
        || crate::audit::needs_admin(cmd)
}

/// Run a parsed command line; returns the process exit code.
pub fn run(cli: &Cli, io: &mut Output<'_>) -> i32 {
    if needs_admin(&cli.command) && !io.is_root {
        let _ = writeln!(io.err, "parabellum : {SUDO_MESSAGE}");
        return EXIT_ERROR;
    }
    match execute(cli, io) {
        Ok(code) => code,
        Err(CliError::Client(ClientError::Daemon(e))) if e.code == ErrorCode::AuthRequired => {
            let _ = writeln!(io.err, "parabellum : {SUDO_MESSAGE}");
            EXIT_ERROR
        }
        Err(e) => {
            let _ = writeln!(io.err, "parabellum : {e}");
            EXIT_ERROR
        }
    }
}

fn emit<T: Serialize>(
    cli: &Cli,
    io: &mut Output<'_>,
    v: &T,
    human: impl FnOnce(&T) -> String,
) -> Result<(), CliError> {
    if cli.json {
        let s = serde_json::to_string_pretty(v).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{s}")?;
    } else {
        write!(io.out, "{}", human(v))?;
    }
    Ok(())
}

pub(crate) fn absolute(p: &Path) -> Result<String, CliError> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let abs = std::fs::canonicalize(&abs).unwrap_or(abs);
    abs.to_str()
        .map(str::to_string)
        .ok_or_else(|| CliError::Usage(format!("chemin non UTF-8 : {}", p.display())))
}

fn connect(cli: &Cli) -> Result<Client, CliError> {
    let socket: PathBuf = cli.socket.clone().unwrap_or_else(default_socket);
    Ok(Client::connect(
        &socket,
        Some(Duration::from_secs(cli.timeout.max(1))),
    )?)
}

fn execute(cli: &Cli, io: &mut Output<'_>) -> Result<i32, CliError> {
    if crate::protect::is_local(&cli.command) {
        return crate::protect::local(cli, io);
    }
    // Coffre & effacement sûr: local, never through the daemon.
    if let Command::Vault(args) = &cli.command {
        return crate::vault::command::run(cli, io, args);
    }
    if crate::audit::is_local(&cli.command) {
        return crate::audit::local(cli, io);
    }
    // Nettoyage du Mac: local, never through the daemon.
    if let Command::Clean(args) = &cli.command {
        return crate::clean::command::run(cli, io, args);
    }
    // Transfert chiffré: local; only asks the daemon to scan what was received.
    if let Command::Transfer(args) = &cli.command {
        return crate::transfer::run(cli, io, args);
    }
    // Mode Tor: the client itself, started by the daemon.
    if let Command::TorProxy(args) = &cli.command {
        return crate::tor_proxy::run(io, args);
    }
    // Ouverture sûre de documents: local, never through the daemon.
    if let Command::Document(args) = &cli.command {
        return crate::document::command::run(cli, io, args);
    }
    // Panic button: takes a failed connection too, to say how to get the network back.
    if let Command::Panic { action } = &cli.command {
        return crate::panic::run(cli, io, connect(cli), *action);
    }
    // Tor mode: same, it may have closed the network.
    if let Command::Tor { action } = &cli.command {
        return crate::tor::run(cli, io, connect(cli), action.as_ref());
    }
    let mut c = connect(cli)?;
    match &cli.command {
        Command::Vpn { action } => return crate::protect::vpn(cli, io, &mut c, action),
        Command::Guard { action } => return crate::protect::guard(cli, io, &mut c, action),
        Command::Intel { action } => return crate::intel::intel(cli, io, &mut c, action),
        Command::Privacy { action } => return crate::protect::privacy(cli, io, &mut c, action),
        // ----- Travel mode -----
        Command::Travel { state } => return crate::travel::run(cli, io, &mut c, *state),
        Command::HighRisk { state } => {
            return crate::travel::run_high_risk(cli, io, &mut c, *state)
        }
        // ----- Mac identity traces -----
        Command::Identity { action } => {
            return crate::identity::run(cli, io, &mut c, action.as_ref())
        }
        Command::Ping => {
            let p: PingResponse = c.call(Request::Ping)?;
            emit(cli, io, &p, |p| {
                format!("parabellumd {} (protocole {})\n", p.version, p.protocol)
            })?;
            if p.protocol != PROTOCOL_VERSION {
                writeln!(
                    io.err,
                    "attention : protocole {} attendu, le daemon parle {}",
                    PROTOCOL_VERSION, p.protocol
                )?;
            }
        }
        Command::Status => {
            let s: StatusInfo = c.call(Request::Status)?;
            emit(cli, io, &s, format::status)?;
        }
        Command::Scan(a) => return scan(cli, io, &mut c, a),
        Command::Jobs { limit } => {
            let l: Vec<ScanJobSummary> = c.call(Request::ListJobs { limit: *limit })?;
            emit(cli, io, &l, |l| format::jobs(l))?;
        }
        Command::Job { id } => {
            let d: ScanJobDetail = c.call(Request::GetJob { job_id: id.clone() })?;
            emit(cli, io, &d, format::job)?;
        }
        Command::Cancel { id } => {
            c.call_raw(Request::CancelScan { job_id: id.clone() })?;
            if !cli.json {
                writeln!(io.out, "Analyse {id} annulée.")?;
            }
        }
        Command::Alerts { all, limit } => {
            let l: Vec<Alert> = c.call(Request::ListAlerts {
                limit: *limit,
                include_resolved: *all,
                before_id: None,
            })?;
            emit(cli, io, &l, |l| format::alerts(l))?;
        }
        Command::ExportAlerts {
            format,
            output,
            from,
            to,
            open_only,
            min_severity,
            lang,
        } => {
            let min_severity = match min_severity {
                Some(s) => Some(parse_wire_enum::<Severity>(s).ok_or_else(|| {
                    CliError::Usage(format!(
                        "gravité inconnue « {s} » (info, low, medium, high, critical)"
                    ))
                })?),
                None => None,
            };
            let r: AlertExport = c.call(Request::ExportAlerts {
                format: (*format).into(),
                from: from.clone(),
                to: to.clone(),
                include_resolved: !*open_only,
                min_severity,
                lang: Some(lang.clone()),
            })?;
            match output.as_deref() {
                Some(p) if p == std::path::Path::new("-") => {
                    io.out.write_all(r.content.as_bytes())?;
                }
                dest => {
                    let path = dest
                        .map(std::path::Path::to_path_buf)
                        .unwrap_or_else(|| std::path::PathBuf::from(&r.file_name));
                    // Never overwrite silently.
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|e| CliError::Usage(format!("{} : {e}", path.display())))?;
                    f.write_all(r.content.as_bytes())?;
                    let note = if r.truncated {
                        format!(" (tronqué : {} sur {})", r.count, r.total)
                    } else {
                        String::new()
                    };
                    emit(cli, io, &r.count, |n| {
                        format!("{n} alerte(s) exportée(s){note} : {}\n", path.display())
                    })?;
                }
            }
        }
        Command::Resolve { alert_id, action } => {
            let action: AlertAction = parse_wire_enum(action).ok_or_else(|| {
                CliError::Usage(format!(
                    "action inconnue « {action} » (acknowledge, quarantine, allow, restore, trust-device, block-device, \
                     approve-persistence, remove-persistence, report-false-positive, kill-process, resume-process, \
                     trust-network, dismiss)"
                ))
            })?;
            let a: Alert = c.call(Request::ResolveAlert {
                alert_id: *alert_id,
                action,
            })?;
            emit(cli, io, &a, format::alert)?;
        }
        Command::Quarantine { action } => match action {
            None | Some(QuarantineCmd::List) => {
                let l: Vec<QuarantineEntry> = c.call(Request::ListQuarantine)?;
                emit(cli, io, &l, |l| format::quarantine(l))?;
            }
            Some(QuarantineCmd::Add { path }) => {
                let e: QuarantineEntry = c.call(Request::QuarantinePath {
                    path: absolute(path)?,
                })?;
                emit(cli, io, &e, format::quarantine_entry)?;
            }
            Some(QuarantineCmd::Restore { id, allow }) => {
                let v = c.call_raw(Request::Restore {
                    entry_id: id.clone(),
                    allow: *allow,
                })?;
                emit(cli, io, &v, |v| {
                    format!(
                        "Fichier restauré : {}\n",
                        v.get("restored_path")
                            .and_then(|p| p.as_str())
                            .unwrap_or("?")
                    )
                })?;
            }
            Some(QuarantineCmd::Delete { id }) => {
                c.call_raw(Request::DeleteQuarantined {
                    entry_id: id.clone(),
                })?;
                if !cli.json {
                    writeln!(io.out, "Entrée {id} supprimée définitivement.")?;
                }
            }
        },
        Command::Fp { sha256, path, note } => {
            c.call_raw(Request::ReportFalsePositive {
                sha256: sha256.clone(),
                path: path.clone(),
                note: note.clone(),
            })?;
            if !cli.json {
                writeln!(
                    io.out,
                    "Faux positif enregistré ; cette empreinte est désormais autorisée."
                )?;
            }
        }
        Command::Persistence { new, action } => match action {
            None => {
                let l: Vec<PersistenceItem> =
                    c.call(Request::ListPersistence { only_new: *new })?;
                emit(cli, io, &l, |l| format::persistence(l))?;
            }
            Some(cmd) => {
                let (id, status) = match cmd {
                    PersistenceCmd::Approve { id } => (id, PersistenceStatus::Approved),
                    PersistenceCmd::Remove { id } => (id, PersistenceStatus::Quarantined),
                };
                let p: PersistenceItem = c.call(Request::SetPersistenceStatus {
                    item_id: id.clone(),
                    status,
                })?;
                emit(cli, io, &p, format::persistence_item)?;
            }
        },
        Command::Devices { kind, action } => match action {
            None => {
                let kind = match kind {
                    Some(k) => Some(
                        parse_wire_enum::<DeviceKind>(k)
                            .ok_or_else(|| CliError::Usage(format!("type inconnu : {k}")))?,
                    ),
                    None => None,
                };
                let l: Vec<DeviceInfo> = c.call(Request::ListDevices { kind })?;
                emit(cli, io, &l, |l| format::devices(l))?;
            }
            Some(cmd) => {
                let (id, trust) = match cmd {
                    DevicesCmd::Trust { id } => (id, DeviceTrust::Trusted),
                    DevicesCmd::Block { id } => (id, DeviceTrust::Blocked),
                    DevicesCmd::Forget { id } => (id, DeviceTrust::Unknown),
                };
                let d: DeviceInfo = c.call(Request::SetDeviceTrust {
                    device_id: id.clone(),
                    trust,
                })?;
                emit(cli, io, &d, format::device)?;
            }
        },
        Command::Update { target, no_wait } => {
            return update(cli, io, &mut c, (*target).into(), *no_wait)
        }
        Command::Components { action } => match action {
            None | Some(ComponentsCmd::List) => {
                let l: Vec<ComponentStatus> = c.call(Request::ListComponents)?;
                emit(cli, io, &l, |l| format::components(l))?;
            }
            Some(ComponentsCmd::Install { name }) => {
                let j: JobStarted = c.call(Request::InstallComponent { name: name.clone() })?;
                emit(cli, io, &j, |_| {
                    format!("Installation de {name} lancée (suivi : parabellum watch).\n")
                })?;
            }
            Some(ComponentsCmd::Auto { name, state }) => {
                let l: Vec<ComponentStatus> = c.call(Request::SetComponentAutoUpdate {
                    name: name.clone(),
                    auto_update: *state == OnOff::On,
                })?;
                emit(cli, io, &l, |l| format::components(l))?;
            }
        },
        Command::Dns { state, minutes } => {
            let req = match state {
                DnsAction::On => Request::SetDns { enabled: true },
                DnsAction::Off => Request::SetDns { enabled: false },
                DnsAction::Status => Request::GetDns,
                DnsAction::Pause => Request::DnsPause {
                    minutes: (*minutes).max(1),
                },
                DnsAction::Resume => Request::DnsPause { minutes: 0 },
            };
            let d: DnsStatus = c.call(req)?;
            emit(cli, io, &d, format::dns)?;
        }
        Command::Adblock => {
            let a: AdblockStatus = c.call(Request::AdblockStatus)?;
            emit(cli, io, &a, format::adblock)?;
        }
        Command::Config { action } => match action {
            ConfigCmd::Get => {
                let cfg: Config = c.call(Request::GetConfig)?;
                if cli.json {
                    emit(cli, io, &cfg, |_| String::new())?;
                } else {
                    write!(
                        io.out,
                        "{}",
                        cfg.to_toml().map_err(|e| CliError::Usage(e.to_string()))?
                    )?;
                }
            }
            ConfigCmd::Set { file } => {
                let config = read_config(file)?;
                let saved: Config = c.call(Request::SetConfig { config, base: None })?;
                if cli.json {
                    emit(cli, io, &saved, |_| String::new())?;
                } else {
                    writeln!(io.out, "Configuration enregistrée.")?;
                }
            }
        },
        Command::Pause { minutes } => {
            if *minutes == 0 {
                return Err(CliError::Usage(
                    "durée en minutes > 0 attendue (ou : parabellum resume)".into(),
                ));
            }
            let s: StatusInfo = c.call(Request::SetProtection {
                paused_minutes: *minutes,
            })?;
            emit(cli, io, &s, format::status)?;
        }
        Command::Resume => {
            let s: StatusInfo = c.call(Request::SetProtection { paused_minutes: 0 })?;
            emit(cli, io, &s, format::status)?;
        }
        Command::Report {
            week,
            month,
            from,
            to,
        } => {
            if month.is_none() && from.is_none() {
                let r: WeeklyReport = c.call(Request::WeeklyReport { week_offset: *week })?;
                emit(cli, io, &r, format::report)?;
            } else {
                let r: ActivityReport = c.call(Request::Report {
                    period: if month.is_some() {
                        ReportPeriod::Month
                    } else {
                        ReportPeriod::Custom
                    },
                    offset: month.unwrap_or(0),
                    from: from.clone(),
                    to: to.clone(),
                })?;
                emit(cli, io, &r, format::activity_report)?;
            }
        }
        Command::DailyReport {
            date,
            list,
            generate,
        } => {
            if *list {
                let l: Vec<DailyReportSummary> = c.call(Request::ListDailyReports { limit: 30 })?;
                emit(cli, io, &l, |l| {
                    l.iter()
                        .map(|r| {
                            format!(
                                "{}  {:<9}  {}\n",
                                r.date,
                                format!("{:?}", r.verdict),
                                r.headline
                            )
                        })
                        .collect()
                })?;
            } else {
                let r: Option<DailyReport> = if *generate {
                    Some(c.call(Request::GenerateDailyReport)?)
                } else {
                    c.call(Request::DailyReport { date: date.clone() })?
                };
                emit(cli, io, &r, |r| match r {
                    None => "Aucun rapport du jour pour l'instant.\n".to_string(),
                    Some(r) => format::daily_report(r),
                })?;
            }
        }
        Command::RetroHunt { days } => {
            let j: JobStarted = c.call(Request::RetroHunt { days: *days })?;
            emit(cli, io, &j, |j| {
                format!(
                    "Rétro-chasse lancée : {} (suivi : parabellum job {})\n",
                    j.job_id, j.job_id
                )
            })?;
        }
        Command::FullScan {
            clamav,
            no_clamav,
            external,
            no_external,
            no_wait,
        } => {
            let flag = |yes: bool, no: bool| (yes || no).then_some(yes);
            return run_job(
                cli,
                io,
                &mut c,
                Request::FullScan {
                    use_clamav: flag(*clamav, *no_clamav),
                    external_volumes: flag(*external, *no_external),
                },
                *no_wait,
                "Analyse complète",
            );
        }
        Command::SpywareScan { no_wait } => {
            return run_job(
                cli,
                io,
                &mut c,
                Request::SpywareScan,
                *no_wait,
                "Analyse anti-spyware",
            )
        }
        Command::Iphone { action } => match action {
            IphoneCmd::Backups => {
                let l: Vec<IphoneBackup> = c.call(Request::IphoneBackups)?;
                emit(cli, io, &l, |l| format::iphone_backups(l))?;
            }
            IphoneCmd::Check { backup, no_wait } => {
                let l: Vec<IphoneBackup> = c.call(Request::IphoneBackups)?;
                let b = match backup {
                    Some(id) => l.iter().find(|b| &b.id == id).ok_or_else(|| {
                        CliError::Usage(format!("aucune sauvegarde {id} (voir : parabellum iphone backups)"))
                    })?,
                    None => l.first().ok_or_else(|| {
                        CliError::Usage(
                            "aucune sauvegarde d'iPhone sur ce Mac : branche l'iPhone, puis Finder › iPhone › \
                             « Sauvegarder toutes les données de l'iPhone sur ce Mac »"
                                .into(),
                        )
                    })?,
                };
                let password = if b.encrypted {
                    Some(crate::protect::read_password(
                        "Mot de passe de la sauvegarde chiffrée : ",
                    )?)
                } else {
                    None
                };
                return run_job(
                    cli,
                    io,
                    &mut c,
                    Request::IphoneCheck {
                        backup_id: b.id.clone(),
                        password,
                    },
                    *no_wait,
                    "Analyse de l'iPhone",
                );
            }
        },
        Command::Posture { refresh } => {
            let l: Vec<PostureCheck> = c.call(Request::Posture { refresh: *refresh })?;
            emit(cli, io, &l, |l| format::posture(l))?;
        }
        Command::Watch => {
            c.subscribe()?;
            c.set_timeout(None)?;
            loop {
                let ev = c.next_event()?;
                if cli.json {
                    writeln!(
                        io.out,
                        "{}",
                        serde_json::to_string(&ev).map_err(|e| CliError::Usage(e.to_string()))?
                    )?;
                } else {
                    writeln!(io.out, "{}", format::event(&ev))?;
                }
                io.out.flush()?;
            }
        }
        // Coffre & effacement sûr (handled above, before connecting).
        Command::Vault(args) => return crate::vault::command::run(cli, io, args),
        // ----- Local network & permissions audit -----
        Command::Lan { action } => return crate::audit::lan(cli, io, &mut c, action),
        Command::Permissions { action } => {
            return crate::audit::permissions(cli, io, &mut c, action)
        }
        // Nettoyage du Mac (handled above, before connecting).
        Command::Clean(args) => return crate::clean::command::run(cli, io, args),
        Command::Transfer(args) => return crate::transfer::run(cli, io, args),
        Command::TorProxy(args) => return crate::tor_proxy::run(io, args),
        // Ouverture sûre de documents (handled above, before connecting).
        Command::Document(args) => return crate::document::command::run(cli, io, args),
        // Panic button (handled above, before connecting).
        Command::Panic { action } => return crate::panic::run(cli, io, Ok(c), *action),
        // Tor mode (handled above, before connecting).
        Command::Tor { action } => return crate::tor::run(cli, io, Ok(c), action.as_ref()),
    }
    Ok(EXIT_OK)
}

/// Read and validate a TOML configuration file.
pub fn read_config(file: &Path) -> Result<Config, CliError> {
    let md = std::fs::metadata(file)?;
    if md.len() > MAX_CONFIG_FILE {
        return Err(CliError::Usage(
            "fichier de configuration trop grand".into(),
        ));
    }
    let text = std::fs::read_to_string(file)?;
    Config::from_toml(&text).map_err(|e| CliError::Usage(format!("{} : {e}", file.display())))
}

fn scan(cli: &Cli, io: &mut Output<'_>, c: &mut Client, a: &ScanArgs) -> Result<i32, CliError> {
    let paths = a
        .paths
        .iter()
        .map(|p| absolute(p))
        .collect::<Result<Vec<_>, _>>()?;
    let use_clamav = if a.clamav {
        Some(true)
    } else if a.no_clamav {
        Some(false)
    } else {
        None
    };
    let req = Request::Scan {
        paths,
        recursive: !a.no_recursive,
        use_clamav,
        report_only: a.report_only,
    };
    run_job(cli, io, c, req, a.no_wait, "Analyse")
}

/// Start a job and, unless `no_wait`, follow it until it finishes, then print its detail.
fn run_job(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    req: Request,
    no_wait: bool,
    what: &str,
) -> Result<i32, CliError> {
    if no_wait {
        let j: JobStarted = c.call(req)?;
        emit(cli, io, &j, |j| {
            format!(
                "{what} lancée : {} (suivi : parabellum job {})\n",
                j.job_id, j.job_id
            )
        })?;
        return Ok(EXIT_OK);
    }
    let finished = if io.is_root {
        finished_scans(cli)
    } else {
        None
    };
    let j: JobStarted = c.call(req)?;
    if !cli.json {
        writeln!(io.out, "{what} {} lancée…", j.job_id)?;
        io.out.flush()?;
    }
    let mut shown = false;
    let mut pause = POLL_FIRST;
    let summary = loop {
        let seen = job_summary(c, &j.job_id);
        let ended = match &seen {
            Ok(s) => !matches!(s.state, JobState::Queued | JobState::Running),
            Err(CliError::Usage(_)) => true,
            Err(_) => return seen.map(|_| EXIT_ERROR),
        };
        // `failed` or unknown job: maybe only the write was refused, the event has the real result.
        let doubtful = ended && !matches!(&seen, Ok(s) if s.state != JobState::Failed);
        let announced = finished.as_ref().and_then(|rx| {
            let wait = if doubtful {
                EVENT_GRACE
            } else {
                Duration::ZERO
            };
            announced_end(rx, &j.job_id, wait)
        });
        if let Some(s) = announced {
            break s;
        }
        let s = seen?;
        if ended {
            break s;
        }
        if io.progress && !cli.json {
            write!(io.err, "\r\x1b[2K{}", format::progress(&s))?;
            io.err.flush()?;
            shown = true;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(POLL_MAX);
    };
    if shown {
        writeln!(io.err)?;
    }
    let d = match c.call::<ScanJobDetail>(Request::GetJob {
        job_id: j.job_id.clone(),
    }) {
        // The stored state may be stale (final write refused by the database).
        Ok(d) => ScanJobDetail {
            summary,
            findings: d.findings,
        },
        // Without sudo the service keeps paths and detections to itself: counters only.
        Err(ClientError::Daemon(e)) if e.code == ErrorCode::AuthRequired => {
            if summary.threats > 0 || summary.errors > 0 {
                writeln!(
                    io.err,
                    "parabellum : fichiers concernés visibles dans l'app, ou avec : sudo \
                     \"/Library/Application Support/Parabellum/bin/parabellum\" job {}",
                    j.job_id
                )?;
            }
            ScanJobDetail {
                summary,
                findings: vec![],
            }
        }
        // Nothing was stored (full disk): what the service announced is all there is.
        Err(ClientError::Daemon(e)) if e.code == ErrorCode::NotFound => {
            writeln!(
                io.err,
                "parabellum : le service n'a pas pu enregistrer le détail de cette analyse"
            )?;
            ScanJobDetail {
                summary,
                findings: vec![],
            }
        }
        Err(e) => return Err(e.into()),
    };
    emit(cli, io, &d, format::job)?;
    Ok(scan_exit_code(&d.summary))
}

/// Ends of scans as announced by the service, on a second connection. Root only (nobody else is sent
/// them): the job list keeps showing `running` when the database refused the final state of a job (full
/// disk), the event is still published. Best effort, the job list remains the main source.
fn finished_scans(cli: &Cli) -> Option<std::sync::mpsc::Receiver<ScanJobSummary>> {
    let path = cli.socket.clone().unwrap_or_else(default_socket);
    let mut c = Client::connect(&path, Some(Duration::from_secs(cli.timeout.max(1)))).ok()?;
    c.subscribe().ok()?;
    c.set_timeout(None).ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    // Ends with the process, or when the service closes the connection.
    std::thread::spawn(move || {
        while let Ok(ev) = c.next_event() {
            if let DaemonEvent::ScanFinished(s) = ev {
                if tx.send(s).is_err() {
                    break;
                }
            }
        }
    });
    Some(rx)
}

/// The announced end of `job_id`, waiting at most `wait` for it.
fn announced_end(
    rx: &std::sync::mpsc::Receiver<ScanJobSummary>,
    job_id: &str,
    wait: Duration,
) -> Option<ScanJobSummary> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(s) if s.job_id == job_id => return Some(s),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
}

/// State of one job, from the job list: the only view of a job the service gives without sudo (paths
/// hidden). `ScanFinished` / `ScanProgress` events never reach such a client, waiting for them hangs.
fn job_summary(c: &mut Client, job_id: &str) -> Result<ScanJobSummary, CliError> {
    // The service lists running jobs whatever their age; a job that has just ended may sit behind more
    // recent ones.
    for limit in [50, 1_000] {
        let list: Vec<ScanJobSummary> = c.call(Request::ListJobs { limit })?;
        if let Some(s) = list.into_iter().find(|s| s.job_id == job_id) {
            return Ok(s);
        }
    }
    Err(CliError::Usage(format!(
        "analyse {job_id} introuvable : le service n'a pas pu en enregistrer le résultat"
    )))
}

/// 1 when threats were found, 2 when the scan failed, else 0.
pub fn scan_exit_code(s: &ScanJobSummary) -> i32 {
    if s.threats > 0 {
        EXIT_THREATS
    } else if s.state == JobState::Failed {
        EXIT_ERROR
    } else {
        EXIT_OK
    }
}

fn update(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    target: UpdateTarget,
    no_wait: bool,
) -> Result<i32, CliError> {
    if no_wait {
        let j: JobStarted = c.call(Request::UpdateNow { target })?;
        emit(cli, io, &j, |_| "Mise à jour lancée.\n".to_string())?;
        return Ok(EXIT_OK);
    }
    c.subscribe()?;
    c.call_raw(Request::UpdateNow { target })?;
    if !cli.json {
        writeln!(io.out, "Mise à jour en cours…")?;
        io.out.flush()?;
    }
    c.set_timeout(Some(UPDATE_WAIT))?;
    loop {
        if let DaemonEvent::UpdateFinished(u) = c.next_event()? {
            if u.target == target {
                emit(cli, io, &u, format::update)?;
                return Ok(if u.ok { EXIT_OK } else { EXIT_THREATS });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        let mut s = ScanJobSummary {
            job_id: "j".into(),
            origin: ScanOrigin::Manual,
            paths: vec![],
            state: JobState::Finished,
            started_at: 0,
            finished_at: None,
            files_scanned: 0,
            bytes_scanned: 0,
            threats: 0,
            errors: 0,
            current_path: None,
        };
        assert_eq!(scan_exit_code(&s), EXIT_OK);
        s.state = JobState::Failed;
        assert_eq!(scan_exit_code(&s), EXIT_ERROR);
        s.threats = 2;
        assert_eq!(scan_exit_code(&s), EXIT_THREATS);
    }

    /// Fake service seen by the CLI without sudo: scan events are never sent, the job list hides the
    /// paths, the detail of a job needs an administrator. Reports `running` on the first look.
    fn untrusted_service(path: PathBuf, threats: u64) -> std::thread::JoinHandle<()> {
        use std::io::{BufRead, BufReader};
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            // A client that waits for an event fails the test instead of hanging it.
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut w = s.try_clone().unwrap();
            let mut looks = 0;
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { return };
                let env: RequestEnvelope = serde_json::from_str(&line).unwrap();
                let resp = match env.request {
                    Request::Subscribe => ResponseEnvelope::ok_empty(env.id),
                    Request::Scan { .. } => ResponseEnvelope::ok(
                        env.id,
                        &JobStarted {
                            job_id: "j1".into(),
                        },
                    ),
                    Request::ListJobs { .. } => {
                        looks += 1;
                        let job = ScanJobSummary {
                            job_id: "j1".into(),
                            origin: ScanOrigin::Manual,
                            paths: vec![HIDDEN.into()],
                            state: if looks > 1 {
                                JobState::Finished
                            } else {
                                JobState::Running
                            },
                            started_at: 1,
                            finished_at: (looks > 1).then_some(2),
                            files_scanned: 3,
                            bytes_scanned: 4,
                            threats,
                            errors: 0,
                            current_path: None,
                        };
                        ResponseEnvelope::ok(env.id, &vec![job])
                    }
                    _ => ResponseEnvelope::err(
                        env.id,
                        IpcError::new(ErrorCode::AuthRequired, "sudo"),
                    ),
                };
                w.write_all(&encode_line(&resp).unwrap()).unwrap();
            }
        })
    }

    #[test]
    fn scan_without_sudo_ends_with_the_counters() {
        for (threats, code) in [(0, EXIT_OK), (2, EXIT_THREATS)] {
            let d = tempfile::tempdir().unwrap();
            let sock = d.path().join("s.sock");
            let h = untrusted_service(sock.clone(), threats);
            let cli = Cli::try_parse_args([
                "parabellum",
                "--socket",
                sock.to_str().unwrap(),
                "scan",
                "/x",
            ])
            .unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let got = run(
                &cli,
                &mut Output {
                    out: &mut out,
                    err: &mut err,
                    progress: false,
                    is_root: false,
                },
            );
            h.join().unwrap();
            let (out, err) = (
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            );
            assert_eq!(got, code, "{out}{err}");
            assert!(out.contains(&format!("{threats} menace(s)")), "{out}");
            assert_eq!(err.contains("job j1"), threats > 0, "{err}");
        }
    }

    /// The database refuses the final state: only the event has the result, whether the job list says
    /// `running`, `failed` with stale counters, or nothing at all.
    #[test]
    fn scan_with_sudo_ends_even_if_the_result_is_not_stored() {
        for listed in [Some(JobState::Running), Some(JobState::Failed), None] {
            assert_eq!(scan_result_not_stored(listed), EXIT_THREATS, "{listed:?}");
        }
    }

    fn scan_result_not_stored(listed: Option<JobState>) -> i32 {
        use std::io::{BufRead, BufReader};
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let job = |state, threats| ScanJobSummary {
            job_id: "j1".into(),
            origin: ScanOrigin::Manual,
            paths: vec!["/x".into()],
            state,
            started_at: 1,
            finished_at: None,
            files_scanned: 3,
            bytes_scanned: 4,
            threats,
            errors: 0,
            current_path: None,
        };
        let h = std::thread::spawn(move || {
            let (mut subscriber, mut client): (Option<_>, Option<_>) = (None, None);
            // Whatever the order of the two connections: serve each until the scan is requested.
            for _ in 0..2 {
                let (s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_ok() {
                    let env: RequestEnvelope = serde_json::from_str(&line).unwrap();
                    assert_eq!(env.request, Request::Subscribe);
                    let mut w = s;
                    w.write_all(&encode_line(&ResponseEnvelope::ok_empty(env.id)).unwrap())
                        .unwrap();
                    subscriber = Some(w);
                } else {
                    client = Some((r, s));
                }
            }
            let (mut subscriber, (r, mut w)) = (subscriber, client.unwrap());
            w.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            for line in r.lines() {
                let Ok(line) = line else { return };
                let env: RequestEnvelope = serde_json::from_str(&line).unwrap();
                let resp = match env.request {
                    Request::Scan { .. } => ResponseEnvelope::ok(
                        env.id,
                        &JobStarted {
                            job_id: "j1".into(),
                        },
                    ),
                    Request::ListJobs { .. } => {
                        // The event trails behind the list.
                        if let Some(mut w) = subscriber.take() {
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_millis(200));
                                let done = DaemonEvent::ScanFinished(job(JobState::Finished, 1));
                                w.write_all(&encode_line(&done).unwrap()).unwrap();
                                std::thread::sleep(Duration::from_secs(1));
                            });
                        }
                        let list: Vec<_> = listed.map(|state| job(state, 0)).into_iter().collect();
                        ResponseEnvelope::ok(env.id, &list)
                    }
                    _ if listed.is_none() => ResponseEnvelope::err(
                        env.id,
                        IpcError::new(ErrorCode::NotFound, "analyse j1 introuvable"),
                    ),
                    _ => ResponseEnvelope::ok(
                        env.id,
                        &ScanJobDetail {
                            summary: job(JobState::Running, 0),
                            findings: vec![],
                        },
                    ),
                };
                if w.write_all(&encode_line(&resp).unwrap()).is_err() {
                    return;
                }
            }
        });
        let cli = Cli::try_parse_args([
            "parabellum",
            "--socket",
            sock.to_str().unwrap(),
            "scan",
            "/x",
        ])
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(
                &cli,
                &mut Output {
                    out: &mut out,
                    err: &mut err,
                    progress: false,
                    is_root: true,
                },
            );
            let _ = tx.send(code);
        });
        let code = rx.recv_timeout(Duration::from_secs(10));
        h.join().unwrap();
        code.expect("the command never ended")
    }

    #[test]
    fn config_files() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("c.toml");
        std::fs::write(&f, "[dns]\nenabled = true\n").unwrap();
        assert!(read_config(&f).unwrap().dns.enabled);
        std::fs::write(&f, "[ml]\nsuspicious_threshold = 7.0\n").unwrap();
        assert!(matches!(read_config(&f), Err(CliError::Usage(_))));
        assert!(read_config(&d.path().join("missing.toml")).is_err());
    }

    #[test]
    fn unreachable_daemon_is_exit_2() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "parabellum",
            "--socket",
            "/nonexistent/x.sock",
            "dns",
            "off",
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            &cli,
            &mut Output {
                out: &mut out,
                err: &mut err,
                progress: false,
                is_root: true,
            },
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("impossible de joindre parabellumd"));
    }

    #[test]
    fn admin_commands_need_sudo() {
        use clap::Parser;
        let p = |a: &[&str]| {
            Cli::try_parse_from(std::iter::once("parabellum").chain(a.iter().copied())).unwrap()
        };
        for args in [
            &["dns", "off"][..],
            &["fp", "ab"],
            &["pause", "10"],
            &["config", "set", "x.toml"],
            &["quarantine", "restore", "id"],
            &["quarantine", "add", "/x"],
            &["devices", "trust", "d"],
            &["devices", "forget", "d"],
            &["persistence", "approve", "i"],
            &["resolve", "1", "allow"],
            &["components", "auto", "clamav", "off"],
        ] {
            assert!(needs_admin(&p(args).command), "{args:?}");
        }
        for args in [
            &["dns", "on"][..],
            &["status"],
            &["devices", "block", "d"],
            &["resolve", "1", "quarantine"],
            &["scan", "/x"],
            &["components", "auto", "clamav", "on"],
            &["resume"],
        ] {
            assert!(!needs_admin(&p(args).command), "{args:?}");
        }
        // Refused before connecting.
        let cli = p(&["--socket", "/nonexistent/x.sock", "dns", "off"]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            &cli,
            &mut Output {
                out: &mut out,
                err: &mut err,
                progress: false,
                is_root: false,
            },
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("relancez-la avec sudo"));
    }

    #[test]
    fn relative_paths_become_absolute() {
        let p = absolute(Path::new(".")).unwrap();
        assert!(p.starts_with('/'));
    }
}
