//! `parabellum tor [status|on|off|add|remove]` (mode Tor par application, docs/TOR-MODE.md).

use crate::cli::{Cli, TorCmd};
use crate::client::{Client, ClientError};
use crate::commands::{absolute, CliError, Output, EXIT_OK, SUDO_CLI};
use pb_core::ipc::{Request, HIDDEN};
use pb_core::model::{TorState, TorStatus};
use pb_core::paths::{Paths, ROOT_ENV, SOCKET_ENV};
use std::time::Duration;

mod offline;

/// Said every time the mode is shown or turned on.
pub const BROWSER_WARNING: &str =
    "Un navigateur classique reste reconnaissable : en cas de risque réel, utilisez Tor Browser.";
/// Shown when the daemon does not answer.
const CLOSED_HINT: &str =
    "Si le mode Tor a coupé Internet, cette commande le rend, même sans le service";

/// Human-readable status (French).
pub fn status_text(s: &TorStatus) -> String {
    let state = match s.state {
        TorState::Off => "inactif".into(),
        TorState::Starting => format!(
            "connexion à Tor, {} % (apps choisies bloquées en attendant)",
            s.percent
        ),
        TorState::Connected => format!("ACTIF, connecté à Tor ({} %)", s.percent),
        TorState::Reconnecting => format!(
            "reconnexion à Tor, {} % (apps choisies bloquées en attendant)",
            s.percent
        ),
        TorState::Error if s.enabled => "EN PANNE, Internet est coupé".into(),
        TorState::Error => "inactif".into(),
    };
    let mut o = format!("Mode Tor : {state}\n");
    if let Some(m) = s.message.as_ref().filter(|m| *m != HIDDEN) {
        o.push_str(&format!("{m}\n"));
    }
    if s.apps.is_empty() {
        o.push_str(&format!(
            "Aucune app choisie : {SUDO_CLI} tor add /Applications/Firefox.app\n"
        ));
    } else if s.apps.iter().any(|a| a.path == HIDDEN) {
        o.push_str(&format!(
            "Apps choisies : {}. Noms et détails : {SUDO_CLI} tor status\n",
            s.apps.len()
        ));
    } else {
        o.push_str(if s.enabled {
            "Apps qui passent par Tor :\n"
        } else {
            "Apps choisies (en direct tant que le mode est inactif) :\n"
        });
        for a in &s.apps {
            let missing = if a.missing { " (introuvable)" } else { "" };
            o.push_str(&format!("  - {} : {}{missing}\n", a.name, a.path));
        }
        if s.apps.iter().any(|a| a.uses_webkit) {
            o.push_str(
                "Une de ces apps affiche des pages avec WebKit : le trafic web de Safari passe aussi par Tor.\n",
            );
        }
    }
    if !s.uncovered.is_empty() {
        o.push_str("Programmes NON couverts, lancés par ces apps et sortis en direct :\n");
        for u in &s.uncovered {
            o.push_str(&format!("  - {} (lancé par {})\n", u.path, u.app));
        }
    }
    if s.enabled {
        o.push_str(&format!("Pour désactiver : {SUDO_CLI} tor off\n"));
    }
    o.push_str(&format!("{BROWSER_WARNING}\n"));
    o
}

fn installed_service(cli: &Cli) -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    cfg!(target_os = "macos") && cli.socket.is_none() && !set(ROOT_ENV) && !set(SOCKET_ENV)
}

/// Takes the connection attempt itself: failing to connect must come with the way out.
pub fn run(
    cli: &Cli,
    io: &mut Output<'_>,
    client: Result<Client, CliError>,
    action: Option<&TorCmd>,
) -> Result<i32, CliError> {
    // The daemon answers once the change is made: opening the tunnel (after downloading sing-box, sometimes),
    // or starting sing-box again.
    let (req, seconds) = match action {
        None | Some(TorCmd::Status) => (Request::TorStatus, 0),
        Some(TorCmd::On) => (Request::TorEnable, 300),
        Some(TorCmd::Off) => (Request::TorDisable, 60),
        Some(TorCmd::Add { app }) => (
            Request::TorAddApp {
                path: absolute(app)?,
            },
            90,
        ),
        Some(TorCmd::Remove { app }) => (
            Request::TorRemoveApp {
                path: absolute(app)?,
            },
            90,
        ),
    };
    let turned_on = req == Request::TorEnable;
    let turned_off = req == Request::TorDisable;
    let answer: Result<TorStatus, CliError> = client.and_then(|mut c| {
        c.set_timeout(Some(Duration::from_secs(cli.timeout.max(1).max(seconds))))?;
        Ok(c.call(req)?)
    });
    let s = match answer {
        Ok(s) => s,
        // The daemon answered: its own message is enough.
        Err(e @ CliError::Client(ClientError::Daemon(_))) => return Err(e),
        // Only for the installed service, not for another one named by its socket.
        Err(_) if turned_off && io.is_root && installed_service(cli) => {
            offline::turn_off(io, &offline::Mac, &Paths::system())?;
            TorStatus::default()
        }
        Err(e) => {
            let hint = format!("{e}\n{CLOSED_HINT} : {SUDO_CLI} tor off");
            return Err(CliError::Usage(hint));
        }
    };
    if cli.json {
        let j = serde_json::to_string_pretty(&s).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{j}")?;
    } else {
        write!(io.out, "{}", status_text(&s))?;
        if turned_on {
            writeln!(
                io.out,
                "Quittez puis rouvrez les apps choisies si elles étaient déjà ouvertes."
            )?;
        }
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::model::{TorAppInfo, TorUncovered};

    fn parse(a: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied()))
    }

    #[test]
    fn text() {
        let off = status_text(&TorStatus::default());
        assert!(off.starts_with("Mode Tor : inactif\n") && off.contains(BROWSER_WARNING));
        assert!(off.contains("tor add") && !off.contains("tor off"));
        let mut s = TorStatus {
            enabled: true,
            state: TorState::Starting,
            percent: 45,
            apps: vec![TorAppInfo {
                path: "/Applications/Firefox.app".into(),
                name: "Firefox".into(),
                uses_webkit: true,
                missing: true,
            }],
            uncovered: vec![TorUncovered {
                app: "Firefox".into(),
                path: "/usr/bin/git".into(),
            }],
            message: Some("Tor : réseau absent".into()),
        };
        let t = status_text(&s);
        for part in [
            "45 %",
            "Tor : réseau absent\n",
            "  - Firefox : /Applications/Firefox.app (introuvable)\n",
            "Safari",
            "  - /usr/bin/git (lancé par Firefox)\n",
            "bin/parabellum\" tor off",
            BROWSER_WARNING,
        ] {
            assert!(t.contains(part), "{part}: {t}");
        }
        s.state = TorState::Error;
        assert!(status_text(&s).starts_with("Mode Tor : EN PANNE, Internet est coupé\n"));
    }

    #[test]
    fn hidden_names() {
        let s = pb_core::ipc::hide_tor_status(TorStatus {
            enabled: true,
            state: TorState::Connected,
            apps: vec![TorAppInfo::default(); 2],
            message: Some("x".into()),
            ..Default::default()
        });
        let t = status_text(&s);
        assert!(
            t.contains("Apps choisies : 2.") && t.contains("tor status"),
            "{t}"
        );
        assert!(!t.contains(HIDDEN));
    }

    #[test]
    fn admin() {
        let admin = |a: &[&str]| crate::commands::needs_admin(&parse(a).unwrap().command);
        assert!(admin(&["tor", "off"]) && admin(&["tor", "remove", "/Applications/A.app"]));
        assert!(!admin(&["tor"]) && !admin(&["tor", "status"]) && !admin(&["tor", "on"]));
        assert!(!admin(&["tor", "add", "/Applications/A.app"]));
        assert!(parse(&["tor", "add"]).is_err());
    }

    #[test]
    fn unreachable_daemon_names_the_way_out() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("none.sock");
        let cli = parse(&["--socket", socket.to_str().unwrap(), "tor"]).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Output {
            out: &mut out,
            err: &mut err,
            progress: false,
            is_root: false,
        };
        let code = crate::commands::run(&cli, &mut io);
        assert_eq!(code, crate::commands::EXIT_ERROR);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("bin/parabellum\" tor off"));
    }
}
