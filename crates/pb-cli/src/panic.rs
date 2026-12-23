//! `parabellum panic [status|restore]` (bouton panique). Cutting the network is left to the app: any program
//! can start the CLI.

use crate::cli::{Cli, PanicCmd};
use crate::client::{Client, ClientError};
use crate::commands::{CliError, Output, EXIT_OK};
use crate::format::ts;
use pb_core::ipc::Request;
use pb_core::model::PanicStatus;

/// Shown when the daemon does not answer.
const REBOOT_HINT: &str =
    "Si le bouton panique a coupé le réseau, redémarrer le Mac le rend toujours.";

/// Human-readable status (French).
pub fn status_text(s: &PanicStatus) -> String {
    if !s.network_cut {
        return "Bouton panique : réseau non coupé\n".into();
    }
    format!(
        "Bouton panique : réseau COUPÉ{}\n\
         Pour le rétablir, au choix :\n\
         \x20 - dans l'app Parabellum, « Rétablir le réseau »\n\
         \x20 - sudo \"/Library/Application Support/Parabellum/bin/parabellum\" panic restore\n\
         \x20 - redémarrer le Mac\n",
        s.since
            .map(|t| format!(" depuis {}", ts(t)))
            .unwrap_or_default()
    )
}

/// Takes the connection attempt itself: failing to connect must come with the way out.
pub fn run(
    cli: &Cli,
    io: &mut Output<'_>,
    client: Result<Client, CliError>,
    action: PanicCmd,
) -> Result<i32, CliError> {
    let req = match action {
        PanicCmd::Status => Request::PanicStatus,
        PanicCmd::Restore => Request::PanicRestoreNetwork,
    };
    let s: PanicStatus = client
        .and_then(|mut c| Ok(c.call(req)?))
        .map_err(|e| match e {
            // The daemon answered: its own message is enough.
            CliError::Client(ClientError::Daemon(_)) => e,
            e => CliError::Usage(format!("{e}\n{REBOOT_HINT}")),
        })?;
    if cli.json {
        let j = serde_json::to_string_pretty(&s).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{j}")?;
    } else {
        write!(io.out, "{}", status_text(&s))?;
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(a: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied()))
    }

    #[test]
    fn text_and_admin() {
        let t = status_text(&PanicStatus {
            network_cut: true,
            since: Some(1_700_000_000),
        });
        assert!(t.starts_with("Bouton panique : réseau COUPÉ depuis "));
        assert!(t.contains(
            "  - sudo \"/Library/Application Support/Parabellum/bin/parabellum\" panic restore\n"
        ));
        assert!(t.contains("l'app") && t.contains("redémarrer le Mac"));
        assert_eq!(
            status_text(&PanicStatus::default()),
            "Bouton panique : réseau non coupé\n"
        );
        let admin = |a: &[&str]| crate::commands::needs_admin(&parse(a).unwrap().command);
        assert!(admin(&["panic", "restore"]));
        assert!(!admin(&["panic", "status"]) && !admin(&["panic"]));
        // Never from the command line.
        assert!(parse(&["panic", "cut"]).is_err());
    }

    #[test]
    fn unreachable_daemon_names_the_way_out() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("none.sock");
        let cli = parse(&["--socket", socket.to_str().unwrap(), "panic"]).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Output {
            out: &mut out,
            err: &mut err,
            progress: false,
            is_root: false,
        };
        assert_eq!(
            crate::commands::run(&cli, &mut io),
            crate::commands::EXIT_ERROR
        );
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("impossible de joindre") && err.contains("redémarrer le Mac"));
    }
}
