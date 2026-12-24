//! `parabellum travel [status|on|off]` (Mode Voyage) and `parabellum high-risk [status|on|off]` (Mode Haut
//! risque, its stricter level: docs/HIGH-RISK.md).

use crate::cli::{Cli, DnsArg};
use crate::client::Client;
use crate::commands::{CliError, Output, EXIT_OK};
use crate::format::ts;
use pb_core::ipc::Request;
use pb_core::model::TravelStatus;

/// Human-readable travel status (French).
pub fn status_text(s: &TravelStatus) -> String {
    let mut o = String::new();
    if s.active {
        o.push_str(&format!(
            "Mode {} : ACTIF{}{}\n",
            if s.high_risk { "Haut risque" } else { "Voyage" },
            s.since
                .map(|t| format!(" depuis {}", ts(t)))
                .unwrap_or_default(),
            if s.automatic { " (automatique)" } else { "" }
        ));
        if let Some(n) = &s.network {
            o.push_str(&format!("Réseau        : {n}\n"));
        }
        for c in &s.changes {
            o.push_str(&format!("  - {}\n", c.label));
        }
    } else {
        o.push_str("Mode Voyage : inactif\n");
        if s.untrusted_network {
            o.push_str("Réseau actuel non approuvé : parabellum travel on\n");
        }
    }
    for w in &s.warnings {
        o.push_str(&format!("Attention : {w}\n"));
    }
    if let Some(m) = &s.message {
        o.push_str(&format!("{m}\n"));
    }
    o
}

/// What only the user can do: no app can switch these on, nor check them reliably.
const MANUAL_STEPS: &str = "
À faire vous-même (une app ne peut pas le faire à votre place) :
  1. Mode Isolement d'Apple : Réglages Système > Confidentialité et sécurité > Mode Isolement > Activer.
     Il redémarre le Mac. À activer aussi sur votre iPhone et votre iPad.
  2. Accessoires (Mac portables avec puce Apple) : Réglages Système > Confidentialité et sécurité >
     Accessoires > « Toujours demander ».
";

/// `high-risk` output: says plainly when only travel mode is on.
pub fn high_risk_text(s: &TravelStatus) -> String {
    if s.high_risk {
        return format!("{}{MANUAL_STEPS}", status_text(s));
    }
    let mut o = String::from("Mode Haut risque : inactif (sudo parabellum high-risk on)\n");
    if s.active {
        o.push_str(&status_text(s));
    } else if let Some(m) = &s.message {
        o.push_str(&format!("{m}\n"));
    }
    o
}

pub fn run(cli: &Cli, io: &mut Output<'_>, c: &mut Client, state: DnsArg) -> Result<i32, CliError> {
    call(
        cli,
        io,
        c,
        request(state, Request::TravelEnable),
        status_text,
    )
}

pub fn run_high_risk(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    state: DnsArg,
) -> Result<i32, CliError> {
    call(
        cli,
        io,
        c,
        request(state, Request::HighRiskEnable),
        high_risk_text,
    )
}

/// Both levels share their status and the way off.
fn request(state: DnsArg, on: Request) -> Request {
    match state {
        DnsArg::Status => Request::TravelStatus,
        DnsArg::On => on,
        DnsArg::Off => Request::TravelDisable,
    }
}

fn call(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    req: Request,
    text: fn(&TravelStatus) -> String,
) -> Result<i32, CliError> {
    let s: TravelStatus = c.call(req)?;
    if cli.json {
        let j = serde_json::to_string_pretty(&s).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{j}")?;
    } else {
        write!(io.out, "{}", text(&s))?;
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::model::TravelItem;

    #[test]
    fn text_and_admin() {
        let s = TravelStatus {
            active: true,
            network: Some("Gare-WiFi".into()),
            changes: vec![TravelItem {
                id: "dns".into(),
                label: "Blocage DNS".into(),
            }],
            warnings: vec!["VPN non configuré".into()],
            ..Default::default()
        };
        let t = status_text(&s);
        assert!(t.starts_with("Mode Voyage : ACTIF"));
        assert!(t.contains("  - Blocage DNS") && t.contains("Attention : VPN non configuré"));
        let off = TravelStatus {
            untrusted_network: true,
            ..Default::default()
        };
        assert!(status_text(&off).contains("parabellum travel on"));
        let parse = |a: &[&str]| {
            Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied())).unwrap()
        };
        assert!(crate::commands::needs_admin(
            &parse(&["travel", "off"]).command
        ));
        assert!(!crate::commands::needs_admin(
            &parse(&["travel", "on"]).command
        ));
        assert!(!crate::commands::needs_admin(&parse(&["travel"]).command));
    }

    #[test]
    fn high_risk_command() {
        let parse = |a: &[&str]| {
            Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied())).unwrap()
        };
        for (args, state, admin) in [
            (&["high-risk"][..], DnsArg::Status, false),
            (&["high-risk", "status"], DnsArg::Status, false),
            // Refused by the daemon to a CLI that is not root, like `identity on`.
            (&["high-risk", "on"], DnsArg::On, false),
            (&["high-risk", "off"], DnsArg::Off, true),
        ] {
            let cmd = parse(args).command;
            assert!(matches!(&cmd, crate::cli::Command::HighRisk { state: s } if *s == state));
            assert_eq!(crate::commands::needs_admin(&cmd), admin, "{args:?}");
        }
        assert_eq!(
            request(DnsArg::On, Request::HighRiskEnable),
            Request::HighRiskEnable
        );
        assert!(Request::HighRiskEnable.cli_needs_admin());
        assert_eq!(
            request(DnsArg::Off, Request::HighRiskEnable),
            Request::TravelDisable
        );

        let on = TravelStatus {
            active: true,
            high_risk: true,
            ..Default::default()
        };
        assert!(status_text(&on).starts_with("Mode Haut risque : ACTIF"));
        let t = high_risk_text(&on);
        assert!(t.starts_with("Mode Haut risque : ACTIF"));
        assert!(t.contains("Mode Isolement > Activer") && t.contains("« Toujours demander »"));
        // Travel mode alone is not presented as high-risk mode.
        let travel = TravelStatus {
            high_risk: false,
            ..on
        };
        let t = high_risk_text(&travel);
        assert!(t.starts_with("Mode Haut risque : inactif"));
        assert!(t.contains("Mode Voyage : ACTIF") && !t.contains("Isolement"));
        let off = high_risk_text(&TravelStatus {
            message: Some("Modifiés entre-temps".into()),
            ..Default::default()
        });
        assert!(off.contains("inactif") && off.contains("Modifiés entre-temps"));
    }
}
