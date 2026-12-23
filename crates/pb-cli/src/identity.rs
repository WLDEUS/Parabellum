//! `parabellum identity [status|on|off]` (traces of the Mac, docs/IDENTITY.md).

use crate::cli::{Cli, IdentityCmd};
use crate::client::Client;
use crate::commands::{CliError, Output, EXIT_ERROR, EXIT_OK};
use crate::format::ts;
use pb_core::ipc::Request;
use pb_core::model::{IdentityStatus, WifiAddressState};

const LIMITS: &str = "\nNe peut pas être masqué :
  - numéro de série, identifiant matériel et modèle de puce : lisibles par les apps installées et par Apple ;
  - adresse matérielle Ethernet : visible sur le réseau dès qu'un câble est branché ;
  - empreinte du navigateur : elle peut seulement être réduite.
Non vérifié : un identifiant client DHCP saisi à la main dans les réglages réseau.\n";

const SIDE_EFFECTS: &str = "\nÀ savoir :
  - le nouveau nom apparaît aussi dans le Finder des autres Mac, AirDrop, le Bluetooth et la liste d'appareils
    du compte Apple ; l'ancien nom en « .local » ne répond plus ;
  - une box ou un routeur peut garder l'ancien nom en mémoire.\n";

const BONJOUR_EFFECTS: &str = "  - Bonjour coupé : les autres appareils ne trouvent plus ce Mac pour AirDrop, AirPlay et le partage de
    fichiers, d'écran ou d'imprimante. Imprimer et se connecter ailleurs marche toujours.\n";

/// Full path: a bare `sudo parabellum` could run a planted one (audit IPC-6).
fn sudo_cli() -> String {
    format!("sudo \"{}/bin/parabellum\"", pb_core::paths::DEFAULT_ROOT)
}

/// Names come from the system: no terminal control sequence from one of them.
fn name(v: &Option<String>, none: &str) -> String {
    match v {
        Some(v) => v.chars().filter(|c| !c.is_control()).collect(),
        None => none.into(),
    }
}

/// Human-readable status (French).
pub fn status_text(s: &IdentityStatus) -> String {
    let mut o = String::from("Traces du Mac sur le réseau local\n");
    let mut line = |k: &str, v: &str| o.push_str(&format!("{k:<21} : {v}\n"));
    line("Nom de l'ordinateur", &name(&s.computer_name, "illisible"));
    line(
        "Nom local (Bonjour)",
        &name(&s.local_host_name, "illisible"),
    );
    line(
        "Nom d'hôte",
        &name(&s.host_name, "non défini, ou illisible"),
    );
    line("Noms neutres", if s.names_neutral { "oui" } else { "non" });
    line(
        "Annonces Bonjour",
        match (s.bonjour_quiet, s.restart_needed) {
            (None, _) => "état illisible",
            (Some(true), false) => "coupées",
            (Some(true), true) => {
                "réglées sur « coupées », sans effet garanti avant un redémarrage du Mac"
            }
            (Some(false), false) => "actives",
            (Some(false), true) => "réglées sur « actives », au plus tard au prochain redémarrage ; considérez qu'elles le sont déjà",
        },
    );
    line(
        "Adresse Wi-Fi",
        match s.wifi {
            WifiAddressState::Unknown => "inconnue (illisible)",
            WifiAddressState::NotConnected => "Wi-Fi non connecté",
            WifiAddressState::Private => "privée sur ce réseau (macOS)",
            WifiAddressState::Hardware => {
                "adresse MATÉRIELLE visible (Réglages Système › Wi-Fi › Détails › Adresse Wi-Fi privée)"
            }
        },
    );
    match &s.wired {
        None => line(
            "Ports filaires",
            "impossible à lire, considérez que l'adresse d'usine est visible",
        ),
        Some(w) if w.is_empty() => line("Ports filaires", "aucun câble actif détecté"),
        Some(_) => {}
    }
    for p in s.wired.iter().flatten() {
        line(
            "Câble branché",
            &format!(
                "{} : adresse matérielle visible",
                name(&Some(p.clone()), "")
            ),
        );
    }
    if s.active {
        let since = s
            .since
            .map(|t| format!(" depuis le {}", ts(t)))
            .unwrap_or_default();
        o.push_str(&format!(
            "Valeurs d'avant enregistrées{since} ; pour les rétablir : {} identity off\n",
            sudo_cli()
        ));
    }
    if !s.names_neutral {
        o.push_str(&format!(
            "Pour donner un nom neutre au Mac : {} identity on\n",
            sudo_cli()
        ));
    }
    for w in &s.warnings {
        o.push_str(&format!("Attention : {w}\n"));
    }
    if let Some(m) = &s.message {
        o.push_str(&format!("{m}\n"));
    }
    o
}

fn text(s: &IdentityStatus, action: Option<&IdentityCmd>) -> String {
    let mut o = status_text(s);
    if let Some(IdentityCmd::On { quiet_bonjour }) = action {
        o.push_str(SIDE_EFFECTS);
        if *quiet_bonjour {
            o.push_str(BONJOUR_EFFECTS);
            if s.restart_needed {
                o.push_str("\nRedémarrez le Mac pour couper les annonces Bonjour.\n");
            }
        }
    }
    o.push_str(LIMITS);
    o
}

pub fn run(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    action: Option<&IdentityCmd>,
) -> Result<i32, CliError> {
    let req = match action {
        None | Some(IdentityCmd::Status) => Request::IdentityStatus,
        Some(IdentityCmd::On { quiet_bonjour }) => Request::IdentityMask {
            quiet_bonjour: *quiet_bonjour,
        },
        Some(IdentityCmd::Off) => Request::IdentityRestore,
    };
    let s: IdentityStatus = c.call(req)?;
    if cli.json {
        let j = serde_json::to_string_pretty(&s).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{j}")?;
    } else {
        write!(io.out, "{}", text(&s, action))?;
    }
    Ok(exit_code(&s, action))
}

/// A change that did not fully succeed is an error (uninstall.sh relies on it). Warnings alone are not: they
/// may describe something else, such as a network port.
fn exit_code(s: &IdentityStatus, action: Option<&IdentityCmd>) -> i32 {
    let failed = match action {
        Some(IdentityCmd::On { quiet_bonjour }) => {
            !s.names_neutral || (*quiet_bonjour && s.bonjour_quiet != Some(true))
        }
        Some(IdentityCmd::Off) => s.active || s.record_lost,
        _ => false,
    };
    if failed {
        EXIT_ERROR
    } else {
        EXIT_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse(a: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied()))
    }

    #[test]
    fn arguments_and_admin() {
        let admin = |a: &[&str]| crate::commands::needs_admin(&parse(a).unwrap().command);
        assert!(admin(&["identity", "off"]));
        assert!(!admin(&["identity"]) && !admin(&["identity", "status"]));
        assert!(matches!(
            parse(&["identity", "on", "--quiet-bonjour"])
                .unwrap()
                .command,
            crate::cli::Command::Identity {
                action: Some(IdentityCmd::On {
                    quiet_bonjour: true
                })
            }
        ));
        for a in [
            &["identity", "off", "--quiet-bonjour"][..],
            &["identity", "status", "--quiet-bonjour"],
            &["identity", "--quiet-bonjour"],
        ] {
            assert_eq!(parse(a).err().unwrap().kind(), ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn texts() {
        let on = IdentityCmd::On {
            quiet_bonjour: true,
        };
        let s = IdentityStatus {
            active: true,
            computer_name: Some("Mac\u{1b}[31m".into()),
            names_neutral: true,
            bonjour_quiet: Some(true),
            restart_needed: true,
            wifi: WifiAddressState::Hardware,
            wired: Some(vec!["USB 10/100/1000 LAN".into()]),
            warnings: vec!["w".into()],
            ..Default::default()
        };
        let t = text(&s, Some(&on));
        assert!(t.contains("sans effet garanti") && t.contains("Redémarrez le Mac"));
        assert!(t.contains("MATÉRIELLE") && t.contains("USB 10/100/1000 LAN"));
        assert!(t.contains("AirDrop") && t.contains("Attention : w"));
        assert!(!t.contains('\u{1b}'));
        // Nothing read: nothing reassuring. The limits are always shown.
        let t = text(&IdentityStatus::default(), None);
        assert!(t.contains("illisible") && t.contains("inconnue") && !t.contains("privée"));
        assert!(t.contains("Ne peut pas être masqué") && t.contains("numéro de série"));
        assert!(t.contains("considérez que l'adresse d'usine est visible"));
        assert!(t.contains("client DHCP") && !t.contains("À savoir"));
        // Never a bare `sudo parabellum`.
        assert!(t.contains(
            "sudo \"/Library/Application Support/Parabellum/bin/parabellum\" identity on"
        ));
        let t = text(
            &IdentityStatus {
                active: true,
                names_neutral: true,
                wired: Some(vec![]),
                ..Default::default()
            },
            None,
        );
        assert!(t.contains("bin/parabellum\" identity off") && t.contains("aucun câble"));
    }

    #[test]
    fn incomplete_restore_is_an_error() {
        let off = Some(&IdentityCmd::Off);
        let mut s = IdentityStatus::default();
        assert_eq!(exit_code(&s, off), EXIT_OK);
        s.active = true;
        assert_eq!(exit_code(&s, off), EXIT_ERROR);
        assert_eq!(exit_code(&s, None), EXIT_OK);
        s.active = false;
        s.record_lost = true;
        assert_eq!(exit_code(&s, off), EXIT_ERROR);
        s.record_lost = false;
        s.warnings.push("port".into());
        assert_eq!(exit_code(&s, off), EXIT_OK);
        let on = |quiet_bonjour| IdentityCmd::On { quiet_bonjour };
        assert_eq!(exit_code(&s, Some(&on(false))), EXIT_ERROR);
        s.names_neutral = true;
        assert_eq!(exit_code(&s, Some(&on(false))), EXIT_OK);
        assert_eq!(exit_code(&s, Some(&on(true))), EXIT_ERROR);
        s.bonjour_quiet = Some(true);
        assert_eq!(exit_code(&s, Some(&on(true))), EXIT_OK);
    }
}
