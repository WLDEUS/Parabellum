//! `vpn`, `guard` and `privacy` commands (execution + French output).

use crate::cli::*;
use crate::client::{Client, ClientError};
use crate::commands::{CliError, Output, EXIT_OK, EXIT_THREATS, SUDO_CLI};
use crate::format::{table, ts};
use pb_core::config::{Config, VpnBackend, VpnMode};
use pb_core::ipc::Request;
use pb_core::model::*;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};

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

fn yes_no(b: bool) -> &'static str {
    if b {
        "oui"
    } else {
        "non"
    }
}

// ---------------------------------------------------------------------------------------------
// Admin classification (mirrors pb-core's `Request::requires_admin`)
// ---------------------------------------------------------------------------------------------

/// Representative request of a protection command, for the sudo check.
pub fn admin_probe(cmd: &Command) -> Option<Request> {
    let s = String::new;
    Some(match cmd {
        Command::Vpn { action: Some(a) } => match a {
            VpnCmd::Disconnect => Request::VpnDisconnect,
            VpnCmd::Import { .. } => Request::VpnImportProfile { profile: s() },
            VpnCmd::Remove => Request::VpnRemoveProfile,
            VpnCmd::Key {
                action: Some(VpnKeyCmd::Create { .. }),
            } => Request::VpnKeyCreate {
                label: s(),
                addresses: Vec::new(),
                expires_days: None,
                kind: VpnKeyKind::Exit,
                once: false,
            },
            VpnCmd::Key {
                action: Some(VpnKeyCmd::Revoke { .. }),
            } => Request::VpnKeyRevoke { key_id: s() },
            VpnCmd::Key {
                action: Some(VpnKeyCmd::Use { .. } | VpnKeyCmd::Off),
            } => Request::VpnKeyUse { key_id: None },
            VpnCmd::Trust { .. } => Request::SetNetworkTrust {
                network_id: s(),
                trusted: true,
            },
            VpnCmd::Mode { .. } | VpnCmd::Backend { .. } | VpnCmd::KillSwitch { .. } => {
                Request::SetConfig {
                    config: Config::default(),
                    base: None,
                }
            }
            _ => return None,
        },
        Command::Guard {
            action: Some(GuardCmd::Restore { .. }),
        } => Request::RestoreFromSnapshot {
            snapshot: s(),
            path: s(),
        },
        Command::Privacy { action } => match action {
            PrivacyCmd::Profile {
                action: Some(ProfileCmd::Show { reveal: true }),
            } => Request::PrivacyGetProfile { reveal: true },
            PrivacyCmd::Profile {
                action: Some(ProfileCmd::Set { .. }),
            } => Request::PrivacySetProfile {
                profile: IdentityProfile::default(),
            },
            PrivacyCmd::Start { .. } => Request::PrivacyStartRemoval { broker_ids: None },
            PrivacyCmd::Drafts { .. } => Request::PrivacyDraft { request_id: s() },
            PrivacyCmd::Complaint { .. } => Request::PrivacyComplaint { request_id: s() },
            _ => return None,
        },
        // ----- Travel mode -----
        Command::Travel { state: DnsArg::Off } | Command::HighRisk { state: DnsArg::Off } => {
            Request::TravelDisable
        }
        // ----- Panic button -----
        Command::Panic {
            action: PanicCmd::Restore,
        } => Request::PanicRestoreNetwork,
        // ----- Tor mode -----
        Command::Tor {
            action: Some(TorCmd::Off),
        } => Request::TorDisable,
        Command::Tor {
            action: Some(TorCmd::Remove { .. }),
        } => Request::TorRemoveApp { path: s() },
        // ----- Mac identity traces -----
        Command::Identity {
            action: Some(IdentityCmd::Off),
        } => Request::IdentityRestore,
        _ => return None,
    })
}

/// Commands that run locally, without the daemon.
pub fn is_local(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Privacy {
            action: PrivacyCmd::Clean { .. } | PrivacyCmd::PasswordCheck { .. }
        }
    )
}

// ---------------------------------------------------------------------------------------------
// VPN
// ---------------------------------------------------------------------------------------------

fn vpn_state(s: VpnState) -> &'static str {
    match s {
        VpnState::Disconnected => "déconnecté",
        VpnState::Connecting => "connexion…",
        VpnState::Connected => "connecté",
        VpnState::Disconnecting => "déconnexion…",
        VpnState::Error => "erreur",
    }
}

fn kill_switch(s: KillSwitchState) -> &'static str {
    match s {
        KillSwitchState::Off => "inactif",
        KillSwitchState::Armed => "armé (trafic limité au tunnel)",
        KillSwitchState::Blocking => "BLOQUE le trafic (tunnel coupé)",
        KillSwitchState::Error => "erreur",
    }
}

fn mode(m: VpnMode) -> &'static str {
    match m {
        VpnMode::Off => "manuel",
        VpnMode::Always => "toujours",
        VpnMode::UntrustedNetworks => "réseaux non approuvés",
    }
}

pub fn vpn_status(s: &VpnStatus) -> String {
    let mut o = String::new();
    let line = |o: &mut String, k: &str, v: String| o.push_str(&format!("{k:<16}{v}\n"));
    line(&mut o, "VPN", vpn_state(s.state).to_string());
    line(
        &mut o,
        "Mode",
        format!(
            "{}{}",
            mode(s.mode),
            match s.manual_override {
                Some(true) => " (connecté à la main)",
                Some(false) => " (déconnecté à la main)",
                None => "",
            }
        ),
    );
    line(
        &mut o,
        "Moteur",
        match s.backend {
            VpnBackend::SingBox => format!(
                "sing-box{}",
                if s.engine_installed {
                    ""
                } else {
                    " (non installé)"
                }
            ),
            VpnBackend::External => format!(
                "VPN de macOS « {} »",
                s.external_service.as_deref().unwrap_or("?")
            ),
        },
    );
    if let Some(p) = &s.profile {
        line(
            &mut o,
            "Profil",
            format!(
                "{} — {} {}:{}{}",
                p.name,
                p.protocol,
                p.server,
                p.port,
                p.transport
                    .as_deref()
                    .map(|t| format!(" ({t})"))
                    .unwrap_or_default()
            ),
        );
        for w in &p.warnings {
            line(&mut o, "Attention", w.clone());
        }
    }
    if let Some(t) = s.connected_since {
        line(
            &mut o,
            "Connecté depuis",
            format!(
                "{}{}",
                ts(t),
                s.interface
                    .as_deref()
                    .map(|i| format!(" ({i})"))
                    .unwrap_or_default()
            ),
        );
    }
    line(
        &mut o,
        "Kill switch",
        kill_switch(s.kill_switch).to_string(),
    );
    if let Some(n) = &s.network {
        line(
            &mut o,
            "Réseau",
            format!(
                "{} [{}] — {}",
                n.name,
                n.id,
                if n.trusted {
                    "approuvé"
                } else {
                    "non approuvé"
                }
            ),
        );
    }
    if let Some(l) = &s.last_leak_test {
        line(
            &mut o,
            "Test de fuite",
            format!("{} ({})", if l.ok { "OK" } else { "FUITE" }, ts(l.ts)),
        );
    }
    if let Some(m) = &s.message {
        line(&mut o, "Message", m.clone());
    }
    o
}

pub fn leak(l: &LeakTestResult) -> String {
    let mut o = format!(
        "Test de fuite du {} : {}\n",
        ts(l.ts),
        if l.ok {
            "aucune fuite"
        } else {
            "FUITE DÉTECTÉE"
        }
    );
    let rows: Vec<Vec<String>> = l
        .checks
        .iter()
        .map(|c| {
            vec![
                c.id.clone(),
                if c.ok { "ok".into() } else { "ÉCHEC".into() },
                c.detail.clone(),
            ]
        })
        .collect();
    o.push_str(&table(&["VÉRIF.", "RÉSULTAT", "DÉTAIL"], &rows));
    if let Some(ip) = &l.public_ipv4 {
        o.push_str(&format!("IPv4 publique : {ip}\n"));
    }
    if let Some(ip) = &l.public_ipv6 {
        o.push_str(&format!("IPv6 publique : {ip}\n"));
    }
    if !l.dns_servers.is_empty() {
        o.push_str(&format!("DNS : {}\n", l.dns_servers.join(", ")));
    }
    o
}

pub fn networks(l: &[NetworkInfo]) -> String {
    if l.is_empty() {
        return "Aucun réseau enregistré.\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|n| {
            vec![
                format!("{}{}", if n.current { "* " } else { "  " }, n.id),
                n.name.clone(),
                n.security.clone().unwrap_or_default(),
                if n.trusted {
                    "approuvé".into()
                } else {
                    "—".into()
                },
                ts(n.last_seen),
            ]
        })
        .collect();
    table(&["RÉSEAU", "NOM", "SÉCURITÉ", "CONFIANCE", "VU"], &rows)
}

pub fn services(l: &[ExternalVpnService]) -> String {
    if l.is_empty() {
        return "Aucun VPN configuré dans macOS.\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.provider.clone().unwrap_or_default(),
                vpn_state(s.state).into(),
            ]
        })
        .collect();
    table(&["NOM", "FOURNISSEUR", "ÉTAT"], &rows)
}

fn read_profile_source(src: &str) -> Result<String, CliError> {
    if src == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin().take(64 * 1024), &mut s)?;
        return Ok(s);
    }
    if src.contains("://") {
        return Ok(src.to_string());
    }
    let p = Path::new(src);
    let md = std::fs::metadata(p)?;
    if md.len() > 64 * 1024 {
        return Err(CliError::Usage("fichier de profil trop gros".into()));
    }
    Ok(std::fs::read_to_string(p)?)
}

use std::io::Read as _;

fn update_config(c: &mut Client, f: impl FnOnce(&mut Config)) -> Result<Config, CliError> {
    let base: Config = c.call(Request::GetConfig)?;
    let mut cfg = base.clone();
    f(&mut cfg);
    // `base`: only the fields changed here are applied (no stale snapshot over concurrent changes).
    Ok(c.call(Request::SetConfig {
        config: cfg,
        base: Some(base),
    })?)
}

pub fn vpn(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    action: &Option<VpnCmd>,
) -> Result<i32, CliError> {
    match action.as_ref().unwrap_or(&VpnCmd::Status) {
        VpnCmd::Status => {
            let s: VpnStatus = c.call(Request::VpnStatus)?;
            emit(cli, io, &s, vpn_status)?;
        }
        VpnCmd::Connect => {
            let s: VpnStatus = c.call(Request::VpnConnect)?;
            emit(cli, io, &s, vpn_status)?;
        }
        VpnCmd::Disconnect => {
            let s: VpnStatus = c.call(Request::VpnDisconnect)?;
            emit(cli, io, &s, vpn_status)?;
        }
        VpnCmd::Import { source } => {
            let profile = read_profile_source(source)?;
            let p: VpnProfileInfo = c.call(Request::VpnImportProfile { profile })?;
            emit(cli, io, &p, |p| {
                format!(
                    "Profil importé : {} ({} {}:{}). Le secret reste dans le daemon (lecture root uniquement).\n",
                    p.name, p.protocol, p.server, p.port
                )
            })?;
        }
        VpnCmd::Remove => {
            c.call_raw(Request::VpnRemoveProfile)?;
            if !cli.json {
                writeln!(io.out, "Profil VPN supprimé.")?;
            }
        }
        VpnCmd::LeakTest => {
            let l: LeakTestResult = c.call(Request::VpnLeakTest)?;
            emit(cli, io, &l, leak)?;
            if !l.ok {
                return Ok(EXIT_THREATS);
            }
        }
        VpnCmd::Services => {
            let l: Vec<ExternalVpnService> = c.call(Request::VpnListServices)?;
            emit(cli, io, &l, |l| services(l))?;
        }
        VpnCmd::Networks => {
            let l: Vec<NetworkInfo> = c.call(Request::ListNetworks)?;
            emit(cli, io, &l, |l| networks(l))?;
        }
        VpnCmd::Trust { id } | VpnCmd::Untrust { id } => {
            let trusted = matches!(action, Some(VpnCmd::Trust { .. }));
            let n: NetworkInfo = c.call(Request::SetNetworkTrust {
                network_id: id.clone(),
                trusted,
            })?;
            emit(cli, io, &n, |n| {
                format!(
                    "Réseau {} ({}) : {}\n",
                    n.name,
                    n.id,
                    if n.trusted {
                        "approuvé"
                    } else {
                        "non approuvé"
                    }
                )
            })?;
        }
        VpnCmd::Mode { mode: m } => {
            let m = match m {
                VpnModeArg::Off => VpnMode::Off,
                VpnModeArg::Always => VpnMode::Always,
                VpnModeArg::Untrusted => VpnMode::UntrustedNetworks,
            };
            let cfg = update_config(c, |cfg| cfg.vpn.mode = m)?;
            emit(cli, io, &cfg.vpn, |v| {
                format!("Mode VPN : {}\n", mode(v.mode))
            })?;
        }
        VpnCmd::Backend {
            backend,
            service,
            servers,
        } => {
            let cfg = update_config(c, |cfg| {
                cfg.vpn.backend = match backend {
                    VpnBackendArg::SingBox => VpnBackend::SingBox,
                    VpnBackendArg::External => VpnBackend::External,
                };
                if let Some(s) = service {
                    cfg.vpn.external_service = Some(s.clone());
                }
                if !servers.is_empty() {
                    cfg.vpn.external_server_addresses = servers.clone();
                }
            })?;
            emit(cli, io, &cfg.vpn, |v| {
                format!(
                    "Moteur VPN : {}\n",
                    match v.backend {
                        VpnBackend::SingBox => "sing-box".to_string(),
                        VpnBackend::External => format!(
                            "VPN de macOS « {} »",
                            v.external_service.as_deref().unwrap_or("?")
                        ),
                    }
                )
            })?;
        }
        VpnCmd::KillSwitch { state } => {
            let on = *state == OnOff::On;
            let cfg = update_config(c, |cfg| cfg.vpn.kill_switch = on)?;
            emit(cli, io, &cfg.vpn, |v| {
                format!(
                    "Kill switch {}.\n",
                    if v.kill_switch {
                        "activé"
                    } else {
                        "désactivé"
                    }
                )
            })?;
        }
        VpnCmd::Key { action } => vpn_key(cli, io, c, action.as_ref())?,
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------------------------
// VPN keys
// ---------------------------------------------------------------------------------------------

/// The daemon generates the key with several `ssh-keygen` runs, each allowed 60 s.
const KEY_CREATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Only directory of the destination that a key is written to.
const KEY_DIR: &str = "Cle-VPN";

fn vpn_key(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    action: Option<&VpnKeyCmd>,
) -> Result<(), CliError> {
    match action.unwrap_or(&VpnKeyCmd::List) {
        VpnKeyCmd::List => {
            let s: VpnKeyStatus = c.call(Request::VpnKeyStatus)?;
            emit(cli, io, &s, |s| vpn_keys(s, pb_core::now_ts()))?;
        }
        VpnKeyCmd::Create {
            label,
            to,
            addresses,
            days,
            guest,
            once,
        } => {
            let kind = if *guest {
                VpnKeyKind::Guest
            } else {
                VpnKeyKind::Exit
            };
            let request = Request::VpnKeyCreate {
                label: label.clone(),
                addresses: addresses.clone(),
                expires_days: *days,
                kind,
                once: *once || *guest,
            };
            vpn_key_create(cli, io, c, to, request)?
        }
        VpnKeyCmd::Use { id } => {
            let s: VpnStatus = c.call(Request::VpnKeyUse {
                key_id: Some(id.clone()),
            })?;
            emit(cli, io, &s, vpn_status)?;
        }
        VpnKeyCmd::Off => {
            let s: VpnStatus = c.call(Request::VpnKeyUse { key_id: None })?;
            emit(cli, io, &s, vpn_status)?;
        }
        VpnKeyCmd::Revoke { id } => {
            c.call_raw(Request::VpnKeyRevoke { key_id: id.clone() })?;
            if !cli.json {
                writeln!(io.out, "Clé {id} révoquée.")?;
            }
        }
    }
    Ok(())
}

pub fn vpn_keys(s: &VpnKeyStatus, now: i64) -> String {
    let mut o = String::new();
    if s.keys.is_empty() {
        o.push_str("Aucune clé VPN.\n");
    } else {
        let rows: Vec<Vec<String>> = s
            .keys
            .iter()
            .map(|k| {
                let guest = k.kind == VpnKeyKind::Guest;
                vec![
                    k.id.clone(),
                    k.label.clone(),
                    match (guest, k.once) {
                        (true, _) => "invité",
                        (false, true) => "sortie, usage unique",
                        (false, false) => "sortie",
                    }
                    .into(),
                    match (k.connected, &k.peer_ip) {
                        (true, Some(ip)) => format!("connectée ({ip})"),
                        (true, None) => "connectée".into(),
                        (false, _) if k.used_at.is_some() => "utilisée".into(),
                        (false, _) if k.once && k.expires_at > now => "en attente".into(),
                        (false, _) => "non connectée".into(),
                    },
                    if k.expires_at <= now {
                        "expirée".into()
                    } else {
                        ts(k.expires_at)
                    },
                    // A guest key opens no port here and is never an exit.
                    if guest {
                        "-".into()
                    } else {
                        format!("127.0.0.1:{}", k.socks_port)
                    },
                    match (guest, k.in_use) {
                        (true, _) => "-",
                        (false, true) => "oui",
                        (false, false) => "non",
                    }
                    .into(),
                ]
            })
            .collect();
        o.push_str(&table(
            &[
                "ID",
                "NOM",
                "SORTE",
                "ÉTAT",
                "EXPIRE",
                "MANDATAIRE",
                "SORTIE",
            ],
            &rows,
        ));
        if s.listening {
            o.push_str(&format!("Écoute sur le port TCP {}.\n", s.listen_port));
        } else {
            o.push_str("Écoute arrêtée.\n");
        }
    }
    if let Some(m) = &s.message {
        // May quote the SSH server's log: no control characters on a terminal.
        let m: String = m.chars().filter(|c| !c.is_control()).collect();
        o.push_str(&format!("{m}\n"));
    }
    o
}

/// The destination must be a directory with no `Cle-VPN` entry (checked before a key is created).
fn check_key_destination(to: &Path) -> Result<(), CliError> {
    let refuse = |why: &str| Err(CliError::Usage(format!("{} : {why}", to.display())));
    if !std::fs::metadata(to).is_ok_and(|m| m.is_dir()) {
        return refuse("ce n'est pas un dossier existant");
    }
    match std::fs::symlink_metadata(to.join(KEY_DIR)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => refuse(&e.to_string()),
        Ok(_) => refuse("Cle-VPN existe déjà ; retirez-le ou choisissez un autre support"),
    }
}

fn vpn_key_create(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    to: &Path,
    request: Request,
) -> Result<(), CliError> {
    let Request::VpnKeyCreate { kind, once, .. } = request else {
        return Err(CliError::Usage("commande inattendue".into()));
    };
    check_key_destination(to)?;
    // Asked before creating: once the key exists, the only request left is its revocation.
    let port = c.call::<VpnKeyStatus>(Request::VpnKeyStatus)?.listen_port;
    let usual = std::time::Duration::from_secs(cli.timeout.max(1));
    c.set_timeout(Some(usual.max(KEY_CREATE_TIMEOUT)))?;
    let created = c.call(request);
    let bundle: VpnKeyBundle = match created {
        Ok(b) => b,
        Err(e) => {
            // Without an answer from the daemon, the key may exist all the same.
            if !matches!(e, ClientError::Daemon(_)) {
                writeln!(
                    io.err,
                    "attention : une clé a peut-être été créée, sans que rien soit écrit sur le support. \
                     Listez les clés ({SUDO_CLI} vpn key) puis révoquez-la \
                     ({SUDO_CLI} vpn key revoke <id>)."
                )?;
            }
            return Err(e.into());
        }
    };
    // Not fatal: leaving here would keep a key nobody has.
    let _ = c.set_timeout(Some(usual));
    // The files belong to the user who ran sudo. The daemon read this connection's credentials when it
    // was opened, so a revocation is still accepted afterwards.
    // An older daemon ignores `kind` and `once` and creates a lasting exit key: not the one asked for.
    let written = if (bundle.key.kind, bundle.key.once) == (kind, once) {
        drop_root_to_sudo_user()
            .and_then(|()| write_key_files(to, &bundle.files))
            .map_err(|e| {
                std::io::Error::other(format!(
                    "écriture impossible ({e}), supprimez le dossier {KEY_DIR} s'il y est resté"
                ))
            })
    } else {
        Err(std::io::Error::other(
            "le service est trop ancien pour cette sorte de clé : mettez Parabellum à jour",
        ))
    };
    if let Err(e) = written {
        let id = &bundle.key.id;
        let revoked = match c.call_raw(Request::VpnKeyRevoke { key_id: id.clone() }) {
            Ok(_) => "la clé créée a été révoquée".to_string(),
            Err(r) => format!(
                "la clé créée n'a PAS pu être révoquée ({r}) : {SUDO_CLI} vpn key revoke {id}"
            ),
        };
        return Err(CliError::Usage(format!(
            "clé non créée sur {} : {e} ; {revoked}",
            to.display()
        )));
    }
    if cli.json {
        // Like the other commands, the daemon's data, minus the file contents already written.
        let files: Vec<&str> = bundle.files.iter().map(|f| f.path.as_str()).collect();
        let v = serde_json::json!({
            "key": bundle.key,
            "passphrase": bundle.passphrase,
            "addresses": bundle.addresses,
            "listen_port": port,
            "files": files,
        });
        let s = serde_json::to_string_pretty(&v).map_err(|e| CliError::Usage(e.to_string()))?;
        writeln!(io.out, "{s}")?;
    } else {
        let what = match (kind, once) {
            (VpnKeyKind::Guest, _) => {
                "Clé invité : l'ordinateur où on la branche navigue à travers ce Mac, sans accès au Mac ni \
                 au réseau local.\nSon trafic sort en votre nom : par le VPN s'il est connecté, sinon par \
                 votre connexion.\nUne seule connexion : la première la consomme."
            }
            (VpnKeyKind::Exit, true) => {
                "Clé de sortie : l'ordinateur où on la branche devient la sortie Internet de ce Mac.\n\
                 Une seule connexion : la première la consomme."
            }
            (VpnKeyKind::Exit, false) => {
                "Clé de sortie : l'ordinateur où on la branche devient la sortie Internet de ce Mac."
            }
        };
        writeln!(
            io.out,
            "Clé « {} » ({}) écrite dans {}, valable jusqu'au {}.\n\
             {what}\n\n\
             Code de la clé : {}\n\
             Notez-le maintenant : il n'est conservé nulle part et ne sera plus affiché.\n\
             Transmettez-le séparément de la clé.\n\n\
             Adresses inscrites sur la clé : {}\n\
             Si l'autre ordinateur est hors de votre réseau, la box doit rediriger le port TCP {port} vers ce Mac.\n\
             Éjectez le support avant de le retirer.",
            bundle.key.label,
            bundle.key.id,
            to.join(KEY_DIR).display(),
            ts(bundle.key.expires_at),
            bundle.passphrase,
            bundle.addresses.join(", "),
        )?;
    }
    Ok(())
}

/// Write the files of a new key below `to`, which an unprivileged program may be changing meanwhile:
/// every folder is created then opened without following links, everything is created relative to
/// those descriptors and nothing existing is reused. On failure, what was created is removed.
fn write_key_files(to: &Path, files: &[VpnKeyFile]) -> std::io::Result<()> {
    // Every path is checked before anything is created.
    let mut paths = Vec::with_capacity(files.len());
    for f in files {
        let parts: Vec<&str> = f.path.split('/').collect();
        let bad = parts.len() < 2
            || parts[0] != KEY_DIR
            || parts
                .iter()
                .any(|p| matches!(*p, "" | "." | "..") || p.contains(['\\', '\0']));
        if bad {
            return Err(std::io::Error::other(format!(
                "chemin refusé : {:?}",
                f.path
            )));
        }
        paths.push(parts);
    }
    let root = std::fs::File::open(to)?;
    let mut dirs = Vec::new();
    let mut created = Vec::new();
    let result = paths
        .iter()
        .zip(files)
        .try_for_each(|(parts, f)| write_key_file(&root, &mut dirs, &mut created, parts, f));
    if result.is_err() {
        // Best effort, newest first: files, then the folders that held them.
        for (parent, name, flags) in created.iter().rev() {
            let at = parent_fd(&root, &dirs, *parent);
            // SAFETY: `at` is an open directory and `name` a NUL-terminated string.
            unsafe { libc::unlinkat(at, name.as_ptr(), *flags) };
        }
    }
    result
}

/// Folders created so far: path below the destination and open descriptor.
type KeyDirs = Vec<(String, std::fs::File)>;
/// Entries created so far: parent (index in [`KeyDirs`], `None` = destination), name, `unlinkat` flags.
type Created = Vec<(Option<usize>, std::ffi::CString, libc::c_int)>;

fn parent_fd(root: &std::fs::File, dirs: &KeyDirs, i: Option<usize>) -> libc::c_int {
    use std::os::fd::AsRawFd;
    i.and_then(|i| dirs.get(i))
        .map_or(root.as_raw_fd(), |(_, d)| d.as_raw_fd())
}

/// `openat` without following a link in `name`.
fn open_at(
    at: libc::c_int,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::openat(at, name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn write_key_file(
    root: &std::fs::File,
    dirs: &mut KeyDirs,
    created: &mut Created,
    parts: &[&str],
    f: &VpnKeyFile,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let cstr = |s: &str| std::ffi::CString::new(s).map_err(std::io::Error::other);
    let mut parent = None;
    for depth in 1..parts.len() {
        let path = parts[..depth].join("/");
        if let Some(i) = dirs.iter().position(|(p, _)| *p == path) {
            parent = Some(i);
            continue;
        }
        let name = cstr(parts[depth - 1])?;
        let at = parent_fd(root, dirs, parent);
        // SAFETY: `at` is an open directory and `name` a NUL-terminated string.
        if unsafe { libc::mkdirat(at, name.as_ptr(), 0o755) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        created.push((parent, name.clone(), libc::AT_REMOVEDIR));
        let dir = open_at(at, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        dirs.push((path, dir));
        parent = Some(dirs.len() - 1);
    }
    let name = cstr(parts[parts.len() - 1])?;
    let mode: libc::mode_t = if f.executable { 0o755 } else { 0o600 };
    let mut file = open_at(
        parent_fd(root, dirs, parent),
        &name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        libc::c_uint::from(mode),
    )?;
    created.push((parent, name, 0));
    // Against a strict umask; FAT and exFAT may refuse, which leaves the mode of the mount.
    // SAFETY: an open descriptor.
    unsafe { libc::fchmod(file.as_raw_fd(), mode) };
    file.write_all(f.content.as_bytes())?;
    match file.sync_all() {
        Err(e)
            if !matches!(
                e.raw_os_error(),
                Some(libc::ENOTSUP | libc::ENOTTY | libc::EINVAL)
            ) =>
        {
            Err(e)
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------------------------

pub fn guard_status(g: &GuardStatus) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "Détection des voleurs de données : {}\n",
        yes_no(g.stealer_detection)
    ));
    o.push_str(&format!(
        "Détection des rançongiciels      : {}\n",
        yes_no(g.ransomware_detection)
    ));
    o.push_str(&format!(
        "Fichiers leurres                 : {}\n",
        g.canaries.len()
    ));
    o.push_str(&format!(
        "Instantanés APFS                 : {}{}\n",
        yes_no(g.snapshots_enabled),
        g.last_snapshot
            .map(|t| format!(" (dernier : {})", ts(t)))
            .unwrap_or_default()
    ));
    if let Some(e) = &g.snapshot_error {
        o.push_str(&format!("  erreur : {e}\n"));
    }
    o.push_str(&format!(
        "Détections (7 jours)             : {}\n",
        g.detections_7d
    ));
    if !g.suspended.is_empty() {
        o.push_str("Processus suspendus :\n");
        for s in &g.suspended {
            o.push_str(&format!(
                "  pid {} {} depuis {}{}\n",
                s.pid,
                s.path,
                ts(s.since),
                s.alert_id
                    .map(|a| format!(" (alerte {a})"))
                    .unwrap_or_default()
            ));
        }
    }
    o
}

pub fn snapshots(l: &[SnapshotInfo]) -> String {
    if l.is_empty() {
        return "Aucun instantané local.\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.created_at.map(ts).unwrap_or_default(),
                if s.ours {
                    "Parabellum".into()
                } else {
                    "système".into()
                },
            ]
        })
        .collect();
    table(&["INSTANTANÉ", "DATE", "CRÉÉ PAR"], &rows)
}

pub fn guard(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    action: &Option<GuardCmd>,
) -> Result<i32, CliError> {
    match action.as_ref().unwrap_or(&GuardCmd::Status) {
        GuardCmd::Status => {
            let g: GuardStatus = c.call(Request::GuardStatus)?;
            emit(cli, io, &g, guard_status)?;
        }
        GuardCmd::Snapshots => {
            let l: Vec<SnapshotInfo> = c.call(Request::ListSnapshots)?;
            emit(cli, io, &l, |l| snapshots(l))?;
        }
        GuardCmd::Snapshot => {
            let s: SnapshotInfo = c.call(Request::CreateSnapshot)?;
            emit(cli, io, &s, |s| format!("Instantané créé : {}\n", s.name))?;
        }
        GuardCmd::Restore { snapshot, path } => {
            let abs = if path.is_absolute() {
                path.clone()
            } else {
                std::env::current_dir()?.join(path)
            };
            let v = c.call_raw(Request::RestoreFromSnapshot {
                snapshot: snapshot.clone(),
                path: abs.to_string_lossy().into_owned(),
            })?;
            emit(cli, io, &v, |v| {
                format!(
                    "Restauré dans : {}\n",
                    v.get("restored_to").and_then(|p| p.as_str()).unwrap_or("?")
                )
            })?;
        }
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------------------------
// Privacy
// ---------------------------------------------------------------------------------------------

pub fn profile(p: &IdentityProfile) -> String {
    if p.full_name.is_empty() && p.emails.is_empty() {
        return "Aucune identité enregistrée (parabellum privacy profile set <fichier>).\n".into();
    }
    let mut o = String::new();
    o.push_str(&format!("Nom             {}\n", p.full_name));
    o.push_str(&format!("E-mails         {}\n", p.emails.join(", ")));
    if !p.phones.is_empty() {
        o.push_str(&format!("Téléphones      {}\n", p.phones.join(", ")));
    }
    if !p.postal_address.is_empty() {
        o.push_str(&format!(
            "Adresse         {}\n",
            p.postal_address.replace('\n', ", ")
        ));
    }
    if !p.previous_addresses.is_empty() {
        o.push_str(&format!("Anciennes adr.  {}\n", p.previous_addresses.len()));
    }
    if !p.birth_date.is_empty() {
        o.push_str(&format!("Naissance       {}\n", p.birth_date));
    }
    o.push_str(&format!("Pays            {}\n", p.country));
    o
}

fn agent_status(s: &MailAgentStatus) -> String {
    use pb_privacy::agent::vault::kind_label;
    let state = match s.state {
        MailAgentState::Disabled => "désactivé",
        MailAgentState::Waiting => "en attente d'un moment d'inactivité",
        MailAgentState::Running => "en cours",
        MailAgentState::Error => "erreur à la dernière passe",
    };
    let mut out = format!(
        "Agent courrier : {state}\nModèle : {} (Ollama {})\n",
        s.model,
        s.ollama_version
            .as_deref()
            .unwrap_or(if s.ollama_installed {
                "installé"
            } else {
                "pas encore installé"
            })
    );
    if let Some(t) = s.last_run_at {
        out.push_str(&format!(
            "Dernière passe : {} — {} message(s) lu(s), {} rattaché(s), {} demande(s) mise(s) à jour\n",
            ts(t),
            s.last_fetched,
            s.last_matched,
            s.last_updated
        ));
    }
    if let Some(e) = &s.last_error {
        out.push_str(&format!("Erreur : {e}\n"));
    }
    out.push_str(&format!("À toi de répondre : {}\n", s.needs_you));
    for e in s.events.iter().take(15) {
        out.push_str(&format!(
            "  {}  {} — {} : {}\n",
            ts(e.ts),
            e.broker_name,
            kind_label(e.kind),
            e.summary
        ));
    }
    out
}

/// Result of `privacy notes`.
#[derive(Debug, Serialize)]
pub struct NotesWritten {
    pub dir: PathBuf,
    pub files: usize,
}

/// Write the Obsidian notes as the current user (refuses root: the notes live in a home folder).
pub fn write_notes(c: &mut Client, dir: Option<&Path>) -> Result<NotesWritten, CliError> {
    use pb_privacy::agent::vault;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err(CliError::Usage(
            "les notes vont dans ton dossier personnel : lance la commande sans sudo".into(),
        ));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .ok_or_else(|| CliError::Usage("HOME absent".into()))?;
    let target = match dir {
        Some(d) => d.to_path_buf(),
        None => {
            let cfg: Config = c.call(Request::GetConfig)?;
            let n = cfg.mail_agent.notes_dir;
            if n.is_empty() {
                return Err(CliError::Usage(
                    "aucun dossier de notes (réglage mail_agent.notes_dir ou --dir)".into(),
                ));
            }
            match n.strip_prefix("~/") {
                Some(rest) => home.join(rest),
                None => PathBuf::from(n),
            }
        }
    };
    let requests: Vec<RemovalRequest> = c.call(Request::PrivacyListRequests)?;
    let status: MailAgentStatus = c.call(Request::MailAgentStatus)?;
    let files = vault::render(&requests, &status.events, pb_core::now_ts());
    std::fs::create_dir_all(target.join(vault::BROKERS_DIR))?;
    for (rel, content) in &files {
        let path = target.join(rel);
        let old = std::fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.is_file() && m.len() < 1024 * 1024)
            .and_then(|_| std::fs::read_to_string(&path).ok());
        let merged = vault::merge(old.as_deref(), content);
        if old.as_deref() == Some(merged.as_str()) {
            continue;
        }
        let tmp = path.with_extension("md.tmp");
        std::fs::write(&tmp, merged.as_bytes())?;
        std::fs::rename(&tmp, &path)?;
    }
    Ok(NotesWritten {
        dir: target,
        files: files.len(),
    })
}

fn removal_status(s: RemovalStatus) -> &'static str {
    match s {
        RemovalStatus::Queued => "en file",
        RemovalStatus::DraftReady => "brouillon prêt",
        RemovalStatus::Sent => "envoyée",
        RemovalStatus::Reminded => "relancée",
        RemovalStatus::Escalated => "plainte conseillée",
        RemovalStatus::Completed => "effacée",
        RemovalStatus::Refused => "refusée",
        RemovalStatus::NeedsForm => "formulaire web",
        RemovalStatus::NeedsYou => "à toi de répondre",
        RemovalStatus::Failed => "échec",
    }
}

pub fn requests(l: &[RemovalRequest]) -> String {
    if l.is_empty() {
        return "Aucune demande (parabellum privacy start).\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|r| {
            vec![
                r.id.chars().take(8).collect(),
                r.broker_name.clone(),
                removal_status(r.status).into(),
                r.sent_at.map(ts).unwrap_or_default(),
                r.due_at.map(ts).unwrap_or_default(),
            ]
        })
        .collect();
    table(
        &["DEMANDE", "COURTIER", "STATUT", "ENVOYÉE", "ÉCHÉANCE"],
        &rows,
    )
}

pub fn summary(s: &RemovalSummary) -> String {
    format!(
        "{} demande(s) : {} en file, {} en attente de réponse ({} en retard), {} effacée(s), {} à traiter à la main{}\n",
        s.total,
        s.queued,
        s.waiting_answer,
        s.overdue,
        s.completed,
        s.needs_action,
        s.next_send_at.map(|t| format!(" ; prochain envoi {}", ts(t))).unwrap_or_default()
    )
}

pub fn brokers(l: &[BrokerInfo]) -> String {
    if l.is_empty() {
        return "Aucun courtier (la liste arrive avec la base de menaces signée).\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|b| {
            vec![
                b.id.clone(),
                b.name.clone(),
                b.region.clone(),
                b.category.clone(),
                b.email.clone().unwrap_or_else(|| "formulaire".into()),
            ]
        })
        .collect();
    table(&["ID", "NOM", "RÉGION", "CATÉGORIE", "CONTACT"], &rows)
}

pub fn breaches(l: &[BreachFinding]) -> String {
    if l.is_empty() {
        return "Aucune fuite connue pour vos adresses.\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|b| {
            vec![
                format!("{}{}", if b.new { "* " } else { "" }, b.email),
                b.breach.clone(),
                b.breach_date.clone().unwrap_or_default(),
                if b.handled_at.is_some() {
                    "oui".into()
                } else {
                    String::new()
                },
                b.data_classes.join(", "),
            ]
        })
        .collect();
    table(
        &["ADRESSE", "FUITE", "DATE", "RÉGLÉE", "DONNÉES EXPOSÉES"],
        &rows,
    )
}

fn breach_request(check: bool, done: Option<&str>, undo: Option<&str>, email: &str) -> Request {
    match done.or(undo) {
        Some(breach) => Request::BreachSetHandled {
            email: email.into(),
            breach: breach.into(),
            handled: done.is_some(),
        },
        None if check => Request::BreachCheckNow,
        None => Request::BreachList,
    }
}

fn visibility_action(k: VisibilityActionKind) -> &'static str {
    match k {
        VisibilityActionKind::ChangePasswords => {
            "mot(s) de passe à changer, sur le site et partout où il a resservi"
        }
        VisibilityActionKind::WatchLastingData => {
            "fuite(s) de données qui ne se changent pas (téléphone, adresse…) : méfiez-vous des messages qui les citent"
        }
        VisibilityActionKind::Complain => "organisme(s) sans réponse dans les délais : relance ou plainte CNIL",
        VisibilityActionKind::AnswerBrokers => "organisme(s) qui attendent une action de votre part ou refusent",
        VisibilityActionKind::SendRequests => "demande(s) d'effacement à envoyer",
        VisibilityActionKind::AddAddress => "adresse e-mail à ajouter dans les réglages, pour chercher les fuites",
        VisibilityActionKind::CheckAddresses => {
            "adresse(s) e-mail jamais cherchées dans les fuites, ou depuis trop longtemps"
        }
        VisibilityActionKind::ContactBrokers => "courtier(s) en données jamais contactés, ou à recontacter",
        VisibilityActionKind::ReviewAccounts => "ancien(s) compte(s) à fermer s'ils ne servent plus",
    }
}

/// What to fix first, then the score (docs/VISIBILITY.md).
pub fn visibility(r: &VisibilityReport) -> String {
    let mut s = String::from("À faire, le plus grave en premier\n");
    if r.actions.is_empty() {
        s.push_str("  Rien à faire dans ce que Parabellum a pu vérifier.\n");
    }
    for (i, a) in r.actions.iter().enumerate() {
        s.push_str(&format!(
            "  {}. {} {}\n",
            i + 1,
            a.count,
            visibility_action(a.kind)
        ));
        if !a.names.is_empty() {
            // Names come from outside: no control character may reach the terminal.
            let names: Vec<String> = a
                .names
                .iter()
                .map(|n| n.chars().filter(|c| !c.is_control()).collect())
                .collect();
            let more = if a.count as usize > names.len() {
                "…"
            } else {
                ""
            };
            s.push_str(&format!("     {}{more}\n", names.join(", ")));
        }
    }
    s.push_str("\nVisibilité : ");
    s.push_str(&match (r.low, r.high) {
        (Some(l), Some(h)) if l == h => format!("{l} sur 100"),
        (Some(l), Some(h)) => format!("entre {l} et {h} sur 100"),
        _ => "pas encore mesurable, rien n'a été vérifié".into(),
    });
    s.push_str(" (plus c'est haut, plus vous êtes exposé)\n");
    if r.low != r.high {
        s.push_str("L'écart vient de ce que Parabellum n'a pas pu vérifier.\n");
    }
    let rows: Vec<Vec<String>> = r
        .areas
        .iter()
        .map(|a| {
            vec![
                match a.kind {
                    VisibilityAreaKind::Leaks => "Fuites de données",
                    VisibilityAreaKind::Accounts => "Comptes exposés",
                    VisibilityAreaKind::Brokers => "Courtiers en données",
                }
                .into(),
                if a.low == a.high {
                    format!("{} / {}", a.low, a.max)
                } else {
                    format!("{} à {} / {}", a.low, a.high, a.max)
                },
                match a.state {
                    VisibilityState::Unknown => "inconnu",
                    VisibilityState::Partial => "vérifié en partie",
                    VisibilityState::Known => "vérifié",
                }
                .into(),
                format!("{} sur {}", a.checked, a.total),
                match a.source {
                    VisibilitySource::XposedOrNot => "XposedOrNot",
                    VisibilitySource::Hibp => "Have I Been Pwned",
                    VisibilitySource::ErasureRequests => "vos demandes d'effacement",
                }
                .into(),
            ]
        })
        .collect();
    if !rows.is_empty() {
        s.push('\n');
        s.push_str(&table(
            &["DOMAINE", "POINTS", "ÉTAT", "VÉRIFIÉS", "SERVICE ACTUEL"],
            &rows,
        ));
    }
    s.push_str(
        "\nUn score bas ne prouve pas que rien n'est trouvable : les réseaux sociaux, les moteurs de recherche\n\
         et les fuites non publiées ne sont pas couverts.\n",
    );
    s
}

pub fn aliases(l: &[EmailAlias]) -> String {
    if l.is_empty() {
        return "Aucun alias.\n".into();
    }
    let rows: Vec<Vec<String>> = l
        .iter()
        .map(|a| {
            vec![
                a.email.clone(),
                a.label.clone(),
                ts(a.created_at),
                yes_no(a.active).into(),
            ]
        })
        .collect();
    table(&["ALIAS", "POUR", "CRÉÉ", "ACTIF"], &rows)
}

/// RFC 5322 message, opened as a new message by Mail (`X-Unsent: 1`).
pub fn eml(d: &MailDraft) -> String {
    use base64::Engine as _;
    let subject = format!(
        "=?UTF-8?B?{}?=",
        base64::engine::general_purpose::STANDARD.encode(d.subject.as_bytes())
    );
    let body =
        base64::engine::general_purpose::STANDARD.encode(d.body.replace('\n', "\r\n").as_bytes());
    let mut wrapped = String::new();
    for chunk in body.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        wrapped.push_str("\r\n");
    }
    // The recipient comes from the broker list: no CR / LF / control character may add a header.
    let to: String = d.to.chars().filter(|c| !c.is_control()).collect();
    format!(
        "X-Unsent: 1\r\nTo: {}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{wrapped}",
        to.trim()
    )
}

fn safe_file_stem(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if t.is_empty() {
        "demande".into()
    } else {
        t
    }
}

/// Files written under sudo go back to the invoking user.
/// Under `sudo`, permanently become the invoking user (`SUDO_UID` / `SUDO_GID`) before touching files in
/// a folder that user controls. No-op when not root. Fails closed if the switch does not stick.
fn drop_root_to_sudo_user() -> std::io::Result<()> {
    // SAFETY: plain libc calls without pointers we keep.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) else {
        // Real root session (no sudo): nothing to drop to, files stay root's.
        return Ok(());
    };
    if uid == 0 {
        return Ok(());
    }
    let groups = [gid as libc::gid_t];
    // SAFETY: `groups` outlives the call; the ids are plain integers.
    let ok = unsafe {
        libc::setgroups(1, groups.as_ptr()) == 0
            && libc::setgid(gid as libc::gid_t) == 0
            && libc::setuid(uid as libc::uid_t) == 0
    };
    // SAFETY: no preconditions.
    if !ok || unsafe { libc::geteuid() } != uid || unsafe { libc::setuid(0) } == 0 {
        return Err(std::io::Error::other(
            "impossible de quitter les droits root avant d'écrire les fichiers",
        ));
    }
    Ok(())
}

/// Write `data` to `p` without following a symlink and refusing anything but a plain, single-link file.
fn write_user_file(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(std::io::Error::other(format!(
            "{} : fichier spécial ou lien refusé",
            p.display()
        )));
    }
    f.set_len(0)?;
    f.write_all(data)
}

pub fn privacy(
    cli: &Cli,
    io: &mut Output<'_>,
    c: &mut Client,
    action: &PrivacyCmd,
) -> Result<i32, CliError> {
    match action {
        PrivacyCmd::Profile { action } => match action {
            None => {
                let p: IdentityProfile = c.call(Request::PrivacyGetProfile { reveal: false })?;
                emit(cli, io, &p, profile)?;
            }
            Some(ProfileCmd::Show { reveal }) => {
                let p: IdentityProfile = c.call(Request::PrivacyGetProfile { reveal: *reveal })?;
                emit(cli, io, &p, profile)?;
            }
            Some(ProfileCmd::Set { file }) => {
                let md = std::fs::metadata(file)?;
                if md.len() > 256 * 1024 {
                    return Err(CliError::Usage("fichier trop gros".into()));
                }
                let text = std::fs::read_to_string(file)?;
                let p: IdentityProfile =
                    if file.extension().and_then(|e| e.to_str()) == Some("json") {
                        serde_json::from_str(&text)
                            .map_err(|e| CliError::Usage(format!("JSON invalide : {e}")))?
                    } else {
                        toml::from_str(&text)
                            .map_err(|e| CliError::Usage(format!("TOML invalide : {e}")))?
                    };
                let saved: IdentityProfile = c.call(Request::PrivacySetProfile { profile: p })?;
                emit(cli, io, &saved, profile)?;
            }
        },
        PrivacyCmd::Brokers => {
            let l: Vec<BrokerInfo> = c.call(Request::PrivacyListBrokers)?;
            emit(cli, io, &l, |l| brokers(l))?;
        }
        PrivacyCmd::Requests => {
            let l: Vec<RemovalRequest> = c.call(Request::PrivacyListRequests)?;
            let s: RemovalSummary = c.call(Request::PrivacySummary)?;
            if cli.json {
                emit(cli, io, &l, |_| String::new())?;
            } else {
                write!(io.out, "{}{}", requests(&l), summary(&s))?;
            }
        }
        PrivacyCmd::Start { brokers: ids } => {
            let s: RemovalSummary = c.call(Request::PrivacyStartRemoval {
                broker_ids: (!ids.is_empty()).then(|| ids.clone()),
            })?;
            emit(cli, io, &s, summary)?;
        }
        PrivacyCmd::Mark { id, status, note } => {
            let st: RemovalStatus = parse_wire_enum(status).ok_or_else(|| {
                CliError::Usage(format!(
                    "statut inconnu « {status} » (sent, completed, refused, needs-form, needs-you, queued)"
                ))
            })?;
            let id = resolve_request_id(c, id)?;
            let r: RemovalRequest = c.call(Request::PrivacyUpdateRequest {
                request_id: id,
                status: st,
                note: note.clone(),
            })?;
            emit(cli, io, &r, |r| {
                format!("{} : {}\n", r.broker_name, removal_status(r.status))
            })?;
        }
        PrivacyCmd::Drafts { out, id } => {
            let ids: Vec<String> = match id {
                Some(i) => vec![resolve_request_id(c, i)?],
                None => {
                    let l: Vec<RemovalRequest> = c.call(Request::PrivacyListRequests)?;
                    l.into_iter()
                        .filter(|r| {
                            matches!(
                                r.status,
                                RemovalStatus::Queued
                                    | RemovalStatus::DraftReady
                                    | RemovalStatus::Reminded
                            ) && r.broker_email.is_some()
                        })
                        .map(|r| r.id)
                        .collect()
                }
            };
            // Fetch every draft first (the daemon wants root or approval), then write the files with the
            // invoking user's rights only: as root, a symlink or hard link planted in `out` by any process
            // of the user would otherwise make root overwrite / chown an arbitrary system file.
            let mut drafts: Vec<MailDraft> = Vec::new();
            for rid in ids {
                drafts.push(c.call(Request::PrivacyDraft {
                    request_id: rid.clone(),
                })?);
            }
            drop_root_to_sudo_user()?;
            std::fs::create_dir_all(out)?;
            let mut written: Vec<PathBuf> = Vec::new();
            for d in &drafts {
                let p = out.join(format!(
                    "{}.eml",
                    safe_file_stem(&d.to.replace('@', "-at-"))
                ));
                write_user_file(&p, eml(d).as_bytes())?;
                written.push(p);
            }
            if cli.json {
                emit(cli, io, &written, |_| String::new())?;
            } else {
                writeln!(
                    io.out,
                    "{} e-mail(s) écrit(s) dans {}. Ouvrez-les avec Mail, envoyez-les, puis : parabellum privacy mark <id> sent",
                    written.len(),
                    out.display()
                )?;
            }
        }
        PrivacyCmd::Complaint { id } => {
            let id = resolve_request_id(c, id)?;
            let d: ComplaintDraft = c.call(Request::PrivacyComplaint { request_id: id })?;
            emit(cli, io, &d, |d| {
                format!(
                    "Autorité : {}\nDéposer la plainte : {}\n\n{}\n",
                    d.authority, d.url, d.text
                )
            })?;
        }
        PrivacyCmd::Agent { action } => {
            let st: MailAgentStatus = match action {
                Some(AgentCmd::Run { now: false }) => c.call(Request::MailAgentRun)?,
                Some(AgentCmd::Run { now: true }) => c.call(Request::MailAgentRunNow)?,
                None | Some(AgentCmd::Status) => c.call(Request::MailAgentStatus)?,
            };
            emit(cli, io, &st, agent_status)?;
        }
        PrivacyCmd::Notes { dir } => {
            let n = write_notes(c, dir.as_deref())?;
            if cli.json {
                emit(cli, io, &n, |_| String::new())?;
            } else {
                writeln!(
                    io.out,
                    "{} note(s) écrite(s) dans {}",
                    n.files,
                    n.dir.display()
                )?;
            }
        }
        PrivacyCmd::Visibility => {
            let r: VisibilityReport = c.call(Request::VisibilityReport)?;
            emit(cli, io, &r, visibility)?;
        }
        PrivacyCmd::Breaches {
            check,
            done,
            undo,
            email,
        } => {
            let l: Vec<BreachFinding> = c.call(breach_request(
                *check,
                done.as_deref(),
                undo.as_deref(),
                email.as_deref().unwrap_or_default(),
            ))?;
            emit(cli, io, &l, |l| breaches(l))?;
            if l.iter().any(|b| b.new) {
                return Ok(EXIT_THREATS);
            }
        }
        PrivacyCmd::Alias { action } => match action {
            None | Some(AliasCmd::List) => {
                let l: Vec<EmailAlias> = c.call(Request::AliasList)?;
                emit(cli, io, &l, |l| aliases(l))?;
            }
            Some(AliasCmd::New { label }) => {
                let a: EmailAlias = c.call(Request::AliasCreate {
                    label: label.clone(),
                })?;
                emit(cli, io, &a, |a| {
                    format!("Nouvel alias pour {} : {}\n", a.label, a.email)
                })?;
            }
        },
        PrivacyCmd::PasswordCheck { .. } | PrivacyCmd::Clean { .. } => {
            return Err(CliError::Usage("commande locale".into()))
        }
    }
    Ok(EXIT_OK)
}

/// Accept a full id or a unique prefix (as shown by `privacy requests`).
fn resolve_request_id(c: &mut Client, id: &str) -> Result<String, CliError> {
    if id.len() >= 32 {
        return Ok(id.to_string());
    }
    let l: Vec<RemovalRequest> = c.call(Request::PrivacyListRequests)?;
    let m: Vec<&RemovalRequest> = l.iter().filter(|r| r.id.starts_with(id)).collect();
    match m.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(CliError::Usage(format!("aucune demande {id}"))),
        _ => Err(CliError::Usage(format!("préfixe ambigu : {id}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Local commands (no daemon): metadata cleaning, Pwned Passwords
// ---------------------------------------------------------------------------------------------

/// Read a line from the terminal without echo.
pub(crate) fn read_password(prompt: &str) -> Result<String, CliError> {
    use std::io::BufRead;
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&tty);
    // SAFETY: termios is a plain C struct of integers, all-zero is a valid value.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: fd is an open terminal, `term` a valid termios.
    let has_term = unsafe { libc::tcgetattr(fd, &mut term) } == 0;
    let saved = term;
    if has_term {
        term.c_lflag &= !libc::ECHO;
        // SAFETY: same fd / struct.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) };
    }
    let mut w = &tty;
    let _ = write!(w, "{prompt}");
    let _ = w.flush();
    let mut line = String::new();
    let r = std::io::BufReader::new(&tty).read_line(&mut line);
    if has_term {
        // SAFETY: restore the saved attributes.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    }
    let _ = writeln!(w);
    r?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

pub fn local(cli: &Cli, io: &mut Output<'_>) -> Result<i32, CliError> {
    let Command::Privacy { action } = &cli.command else {
        return Err(CliError::Usage("commande inattendue".into()));
    };
    match action {
        PrivacyCmd::Clean { files, in_place } => {
            let reports: Vec<pb_privacy::metadata::CleanReport> = files
                .iter()
                .map(|f| pb_privacy::metadata::clean_file(f, *in_place))
                .collect();
            let failed = reports.iter().any(|r| r.error.is_some());
            emit(cli, io, &reports, |rs| {
                let mut o = String::new();
                for r in rs {
                    match (&r.error, &r.output) {
                        (Some(e), _) => {
                            o.push_str(&format!("{} : échec — {e}\n", r.input.display()))
                        }
                        (None, Some(out)) => o.push_str(&format!(
                            "{} -> {} ({}){}\n",
                            r.input.display(),
                            out.display(),
                            r.method,
                            if r.removed.is_empty() {
                                " : rien à retirer".to_string()
                            } else {
                                format!(" : retiré {}", r.removed.join(", "))
                            }
                        )),
                        (None, None) => o.push_str(&format!("{} : inchangé\n", r.input.display())),
                    }
                    if r.error.is_none() && !r.remaining.is_empty() {
                        o.push_str(&format!(
                            "  ATTENTION, nettoyage incomplet, il peut rester : {}\n",
                            r.remaining.join(", ")
                        ));
                    }
                }
                o
            })?;
            Ok(if failed {
                crate::commands::EXIT_ERROR
            } else {
                EXIT_OK
            })
        }
        PrivacyCmd::PasswordCheck { csv } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            match csv {
                Some(path) => {
                    let res = rt
                        .block_on(pb_privacy::pwned::check_csv(path))
                        .map_err(|e| CliError::Usage(e.to_string()))?;
                    let leaked: Vec<_> = res.iter().filter(|r| r.count > 0).cloned().collect();
                    emit(cli, io, &leaked, |l| {
                        let mut o = format!(
                            "{} mot(s) de passe vérifié(s), {} présent(s) dans des fuites connues.\n",
                            res.len(),
                            l.len()
                        );
                        if !l.is_empty() {
                            let rows: Vec<Vec<String>> = l
                                .iter()
                                .map(|r| {
                                    vec![
                                        r.name.clone(),
                                        r.url.clone(),
                                        r.username.clone(),
                                        r.count.to_string(),
                                    ]
                                })
                                .collect();
                            o.push_str(&table(&["NOM", "SITE", "IDENTIFIANT", "FUITES"], &rows));
                            o.push_str(
                                "Changez ces mots de passe. Supprimez l'export CSV maintenant.\n",
                            );
                        }
                        o
                    })?;
                    Ok(if leaked.is_empty() {
                        EXIT_OK
                    } else {
                        EXIT_THREATS
                    })
                }
                None => {
                    let pw = read_password("Mot de passe (non affiché) : ")?;
                    let n = rt
                        .block_on(pb_privacy::pwned::check_password(&pw))
                        .map_err(|e| CliError::Usage(e.to_string()))?;
                    drop(pw);
                    emit(cli, io, &serde_json::json!({ "count": n }), |_| {
                        if n == 0 {
                            "Ce mot de passe n'apparaît dans aucune fuite connue.\n".into()
                        } else {
                            format!("Ce mot de passe apparaît {n} fois dans des fuites : ne l'utilisez plus.\n")
                        }
                    })?;
                    Ok(if n == 0 { EXIT_OK } else { EXIT_THREATS })
                }
            }
        }
        _ => Err(CliError::Usage("commande inattendue".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::ipc::{encode_line, RequestEnvelope, ResponseEnvelope};

    #[test]
    fn visibility_says_unknown_and_never_anonymous() {
        let area = |low, high, state| VisibilityArea {
            kind: VisibilityAreaKind::Leaks,
            state,
            max: 50,
            low,
            high,
            total: 2,
            checked: 1,
            found: 1,
            checked_at: None,
            source: VisibilitySource::XposedOrNot,
        };
        let full = visibility(&VisibilityReport {
            low: Some(15),
            high: Some(68),
            areas: vec![area(15, 33, VisibilityState::Partial)],
            actions: vec![VisibilityAction {
                kind: VisibilityActionKind::ChangePasswords,
                severity: Severity::High,
                count: 2,
                names: vec!["Shop\u{1b}[2J".into()],
            }],
            ..Default::default()
        });
        assert!(full.contains("entre 15 et 68 sur 100"), "{full}");
        assert!(full.contains("15 à 33 / 50") && full.contains("vérifié en partie"));
        assert!(full.contains("Shop[2J…") && !full.contains('\u{1b}'));
        assert!(full.find("À faire").unwrap() < full.find("Visibilité :").unwrap());
        let none = visibility(&VisibilityReport::default());
        assert!(none.contains("pas encore mesurable") && !none.contains("sur 100"));
        for t in [&full, &none] {
            let l = t.to_lowercase();
            assert!(!l.contains("anonyme") && !l.contains("invisible"), "{t}");
            assert!(t.contains("ne prouve pas"));
        }
    }

    #[test]
    fn breaches_arguments() {
        use clap::Parser;
        let parse = |a: &[&str]| {
            Cli::try_parse_from(
                ["parabellum", "privacy", "breaches"]
                    .iter()
                    .chain(a)
                    .copied(),
            )
        };
        assert!(parse(&["--done", "Shop", "--email", "a@example.com"]).is_ok());
        for bad in [
            &["--done", "Shop"][..],
            &["--undo", "Shop"],
            &["--done", "A", "--undo", "B", "--email", "a@example.com"],
            &["--check", "--done", "A", "--email", "a@example.com"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            breach_request(false, None, Some("Shop"), "a@example.com"),
            Request::BreachSetHandled {
                email: "a@example.com".into(),
                breach: "Shop".into(),
                handled: false
            }
        );
        assert_eq!(
            breach_request(true, None, None, ""),
            Request::BreachCheckNow
        );
    }

    #[test]
    fn vpn_key_files_are_written() {
        use std::os::unix::fs::PermissionsExt;
        let file = |path: &str, executable| VpnKeyFile {
            path: path.into(),
            content: format!("contenu de {path}"),
            executable,
        };
        let files = [
            file("Cle-VPN/demarrer-linux.sh", true),
            file("Cle-VPN/donnees/cle", false),
            file("Cle-VPN/donnees/cle.pub", false),
        ];
        let d = tempfile::tempdir().unwrap();
        check_key_destination(d.path()).unwrap();
        write_key_files(d.path(), &files).unwrap();
        for f in &files {
            let p = d.path().join(&f.path);
            assert_eq!(std::fs::read_to_string(&p).unwrap(), f.content);
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, if f.executable { 0o755 } else { 0o600 }, "{}", f.path);
        }
        // An existing key folder is neither reused nor removed.
        assert!(check_key_destination(d.path()).is_err());
        assert!(write_key_files(d.path(), &files).is_err());
        assert!(d.path().join("Cle-VPN/donnees/cle").is_file());

        // A link in its place is not followed.
        let d = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), d.path().join("Cle-VPN")).unwrap();
        assert!(check_key_destination(d.path()).is_err());
        assert!(write_key_files(d.path(), &files).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);

        // Bad paths: nothing is created.
        let d = tempfile::tempdir().unwrap();
        for bad in [
            "/etc/x",
            "autre/x",
            "Cle-VPN",
            "Cle-VPN/../x",
            "Cle-VPN//x",
            "Cle-VPN/./x",
            "Cle-VPN/a\\b",
        ] {
            let l = [files[0].clone(), file(bad, false)];
            assert!(write_key_files(d.path(), &l).is_err(), "{bad}");
            assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0, "{bad}");
        }
        // A failure halfway removes what was written.
        let twice = [files[0].clone(), files[1].clone(), files[1].clone()];
        assert!(write_key_files(d.path(), &twice).is_err());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
        assert!(check_key_destination(&d.path().join("absent")).is_err());
    }

    /// Daemon that answers `VpnKeyCreate` with a key of the given kind (used up when listed) and records
    /// the requests of one connection.
    fn key_service(sock: &Path, kind: VpnKeyKind) -> std::thread::JoinHandle<Vec<Request>> {
        use std::io::{BufRead, BufReader};
        let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let key = VpnKeyInfo {
                id: "0123abcd".into(),
                label: "Ami".into(),
                expires_at: 4_000_000_000,
                kind,
                once: kind == VpnKeyKind::Guest,
                ..Default::default()
            };
            let mut seen = Vec::new();
            for line in BufReader::new(s).lines() {
                let env: RequestEnvelope = serde_json::from_str(&line.unwrap()).unwrap();
                let resp = match &env.request {
                    Request::VpnKeyStatus => {
                        let used_at = Some(1);
                        let status = VpnKeyStatus {
                            listening: true,
                            listen_port: 8822,
                            message: None,
                            keys: vec![VpnKeyInfo {
                                used_at,
                                ..key.clone()
                            }],
                        };
                        ResponseEnvelope::ok(env.id, &status)
                    }
                    Request::VpnKeyCreate { .. } => ResponseEnvelope::ok(
                        env.id,
                        &VpnKeyBundle {
                            key: key.clone(),
                            passphrase: "code".into(),
                            addresses: vec!["192.0.2.1:8822".into()],
                            files: vec![VpnKeyFile {
                                path: "Cle-VPN/LISEZMOI.txt".into(),
                                content: "x".into(),
                                executable: false,
                            }],
                        },
                    ),
                    _ => ResponseEnvelope::ok_empty(env.id),
                };
                seen.push(env.request);
                w.write_all(&encode_line(&resp).unwrap()).unwrap();
            }
            seen
        })
    }

    fn run_key(sock: &Path, args: &[&str]) -> (i32, String) {
        let head = ["parabellum", "--socket", sock.to_str().unwrap(), "vpn"];
        let cli = Cli::try_parse_args(head.iter().chain(args).copied()).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::commands::run(
            &cli,
            &mut Output {
                out: &mut out,
                err: &mut err,
                progress: false,
                is_root: true,
            },
        );
        (code, String::from_utf8([out, err].concat()).unwrap())
    }

    #[test]
    fn guest_key_is_created_and_listed() {
        let d = tempfile::tempdir().unwrap();
        let (sock, usb) = (d.path().join("s.sock"), d.path().join("usb"));
        std::fs::create_dir(&usb).unwrap();
        let create = ["key", "create", "Ami", "--guest", "--to"];
        let create: Vec<&str> = create.into_iter().chain(usb.to_str()).collect();

        // A daemon that does not know guest keys makes an exit key: revoked, nothing written.
        let h = key_service(&sock, VpnKeyKind::Exit);
        let (code, text) = run_key(&sock, &create);
        assert_ne!(code, EXIT_OK, "{text}");
        assert!(text.contains("trop ancien"), "{text}");
        assert!(matches!(
            h.join().unwrap().last(),
            Some(Request::VpnKeyRevoke { .. })
        ));
        assert!(!usb.join(KEY_DIR).exists());

        std::fs::remove_file(&sock).unwrap();
        let h = key_service(&sock, VpnKeyKind::Guest);
        let (code, text) = run_key(&sock, &create);
        assert_eq!(code, EXIT_OK, "{text}");
        assert!(text.contains("en votre nom"), "{text}");
        assert!(usb.join("Cle-VPN/LISEZMOI.txt").is_file());
        assert!(matches!(
            h.join().unwrap().get(1),
            Some(Request::VpnKeyCreate {
                kind: VpnKeyKind::Guest,
                once: true,
                expires_days: None,
                ..
            })
        ));

        std::fs::remove_file(&sock).unwrap();
        let h = key_service(&sock, VpnKeyKind::Guest);
        let (code, text) = run_key(&sock, &["key"]);
        h.join().unwrap();
        assert_eq!(code, EXIT_OK, "{text}");
        assert!(
            text.contains("SORTE") && text.contains("invité") && text.contains("utilisée"),
            "{text}"
        );
        assert!(!text.contains("127.0.0.1:0"), "{text}");
    }

    #[test]
    fn draft_files_never_follow_links() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let link = d.path().join("a.eml");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_user_file(&link, b"x").is_err());
        let hard = d.path().join("b.eml");
        std::fs::hard_link(&victim, &hard).unwrap();
        assert!(write_user_file(&hard, b"x").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let ok = d.path().join("c.eml");
        write_user_file(&ok, b"longer content").unwrap();
        write_user_file(&ok, b"new").unwrap();
        assert_eq!(std::fs::read(&ok).unwrap(), b"new");
    }

    #[test]
    fn eml_recipient_cannot_inject_headers() {
        let d = MailDraft {
            request_id: "r".into(),
            to: "dpo@example.com\r\nBcc: spy@evil.test".into(),
            subject: "s".into(),
            body: "b".into(),
        };
        let e = eml(&d);
        assert!(!e.contains("\r\nBcc:"));
    }

    #[test]
    fn eml_is_valid_and_utf8() {
        let d = MailDraft {
            request_id: "r".into(),
            to: "dpo@example.com".into(),
            subject: "Demande d'effacement (article 17 du RGPD)".into(),
            body: "Bonjour,\nÀ qui de droit".into(),
        };
        let e = eml(&d);
        assert!(e.starts_with("X-Unsent: 1\r\nTo: dpo@example.com\r\nSubject: =?UTF-8?B?"));
        assert!(e.contains("charset=UTF-8"));
        assert_eq!(safe_file_stem("dpo-at-example.com"), "dpo-at-example-com");
    }

    #[test]
    fn admin_classification() {
        let p = |a: &[&str]| {
            Cli::try_parse_args(std::iter::once("parabellum").chain(a.iter().copied())).unwrap()
        };
        let needs = |a: &[&str]| {
            admin_probe(&p(a).command)
                .map(|r| r.requires_admin())
                .unwrap_or(false)
        };
        assert!(needs(&["vpn", "import", "ss://x"]));
        assert!(needs(&["vpn", "disconnect"]));
        assert!(needs(&["vpn", "kill-switch", "off"]));
        assert!(!needs(&["vpn", "connect"]));
        assert!(!needs(&["vpn", "untrust", "gw:00:11:22:33:44:55"]));
        assert!(needs(&["vpn", "trust", "gw:00:11:22:33:44:55"]));
        assert!(needs(&["vpn", "key", "create", "b", "--to", "/tmp"]));
        assert!(needs(&["vpn", "key", "use", "0123abcd"]));
        assert!(needs(&["vpn", "key", "off"]));
        assert!(needs(&["vpn", "key", "revoke", "0123abcd"]));
        assert!(needs(&["guard", "restore", "s", "/Users/q/a"]));
        assert!(!needs(&["guard", "snapshot"]));
        assert!(needs(&["privacy", "profile", "show", "--reveal"]));
        assert!(!needs(&["privacy", "profile", "show"]));
        assert!(needs(&["privacy", "start"]));
        assert!(needs(&["privacy", "drafts"]));
        assert!(!needs(&["privacy", "requests"]));
        assert!(is_local(&p(&["privacy", "clean", "a.jpg"]).command));
        assert!(!is_local(&p(&["privacy", "requests"]).command));
    }

    #[test]
    fn formats() {
        let s = VpnStatus::default();
        assert!(vpn_status(&s).contains("déconnecté"));
        assert!(networks(&[]).contains("Aucun"));
        let r = RemovalSummary {
            total: 3,
            queued: 1,
            ..Default::default()
        };
        assert!(summary(&r).starts_with("3 demande(s)"));
        let _ = crate::format::severity(Severity::Low);
    }
}
