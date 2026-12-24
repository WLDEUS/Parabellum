//! Making a key: addresses, passphrase, `ssh-keygen`, files of the USB key.

use super::guest::GUEST_PORT;
use crate::sys::{System, SSH_KEYGEN};
use crate::VpnError;
use base64::Engine;
use pb_core::model::VpnKeyFile;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Prefix of the scratch directories (under the root-only VPN directory).
pub const SCRATCH_PREFIX: &str = "key-tmp-";
pub const MAX_ADDRESSES: usize = 4;
/// Without i, l, o, 0 and 1. 31 symbols: 16 of them carry 79 bits, behind bcrypt.
const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const KEYGEN_TIMEOUT: Duration = Duration::from_secs(60);
/// Private key files are a few hundred bytes.
const MAX_KEY_FILE: u64 = 16 * 1024;

const LAUNCHER_SH: &str = include_str!("demarrer.sh");
const LAUNCHER_CMD: &str = include_str!("demarrer.cmd");
const README: &str = include_str!("lisez-moi.txt");
const GUEST_SH: &str = include_str!("invite.sh");
const GUEST_CMD: &str = include_str!("invite.cmd");
const GUEST_README: &str = include_str!("invite-lisez-moi.txt");
/// Before [`README`], for a one-time key.
const README_ONCE: &str = "\
CLÉ À USAGE UNIQUE / ONE-TIME KEY
=================================

Cette clé ne sert qu'une fois : après la première connexion réussie, elle est refusée.
La connexion en cours continue ; une fois terminée, demandez une autre clé.

This key works only once: after the first successful connection, it is refused.
The connection in progress goes on; once it is over, ask for another key.


";

// ---------------------------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------------------------

/// Where the remote computer reaches this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    host: String,
    port: u16,
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// `host`, `host:port`, `v4:port`, `[v6]:port` or a bare IP. The result is pasted in shell scripts: strict
/// character set.
fn parse_address(text: &str, default_port: u16) -> Option<Address> {
    let t = text.trim();
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        match p {
            "" => (h, None),
            _ => (h, Some(p.strip_prefix(':')?)),
        }
    } else if t.parse::<IpAddr>().is_ok() {
        (t, None)
    } else {
        match t.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (t, None),
        }
    };
    let port = match port {
        Some(p) if p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
        None => default_port,
    };
    let ok = port != 0
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'))
        && pb_core::config::is_host_or_ip(host)
        && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified());
    ok.then(|| Address {
        host: host.to_string(),
        port,
    })
}

pub fn parse_addresses(list: &[String], default_port: u16) -> Result<Vec<Address>, VpnError> {
    if list.is_empty() {
        return Err(VpnError::Invalid(
            "adresse publique de ce Mac inconnue : indiquez l'adresse (nom ou IP, avec le port si besoin) \
             à laquelle l'ordinateur distant pourra le joindre"
                .into(),
        ));
    }
    if list.len() > MAX_ADDRESSES {
        return Err(VpnError::Invalid(format!(
            "{MAX_ADDRESSES} adresses au maximum"
        )));
    }
    let mut out: Vec<Address> = Vec::new();
    for a in list {
        let parsed = parse_address(a, default_port).ok_or_else(|| {
            VpnError::Invalid(
                "adresse invalide : attendu un nom ou une IP, suivi au besoin de « :port » \
                 (IPv6 avec port : [adresse]:port)"
                    .into(),
            )
        })?;
        if !out.contains(&parsed) {
            out.push(parsed);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Random values
// ---------------------------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

fn rng_error(e: std::io::Error) -> VpnError {
    VpnError::Failed(format!("générateur aléatoire : {e}"))
}

/// 128 bits, 32 lowercase hexadecimal digits.
pub(crate) fn random_hex128() -> Result<String, VpnError> {
    let b = random_bytes::<16>().map_err(rng_error)?;
    Ok(format!("{:032x}", u128::from_be_bytes(b)))
}

/// 8 lowercase hexadecimal digits.
pub fn random_id() -> Result<String, VpnError> {
    let b = random_bytes::<4>().map_err(rng_error)?;
    Ok(format!("{:08x}", u32::from_be_bytes(b)))
}

/// `xxxx-xxxx-xxxx-xxxx`, uniform over [`ALPHABET`] (rejection sampling).
pub fn random_passphrase() -> Result<String, VpnError> {
    let limit = 256 - 256 % ALPHABET.len();
    let mut out = String::with_capacity(19);
    let mut n = 0;
    while n < 16 {
        for b in random_bytes::<32>().map_err(rng_error)? {
            if usize::from(b) >= limit || n == 16 {
                continue;
            }
            if n > 0 && n % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(ALPHABET[usize::from(b) % ALPHABET.len()]));
            n += 1;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// ssh-keygen
// ---------------------------------------------------------------------------------------------

/// `ssh-ed25519 <base64>` (comment dropped) when `line` is a well-formed Ed25519 public key.
pub fn parse_public_key(line: &str) -> Option<String> {
    let mut parts = line.trim().split(' ');
    let (kind, b64) = (parts.next()?, parts.next()?);
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    // string "ssh-ed25519", then a 32-byte string.
    let ok = kind == "ssh-ed25519"
        && blob.len() == 51
        && blob.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
    ok.then(|| format!("{kind} {b64}"))
}

pub fn is_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|h| {
        h.len() == 43
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

/// Private scratch directory, removed on drop (also when the operation is cancelled).
struct Scratch(PathBuf);

impl Scratch {
    fn new(vpn_dir: &Path) -> Result<Self, VpnError> {
        std::fs::create_dir_all(vpn_dir).map_err(scratch_error)?;
        let dir = vpn_dir.join(format!("{SCRATCH_PREFIX}{}", random_id()?));
        // Fails if anything (even a dangling link) already has that name.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(scratch_error)?;
        Ok(Self(dir))
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!(error = %e, "cannot remove the VPN key scratch directory");
        }
    }
}

fn scratch_error(e: std::io::Error) -> VpnError {
    VpnError::Failed(format!("dossier temporaire de la clé VPN : {e}"))
}

/// Scratch directories left by a crash.
pub fn remove_stale_scratch(vpn_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(vpn_dir) else {
        return;
    };
    for e in entries.flatten() {
        let ours = e.file_name().to_string_lossy().starts_with(SCRATCH_PREFIX);
        // `file_type` does not follow links.
        if ours && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub fn read_small(path: &str) -> Result<String, VpnError> {
    let mut s = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_KEY_FILE).read_to_string(&mut s))
        .map_err(|e| VpnError::Failed(format!("lecture de la clé générée : {e}")))?;
    Ok(s)
}

async fn keygen(
    sys: &dyn System,
    args: &[&str],
    env: &[(&str, &str)],
) -> Result<crate::sys::CmdOutput, VpnError> {
    sys.run_with_env(SSH_KEYGEN, args, env, KEYGEN_TIMEOUT)
        .await
        .map_err(VpnError::Failed)
}

/// Error for a failed `ssh-keygen` (its messages never contain the passphrase).
fn keygen_error(what: &str, out: &crate::sys::CmdOutput) -> VpnError {
    let detail: String = out
        .stderr
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    VpnError::Failed(format!("{what} : {detail}"))
}

pub struct GeneratedKey {
    /// OpenSSH private key, encrypted with the passphrase.
    pub private: String,
    pub public: String,
    pub fingerprint: String,
}

/// New Ed25519 key encrypted with `passphrase`; nothing stays on this Mac's disk.
pub async fn generate_key(
    sys: &dyn System,
    vpn_dir: &Path,
    passphrase: &str,
) -> Result<GeneratedKey, VpnError> {
    let tmp = Scratch::new(vpn_dir)?;
    let (key, public_file, ask) = (tmp.file("cle"), tmp.file("cle.pub"), tmp.file("ask"));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&ask)
        .and_then(|mut f| f.write_all(b"#!/bin/sh\nprintf '%s\\n' \"$PB_KEY_PASS\"\n"))
        .map_err(scratch_error)?;
    let env = [
        ("SSH_ASKPASS", ask.as_str()),
        ("SSH_ASKPASS_REQUIRE", "force"),
        ("DISPLAY", "x"),
        ("PB_KEY_PASS", passphrase),
    ];
    let args = [
        "-q",
        "-t",
        "ed25519",
        "-a",
        "100",
        "-C",
        "",
        "-f",
        key.as_str(),
    ];
    let out = keygen(sys, &args, &env).await?;
    if !out.success() {
        return Err(keygen_error("création de la clé impossible", &out));
    }
    let public = parse_public_key(&read_small(&public_file)?)
        .ok_or_else(|| VpnError::Failed("clé publique générée invalide".into()))?;

    // The private key travels on a USB stick: refuse it unless it is encrypted, with this passphrase.
    let open = keygen(sys, &["-y", "-P", "", "-f", key.as_str()], &[]).await?;
    let unlocked = keygen(sys, &["-y", "-f", key.as_str()], &env).await?;
    let encrypted = open.status.is_some_and(|c| c != 0) && open.stdout.trim().is_empty();
    let opens = unlocked.success()
        && parse_public_key(&unlocked.stdout).as_deref() == Some(public.as_str());
    if !encrypted || !opens {
        return Err(VpnError::Failed(
            "la clé générée n'est pas protégée par son code : création annulée".into(),
        ));
    }

    let args = ["-l", "-E", "sha256", "-f", public_file.as_str()];
    let out = keygen(sys, &args, &[]).await?;
    let fingerprint = out
        .stdout
        .split_whitespace()
        .nth(1)
        .filter(|f| out.success() && is_fingerprint(f))
        .ok_or_else(|| keygen_error("empreinte de la clé illisible", &out))?
        .to_string();
    Ok(GeneratedKey {
        private: read_small(&key)?,
        public,
        fingerprint,
    })
}

/// New host key: `(private, public)`. Not encrypted, `sshd` reads it unattended.
pub async fn generate_host_key(
    sys: &dyn System,
    vpn_dir: &Path,
) -> Result<(String, String), VpnError> {
    let tmp = Scratch::new(vpn_dir)?;
    let key = tmp.file("hote");
    let args = [
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "",
        "-f",
        key.as_str(),
    ];
    let out = keygen(sys, &args, &[]).await?;
    if !out.success() {
        return Err(keygen_error("création de la clé d'hôte impossible", &out));
    }
    let public = parse_public_key(&read_small(&format!("{key}.pub"))?)
        .ok_or_else(|| VpnError::Failed("clé d'hôte générée invalide".into()))?;
    Ok((read_small(&key)?, public))
}

/// Public half of an existing host key. Works on a private copy: `ssh-keygen` refuses to read a key of ours
/// that a group can read.
pub async fn host_public_key(sys: &dyn System, vpn_dir: &Path, private: &str) -> Option<String> {
    let tmp = Scratch::new(vpn_dir).ok()?;
    let copy = tmp.file("hote");
    crate::fsutil::write_private(Path::new(&copy), private.as_bytes()).ok()?;
    let out = keygen(sys, &["-y", "-P", "", "-f", &copy], &[])
        .await
        .ok()?;
    parse_public_key(&out.stdout).filter(|_| out.success())
}

// ---------------------------------------------------------------------------------------------
// Files of the USB key
// ---------------------------------------------------------------------------------------------

/// `account` and `addresses` are validated: both end up in shell scripts.
pub fn usb_files(
    key: &GeneratedKey,
    host_public: &str,
    addresses: &[Address],
    socks_port: u16,
    account: &str,
    once: bool,
) -> Vec<VpnKeyFile> {
    let render = |template: &str| {
        render(template, addresses, account)
            .replace("@PORT_PROXY@", &socks_port.to_string())
            .replace("@UNE_FOIS@", if once { "1" } else { "0" })
    };
    let readme = [if once { README_ONCE } else { "" }, README].concat();
    files(
        key,
        host_public,
        render(LAUNCHER_SH),
        &render(LAUNCHER_CMD),
        readme,
    )
}

/// Same for a guest key: the launchers open a browser that goes through this Mac.
pub fn guest_files(
    key: &GeneratedKey,
    host_public: &str,
    addresses: &[Address],
    account: &str,
) -> Vec<VpnKeyFile> {
    let render = |template: &str| {
        render(template, addresses, account).replace("@PORT_INVITE@", &GUEST_PORT.to_string())
    };
    let (unix, windows) = (render(GUEST_SH), render(GUEST_CMD));
    files(key, host_public, unix, &windows, GUEST_README.to_string())
}

fn render(template: &str, addresses: &[Address], account: &str) -> String {
    let targets: Vec<String> = addresses
        .iter()
        .map(|a| format!("{}@{}", a.host, a.port))
        .collect();
    template
        .replace("@ADRESSES@", &targets.join(" "))
        .replace("@COMPTE@", account)
}

fn files(
    key: &GeneratedKey,
    host_public: &str,
    unix: String,
    windows: &str,
    readme: String,
) -> Vec<VpnKeyFile> {
    let file = |name: &str, content: String, executable: bool| VpnKeyFile {
        path: format!("Cle-VPN/{name}"),
        content,
        executable,
    };
    let windows = windows.lines().flat_map(|l| [l, "\r\n"]).collect();
    vec![
        file("Demarrer-Mac.command", unix.clone(), true),
        file("demarrer-linux.sh", unix, true),
        file("Demarrer-Windows.cmd", windows, false),
        file("LISEZ-MOI.txt", readme, false),
        file("donnees/cle", key.private.clone(), false),
        file("donnees/cle.pub", format!("{}\n", key.public), false),
        file("donnees/hote", format!("parabellum {host_public}\n"), false),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeSystem, FAKE_FINGERPRINT, FAKE_PUBLIC_KEY};

    #[test]
    fn addresses() {
        let ok = |s: &str| parse_address(s, 8822).map(|a| a.to_string());
        assert_eq!(ok("mac.example.org").unwrap(), "mac.example.org:8822");
        assert_eq!(ok(" 192.0.2.7:443 ").unwrap(), "192.0.2.7:443");
        assert_eq!(ok("[2001:db8::1]:22").unwrap(), "[2001:db8::1]:22");
        assert_eq!(ok("[2001:db8::1]").unwrap(), "[2001:db8::1]:8822");
        assert_eq!(ok("2001:db8::1").unwrap(), "[2001:db8::1]:8822");
        for bad in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a;b",
            "$(id)",
            "a:0",
            "a:70000",
            "a:+5",
            "a:",
            "a:1:2",
            "[1.2.3.4]:5",
            "[::1]5",
            "0.0.0.0",
            "fe80::1%en0",
            "é.fr",
            "a@b",
        ] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(parse_addresses(&[], 1).is_err());
        assert!(parse_addresses(&s(&["a", "b", "c", "d", "e"]), 1).is_err());
        assert_eq!(parse_addresses(&s(&["a", "a:1", "b"]), 1).unwrap().len(), 2);
    }

    #[test]
    fn passphrases() {
        let a = random_passphrase().unwrap();
        assert_ne!(a, random_passphrase().unwrap());
        let groups: Vec<&str> = a.split('-').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| ALPHABET.contains(&b))));
        assert_eq!(random_id().unwrap().len(), 8);
    }

    #[test]
    fn public_keys() {
        assert_eq!(
            parse_public_key(&format!("{FAKE_PUBLIC_KEY} me@mac\n")).as_deref(),
            Some(FAKE_PUBLIC_KEY)
        );
        assert_eq!(parse_public_key("ssh-rsa AAAA"), None);
        assert_eq!(parse_public_key("ssh-ed25519 AAAA"), None);
        assert!(is_fingerprint(FAKE_FINGERPRINT));
        assert!(!is_fingerprint("SHA256:abc"));
    }

    fn key() -> GeneratedKey {
        GeneratedKey {
            private: "PRIVATE\n".into(),
            public: FAKE_PUBLIC_KEY.into(),
            fingerprint: FAKE_FINGERPRINT.into(),
        }
    }

    #[test]
    fn usb_files_are_rendered() {
        let addrs =
            parse_addresses(&["192.0.2.7".into(), "[2001:db8::1]:22".into()], 8822).unwrap();
        let files = usb_files(&key(), FAKE_PUBLIC_KEY, &addrs, 17081, "_sshd", false);
        let get = |p: &str| {
            files
                .iter()
                .find(|f| f.path == format!("Cle-VPN/{p}"))
                .unwrap()
        };
        let sh = get("Demarrer-Mac.command");
        assert!(sh.executable && get("demarrer-linux.sh").content == sh.content);
        assert!(sh
            .content
            .contains("for target in 192.0.2.7@8822 2001:db8::1@22; do"));
        assert!(sh
            .content
            .contains("-R 127.0.0.1:17081 -p \"$2\" -l _sshd -- \"$1\""));
        let cmd = &get("Demarrer-Windows.cmd").content;
        assert!(cmd.contains("(192.0.2.7@8822 2001:db8::1@22)"));
        assert_eq!(cmd.matches('\n').count(), cmd.matches("\r\n").count());
        assert!(!cmd.contains("\r\r"));
        for f in &files {
            for p in ["@ADRESSES@", "@PORT_PROXY@", "@COMPTE@", "@UNE_FOIS@"] {
                assert!(!f.content.contains(p), "{}", f.path);
            }
        }
        assert_eq!(
            get("donnees/hote").content,
            format!("parabellum {FAKE_PUBLIC_KEY}\n")
        );
        assert!(sh.content.contains("once=0\n"));
        assert!(cmd.contains("set \"ONCE=0\"\r\n"));

        let once = usb_files(&key(), FAKE_PUBLIC_KEY, &addrs, 17081, "_sshd", true);
        assert_eq!(once.len(), files.len());
        assert!(once[0].content.contains("once=1\n"));
        assert!(once[2].content.contains("set \"ONCE=1\"\r\n"));
        assert_eq!(once[3].content, format!("{README_ONCE}{README}"));
    }

    #[test]
    fn guest_files_are_rendered() {
        let addrs = parse_addresses(&["192.0.2.7".into()], 8822).unwrap();
        let files = guest_files(&key(), FAKE_PUBLIC_KEY, &addrs, "_sshd");
        let paths = |f: &[VpnKeyFile]| f.iter().map(|f| f.path.clone()).collect::<Vec<_>>();
        let exit = usb_files(&key(), FAKE_PUBLIC_KEY, &addrs, 17081, "_sshd", true);
        assert_eq!(paths(&files), paths(&exit));
        let (sh, cmd) = (&files[0].content, &files[2].content);
        assert!(sh.contains("-L \"127.0.0.1:$port:127.0.0.1:17090\" -p \"$2\" -l _sshd -- \"$1\""));
        assert!(cmd.contains("-L 127.0.0.1:%PORT%:127.0.0.1:17090 -p %3 -l _sshd %2\r\n"));
        for f in &files {
            for p in ["@ADRESSES@", "@PORT_INVITE@", "@COMPTE@"] {
                assert!(!f.content.contains(p), "{}", f.path);
            }
        }
        for launcher in [sh, cmd] {
            assert!(launcher.is_ascii());
            assert!(launcher.contains("192.0.2.7@8822"));
            // Never `ssh -R`, never the usual profile of the person.
            assert!(!launcher.contains(" -R "));
            assert!(launcher.contains("--user-data-dir=") && launcher.contains("-profile"));
        }
    }

    #[tokio::test]
    async fn passphrase_stays_out_of_argv_and_scratch_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        let k = generate_key(sys.as_ref(), d.path(), "secret-pass")
            .await
            .unwrap();
        assert_eq!(k.fingerprint, FAKE_FINGERPRINT);
        assert!(sys
            .calls()
            .iter()
            .all(|(_, a)| a.iter().all(|x| !x.contains("secret"))));
        // An unencrypted key (opens with an empty passphrase) is refused.
        sys.respond(SSH_KEYGEN, &["-y", "-P", ""], 0, FAKE_PUBLIC_KEY, "");
        assert!(generate_key(sys.as_ref(), d.path(), "secret-pass")
            .await
            .is_err());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
        std::fs::create_dir(d.path().join("key-tmp-old")).unwrap();
        remove_stale_scratch(d.path());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }
}
