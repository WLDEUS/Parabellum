//! Files of the dedicated `sshd`, its processes and its log.

use super::guest::GUEST_PORT;
use super::store::{StoredKey, SOCKS_PORTS};
use crate::sys::{SshAccount, System, CMD_TIMEOUT, PS};
use crate::VpnError;
use std::collections::HashSet;
use std::io::{Read, Seek, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const HOST_KEY: &str = "hote";
pub const HOST_KEY_PUB: &str = "hote.pub";
pub const CONFIG: &str = "sshd_config";
pub const AUTHORIZED_KEYS: &str = "authorized_keys";
pub const LOG_FILE: &str = "key-sshd.log";
const MAX_LOG: u64 = 1024 * 1024;
/// Size from which a log that must be kept ([`LogFollower::keep`]) has to be emptied.
pub const MAX_KEPT_LOG: u64 = 8 * MAX_LOG;

pub fn euid() -> u32 {
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    unsafe { libc::geteuid() }
}

fn file_error(path: &Path, e: std::io::Error) -> VpnError {
    VpnError::Failed(format!("{} : {e}", path.display()))
}

/// Create (or re-check) the directory: ours, a real directory, 0711 so that the account only traverses it.
pub fn ensure_dir(dir: &Path) -> Result<(), VpnError> {
    let res = (|| {
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::DirBuilder::new().mode(0o711).create(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let md = std::fs::symlink_metadata(dir)?;
        if !md.is_dir() || md.uid() != euid() {
            return Err(std::io::Error::other("dossier inattendu"));
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711))
    })();
    res.map_err(|e| file_error(dir, e))
}

/// Atomic write (new file, then rename: a link at `path` is replaced, never followed). `reader`: group that
/// may read it, the owner staying the daemon.
pub fn write_file(
    path: &Path,
    content: &str,
    mode: u32,
    reader: Option<u32>,
) -> Result<(), VpnError> {
    let tmp = path.with_extension("tmp");
    let res = (|| {
        crate::fsutil::remove(&tmp)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        if let Some(gid) = reader {
            std::os::unix::fs::fchown(&f, None, Some(gid))?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    res.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        file_error(path, e)
    })
}

/// A file only `sshd` reads (host key, accepted keys). As root it stays ours, so that a compromised `sshd`
/// cannot change who gets in, and the account's group reads it.
pub fn write_for_sshd(path: &Path, content: &str, account: &SshAccount) -> Result<(), VpnError> {
    if account.dedicated && euid() == 0 {
        write_file(path, content, 0o440, Some(account.gid))
    } else {
        write_file(path, content, 0o400, None)
    }
}

/// `YYYYMMDDHHMMSSZ` (UTC), for `expiry-time`.
fn utc_stamp(ts: i64) -> String {
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    // Gregorian date from a day count (years starting in March, 400-year eras).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Never permitted by `sshd_config`. Without `permitopen` / `permitlisten`, a key may do all that the
/// configuration permits: this value is how one of them is denied.
const NOWHERE: &str = "127.0.0.1:1";

/// One line per accepted key: an exit key only opens its own local port, a guest key only connects to the proxy of
/// the guests. `sshd` checks the expiry too, in case the daemon is late (sleep, crash).
pub fn authorized_keys<'a>(keys: impl Iterator<Item = &'a StoredKey>) -> String {
    keys.map(|k| {
        let (listen, open) = if k.is_guest() {
            (NOWHERE.to_string(), format!("127.0.0.1:{GUEST_PORT}"))
        } else {
            (format!("127.0.0.1:{}", k.socks_port), NOWHERE.to_string())
        };
        format!(
            "restrict,port-forwarding,permitlisten=\"{listen}\",permitopen=\"{open}\",expiry-time=\"{}\",command=\"/usr/bin/false\" {}\n",
            utc_stamp(k.expires_at),
            k.public_key
        )
    })
    .collect()
}

/// `None` when a path cannot be quoted safely. The same whatever the keys, except that connections to the proxy of
/// the guests are only possible while a guest key may log in (`guests`): the rights of each key are in
/// `authorized_keys`, read again at each login, so that a key comes or goes without a restart.
pub fn config(dir: &Path, account: &str, port: u16, guests: bool) -> Option<String> {
    let quoted = |name: &str| {
        let p = dir.join(name).to_str()?.to_string();
        (!p.chars().any(|c| c.is_control() || matches!(c, '"' | '\\'))).then(|| format!("\"{p}\""))
    };
    let host_key = quoted(HOST_KEY)?;
    // This option expands % sequences.
    let authorized = quoted(AUTHORIZED_KEYS)?.replace('%', "%%");
    let listen: Vec<String> = SOCKS_PORTS.map(|p| format!("127.0.0.1:{p}")).collect();
    let listen = listen.join(" ");
    let (forwarding, open) = if guests {
        ("yes", format!("127.0.0.1:{GUEST_PORT}"))
    } else {
        ("remote", "none".to_string())
    };
    Some(format!(
        "# Generated by Parabellum, overwritten at each change.\n\
         Port {port}\n\
         HostKey {host_key}\n\
         AuthorizedKeysFile {authorized}\n\
         PidFile none\n\
         UsePAM no\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PubkeyAuthentication yes\n\
         AuthenticationMethods publickey\n\
         AllowUsers {account}\n\
         AllowTcpForwarding {forwarding}\n\
         GatewayPorts no\n\
         PermitOpen {open}\n\
         PermitListen {listen}\n\
         AllowStreamLocalForwarding no\n\
         AllowAgentForwarding no\n\
         X11Forwarding no\n\
         PermitTunnel no\n\
         PermitTTY no\n\
         PermitUserRC no\n\
         PermitUserEnvironment no\n\
         MaxSessions 0\n\
         MaxAuthTries 3\n\
         LoginGraceTime 20\n\
         MaxStartups 4:50:10\n\
         ClientAliveInterval 10\n\
         ClientAliveCountMax 3\n\
         TCPKeepAlive no\n\
         Compression no\n\
         LogLevel INFO\n\
         StrictModes yes\n"
    ))
}

// ---------------------------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    pid: i32,
    ppid: i32,
    uid: u32,
    command: String,
}

/// `sshd …`, `/usr/sbin/sshd …`, `sshd: …`, and `sshd-session` of recent OpenSSH versions.
fn is_sshd(command: &str) -> bool {
    let exe = command.split_whitespace().next().unwrap_or_default();
    exe.rsplit('/')
        .next()
        .is_some_and(|n| n.starts_with("sshd"))
}

fn parse_ps(out: &str) -> Vec<Process> {
    out.lines()
        .filter_map(|l| {
            let mut rest = l.trim_start();
            let mut field = || {
                let (v, r) = rest.split_once(char::is_whitespace)?;
                rest = r.trim_start();
                Some(v)
            };
            let (pid, ppid, uid) = (field()?, field()?, field()?);
            Some(Process {
                pid: pid.parse().ok()?,
                ppid: ppid.parse().ok()?,
                uid: uid.parse().ok()?,
                command: rest.to_string(),
            })
        })
        .collect()
}

const PS_FORMAT: &str = "pid=,ppid=,uid=,command=";

async fn ps(sys: &dyn System, select: &[&str]) -> Result<Vec<Process>, String> {
    let mut args = select.to_vec();
    args.extend(["-ww", "-o", PS_FORMAT]);
    let out = sys.run(PS, &args, CMD_TIMEOUT).await?;
    // Exit code 1 without a message: no process selected.
    if !out.success() && !(out.status == Some(1) && out.stderr.trim().is_empty()) {
        return Err(format!("ps : {}", out.stderr.trim()));
    }
    Ok(parse_ps(&out.stdout))
}

/// Those of `known` (or any other process of ours) still running once the listener is gone: sessions are then
/// re-parented and, without a dedicated account, only recognised by their pid.
pub async fn alive(
    sys: &dyn System,
    account: &SshAccount,
    known: &HashSet<i32>,
    config: &Path,
) -> Result<HashSet<i32>, String> {
    let mut left = processes(sys, account, None, config).await?;
    if !account.dedicated {
        left.extend(
            ps(sys, &["-ax"])
                .await?
                .iter()
                .filter(|p| known.contains(&p.pid) && p.uid == account.uid && is_sshd(&p.command))
                .map(|p| p.pid),
        );
    }
    Ok(left)
}

/// Running processes of our `sshd`: the listener and one or two per connection, which outlive it.
///
/// With a dedicated account: every `sshd` of that account, except the short-lived children of the system's
/// own root `sshd` (macOS Remote Login uses the same account before authentication). Otherwise: `listener`
/// (pid), any `sshd` started with `config`, and their descendants.
pub async fn processes(
    sys: &dyn System,
    account: &SshAccount,
    listener: Option<i32>,
    config: &Path,
) -> Result<HashSet<i32>, String> {
    if !account.dedicated {
        let all = ps(sys, &["-ax"]).await?;
        return Ok(descendants(&all, account.uid, listener, config));
    }
    // Only that account's processes: other users cannot inflate the output.
    let mine = ps(sys, &["-U", &account.uid.to_string()]).await?;
    let mut ours = HashSet::new();
    for p in mine
        .iter()
        .filter(|p| p.pid > 1 && p.uid == account.uid && is_sshd(&p.command))
    {
        let known_parent = p.ppid <= 1 || mine.iter().any(|o| o.pid == p.ppid);
        let system = !known_parent
            && ps(sys, &["-p", &p.ppid.to_string()])
                .await?
                .iter()
                .any(|o| o.pid == p.ppid && o.uid == 0 && is_sshd(&o.command));
        if !system {
            ours.insert(p.pid);
        }
    }
    Ok(ours)
}

fn descendants(all: &[Process], uid: u32, listener: Option<i32>, config: &Path) -> HashSet<i32> {
    let config = config.to_string_lossy();
    let sshd: Vec<&Process> = all
        .iter()
        .filter(|p| p.pid > 1 && p.uid == uid && is_sshd(&p.command))
        .collect();
    let mut found: HashSet<i32> = sshd
        .iter()
        .filter(|p| Some(p.pid) == listener || p.command.contains(config.as_ref()))
        .map(|p| p.pid)
        .collect();
    loop {
        let before = found.len();
        for p in &sshd {
            if found.contains(&p.ppid) {
                found.insert(p.pid);
            }
        }
        if found.len() == before {
            return found;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------------------------

/// Reads what `sshd` appended to its log since the last call.
#[derive(Debug, Default)]
pub struct LogFollower {
    offset: u64,
    /// The log is the only proof that a one-time key was used: neither empty it nor skip a part of it.
    pub keep: bool,
}

impl LogFollower {
    pub fn is_full(&self) -> bool {
        self.offset > MAX_KEPT_LOG
    }

    /// Make sure the log exists (0600) and start after what it already holds.
    pub fn restart(&mut self, path: &Path) -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let len = f.metadata()?.len();
        if self.keep && len > MAX_KEPT_LOG {
            return Err(std::io::Error::other("journal plein"));
        }
        if !self.keep && len > MAX_LOG / 2 {
            f.set_len(0)?;
        } else if len > 0 {
            // A line cut short (full disk, crash) must not swallow the next one.
            let mut last = [0u8; 1];
            f.seek(std::io::SeekFrom::End(-1))?;
            f.read_exact(&mut last)?;
            if last != *b"\n" {
                f.write_all(b"\n")?;
            }
        }
        if !self.keep {
            self.offset = f.metadata()?.len();
        }
        Ok(())
    }

    /// Complete new lines about logins and their end. The log is emptied once it exceeds 1 MiB (`sshd`
    /// appends, so it goes on from the start), unless it must be kept.
    pub fn new_lines(&mut self, path: &Path) -> std::io::Result<Vec<String>> {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let len = f.metadata()?.len();
        // Ours only once everything is read: an error must not skip a line.
        let mut offset = if len < self.offset { 0 } else { self.offset };
        let mut lines = Vec::new();
        // Bounded even if someone fills the log faster than we read it, and never short of what it held.
        while offset < len {
            f.seek(std::io::SeekFrom::Start(offset))?;
            let mut buf = Vec::new();
            (&mut f).take(MAX_LOG).read_to_end(&mut buf)?;
            let end = match buf.iter().rposition(|b| *b == b'\n') {
                Some(i) => i + 1,
                // A "line" of 1 MiB is no sshd message.
                None if buf.len() as u64 == MAX_LOG => buf.len(),
                None => break,
            };
            offset += end as u64;
            lines.extend(
                String::from_utf8_lossy(&buf[..end])
                    .lines()
                    .filter(|l| l.starts_with(ACCEPTED) || ENDED.iter().any(|e| l.starts_with(e)))
                    .map(str::to_string),
            );
        }
        self.offset = offset;
        // A failure is not one of reading: tried again at the next call.
        if !self.keep && self.offset > MAX_LOG && f.set_len(0).is_ok() {
            self.offset = 0;
        }
        Ok(lines)
    }
}

const ACCEPTED: &str = "Accepted publickey for ";
/// End of an authenticated session. A lost connection may leave no line at all.
const ENDED: [&str; 2] = [
    "Disconnected from user ",
    "Timeout, client not responding from user ",
];

/// Fingerprint of the key of a successful login. The whole line must match: other messages quote
/// names chosen by the client.
pub fn parse_accepted(line: &str, account: &str) -> Option<String> {
    parse_login(line, account).map(|(fingerprint, _)| fingerprint)
}

/// Address and port as logged; a link-local IPv6 address comes with its interface (`fe80::1%en0`).
fn parse_peer(ip: &str, port: &str) -> Option<SocketAddr> {
    let ip = ip.split_once('%').map_or(ip, |(ip, _)| ip);
    Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
}

/// Same, with the remote address and port of the connection. An address that cannot be read does not hide the login.
pub fn parse_login(line: &str, account: &str) -> Option<(String, Option<SocketAddr>)> {
    let rest = line
        .strip_prefix(ACCEPTED)?
        .strip_prefix(account)?
        .strip_prefix(" from ")?;
    let f: Vec<&str> = rest.trim_end().split(' ').collect();
    let [ip, "port", port, "ssh2:", "ED25519", fingerprint] = f[..] else {
        return None;
    };
    let peer = parse_peer(ip, port);
    super::create::is_fingerprint(fingerprint).then(|| (fingerprint.to_string(), peer))
}

/// Remote address and port of a session that is over. The whole line must match too.
pub fn parse_ended(line: &str, account: &str) -> Option<SocketAddr> {
    let rest = ENDED
        .iter()
        .find_map(|e| line.strip_prefix(e))?
        .strip_prefix(account)?
        .strip_prefix(' ')?;
    let f: Vec<&str> = rest.trim_end().split(' ').collect();
    let [ip, "port", port] = f[..] else {
        return None;
    };
    parse_peer(ip, port)
}

/// Why `sshd` stopped, from the end of its log.
pub fn exit_reason(path: &Path, port: u16) -> String {
    let mut tail = Vec::new();
    let _ = std::fs::File::open(path).and_then(|mut f| {
        let len = f.metadata()?.len();
        f.seek(std::io::SeekFrom::Start(len.saturating_sub(2048)))?;
        f.take(2048).read_to_end(&mut tail)
    });
    let text = String::from_utf8_lossy(&tail);
    let last: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect();
    if last.iter().any(|l| l.contains("Address already in use")) {
        return format!("le port {port} est déjà utilisé par un autre programme");
    }
    last.first()
        .unwrap_or(&"arrêt inattendu")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeSystem, FAKE_FINGERPRINT, FAKE_PUBLIC_KEY};
    use crate::vpnkey::store::tests::key;

    #[test]
    fn generated_files() {
        let k = key("0000000a", 17081, 9);
        assert_eq!(
            authorized_keys([&k].into_iter()),
            format!(
                "restrict,port-forwarding,permitlisten=\"127.0.0.1:17081\",permitopen=\"127.0.0.1:1\",expiry-time=\"19700101000009Z\",command=\"/usr/bin/false\" {FAKE_PUBLIC_KEY}\n"
            )
        );
        let mut guest = k.clone();
        guest.kind = pb_core::model::VpnKeyKind::Guest;
        assert_eq!(
            authorized_keys([&guest].into_iter()),
            format!(
                "restrict,port-forwarding,permitlisten=\"127.0.0.1:1\",permitopen=\"127.0.0.1:17090\",expiry-time=\"19700101000009Z\",command=\"/usr/bin/false\" {FAKE_PUBLIC_KEY}\n"
            )
        );
        let c = config(Path::new("/a b/100%"), "_sshd", 8822, false).unwrap();
        for l in [
            "Port 8822",
            "HostKey \"/a b/100%/hote\"",
            "AuthorizedKeysFile \"/a b/100%%/authorized_keys\"",
            "PermitListen 127.0.0.1:17080 127.0.0.1:17081 127.0.0.1:17082 127.0.0.1:17083 \
             127.0.0.1:17084 127.0.0.1:17085 127.0.0.1:17086 127.0.0.1:17087",
            "AllowUsers _sshd",
            "MaxSessions 0",
            "AllowTcpForwarding remote",
            "PermitOpen none",
        ] {
            assert!(c.lines().any(|x| x == l), "{l}\n{c}");
        }
        let with_guests = config(Path::new("/a b/100%"), "_sshd", 8822, true).unwrap();
        let changed: Vec<&str> = (with_guests.lines())
            .filter(|l| !c.lines().any(|x| x == *l))
            .collect();
        assert_eq!(
            changed,
            ["AllowTcpForwarding yes", "PermitOpen 127.0.0.1:17090"]
        );
        assert_eq!(config(Path::new("/a\"b"), "_sshd", 1, false), None);
        assert_eq!(config(Path::new("/a\nb"), "_sshd", 1, false), None);
    }

    #[test]
    fn utc_stamps() {
        for (ts, want) in [
            (0, "19700101000000Z"),
            (951_782_399, "20000228235959Z"),
            (951_782_400, "20000229000000Z"),
            (1_798_761_599, "20261231235959Z"),
            (4_107_542_400, "21000301000000Z"),
            (253_402_300_799, "99991231235959Z"),
        ] {
            assert_eq!(utc_stamp(ts), want);
        }
    }

    #[test]
    fn write_replaces_links() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("k");
        ensure_dir(&dir).unwrap();
        ensure_dir(&dir).unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "x").unwrap();
        for n in ["authorized_keys", "authorized_keys.tmp"] {
            std::os::unix::fs::symlink(&victim, dir.join(n)).unwrap();
        }
        write_file(&dir.join(AUTHORIZED_KEYS), "new", 0o400, None).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "x");
        let md = std::fs::symlink_metadata(dir.join(AUTHORIZED_KEYS)).unwrap();
        assert!(md.is_file());
        assert_eq!(md.mode() & 0o777, 0o400);
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(ensure_dir(&link).is_err());
    }

    #[test]
    fn accepted_lines() {
        let ok = format!(
            "Accepted publickey for _sshd from 192.0.2.9 port 5555 ssh2: ED25519 {FAKE_FINGERPRINT}"
        );
        assert_eq!(
            parse_accepted(&format!("{ok}\r"), "_sshd"),
            Some(FAKE_FINGERPRINT.into())
        );
        assert_eq!(parse_accepted(&ok, "root"), None);
        assert_eq!(parse_accepted(&format!("x {ok}"), "_sshd"), None);
        assert_eq!(parse_accepted(&format!("{ok} x"), "_sshd"), None);
        let peer = |ip: &str| {
            parse_login(&ok.replace("192.0.2.9", ip), "_sshd")
                .unwrap()
                .1
        };
        assert_eq!(peer("fe80::1%en0"), "[fe80::1]:5555".parse().ok());
        assert_eq!(peer("UNKNOWN"), None);
        // A user name imitating the message does not start the line.
        assert_eq!(
            parse_accepted(
                &format!("Invalid user {ok} from 203.0.113.1 port 1"),
                "_sshd"
            ),
            None
        );
    }

    #[test]
    fn ended_lines() {
        let peer = Some("192.0.2.9:5555".parse().unwrap());
        for l in [
            "Disconnected from user _sshd 192.0.2.9 port 5555\r",
            "Timeout, client not responding from user _sshd 192.0.2.9 port 5555",
        ] {
            assert_eq!(parse_ended(l, "_sshd"), peer);
            assert_eq!(parse_ended(l, "root"), None);
            assert_eq!(parse_ended(&format!("{l} [preauth]"), "_sshd"), None);
            assert_eq!(parse_ended(&format!("x {l}"), "_sshd"), None);
        }
    }

    #[test]
    fn a_kept_log_is_neither_emptied_nor_skipped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(LOG_FILE);
        let noise = "noise noise\n".repeat(200_000);
        std::fs::write(&p, format!("Accepted publickey for a\n{noise}Accepted pub")).unwrap();
        let mut l = LogFollower {
            keep: true,
            ..Default::default()
        };
        assert_eq!(l.new_lines(&p).unwrap(), ["Accepted publickey for a"]);
        l.restart(&p).unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"Accepted publickey for b\n").unwrap();
        assert_eq!(l.new_lines(&p).unwrap(), ["Accepted publickey for b"]);
        assert!(!l.is_full());
        f.write_all(noise.repeat(4).as_bytes()).unwrap();
        l.new_lines(&p).unwrap();
        assert!(l.is_full());
        assert!(l.restart(&p).is_err());
        l.keep = false;
        l.restart(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
        assert!(!l.is_full());
    }

    #[test]
    fn log_is_followed_and_capped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(LOG_FILE);
        std::fs::write(&p, "Accepted publickey for old\n").unwrap();
        let append = |s: &str| {
            let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(s.as_bytes()).unwrap();
        };
        let mut l = LogFollower::default();
        l.restart(&p).unwrap();
        assert!(l.new_lines(&p).unwrap().is_empty());
        append("Accepted publickey for a\r\nnoise\nAccepted publickey for b");
        assert_eq!(l.new_lines(&p).unwrap(), ["Accepted publickey for a"]);
        append("c\n");
        assert_eq!(l.new_lines(&p).unwrap(), ["Accepted publickey for bc"]);
        append(&"noise noise\n".repeat(200_000));
        append("Accepted publickey for d\n");
        assert_eq!(l.new_lines(&p).unwrap(), ["Accepted publickey for d"]);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
        append("error: Bind to port 9 on 0.0.0.0 failed: Address already in use.\r\nfatal: Cannot bind any address.\r\n");
        assert!(l.new_lines(&p).unwrap().is_empty());
        assert!(exit_reason(&p, 9).contains("port 9 est déjà utilisé"));
        append("fatal: b\x1bad\n\n\n\n");
        assert_eq!(exit_reason(&d.path().join("none"), 9), "arrêt inattendu");
    }

    #[test]
    fn own_processes_without_a_dedicated_account() {
        let all = parse_ps(
            "  1     0     0 /sbin/launchd\n\
             \x20 10     1   501 sshd: /usr/sbin/sshd -D -e -f /k/sshd_config [listener] 0 of 4-10 startups\n\
             \x20 11    10   501 sshd: me [priv]\n\
             \x20 12    11   501 sshd: me@notty\n\
             \x20 13    10   501 /bin/sh -c x\n\
             \x20 14     1   501 vim /k/sshd_config\n\
             \x20 15     1   501 sshd: me@notty\n\
             \x20 16    10     0 sshd: other\n",
        );
        assert_eq!(all.len(), 8);
        let c = Path::new("/k/sshd_config");
        let want: HashSet<i32> = [10, 11, 12].into();
        assert_eq!(descendants(&all, 501, None, c), want);
        assert_eq!(descendants(&all, 501, Some(10), Path::new("/other")), want);
        assert!(!is_sshd("[sshd] <defunct>"));
        assert!(is_sshd("/usr/libexec/sshd-session -R"));
    }

    #[tokio::test]
    async fn remote_login_of_the_system_is_left_alone() {
        let sys = FakeSystem::macos();
        sys.dedicated
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let account = sys.ssh_account().unwrap();
        let uid = account.uid;
        sys.respond(
            PS,
            &["-U"],
            0,
            &format!(
                " 20 1 {uid} /usr/sbin/sshd -D\n 21 20 {uid} sshd: _sshd@notty\n\
                 22 1 {uid} sshd: _sshd@notty\n 23 90 {uid} sshd: bob [net]\n 24 91 {uid} sshd: x\n"
            ),
            "",
        );
        sys.respond(PS, &["-p", "90"], 0, " 90 1 0 sshd: bob [priv]\n", "");
        sys.respond(PS, &["-p", "91"], 0, " 91 1 501 sshd: fake\n", "");
        let got = processes(sys.as_ref(), &account, None, Path::new("/c"))
            .await
            .unwrap();
        assert_eq!(got, [20, 21, 22, 24].into());
        sys.respond(PS, &["-U"], 1, "", "");
        assert!(processes(sys.as_ref(), &account, None, Path::new("/c"))
            .await
            .unwrap()
            .is_empty());
        sys.respond(PS, &["-U"], 1, "", "ps: error");
        assert!(processes(sys.as_ref(), &account, None, Path::new("/c"))
            .await
            .is_err());
    }
}
