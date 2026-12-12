//! clamd client: `zINSTREAM` over a Unix socket.
//!
//! The daemon starts `clamd` on demand (unprivileged, sandboxed, see `pb-daemon/src/clamd.rs`) and
//! unloads it after a few idle minutes; the engine only streams file bytes to it. clamd never opens a
//! path, so it needs no access to the user's files, and its signature database is loaded once instead
//! of once per `clamscan` batch.
//!
//! Protocol (`clamd(8)`, "z" commands are NUL-terminated both ways): send `zINSTREAM\0`, then chunks
//! `<u32 big-endian length><bytes>`, then a zero-length chunk; the reply is `stream: OK`,
//! `stream: <signature> FOUND` or `<message> ERROR`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const CHUNK: usize = 256 * 1024;
const MAX_REPLY: usize = 64 * 1024;
/// Per read / write on the socket: a stuck clamd fails the file instead of the whole scan.
const IO_TIMEOUT: Duration = Duration::from_secs(120);

/// Result of streaming one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdVerdict {
    Clean,
    Found(String),
}

fn connect(socket: &Path) -> Result<UnixStream, String> {
    let s =
        UnixStream::connect(socket).map_err(|e| format!("clamd: connexion impossible : {e}"))?;
    s.set_read_timeout(Some(IO_TIMEOUT)).ok();
    s.set_write_timeout(Some(IO_TIMEOUT)).ok();
    Ok(s)
}

fn read_reply(s: &mut UnixStream) -> Result<String, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s
            .read(&mut buf)
            .map_err(|e| format!("clamd: lecture : {e}"))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.contains(&0) || out.len() > MAX_REPLY {
            break;
        }
    }
    if let Some(i) = out.iter().position(|b| *b == 0) {
        out.truncate(i);
    }
    out.truncate(MAX_REPLY);
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

/// `zPING` → `PONG`.
pub fn ping(socket: &Path) -> bool {
    let Ok(mut s) = connect(socket) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"zPING\0").is_ok() && read_reply(&mut s).is_ok_and(|r| r == "PONG")
}

/// `zVERSION`, e.g. `ClamAV 1.4.1/27470/Sat Dec 12 09:26:35 2026`.
pub fn version(socket: &Path) -> Option<String> {
    let mut s = connect(socket).ok()?;
    s.write_all(b"zVERSION\0").ok()?;
    read_reply(&mut s).ok().filter(|v| v.starts_with("ClamAV"))
}

/// Parses an INSTREAM reply.
pub fn parse_reply(reply: &str) -> Result<ClamdVerdict, String> {
    let r = reply.trim();
    if let Some(rest) = r.strip_suffix(" FOUND") {
        // `stream: Eicar-Signature` (older clamd: `stream: Eicar-Signature(hash:size)`).
        let name = rest.rsplit_once(": ").map_or(rest, |(_, n)| n).trim();
        let name = name.split('(').next().unwrap_or(name).trim();
        if name.is_empty() || name.len() > 256 || name.chars().any(|c| c.is_control()) {
            return Err(format!("clamd: réponse invalide : {r}"));
        }
        return Ok(ClamdVerdict::Found(name.to_string()));
    }
    if r.ends_with(": OK") || r == "OK" {
        return Ok(ClamdVerdict::Clean);
    }
    Err(format!(
        "clamd: {}",
        r.strip_suffix(" ERROR")
            .unwrap_or(r)
            .chars()
            .take(200)
            .collect::<String>()
    ))
}

/// Streams `path` to clamd, at most `max_bytes` (clamd's `StreamMaxLength`, set by the daemon to the
/// engine's size limit). Returns the verdict and whether the file was cut.
pub fn scan_file(
    socket: &Path,
    path: &Path,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> Result<(ClamdVerdict, bool), String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("clamd: {e}"))?;
    scan_reader(socket, &mut f, max_bytes, cancel)
}

/// [`scan_file`] on any reader.
pub fn scan_reader(
    socket: &Path,
    r: &mut dyn Read,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> Result<(ClamdVerdict, bool), String> {
    let mut s = connect(socket)?;
    s.write_all(b"zINSTREAM\0")
        .map_err(|e| format!("clamd: écriture : {e}"))?;
    let mut buf = vec![0u8; CHUNK];
    let mut sent: u64 = 0;
    let mut truncated = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let room = max_bytes.saturating_sub(sent);
        if room == 0 {
            // Anything left? Then the file is longer than the limit.
            let mut one = [0u8; 1];
            truncated = r.read(&mut one).map(|n| n > 0).unwrap_or(false);
            break;
        }
        let want = (CHUNK as u64).min(room) as usize;
        let n = match r.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("clamd: lecture du fichier : {e}")),
        };
        s.write_all(&(n as u32).to_be_bytes())
            .and_then(|_| s.write_all(&buf[..n]))
            .map_err(|e| format!("clamd: écriture : {e}"))?;
        sent += n as u64;
    }
    s.write_all(&0u32.to_be_bytes())
        .map_err(|e| format!("clamd: écriture : {e}"))?;
    let reply = read_reply(&mut s)?;
    Ok((parse_reply(&reply)?, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn replies() {
        assert_eq!(parse_reply("stream: OK"), Ok(ClamdVerdict::Clean));
        assert_eq!(
            parse_reply("stream: Eicar-Test-Signature FOUND"),
            Ok(ClamdVerdict::Found("Eicar-Test-Signature".into()))
        );
        assert_eq!(
            parse_reply("stream: Osx.Trojan.Amos-1(abc:12) FOUND"),
            Ok(ClamdVerdict::Found("Osx.Trojan.Amos-1".into()))
        );
        assert!(parse_reply("INSTREAM size limit exceeded. ERROR").is_err());
        assert!(parse_reply("stream: \u{7} FOUND").is_err());
        assert!(parse_reply("").is_err());
    }

    /// A fake clamd that checks the framing and flags any stream containing `EVIL`.
    fn fake_clamd(dir: &Path) -> std::path::PathBuf {
        let sock = dir.join("clamd.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { break };
                let mut cmd = [0u8; 10];
                if c.read_exact(&mut cmd).is_err() {
                    continue;
                }
                if &cmd == b"zINSTREAM\0" {
                    let mut data = Vec::new();
                    loop {
                        let mut len = [0u8; 4];
                        c.read_exact(&mut len).unwrap();
                        let n = u32::from_be_bytes(len) as usize;
                        if n == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; n];
                        c.read_exact(&mut chunk).unwrap();
                        data.extend_from_slice(&chunk);
                    }
                    let found = data.windows(4).any(|w| w == b"EVIL");
                    let reply: &[u8] = if found {
                        b"stream: Test.Evil FOUND\0"
                    } else {
                        b"stream: OK\0"
                    };
                    c.write_all(reply).unwrap();
                } else if cmd.starts_with(b"zPING\0") {
                    c.write_all(b"PONG\0").unwrap();
                }
            }
        });
        sock
    }

    #[test]
    fn streams_and_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let sock = fake_clamd(dir.path());
        let no = AtomicBool::new(false);
        let mut big = vec![b'a'; 600 * 1024];
        big.extend_from_slice(b"EVIL");
        let r = scan_reader(&sock, &mut big.as_slice(), u64::MAX, &no).unwrap();
        assert_eq!(r, (ClamdVerdict::Found("Test.Evil".into()), false));
        // Cut before the marker.
        let r = scan_reader(&sock, &mut big.as_slice(), 1024, &no).unwrap();
        assert_eq!(r, (ClamdVerdict::Clean, true));
        let f = dir.path().join("clean.bin");
        std::fs::write(&f, b"hello").unwrap();
        assert_eq!(
            scan_file(&sock, &f, 1 << 20, &no).unwrap(),
            (ClamdVerdict::Clean, false)
        );
        let yes = AtomicBool::new(true);
        assert!(scan_file(&sock, &f, 1 << 20, &yes).is_err());
    }

    #[test]
    fn missing_socket() {
        assert!(!ping(Path::new("/nonexistent/clamd.sock")));
        let no = AtomicBool::new(false);
        assert!(scan_file(
            Path::new("/nonexistent/clamd.sock"),
            Path::new("/etc/hosts"),
            10,
            &no
        )
        .is_err());
    }
}
