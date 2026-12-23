//! clamd client: `zFILDES` (open descriptor passed to clamd), `zINSTREAM` as the fallback.
//!
//! The daemon starts `clamd` on demand (unprivileged, sandboxed, see `pb-daemon/src/clamd.rs`) and
//! unloads it after a few idle minutes. The engine opens each file itself, read-only, and hands clamd
//! the descriptor: clamd never opens a user file by path, so it needs no access to them, and its
//! signature database is loaded once instead of once per `clamscan` batch.
//!
//! Why not `INSTREAM` for everything: clamd writes every streamed byte to a temporary file before it
//! scans it, through a `PATH_MAX + 8` buffer (1032 bytes on macOS), so a full scan rewrites the whole
//! disk in 1 KB writes on a single thread. With `FILDES` it reads the file directly.
//!
//! Still streamed ([`must_stream`]):
//! - a file longer than the limit: `FILDES` would skip it silently (`MaxFileSize`), the stream has its
//!   first `max_bytes` scanned;
//! - a RAR archive: libclamav's unrar reopens the archive by the path it finds from the descriptor;
//! - everything, when clamd cannot receive descriptors (see [`FILDES_MAX_FAILURES`]).
//!
//! Protocol (`clamd(8)`, "z" commands are NUL-terminated both ways): `zFILDES\0`, then one byte
//! carrying the descriptor as `SCM_RIGHTS`; or `zINSTREAM\0`, then chunks `<u32 big-endian
//! length><bytes>`, then a zero-length chunk. The reply is `<name>: OK`, `<name>: <signature> FOUND`
//! or `<message> ERROR`, with `<name>` = `fd[N]` or `stream`.

use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

/// Largest file clamd really scans (MB): above 2 GiB libclamav answers OK without reading anything. The
/// daemon gives clamd at most this limit, and [`scan_file`] never goes past it.
pub const MAX_FILE_MB: u64 = 2047;
const CHUNK: usize = 256 * 1024;
const MAX_REPLY: usize = 64 * 1024;
/// Per read / write on the socket: a stuck clamd fails the file instead of the whole scan.
const IO_TIMEOUT: Duration = Duration::from_secs(120);
/// After this many files in a row that clamd refused as descriptors but accepted as streams (built
/// without descriptor passing, sandbox that forbids it), this process only streams.
const FILDES_MAX_FAILURES: u32 = 3;
static FILDES_FAILURES: AtomicU32 = AtomicU32::new(0);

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

/// Parses a scan reply (`FILDES` or `INSTREAM`).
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

/// Has clamd scan `path`, at most its first `max_bytes` (clamd's `MaxFileSize` / `StreamMaxLength`, set
/// by the daemon to the engine's size limit). Returns the verdict and whether the file was cut.
pub fn scan_file(
    socket: &Path,
    path: &Path,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> Result<(ClamdVerdict, bool), String> {
    scan_file_with(socket, path, max_bytes, cancel, &FILDES_FAILURES)
}

fn scan_file_with(
    socket: &Path,
    path: &Path,
    max_bytes: u64,
    cancel: &AtomicBool,
    failures: &AtomicU32,
) -> Result<(ClamdVerdict, bool), String> {
    if max_bytes > MAX_FILE_MB << 20
        && std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_FILE_MB << 20)
    {
        tracing::warn!(path = %path.display(), "clamd: only the first {MAX_FILE_MB} MB are scanned");
    }
    let max_bytes = max_bytes.min(MAX_FILE_MB << 20);
    let mut f = std::fs::File::open(path).map_err(|e| format!("clamd: {e}"))?;
    if failures.load(Ordering::Relaxed) >= FILDES_MAX_FAILURES || must_stream(&f, max_bytes) {
        return scan_reader(socket, &mut f, max_bytes, cancel);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    match scan_fd(socket, &f) {
        Ok(v) => {
            failures.store(0, Ordering::Relaxed);
            Ok((v, false))
        }
        Err(FdError::Scan(e)) => Err(e),
        Err(FdError::NotPassed(why)) => {
            // clamd's copy of the descriptor shares our position in the file.
            f.rewind().map_err(|e| format!("clamd: {e}"))?;
            let r = scan_reader(socket, &mut f, max_bytes, cancel)?;
            if failures.fetch_add(1, Ordering::Relaxed) + 1 == FILDES_MAX_FAILURES {
                tracing::warn!(reason = %why, "clamd does not take file descriptors: files are streamed (slower, writes a copy of each file)");
            }
            Ok(r)
        }
    }
}

/// Files that cannot go through `FILDES` (see the module documentation).
fn must_stream(f: &std::fs::File, max_bytes: u64) -> bool {
    let Ok(m) = f.metadata() else {
        return true;
    };
    if !m.is_file() || m.len() > max_bytes {
        return true;
    }
    let mut head = [0u8; 4];
    match f.read_exact_at(&mut head, 0) {
        Ok(()) => &head == b"Rar!",
        // Shorter than four bytes: not an archive. Any other error: let the stream report it.
        Err(e) => e.kind() != std::io::ErrorKind::UnexpectedEof,
    }
}

enum FdError {
    /// clamd did not get the descriptor, or went away before answering: worth a stream.
    NotPassed(String),
    /// clamd got the file and could not scan it, or is stuck: a stream would end the same way.
    Scan(String),
}

/// `zFILDES` on an open file.
fn scan_fd(socket: &Path, f: &std::fs::File) -> Result<ClamdVerdict, FdError> {
    let mut s = connect(socket).map_err(FdError::Scan)?;
    s.write_all(b"zFILDES\0")
        .and_then(|_| send_fd(&s, f))
        .map_err(|e| FdError::NotPassed(format!("clamd: envoi du descripteur : {e}")))?;
    let started = std::time::Instant::now();
    let reply = read_reply(&mut s).map_err(|e| {
        if started.elapsed() >= IO_TIMEOUT {
            FdError::Scan(e)
        } else {
            FdError::NotPassed(e)
        }
    })?;
    // A scan reply names the descriptor (`fd[12]: …`); anything else is a protocol refusal.
    if !reply.starts_with("fd[") {
        return Err(FdError::NotPassed(format!(
            "clamd: {}",
            reply.chars().take(200).collect::<String>()
        )));
    }
    parse_reply(&reply).map_err(FdError::Scan)
}

/// Sends one byte with `f`'s descriptor attached (`SCM_RIGHTS`). clamd gets its own copy of the
/// descriptor, read-only like ours.
fn send_fd(s: &UnixStream, f: &std::fs::File) -> std::io::Result<()> {
    const FD_LEN: u32 = std::mem::size_of::<libc::c_int>() as u32;
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // `u64` elements: the buffer must be aligned like a `cmsghdr`. 64 bytes hold CMSG_SPACE(4) on
    // every target (24 on Linux, 16 on macOS).
    let mut control = [0u64; 8];
    // SAFETY: a zeroed msghdr is valid (null pointers, zero lengths).
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `control` is large enough and aligned for one header and one int, so CMSG_FIRSTHDR is
    // not null and every write stays inside it; all pointers outlive the sendmsg call.
    let n = unsafe {
        msg.msg_controllen = libc::CMSG_SPACE(FD_LEN) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(FD_LEN) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), f.as_raw_fd());
        loop {
            let n = libc::sendmsg(s.as_raw_fd(), &msg, 0);
            if n >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break n;
            }
        }
    };
    match n {
        1 => Ok(()),
        n if n < 0 => Err(std::io::Error::last_os_error()),
        _ => Err(std::io::ErrorKind::WriteZero.into()),
    }
}

/// Streams a reader to clamd (`INSTREAM`), at most `max_bytes`.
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

    /// What the fake clamd was asked, in order.
    type Seen = std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>;

    /// One `recvmsg` of a single byte, with the descriptor attached to it if any.
    fn recv_fd(c: &UnixStream) -> Option<std::fs::File> {
        use std::os::fd::FromRawFd;
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 8];
        // SAFETY: valid buffers for the call; the received descriptor is owned by the returned File.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            if libc::recvmsg(c.as_raw_fd(), &mut msg, 0) != 1 {
                return None;
            }
            let h = libc::CMSG_FIRSTHDR(&msg);
            if h.is_null() || (*h).cmsg_type != libc::SCM_RIGHTS {
                return None;
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(h).cast::<libc::c_int>());
            Some(std::fs::File::from_raw_fd(fd))
        }
    }

    /// A fake clamd that checks the framing and flags any content containing `EVIL`. Without
    /// `fd_passing` it answers `FILDES` like a clamd built without it.
    fn fake_clamd(dir: &Path, fd_passing: bool) -> (std::path::PathBuf, Seen) {
        let sock = dir.join("clamd.sock");
        let l = UnixListener::bind(&sock).unwrap();
        let seen = Seen::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { break };
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while c.read_exact(&mut b).is_ok() && b[0] != 0 {
                    cmd.push(b[0]);
                }
                let mut data = Vec::new();
                let name = match cmd.as_slice() {
                    b"zFILDES" => {
                        log.lock().unwrap().push("FILDES");
                        let f = recv_fd(&c);
                        if !fd_passing {
                            c.write_all(b"FILDES support not compiled in. ERROR\0")
                                .unwrap();
                            continue;
                        }
                        f.unwrap().read_to_end(&mut data).unwrap();
                        "fd[12]"
                    }
                    b"zINSTREAM" => {
                        log.lock().unwrap().push("INSTREAM");
                        loop {
                            let mut len = [0u8; 4];
                            if c.read_exact(&mut len).is_err() {
                                break; // cancelled by the client
                            }
                            let n = u32::from_be_bytes(len) as usize;
                            if n == 0 {
                                break;
                            }
                            let mut chunk = vec![0u8; n];
                            c.read_exact(&mut chunk).unwrap();
                            data.extend_from_slice(&chunk);
                        }
                        "stream"
                    }
                    _ => continue,
                };
                let reply = if data.windows(4).any(|w| w == b"EVIL") {
                    format!("{name}: Test.Evil FOUND\0")
                } else if data.starts_with(b"BROKEN") {
                    format!("{name}: Can't allocate memory ERROR\0")
                } else {
                    format!("{name}: OK\0")
                };
                let _ = c.write_all(reply.as_bytes());
            }
        });
        (sock, seen)
    }

    fn take(seen: &Seen) -> Vec<&'static str> {
        std::mem::take(&mut *seen.lock().unwrap())
    }

    /// The point of the module: an ordinary file reaches clamd without a copy.
    #[test]
    fn files_go_through_a_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, seen) = fake_clamd(dir.path(), true);
        let no = AtomicBool::new(false);
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"xx EVIL").unwrap();
        assert_eq!(
            scan_file(&sock, &f, 1 << 20, &no).unwrap(),
            (ClamdVerdict::Found("Test.Evil".into()), false)
        );
        std::fs::write(&f, b"").unwrap();
        assert_eq!(
            scan_file(&sock, &f, 1 << 20, &no).unwrap(),
            (ClamdVerdict::Clean, false)
        );
        assert_eq!(take(&seen), ["FILDES", "FILDES"]);
        // clamd got the file and failed on it: an error, not a second try.
        std::fs::write(&f, b"BROKEN").unwrap();
        assert!(scan_file(&sock, &f, 1 << 20, &no).is_err());
        assert_eq!(take(&seen), ["FILDES"]);
    }

    /// Too long for clamd's `MaxFileSize` (it would answer OK without looking) or RAR (libclamav would
    /// reopen it by path): streamed.
    #[test]
    fn long_files_and_rar_are_streamed() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, seen) = fake_clamd(dir.path(), true);
        let no = AtomicBool::new(false);
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"EVIL and more").unwrap();
        assert_eq!(
            scan_file(&sock, &f, 4, &no).unwrap(),
            (ClamdVerdict::Found("Test.Evil".into()), true)
        );
        std::fs::write(&f, b"Rar!\x1a\x07\x01\x00 EVIL").unwrap();
        assert_eq!(
            scan_file(&sock, &f, 1 << 20, &no).unwrap(),
            (ClamdVerdict::Found("Test.Evil".into()), false)
        );
        assert_eq!(take(&seen), ["INSTREAM", "INSTREAM"]);
    }

    /// A file libclamav would skip never goes through a descriptor, whatever the configured limit.
    #[test]
    fn huge_files_are_never_passed() {
        let dir = tempfile::tempdir().unwrap();
        let f = std::fs::File::create_new(dir.path().join("sparse")).unwrap();
        f.set_len((MAX_FILE_MB << 20) + 1).unwrap();
        assert!(must_stream(&f, MAX_FILE_MB << 20));
        let (sock, seen) = fake_clamd(dir.path(), true);
        let stop = AtomicBool::new(true);
        // Cancelled at the first chunk: only the command matters here.
        let r = scan_file(&sock, &dir.path().join("sparse"), u64::MAX, &stop);
        assert_eq!(r.unwrap_err(), "cancelled");
        // Without the cap, `scan_file` gives up before it sends anything. The fake clamd logs the
        // command from its own thread.
        let t = std::time::Instant::now();
        let mut asked = take(&seen);
        while asked.is_empty() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
            asked = take(&seen);
        }
        assert_eq!(asked, ["INSTREAM"]);
    }

    /// A clamd that takes no descriptor still scans everything, and is not asked forever.
    #[test]
    fn falls_back_to_the_stream() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, seen) = fake_clamd(dir.path(), false);
        let no = AtomicBool::new(false);
        let failures = AtomicU32::new(0);
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"xx EVIL").unwrap();
        for _ in 0..5 {
            assert_eq!(
                scan_file_with(&sock, &f, 1 << 20, &no, &failures).unwrap(),
                (ClamdVerdict::Found("Test.Evil".into()), false)
            );
        }
        let s = take(&seen);
        assert_eq!(s.iter().filter(|c| **c == "FILDES").count(), 3);
        assert_eq!(s.iter().filter(|c| **c == "INSTREAM").count(), 5);
    }

    #[test]
    fn streams_and_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, _) = fake_clamd(dir.path(), true);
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
