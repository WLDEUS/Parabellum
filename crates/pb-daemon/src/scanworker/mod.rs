//! Unprivileged scan worker (gap O1 of docs/REVIEW-2026-11.md, macguard's "a malicious file never meets
//! root code").
//!
//! The root daemon no longer parses hostile files. `parabellumd --scan-worker` is started by the daemon
//! as root, loads the engine (threat DB, YARA-X rules, ML models: files only root can read), creates
//! its own temp folder, then **drops to the console user** (`nobody` when nobody is logged in), enters
//! a **Seatbelt profile** ([`sandbox`]: no network, no writes outside its temp folder, only the tools
//! the engine runs may be executed) and only then reads requests. Every file is opened, unpacked
//! (zip, DMG, PKG), matched and classified there; the daemon only receives [`ScanReport`]s.
//!
//! Wire format: one JSON object per line on the worker's stdin / stdout ([`ToWorker`], [`FromWorker`]),
//! each line at most [`MAX_LINE`] bytes. The daemon treats every worker message as hostile input:
//! bounded lines, strict types, and report paths that must belong to what was asked
//! ([`client::path_allowed`]) — a compromised worker can lie about verdicts (as a compromised engine
//! could) but cannot make root quarantine an unrelated file.
//!
//! What still runs in the daemon: SHA-256 of a file the worker may not read (hashing is not parsing)
//! and, for files owned by root that the worker cannot read, the in-process engine (writing such a
//! file already required root). See [`client::WorkerEngine`]. Disk images are attached by `hdiutil`
//! started by the daemon as the worker's user, outside the sandbox (it never completes inside it); the
//! worker then reads the mounted files ([`FromWorker::Attach`]).

pub mod client;
pub mod sandbox;
pub mod server;

use crate::backends::ScanOpts;
use pb_core::config::Config;
use pb_core::model::{DbStatus, Detection, ScanReport, SigningInfo};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::PathBuf;

/// Longest protocol line (a report with 20 roll-up detections is a few KB; a config is ~10 KB).
pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// `parabellumd` argument that starts the worker.
pub const WORKER_ARG: &str = "--scan-worker";
/// Exit code of a worker that could not set up its isolation (privileges or Seatbelt).
pub const EXIT_ISOLATION_FAILED: i32 = 78;

/// Daemon → worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToWorker {
    /// Current configuration (sent before the first request and whenever it changes).
    Config {
        config: Box<Config>,
    },
    ScanFile {
        id: u64,
        path: PathBuf,
        opts: ScanOpts,
        #[serde(default)]
        clamd_socket: Option<PathBuf>,
    },
    ScanTree {
        id: u64,
        roots: Vec<PathBuf>,
        opts: ScanOpts,
        #[serde(default)]
        clamd_socket: Option<PathBuf>,
    },
    Cancel {
        id: u64,
    },
    Signing {
        id: u64,
        path: PathBuf,
    },
    TrustedTeam {
        id: u64,
        team_id: String,
    },
    SignatureGrade {
        id: u64,
        detection: Detection,
        signing: Option<SigningInfo>,
    },
    LookupHash {
        id: u64,
        sha256: String,
    },
    Allowlist {
        hashes: Vec<String>,
    },
    /// Answer to [`FromWorker::CacheGet`].
    CacheReply {
        rid: u64,
        report: Option<ScanReport>,
    },
    /// Answer to [`FromWorker::StatGet`] (PERF-5).
    StatReply {
        rid: u64,
        entry: Option<Box<pb_engine::StatEntry>>,
    },
    /// Answer to [`FromWorker::Attach`].
    Attached {
        rid: u64,
        #[serde(default)]
        mount: Option<pb_engine::diskimage::DiskMount>,
        #[serde(default)]
        error: Option<String>,
    },
}

/// What a worker loaded and how it runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkerInfo {
    pub db: DbStatus,
    pub clamav_available: bool,
    pub ml_loaded: bool,
    pub uid: u32,
    /// Seatbelt profile active.
    pub sandboxed: bool,
    pub warnings: Vec<String>,
    /// Its private folder (`/private/tmp/parabellum-scan-…`): disk images are mounted under `mnt/`.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
}

/// Worker → daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum FromWorker {
    Ready {
        info: Box<WorkerInfo>,
    },
    Report {
        id: u64,
        report: Box<ScanReport>,
    },
    Done {
        id: u64,
    },
    Signing {
        id: u64,
        info: Option<SigningInfo>,
    },
    Bool {
        id: u64,
        value: bool,
    },
    Hash {
        id: u64,
        detection: Option<Detection>,
    },
    /// Persistent verdict cache lookup (the cache lives in the daemon's root-only database).
    CacheGet {
        rid: u64,
        key: String,
    },
    CachePut {
        key: String,
        report: Box<ScanReport>,
    },
    /// Incremental-scan entry of an unchanged file (PERF-5), stored by the daemon under the worker's
    /// own namespace.
    StatGet {
        rid: u64,
        key: String,
    },
    StatPut {
        key: String,
        entry: Box<pb_engine::StatEntry>,
    },
    /// Attach a disk image under the worker's `mnt/` folder: `hdiutil` cannot work inside the Seatbelt
    /// profile, so the daemon runs it as the worker's user, outside the sandbox.
    Attach {
        rid: u64,
        image: PathBuf,
        mount_root: PathBuf,
    },
    /// Detach one target of a previous [`FromWorker::Attach`].
    Detach {
        target: String,
    },
}

/// Writes one message as a line.
pub(crate) fn write_msg<W: Write, T: Serialize>(w: &mut W, msg: &T) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    if line.len() > MAX_LINE {
        return Err(std::io::Error::other("message too large"));
    }
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// Reads one line of at most [`MAX_LINE`] bytes. `Ok(None)` at end of stream; an over-long line is an
/// error (the peer is broken or hostile: the caller drops the connection).
pub(crate) fn read_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Option<()>> {
    buf.clear();
    loop {
        let avail = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(if buf.is_empty() { None } else { Some(()) });
        }
        let (take, done) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        if buf.len() + take > MAX_LINE + 1 {
            return Err(std::io::Error::other("protocol line too long"));
        }
        buf.extend_from_slice(&avail[..take]);
        r.consume(take);
        if done {
            buf.pop();
            return Ok(Some(()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trip_and_limits() {
        let mut out = Vec::new();
        write_msg(&mut out, &ToWorker::Cancel { id: 7 }).unwrap();
        write_msg(&mut out, &FromWorker::Bool { id: 8, value: true }).unwrap();
        let mut r = std::io::BufReader::new(out.as_slice());
        let mut buf = Vec::new();
        read_line(&mut r, &mut buf).unwrap().unwrap();
        assert!(matches!(
            serde_json::from_slice::<ToWorker>(&buf).unwrap(),
            ToWorker::Cancel { id: 7 }
        ));
        read_line(&mut r, &mut buf).unwrap().unwrap();
        assert!(matches!(
            serde_json::from_slice::<FromWorker>(&buf).unwrap(),
            FromWorker::Bool { id: 8, value: true }
        ));
        assert!(read_line(&mut r, &mut buf).unwrap().is_none());

        let long = vec![b'a'; MAX_LINE + 10];
        let mut r = std::io::BufReader::new(long.as_slice());
        assert!(read_line(&mut r, &mut buf).is_err());
        // Unknown message types are rejected, not ignored.
        assert!(serde_json::from_str::<FromWorker>(r#"{"t":"exec","cmd":"/bin/sh"}"#).is_err());
    }
}

/// PERF report (audit 2026-12): cost of one worker ↔ daemon round trip on the real framing (two OS pipes,
/// JSON lines, a stat entry of realistic size). `cargo test -p pb-daemon --release pipe_round_trip -- --ignored --nocapture`
#[cfg(test)]
mod perf {
    use super::*;
    use std::io::BufReader;
    use std::os::fd::FromRawFd;

    fn pipe() -> (std::fs::File, std::fs::File) {
        let mut fds = [0; 2];
        // SAFETY: two valid ints for pipe(2).
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: fresh descriptors we own.
        unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    }

    #[test]
    #[ignore]
    fn pipe_round_trip() {
        let (to_d_r, mut to_d_w) = pipe();
        let (to_w_r, mut to_w_w) = pipe();
        let entry = pb_engine::StatEntry {
            sha256: "ab".repeat(32),
            rules_fp: "cd".repeat(32),
            clamav_db: Some("27000/Sat Oct 25 2026".into()),
            at: 1_797_000_000,
            allowlisted: false,
            report: ScanReport {
                path: String::new(),
                size: 123_456,
                ..Default::default()
            },
        };
        let daemon = std::thread::spawn(move || {
            let mut r = BufReader::new(to_d_r);
            let mut buf = Vec::new();
            while let Ok(Some(())) = read_line(&mut r, &mut buf) {
                let msg: FromWorker = serde_json::from_slice(&buf).unwrap();
                if let FromWorker::StatGet { rid, .. } = msg {
                    write_msg(
                        &mut to_w_w,
                        &ToWorker::StatReply {
                            rid,
                            entry: Some(Box::new(entry.clone())),
                        },
                    )
                    .unwrap();
                }
            }
        });
        let mut r = BufReader::new(to_w_r);
        let mut buf = Vec::new();
        let n = 20_000u64;
        let t = std::time::Instant::now();
        for rid in 0..n {
            write_msg(
                &mut to_d_w,
                &FromWorker::StatGet {
                    rid,
                    key: format!("st1:{}", "0f".repeat(32)),
                },
            )
            .unwrap();
            read_line(&mut r, &mut buf).unwrap();
            let _: ToWorker = serde_json::from_slice(&buf).unwrap();
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!("PERF {{\"measure\":\"worker_pipe_round_trip_us\",\"n\":{n},\"us\":{us:.2}}}");
        drop(to_d_w);
        daemon.join().unwrap();
    }
}
