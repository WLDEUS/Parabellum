//! Worker side: `parabellumd --scan-worker --uid U --gid G --isolation sandbox|user --root DIR
//! [--clamd-socket PATH]`. Started by the daemon only; reads [`ToWorker`] lines on stdin, answers with
//! [`FromWorker`] lines on stdout, logs on stderr.

use super::{
    read_line, sandbox, write_msg, FromWorker, ToWorker, WorkerInfo, EXIT_ISOLATION_FAILED,
};
use crate::adapters::EngineAdapter;
use crate::backends::ScanEngine;
use pb_core::config::{Config, ISOLATION_SANDBOX};
use pb_core::model::ScanReport;
use pb_core::paths::Paths;
use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// Requests handled at once (real-time slots + jobs need far fewer).
const MAX_CONCURRENT: usize = 32;

#[derive(Debug, Default, PartialEq)]
pub struct WorkerArgs {
    pub uid: u32,
    pub gid: u32,
    pub isolation: String,
    pub root: Option<PathBuf>,
    pub clamd_socket: Option<PathBuf>,
}

pub fn parse_args(args: &[String]) -> Result<WorkerArgs, String> {
    let mut a = WorkerArgs::default();
    let mut it = args.iter();
    let mut uid = None;
    let mut gid = None;
    while let Some(k) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{k} : valeur manquante"));
        match k.as_str() {
            "--uid" => uid = Some(v()?.parse().map_err(|_| "--uid invalide")?),
            "--gid" => gid = Some(v()?.parse().map_err(|_| "--gid invalide")?),
            "--isolation" => a.isolation = v()?,
            "--root" => a.root = Some(PathBuf::from(v()?)),
            "--clamd-socket" => a.clamd_socket = Some(PathBuf::from(v()?)),
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    a.uid = uid.ok_or("--uid manquant")?;
    a.gid = gid.ok_or("--gid manquant")?;
    if a.isolation.is_empty() {
        a.isolation = ISOLATION_SANDBOX.into();
    }
    Ok(a)
}

type Out = Arc<Mutex<std::io::Stdout>>;

fn send(out: &Out, msg: &FromWorker) {
    let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
    if write_msg(&mut *o, msg).is_err() {
        // The daemon is gone: nothing left to do.
        std::process::exit(0);
    }
}

/// Verdict cache through the daemon (round trip on the same pipe, bounded wait).
struct PipeVerdicts {
    out: Out,
    next: AtomicU64,
    waiting: Waiting<Option<ScanReport>>,
}

impl pb_engine::VerdictStore for PipeVerdicts {
    fn get(&self, key: &str) -> Option<ScanReport> {
        let rid = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rid, tx);
        send(
            &self.out,
            &FromWorker::CacheGet {
                rid,
                key: key.to_string(),
            },
        );
        let r = rx.recv_timeout(Duration::from_secs(5)).ok().flatten();
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&rid);
        r
    }

    fn put(&self, key: &str, report: &ScanReport) {
        send(
            &self.out,
            &FromWorker::CachePut {
                key: key.to_string(),
                report: Box::new(report.clone()),
            },
        );
    }
}

type Waiting<T> = Arc<Mutex<HashMap<u64, mpsc::Sender<T>>>>;
type AttachResult = Result<pb_engine::diskimage::DiskMount, String>;

/// Disk images attached by the daemon (see [`FromWorker::Attach`]).
struct PipeMounter {
    out: Out,
    next: AtomicU64,
    waiting: Waiting<AttachResult>,
}

impl pb_engine::diskimage::DiskMounter for PipeMounter {
    fn attach(
        &self,
        image: &std::path::Path,
        mount_root: &std::path::Path,
    ) -> Result<pb_engine::diskimage::DiskMount, String> {
        let rid = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rid, tx);
        send(
            &self.out,
            &FromWorker::Attach {
                rid,
                image: image.to_path_buf(),
                mount_root: mount_root.to_path_buf(),
            },
        );
        let r = rx
            .recv_timeout(Duration::from_secs(240))
            .unwrap_or_else(|_| Err("montage de l'image : pas de réponse du service".into()));
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&rid);
        r
    }

    fn detach(&self, target: &str) -> bool {
        send(
            &self.out,
            &FromWorker::Detach {
                target: target.to_string(),
            },
        );
        // The daemon detaches the whole image on the first target.
        true
    }
}

fn make_work_dir(uid: u32, gid: u32) -> Result<PathBuf, String> {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    make_work_dir_in(&base, uid, gid)
}

/// Creates `base/parabellum-scan-…` (`0700`) and its `mnt/`, then hands them to `uid:gid`.
/// `mnt` is handed over first, while the parent is still root-only, and both through descriptors
/// opened without following links: once the parent belongs to the user, no root call touches a
/// path inside it (a `mnt` swapped for a link would otherwise give a root `chown` of any target).
fn make_work_dir_in(base: &std::path::Path, uid: u32, gid: u32) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let err = |e: std::io::Error| format!("dossier de travail : {e}");
    let dir = base.join(format!(
        "parabellum-scan-{uid}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(err)?;
    // The mode given at creation is masked by the umask: set it explicitly.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(err)?;
    let mnt = dir.join("mnt");
    std::fs::create_dir(&mnt).map_err(err)?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        for d in [&mnt, &dir] {
            fchown_dir_nofollow(d, uid, gid).map_err(err)?;
        }
    }
    Ok(dir)
}

/// `fchown` of the directory at `path`, opened `O_NOFOLLOW | O_DIRECTORY` (a link is refused).
fn fchown_dir_nofollow(path: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?;
    std::os::unix::fs::fchown(&d, Some(uid), Some(gid))
}

/// Runs the worker; returns the process exit code.
pub fn run(args: WorkerArgs) -> i32 {
    let stdin = std::io::stdin();
    let mut input = BufReader::with_capacity(256 * 1024, stdin.lock());
    let mut buf = Vec::new();

    // 1. Configuration first (scrubbed by the daemon).
    let mut cfg: Config = match read_line(&mut input, &mut buf) {
        Ok(Some(())) => match serde_json::from_slice::<ToWorker>(&buf) {
            Ok(ToWorker::Config { config }) => *config,
            _ => {
                eprintln!("scan worker: first message must be the configuration");
                return 2;
            }
        },
        _ => return 0,
    };

    // 2. Engine, loaded while still root (threat DB, rules, models are root's files).
    let sys = Paths::system();
    let paths = match &args.root {
        Some(r) => Paths {
            root: r.clone(),
            log_dir: sys.log_dir.clone(),
            socket: sys.socket.clone(),
        },
        None => sys,
    };
    let mut engine = match pb_engine::Engine::load(&paths, &cfg) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("scan worker: engine: {e}");
            return 1;
        }
    };

    // 3. Private work folder (temp files, PKG expansion, DMG mount points), owned by the target user.
    let work = match make_work_dir(args.uid, args.gid) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("scan worker: {e}");
            return EXIT_ISOLATION_FAILED;
        }
    };
    engine.set_work_dir(work.join("mnt"));
    let out: Out = Arc::new(Mutex::new(std::io::stdout()));
    let attach_waiting: Waiting<AttachResult> = Arc::default();
    if args.isolation == ISOLATION_SANDBOX && cfg!(target_os = "macos") {
        engine.set_disk_mounter(Arc::new(PipeMounter {
            out: out.clone(),
            next: AtomicU64::new(1),
            waiting: attach_waiting.clone(),
        }));
    }
    // Single-threaded so far: the engine reads TMPDIR when it needs a temp folder.
    std::env::set_var("TMPDIR", &work);

    // 4. Drop root, then 5. enter the Seatbelt profile.
    if let Err(e) = sandbox::drop_privileges(args.uid, args.gid) {
        eprintln!("scan worker: {e}");
        let _ = std::fs::remove_dir_all(&work);
        return EXIT_ISOLATION_FAILED;
    }
    let mut sandboxed = false;
    if args.isolation == ISOLATION_SANDBOX {
        let profile = sandbox::worker_profile(&work, args.clamd_socket.as_deref());
        match sandbox::enter(&profile) {
            Ok(()) => sandboxed = true,
            Err(e) => {
                eprintln!("scan worker: {e}");
                let _ = std::fs::remove_dir_all(&work);
                return EXIT_ISOLATION_FAILED;
            }
        }
    }

    let stats = engine.stats();
    let adapter = Arc::new(EngineAdapter::new(engine));
    let waiting: Waiting<Option<ScanReport>> = Arc::default();
    adapter.set_verdicts(Arc::new(PipeVerdicts {
        out: out.clone(),
        next: AtomicU64::new(1),
        waiting: waiting.clone(),
    }));
    let info = WorkerInfo {
        db: adapter.db_status(),
        clamav_available: stats.clamav_available,
        ml_loaded: stats.ml_model_version.is_some(),
        // SAFETY: geteuid has no preconditions.
        uid: unsafe { libc::geteuid() },
        sandboxed,
        warnings: stats.warnings.clone(),
        work_dir: Some(work.clone()),
    };
    send(
        &out,
        &FromWorker::Ready {
            info: Box::new(info),
        },
    );

    let cfg_cell = Arc::new(RwLock::new(cfg.clone()));
    let cancels: Arc<Mutex<HashMap<u64, Arc<AtomicBool>>>> = Arc::default();
    let busy = Arc::new(AtomicUsize::new(0));

    while let Ok(Some(())) = read_line(&mut input, &mut buf) {
        let msg: ToWorker = match serde_json::from_slice(&buf) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("scan worker: invalid request: {e}");
                break;
            }
        };
        match msg {
            ToWorker::Config { config } => {
                cfg = *config;
                *cfg_cell.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
            }
            ToWorker::CacheReply { rid, report } => {
                if let Some(tx) = waiting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&rid)
                {
                    let _ = tx.send(report);
                }
            }
            ToWorker::Attached { rid, mount, error } => {
                if let Some(tx) = attach_waiting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&rid)
                {
                    let _ = tx.send(match (mount, error) {
                        (Some(m), None) => Ok(m),
                        (_, Some(e)) => Err(e),
                        (None, None) => Err("montage de l'image : réponse vide".into()),
                    });
                }
            }
            ToWorker::Cancel { id } => {
                if let Some(c) = cancels.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
                    c.store(true, Ordering::SeqCst);
                }
            }
            ToWorker::Allowlist { hashes } => adapter.set_local_allowlist(&hashes),
            ToWorker::TrustedTeam { id, team_id } => send(
                &out,
                &FromWorker::Bool {
                    id,
                    value: adapter.is_trusted_team(&team_id),
                },
            ),
            ToWorker::SignatureGrade {
                id,
                detection,
                signing,
            } => send(
                &out,
                &FromWorker::Bool {
                    id,
                    value: adapter.is_signature_grade(&detection, signing.as_ref()),
                },
            ),
            ToWorker::LookupHash { id, sha256 } => send(
                &out,
                &FromWorker::Hash {
                    id,
                    detection: adapter.lookup_hash(&sha256),
                },
            ),
            req @ (ToWorker::ScanFile { .. }
            | ToWorker::ScanTree { .. }
            | ToWorker::Signing { .. }) => {
                if busy.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
                    busy.fetch_sub(1, Ordering::SeqCst);
                    refuse_busy(&out, &req);
                    continue;
                }
                let (adapter, out, cfg_cell, cancels, busy) = (
                    adapter.clone(),
                    out.clone(),
                    cfg_cell.clone(),
                    cancels.clone(),
                    busy.clone(),
                );
                std::thread::spawn(move || {
                    handle(&adapter, &out, &cfg_cell, &cancels, req);
                    busy.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    let _ = std::io::stdout().flush();
    let _ = std::fs::remove_dir_all(&work);
    0
}

fn refuse_busy(out: &Out, req: &ToWorker) {
    match req {
        ToWorker::ScanFile { id, path, .. } => {
            send(
                out,
                &FromWorker::Report {
                    id: *id,
                    report: Box::new(ScanReport {
                        path: path.to_string_lossy().into_owned(),
                        error: Some("processus d'analyse saturé".into()),
                        ..Default::default()
                    }),
                },
            );
            send(out, &FromWorker::Done { id: *id });
        }
        ToWorker::ScanTree { id, .. } => send(out, &FromWorker::Done { id: *id }),
        ToWorker::Signing { id, .. } => send(
            out,
            &FromWorker::Signing {
                id: *id,
                info: None,
            },
        ),
        _ => {}
    }
}

fn handle(
    adapter: &EngineAdapter,
    out: &Out,
    cfg_cell: &RwLock<Config>,
    cancels: &Mutex<HashMap<u64, Arc<AtomicBool>>>,
    req: ToWorker,
) {
    let cfg = cfg_cell.read().unwrap_or_else(|e| e.into_inner()).clone();
    match req {
        ToWorker::ScanFile {
            id,
            path,
            opts,
            clamd_socket,
        } => {
            let report = adapter.scan_file_with(&path, &cfg, &opts, clamd_socket);
            send(
                out,
                &FromWorker::Report {
                    id,
                    report: Box::new(report),
                },
            );
            send(out, &FromWorker::Done { id });
        }
        ToWorker::ScanTree {
            id,
            roots,
            opts,
            clamd_socket,
        } => {
            let cancel = Arc::new(AtomicBool::new(false));
            cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, cancel.clone());
            adapter.scan_tree_with(&roots, &cfg, &opts, clamd_socket, &cancel, &mut |r| {
                send(
                    out,
                    &FromWorker::Report {
                        id,
                        report: Box::new(r),
                    },
                );
                true
            });
            cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            send(out, &FromWorker::Done { id });
        }
        ToWorker::Signing { id, path } => {
            send(
                out,
                &FromWorker::Signing {
                    id,
                    info: adapter.signing_info(&path),
                },
            );
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_dir_hand_over_never_follows_a_link() {
        use std::os::unix::fs::MetadataExt;
        // A link where a directory is expected is refused, its target left untouched.
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.path().join("mnt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let before = std::fs::metadata(&target).unwrap();
        assert!(fchown_dir_nofollow(&link, 65_534, 65_534).is_err());
        let after = std::fs::metadata(&target).unwrap();
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));

        // Work dir: real directories, the parent 0700; as root, both given to the user.
        // SAFETY: geteuid / getegid have no preconditions.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let (uid, gid) = if euid == 0 {
            (65_534, 65_534)
        } else {
            (euid, egid)
        };
        let dir = make_work_dir_in(base.path(), uid, gid).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&dir).unwrap().mode() & 0o777,
            0o700
        );
        for d in [dir.clone(), dir.join("mnt")] {
            let m = std::fs::symlink_metadata(&d).unwrap();
            assert!(m.file_type().is_dir(), "{d:?}");
            assert_eq!((m.uid(), m.gid()), (uid, gid), "{d:?}");
        }
    }

    #[test]
    fn args() {
        let a = parse_args(
            &[
                "--uid",
                "501",
                "--gid",
                "20",
                "--isolation",
                "user",
                "--root",
                "/x",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.uid, 501);
        assert_eq!(a.isolation, "user");
        assert_eq!(a.root, Some(PathBuf::from("/x")));
        assert!(parse_args(&["--uid".to_string()]).is_err());
        assert!(parse_args(&["--gid", "1"].map(String::from)).is_err());
        assert!(
            parse_args(&["--uid", "1", "--gid", "1", "--exec", "/bin/sh"].map(String::from))
                .is_err()
        );
    }
}
