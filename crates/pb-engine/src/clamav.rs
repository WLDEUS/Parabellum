//! ClamAV wrapper: batched `clamscan` runs (no `clamd`, too much resident RAM).
//!
//! Command line: `clamscan --no-summary --infected --stdout --database=<dir>… --max-filesize=…
//! --max-scansize=… --max-recursion=… --max-files=… -- <files…>` (repeated `--database` is supported:
//! the option is `FLAG_MULTIPLE` in ClamAV's option parser). Files are passed as arguments rather
//! than through `--file-list`, because clamscan reads list lines with a 1024-byte buffer (longer paths
//! would be split) and a list file would need to be readable by a de-privileged clamscan.
//! On macOS the process runs under `taskpolicy -b` (background QoS).
//!
//! Exit codes: 0 = clean, 1 = virus(es) found, 2 = some error (results printed so far still count).
//! Output lines: `<path>: <signature> FOUND`; paths may contain `": "`, so the line is split at the
//! *last* `": "` (signature names never contain spaces).

use crate::proc;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Files per clamscan run.
pub const BATCH_SIZE: usize = 256;
/// Max total argument bytes per run (well under `ARG_MAX`).
pub const MAX_ARG_BYTES: usize = 256 * 1024;
const BATCH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const VERSION_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
/// clamscan rejects sizes above ~4 GB.
const MAX_SIZE_MB: u64 = 4000;
/// clamscan rejects `--max-recursion` above this (CLI_MAX_MAXRECLEVEL).
const MAX_RECURSION: u32 = 100;

/// Candidate `clamscan` locations, in order of preference.
#[cfg(target_os = "macos")]
const CANDIDATES: &[&str] = &[
    "/usr/local/clamav/bin/clamscan",
    "/opt/homebrew/bin/clamscan",
    "/usr/local/bin/clamscan",
];
#[cfg(not(target_os = "macos"))]
const CANDIDATES: &[&str] = &[
    "/usr/local/clamav/bin/clamscan",
    "/opt/homebrew/bin/clamscan",
    "/usr/local/bin/clamscan",
    "/usr/bin/clamscan",
];

/// Limits passed to clamscan.
#[derive(Debug, Clone, Copy)]
pub struct ClamLimits {
    pub max_file_size: u64,
    pub max_scan_size: u64,
    pub max_recursion: u32,
    pub max_files: u32,
}

/// A located clamscan binary and the signature directories to load.
#[derive(Debug, Clone)]
pub struct ClamAv {
    pub binary: PathBuf,
    pub version: Option<String>,
    pub db_dirs: Vec<PathBuf>,
    /// Identité (uid, gid) de `nobody` quand le moteur a été chargé en root. clamscan ne tourne
    /// jamais en root (AN-1) : le chemin est relancé à chaque analyse et peut viser un autre
    /// fichier qu'au chargement (lien dans un dossier modifiable par l'utilisateur).
    run_as: Option<(u32, u32)>,
}

/// Choix de l'identité de clamscan (fonction pure, testable sans être root).
///
/// - `euid != 0` : rien à abandonner, `Ok(None)` (clamscan hérite de l'utilisateur courant) ;
/// - `euid == 0` : toujours `nobody` (uid et gid primaire de `getpwnam("nobody")`) ;
/// - `euid == 0` sans `nobody` utilisable (absent, uid ou gid 0) : `Err`, ClamAV est refusé.
///
/// Le propriétaire du binaire est volontairement ignoré : `metadata` suit les liens, et la cible
/// d'un lien de `/opt/homebrew/bin` est choisie par l'utilisateur (autre uid, gid `admin` ou
/// `wheel`, qui ouvrirait par exemple le socket du daemon root:admin 0660).
pub(crate) fn choose_run_as(
    euid: u32,
    _bin_owner: (u32, u32),
    nobody: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>, &'static str> {
    if euid != 0 {
        return Ok(None);
    }
    match nobody {
        Some(ids) if unprivileged(ids) => Ok(Some(ids)),
        _ => Err("compte nobody introuvable : clamscan ne peut pas quitter root"),
    }
}

/// Ni uid ni gid root.
fn unprivileged((uid, gid): (u32, u32)) -> bool {
    uid != 0 && gid != 0
}

/// Identité à appliquer au lancement, selon l'euid du moment : le worker charge le moteur en root
/// puis abandonne ses privilèges ; il lance alors clamscan sous sa propre identité (non root).
/// En root, l'identité non root choisie au chargement est obligatoire, sinon refus.
pub(crate) fn spawn_ids(
    euid: u32,
    run_as: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>, &'static str> {
    if euid != 0 {
        return Ok(None);
    }
    match run_as {
        Some(ids) if unprivileged(ids) => Ok(Some(ids)),
        _ => Err("refus de lancer clamscan en root"),
    }
}

fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn dir_has_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .is_ok_and(|mut rd| rd.any(|e| e.is_ok_and(|e| e.file_type().is_ok_and(|t| t.is_file()))))
}

impl ClamAv {
    /// Finds clamscan and the DB directories (`official_db` = freshclam-managed dir, `extra_db` =
    /// bundle `clamav/`, each used only when non-empty). `None` when clamscan is not installed.
    pub fn locate(official_db: &Path, extra_db: Option<&Path>) -> Option<Self> {
        Self::locate_in(CANDIDATES.iter().map(PathBuf::from), official_db, extra_db)
    }

    pub(crate) fn locate_in(
        candidates: impl Iterator<Item = PathBuf>,
        official_db: &Path,
        extra_db: Option<&Path>,
    ) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        for binary in candidates {
            let Ok(meta) = std::fs::metadata(&binary) else {
                continue;
            };
            if !meta.is_file() || meta.mode() & 0o111 == 0 {
                continue;
            }
            let euid = current_euid();
            if euid == 0 && meta.uid() == 0 && meta.mode() & 0o022 != 0 {
                tracing::warn!(path = %binary.display(), "clamscan is group/world-writable, refusing to run it");
                continue;
            }
            // AN-1 : en root, toujours nobody:nobody, sinon refus.
            let nobody = if euid == 0 {
                proc::unprivileged_ids()
            } else {
                None
            };
            let run_as = match choose_run_as(euid, (meta.uid(), meta.gid()), nobody) {
                Ok(ids) => ids,
                Err(why) => {
                    tracing::warn!(path = %binary.display(), "{why}: ClamAV disabled");
                    continue;
                }
            };
            if let Some((uid, _)) = run_as {
                tracing::info!(path = %binary.display(), uid, "clamscan will run as nobody");
            }
            let mut db_dirs = Vec::new();
            if dir_has_files(official_db) {
                db_dirs.push(official_db.to_path_buf());
            }
            if let Some(extra) = extra_db.filter(|d| dir_has_files(d)) {
                db_dirs.push(extra.to_path_buf());
            }
            let mut c = Self {
                binary,
                version: None,
                db_dirs,
                run_as,
            };
            c.version = c.query_version();
            return Some(c);
        }
        None
    }

    fn command(&self, background: bool) -> Result<std::process::Command, &'static str> {
        let ids = spawn_ids(current_euid(), self.run_as)?;
        let mut cmd = proc::background_command(&self.binary, background);
        if let Some((uid, gid)) = ids {
            use std::os::unix::process::CommandExt;
            cmd.uid(uid).gid(gid);
        }
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LC_ALL", "C");
        Ok(cmd)
    }

    fn query_version(&self) -> Option<String> {
        let mut cmd = self.command(false).ok()?;
        cmd.arg("--version");
        let out = proc::run(cmd, None, VERSION_TIMEOUT, None, 4096).ok()?;
        let line = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()?
            .trim()
            .to_owned();
        (!line.is_empty()).then_some(line)
    }

    /// Scans `files` (regular files, absolute paths) in one clamscan run. Returns the hits and the
    /// files clamscan did not analyse. `Err` when clamscan could not run or failed without output.
    pub fn scan_batch(
        &self,
        files: &[PathBuf],
        limits: &ClamLimits,
        cancel: &AtomicBool,
    ) -> Result<ClamBatch, String> {
        if files.is_empty() {
            return Ok(ClamBatch::default());
        }
        let mut cmd = self.command(true)?;
        cmd.args(build_args(&self.db_dirs, limits));
        cmd.arg("--");
        cmd.args(files);
        let out = proc::run(cmd, None, BATCH_TIMEOUT, Some(cancel), MAX_OUTPUT)
            .map_err(|e| format!("cannot run clamscan: {e}"))?;
        if out.cancelled {
            return Err("cancelled".into());
        }
        let hits = parse_output(&out.stdout);
        if out.timed_out {
            return Err(format!(
                "clamscan timed out ({} hits before timeout)",
                hits.len()
            ));
        }
        let code = out.code();
        if !matches!(code, Some(0) | Some(1)) && hits.is_empty() {
            let err = String::from_utf8_lossy(&out.stderr);
            let first = err
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_owned();
            return Err(format!("clamscan exited with {code:?}: {first}"));
        }
        Ok(batch_result(files, hits, code, &out.stdout, &out.stderr))
    }
}

/// Result of one clamscan batch.
#[derive(Debug, Default)]
pub struct ClamBatch {
    /// `path -> signature names`.
    pub hits: HashMap<PathBuf, Vec<String>>,
    /// Fichiers que ClamAV n'a pas analysés (illisibles pour `nobody`, erreur de lecture…) : ni
    /// propres ni infectés, jamais mis en cache comme analysés.
    pub unscanned: HashSet<PathBuf>,
}

/// Assemble le résultat d'un lot (fonction pure). Sont « non analysés » : les fichiers nommés dans
/// une ligne d'erreur de clamscan (stdout ou stderr) et, si le code de sortie n'est ni 0 ni 1 (erreur
/// que l'on ne sait pas forcément attribuer), tous les fichiers du lot sans détection.
pub(crate) fn batch_result(
    files: &[PathBuf],
    hits: Vec<(PathBuf, String)>,
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> ClamBatch {
    let mut map: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for (path, sig) in hits {
        map.entry(path).or_default().push(sig);
    }
    let mut unscanned = error_paths(files, stdout);
    unscanned.extend(error_paths(files, stderr));
    if !matches!(code, Some(0) | Some(1)) {
        unscanned.extend(files.iter().filter(|f| !map.contains_key(*f)).cloned());
    }
    ClamBatch {
        hits: map,
        unscanned,
    }
}

/// Chemins du lot cités dans une ligne d'erreur de clamscan (fonction pure) :
/// `<chemin>: <raison> ERROR`, `<chemin>: Access denied`, `<chemin>: Permission denied`,
/// `<chemin>: Can't …`, ou `ERROR: Can't access file <chemin>` / `… Can't open file <chemin>`.
/// Seuls les chemins du lot sont retenus (comparaison exacte, aucune correspondance partielle).
pub(crate) fn error_paths(files: &[PathBuf], output: &[u8]) -> HashSet<PathBuf> {
    let known: HashSet<&[u8]> = files.iter().map(|f| f.as_os_str().as_bytes()).collect();
    let mut out = HashSet::new();
    let mut add = |p: &[u8]| {
        if known.contains(p) {
            out.insert(PathBuf::from(OsString::from_vec(p.to_vec())));
        }
    };
    for line in output.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.ends_with(b" FOUND") {
            continue;
        }
        // `<chemin>: <raison>` : le chemin peut contenir `": "`, on essaie chaque séparateur.
        for (i, _) in line.windows(2).enumerate().filter(|(_, w)| *w == b": ") {
            let reason = &line[i + 2..];
            if reason.ends_with(b" ERROR")
                || reason.starts_with(b"Access denied")
                || reason.starts_with(b"Permission denied")
                || reason.starts_with(b"Can't")
            {
                add(&line[..i]);
            }
        }
        // `ERROR: Can't access file <chemin>` (et variantes « open », « read »).
        for marker in [
            &b"Can't access file "[..],
            b"Can't open file ",
            b"Can't read file ",
        ] {
            if let Some(pos) = line.windows(marker.len()).position(|w| w == marker) {
                add(line[pos + marker.len()..].trim_ascii_end());
            }
        }
    }
    out
}

/// clamscan options (everything except the files).
pub(crate) fn build_args(db_dirs: &[PathBuf], limits: &ClamLimits) -> Vec<OsString> {
    let mb = |b: u64| (b.div_ceil(1024 * 1024)).clamp(1, MAX_SIZE_MB);
    let mut args: Vec<OsString> = vec![
        "--no-summary".into(),
        "--infected".into(),
        "--stdout".into(),
        // A file swapped for a link after our read must not make clamscan read the link's target.
        "--follow-file-symlinks=0".into(),
        "--follow-dir-symlinks=0".into(),
    ];
    for d in db_dirs {
        let mut a = OsString::from("--database=");
        a.push(d.as_os_str());
        args.push(a);
    }
    args.push(format!("--max-filesize={}M", mb(limits.max_file_size)).into());
    args.push(format!("--max-scansize={}M", mb(limits.max_scan_size)).into());
    args.push(
        format!(
            "--max-recursion={}",
            limits.max_recursion.clamp(1, MAX_RECURSION)
        )
        .into(),
    );
    args.push(format!("--max-files={}", limits.max_files.max(1)).into());
    args
}

/// Parses `<path>: <signature> FOUND` lines (other lines are ignored).
pub fn parse_output(stdout: &[u8]) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for line in stdout.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(rest) = line.strip_suffix(b" FOUND") else {
            continue;
        };
        let Some(sep) = rest.windows(2).rposition(|w| w == b": ") else {
            continue;
        };
        let path = &rest[..sep];
        let sig = String::from_utf8_lossy(&rest[sep + 2..]).trim().to_owned();
        if path.is_empty() || sig.is_empty() || sig.contains(' ') {
            continue;
        }
        out.push((PathBuf::from(OsString::from_vec(path.to_vec())), sig));
    }
    out
}

/// Can this path be passed to clamscan and matched back from its output?
pub(crate) fn path_is_batchable(p: &Path) -> bool {
    let b = p.as_os_str().as_bytes();
    p.is_absolute() && !b.contains(&b'\n') && !b.contains(&b'\r') && !b.ends_with(b" FOUND")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_found_lines() {
        let out = b"/Users/q/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n\
/Users/q/weird: name/x.zip: Heuristics.Encrypted.Zip FOUND\n\
/Users/q/a.dmg: Osx.Trojan.Amos-1234 FOUND\r\n\
LibClamAV Warning: something\n\
/Users/q/err.bin: Can't open file or directory ERROR\n\
/Users/q/ok.txt: OK\n";
        let p = parse_output(out);
        assert_eq!(p.len(), 3);
        assert_eq!(
            p[0],
            (
                PathBuf::from("/Users/q/Downloads/eicar.com"),
                "Win.Test.EICAR_HDB-1".to_string()
            )
        );
        assert_eq!(
            p[1],
            (
                PathBuf::from("/Users/q/weird: name/x.zip"),
                "Heuristics.Encrypted.Zip".to_string()
            )
        );
        assert_eq!(p[2].1, "Osx.Trojan.Amos-1234");
    }

    #[test]
    fn args_and_batchable_paths() {
        let a = build_args(
            &[PathBuf::from("/db/a"), PathBuf::from("/db/b")],
            &ClamLimits {
                max_file_size: 200 << 20,
                max_scan_size: 10 << 40,
                max_recursion: 3,
                max_files: 20_000,
            },
        );
        let a: Vec<String> = a.into_iter().map(|s| s.into_string().unwrap()).collect();
        assert!(
            a.contains(&"--database=/db/a".to_string())
                && a.contains(&"--database=/db/b".to_string())
        );
        assert!(a.contains(&"--max-filesize=200M".to_string()));
        assert!(a.contains(&"--max-scansize=4000M".to_string()));
        assert!(a.contains(&"--max-recursion=3".to_string()));
        assert!(path_is_batchable(Path::new("/a/b c")));
        assert!(!path_is_batchable(Path::new("/a/b\nc")));
        assert!(!path_is_batchable(Path::new("rel")));
    }

    #[test]
    fn root_never_runs_clamscan_as_root() {
        let nobody = Some((4294967294, 4294967294));
        // Daemon en root : toujours nobody, quel que soit le propriétaire du fichier visé
        // (root, utilisateur Homebrew user:admin, autre utilisateur, groupe wheel).
        for owner in [(0, 0), (501, 80), (502, 20), (501, 0)] {
            assert_eq!(choose_run_as(0, owner, nobody), Ok(nobody));
        }
        // nobody introuvable, ou d'uid / gid 0 : refus.
        for nb in [None, Some((0, 0)), Some((0, 65534)), Some((65534, 0))] {
            assert!(choose_run_as(0, (0, 0), nb).is_err());
            assert!(choose_run_as(0, (501, 80), nb).is_err());
        }
        // Pas root : inchangé, aucune identité imposée.
        assert_eq!(choose_run_as(501, (0, 0), None), Ok(None));
        assert_eq!(choose_run_as(501, (501, 20), nobody), Ok(None));
        // Au lancement : en root, jamais sans identité non root (ni uid ni gid 0).
        assert!(spawn_ids(0, None).is_err());
        assert!(spawn_ids(0, Some((0, 0))).is_err());
        assert!(spawn_ids(0, Some((65534, 0))).is_err());
        assert_eq!(spawn_ids(0, nobody), Ok(nobody));
        // Worker qui a abandonné root après le chargement : il lance clamscan sous sa propre identité.
        assert_eq!(spawn_ids(501, nobody), Ok(None));
        // Aucune combinaison ne retient uid 0, gid 0, le gid du fichier ou admin (80).
        for owner in [(0, 0), (501, 80), (501, 20)] {
            for nb in [None, Some((0, 0)), Some((65534, 0)), nobody] {
                if let Ok(ids) = choose_run_as(0, owner, nb) {
                    let (u, g) = spawn_ids(0, ids).unwrap().unwrap();
                    assert!(u != 0 && g != 0 && g != owner.1 && g != 80);
                    assert_eq!(Some((u, g)), nobody);
                }
            }
        }
    }

    #[test]
    fn unreadable_files_are_not_scanned() {
        let files: Vec<PathBuf> = ["/x/bad", "/x/root: secret", "/x/ok", "/x/locked", "/x/lock"]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        let stdout = b"/x/bad: Osx.Test.Bad FOUND\n\
/x/root: secret: Can't open file or directory ERROR\n\
/x/other: Access denied\n";
        let stderr = b"LibClamAV Warning: something\nERROR: Can't access file /x/locked\n";
        // Sortie 2 avec un résultat : le résultat est gardé, aucun fichier sans détection n'est
        // considéré comme analysé.
        let b = batch_result(&files, parse_output(stdout), Some(2), stdout, stderr);
        assert_eq!(
            b.hits[&PathBuf::from("/x/bad")],
            vec!["Osx.Test.Bad".to_string()]
        );
        assert!(!b.unscanned.contains(&PathBuf::from("/x/bad")));
        for f in ["/x/root: secret", "/x/ok", "/x/locked", "/x/lock"] {
            assert!(b.unscanned.contains(&PathBuf::from(f)), "{f}");
        }
        // Extraction seule : chemins exacts du lot, pas de correspondance partielle ni hors lot.
        let mut e = error_paths(&files, stdout);
        e.extend(error_paths(&files, stderr));
        let want: HashSet<PathBuf> = ["/x/root: secret", "/x/locked"]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(e, want);
        // Sortie 1 : seuls les fichiers en erreur sont non analysés.
        let b = batch_result(&files, parse_output(stdout), Some(1), stdout, stderr);
        assert_eq!(b.unscanned, want);
        // Sortie 0 sans erreur : tout est analysé.
        let b = batch_result(&files, Vec::new(), Some(0), b"", b"");
        assert!(b.unscanned.is_empty() && b.hits.is_empty());
    }

    #[test]
    fn fake_clamscan_end_to_end() {
        // A stand-in clamscan script exercising argument passing and output parsing.
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("clamscan");
        std::fs::write(
            &bin,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'ClamAV 1.4.1/27000/Sat Oct 25 2026'; exit 0; fi\n\
             seen=0\nfor a in \"$@\"; do if [ $seen = 1 ]; then case \"$a\" in *bad*) echo \"$a: Osx.Test.Bad FOUND\";; esac; fi; [ \"$a\" = \"--\" ] && seen=1; done\nexit 1\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = d.path().join("db");
        std::fs::create_dir_all(&db).unwrap();
        let c = ClamAv::locate_in(std::iter::once(bin), &db, None).unwrap();
        assert_eq!(
            c.version.as_deref(),
            Some("ClamAV 1.4.1/27000/Sat Oct 25 2026")
        );
        assert!(c.db_dirs.is_empty());
        let files = vec![PathBuf::from("/x/good: one"), PathBuf::from("/x/bad: two")];
        let limits = ClamLimits {
            max_file_size: 1 << 20,
            max_scan_size: 1 << 20,
            max_recursion: 3,
            max_files: 10,
        };
        let r = c
            .scan_batch(&files, &limits, &AtomicBool::new(false))
            .unwrap();
        assert!(r.unscanned.is_empty());
        let r = r.hits;
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[&PathBuf::from("/x/bad: two")],
            vec!["Osx.Test.Bad".to_string()]
        );
    }
}
