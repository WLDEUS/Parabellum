//! APFS local snapshots of the data volume (`tmutil localsnapshot`, purged by macOS after ~24 h) and restore of
//! a file or folder from one: the snapshot is mounted read-only inside the daemon's root-only `tmp/` (the whole
//! volume, other users' and privacy-protected data included, is never reachable by user processes), root copies
//! only the requested item into a private staging folder (no symlinked path component), hands it to the user,
//! and `ditto` copies it **as the console user** to `~/Parabellum-Restauration/<snapshot>/<path relative to
//! home>` (nothing is overwritten, no root write into the home folder).

use crate::ctx::Ctx;
use crate::system::run_command;
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::{SnapshotInfo, SnapshotPurge};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const TMUTIL: &str = "/usr/bin/tmutil";
pub const MOUNT_APFS: &str = "/sbin/mount_apfs";
pub const UMOUNT: &str = "/sbin/umount";
pub const DITTO: &str = "/usr/bin/ditto";
pub const CHOWN: &str = "/usr/sbin/chown";
pub const DATA_VOLUME: &str = "/System/Volumes/Data";
/// Folder (in the user's home) receiving restored items.
pub const RESTORE_DIR: &str = "Parabellum-Restauration";
/// kv: snapshot dates created by Parabellum (JSON array of `YYYY-MM-DD-HHMMSS`).
pub const KV_OURS: &str = "guard_snapshots_ours";
const CMD_TIMEOUT: Duration = Duration::from_secs(120);
/// speed: `list_snapshots` answer (spawns `tmutil`), reused for 30 s; invalidated when we create one
/// (macOS purges old ones on its own: at most 30 s of staleness).
pub static LIST_CACHE: pb_core::cache::TtlCell<Vec<SnapshotInfo>> =
    pb_core::cache::TtlCell::new(Duration::from_secs(30));

/// `com.apple.TimeMachine.2026-10-29-120000.local` -> `2026-10-29-120000`.
pub fn snapshot_date(name: &str) -> Option<&str> {
    let d = name
        .strip_prefix("com.apple.TimeMachine.")?
        .strip_suffix(".local")?;
    let ok = d.len() == 17
        && d.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 | 10 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    ok.then_some(d)
}

/// Unix time of a snapshot date (local time).
pub fn date_to_ts(d: &str) -> Option<i64> {
    use chrono::{Local, NaiveDateTime, TimeZone};
    let ndt = NaiveDateTime::parse_from_str(d, "%Y-%m-%d-%H%M%S").ok()?;
    Local
        .from_local_datetime(&ndt)
        .earliest()
        .map(|t| t.timestamp())
}

/// `tmutil listlocalsnapshots /` output (one name per line, optional header).
pub fn parse_list(out: &str, ours: &[String]) -> Vec<SnapshotInfo> {
    let mut v: Vec<SnapshotInfo> = out
        .lines()
        .map(str::trim)
        .filter_map(|l| {
            let d = snapshot_date(l)?;
            Some(SnapshotInfo {
                name: l.to_string(),
                created_at: date_to_ts(d),
                ours: ours.iter().any(|o| o == d),
            })
        })
        .collect();
    v.sort_by(|a, b| b.name.cmp(&a.name));
    v.dedup_by(|a, b| a.name == b.name);
    v
}

/// `Created local snapshot with date: 2026-10-29-120000` -> date.
pub fn parse_created(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let d = l.trim().rsplit(' ').next()?;
        snapshot_date(&format!("com.apple.TimeMachine.{d}.local")).map(str::to_string)
    })
}

/// Path to restore must be absolute, inside `home`, without `..` / `.` components.
pub fn relative_to_home(path: &Path, home: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("chemin absolu requis".into());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("chemin invalide".into());
    }
    let rel = path.strip_prefix(home).map_err(|_| {
        "seuls les fichiers de votre dossier personnel peuvent être restaurés".to_string()
    })?;
    if rel.as_os_str().is_empty() {
        return Err("choisissez un fichier ou un dossier, pas tout le dossier personnel".into());
    }
    if rel.starts_with(RESTORE_DIR) {
        return Err("dossier de restauration".into());
    }
    Ok(rel.to_path_buf())
}

async fn ours(ctx: &Ctx) -> Vec<String> {
    ctx.store
        .run(|s| s.kv_get(KV_OURS))
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn unavailable(msg: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::Unavailable, msg)
}

/// Local snapshots of the data volume, newest first.
pub async fn list(ctx: &Arc<Ctx>) -> Result<Vec<SnapshotInfo>, IpcError> {
    if !cfg!(target_os = "macos") {
        return Err(unavailable("instantanés APFS : macOS uniquement"));
    }
    LIST_CACHE
        .get_or_try_refresh(|| async {
            let out = run_command(TMUTIL, &["listlocalsnapshots", "/"], CMD_TIMEOUT)
                .await
                .map_err(unavailable)?;
            if !out.success() {
                return Err(unavailable(format!(
                    "tmutil listlocalsnapshots : {}",
                    out.stderr.trim()
                )));
            }
            let ours = ours(ctx).await;
            Ok(parse_list(&out.stdout, &ours))
        })
        .await
}

/// 2017-01-01: no APFS snapshot (nor a file a user just deleted) is older.
const PURGE_MIN_SINCE: i64 = 1_483_228_800;

/// Snapshots that may hold a file that existed from `since` on: those taken at or after it (an older one
/// predates the file). A snapshot whose date cannot be read is purged too: it might hold the file.
pub fn select_for_purge(list: &[SnapshotInfo], since: i64) -> (Vec<&SnapshotInfo>, u32) {
    let (purge, keep): (Vec<&SnapshotInfo>, Vec<&SnapshotInfo>) = list
        .iter()
        .partition(|s| s.created_at.is_none_or(|t| t >= since));
    (purge, keep.len() as u32)
}

/// Delete the local snapshots that may still hold files deleted for good (see [`select_for_purge`]).
pub async fn purge_since(ctx: &Arc<Ctx>, since: i64) -> Result<SnapshotPurge, IpcError> {
    // `since` is the birth of the deleted item: a value before the first APFS Mac or in the future is
    // a client bug, and would wipe every restore point (ours included) for nothing (audit APP-3).
    let now = pb_core::now_ts();
    if !(PURGE_MIN_SINCE..=now + 300).contains(&since) {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            format!("date de création invalide pour la purge des instantanés : {since}"),
        ));
    }
    LIST_CACHE.invalidate();
    let all = list(ctx).await?;
    let (purge, kept) = select_for_purge(&all, since);
    let mut res = SnapshotPurge {
        kept,
        ..Default::default()
    };
    for s in purge {
        let Some(date) = snapshot_date(&s.name) else {
            continue;
        };
        match run_command(TMUTIL, &["deletelocalsnapshots", date], CMD_TIMEOUT).await {
            Ok(out) if out.success() => res.deleted.push(s.name.clone()),
            Ok(out) => res
                .failed
                .push(format!("{}: {}", s.name, out.stderr.trim())),
            Err(e) => res.failed.push(format!("{}: {e}", s.name)),
        }
    }
    LIST_CACHE.invalidate();
    tracing::info!(
        deleted = res.deleted.len(),
        failed = res.failed.len(),
        kept,
        "local snapshots purged after a secure deletion"
    );
    Ok(res)
}

/// Create a snapshot now.
pub async fn create(ctx: &Arc<Ctx>) -> Result<SnapshotInfo, IpcError> {
    if !cfg!(target_os = "macos") {
        return Err(unavailable("instantanés APFS : macOS uniquement"));
    }
    let out = run_command(TMUTIL, &["localsnapshot"], CMD_TIMEOUT)
        .await
        .map_err(unavailable)?;
    let date = parse_created(&out.stdout)
        .filter(|_| out.success())
        .ok_or_else(|| {
            unavailable(format!(
                "tmutil localsnapshot a échoué : {}",
                if out.stderr.trim().is_empty() {
                    out.stdout.trim()
                } else {
                    out.stderr.trim()
                }
            ))
        })?;
    let mut list = ours(ctx).await;
    list.push(date.clone());
    // Keep the last 200 (macOS purges after ~24 h anyway).
    let skip = list.len().saturating_sub(200);
    let list: Vec<String> = list.into_iter().skip(skip).collect();
    let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
    let saved = ctx.store.run(move |s| s.kv_set(KV_OURS, &json)).await;
    // After the kv write: a list computed from here on sees the new snapshot as ours.
    LIST_CACHE.invalidate();
    saved?;
    Ok(SnapshotInfo {
        name: format!("com.apple.TimeMachine.{date}.local"),
        created_at: date_to_ts(&date),
        ours: true,
    })
}

/// Restore `path` from `snapshot` into `~/Parabellum-Restauration/<snapshot date>/<relative path>`.
pub async fn restore(ctx: &Arc<Ctx>, snapshot: &str, path: &str) -> Result<String, IpcError> {
    let bad = |m: String| IpcError::new(ErrorCode::BadRequest, m);
    let date = snapshot_date(snapshot)
        .ok_or_else(|| bad(format!("instantané invalide : {snapshot}")))?
        .to_string();
    let user =
        crate::system::console_user().ok_or_else(|| unavailable("aucun utilisateur connecté"))?;
    if user.uid == 0 {
        return Err(unavailable("restauration impossible pour root"));
    }
    let rel = relative_to_home(Path::new(path), &user.home).map_err(bad)?;
    if !cfg!(target_os = "macos") {
        return Err(unavailable("instantanés APFS : macOS uniquement"));
    }
    let known = list(ctx).await?;
    if !known.iter().any(|s| s.name == snapshot) {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            format!("instantané {snapshot} introuvable"),
        ));
    }
    let gid = crate::system::user_gid(user.uid)
        .ok_or_else(|| unavailable("groupe de l'utilisateur introuvable"))?;
    let tmp = ctx.paths.tmp_dir();
    detach_stale_mounts(&tmp).await;
    // The snapshot holds the whole data volume (other users, Messages, Mail…): it is mounted inside our
    // root-only 0700 `tmp/`, never under a world-traversable folder, and only root reads it.
    let mount = tmp.join(format!("{MOUNT_PREFIX}{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&mount)
        .map_err(|e| IpcError::new(ErrorCode::Internal, format!("point de montage : {e}")))?;
    let mount_s = mount.to_string_lossy().to_string();
    let mut mounted = false;
    let mut last_err = String::new();
    for volume in [DATA_VOLUME, "/"] {
        match run_command(
            MOUNT_APFS,
            &["-o", "rdonly,nobrowse", "-s", snapshot, volume, &mount_s],
            CMD_TIMEOUT,
        )
        .await
        {
            Ok(o) if o.success() => {
                mounted = true;
                break;
            }
            Ok(o) => last_err = o.stderr.trim().to_string(),
            Err(e) => last_err = e,
        }
    }
    if !mounted {
        let _ = std::fs::remove_dir(&mount);
        return Err(unavailable(format!(
            "montage de l'instantané impossible : {last_err}"
        )));
    }
    // Inside the data-volume snapshot the home folder is at its usual path (`/Users/<name>`).
    let home_in_snap = user
        .home
        .strip_prefix("/")
        .map(|h| mount.join(h))
        .unwrap_or_else(|_| mount.join(&user.home));
    // Staging folder: root-only while root copies, then traversable (0711, not listable) so the user can
    // copy the item out with their own rights.
    let staging = PathBuf::from(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4().simple()));
    let result = stage_and_hand_over(&home_in_snap, &rel, &staging, &user, gid, &date, path).await;
    unmount(&mount_s).await;
    let _ = std::fs::remove_dir(&mount);
    if staging.exists() {
        if let Err(e) = std::fs::remove_dir_all(&staging) {
            tracing::warn!(error = %e, path = %staging.display(), "cannot remove restore staging");
        }
    }
    if let Ok(d) = &result {
        tracing::info!(snapshot, path, dest = %d, "restored from snapshot");
    }
    result
}

/// Mount points of interrupted restores (`tmp/snapshot-*`), detached before a new one.
const MOUNT_PREFIX: &str = "snapshot-";
/// Staging folders of restores (same volume as the home folder).
const STAGING_PREFIX: &str = "/private/var/tmp/parabellum-restore-";

async fn unmount(mount: &str) {
    match run_command(UMOUNT, &[mount], CMD_TIMEOUT).await {
        Ok(o) if o.success() => {}
        _ => {
            if let Err(e) = run_command(UMOUNT, &["-f", mount], CMD_TIMEOUT).await {
                tracing::warn!(mount, error = %e, "cannot unmount snapshot");
            }
        }
    }
}

async fn detach_stale_mounts(tmp: &Path) {
    let Ok(entries) = std::fs::read_dir(tmp) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with(MOUNT_PREFIX) {
            continue;
        }
        let p = e.path().to_string_lossy().to_string();
        unmount(&p).await;
        let _ = std::fs::remove_dir(&p);
    }
}

/// Copy `rel` (relative to the home folder inside the mounted snapshot) as root into a private staging
/// folder, give it to the user, then let `ditto` running **as the user** copy it to
/// `~/Parabellum-Restauration/<date>/<rel>` (no root write inside the home folder).
/// First entry under `root` (itself included, links not followed) not owned by `uid`. An unreadable
/// directory counts as foreign (its content cannot be checked).
fn foreign_entry(root: &Path, uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            return Some(p);
        };
        if md.uid() != uid {
            return Some(p);
        }
        if md.is_dir() {
            let Ok(rd) = std::fs::read_dir(&p) else {
                return Some(p);
            };
            stack.extend(rd.flatten().map(|e| e.path()));
        }
    }
    None
}

async fn stage_and_hand_over(
    home_in_snap: &Path,
    rel: &Path,
    staging: &Path,
    user: &crate::system::ConsoleUser,
    gid: u32,
    date: &str,
    path: &str,
) -> Result<String, IpcError> {
    use std::os::unix::fs::PermissionsExt;
    let internal = |m: String| IpcError::new(ErrorCode::Internal, m);
    // Root reads the snapshot: no component of the path may be a symlink (a `Documents -> /` link in the
    // snapshot would otherwise make root copy files the user cannot read). The item itself may be one:
    // ditto copies links as links.
    let mut cur = home_in_snap.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (i, c) in comps.iter().enumerate() {
        cur.push(c);
        let md = std::fs::symlink_metadata(&cur).map_err(|_| {
            IpcError::new(
                ErrorCode::NotFound,
                format!("{path} n'existait pas dans l'instantané du {date}"),
            )
        })?;
        if i + 1 < comps.len() && !md.is_dir() {
            return Err(IpcError::new(
                ErrorCode::BadRequest,
                format!("{path} : un dossier du chemin est un lien dans l'instantané"),
            ));
        }
    }
    let src = cur;
    // Root copies, then hands the copy to the user: everything copied must already have been the user's.
    // A hard link in the home to a root-only file (`ln /var/db/x ~/x`, allowed on macOS), snapshotted
    // then restored, would otherwise give the user a readable copy of it (audit IPC-7).
    let (check_src, uid) = (src.clone(), user.uid);
    let foreign = tokio::task::spawn_blocking(move || foreign_entry(&check_src, uid))
        .await
        .map_err(|e| internal(e.to_string()))?;
    if let Some(p) = foreign {
        let shown = p
            .strip_prefix(home_in_snap)
            .map(|r| r.display().to_string())
            .unwrap_or_default();
        return Err(IpcError::new(
            ErrorCode::PermissionDenied,
            format!(
                "{path} contient un élément qui n'appartenait pas à l'utilisateur ({shown}) : restauration refusée"
            ),
        ));
    }
    std::fs::create_dir(staging).map_err(|e| internal(format!("dossier de transit : {e}")))?;
    std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| internal(format!("dossier de transit : {e}")))?;
    let name = rel
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "item".into());
    let staged = staging.join(&name);
    let staged_s = staged.to_string_lossy().to_string();
    let src_s = src.to_string_lossy().to_string();
    let copy = run_command(DITTO, &[&src_s, &staged_s], Duration::from_secs(1800))
        .await
        .map_err(|e| internal(format!("ditto : {e}")))?;
    if !copy.success() {
        return Err(internal(format!("ditto : {}", copy.stderr.trim())));
    }
    let owner = format!("{}:{gid}", user.uid);
    let chown = run_command(CHOWN, &["-R", "-h", &owner, &staged_s], CMD_TIMEOUT)
        .await
        .map_err(|e| internal(format!("chown : {e}")))?;
    if !chown.success() {
        return Err(internal(format!("chown : {}", chown.stderr.trim())));
    }
    std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o711))
        .map_err(|e| internal(format!("dossier de transit : {e}")))?;
    let dest = user.home.join(RESTORE_DIR).join(date).join(rel);
    let mut cmd = tokio::process::Command::new(DITTO);
    cmd.arg(&staged)
        .arg(&dest)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &user.home)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    pb_identity::run_as(cmd.as_std_mut(), user.uid, gid);
    match tokio::time::timeout(Duration::from_secs(1800), cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => Ok(dest.to_string_lossy().to_string()),
        Ok(Ok(o)) => Err(internal(format!(
            "ditto : {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ))),
        Ok(Err(e)) => Err(internal(format!("ditto : {e}"))),
        Err(_) => Err(internal("ditto : délai dépassé".into())),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn purge_selects_snapshots_taken_since_the_file_existed() {
        let snap = |name: &str, at: Option<i64>| SnapshotInfo {
            name: name.into(),
            created_at: at,
            ours: false,
        };
        let list = vec![
            snap("com.apple.TimeMachine.2026-11-21-040000.local", Some(400)),
            snap("com.apple.TimeMachine.2026-11-21-030000.local", Some(300)),
            snap("com.apple.TimeMachine.2026-11-21-020000.local", Some(200)),
        ];
        let (purge, kept) = select_for_purge(&list, 300);
        assert_eq!(purge.len(), 2);
        assert_eq!(kept, 1);
        let (purge, kept) = select_for_purge(&list, 500);
        assert!(purge.is_empty());
        assert_eq!(kept, 3);
    }

    use super::*;

    #[test]
    fn restore_refuses_what_the_user_did_not_own() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(d.path()).unwrap().uid();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::write(d.path().join("a/b/f"), b"x").unwrap();
        assert_eq!(foreign_entry(&d.path().join("a"), me), None);
        // Seen as another user's tree: the first entry is reported.
        assert_eq!(
            foreign_entry(&d.path().join("a"), me.wrapping_add(1)),
            Some(d.path().join("a"))
        );
        assert!(foreign_entry(&d.path().join("missing"), me).is_some());
    }

    #[test]
    fn names_and_dates() {
        assert_eq!(
            snapshot_date("com.apple.TimeMachine.2026-10-29-120000.local"),
            Some("2026-10-29-120000")
        );
        assert_eq!(
            snapshot_date("com.apple.TimeMachine.2026-10-29-120000"),
            None
        );
        assert_eq!(
            snapshot_date("com.apple.TimeMachine.2026-1x-29-120000.local"),
            None
        );
        assert!(date_to_ts("2026-10-29-120000").is_some());
        let out = "Snapshots for disk /:\ncom.apple.TimeMachine.2026-10-29-110000.local\ncom.apple.TimeMachine.2026-10-29-120000.local\ncom.apple.os.update-ABC\n";
        let l = parse_list(out, &["2026-10-29-120000".into()]);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].name, "com.apple.TimeMachine.2026-10-29-120000.local");
        assert!(l[0].ours && !l[1].ours);
        assert_eq!(
            parse_created("Created local snapshot with date: 2026-10-29-130501\n").as_deref(),
            Some("2026-10-29-130501")
        );
        assert_eq!(parse_created("error"), None);
    }

    #[test]
    fn restore_paths() {
        let home = Path::new("/Users/q");
        assert_eq!(
            relative_to_home(Path::new("/Users/q/Documents/a.docx"), home).unwrap(),
            PathBuf::from("Documents/a.docx")
        );
        assert!(relative_to_home(Path::new("/Users/q"), home).is_err());
        assert!(relative_to_home(Path::new("/Users/q/../other/x"), home).is_err());
        assert!(relative_to_home(Path::new("/etc/passwd"), home).is_err());
        assert!(relative_to_home(Path::new("Documents/a"), home).is_err());
        assert!(relative_to_home(Path::new("/Users/q/Parabellum-Restauration/x"), home).is_err());
    }
}
