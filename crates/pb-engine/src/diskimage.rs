//! Attaching disk images (DMG) with `hdiutil`, behind [`DiskMounter`].
//!
//! By default the engine runs `hdiutil attach` itself. The unprivileged scan worker cannot: inside its
//! Seatbelt profile `hdiutil` never completes (seen on macOS 15). It installs a mounter that asks the
//! daemon, which runs `hdiutil` **as the worker's user, outside the sandbox** (what a double-click in
//! the Finder does), mounting under the worker's own folder. The image's *content* is still read and
//! parsed by the sandboxed worker; `hdiutil` / `diskimagesiod` and the kernel file system parse the
//! container and the file system either way, whoever asks.

use crate::proc;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub const HDIUTIL: &str = "/usr/bin/hdiutil";
const ATTACH_TIMEOUT: Duration = Duration::from_secs(180);
const DETACH_TIMEOUT: Duration = Duration::from_secs(60);

/// What `hdiutil attach` attached.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiskMount {
    /// `/dev/diskN…` entries (whole disk first after [`DiskMount::detach_targets`]).
    pub devices: Vec<String>,
    pub mounts: Vec<PathBuf>,
}

impl DiskMount {
    /// Whole-disk device (shortest name, e.g. `/dev/disk4`), then each mount point.
    pub fn detach_targets(&self) -> Vec<String> {
        let mut t: Vec<String> = self.devices.clone();
        t.sort_by_key(|d| d.len());
        t.truncate(1);
        t.extend(self.mounts.iter().map(|m| m.to_string_lossy().into_owned()));
        t
    }
}

/// Attaches / detaches disk images for the engine.
pub trait DiskMounter: Send + Sync {
    /// Attach `image` read-only with a random mount point under `mount_root`.
    fn attach(&self, image: &Path, mount_root: &Path) -> Result<DiskMount, String>;
    /// Detach (forced) one target of [`DiskMount::detach_targets`]; `true` when done.
    fn detach(&self, target: &str) -> bool;
}

/// Runs `hdiutil attach` (as `run_as` when given, with `home` as `$HOME`). Whatever got attached is
/// detached again when the command fails.
pub fn hdiutil_attach(
    image: &Path,
    mount_root: &Path,
    run_as: Option<(u32, u32)>,
    home: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<DiskMount, String> {
    let mut cmd = Command::new(HDIUTIL);
    cmd.args([
        "attach",
        "-readonly",
        "-nobrowse",
        "-noautoopen",
        "-noverify",
        // No fsck of an attacker-built filesystem (fsck_hfs / fsck_apfs parse it fully).
        "-noautofsck",
    ]);
    // SAFETY: geteuid has no preconditions.
    let as_root = run_as.is_none() && unsafe { libc::geteuid() } == 0;
    if as_root {
        // Root mounts an attacker's filesystem: no setuid binaries, device nodes or execution from it,
        // whatever it declares (audit FILE-2). For a regular user hdiutil rejects the option ("unknown
        // option", macOS 15) and the kernel makes the mount nosuid,nodev anyway.
        cmd.args(["-mountoptions", "nosuid,nodev,noexec"]);
    }
    cmd.arg("-mountrandom")
        .arg(mount_root)
        .arg("-plist")
        .arg(image)
        // Images with a license agreement: no pager, answer "Y" on stdin.
        .env("PAGER", "/usr/bin/true");
    if let Some(h) = home {
        cmd.env("HOME", h);
    }
    proc::drop_privileges(&mut cmd, run_as);
    let out = proc::run(
        cmd,
        Some(b"Y\n".to_vec()),
        ATTACH_TIMEOUT,
        cancel,
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("cannot run hdiutil: {e}"))?;
    let (devices, mounts) =
        crate::containers::parse_hdiutil_attach(&out.stdout).unwrap_or_default();
    let m = DiskMount { devices, mounts };
    if !out.success() {
        for t in m.detach_targets() {
            if hdiutil_detach(&t, run_as) {
                break;
            }
        }
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        return Err(if out.timed_out {
            "hdiutil attach: délai dépassé".to_string()
        } else {
            format!("hdiutil attach failed: {first}")
        });
    }
    Ok(m)
}

/// `hdiutil detach -force <target>`.
pub fn hdiutil_detach(target: &str, run_as: Option<(u32, u32)>) -> bool {
    let mut cmd = Command::new(HDIUTIL);
    cmd.arg("detach").arg(target).arg("-force");
    proc::drop_privileges(&mut cmd, run_as);
    match proc::run(cmd, None, DETACH_TIMEOUT, None, 64 * 1024) {
        Ok(o) if o.success() => true,
        Ok(o) => {
            tracing::warn!(target = %target, stderr = %String::from_utf8_lossy(&o.stderr), "hdiutil detach failed");
            false
        }
        Err(e) => {
            tracing::warn!(target = %target, error = %e, "hdiutil detach failed");
            false
        }
    }
}

/// The default: `hdiutil` run by this process.
pub struct LocalMounter;

impl DiskMounter for LocalMounter {
    fn attach(&self, image: &Path, mount_root: &Path) -> Result<DiskMount, String> {
        hdiutil_attach(image, mount_root, None, None, None)
    }
    fn detach(&self, target: &str) -> bool {
        hdiutil_detach(target, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_order() {
        let m = DiskMount {
            devices: vec!["/dev/disk4s1".into(), "/dev/disk4".into()],
            mounts: vec![PathBuf::from("/private/tmp/x/mnt/dmg.abc")],
        };
        assert_eq!(
            m.detach_targets(),
            vec![
                "/dev/disk4".to_string(),
                "/private/tmp/x/mnt/dmg.abc".to_string()
            ]
        );
    }
}
