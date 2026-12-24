//! Start a program under another account.
//!
//! [`run_as`] is the only way the service starts a helper under another uid/gid. In the child, between
//! `fork` and `exec`, it:
//! 1. sets the group list to the account's own group only (`setgroups(1, [gid])`, when root),
//! 2. switches group (`setgid`), then account (`setuid`),
//! 3. checks the real and effective ids, and that root cannot be regained when it was dropped,
//! 4. re-enters the working directory set on the command, now as the target account.
//!
//! Any failure aborts the launch (`spawn` returns the error) instead of running the program with the
//! wrong identity. Do not combine it with `CommandExt::uid` / `CommandExt::gid`: the standard library
//! would then apply its own group handling on top.
//!
//! The hook allocates nothing and takes no lock: everything it needs is prepared in the parent.

use libc::{
    chdir, getegid, geteuid, getgid, getuid, gid_t, setgid, setgroups, setuid, uid_t, EINVAL, EPERM,
};
use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;

/// Working directory to enter again once the identity has changed.
enum Cwd {
    /// No `current_dir` on the command: the child keeps the caller's directory.
    Unset,
    Dir(CString),
    /// Relative path or interior NUL: refused, the launch fails.
    Invalid,
}

/// Runs `cmd` as `uid` / `gid`, with `gid` as its only group.
///
/// Order: call it **after** `current_dir`. The working directory known at this point must be absolute;
/// it is entered again once the identity has changed, so it is resolved with the target account's
/// rights. A relative (or unrepresentable) one makes the launch fail with `EINVAL`. A `current_dir`
/// set after this call would be entered with the caller's rights only: don't.
///
/// When the caller is not root, the group list is left alone (only root may change it): switching to
/// the caller's own ids still works, switching to anyone else fails at `spawn` with `EPERM`.
pub fn run_as(cmd: &mut std::process::Command, uid: u32, gid: u32) {
    let cwd = match cmd.get_current_dir() {
        None => Cwd::Unset,
        Some(d) if !d.is_absolute() => Cwd::Invalid,
        Some(d) => CString::new(d.as_os_str().as_bytes()).map_or(Cwd::Invalid, Cwd::Dir),
    };
    // SAFETY: the hook runs in the forked child before `exec`. It only calls async-signal-safe
    // syscalls on integers and on `cwd`, a NUL-terminated buffer allocated in the parent and owned
    // by the closure; it allocates nothing and takes no lock.
    unsafe {
        cmd.pre_exec(move || switch(uid, gid, &cwd));
    }
}

/// [`run_as`] when `ids` is set; with `None` nothing is installed and the command keeps the caller's
/// identity. For an async command, pass `tokio::process::Command::as_std_mut()`.
pub fn run_as_ids(cmd: &mut std::process::Command, ids: Option<(u32, u32)>) {
    if let Some((uid, gid)) = ids {
        run_as(cmd, uid, gid);
    }
}

fn os_err(code: i32) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(code))
}

/// False when root was given up for `uid` yet `regain_root` still succeeds.
fn root_stays_dropped(was_root: bool, uid: uid_t, regain_root: impl FnOnce() -> bool) -> bool {
    !(was_root && uid != 0) || !regain_root()
}

fn switch(uid: uid_t, gid: gid_t, cwd: &Cwd) -> io::Result<()> {
    let dir: Option<&CStr> = match cwd {
        Cwd::Unset => None,
        Cwd::Dir(d) => Some(d),
        Cwd::Invalid => return os_err(EINVAL),
    };
    let groups = [gid];
    // SAFETY: plain syscalls; `groups` and `dir` outlive the calls that read them.
    unsafe {
        let was_root = geteuid() == 0;
        if was_root && setgroups(1, groups.as_ptr()) != 0 {
            return os_err(EPERM);
        }
        if setgid(gid) != 0 || setuid(uid) != 0 {
            return os_err(EPERM);
        }
        if getegid() != gid || getgid() != gid || geteuid() != uid || getuid() != uid {
            return os_err(EPERM);
        }
        if !root_stays_dropped(was_root, uid, || setuid(0) == 0) {
            return os_err(EPERM);
        }
        if let Some(dir) = dir {
            if chdir(dir.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn is_root() -> bool {
        // SAFETY: no preconditions.
        unsafe { geteuid() == 0 }
    }

    fn nobody() -> Option<(u32, u32)> {
        let ask = |flag: &str| -> Option<u32> {
            let out = Command::new("id").args([flag, "nobody"]).output().ok()?;
            String::from_utf8(out.stdout).ok()?.trim().parse().ok()
        };
        Some((ask("-u")?, ask("-g")?))
    }

    #[test]
    fn child_gets_only_its_own_group() {
        if !is_root() {
            return;
        }
        let (uid, gid) = nobody().expect("nobody account");
        assert!(uid != 0 && gid != 0);
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "id -u; id -g; id -G; pwd"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null());
        run_as(&mut cmd, uid, gid);
        let out = cmd.output().expect("spawn");
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(lines[0].trim(), uid.to_string());
        assert_eq!(lines[1].trim(), gid.to_string());
        let groups: Vec<u32> = lines[2]
            .split_whitespace()
            .map(|g| g.parse().unwrap())
            .collect();
        assert_eq!(groups, vec![gid]);
        assert_eq!(lines[3].trim(), "/");
    }

    #[test]
    fn invalid_ids_abort_the_launch() {
        // `u32::MAX` is `(uid_t)-1` / `(gid_t)-1`: rejected by setuid / setgid (and never the
        // caller's own ids), so the child must not run, root or not.
        for (uid, gid) in [(u32::MAX, u32::MAX), (u32::MAX, 0), (0, u32::MAX)] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "exit 0"]).env_clear().stdin(Stdio::null());
            run_as(&mut cmd, uid, gid);
            assert!(cmd.status().is_err(), "launched with {uid}/{gid}");
        }
    }

    #[test]
    fn unreachable_working_directory_aborts_the_launch() {
        if !is_root() {
            return;
        }
        let (uid, gid) = nobody().expect("nobody account");
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        std::os::unix::fs::chown(dir.path(), Some(0), Some(0)).unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"])
            .env_clear()
            .current_dir(&inner)
            .stdin(Stdio::null());
        run_as(&mut cmd, uid, gid);
        assert!(cmd.status().is_err());
    }

    #[test]
    fn relative_working_directory_aborts_the_launch() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"])
            .env_clear()
            .current_dir(".")
            .stdin(Stdio::null());
        // SAFETY: no preconditions.
        let (uid, gid) = unsafe { (getuid(), getgid()) };
        run_as(&mut cmd, uid, gid);
        assert!(cmd.status().is_err());
    }

    #[test]
    fn regaining_root_is_refused() {
        let regained = || true;
        let refused = || false;
        assert!(!root_stays_dropped(true, 65534, regained));
        assert!(root_stays_dropped(true, 65534, refused));
        // Staying root on purpose, or never having been root: nothing to check.
        assert!(root_stays_dropped(true, 0, regained));
        assert!(root_stays_dropped(false, 501, regained));
    }

    #[test]
    fn root_target_still_launches() {
        if !is_root() {
            return;
        }
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null());
        run_as(&mut cmd, 0, 0);
        assert!(cmd.status().unwrap().success());
    }

    #[test]
    fn no_ids_installs_nothing() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]).env_clear().stdin(Stdio::null());
        run_as_ids(&mut cmd, None);
        assert!(cmd.status().unwrap().success());
    }
}
