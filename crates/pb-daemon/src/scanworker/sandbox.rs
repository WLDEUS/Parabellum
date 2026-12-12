//! Privilege drop and Seatbelt profile of the scan worker (and of clamd, see `crate::clamd`).
//!
//! Order in the worker: load the engine as root → create the work folder → [`drop_privileges`] →
//! [`enter`] the profile → read requests. A failure in any step ends the worker with
//! [`super::EXIT_ISOLATION_FAILED`] before it has looked at a single file.

use std::path::Path;

/// Tools the engine runs inside the profile (`pb-engine`: PKG expansion, signing, ClamAV, background
/// QoS). `hdiutil` is not one of them: it never completes in a sandbox, so the daemon attaches disk
/// images for the worker (`FromWorker::Attach`).
pub const ALLOWED_EXEC: &[&str] = &[
    "/usr/sbin/pkgutil",
    "/usr/bin/codesign",
    "/usr/sbin/spctl",
    "/usr/sbin/taskpolicy",
    "/usr/bin/true",
    "/usr/local/clamav/bin/clamscan",
    "/opt/homebrew/bin/clamscan",
    "/usr/local/bin/clamscan",
];

/// Mach services a parser exploit would use to get out (open apps / URLs through LaunchServices, read
/// the pasteboard, talk to TCC, send Apple events) are refused even though `mach-lookup` is otherwise
/// open (codesign, pkgutil and Security need a long, version-dependent list of services).
const DENIED_MACH: &[&str] = &[
    "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb",
    "com.apple.lsd.modifydb",
    "com.apple.pasteboard.1",
    "com.apple.tccd",
    "com.apple.tccd.system",
    "com.apple.coreservices.appleevents",
    "com.apple.window_proxies",
    "com.apple.windowserver.active",
    "com.apple.SystemConfiguration.configd",
    "com.apple.networkd",
    "com.apple.nsurlsessiond",
    "com.apple.nehelper",
];

fn sbpl_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Seatbelt (SBPL) profile of the scan worker. `work` = its private temp folder (the only writable
/// place, DMG mounts included), `clamd_socket` = the only socket it may connect to.
pub fn worker_profile(work: &Path, clamd_socket: Option<&Path>) -> String {
    let mut p = String::from(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow process-info* (target self))\n\
         (allow sysctl-read)\n\
         (allow file-read*)\n\
         (allow file-ioctl)\n\
         (allow iokit-open)\n\
         (allow ipc-posix-shm)\n\
         (allow mach-lookup)\n",
    );
    p.push_str("(allow process-exec");
    for e in ALLOWED_EXEC {
        p.push_str(&format!(" (literal {})", sbpl_string(e)));
    }
    p.push_str(")\n");
    let w = sbpl_string(&work.to_string_lossy());
    p.push_str(&format!(
        "(allow file-write* (subpath {w}) (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n\
"
    ));
    p.push_str("(deny network*)\n");
    if let Some(s) = clamd_socket {
        p.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))\n",
            sbpl_string(&s.to_string_lossy())
        ));
    }
    p.push_str("(deny mach-lookup");
    for m in DENIED_MACH {
        p.push_str(&format!(" (global-name {})", sbpl_string(m)));
    }
    p.push_str(")\n(deny appleevent-send)\n");
    p
}

/// Profile of clamd: it parses every byte streamed to it, so it gets even less — no process, no
/// network except its own listening socket, writes only in its folder.
pub fn clamd_profile(dir: &Path, socket: &Path) -> String {
    let d = sbpl_string(&dir.to_string_lossy());
    let s = sbpl_string(&socket.to_string_lossy());
    format!(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow process-info* (target self))\n\
         (allow sysctl-read)\n\
         (allow file-read*)\n\
         (allow file-write* (subpath {d}) (literal \"/dev/null\"))\n\
         (allow process-exec (regex #\"/clamd$\"))\n\
         (deny network*)\n\
         (allow network-bind network-inbound (local unix-socket (path-literal {s})))\n\
         (allow mach-lookup (global-name \"com.apple.system.logger\") (global-name \"com.apple.system.notification_center\") (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\
         (deny appleevent-send)\n"
    )
}

/// setgroups + setgid + setuid to `(uid, gid)`, then checks that root cannot be regained. No-op when
/// not root (development instance, CI).
pub fn drop_privileges(uid: u32, gid: u32) -> Result<(), String> {
    // SAFETY: plain libc calls on integers / a stack array.
    unsafe {
        if libc::geteuid() != 0 {
            return Ok(());
        }
        if uid == 0 {
            return Err("refus de rester root".into());
        }
        let groups = [gid as libc::gid_t];
        if libc::setgroups(1, groups.as_ptr()) != 0 {
            return Err(format!("setgroups: {}", std::io::Error::last_os_error()));
        }
        if libc::setgid(gid as libc::gid_t) != 0 {
            return Err(format!("setgid: {}", std::io::Error::last_os_error()));
        }
        if libc::setuid(uid as libc::uid_t) != 0 {
            return Err(format!("setuid: {}", std::io::Error::last_os_error()));
        }
        if libc::geteuid() == 0 || libc::getuid() == 0 || libc::setuid(0) == 0 {
            return Err("les privilèges root n'ont pas été abandonnés".into());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::os::raw::{c_char, c_int};
    extern "C" {
        // <sandbox.h>: with flags 0, `profile` is the text of an SBPL profile.
        pub fn sandbox_init(
            profile: *const c_char,
            flags: u64,
            errorbuf: *mut *mut c_char,
        ) -> c_int;
        pub fn sandbox_free_error(errorbuf: *mut c_char);
    }
}

/// Applies `profile` to this process (irreversible; children inherit it). Off macOS: unsupported.
pub fn enter(profile: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let c = std::ffi::CString::new(profile).map_err(|_| "profil invalide".to_string())?;
        let mut err: *mut std::os::raw::c_char = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated profile; `err` is an out-pointer freed below.
        let rc = unsafe { ffi::sandbox_init(c.as_ptr(), 0, &mut err) };
        if rc == 0 {
            return Ok(());
        }
        let msg = if err.is_null() {
            "sandbox_init a échoué".to_string()
        } else {
            // SAFETY: on failure `err` points at a NUL-terminated message owned by libsandbox.
            let m = unsafe { std::ffi::CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: allocated by sandbox_init.
            unsafe { ffi::sandbox_free_error(err) };
            m
        };
        Err(format!("Seatbelt : {msg}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = profile;
        Err("Seatbelt n'existe que sur macOS".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_quotes_paths_and_denies_network() {
        let p = worker_profile(
            Path::new("/private/tmp/pb \"x\""),
            Some(Path::new("/private/var/run/parabellum-clamd/clamd.sock")),
        );
        assert!(p.contains(r#"(subpath "/private/tmp/pb \"x\"")"#));
        assert!(p.contains("(deny network*)"));
        let deny = p.find("(deny network*)").unwrap();
        let allow = p.find("(allow network-outbound").unwrap();
        assert!(
            allow > deny,
            "the socket exception must come after the network deny"
        );
        assert!(p.contains("com.apple.coreservices.launchservicesd"));
        assert!(!p.contains("(allow network*)"));
        assert_eq!(p.matches('(').count(), p.matches(')').count());
        let c = clamd_profile(
            Path::new("/private/var/run/parabellum-clamd"),
            Path::new("/private/var/run/parabellum-clamd/clamd.sock"),
        );
        assert_eq!(c.matches('(').count(), c.matches(')').count());
        assert!(!c.contains("(allow mach-lookup)\n"));
    }

    #[test]
    fn drop_is_noop_when_not_root() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(drop_privileges(12345, 12345).is_ok());
        }
    }
}
