//! Limits and Seatbelt profile of the document worker, applied before it reads the document.

use std::io;

/// (resource, limit). Processes are not limited here (the limit is per user): the profile denies fork.
/// Memory and total duration are watched by the supervisor.
const LIMITS: [(Resource, libc::rlim_t); 4] = [
    (libc::RLIMIT_CPU, 150),
    (libc::RLIMIT_FSIZE, 0),
    (libc::RLIMIT_CORE, 0),
    (libc::RLIMIT_NOFILE, 64),
];

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type Resource = libc::c_int;

/// Folders and files CoreGraphics, CoreText and ColorSync load code, fonts and profiles from.
const READABLE: &str = "(subpath \"/System/Library\") (subpath \"/System/Cryptexes\") \
    (subpath \"/System/Volumes/Preboot/Cryptexes\") (subpath \"/usr/lib\") (subpath \"/usr/share\") \
    (subpath \"/Library/Fonts\") (subpath \"/Library/ColorSync\") (subpath \"/private/var/db/dyld\") \
    (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\")";

/// Mach services: the font server (`com.apple.fonts`, `com.apple.FontObjectsServer`), without which text
/// in non-embedded fonts is lost, and the two passive ones every framework expects.
const MACH: [&str; 4] = [
    "com.apple.fonts",
    "com.apple.FontObjectsServer",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
];

/// Seatbelt (SBPL) profile. The document arrives on an already open descriptor, so no user folder is
/// readable, not even the one of the document. The last matching rule wins: the refusals come last and
/// also cancel what `system.sb` allows.
pub fn profile() -> String {
    let mach: String = MACH
        .iter()
        .map(|m| format!(" (global-name \"{m}\")"))
        .collect();
    format!(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow sysctl-read)\n\
         (allow process-info* (target self))\n\
         (allow file-read* {READABLE})\n\
         (allow file-map-executable (subpath \"/System/Library\") (subpath \"/usr/lib\"))\n\
         (allow file-read-metadata (literal \"/\") (literal \"/Library\") (literal \"/private\") \
         (literal \"/private/var\") (literal \"/var\"))\n\
         (deny file-read* (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/tmp\") \
         (subpath \"/private/var/folders\") (subpath \"/System/Volumes/Data/Users\") \
         (subpath \"/System/Volumes/Data/Volumes\") (subpath \"/System/Volumes/Data/private\"))\n\
         (deny file-write*)\n\
         (deny process-fork)\n\
         (deny process-exec*)\n\
         (deny network*)\n\
         (deny iokit-open)\n\
         (deny mach-lookup)\n\
         (allow mach-lookup{mach})\n\
         (deny appleevent-send)\n"
    )
}

fn limit_resources() -> io::Result<()> {
    for (resource, wanted) in LIMITS {
        let mut l = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `l` is a valid rlimit for both calls.
        unsafe {
            if libc::getrlimit(resource, &mut l) != 0 {
                return Err(io::Error::last_os_error());
            }
            // A limit cannot be raised above the current hard one.
            let v = wanted.min(l.rlim_max);
            l = libc::rlimit {
                rlim_cur: v,
                rlim_max: v,
            };
            if libc::setrlimit(resource, &l) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Locks this process down for good. The caller must not read the document if this fails. Always fails
/// off macOS.
pub fn enter() -> Result<(), String> {
    limit_resources().map_err(|e| format!("setrlimit : {e}"))?;
    pb_core::seatbelt::enter(&profile())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_is_balanced_and_strict() {
        let p = profile();
        let mut depth = 0i32;
        for c in p.chars() {
            depth += match c {
                '(' => 1,
                ')' => -1,
                _ => 0,
            };
            assert!(depth >= 0, "{p}");
        }
        assert_eq!(depth, 0, "{p}");
        assert_eq!(p.matches('"').count() % 2, 0);
        assert!(p.starts_with("(version 1)\n(deny default)\n"));
        // Last match wins: nothing is allowed again after the refusals, except the short Mach list.
        let import = p.find("(import").unwrap();
        for deny in [
            "(deny file-write*)",
            "(deny process-fork)",
            "(deny process-exec*)",
            "(deny network*)",
            "(deny iokit-open)",
            "(deny mach-lookup)",
            "(deny appleevent-send)",
        ] {
            let at = p.find(deny).unwrap_or_else(|| panic!("{deny} missing"));
            assert!(at > import);
            let allowed: Vec<&str> = p[at..]
                .lines()
                .filter(|l| l.starts_with("(allow"))
                .collect();
            assert!(
                allowed
                    .iter()
                    .all(|l| l.starts_with("(allow mach-lookup (global-name ")),
                "{allowed:?}"
            );
        }
        for l in p.lines().filter(|l| l.starts_with("(allow")) {
            for bad in [
                "write",
                "network",
                "fork",
                "exec",
                "Users",
                "tmp",
                "subpath \"/\"",
            ] {
                assert!(
                    !l.contains(bad) || l.starts_with("(allow file-map-executable"),
                    "{l}"
                );
            }
            // No operation is open to every file or service.
            assert!(l == "(allow sysctl-read)" || l.contains(" ("), "{l}");
        }
    }
}
