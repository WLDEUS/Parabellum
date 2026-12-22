//! Apple's own YARA rules (XProtect): pattern rules match them, since they hold the very texts our rules
//! look for. Recognised by where they are and who can write them, never by their content: a script can
//! imitate the look of a rules file, but not a file that only Apple or root can put there.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Copy delivered by software updates, protected by SIP.
const XPROTECT_SIP: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara";
/// Copy in use since macOS 15. It carries no SIP flag: owner and permissions only.
const XPROTECT_LIVE: &str =
    "/private/var/protected/xprotect/XProtect.bundle/Contents/Resources/XProtect.yara";
/// The same files seen from the root of the data volume.
const DATA_VOLUME: &str = "/System/Volumes/Data";
/// `SF_RESTRICTED`: only Apple's own processes may change the file while SIP is on.
const SF_RESTRICTED: u32 = 0x0008_0000;

/// What the open file (not its path) says about who can write it.
#[derive(Debug, Clone, Copy)]
struct Origin {
    regular: bool,
    uid: u32,
    mode: u32,
    nlink: u64,
    flags: u32,
}

/// Is the open file `path` one of the two copies of Apple's XProtect rules? `meta` must come from the
/// open file. Always false outside macOS.
pub(crate) fn is_xprotect_rules(path: &Path, meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    let flags = std::os::macos::fs::MetadataExt::st_flags(meta);
    #[cfg(not(target_os = "macos"))]
    let flags = 0;
    cfg!(target_os = "macos")
        && check(
            path,
            Origin {
                regular: meta.is_file(),
                uid: meta.uid(),
                mode: meta.mode(),
                nlink: meta.nlink(),
                flags,
            },
        )
}

fn check(path: &Path, o: Origin) -> bool {
    // Exact text: `Path` equality would accept `//` and `/./`. No other spelling is needed.
    let Some(p) = path.to_str() else {
        return false;
    };
    let p = p.strip_prefix(DATA_VOLUME).unwrap_or(p);
    let sip = o.flags & SF_RESTRICTED != 0;
    (p == XPROTECT_LIVE || (p == XPROTECT_SIP && sip))
        && o.regular
        && o.uid == 0
        && o.mode & 0o022 == 0
        && o.nlink == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    const APPLE: Origin = Origin {
        regular: true,
        uid: 0,
        mode: 0o100644,
        nlink: 1,
        flags: SF_RESTRICTED | 0x20, // restricted,compressed: as on macOS 15
    };

    #[test]
    fn only_the_two_apple_files() {
        let ok = |p: &str, o| check(Path::new(p), o);
        let live = Origin {
            mode: 0o100444,
            flags: 0,
            ..APPLE
        };
        assert!(ok(XPROTECT_SIP, APPLE));
        assert!(ok(XPROTECT_LIVE, live));
        assert!(ok(&format!("{DATA_VOLUME}{XPROTECT_SIP}"), APPLE));
        assert!(ok(&format!("{DATA_VOLUME}{XPROTECT_LIVE}"), live));

        assert!(
            !ok(XPROTECT_SIP, live),
            "the /Library copy needs its SIP flag"
        );
        for (p, good) in [(XPROTECT_SIP, APPLE), (XPROTECT_LIVE, live)] {
            assert!(!ok(p, Origin { uid: 501, ..good }));
            assert!(!ok(p, Origin { nlink: 2, ..good }));
            assert!(!ok(
                p,
                Origin {
                    regular: false,
                    ..good
                }
            ));
            for mode in [0o100664, 0o100646] {
                assert!(!ok(p, Origin { mode, ..good }));
            }
            for other in [
                format!("/Users/Shared{p}"),
                format!("/tmp/x{DATA_VOLUME}{p}"),
                format!("{DATA_VOLUME}{DATA_VOLUME}{p}"),
                format!("/Users/../{p}"),
                format!("{p}/x"),
                format!("{p}.sh"),
                p.replace("XProtect.yara", "Other.yara"),
                p.to_uppercase(),
            ] {
                assert!(!ok(&other, good), "{other}");
            }
        }
    }

    #[test]
    fn ordinary_files_are_not_apple_rules() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("XProtect.yara");
        std::fs::write(&f, b"x").unwrap();
        let meta = std::fs::File::open(&f).unwrap().metadata().unwrap();
        assert!(!is_xprotect_rules(&f, &meta));
        // Path and file must both be right: Apple's path with another file's metadata is refused.
        assert!(!is_xprotect_rules(Path::new(XPROTECT_SIP), &meta));
    }

    /// The real files, on macOS only: recognised, or this module protects nothing. The live copy exists since
    /// macOS 15 and may be absent.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_files_are_recognised() {
        for (p, required) in [(XPROTECT_SIP, true), (XPROTECT_LIVE, false)] {
            let f = match crate::filetype::open_nonblocking(Path::new(p)) {
                Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => continue,
                r => r.expect(p),
            };
            let m = f.metadata().unwrap();
            assert!(is_xprotect_rules(Path::new(p), &m), "{p}: {m:?}");
        }
    }
}
