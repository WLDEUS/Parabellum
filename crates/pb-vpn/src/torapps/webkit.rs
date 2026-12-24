//! Does an application rely on WebKit, whose network traffic leaves from a service shared by the whole Mac?
//!
//! Every Mach-O of the bundle is searched for the name of the framework: a load command as well as a string given to
//! `dlopen`. Whatever could not be read, or lies beyond the [`Budget`], counts as yes.

use once_cell::sync::Lazy;
use regex::bytes::Regex;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_DEPTH: usize = 32;
const CHUNK: usize = 1024 * 1024;
/// The second name is the SwiftUI side of WebKit.
static NAMES: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?-u)WebKit(_SwiftUI)?\.framework").expect("static regex"));
/// Longest match, minus one byte.
const OVERLAP: usize = "WebKit_SwiftUI.framework".len() - 1;

/// What one analysis may cost, all applications together.
pub struct Budget {
    bytes: u64,
    entries: usize,
    until: Instant,
}

impl Budget {
    pub fn new() -> Self {
        Self::of(4 << 30, 300_000, Duration::from_secs(5))
    }

    fn of(bytes: u64, entries: usize, time: Duration) -> Self {
        Self {
            bytes,
            entries,
            until: Instant::now() + time,
        }
    }

    /// `None` once exhausted.
    fn spend(&mut self, entries: usize, bytes: usize) -> Option<()> {
        self.entries = self.entries.checked_sub(entries)?;
        self.bytes = self.bytes.checked_sub(bytes as u64)?;
        (Instant::now() < self.until).then_some(())
    }
}

pub fn used_by(app: &Path, budget: &mut Budget) -> bool {
    search(app, &app.join("Contents"), MAX_DEPTH, budget).unwrap_or(true)
}

/// `None`: could not look everywhere.
fn search(app: &Path, dir: &Path, depth: usize, budget: &mut Budget) -> Option<bool> {
    let depth = depth.checked_sub(1)?;
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        budget.spend(1, 0)?;
        let path = entry.path();
        let kind = entry.file_type().ok()?;
        let found = if kind.is_dir() {
            search(app, &path, depth, budget)?
        } else if kind.is_file() {
            names_webkit(&mut open_regular(&path).ok()?, budget)?
        } else if kind.is_symlink() {
            // Inside the bundle the target is seen on its own; elsewhere it is not looked at.
            match path.canonicalize() {
                Ok(target) => !target.starts_with(app),
                Err(e) if e.kind() == ErrorKind::NotFound => false,
                Err(_) => return None,
            }
        } else {
            false
        };
        if found {
            return Some(true);
        }
    }
    Some(false)
}

/// False for anything but a Mach-O.
fn names_webkit(f: &mut File, budget: &mut Budget) -> Option<bool> {
    let mut buf = Vec::new();
    f.take(4).read_to_end(&mut buf).ok()?;
    let Ok(magic) = <[u8; 4]>::try_from(buf.as_slice()) else {
        return Some(false);
    };
    if !matches!(
        u32::from_be_bytes(magic),
        0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe | 0xcafe_babf
    ) {
        return Some(false);
    }
    loop {
        let read = f.take(CHUNK as u64).read_to_end(&mut buf).ok()?;
        budget.spend(0, read)?;
        if NAMES.is_match(&buf) {
            return Some(true);
        }
        if read == 0 {
            return Some(false);
        }
        buf.drain(..buf.len().saturating_sub(OVERLAP));
    }
}

/// Open a regular file, not a link, without waiting.
pub(super) fn open_regular(path: &Path) -> std::io::Result<File> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("fichier ordinaire attendu"));
    }
    Ok(f)
}

/// Changes when the bundle is replaced or updated. A few `stat`, no more.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stamp(Vec<Option<[i64; 5]>>);

pub fn stamp(app: &Path) -> Stamp {
    let parts = [
        "",
        "Contents",
        "Contents/MacOS",
        "Contents/Frameworks",
        "Contents/Info.plist",
        "Contents/_CodeSignature/CodeResources",
    ];
    let of = |part: &str| {
        let md = std::fs::symlink_metadata(app.join(part)).ok()?;
        // The inode change time cannot be forged, but macOS touches that of the folder at every launch.
        let changed = if md.is_dir() { 0 } else { md.ctime_nsec() };
        let (dev, ino) = (md.dev() as i64, md.ino() as i64);
        Some([dev, ino, md.mtime(), md.mtime_nsec(), changed])
    };
    Stamp(parts.iter().map(|p| of(p)).collect())
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::apps::tests::bundle;
    use super::*;

    /// 64-bit Mach-O holding `text`.
    pub(in crate::torapps) fn macho(text: &str) -> Vec<u8> {
        let mut out = 0xfeed_facf_u32.to_le_bytes().to_vec();
        out.extend([0; 28]);
        out.extend(text.as_bytes());
        out
    }

    pub(in crate::torapps) const WEBKIT: &str =
        "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit";
    const PLAIN: &str = "/usr/lib/libSystem.B.dylib";

    #[test]
    fn found_anywhere_in_the_bundle() {
        let d = tempfile::tempdir().unwrap();
        let used = |app: &Path| used_by(app, &mut Budget::new());
        for (i, dir) in [
            "MacOS",
            "Frameworks/A.framework/Versions/A",
            "PlugIns/P.appex/Contents/MacOS",
            "XPCServices/X.xpc/Contents/MacOS",
            "Helpers",
            "Library/LoginItems/L.app/Contents/MacOS",
            "Resources/deep/er",
            "SharedSupport",
        ]
        .iter()
        .enumerate()
        {
            let app = bundle(d.path(), &format!("{i}.app"), "org.example.x", b"#!");
            let dir = app.join("Contents").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bin"), macho(PLAIN)).unwrap();
            // Only a text, not a program.
            std::fs::write(dir.join("notes"), WEBKIT).unwrap();
            assert!(!used(&app), "{dir:?}");
            std::fs::write(dir.join("bin2"), macho(WEBKIT)).unwrap();
            assert!(used(&app), "{dir:?}");
        }
    }

    #[test]
    fn found_across_chunks_and_in_fat_files() {
        let d = tempfile::tempdir().unwrap();
        let mut n = 0;
        let mut check = |exe: &[u8]| {
            n += 1;
            let app = bundle(d.path(), &format!("{n}.app"), "org.example.x", exe);
            used_by(&app, &mut Budget::new())
        };
        for shift in [0, 5, 12, 24] {
            let pad = "x".repeat(CHUNK + 4 - 32 - shift);
            assert!(check(&macho(&format!("{pad}WebKit.framework/WebKit"))));
        }
        assert!(check(&macho("_WebKit_SwiftUI.framework")));
        let mut fat = 0xcafe_babe_u32.to_be_bytes().to_vec();
        fat.extend(macho(PLAIN));
        assert!(!check(&fat));
        fat.extend(macho(WEBKIT));
        assert!(check(&fat));
    }

    #[test]
    fn in_doubt_the_answer_is_yes() {
        let d = tempfile::tempdir().unwrap();
        let app = bundle(d.path(), "A.app", "org.example.x", &macho(PLAIN));
        let minute = Duration::from_secs(60);
        assert!(!used_by(&app, &mut Budget::of(1000, 100, minute)));
        assert!(used_by(&app, &mut Budget::of(10, 100, minute)));
        assert!(used_by(&app, &mut Budget::of(1000, 2, minute)));
        assert!(used_by(&app, &mut Budget::of(1000, 100, Duration::ZERO)));
        assert!(used_by(&d.path().join("None.app"), &mut Budget::new()));

        let link = app.join("Contents/link");
        std::os::unix::fs::symlink("MacOS/main", &link).unwrap();
        assert!(!used_by(&app, &mut Budget::new()));
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/usr", &link).unwrap();
        assert!(used_by(&app, &mut Budget::new()));
    }

    #[test]
    fn stamp_follows_an_update() {
        let d = tempfile::tempdir().unwrap();
        let app = bundle(d.path(), "A.app", "org.example.x", b"#!");
        let first = stamp(&app);
        assert_eq!(first, stamp(&app));
        std::fs::write(app.join("Contents/new"), "").unwrap();
        std::fs::rename(app.join("Contents/new"), app.join("Contents/Info.plist")).unwrap();
        assert_ne!(first, stamp(&app));
    }
}
