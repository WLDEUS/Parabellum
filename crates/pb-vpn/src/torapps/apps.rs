//! The chosen applications: which bundles are accepted, how their connections are recognised, whether they rely on
//! WebKit's shared network service ([`webkit`]), and which programs they start outside their bundle.
//!
//! A bundle may belong to the user: every read is bounded, no link is followed, what is decoded is not trusted.

use super::client::clean_text;
use super::webkit::{self, open_regular, Budget, Stamp};
use crate::VpnError;
use pb_core::config::is_app_path;
use pb_core::model::{TorAppInfo, TorUncovered};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const DATA_VOLUME: &str = "/System/Volumes/Data";
const MAX_PLIST: u64 = 1024 * 1024;
/// A few hundred bytes of binary plist can describe billions of values: limits on what is decoded.
const MAX_PLIST_EVENTS: usize = 100_000;
const MAX_PLIST_DEPTH: usize = 32;
const MAX_PLIST_READ: usize = 8 * 1024 * 1024;
/// Places a running application may be moved to.
const MAX_MOVES: usize = 8;
const MAX_KNOWN: usize = 4096;
const MAX_PLACE: usize = 1024;
/// Uncovered programs reported.
pub(super) const MAX_UNCOVERED: usize = 32;

#[derive(Debug, Clone)]
pub struct TorApp {
    pub path: PathBuf,
    pub name: String,
    pub uses_webkit: bool,
    pub missing: bool,
    /// Names the Tor circuits: never given to another application while the client runs.
    pub slot: u32,
    /// State of the bundle when `uses_webkit` was computed.
    pub stamp: Stamp,
    /// Where it was moved while it was running.
    moved: Vec<String>,
    regex: Regex,
}

fn invalid(msg: impl Into<String>) -> VpnError {
    VpnError::Invalid(msg.into())
}

impl TorApp {
    fn new(path: &str, uses_webkit: bool, missing: bool) -> Result<Self, VpnError> {
        let path = path.strip_prefix(DATA_VOLUME).unwrap_or(path);
        if !is_app_path(path) {
            return Err(invalid(format!(
                "« {} » n'est pas une application",
                clean_text(path, 200)
            )));
        }
        let path = Path::new(path);
        Ok(Self {
            regex: matcher(path, &[]).map_err(|e| invalid(e.to_string()))?,
            name: clean_text(&path.file_stem().unwrap_or_default().to_string_lossy(), 100),
            path: path.to_path_buf(),
            uses_webkit,
            missing,
            slot: 0,
            stamp: Stamp::default(),
            moved: vec![],
        })
    }

    /// Check a bundle and read what is needed from it.
    pub fn open(path: &Path, budget: &mut Budget) -> Result<Self, VpnError> {
        let mut app = Self::accept(path)?;
        app.stamp = webkit::stamp(&app.path);
        app.uses_webkit = webkit::used_by(&app.path, budget);
        Ok(app)
    }

    fn accept(path: &Path) -> Result<Self, VpnError> {
        let shown = clean_text(&path.to_string_lossy(), 200);
        let not_app = || invalid(format!("« {shown} » n'est pas une application (.app)"));
        if !path.is_absolute() {
            return Err(not_app());
        }
        let real = path.canonicalize().map_err(|_| not_app())?;
        let app = Self::new(real.to_str().ok_or_else(not_app)?, true, false)?;
        if !is_bundle(&app.path) {
            return Err(not_app());
        }
        if app.path.starts_with("/System") {
            return Err(apple_refused(&app.name));
        }
        let id = bundle_id(&app.path)
            .ok_or_else(|| invalid(format!("« {} » : Info.plist illisible", app.name)))?
            .to_ascii_lowercase();
        if id.starts_with("com.apple.") {
            return Err(apple_refused(&app.name));
        }
        if id.starts_with("org.torproject.") {
            return Err(invalid(
                "Tor Browser a déjà son propre Tor : il n'a pas besoin du mode Tor",
            ));
        }
        if id.starts_with("com.wldeus.parabellum")
            || app.path == Path::new(pb_core::paths::APP_PATH)
        {
            return Err(invalid(
                "Parabellum ne peut pas passer par son propre mode Tor",
            ));
        }
        Ok(app)
    }

    /// Same for an application already in the list: it stays covered even if it is gone or no longer accepted.
    pub fn open_known(path: &Path, budget: &mut Budget) -> Result<Self, VpnError> {
        match (Self::open(path, budget), path.to_str()) {
            // Replaced by a link to another bundle: both are covered.
            (Ok(target), Some(text)) if !target.owns(text) => {
                let mut app = Self::new(text, target.uses_webkit, false)?;
                app.add_place(&target.path.to_string_lossy(), &[]);
                app.stamp = target.stamp;
                Ok(app)
            }
            (Err(e), Some(text)) => {
                tracing::warn!(error = %e, "chosen application kept as it was");
                let mut app = Self::new(text, true, !is_bundle(path))?;
                app.stamp = webkit::stamp(&app.path);
                Ok(app)
            }
            (opened, _) => opened,
        }
    }

    /// Regular expression matching its executables (syntax shared by Go and Rust).
    pub fn pattern(&self) -> &str {
        self.regex.as_str()
    }

    pub fn owns(&self, executable: &str) -> bool {
        self.regex.is_match(executable)
    }

    /// The application now also runs from `place` (its folder, or one executable), which may replace a place none
    /// of the `running` processes uses; false when that changes nothing.
    pub fn add_place(&mut self, place: &str, running: &[Process]) -> bool {
        let place = place.strip_prefix(DATA_VOLUME).unwrap_or(place);
        let valid = place.len() > 1 && place.starts_with('/') && place.len() <= MAX_PLACE;
        if !valid || place.chars().any(char::is_control) || self.owns(place) {
            return false;
        }
        let mut moved = self.moved.clone();
        if moved.len() >= MAX_MOVES {
            let unused = |m: &String| !running.iter().any(|p| is_under(&p.path, m));
            let Some(i) = moved.iter().position(unused) else {
                return false;
            };
            moved.remove(i);
        }
        moved.push(place.to_string());
        let Ok(regex) = matcher(&self.path, &moved) else {
            return false;
        };
        (self.moved, self.regex) = (moved, regex);
        true
    }

    pub fn places(&self) -> &[String] {
        &self.moved
    }

    /// Put back places recorded by a previous daemon.
    pub fn restore_places(&mut self, places: &[String]) {
        for place in places {
            if self.moved.len() < MAX_MOVES {
                self.add_place(place, &[]);
            }
        }
    }

    /// Path of an executable inside the application, with its first `/`.
    fn inside<'a>(&self, executable: &'a str) -> Option<&'a str> {
        let end = self.regex.find(executable)?.end();
        Some(&executable[executable[..end].strip_suffix('/').map_or(end, str::len)..])
    }

    /// Outbound tag.
    pub fn tag(&self) -> String {
        format!("app-{}", self.slot)
    }

    pub fn info(&self) -> TorAppInfo {
        TorAppInfo {
            path: self.path.to_string_lossy().into_owned(),
            name: self.name.clone(),
            uses_webkit: self.uses_webkit,
            missing: self.missing,
        }
    }
}

fn apple_refused(name: &str) -> VpnError {
    invalid(format!(
        "« {name} » est une app d'Apple : son trafic passe par des services communs de macOS, le mode Tor ne peut \
         pas la couvrir"
    ))
}

/// Case is ignored, like on the disks of a Mac: a wrong match ends in Tor. The second form is a copy moved by
/// Gatekeeper (App Translocation).
fn matcher(path: &Path, moved: &[String]) -> Result<Regex, regex::Error> {
    let places: Vec<String> = std::iter::once(path.to_string_lossy().as_ref())
        .chain(moved.iter().map(String::as_str))
        .map(regex::escape)
        .collect();
    Regex::new(&format!(
        "(?i)(^({DATA_VOLUME})?({})(/|$)|/AppTranslocation/[^/]+/d/{}/)",
        places.join("|"),
        regex::escape(&path.file_name().unwrap_or_default().to_string_lossy())
    ))
}

fn is_under(path: &str, place: &str) -> bool {
    let path = path.strip_prefix(DATA_VOLUME).unwrap_or(path);
    let (path, place) = (path.to_lowercase(), place.to_lowercase());
    path.strip_prefix(&place)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_bundle(path: &Path) -> bool {
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    is_dir(path) && is_dir(&path.join("Contents")) && is_dir(&path.join("Contents/MacOS"))
}

/// Reader that fails once `left` bytes have been read, those read twice included.
struct Capped<R> {
    inner: R,
    left: usize,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self
            .left
            .checked_sub(n)
            .ok_or_else(|| std::io::Error::other("Info.plist démesuré"))?;
        Ok(n)
    }
}

impl<R: Seek> Seek for Capped<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn bundle_id(app: &Path) -> Option<String> {
    let f = open_regular(&app.join("Contents/Info.plist")).ok()?;
    let mut bytes = Vec::new();
    f.take(MAX_PLIST + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_PLIST {
        return None;
    }
    parse_bundle_id(bytes)
}

/// `CFBundleIdentifier` of the top-level dictionary, read as a stream.
fn parse_bundle_id(bytes: Vec<u8>) -> Option<String> {
    use plist::stream::{Event, Reader};
    let mut events = Reader::new(Capped {
        inner: Cursor::new(bytes),
        left: MAX_PLIST_READ,
    })
    .take(MAX_PLIST_EVENTS);
    if !matches!(events.next()?.ok()?, Event::StartDictionary(_)) {
        return None;
    }
    let mut depth = 1;
    // Top-level key whose value comes next.
    let mut key: Option<bool> = None;
    loop {
        let event = events.next()?.ok()?;
        match (&event, depth, key) {
            (Event::String(k), 1, None) => {
                key = Some(k == "CFBundleIdentifier");
                continue;
            }
            (Event::String(id), 1, Some(true)) => {
                return Some(id.to_string()).filter(|s| !s.is_empty())
            }
            (_, 1, None | Some(true)) => return None,
            (Event::StartArray(_) | Event::StartDictionary(_), ..) => depth += 1,
            (Event::EndCollection, ..) => depth -= 1,
            _ => {}
        }
        if depth > MAX_PLIST_DEPTH {
            return None;
        }
        if depth == 1 {
            key = None;
        }
    }
}

/// One line of `ps` ([`PS_ARGS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: i32,
    pub ppid: i32,
    /// With the pid, identifies the process.
    pub start: String,
    pub path: String,
}

pub const PS_ARGS: [&str; 2] = ["-axo", "pid=,ppid=,lstart=,comm="];

pub fn parse_ps(out: &str) -> Vec<Process> {
    // `lstart` is made of 5 words: Thu Dec 24 01:28:30 2026.
    let parse = |line: &str| {
        let mut rest = line;
        let mut word = || {
            let (word, after) = rest.trim_start().split_once(' ')?;
            rest = after;
            Some(word.to_string())
        };
        let (pid, ppid) = (word()?.parse().ok()?, word()?.parse().ok()?);
        let start = [word()?, word()?, word()?, word()?, word()?].join(" ");
        let path = rest.trim().to_string();
        Some(Process {
            pid,
            ppid,
            start,
            path,
        })
    };
    out.lines().filter_map(parse).collect()
}

/// Processes seen running from a chosen application.
#[derive(Default)]
pub struct Known(HashMap<(i32, String), KnownProcess>);

struct KnownProcess {
    app: PathBuf,
    path: String,
    file: Option<FileId>,
}

pub type FileId = (u64, u64);

fn file_id(path: &str) -> Option<FileId> {
    let md = std::fs::metadata(path).ok()?;
    Some((md.dev(), md.ino()))
}

/// What only the disks can tell. They may never answer (network share): read in the background.
#[derive(Default)]
pub struct Facts {
    pub apps: Vec<AppFacts>,
    pub files: HashMap<String, FileId>,
}

pub struct AppFacts {
    pub path: PathBuf,
    /// Bundle `path` now leads to: itself, unless it became a link to one that could be chosen.
    pub real: PathBuf,
    pub missing: bool,
    pub stamp: Stamp,
}

impl Facts {
    pub fn read(apps: Vec<PathBuf>, files: Vec<String>) -> Self {
        let app = |path: PathBuf| {
            let real = match path.canonicalize() {
                Ok(real) if real != path => TorApp::accept(&real).ok().map(|a| a.path),
                _ => None,
            }
            .unwrap_or_else(|| path.clone());
            AppFacts {
                missing: !is_bundle(&real),
                stamp: webkit::stamp(&real),
                path,
                real,
            }
        };
        Self {
            apps: apps.into_iter().map(app).collect(),
            files: files
                .into_iter()
                .filter_map(|f| file_id(&f).map(|id| (f, id)))
                .collect(),
        }
    }
}

impl Known {
    fn has(&self, p: &Process) -> bool {
        let known = self.0.get(&(p.pid, p.start.clone()));
        known.is_some_and(|k| k.path == p.path && k.file.is_some())
    }

    /// Executables [`Self::follow`] needs the identity of.
    pub fn to_identify(&self, processes: &[Process], apps: &[TorApp]) -> Vec<String> {
        let needed = |p: &&Process| {
            if apps.iter().any(|a| a.owns(&p.path)) {
                !self.has(p)
            } else {
                self.app_of(p).is_some()
            }
        };
        let paths: HashSet<&str> = processes
            .iter()
            .filter(needed)
            .map(|p| p.path.as_str())
            .collect();
        paths.into_iter().map(String::from).collect()
    }

    /// Learn from `processes`; the applications moved while they run also match their new place from now on.
    /// Returns those, with that place.
    pub fn follow(
        &mut self,
        processes: &[Process],
        files: &HashMap<String, FileId>,
        apps: &mut [TorApp],
    ) -> Vec<(String, String)> {
        let alive: HashSet<(i32, &str)> = processes
            .iter()
            .map(|p| (p.pid, p.start.as_str()))
            .collect();
        self.0
            .retain(|(pid, start), _| alive.contains(&(*pid, start.as_str())));
        let mut moves = Vec::new();
        for p in processes {
            let key = (p.pid, p.start.clone());
            if let Some(app) = apps.iter().find(|a| a.owns(&p.path)) {
                let room = self.0.len() < MAX_KNOWN || self.0.contains_key(&key);
                if room && !self.has(p) {
                    let known = KnownProcess {
                        app: app.path.clone(),
                        path: p.path.clone(),
                        file: files.get(&p.path).copied(),
                    };
                    self.0.insert(key, known);
                }
                continue;
            }
            let Some(known) = self.0.get(&key) else {
                continue;
            };
            let Some(app) = apps.iter_mut().find(|a| a.path == known.app) else {
                continue;
            };
            // Otherwise it now runs another program, which is reported as uncovered.
            let place = moved_to(app, known, &p.path, files.get(&p.path));
            if let Some(place) = place.filter(|place| app.add_place(place, processes)) {
                moves.push((app.name.clone(), clean_text(&place, 500)));
            }
        }
        moves
    }

    fn app_of(&self, p: &Process) -> Option<&Path> {
        let known = self.0.get(&(p.pid, p.start.clone()))?;
        Some(&known.app)
    }
}

/// New folder of the application, or failing that `path` alone, if it is the same executable elsewhere.
fn moved_to(
    app: &TorApp,
    known: &KnownProcess,
    path: &str,
    file: Option<&FileId>,
) -> Option<String> {
    if known.file.is_some() && known.file.as_ref() != file {
        return None;
    }
    let folder = app
        .inside(&known.path)
        .filter(|i| i.len() > 1)
        .and_then(|i| path.strip_suffix(i))
        .filter(|f| f.len() > 1);
    match folder {
        Some(folder) if folder.to_ascii_lowercase().ends_with(".app") => Some(folder.to_string()),
        Some(_) => Some(path.to_string()),
        None => known.file.map(|_| path.to_string()),
    }
}

/// Programs started, directly or not, by a chosen application and running from outside every chosen bundle.
/// At most [`MAX_UNCOVERED`], one line per program.
pub fn uncovered(processes: &[Process], apps: &[TorApp], known: &Known) -> Vec<TorUncovered> {
    let mut children: HashMap<i32, Vec<&Process>> = HashMap::new();
    for p in processes.iter().filter(|p| p.pid != p.ppid) {
        children.entry(p.ppid).or_default().push(p);
    }
    let mut found: Vec<TorUncovered> = Vec::new();
    for app in apps {
        let mut seen = HashSet::new();
        let mut todo: Vec<&Process> = processes
            .iter()
            .filter(|p| app.owns(&p.path) || known.app_of(p) == Some(app.path.as_path()))
            .collect();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.pid) {
                continue;
            }
            todo.extend(children.get(&p.pid).into_iter().flatten());
            // Not absolute: a process that has just ended.
            if !p.path.starts_with('/') || apps.iter().any(|a| a.owns(&p.path)) {
                continue;
            }
            let path = clean_text(&p.path, 500);
            if found.iter().any(|u| u.path == path) {
                continue;
            }
            if found.len() == MAX_UNCOVERED {
                return found;
            }
            found.push(TorUncovered {
                app: app.name.clone(),
                path,
            });
        }
    }
    found
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A bundle whose executable is `exe`.
    pub(in crate::torapps) fn bundle(dir: &Path, name: &str, id: &str, exe: &[u8]) -> PathBuf {
        let app = dir.join(name);
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(app.join("Contents/MacOS/main"), exe).unwrap();
        let info = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"#
        );
        std::fs::write(app.join("Contents/Info.plist"), info).unwrap();
        app.canonicalize().unwrap()
    }

    fn open(path: &Path) -> Result<TorApp, VpnError> {
        TorApp::open(path, &mut Budget::new())
    }

    fn open_known(path: &Path) -> TorApp {
        TorApp::open_known(path, &mut Budget::new()).unwrap()
    }

    #[test]
    fn pattern_matches_only_the_bundle() {
        for name in [
            "Firefox.app",
            "My App (2).app",
            "Café+Crème [bêta].app",
            "a.b$^|c.app",
            "x\\Q{1}*.app",
        ] {
            let app = TorApp::new(&format!("/Applications/{name}"), false, false).unwrap();
            let yes = [
                format!("/Applications/{name}/Contents/MacOS/x"),
                format!("/System/Volumes/Data/Applications/{name}/Contents/MacOS/x"),
                format!(
                    "/private/var/folders/a/b/T/AppTranslocation/0-1/d/{name}/Contents/MacOS/x"
                ),
            ];
            for path in yes {
                assert!(app.owns(&path), "{path}");
            }
            let no = [
                format!("/Applications/{name}2/Contents/MacOS/x"),
                format!("/Users/a/Applications/{name}/Contents/MacOS/x"),
                format!(
                    "/Applications/{}/Contents/MacOS/x",
                    name.replacen('.', "_", 1)
                ),
                "/usr/bin/curl".into(),
            ];
            for path in no {
                assert!(!app.owns(&path), "{path}");
            }
        }
    }

    #[test]
    fn refuses_what_cannot_be_covered() {
        let d = tempfile::tempdir().unwrap();
        let ok = bundle(d.path(), "Café (1).app", "org.example.cafe", b"#!");
        let app = open(&ok).unwrap();
        assert_eq!((app.name.as_str(), app.uses_webkit), ("Café (1)", false));
        // A link gives the real path.
        let link = d.path().join("Link.app");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert_eq!(open(&link).unwrap().path, ok);

        for (id, word) in [
            ("com.apple.Safari", "Apple"),
            ("COM.APPLE.mail", "Apple"),
            ("org.torproject.torbrowser", "Tor Browser"),
            ("com.wldeus.parabellum", "Parabellum"),
            ("", "Info.plist"),
        ] {
            let app = bundle(d.path(), "Bad.app", id, b"");
            let err = open(&app).unwrap_err().to_string();
            assert!(err.contains(word), "{id}: {err}");
            // Already in the list: still covered.
            assert!(open_known(&app).uses_webkit);
        }
        let folder = d.path().join("Folder");
        std::fs::create_dir(&folder).unwrap();
        let empty = d.path().join("Empty.app");
        std::fs::create_dir(&empty).unwrap();
        let file = d.path().join("File.app");
        std::fs::write(&file, "").unwrap();
        for bad in [&folder, &empty, &file, &d.path().join("None.app")] {
            assert!(open(bad).is_err(), "{bad:?}");
        }
        assert!(open(Path::new("Firefox.app")).is_err());
        let gone = open_known(Path::new("/nowhere/Gone.app"));
        assert!(gone.missing && gone.uses_webkit);

        // The plist must not be read through a link.
        std::fs::remove_file(ok.join("Contents/Info.plist")).unwrap();
        std::fs::write(d.path().join("Info.plist"), "").unwrap();
        std::os::unix::fs::symlink(d.path().join("Info.plist"), ok.join("Contents/Info.plist"))
            .unwrap();
        assert!(open(&ok).is_err());
    }

    /// Binary plist whose objects are `objects` (references on one byte, the first one is the root).
    fn bplist(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for o in objects {
            offsets.push(out.len() as u16);
            out.extend(o);
        }
        let table = out.len() as u64;
        offsets.iter().for_each(|o| out.extend(o.to_be_bytes()));
        out.extend([0, 0, 0, 0, 0, 0, 2, 1]);
        for v in [objects.len() as u64, 0, table] {
            out.extend(v.to_be_bytes());
        }
        out
    }

    fn text(s: &str) -> Vec<u8> {
        let mut out = vec![0x5f, 0x10, s.len() as u8];
        out.extend(s.as_bytes());
        out
    }

    #[test]
    fn hostile_info_plist_is_bounded() {
        let started = std::time::Instant::now();
        // Root: {"a": bomb, "CFBundleIdentifier": "org.example.x"}, in both orders.
        let bomb = |refs: [u8; 4]| {
            let mut root = vec![0xd2];
            root.extend(refs);
            let mut objects = vec![
                root,
                text("a"),
                text("CFBundleIdentifier"),
                text("org.example.x"),
            ];
            // 30 lists, each holding 10 times the next one.
            for i in 0..30 {
                let mut list = vec![0xaa];
                list.extend([5 + i; 10]);
                objects.push(list);
            }
            objects.push(text(&"x".repeat(200)));
            parse_bundle_id(bplist(&objects))
        };
        let answers = [bomb([1, 2, 4, 3]), bomb([2, 1, 3, 4])];
        assert!(answers.contains(&None), "{answers:?}");
        let harmless = bplist(&[
            vec![0xd2, 1, 2, 4, 3],
            text("a"),
            text("CFBundleIdentifier"),
            text("org.example.x"),
            vec![0xa2, 3, 3],
        ]);
        assert_eq!(parse_bundle_id(harmless).as_deref(), Some("org.example.x"));

        let xml = |body: &str| {
            parse_bundle_id(format!("<plist version=\"1.0\">{body}</plist>").into_bytes())
        };
        let id = "<key>CFBundleIdentifier</key><string>org.example.x</string>";
        let deep = "<array>".repeat(100_000);
        assert_eq!(xml(&format!("<dict><key>a</key>{deep}")), None);
        assert_eq!(xml(&format!("<array><dict>{id}</dict></array>")), None);
        let nested = format!(
            "<dict><key>a</key><dict>{}</dict><key>b</key><string>CFBundleIdentifier</string>{id}</dict>",
            id.replace("example", "wrong")
        );
        assert_eq!(xml(&nested).as_deref(), Some("org.example.x"));
        let number = "<dict><key>CFBundleIdentifier</key><integer>1</integer></dict>";
        assert_eq!(xml(number), None);
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn children_outside_the_bundle_are_uncovered() {
        let app = |p: &str| TorApp::new(p, false, false).unwrap();
        let apps = [
            app("/Applications/Code (1).app"),
            app("/Applications/B.app"),
        ];
        let date = "Thu Dec 24 01:28:30 2026";
        let ps = parse_ps(&format!(
            "    1     0 {date} /sbin/launchd\n\
             \x20 10     1 {date} /Applications/Code (1).app/Contents/MacOS/Code\n\
             \x20 11    10 {date} /Applications/Code (1).app/Contents/Frameworks/Helper (GPU).app/Contents/MacOS/h\n\
             \x20 12    11 Fri Jan  2 01:28:30 2026     /bin/zsh\n\
             \x20 13    12 {date} /usr/bin/git\n\
             \x20 14    12 {date} /usr/bin/git\n\
             \x20 15    12 {date} /Applications/B.app/Contents/MacOS/B\n\
             \x20 16    12 {date} (gone)\n\
             \x20 20     1 {date} /usr/bin/ssh\n\
             garbage\n",
        ));
        assert_eq!(ps.len(), 9);
        let found = uncovered(&ps, &apps, &Known::default());
        let mut paths: Vec<&str> = found.iter().map(|u| u.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, ["/bin/zsh", "/usr/bin/git"]);
        assert!(found.iter().all(|u| u.app == "Code (1)"));

        // Bounded, and a loop of parents ends.
        let mut many = vec![
            Process {
                pid: 10,
                ppid: 11,
                start: String::new(),
                path: "/Applications/B.app/Contents/MacOS/B".into(),
            },
            Process {
                pid: 11,
                ppid: 10,
                start: String::new(),
                path: "/bin/sh".into(),
            },
        ];
        many.extend((100..300).map(|pid| Process {
            pid,
            ppid: 10,
            start: String::new(),
            path: format!("/tmp/{pid}"),
        }));
        assert_eq!(
            uncovered(&many, &apps, &Known::default()).len(),
            MAX_UNCOVERED
        );
    }

    #[test]
    fn a_running_app_is_followed_when_it_moves() {
        let mut apps = [TorApp::new("/Applications/A.app", false, false).unwrap()];
        let process = |pid, start: &str, path: &str| Process {
            pid,
            ppid: 1,
            start: start.into(),
            path: path.into(),
        };
        let none = HashMap::new();
        let mut known = Known::default();
        let exe = "/Applications/A.app/Contents/MacOS/A";
        assert!(known
            .follow(&[process(5, "t1", exe)], &none, &mut apps)
            .is_empty());

        // The pid was given to another program, or this one is not ours.
        let trash = "/Users/x/.Trash/A 2.app/Contents/MacOS/A";
        assert!(known
            .follow(&[process(5, "t2", trash)], &none, &mut apps)
            .is_empty());
        assert!(!apps[0].owns(trash));

        known.follow(&[process(5, "t1", exe)], &none, &mut apps);
        let moves = known.follow(&[process(5, "t1", trash)], &none, &mut apps);
        assert_eq!(moves, [("A".into(), "/Users/x/.Trash/A 2.app".into())]);
        assert!(apps[0].owns(trash) && apps[0].owns(exe));
        assert!(apps[0].owns("/Users/x/.Trash/A 2.app/Contents/Helpers/h"));
        assert!(!apps[0].owns("/Users/x/.Trash/B.app/Contents/MacOS/A"));
        assert!(known
            .follow(&[process(5, "t1", trash)], &none, &mut apps)
            .is_empty());

        // It became another program: uncovered, not a move.
        let git = [process(5, "t1", "/usr/bin/git")];
        assert!(known.follow(&git, &none, &mut apps).is_empty());
        assert_eq!(uncovered(&git, &apps, &known)[0].path, "/usr/bin/git");

        // Bounded.
        for i in 0..20 {
            known.follow(&[process(5, "t1", exe)], &none, &mut apps);
            let place = format!("/tmp/{i}.app/Contents/MacOS/A");
            known.follow(&[process(5, "t1", &place)], &none, &mut apps);
        }
        assert_eq!(apps[0].moved.len(), MAX_MOVES);
        assert!(apps[0].owns("/tmp/19.app/Contents/MacOS/A"));
        // The places in use stay.
        let running: Vec<Process> = (apps[0].moved.iter())
            .map(|m| process(5, "t1", &format!("{DATA_VOLUME}{m}/Contents/MacOS/A")))
            .collect();
        assert!(!apps[0].add_place("/tmp/new.app", &running));
        assert!(apps[0].add_place("/tmp/new.app", &running[1..]));
        assert!(!apps[0].owns(&running[0].path) && apps[0].owns(&running[1].path));
    }

    #[test]
    fn a_move_is_the_same_file_elsewhere() {
        let app = TorApp::new("/Applications/A.app", false, false).unwrap();
        let known = |file| KnownProcess {
            app: app.path.clone(),
            path: "/Applications/A.app/Contents/MacOS/A".into(),
            file,
        };
        let moved = |file, path: &str, now: Option<FileId>| {
            moved_to(&app, &known(file), path, now.as_ref())
        };
        let (bundle, plain) = ("/x/B.app/Contents/MacOS/A", "/x/y/Contents/MacOS/A");
        let id = Some((1, 2));
        assert_eq!(moved(id, bundle, id).as_deref(), Some("/x/B.app"));
        assert_eq!(moved(id, bundle, Some((1, 3))), None);
        assert_eq!(moved(id, bundle, None), None);
        assert_eq!(moved(None, bundle, None).as_deref(), Some("/x/B.app"));
        // Not a bundle: never the whole folder.
        assert_eq!(moved(id, plain, id).as_deref(), Some(plain));
        assert_eq!(moved(None, plain, None).as_deref(), Some(plain));
        assert_eq!(moved(id, "/x/A", id).as_deref(), Some("/x/A"));
        assert_eq!(moved(None, "/x/A", id), None);
    }
}
