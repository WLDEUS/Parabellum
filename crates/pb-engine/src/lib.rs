//! Parabellum scanning engine.
//!
//! The engine does not implement detection logic itself; it orchestrates:
//! * the threat-DB **hash sets** (memory-mapped, binary search) and the local allowlist,
//! * **YARA-X** (built-in rules + bundle rules, compiled once and cached),
//! * **ClamAV**: a `clamd` the daemon starts on demand and unloads when idle ([`clamd`], streamed with
//!   `INSTREAM`), else `clamscan` in batches,
//! * the **ML** classifiers (`pb-ml`, suspicious-only): Mach-O and scripts (shell, AppleScript,
//!   JXA, Python, JavaScript, Perl), each optional in the bundle,
//! * **containers**: ZIP / tar / gzip in memory with zip-bomb limits; DMG (`hdiutil`, read-only
//!   mount) and PKG (`pkgutil --expand-full`) on macOS,
//! * Apple **code signing** (`codesign` / `spctl`, macOS),
//! * a reversible **quarantine** ([`quarantine::Quarantine`]).
//!
//! Scoring rules are documented in [`scoring`]. Everything is synchronous: the daemon calls the
//! engine from `spawn_blocking`. An [`Engine`] is immutable after [`Engine::load`] (except the local
//! allowlist and its caches); on a DB update the daemon builds a new one and swaps it.
//!
//! Report paths of container members are `<container path>!/<inner path>`; member verdicts roll up
//! into their container (so the container — the only thing that exists on disk — carries the
//! verdict the daemon acts on). `ScanTotals::threats` counts on-disk items only.

pub mod filetype;
pub mod quarantine;
pub mod scoring;

pub mod clamd;
pub mod diskimage;

mod cache;
mod clamav;
mod containers;
mod hashdb;
mod proc;
mod safefs;
mod signing;
mod walk;
mod yara;

pub use walk::{auto_workers, MAX_WORKERS};

pub use clamav::parse_output as parse_clamscan_output;
pub use pb_core::model::{
    Detection, DetectionEngine, FileKind, QuarantineEntry, ScanReport, Severity, SigningInfo,
    Verdict,
};
pub use quarantine::{normalize_path, Quarantine, QuarantineError, QuarantinePolicy};

use cache::TwoGenCache;
use hashdb::{DigestSet, NameIndex};
use pb_core::config::Config;
use pb_core::paths::Paths;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

/// Files up to this size are read once into memory (hash + YARA + ML on the same buffer); larger
/// files (up to `max_file_size`) are hashed in a stream and only their first `IN_MEMORY_LIMIT` bytes
/// are content-scanned (ClamAV, when enabled, still sees the whole file).
pub const IN_MEMORY_LIMIT: u64 = 64 * 1024 * 1024;
const SCAN_CACHE_CAPACITY: usize = 20_000;
const SIGN_CACHE_CAPACITY: usize = 4_096;
const HASH_BUF: usize = 1024 * 1024;
/// Largest file hashed in full. Beyond it, or for a sparse file (most of it never written), the digest
/// covers the first [`IN_MEMORY_LIMIT`] bytes, the last 1 MiB and the size: two `truncate -s 8E` files
/// used to keep both real-time slots reading zeros for years (audit FILE-1). Real malware this big is
/// not in hash databases anyway; YARA still sees the head and the tail.
pub const FULL_HASH_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
/// A file whose allocated blocks are under this fraction of its size is sparse.
const SPARSE_RATIO: u64 = 8;
const PARTIAL_TAIL: u64 = 1024 * 1024;
const MAX_ROLLUP_DETECTIONS: usize = 20;
const MIB: u64 = 1024 * 1024;

/// Options of one scan request.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanOptions {
    /// Run ClamAV (`clamscan`, batched) on on-disk files.
    pub use_clamav: bool,
    /// Run the ML classifier on Mach-O files.
    pub use_ml: bool,
    /// Always attach Apple code-signing info to Mach-O reports (otherwise computed only when a
    /// decision needs it). macOS only.
    pub compute_signing: bool,
    /// Descend into directories.
    pub recursive: bool,
    /// Follow symbolic links (files and directories).
    pub follow_symlinks: bool,
    /// Files larger than this are hashed and hash-checked only.
    pub max_file_size: u64,
    /// Nested container depth.
    pub archive_max_depth: u32,
    /// Max uncompressed bytes extracted from one top-level container (all nesting levels).
    pub archive_max_total: u64,
    /// Max entries inspected in one top-level container (all nesting levels).
    pub archive_max_entries: u32,
    /// Mount DMGs read-only and scan their content (macOS).
    pub mount_dmg: bool,
    /// Expand PKGs and scan scripts + payload (macOS).
    pub expand_pkg: bool,
    /// Never scanned (component-wise prefix match).
    pub exclude_prefixes: Vec<PathBuf>,
    /// `scan_paths` only: skip (without hashing or counting) regular files whose type is not
    /// executable / script / container / app-related, decided from path, mode and the first bytes
    /// ([`filetype::is_risky`]). For multi-TB volumes and retro-hunts.
    pub only_risky_types: bool,
    /// Run pattern rules on inert text too ([`pb_core::inert`]). Off at rest; on when an interpreter
    /// was just handed the file (`sh payload.json`).
    pub scan_inert_text: bool,
    /// Walk only into directories on these file systems (`st_dev`); empty: no restriction. Full scans:
    /// the startup disk, not devfs, swap, network shares or volumes mounted inside a home.
    pub allowed_devices: Vec<u64>,
    /// Skip cloud-only (dataless) files and folders: reading one would download it (iCloud Drive,
    /// File Provider). macOS only.
    pub skip_dataless: bool,
    /// `scan_paths`: analysis threads (1: walk and analyse on the calling thread). See [`walk`].
    pub workers: usize,
    /// ClamAV through this `clamd` socket (files streamed one by one) instead of `clamscan` batches.
    pub clamd_socket: Option<PathBuf>,
    /// Incremental scans (PERF-5): an unchanged file whose clean verdict is younger than this keeps it
    /// across ClamAV database updates (our hash DB is still checked every time, and new rules or
    /// models still invalidate it). 0: every ClamAV database update re-reads every file.
    pub clamav_recheck_secs: u64,
}

/// `SF_DATALESS` (`sys/stat.h`): the content lives in the cloud and is fetched when the file is read.
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

/// Cloud-only placeholder (macOS); never on other systems.
pub fn is_dataless(m: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        m.st_flags() & SF_DATALESS != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = m;
        false
    }
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self::from_config(&Config::default(), false)
    }
}

impl ScanOptions {
    /// Options from the user configuration. `~` in `scan.exclude_paths` is not expanded (use
    /// [`ScanOptions::from_config_for_user`]); such entries simply never match.
    pub fn from_config(cfg: &Config, use_clamav: bool) -> Self {
        Self {
            use_clamav,
            use_ml: cfg.ml.enabled,
            compute_signing: false,
            recursive: true,
            follow_symlinks: false,
            max_file_size: cfg.scan.max_file_size_mb.saturating_mul(MIB),
            archive_max_depth: cfg.scan.archive_max_depth,
            archive_max_total: cfg.scan.archive_max_total_mb.saturating_mul(MIB),
            archive_max_entries: cfg.scan.archive_max_entries,
            mount_dmg: cfg.scan.mount_dmg,
            expand_pkg: cfg.scan.expand_pkg,
            exclude_prefixes: cfg.scan.exclude_paths.iter().map(PathBuf::from).collect(),
            only_risky_types: false,
            scan_inert_text: false,
            allowed_devices: Vec::new(),
            skip_dataless: false,
            workers: 1,
            clamd_socket: None,
            clamav_recheck_secs: u64::from(cfg.scan.clamav_recheck_days) * 86_400,
        }
    }

    /// Like [`ScanOptions::from_config`], expanding `~` in exclusions with the console user's home.
    pub fn from_config_for_user(cfg: &Config, use_clamav: bool, home: &Path) -> Self {
        let mut o = Self::from_config(cfg, use_clamav);
        o.exclude_prefixes = cfg
            .scan
            .exclude_paths
            .iter()
            .map(|p| pb_core::expand_user_path(p, home))
            .collect();
        o
    }

    /// Fingerprint of everything that changes a report (part of the scan-cache key).
    fn fingerprint(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (
            self.use_clamav,
            self.use_ml,
            self.compute_signing,
            self.max_file_size,
            self.archive_max_depth,
            self.archive_max_total,
            self.archive_max_entries,
            self.mount_dmg,
            self.expand_pkg,
            self.scan_inert_text,
        )
            .hash(&mut h);
        h.finish()
    }
}

/// What the engine has loaded (shown in the status / components views).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct EngineStats {
    pub db_version: Option<String>,
    pub malware_hashes: u64,
    pub allow_hashes: u64,
    /// Compiled YARA rules, built-in rules included.
    pub yara_rules: u64,
    pub ml_model_version: Option<String>,
    /// Every ML classifier (loaded or not) with its metrics.
    pub models: Vec<pb_core::model::ModelInfo>,
    pub clamav_available: bool,
    pub clamav_version: Option<String>,
    /// Non-fatal problems found while loading (rejected YARA files, corrupt hash file…).
    pub warnings: Vec<String>,
}

/// Counters of a `scan_paths` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScanTotals {
    /// Reports emitted (container members included).
    pub files: u64,
    pub bytes: u64,
    /// On-disk items with verdict != clean (members roll up into their container).
    pub threats: u64,
    /// Reports carrying an `error`.
    pub errors: u64,
    pub cancelled: bool,
}

/// Fatal engine errors.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("yara: {0}")]
    Yara(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Scan-cache key: identity + change markers of the file, and the options fingerprint. The DB
/// version is implicit: the cache lives in the `Engine`, which is rebuilt on every DB update.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    opts: u64,
}

impl CacheKey {
    fn new(m: &std::fs::Metadata, opts: u64) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            ctime_ns: i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
            opts,
        }
    }
}

/// Persistent content-addressed verdicts (the daemon's database). Only clean, self-contained results are
/// stored (no detection, no error, no code-signing dependency), under a key made of the content hash,
/// how the file was typed, and [`Engine::content_fingerprint`] + the options: a new threat DB, new rules,
/// another binary or other options never reuse an old verdict.
pub trait VerdictStore: Send + Sync {
    fn get(&self, key: &str) -> Option<ScanReport>;
    fn put(&self, key: &str, report: &ScanReport);
    /// Incremental scans (audit 2026-12, PERF-5): clean verdict of an unchanged file, found from its
    /// `stat` alone (no read). See [`StatEntry`]. Default: no such cache.
    fn get_stat(&self, _key: &str) -> Option<StatEntry> {
        None
    }
    fn put_stat(&self, _key: &str, _entry: &StatEntry) {}
}

/// What an incremental re-scan needs to trust an unchanged file without reading it: its SHA-256 (checked
/// against the *current* hash DB, which changes every night), the fingerprint of everything else the
/// verdict depends on (rules, patterns, models, signers, ClamAV, options), and the clean report.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StatEntry {
    pub sha256: String,
    pub rules_fp: String,
    /// ClamAV signature set the verdict was made with (`None`: ClamAV not used).
    #[serde(default)]
    pub clamav_db: Option<String>,
    /// When the file was last fully analysed (Unix seconds).
    #[serde(default)]
    pub at: i64,
    /// Clean because its hash is on an allowlist: reused only while it still is.
    #[serde(default)]
    pub allowlisted: bool,
    pub report: ScanReport,
}

/// The path's `stat` and the open file's `fstat` name the same, unchanged file.
fn same_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    )
}

/// `ClamAV 1.4.1/27000/Sat Oct 25 2026` → (`ClamAV 1.4.1`, `27000/Sat Oct 25 2026`).
fn split_clamav_version(v: &str) -> (&str, Option<&str>) {
    match v.split_once('/') {
        Some((engine, db)) => (engine, Some(db)),
        None => (v, None),
    }
}

/// Key of the stat cache: path (bundle / inert-text decisions depend on it), identity and change
/// markers of the file, and the options.
fn stat_key(path: &Path, m: &std::fs::Metadata, opts_fp: u64) -> String {
    let mut h = Sha256::new();
    h.update(path.as_os_str().as_encoded_bytes());
    h.update([0]);
    h.update(
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{:x}",
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            opts_fp
        )
        .as_bytes(),
    );
    // 128 bits are plenty for a cache key and keep a million rows small (PERF-6).
    format!("st1:{}", hex::encode(&h.finalize()[..16]))
}

/// SHA-256 of every regular file under `dir` (sorted relative paths and contents): the bundle's rules
/// and models, whatever their names.
fn hash_tree(h: &mut Sha256, dir: &Path) {
    let mut files: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    files.sort();
    for f in files {
        let rel = f.strip_prefix(dir).unwrap_or(&f);
        let bytes = std::fs::read(&f).unwrap_or_default();
        h.update((rel.as_os_str().len() as u64).to_le_bytes());
        h.update(rel.as_os_str().as_encoded_bytes());
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
}

/// The scanning engine. `Send + Sync`; share it behind an `Arc`.
pub struct Engine {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    paths: Paths,
    db_version: Option<String>,
    malware: DigestSet,
    allow: DigestSet,
    names: NameIndex,
    team_ids: HashSet<String>,
    yara: yara::YaraRules,
    ml: Option<pb_ml::MlModel>,
    ml_threshold: f32,
    ml_only_untrusted: bool,
    ml_script: Option<pb_ml::MlModel>,
    ml_script_threshold: f32,
    model_infos: Vec<pb_core::model::ModelInfo>,
    clamav: Option<clamav::ClamAv>,
    internal_excludes: Vec<PathBuf>,
    warnings: Vec<String>,
    local_allow: RwLock<HashSet<hashdb::Digest>>,
    sign_cache: Mutex<TwoGenCache<hashdb::Digest, Option<SigningInfo>>>,
    scan_cache: Mutex<TwoGenCache<CacheKey, ScanReport>>,
    /// Everything a verdict depends on besides the content and the options (hex SHA-256).
    content_fp: String,
    /// Same, minus the hash lists and the DB version, and with ClamAV's engine version only: what an
    /// unchanged file's clean verdict depends on across nightly DB updates (PERF-5).
    rules_fp: String,
    /// Where DMGs are mounted (default: the daemon's private `tmp/`; the unprivileged scan worker uses
    /// its own folder).
    work_dir: Option<PathBuf>,
    /// Who runs `hdiutil attach` (default: this process).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    mounter: Option<Arc<dyn diskimage::DiskMounter>>,
    verdicts: RwLock<Option<Arc<dyn VerdictStore>>>,
}

/// Per-call scanning context.
pub(crate) struct Ctx<'e> {
    pub opts: &'e ScanOptions,
    pub cancel: &'e AtomicBool,
    pub yara: yara_x::Scanner<'e>,
    pub fingerprint: u64,
}

impl Ctx<'_> {
    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// Top-level analyses waiting for their ClamAV batch.
#[derive(Default)]
struct ClamBatch {
    items: Vec<Analysis>,
    paths: Vec<PathBuf>,
    arg_bytes: usize,
}

impl ClamBatch {
    fn push(&mut self, a: Analysis, p: PathBuf) {
        self.arg_bytes += p.as_os_str().len() + 1;
        self.paths.push(p);
        self.items.push(a);
    }

    fn is_full(&self) -> bool {
        self.items.len() >= clamav::BATCH_SIZE || self.arg_bytes >= clamav::MAX_ARG_BYTES
    }
}

/// Shared extraction budget of one top-level container (all nesting levels).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    pub bytes: u64,
    pub entries: u32,
}

impl Budget {
    fn for_opts(o: &ScanOptions) -> Self {
        Self {
            bytes: o.archive_max_total,
            entries: o.archive_max_entries,
        }
    }
    /// Consumes one entry; false when exhausted.
    pub(crate) fn take_entry(&mut self) -> bool {
        if self.entries == 0 {
            return false;
        }
        self.entries -= 1;
        true
    }
    pub(crate) fn take_bytes(&mut self, n: u64) {
        self.bytes = self.bytes.saturating_sub(n);
    }
}

/// Member results folded into a container.
#[derive(Debug, Default, Clone)]
pub(crate) struct Rollup {
    pub verdict: Verdict,
    pub score: f32,
    pub detections: Vec<Detection>,
}

impl Rollup {
    /// Adds a member report; `container` is the display path of the container.
    pub(crate) fn add(&mut self, member: &ScanReport, container: &str) {
        if member.verdict == Verdict::Clean {
            return;
        }
        self.verdict = self.verdict.max(member.verdict);
        self.score = self.score.max(member.score);
        let inner = member
            .path
            .strip_prefix(container)
            .and_then(|s| s.strip_prefix("!/"))
            .unwrap_or(&member.path);
        for d in &member.detections {
            if self.detections.len() >= MAX_ROLLUP_DETECTIONS {
                break;
            }
            let mut d = d.clone();
            d.details = Some(match d.details {
                Some(x) => format!("in {inner}: {x}"),
                None => format!("in {inner}"),
            });
            self.detections.push(d);
        }
    }
}

/// In-progress analysis of one item.
pub(crate) struct Analysis {
    pub report: ScanReport,
    pub own: Vec<Detection>,
    pub members: Rollup,
    pub trusted: bool,
    pub allowlisted: bool,
    /// On-disk path eligible for ClamAV (top-level only).
    pub clamav_path: Option<PathBuf>,
    pub cache_key: Option<CacheKey>,
    /// Key in the persistent verdict store (top-level on-disk files, store attached, not allowlisted).
    pub persist_key: Option<String>,
    /// Stat-cache key and content hash, written with the verdict when it is self-contained (PERF-5).
    pub stat_key: Option<(String, String)>,
    /// Sent to ClamAV and no answer merged yet: the verdict is incomplete, never persisted.
    pub clamav_pending: bool,
    /// (dev, ino, size, mtime, ctime) of the file we read, checked again after clamscan re-opened it
    /// by path: a swap in between must not store ClamAV's « clean » under our digest (audit FILE-6).
    pub clamav_identity: Option<[i64; 5]>,
    started: Instant,
    notes: Vec<String>,
    /// Report is already final (scan-cache hit).
    done: bool,
}

impl Analysis {
    fn new(display: String) -> Self {
        Self {
            report: ScanReport {
                path: display,
                ..Default::default()
            },
            own: Vec::new(),
            members: Rollup::default(),
            trusted: false,
            allowlisted: false,
            persist_key: None,
            stat_key: None,
            clamav_pending: false,
            clamav_identity: None,
            clamav_path: None,
            cache_key: None,
            started: Instant::now(),
            notes: Vec::new(),
            done: false,
        }
    }

    pub(crate) fn note(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if !self.notes.contains(&msg) {
            self.notes.push(msg);
        }
    }

    /// Recomputes verdict / score / detections / error / duration from the parts.
    pub(crate) fn finalize(&mut self) {
        if self.done {
            return;
        }
        if self.allowlisted {
            self.report.verdict = Verdict::Clean;
            self.report.score = 0.0;
            self.report.detections.clear();
        } else {
            let (v, s) = scoring::score(&self.own, self.trusted);
            self.report.verdict = v.max(self.members.verdict);
            self.report.score = s.max(self.members.score);
            self.report.detections = self
                .own
                .iter()
                .cloned()
                .chain(self.members.detections.iter().cloned())
                .collect();
        }
        self.report.error = (!self.notes.is_empty()).then(|| self.notes.join("; "));
        self.report.duration_ms = self.started.elapsed().as_millis() as u64;
    }
}

/// Facts about a buffer being analysed.
pub(crate) struct ContentInfo<'p> {
    /// Real on-disk path (top-level files, DMG/PKG members), for codesign and container tools.
    pub disk_path: Option<&'p Path>,
    /// SHA-256 of the whole content (`None` if it could not be computed, e.g. truncated member).
    pub digest: Option<hashdb::Digest>,
    /// Size of the whole content.
    pub size: u64,
    /// `data` is only a prefix of the content.
    pub truncated: bool,
    /// Content too large: hash checks only.
    pub hash_only: bool,
    /// Last bytes of the content (DMG trailer), when `data` does not end at EOF.
    pub tail: Option<Vec<u8>>,
}

fn read_team_ids(path: &Path) -> HashSet<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return HashSet::new();
    };
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| signing::is_team_id(l))
        .map(str::to_owned)
        .collect()
}

/// Streaming SHA-256 of a file (1 MiB buffer), lowercase hex.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = filetype::open_nonblocking(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Reads up to `keep` bytes into memory while hashing the first `size` bytes of `file`.
/// YARA over `data`. A timeout on an executable or a script is itself a finding (Suspicious, never
/// auto-quarantined): a file crafted to make the rules time out was otherwise reported clean in real
/// time (audit FILE-9). The error note keeps the report out of every cache.
fn yara_pass(ctx: &mut Ctx<'_>, a: &mut Analysis, kind: FileKind, data: &[u8]) {
    match yara::scan(&mut ctx.yara, data) {
        Ok(d) => a.own.extend(d),
        Err(e) => {
            if e.to_ascii_lowercase().contains("timeout")
                && matches!(
                    kind,
                    FileKind::MachO | FileKind::FatMachO | FileKind::Script
                )
            {
                a.own.push(Detection {
                    engine: DetectionEngine::Heuristic,
                    name: "Parabellum.Evasion.RuleTimeout".into(),
                    severity: Severity::Medium,
                    confidence: 0.5,
                    details: Some("analyse par règles interrompue (délai dépassé)".into()),
                });
            }
            a.note(format!("yara: {e}"));
        }
    }
}

/// True when the file at `path` (read once, at most [`IN_MEMORY_LIMIT`], links not followed) has SHA-256
/// `sha256_hex` and its code pages match a CodeDirectory whose CDHash is `cdhash`: the bytes scanned are
/// the image the kernel ran. Lets the daemon cache an exec verdict by CDHash safely (audit FILE-5).
pub fn content_matches_cdhash(path: &Path, sha256_hex: &str, cdhash: &str) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let mut data = Vec::new();
    if (&mut f)
        .take(IN_MEMORY_LIMIT + 1)
        .read_to_end(&mut data)
        .is_err()
        || data.len() as u64 > IN_MEMORY_LIMIT
    {
        return false;
    }
    hex::encode(Sha256::digest(&data)) == sha256_hex.to_ascii_lowercase()
        && pb_ml::verified_cdhashes(&data).contains(&cdhash.to_ascii_lowercase())
}

fn file_identity(m: &std::fs::Metadata) -> [i64; 5] {
    [
        m.dev() as i64,
        m.ino() as i64,
        m.size() as i64,
        m.mtime()
            .wrapping_mul(1_000_000_000)
            .wrapping_add(m.mtime_nsec()),
        m.ctime()
            .wrapping_mul(1_000_000_000)
            .wrapping_add(m.ctime_nsec()),
    ]
}

/// Whether `read_and_hash` will only cover part of a file of `size` bytes with `allocated` bytes on disk.
fn partial_hash(size: u64, allocated: u64) -> bool {
    size > FULL_HASH_LIMIT
        || (size > IN_MEMORY_LIMIT && allocated.saturating_mul(SPARSE_RATIO) < size)
}

/// Domain-separated digest of head + tail + size: never equal to a real SHA-256 of a file, so it cannot
/// match the malware / allow databases nor a cached verdict.
fn partial_digest(file: &File, size: u64, head: &[u8]) -> std::io::Result<hashdb::Digest> {
    let mut h = Sha256::new();
    h.update(b"parabellum-partial-v1\0");
    h.update(size.to_le_bytes());
    h.update(head);
    let tail_len = PARTIAL_TAIL.min(size.saturating_sub(head.len() as u64));
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact_at(&mut tail, size - tail_len)?;
    h.update(&tail);
    Ok(h.finalize().into())
}

fn read_and_hash(
    file: &mut File,
    size: u64,
    keep: u64,
) -> std::io::Result<(hashdb::Digest, Vec<u8>)> {
    let mut h = Sha256::new();
    let keep = keep.min(size);
    let mut data = Vec::with_capacity(keep as usize);
    let mut limited = (&mut *file).take(size);
    (&mut limited).take(keep).read_to_end(&mut data)?;
    h.update(&data);
    let mut buf = vec![0u8; HASH_BUF];
    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
    }
    Ok((h.finalize().into(), data))
}

impl Engine {
    /// Loads the active DB bundle (`paths.db_current()`) and the tools. Always succeeds without a
    /// bundle (built-in rules only); what is missing is logged and listed in
    /// [`EngineStats::warnings`]. Only a failure to compile the built-in rules is an error.
    pub fn load(paths: &Paths, cfg: &Config) -> Result<Self, EngineError> {
        let mut warnings = Vec::new();
        let current = paths.db_current();
        let bundle = std::fs::canonicalize(&current).ok().filter(|p| p.is_dir());
        if bundle.is_none() {
            tracing::warn!(path = %current.display(), "no threat-DB bundle installed: built-in rules only");
            warnings.push("no threat database installed (built-in rules only)".to_string());
        }
        let db_version = bundle.as_ref().and_then(|b| {
            let manifest = b.join(pb_core::db::MANIFEST_FILE);
            match std::fs::read(&manifest).map_err(|e| e.to_string()).and_then(|bytes| {
                serde_json::from_slice::<pb_core::db::DbManifest>(&bytes).map_err(|e| e.to_string())
            }) {
                Ok(m) => Some(m.version),
                Err(e) => {
                    tracing::warn!(error = %e, "cannot read bundle manifest, using the directory name as version");
                    b.file_name().map(|n| n.to_string_lossy().into_owned())
                }
            }
        });

        let mut open_set = |rel: &str| -> DigestSet {
            let Some(b) = &bundle else {
                return DigestSet::default();
            };
            DigestSet::open(&b.join(rel)).unwrap_or_else(|e| {
                tracing::error!(error = %e, "hash database unusable");
                warnings.push(format!("hash database unusable: {e}"));
                DigestSet::default()
            })
        };
        let malware = open_set("hashes/malware.sha256");
        let allow = open_set("hashes/allow.sha256");
        let names = bundle
            .as_ref()
            .map(|b| NameIndex::open(&b.join("hashes/malware_names.tsv")).unwrap_or_default())
            .unwrap_or_default();
        let team_ids = bundle
            .as_ref()
            .map(|b| read_team_ids(&b.join("allow/team_ids.txt")))
            .unwrap_or_default();

        let cache_dir = paths.cache_dir();
        let cache_dir = std::fs::create_dir_all(&cache_dir)
            .is_ok()
            .then_some(cache_dir);
        let yara_dir = bundle.as_ref().map(|b| b.join("yara"));
        // Built-in rules live in the installed signatures directory, not in this binary.
        let builtin_path = paths.signatures_dir().join(yara::BUILTIN_FILE);
        let builtin_src = match std::fs::read(&builtin_path) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::error!(path = %builtin_path.display(), error = %e,
                    "built-in YARA rules not readable: using bundle rules only");
                warnings.push(format!(
                    "règles YARA intégrées introuvables ({}) : règles du bundle uniquement",
                    builtin_path.display()
                ));
                None
            }
        };
        let yara = yara::load(
            builtin_src.as_deref(),
            yara_dir.as_deref(),
            cache_dir.as_deref(),
            db_version.as_deref(),
        )
        .map_err(EngineError::Yara)?;
        for s in &yara.skipped {
            warnings.push(format!("YARA file rejected: {s}"));
        }

        // ML indicator-pattern tables live in the installed signatures dir (data files, not in the
        // binary). Without them the feature extractors refuse, so the classifiers stay off cleanly.
        if let Err(e) = pb_ml::load_signatures(&paths.signatures_dir()) {
            tracing::warn!(error = %e, "ML indicator patterns not loaded: classifiers disabled");
            warnings.push(format!(
                "tables ML indisponibles : classifieurs désactivés ({e})"
            ));
        }

        let (ml, ml_info) = load_model(
            bundle.as_deref(),
            pb_ml::ModelKind::MachO,
            cfg,
            &mut warnings,
        );
        let ml_threshold = ml
            .as_ref()
            .map_or(1.0, |m| m.threshold().max(cfg.ml.suspicious_threshold));
        let (ml_script, script_info) = load_model(
            bundle.as_deref(),
            pb_ml::ModelKind::Script,
            cfg,
            &mut warnings,
        );
        let ml_script_threshold = ml_script
            .as_ref()
            .map_or(1.0, |m| m.threshold().max(cfg.ml.suspicious_threshold));

        let clamav = clamav::ClamAv::locate(
            &paths.clamav_db_dir(),
            bundle.as_ref().map(|b| b.join("clamav")).as_deref(),
        );
        if clamav.is_none() {
            tracing::info!("clamscan not found: ClamAV disabled");
        }

        let engine = Self {
            paths: paths.clone(),
            db_version,
            malware,
            allow,
            names,
            team_ids,
            yara,
            ml,
            ml_threshold,
            ml_only_untrusted: cfg.ml.only_untrusted,
            ml_script,
            ml_script_threshold,
            model_infos: vec![ml_info, script_info],
            clamav,
            internal_excludes: vec![paths.root.clone()],
            warnings,
            local_allow: RwLock::new(HashSet::new()),
            sign_cache: Mutex::new(TwoGenCache::new(SIGN_CACHE_CAPACITY)),
            scan_cache: Mutex::new(TwoGenCache::new(SCAN_CACHE_CAPACITY)),
            content_fp: String::new(),
            rules_fp: String::new(),
            work_dir: None,
            mounter: None,
            verdicts: RwLock::new(None),
        };
        let mut engine = engine;
        engine.content_fp =
            engine.compute_content_fingerprint(builtin_src.as_deref(), &paths.signatures_dir());
        engine.rules_fp = engine.compute_rules_fingerprint(
            builtin_src.as_deref(),
            &paths.signatures_dir(),
            bundle.as_deref(),
        );
        let s = engine.stats();
        tracing::info!(
            db = ?s.db_version, malware_hashes = s.malware_hashes, allow_hashes = s.allow_hashes, yara_rules = s.yara_rules,
            ml = ?s.ml_model_version, ml_script = ?self_script_version(&engine), clamav = ?s.clamav_version, "engine loaded"
        );
        Ok(engine)
    }

    /// Mount DMGs under `dir` instead of the daemon's `tmp/` (a worker that dropped its privileges
    /// cannot write there).
    pub fn set_work_dir(&mut self, dir: PathBuf) {
        self.work_dir = Some(dir);
    }

    /// Attach disk images through `m` (the sandboxed worker asks the daemon, see [`diskimage`]).
    pub fn set_disk_mounter(&mut self, m: Arc<dyn diskimage::DiskMounter>) {
        self.mounter = Some(m);
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn work_dir(&self) -> PathBuf {
        self.work_dir
            .clone()
            .unwrap_or_else(|| self.paths.tmp_dir())
    }

    /// What is loaded.
    pub fn stats(&self) -> EngineStats {
        EngineStats {
            db_version: self.db_version.clone(),
            malware_hashes: self.malware.len(),
            allow_hashes: self.allow.len(),
            yara_rules: self.yara.count,
            ml_model_version: self.ml.as_ref().map(|m| m.version().to_owned()),
            models: self.model_infos.clone(),
            clamav_available: self.clamav.is_some(),
            clamav_version: self.clamav.as_ref().and_then(|c| c.version.clone()),
            warnings: self.warnings.clone(),
        }
    }

    /// Replaces the user-approved hashes (restored files, reported false positives). They win over
    /// every engine. Clears the scan cache.
    pub fn set_local_allowlist(&self, sha256_hex: &[String]) {
        let set: HashSet<hashdb::Digest> = sha256_hex
            .iter()
            .filter_map(|h| hashdb::parse_hex_digest(h))
            .collect();
        if let Ok(mut g) = self.local_allow.write() {
            *g = set;
        }
        if let Ok(mut c) = self.scan_cache.lock() {
            c.clear();
        }
    }

    /// Attach the persistent verdict store ([`VerdictStore`]).
    pub fn set_verdict_store(&self, store: Arc<dyn VerdictStore>) {
        if let Ok(mut g) = self.verdicts.write() {
            *g = Some(store);
        }
    }

    fn verdict_store(&self) -> Option<Arc<dyn VerdictStore>> {
        self.verdicts.read().ok().and_then(|g| g.clone())
    }

    /// What a verdict depends on besides the file and the options: engine build, threat DB, rule and
    /// pattern sources, ML models, trusted signers, ClamAV.
    pub fn content_fingerprint(&self) -> &str {
        &self.content_fp
    }

    fn compute_content_fingerprint(&self, builtin: Option<&[u8]>, signatures: &Path) -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        let mut field = |b: &[u8]| {
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        };
        field(env!("CARGO_PKG_VERSION").as_bytes());
        field(self.db_version.as_deref().unwrap_or("").as_bytes());
        field(builtin.unwrap_or_default());
        for f in [
            "heuristics.json",
            "macho_patterns.json",
            "script_patterns.json",
        ] {
            field(&std::fs::read(signatures.join(f)).unwrap_or_default());
        }
        let s = self.stats();
        field(format!("{}/{}/{}", s.malware_hashes, s.allow_hashes, s.yara_rules).as_bytes());
        for m in &self.model_infos {
            field(format!("{:?}/{:?}/{:?}", m.loaded, m.version, m.threshold).as_bytes());
        }
        field(
            format!(
                "{}/{}/{}",
                self.ml_threshold, self.ml_script_threshold, self.ml_only_untrusted
            )
            .as_bytes(),
        );
        let mut teams: Vec<&String> = self.team_ids.iter().collect();
        teams.sort();
        for t in teams {
            field(t.as_bytes());
        }
        field(format!("{:?}", self.clamav.as_ref().map(|c| c.version.clone())).as_bytes());
        hex::encode(h.finalize())
    }

    fn compute_rules_fingerprint(
        &self,
        builtin: Option<&[u8]>,
        signatures: &Path,
        bundle: Option<&Path>,
    ) -> String {
        let mut h = Sha256::new();
        let field = |h: &mut Sha256, b: &[u8]| {
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        };
        field(&mut h, b"rules-fp-1");
        field(&mut h, env!("CARGO_PKG_VERSION").as_bytes());
        field(&mut h, builtin.unwrap_or_default());
        hash_tree(&mut h, signatures);
        if let Some(b) = bundle {
            // Everything in the bundle that can change a verdict, except the hash lists (checked
            // against the current DB at every re-scan) and data no file verdict reads.
            for sub in ["yara", "ml", "allow", "clamav"] {
                field(&mut h, sub.as_bytes());
                hash_tree(&mut h, &b.join(sub));
            }
        }
        field(&mut h, format!("{}", self.stats().yara_rules).as_bytes());
        for m in &self.model_infos {
            field(
                &mut h,
                format!("{:?}/{:?}/{:?}", m.loaded, m.version, m.threshold).as_bytes(),
            );
        }
        field(
            &mut h,
            format!(
                "{}/{}/{}",
                self.ml_threshold, self.ml_script_threshold, self.ml_only_untrusted
            )
            .as_bytes(),
        );
        let clam = self.clamav.as_ref().and_then(|c| c.version.clone());
        field(
            &mut h,
            clam.as_deref()
                .map(|v| split_clamav_version(v).0)
                .unwrap_or("")
                .as_bytes(),
        );
        // Stored in every stat entry: 64 bits identify a rule set well enough (a collision only
        // matters if it also matches an unchanged file's old entry).
        hex::encode(&h.finalize()[..8])
    }

    fn put_stat(
        &self,
        store: &dyn VerdictStore,
        key: &str,
        sha256: String,
        report: ScanReport,
        allowlisted: bool,
    ) {
        store.put_stat(
            key,
            &StatEntry {
                sha256,
                rules_fp: self.rules_fp.clone(),
                clamav_db: self.clamav_db(),
                at: pb_core::now_ts(),
                allowlisted,
                report,
            },
        );
    }

    /// ClamAV's signature-set part of its version (`None` without ClamAV).
    fn clamav_db(&self) -> Option<String> {
        let v = self.clamav.as_ref()?.version.as_deref()?;
        split_clamav_version(v).1.map(str::to_owned)
    }

    /// PERF-5: clean verdict of an unchanged file from its `stat` alone, re-checked against the current
    /// hash DB. `None`: the file must be read.
    fn stat_hit(&self, ctx: &Ctx<'_>, key: &str) -> Option<ScanReport> {
        let store = self.verdict_store()?;
        let e = store.get_stat(key)?;
        if e.rules_fp != self.rules_fp || e.report.verdict != Verdict::Clean {
            return None;
        }
        // ClamAV never runs on allowlisted files: its updates do not concern them.
        let clam_used = ctx.opts.use_clamav && self.clamav_usable(ctx.opts) && !e.allowlisted;
        if clam_used {
            let same_db = e.clamav_db.is_some() && e.clamav_db == self.clamav_db();
            let young = ctx.opts.clamav_recheck_secs > 0
                && pb_core::now_ts().saturating_sub(e.at) < ctx.opts.clamav_recheck_secs as i64;
            if !(same_db || young) || e.clamav_db.is_none() {
                return None;
            }
        }
        let mut d = [0u8; 32];
        hex::decode_to_slice(&e.sha256, &mut d).ok()?;
        // The hash DB changes every night: an unchanged file listed since is analysed again.
        if self.malware.contains(&d) {
            return None;
        }
        if e.allowlisted != self.is_allowlisted(&d) {
            return None;
        }
        Some(e.report)
    }

    fn is_allowlisted(&self, d: &hashdb::Digest) -> bool {
        self.local_allow
            .read()
            .map(|g| g.contains(d))
            .unwrap_or(false)
            || self.allow.contains(d)
    }

    /// Hash-DB detection for a digest, if it is listed as malware.
    fn hash_detection(&self, d: &hashdb::Digest) -> Option<Detection> {
        if !self.malware.contains(d) {
            return None;
        }
        let hexd = hex::encode(d);
        Some(Detection {
            engine: DetectionEngine::HashDb,
            name: self
                .names
                .lookup(&hexd)
                .unwrap_or_else(|| "Parabellum.HashDB.Malware".to_string()),
            severity: Severity::Critical,
            confidence: 0.99,
            details: Some(format!(
                "SHA-256 listed in threat database {}",
                self.db_version.as_deref().unwrap_or("?")
            )),
        })
    }

    /// Looks a SHA-256 (hex, any case) up in the threat database without reading any file.
    /// Returns `None` for unknown or allowlisted hashes. Cheap (binary search on a memory map), so
    /// the daemon can re-check its file history against a new DB without re-scanning files.
    pub fn lookup_hash(&self, sha256_hex: &str) -> Option<Detection> {
        let d = hashdb::parse_hex_digest(sha256_hex)?;
        if self.is_allowlisted(&d) {
            return None;
        }
        self.hash_detection(&d)
    }

    /// Code-signing information (macOS: `codesign` + `spctl`), cached by SHA-256. `None` on Linux,
    /// for unreadable paths, or when the tools fail.
    pub fn signing_info(&self, path: &Path) -> Option<SigningInfo> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let meta = std::fs::metadata(path).ok()?;
        if meta.is_dir() {
            return signing::compute(path, true, None);
        }
        // Digest and bytes from one read, so the signature is bound to the same content. Bigger
        // files (frameworks) keep the unbound check.
        let mut f = File::open(path).ok()?;
        let size = f.metadata().ok()?.len();
        if size > IN_MEMORY_LIMIT {
            return signing::compute(path, true, None);
        }
        let mut data = Vec::with_capacity(size as usize);
        (&mut f)
            .take(IN_MEMORY_LIMIT + 1)
            .read_to_end(&mut data)
            .ok()?;
        let digest: hashdb::Digest = Sha256::digest(&data).into();
        self.signing_for(path, &digest, &data, data.len() as u64 > IN_MEMORY_LIMIT)
    }

    /// Signature of the file at `path`, bound to the scanned `data` (see `signing::compute`). Cached by
    /// content digest only when the scanned bytes were complete and matched what `codesign` verified.
    fn signing_for(
        &self,
        path: &Path,
        digest: &hashdb::Digest,
        data: &[u8],
        truncated: bool,
    ) -> Option<SigningInfo> {
        if let Some(hit) = self.sign_cache.lock().ok().and_then(|mut c| c.get(digest)) {
            return hit;
        }
        let scanned = if truncated {
            Vec::new()
        } else {
            pb_ml::verified_cdhashes(data)
        };
        let info = signing::compute(path, true, Some(&scanned));
        if info.as_ref().is_some_and(|i| i.valid) || !info.as_ref().is_some_and(|i| i.signed) {
            if let Ok(mut c) = self.sign_cache.lock() {
                c.insert(*digest, info.clone());
            }
        }
        info
    }

    /// Valid signature from Apple, or from a trusted Team ID (bundle `allow/team_ids.txt` + a small
    /// built-in list), and not rejected by Gatekeeper's notarization check.
    pub fn is_trusted_signer(&self, s: &SigningInfo) -> bool {
        s.valid
            && (s.apple
                || s.team_id.as_deref().is_some_and(|t| {
                    self.team_ids.contains(t) || signing::BUILTIN_TEAM_IDS.contains(&t)
                }))
            && s.notarized != Some(false)
    }

    /// May the walker enter this entry? Directories below the roots must be on an allowed file system and
    /// not cloud-only; everything else is decided later.
    fn walk_allowed(e: &walkdir::DirEntry, opts: &ScanOptions) -> bool {
        if e.depth() == 0
            || !e.file_type().is_dir()
            || (opts.allowed_devices.is_empty() && !opts.skip_dataless)
        {
            return true;
        }
        match e.metadata() {
            Ok(m) => {
                (opts.allowed_devices.is_empty() || opts.allowed_devices.contains(&m.dev()))
                    && !(opts.skip_dataless && is_dataless(&m))
            }
            // The walker reports the error when it tries to read the directory.
            Err(_) => true,
        }
    }

    fn is_excluded(&self, path: &Path, opts: &ScanOptions) -> bool {
        self.internal_excludes
            .iter()
            .chain(opts.exclude_prefixes.iter())
            .any(|p| !p.as_os_str().is_empty() && path.starts_with(p))
    }

    fn new_ctx<'e>(&'e self, opts: &'e ScanOptions, cancel: &'e AtomicBool) -> Ctx<'e> {
        Ctx {
            opts,
            cancel,
            yara: yara::new_scanner(&self.yara.rules),
            fingerprint: opts.fingerprint(),
        }
    }

    fn clam_limits(opts: &ScanOptions) -> clamav::ClamLimits {
        clamav::ClamLimits {
            max_file_size: opts.max_file_size,
            max_scan_size: opts.archive_max_total,
            // ClamAV counts its own internal layers (UDIF → partition → HFS+ → file…).
            max_recursion: (opts.archive_max_depth.saturating_mul(4)).clamp(4, 17),
            max_files: opts.archive_max_entries,
        }
    }

    // ------------------------------------------------------------------------------------------
    // Public scanning API
    // ------------------------------------------------------------------------------------------

    /// Scans one file (no container member reports: members roll up into the returned report).
    /// A directory (e.g. an `.app`) is scanned recursively and summarised in one report.
    /// ClamAV runs only if `opts.use_clamav`.
    pub fn scan_file(&self, path: &Path, opts: &ScanOptions) -> ScanReport {
        let not_cancelled = AtomicBool::new(false);
        let display = path.to_string_lossy().into_owned();
        let meta = if opts.follow_symlinks {
            std::fs::metadata(path)
        } else {
            std::fs::symlink_metadata(path)
        };
        if meta.as_ref().is_ok_and(|m| m.is_dir()) {
            return self.scan_directory_summary(path, opts, &not_cancelled);
        }
        let mut ctx = self.new_ctx(opts, &not_cancelled);
        let mut a = self.scan_top(&mut ctx, path, display, &mut |_member| {});
        if let Some(p) = a.clamav_path.take() {
            let mut batch = vec![a];
            self.clamav_merge(&mut batch, &[p], opts, &not_cancelled);
            a = batch
                .pop()
                .unwrap_or_else(|| Analysis::new(path.to_string_lossy().into_owned()));
        }
        self.complete(&mut a);
        a.report
    }

    /// Scans files and directories (recursively if `opts.recursive`), including container members,
    /// calling `on_report` for every report. ClamAV runs in batches and its results are merged into
    /// the reports *before* they are delivered. Checks `cancel` between files.
    pub fn scan_paths(
        &self,
        paths: &[PathBuf],
        opts: &ScanOptions,
        cancel: &AtomicBool,
        on_report: &mut dyn FnMut(&ScanReport),
    ) -> ScanTotals {
        self.scan_paths_impl(paths, opts, cancel, &mut |r, _member| on_report(r))
    }

    fn scan_directory_summary(
        &self,
        dir: &Path,
        opts: &ScanOptions,
        cancel: &AtomicBool,
    ) -> ScanReport {
        let started = Instant::now();
        let display = dir.to_string_lossy().into_owned();
        let mut report = ScanReport {
            path: display.clone(),
            kind: if dir
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                FileKind::AppBundle
            } else {
                FileKind::Other
            },
            ..Default::default()
        };
        let mut rollup = Rollup::default();
        let dir_prefix = display.trim_end_matches('/').to_owned();
        let totals = self.scan_paths_impl(&[dir.to_path_buf()], opts, cancel, &mut |r, member| {
            if member {
                return;
            }
            report.size += r.size;
            if r.verdict != Verdict::Clean {
                // Present members as `<dir>!/<relative path>` for the roll-up details.
                let rel = r
                    .path
                    .strip_prefix(&dir_prefix)
                    .map(|s| s.trim_start_matches('/'))
                    .unwrap_or(&r.path);
                let mut shown = r.clone();
                shown.path = format!("{dir_prefix}!/{rel}");
                rollup.add(&shown, &dir_prefix);
            }
        });
        report.verdict = rollup.verdict;
        report.score = rollup.score;
        report.detections = rollup.detections;
        if totals.errors > 0 {
            report.error = Some(format!(
                "{} file(s) could not be fully scanned",
                totals.errors
            ));
        }
        if opts.compute_signing && report.kind == FileKind::AppBundle {
            report.signing = signing::compute(dir, true, None);
        }
        report.duration_ms = started.elapsed().as_millis() as u64;
        report
    }

    fn scan_paths_impl(
        &self,
        paths: &[PathBuf],
        opts: &ScanOptions,
        cancel: &AtomicBool,
        on_report: &mut dyn FnMut(&ScanReport, bool),
    ) -> ScanTotals {
        let mut totals = ScanTotals::default();
        let mut deliver = |r: &ScanReport, member: bool, totals: &mut ScanTotals| {
            totals.files += 1;
            totals.bytes += r.size;
            if r.error.is_some() {
                totals.errors += 1;
            }
            if !member && r.verdict != Verdict::Clean {
                totals.threats += 1;
            }
            on_report(r, member);
        };

        if opts.workers > 1 {
            self.scan_parallel(paths, opts, cancel, &mut |r, member| {
                deliver(r, member, &mut totals)
            });
        } else {
            let mut ctx = self.new_ctx(opts, cancel);
            let mut batch = ClamBatch::default();
            walk::walk(self, paths, opts, cancel, &mut |item| match item {
                walk::Item::File(path, meta) => self.process_candidate(
                    &mut ctx,
                    &path,
                    meta,
                    &mut batch,
                    &mut |r, member, t| deliver(r, member, t),
                    &mut totals,
                ),
                walk::Item::Error(r) => deliver(&r, false, &mut totals),
            });
            // Flush what is left (without ClamAV if cancelled).
            self.flush_batch(
                &mut batch,
                opts,
                cancel,
                &mut |r, member, t| deliver(r, member, t),
                &mut totals,
            );
        }
        totals.cancelled = cancel.load(Ordering::Relaxed);
        totals
    }

    /// `only_risky_types`: is this file worth a look?
    fn wanted(opts: &ScanOptions, path: &Path, meta: Option<&std::fs::Metadata>) -> bool {
        !opts.only_risky_types || filetype::is_risky(path, meta.map_or(0o755, |m| m.mode()))
    }

    fn process_candidate<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        path: &Path,
        meta: Option<std::fs::Metadata>,
        batch: &mut ClamBatch,
        deliver: &mut dyn FnMut(&ScanReport, bool, &mut ScanTotals),
        totals: &mut ScanTotals,
    ) {
        if ctx.cancelled() {
            return;
        }
        if !Self::wanted(ctx.opts, path, meta.as_ref()) {
            return;
        }
        let display = path.to_string_lossy().into_owned();
        let mut a = self.scan_top(ctx, path, display, &mut |member| {
            deliver(&member, true, totals)
        });
        match a.clamav_path.take() {
            Some(p) => {
                batch.push(a, p);
                if batch.is_full() {
                    self.flush_batch(batch, ctx.opts, ctx.cancel, deliver, totals);
                }
            }
            None => {
                self.complete(&mut a);
                deliver(&a.report, false, totals);
            }
        }
    }

    /// Runs ClamAV on the pending batch (unless cancelled), then delivers its reports.
    fn flush_batch(
        &self,
        batch: &mut ClamBatch,
        opts: &ScanOptions,
        cancel: &AtomicBool,
        deliver: &mut dyn FnMut(&ScanReport, bool, &mut ScanTotals),
        totals: &mut ScanTotals,
    ) {
        if batch.items.is_empty() {
            return;
        }
        self.clamav_merge(&mut batch.items, &batch.paths, opts, cancel);
        for mut a in batch.items.drain(..) {
            self.complete(&mut a);
            deliver(&a.report, false, totals);
        }
        batch.paths.clear();
        batch.arg_bytes = 0;
    }

    /// Runs clamscan on `files` (same order as `batch`) and merges hits into the analyses.
    /// ClamAV can run for this scan: `clamd` socket given, or `clamscan` installed.
    fn clamav_usable(&self, opts: &ScanOptions) -> bool {
        opts.clamd_socket.is_some() || self.clamav.is_some()
    }

    /// Streams each file to clamd. A file clamd cannot take fails the whole batch (same contract as a
    /// failed `clamscan` run: the files keep their other verdicts, with a note, and are not cached).
    fn clamd_batch(
        sock: &Path,
        files: &[PathBuf],
        opts: &ScanOptions,
        cancel: &AtomicBool,
    ) -> Result<std::collections::HashMap<PathBuf, Vec<String>>, String> {
        let mut hits = std::collections::HashMap::new();
        for p in files {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            match clamd::scan_file(sock, p, opts.max_file_size.max(1), cancel) {
                Ok((clamd::ClamdVerdict::Found(sig), _)) => {
                    hits.insert(p.clone(), vec![sig]);
                }
                Ok((clamd::ClamdVerdict::Clean, _)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(hits)
    }

    fn clamav_merge(
        &self,
        batch: &mut [Analysis],
        files: &[PathBuf],
        opts: &ScanOptions,
        cancel: &AtomicBool,
    ) {
        if cancel.load(Ordering::Relaxed) || files.is_empty() {
            return;
        }
        let result = if let Some(sock) = &opts.clamd_socket {
            Self::clamd_batch(sock, files, opts, cancel)
        } else if let Some(clam) = &self.clamav {
            clam.scan_batch(files, &Self::clam_limits(opts), cancel)
        } else {
            return;
        };
        match result {
            Ok(hits) => {
                for (a, p) in batch.iter_mut().zip(files) {
                    a.clamav_pending = false;
                    let same = std::fs::symlink_metadata(p).ok().map(|m| file_identity(&m))
                        == a.clamav_identity;
                    if !same {
                        a.note("file changed during the scan: ClamAV result not kept");
                        a.persist_key = None;
                        a.cache_key = None;
                        continue;
                    }
                    if let Some(sigs) = hits.get(p) {
                        for sig in sigs {
                            a.own.push(Detection {
                                engine: DetectionEngine::ClamAv,
                                name: sig.clone(),
                                severity: if sig.starts_with("PUA.")
                                    || sig.starts_with("Heuristics.")
                                {
                                    Severity::Medium
                                } else {
                                    Severity::High
                                },
                                confidence: if sig.starts_with("PUA.")
                                    || sig.starts_with("Heuristics.")
                                {
                                    0.6
                                } else {
                                    0.95
                                },
                                details: Some("ClamAV signature".into()),
                            });
                        }
                    }
                }
            }
            Err(e) if e == "cancelled" => {}
            Err(e) => {
                tracing::warn!(error = %e, files = files.len(), "clamscan batch failed");
                for a in batch.iter_mut() {
                    a.note(format!("clamav: {e}"));
                }
            }
        }
    }

    /// Final verdict + scan-cache store for a top-level analysis.
    /// Content hash + how the file is typed (extension and bundle matter: the same bytes are a script in
    /// `x.sh` and inert text in `x.json`) + engine and option fingerprints.
    fn persist_key(
        &self,
        ctx: &Ctx<'_>,
        path: &Path,
        digest: &hashdb::Digest,
        data: &[u8],
        tail: Option<&[u8]>,
        truncated: bool,
    ) -> String {
        let head = &data[..data.len().min(filetype::HEAD_LEN)];
        let tail = tail.or((!truncated).then_some(data));
        let kind = filetype::detect(head, tail, path);
        format!(
            "{}:{kind:?}:{}:{}:{:x}:{}",
            hex::encode(digest),
            u8::from(filetype::is_inert_text(kind, path)),
            u8::from(filetype::in_bundle(path)),
            ctx.fingerprint,
            self.content_fp
        )
    }

    fn complete(&self, a: &mut Analysis) {
        a.finalize();
        if let Some(key) = a.persist_key.take() {
            let r = &a.report;
            let self_contained = r.verdict == Verdict::Clean
                && r.detections.is_empty()
                && r.error.is_none()
                && r.signing.is_none()
                && r.kind != FileKind::AppBundle
                && !r.cached
                && !a.allowlisted
                && !a.clamav_pending;
            if self_contained {
                if let Some(store) = self.verdict_store() {
                    let mut stored = r.clone();
                    stored.path = String::new();
                    stored.duration_ms = 0;
                    store.put(&key, &stored);
                    if let Some((sk, sha)) = a.stat_key.take() {
                        self.put_stat(&*store, &sk, sha, stored, false);
                    }
                }
            }
        }
        if a.allowlisted {
            if let (Some((sk, sha)), Some(store)) = (a.stat_key.take(), self.verdict_store()) {
                let r = &a.report;
                if r.verdict == Verdict::Clean
                    && r.error.is_none()
                    && r.signing.is_none()
                    && r.kind != FileKind::AppBundle
                    && !a.clamav_pending
                {
                    let mut stored = r.clone();
                    stored.path = String::new();
                    stored.duration_ms = 0;
                    self.put_stat(&*store, &sk, sha, stored, true);
                }
            }
        }
        if let Some(key) = a.cache_key.take() {
            if a.report.error.is_none() {
                let mut stored = a.report.clone();
                stored.path = String::new();
                if let Ok(mut c) = self.scan_cache.lock() {
                    c.insert(key, stored);
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Analysis
    // ------------------------------------------------------------------------------------------

    /// Top-level on-disk file: cache, then full analysis; marks it eligible for ClamAV.
    fn scan_top<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        path: &Path,
        display: String,
        sink: &mut dyn FnMut(ScanReport),
    ) -> Analysis {
        let mut budget = Budget::for_opts(ctx.opts);
        self.analyze_disk(ctx, path, display, 0, &mut budget, sink)
    }

    /// Analyses an on-disk regular file (top-level when `depth == 0`, else a DMG/PKG member).
    pub(crate) fn analyze_disk<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        path: &Path,
        display: String,
        depth: u32,
        budget: &mut Budget,
        sink: &mut dyn FnMut(ScanReport),
    ) -> Analysis {
        let mut a = Analysis::new(display);
        let pre = if depth == 0 {
            let m = if ctx.opts.follow_symlinks {
                std::fs::metadata(path)
            } else {
                std::fs::symlink_metadata(path)
            };
            if !ctx.opts.follow_symlinks && m.as_ref().is_ok_and(|m| m.file_type().is_symlink()) {
                a.note("symbolic link not followed");
                return a;
            }
            m.ok().filter(|m| m.is_file())
        } else {
            None
        };
        // PERF-5: unchanged file → verdict from `stat` alone, before opening it (in-memory cache, then
        // the persistent stat cache re-checked against the current hash DB).
        let mut stat_key_s = None;
        if let Some(m) = &pre {
            let key = CacheKey::new(m, ctx.fingerprint);
            if let Some(mut hit) = self.scan_cache.lock().ok().and_then(|mut c| c.get(&key)) {
                hit.path = std::mem::take(&mut a.report.path);
                hit.cached = true;
                hit.duration_ms = a.started.elapsed().as_millis() as u64;
                a.report = hit;
                a.done = true;
                return a;
            }
            let sk = stat_key(path, m, ctx.fingerprint);
            if let Some(mut hit) = self.stat_hit(ctx, &sk) {
                hit.path = std::mem::take(&mut a.report.path);
                hit.size = m.len();
                hit.cached = true;
                hit.duration_ms = a.started.elapsed().as_millis() as u64;
                if let Ok(mut c) = self.scan_cache.lock() {
                    let mut stored = hit.clone();
                    stored.path = String::new();
                    c.insert(key, stored);
                }
                a.report = hit;
                a.done = true;
                return a;
            }
            stat_key_s = Some(sk);
        }
        let opened = if ctx.opts.follow_symlinks && depth == 0 {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
        } else {
            filetype::open_nonblocking(path)
        };
        let mut file = match opened {
            Ok(f) => f,
            Err(e) => {
                a.note(format!("cannot open: {e}"));
                return a;
            }
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                a.note(format!("cannot stat: {e}"));
                return a;
            }
        };
        if !meta.is_file() {
            a.note("not a regular file");
            return a;
        }
        let size = meta.len();
        a.report.size = size;
        if depth == 0 {
            let key = CacheKey::new(&meta, ctx.fingerprint);
            if let Some(mut hit) = self.scan_cache.lock().ok().and_then(|mut c| c.get(&key)) {
                hit.path = std::mem::take(&mut a.report.path);
                hit.cached = true;
                hit.duration_ms = a.started.elapsed().as_millis() as u64;
                a.report = hit;
                a.done = true;
                return a;
            }
            a.cache_key = Some(key);
        }
        let hash_only = size > ctx.opts.max_file_size;
        // Oversized files keep their first IN_MEMORY_LIMIT bytes too: padding a payload past
        // max_file_size (a known AV-evasion trick) must not skip the YARA pass on its code.
        let keep = size.min(IN_MEMORY_LIMIT);
        let partial = {
            use std::os::unix::fs::MetadataExt;
            partial_hash(size, meta.blocks().saturating_mul(512))
        };
        let hashed = if partial {
            let mut head = Vec::with_capacity(keep as usize);
            (&mut file)
                .take(keep)
                .read_to_end(&mut head)
                .and_then(|_| partial_digest(&file, size, &head).map(|d| (d, head)))
        } else {
            read_and_hash(&mut file, size, keep)
        };
        if partial {
            a.note("very large or sparse file: partial fingerprint (start, end, size)");
            a.cache_key = None;
        }
        let (digest, data) = match hashed {
            Ok(x) => x,
            Err(e) => {
                a.note(format!("read error: {e}"));
                a.cache_key = None;
                return a;
            }
        };
        let truncated = (data.len() as u64) < size;
        let tail = if truncated && size >= filetype::TAIL_LEN as u64 {
            let mut t = vec![0u8; filetype::TAIL_LEN];
            file.read_exact_at(&mut t, size - filetype::TAIL_LEN as u64)
                .ok()
                .map(|_| t)
        } else {
            None
        };
        drop(file);
        if depth == 0 && !partial && self.is_allowlisted(&digest) {
            // PERF-5: known-good files (allowlists) are the bulk of a system disk; stat-cache them too.
            a.stat_key = stat_key_s
                .take()
                .filter(|_| pre.as_ref().is_some_and(|p| same_identity(p, &meta)))
                .map(|k| (k, hex::encode(digest)));
        }
        if depth == 0 && !partial && !self.is_allowlisted(&digest) {
            if let Some(store) = self.verdict_store() {
                let key = self.persist_key(ctx, path, &digest, &data, tail.as_deref(), truncated);
                // The stat must still describe what we read (fstat on the open fd).
                let sk = stat_key_s
                    .take()
                    .filter(|_| pre.as_ref().is_some_and(|p| same_identity(p, &meta)));
                if let Some(mut hit) = store.get(&key) {
                    if let Some(sk) = sk {
                        let mut stored = hit.clone();
                        stored.path = String::new();
                        stored.duration_ms = 0;
                        self.put_stat(&*store, &sk, hex::encode(digest), stored, false);
                    }
                    hit.path = std::mem::take(&mut a.report.path);
                    hit.cached = true;
                    hit.duration_ms = a.started.elapsed().as_millis() as u64;
                    a.report = hit;
                    a.done = true;
                    return a;
                }
                a.persist_key = Some(key);
                a.stat_key = sk.map(|k| (k, hex::encode(digest)));
            }
        }
        let info = ContentInfo {
            disk_path: Some(path),
            digest: Some(digest),
            size,
            truncated,
            hash_only,
            tail,
        };
        self.analyze_content(ctx, &mut a, &data, &info, depth, budget, sink);
        if depth == 0
            && ctx.opts.use_clamav
            && self.clamav_usable(ctx.opts)
            && !a.allowlisted
            && !hash_only
            && clamav::path_is_batchable(path)
            && scoring::score(&a.own, a.trusted).0 != Verdict::Malicious
        {
            a.clamav_path = Some(path.to_path_buf());
            a.clamav_pending = true;
            a.clamav_identity = Some(file_identity(&meta));
        } else if ctx.opts.use_clamav
            && self.clamav_usable(ctx.opts)
            && !a.allowlisted
            && !hash_only
        {
            // ClamAV wanted but skipped for this path (unbatchable name): a clean verdict here would let
            // a copy under a normal name skip ClamAV too.
            a.persist_key = None;
            a.stat_key = None;
        }
        a
    }

    /// Analyses an in-memory container member and returns its final report.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn analyze_member<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        display: String,
        data: &[u8],
        size: u64,
        digest: Option<hashdb::Digest>,
        depth: u32,
        budget: &mut Budget,
        sink: &mut dyn FnMut(ScanReport),
    ) -> ScanReport {
        let mut a = Analysis::new(display);
        a.report.size = size;
        let truncated = (data.len() as u64) < size;
        let hash_only = size > ctx.opts.max_file_size;
        let info = ContentInfo {
            disk_path: None,
            digest,
            size,
            truncated,
            hash_only,
            tail: None,
        };
        self.analyze_content(ctx, &mut a, data, &info, depth, budget, sink);
        if digest.is_none() {
            a.note("content truncated by archive limits");
        }
        a.finalize();
        a.report
    }

    /// Core pipeline on a buffer: typing, allowlist, hash DB, YARA, containers, signing, ML.
    #[allow(clippy::too_many_arguments)]
    fn analyze_content<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        a: &mut Analysis,
        data: &[u8],
        info: &ContentInfo<'_>,
        depth: u32,
        budget: &mut Budget,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        let head = &data[..data.len().min(filetype::HEAD_LEN)];
        let tail = match &info.tail {
            Some(t) => Some(t.as_slice()),
            None if !info.truncated => Some(data),
            None => None,
        };
        let kind = filetype::detect(head, tail, Path::new(&a.report.path));
        a.report.kind = kind;
        if let Some(d) = &info.digest {
            a.report.sha256 = Some(hex::encode(d));
            if self.is_allowlisted(d) {
                a.allowlisted = true;
                return;
            }
            if let Some(det) = self.hash_detection(d) {
                a.own.push(det);
            }
        }
        if !ctx.opts.scan_inert_text && filetype::is_inert_text(kind, Path::new(&a.report.path)) {
            // Source code / rule sources / data: pattern rules would only find what the text talks
            // about (our own rules and test samples first of all). Hash DB above, ClamAV later.
            return;
        }
        if info.hash_only {
            // Rules still run on the first IN_MEMORY_LIMIT bytes (padding usually goes at the end);
            // archives and the ML model are skipped.
            a.note(format!(
                "larger than max_file_size ({} MiB): hash check + YARA on the first {} MiB only",
                ctx.opts.max_file_size / MIB,
                IN_MEMORY_LIMIT / MIB
            ));
            if !data.is_empty() {
                yara_pass(ctx, a, kind, data);
            }
            return;
        }
        yara_pass(ctx, a, kind, data);
        if ctx.cancelled() {
            return;
        }
        if depth < ctx.opts.archive_max_depth {
            self.scan_container(ctx, a, kind, data, info, depth, budget, sink);
        } else if matches!(
            kind,
            FileKind::Zip | FileKind::Archive | FileKind::Dmg | FileKind::Pkg
        ) {
            // Nesting past the limit is a known way to hide a payload: never a silent « clean »
            // (audit FILE-7). Suspicious, not quarantined; the note keeps it out of the caches.
            a.note(format!(
                "nested container beyond depth {}: not opened",
                ctx.opts.archive_max_depth
            ));
            a.own.push(Detection {
                engine: DetectionEngine::Heuristic,
                name: "Parabellum.Evasion.DeepNesting".into(),
                severity: Severity::Medium,
                confidence: 0.5,
                details: Some(format!(
                    "archive imbriquée au-delà de {} niveaux, contenu non analysé",
                    ctx.opts.archive_max_depth
                )),
            });
        }

        // Code signing (macOS, on-disk Mach-O only), computed lazily.
        let is_macho = matches!(kind, FileKind::MachO | FileKind::FatMachO);
        let ml_wanted = ctx.opts.use_ml && self.ml.is_some() && is_macho && !info.truncated;
        if is_macho && cfg!(target_os = "macos") {
            if let (Some(path), Some(digest)) = (info.disk_path, info.digest.as_ref()) {
                let high_yara = a.own.iter().any(|d| {
                    matches!(d.engine, DetectionEngine::Yara | DetectionEngine::Heuristic)
                        && d.severity >= Severity::High
                });
                let hash_hit = a.own.iter().any(|d| d.engine == DetectionEngine::HashDb);
                let need_trust = high_yara || hash_hit || (ml_wanted && self.ml_only_untrusted);
                // Unsigned / ad-hoc / no certificate chain can never be trusted: skip codesign.
                let may_be_trusted = pb_ml::code_signature_summary(data)
                    .is_some_and(|s| s.present && !s.adhoc && s.has_cms);
                if ctx.opts.compute_signing || (need_trust && may_be_trusted) {
                    if let Some(s) = self.signing_for(path, digest, data, info.truncated) {
                        a.trusted = self.is_trusted_signer(&s);
                        a.report.signing = Some(s);
                    }
                }
            }
        }

        if ml_wanted && !(self.ml_only_untrusted && a.trusted) {
            if let Some(model) = &self.ml {
                if let Some(s) = model.score_detailed(data) {
                    if let Some(d) =
                        ml_detection("ML.MachO.Suspicious", s, self.ml_threshold, model)
                    {
                        a.own.push(d);
                    }
                }
            }
        }

        // Script classifier: same policy (suspicious only, never quarantined on its own). Scripts
        // carry no code signature, so `only_untrusted` does not apply.
        if kind == FileKind::Script && ctx.opts.use_ml && !info.truncated {
            if let Some(model) = &self.ml_script {
                let name = Path::new(&a.report.path);
                if let Some(s) = model.score_script(data, Some(name)) {
                    if let Some(d) =
                        ml_detection("ML.Script.Suspicious", s, self.ml_script_threshold, model)
                    {
                        a.own.push(d);
                    }
                }
            }
        }
    }
}

/// Detection for an ML score at or above `threshold` (raw probability); the confidence shown is
/// the calibrated probability when the model ships a calibration.
fn ml_detection(
    name: &str,
    s: pb_ml::Score,
    threshold: f32,
    model: &pb_ml::MlModel,
) -> Option<Detection> {
    if s.probability < threshold {
        return None;
    }
    let calibrated = if model.calibration().is_some() {
        format!(", calibrated {:.3}", s.calibrated)
    } else {
        String::new()
    };
    Some(Detection {
        engine: DetectionEngine::Ml,
        name: name.into(),
        severity: Severity::Medium,
        confidence: s.calibrated,
        details: Some(format!(
            "score {:.3} >= threshold {threshold:.3}{calibrated} (model {})",
            s.probability,
            model.version()
        )),
    })
}

fn self_script_version(e: &Engine) -> Option<&str> {
    e.ml_script.as_ref().map(|m| m.version())
}

/// French label of a model kind.
fn model_display_name(kind: pb_ml::ModelKind) -> &'static str {
    match kind {
        pb_ml::ModelKind::MachO => "Classifieur Mach-O",
        pb_ml::ModelKind::Script => "Classifieur de scripts",
    }
}

/// Loads one ML model from the bundle and describes it for the status (`DbStatus.models`).
/// A missing model is not an error (bootstrap: the engine works exactly as without ML).
fn load_model(
    bundle: Option<&Path>,
    kind: pb_ml::ModelKind,
    cfg: &Config,
    warnings: &mut Vec<String>,
) -> (Option<pb_ml::MlModel>, pb_core::model::ModelInfo) {
    let mut info = pb_core::model::ModelInfo {
        name: kind.name().into(),
        display_name: model_display_name(kind).into(),
        features_version: kind.features_version(),
        ..Default::default()
    };
    let model = match bundle.map(|b| pb_ml::MlModel::load_kind(b, kind)) {
        Some(Ok(m)) => m,
        Some(Err(e)) => {
            tracing::warn!(error = %e, model = kind.name(), "ML model not loaded");
            warnings.push(format!("ML model ({}) not loaded: {e}", kind.name()));
            info.error = Some(match e {
                pb_ml::MlError::FeatureMismatch(_) => "Modèle incompatible avec cette version de \
                    Parabellum : en attente du prochain entraînement."
                    .into(),
                other => format!("Modèle illisible : {other}"),
            });
            None
        }
        None => None,
    };
    if let Some(m) = &model {
        info.loaded = true;
        info.version = Some(m.version().to_owned());
        info.threshold = Some(m.threshold().max(cfg.ml.suspicious_threshold));
        info.trees = u32::try_from(m.gbdt().num_trees()).ok();
        info.calibration = m.calibration().map(|c| c.method().to_owned());
        info.trained_at = m
            .metrics()
            .get("trained_at")
            .and_then(serde_json::Value::as_i64);
        info.metrics = serde_json::from_value(m.metrics().clone()).unwrap_or_default();
    }
    (model, info)
}

#[cfg(test)]
mod perf_bench;
#[cfg(test)]
mod tests;
