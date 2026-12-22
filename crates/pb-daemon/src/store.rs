//! SQLite persistence (`state/parabellum.sqlite`).
//!
//! One connection behind a `Mutex`, WAL journal, `busy_timeout`, versioned migrations. All methods are
//! synchronous; async code calls them through [`Store::run`] (which uses `spawn_blocking`) so the
//! tokio workers never block on disk I/O.
//!
//! Rich objects (alerts, jobs, findings, devices, persistence items, update results) are stored as JSON
//! next to the few columns we filter or sort on.

use pb_core::model::*;
use rusqlite::{params, Connection, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store task failed: {0}")]
    Task(String),
}

/// Result alias for store operations.
pub type Result<T> = std::result::Result<T, StoreError>;

/// SQLite says the file is damaged or not a database at all.
fn is_corruption(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(f, _))
            if matches!(f.code, rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

/// Rename `<db>` (and its `-wal`) to `<db>.corrupt-<ts>`, drop its `-shm`. Returns the new path.
fn quarantine_corrupt_db(path: &Path, ts: i64) -> std::io::Result<std::path::PathBuf> {
    let with_suffix = |suffix: &str| {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        std::path::PathBuf::from(s)
    };
    let aside = with_suffix(&format!(".corrupt-{ts}"));
    std::fs::rename(path, &aside)?;
    let _ = std::fs::rename(
        with_suffix("-wal"),
        with_suffix(&format!(".corrupt-{ts}-wal")),
    );
    let _ = std::fs::remove_file(with_suffix("-shm"));
    Ok(aside)
}

/// kv: set by a daily check that found damage `REINDEX` could not fix (rebuilt at the next start).
pub const KV_REBUILD_PENDING: &str = "store_rebuild_pending";

fn check_pragma(conn: &Connection, full: bool) -> Result<Vec<String>> {
    let pragma = if full {
        "integrity_check"
    } else {
        "quick_check"
    };
    let mut stmt = conn.prepare(&format!("PRAGMA {pragma}({MAX_INTEGRITY_LINES})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let lines = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(lines.into_iter().filter(|l| l != "ok").collect())
}

/// Copy `old.<table>` into `main.<table>` (columns both have). Returns (rows copied, complete?).
fn salvage_table(conn: &Connection, table: &str) -> rusqlite::Result<(u64, bool)> {
    let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let cols_of = |schema: &str| -> rusqlite::Result<Vec<String>> {
        let mut s = conn.prepare(&format!("PRAGMA {schema}.table_info({})", quote(table)))?;
        let v = s.query_map([], |r| r.get::<_, String>(1))?.collect();
        v
    };
    let old_cols = cols_of("old")?;
    if old_cols.is_empty() {
        return Ok((0, true)); // table did not exist yet in the old file
    }
    let cols: Vec<String> = cols_of("main")?
        .into_iter()
        .filter(|c| old_cols.contains(c))
        .map(|c| quote(&c))
        .collect();
    let list = cols.join(", ");
    let t = quote(table);
    // Whole table first (fast path).
    conn.execute_batch("SAVEPOINT salvage;")?;
    match conn.execute(
        &format!("INSERT OR IGNORE INTO main.{t} ({list}) SELECT {list} FROM old.{t}"),
        [],
    ) {
        Ok(n) => {
            conn.execute_batch("RELEASE salvage;")?;
            return Ok((n as u64, true));
        }
        Err(e) => {
            tracing::warn!(table, error = %e, "table partly unreadable, copying row by row");
            conn.execute_batch("ROLLBACK TO salvage; RELEASE salvage;")?;
        }
    }
    // Row by row in rowid order (a damaged page stops the walk; later pages are tried by jumping ahead).
    let mut copied = 0u64;
    let mut complete = true;
    let mut next: i64 = i64::MIN;
    let mut misses = 0u32;
    loop {
        let row: rusqlite::Result<Option<i64>> = conn
            .query_row(
                &format!("SELECT rowid FROM old.{t} WHERE rowid >= ?1 ORDER BY rowid LIMIT 1"),
                [next],
                |r| r.get(0),
            )
            .optional();
        match row {
            Ok(Some(id)) => {
                misses = 0;
                match conn.execute(
                    &format!("INSERT OR IGNORE INTO main.{t} ({list}) SELECT {list} FROM old.{t} WHERE rowid = ?1"),
                    [id],
                ) {
                    Ok(n) => copied += n as u64,
                    Err(_) => complete = false,
                }
                if id == i64::MAX {
                    break;
                }
                next = id + 1;
            }
            Ok(None) => break,
            Err(_) => {
                complete = false;
                misses += 1;
                // Unreadable around `next`: skip ahead (rowids are mostly dense and increasing).
                if misses > 64 || next == i64::MIN {
                    break;
                }
                next = next.saturating_add(1 << misses.min(20));
            }
        }
    }
    Ok((copied, complete))
}

/// Max findings returned by [`Store::get_job`] (a scan of a malware corpus could produce many).
pub const MAX_FINDINGS_RETURNED: u32 = 5_000;
/// Hard cap on `file_history` rows (oldest `last_seen` pruned first).
pub const FILE_HISTORY_CAP: i64 = 200_000;

const MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        r#"
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    path TEXT,
    sha256 TEXT,
    device_id TEXT,
    persistence_id TEXT,
    quarantine_id TEXT,
    detection TEXT,
    json TEXT NOT NULL
);
CREATE INDEX alerts_status_ts ON alerts(status, ts);
CREATE INDEX alerts_sha_path ON alerts(sha256, path);
CREATE INDEX alerts_quarantine ON alerts(quarantine_id);
CREATE INDEX alerts_kind_ts ON alerts(kind, ts);

CREATE TABLE scan_jobs (
    job_id TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    state TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    json TEXT NOT NULL
);
CREATE INDEX scan_jobs_started ON scan_jobs(started_at);

CREATE TABLE scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES scan_jobs(job_id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    verdict TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX scan_findings_job ON scan_findings(job_id);

CREATE TABLE file_history (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    verdict TEXT NOT NULL
);
CREATE INDEX file_history_last_seen ON file_history(last_seen);
CREATE INDEX file_history_sha ON file_history(sha256);

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    trust TEXT NOT NULL,
    baseline INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    json TEXT NOT NULL
);

CREATE TABLE persistence (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    last_seen INTEGER NOT NULL,
    json TEXT NOT NULL
);

CREATE TABLE local_allowlist (
    sha256 TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

CREATE TABLE local_blocklist (
    sha256 TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

CREATE TABLE false_positives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    path TEXT,
    note TEXT
);
CREATE INDEX false_positives_ts ON false_positives(ts);

CREATE TABLE daily_stats (
    date TEXT PRIMARY KEY,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0,
    dns_blocked INTEGER NOT NULL DEFAULT 0,
    persistence_new INTEGER NOT NULL DEFAULT 0,
    devices_new INTEGER NOT NULL DEFAULT 0,
    false_positives INTEGER NOT NULL DEFAULT 0,
    db_updates INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE update_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    target TEXT NOT NULL,
    ok INTEGER NOT NULL,
    new_db_version TEXT,
    json TEXT NOT NULL
);
CREATE INDEX update_log_ts ON update_log(ts);

CREATE TABLE osquery_seen (
    row_hash TEXT PRIMARY KEY,
    query TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);

CREATE TABLE kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#,
    ),
    // ----- Activity report: named per-day counters (VPN uptime, leak tests…) -----
    (
        2,
        r#"
CREATE TABLE daily_counters (
    date TEXT NOT NULL,
    name TEXT NOT NULL,
    value INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (date, name)
);
"#,
    ),
    // ----- Persistent verdicts: content hash + typing + engine/options fingerprints -> clean report -----
    (
        3,
        r#"
CREATE TABLE verdict_cache (
    key TEXT PRIMARY KEY,
    report TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX verdict_cache_at ON verdict_cache(at);
"#,
    ),
    // ----- Daily reports (one per local day, 30 kept) -----
    (
        4,
        r#"
CREATE TABLE daily_reports (
    date TEXT PRIMARY KEY,
    generated_at INTEGER NOT NULL,
    json TEXT NOT NULL
);
"#,
    ),
];

/// Daily reports kept (newest first).
pub const DAILY_REPORTS_KEPT: i64 = 30;

/// Rows kept in `verdict_cache` (most recently used first); entries of an older engine simply age out.
pub const VERDICT_CACHE_CAP: i64 = 500_000;

/// Counters kept per local day in `daily_stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatField {
    FilesScanned,
    Threats,
    Quarantined,
    DnsBlocked,
    PersistenceNew,
    DevicesNew,
    FalsePositives,
    DbUpdates,
}

impl StatField {
    fn column(self) -> &'static str {
        match self {
            StatField::FilesScanned => "files_scanned",
            StatField::Threats => "threats",
            StatField::Quarantined => "quarantined",
            StatField::DnsBlocked => "dns_blocked",
            StatField::PersistenceNew => "persistence_new",
            StatField::DevicesNew => "devices_new",
            StatField::FalsePositives => "false_positives",
            StatField::DbUpdates => "db_updates",
        }
    }
}

/// Sums of `daily_stats` over a date range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DailyTotals {
    pub files_scanned: u64,
    pub threats: u64,
    pub quarantined: u64,
    pub dns_blocked: u64,
    pub persistence_new: u64,
    pub devices_new: u64,
    pub false_positives: u64,
    pub db_updates: u64,
    /// Number of days that had a row.
    pub days: u64,
}

/// One `file_history` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mtime: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub verdict: Verdict,
}

/// Local allowlist / blocklist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashListEntry {
    pub sha256: String,
    pub name: String,
    pub source: String,
    pub added_at: i64,
}

/// Alerts kept in memory at most while the database refuses writes.
pub const PENDING_ALERTS_CAP: usize = 500;

#[derive(Default)]
struct PendingAlerts {
    /// Alert (negative id) + its `detection` key, oldest first.
    items: Vec<(Alert, Option<String>)>,
    last_id: i64,
    /// Alerts given up for lack of room since the last [`Store::take_dropped_alerts`].
    dropped: u64,
}

impl PendingAlerts {
    /// Negative ids never collide with the table's own (AUTOINCREMENT, positive) and the row keeps its id
    /// once written, so the app sees one alert, not two. The clock keeps them unique across restarts.
    fn next_id(&mut self) -> i64 {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        self.last_id = (self.last_id - 1).min(-ms.saturating_mul(1000));
        self.last_id
    }

    fn push(&mut self, mut a: Alert, detection: Option<String>) -> Alert {
        a.id = self.next_id();
        self.items.push((a.clone(), detection));
        if self.items.len() > PENDING_ALERTS_CAP {
            // Resolved first, then the least severe, then the oldest.
            let victim = self
                .items
                .iter()
                .enumerate()
                .min_by_key(|(i, (a, _))| (a.status != AlertStatus::Resolved, a.severity, *i))
                .map(|(i, _)| i);
            if let Some(i) = victim {
                let (lost, _) = self.items.remove(i);
                self.dropped += 1;
                tracing::error!(title = %lost.title, path = ?lost.path, "too many unsaved alerts: one dropped");
            }
        }
        a
    }
}

fn newest_first(a: &Alert, b: &Alert) -> std::cmp::Ordering {
    (b.ts, b.id).cmp(&(a.ts, a.id))
}

/// The rows read, or none when the database cannot be read but alerts are kept in memory: those are then
/// shown alone (the status says the database is failing) instead of an error hiding them too.
fn rows_or_unsaved<T: Default>(rows: Result<T>, pending: &[Alert]) -> Result<T> {
    match rows {
        Err(e) if !pending.is_empty() => {
            tracing::warn!(error = %e, "alerts unreadable: only those in memory are used");
            Ok(T::default())
        }
        r => r,
    }
}

/// The last one raised. On the same second, an unsaved alert is later than a stored one, and its id
/// (going down) says which came last.
fn latest(stored: Option<Alert>, pending: Vec<Alert>) -> Option<Alert> {
    let unsaved = pending
        .into_iter()
        .max_by_key(|a| (a.ts, std::cmp::Reverse(a.id)));
    match (stored, unsaved) {
        (Some(s), Some(u)) if s.ts > u.ts => Some(s),
        (s, u) => u.or(s),
    }
}

/// Add the unsaved alerts to rows read afterwards (an alert written in between is in both).
fn with_pending(mut rows: Vec<Alert>, pending: Vec<Alert>) -> Vec<Alert> {
    let new: Vec<Alert> = pending
        .into_iter()
        .filter(|p| rows.iter().all(|r| r.id != p.id))
        .collect();
    rows.extend(new);
    rows
}

/// [`with_pending`], newest first, at most `limit`.
fn page_with_pending(rows: Vec<Alert>, pending: Vec<Alert>, limit: usize) -> Vec<Alert> {
    if pending.is_empty() {
        return rows;
    }
    let mut v = with_pending(rows, pending);
    v.sort_by(newest_first);
    v.truncate(limit);
    v
}

/// Cloneable handle to the SQLite database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    /// Alerts the database refused (disk full…), readable like the others until they can be written.
    /// Lock order: `pending`, then `conn`; never the other way round.
    pending: Arc<Mutex<PendingAlerts>>,
    /// Database file (`None` in memory): the daily integrity check reads it on its own connection.
    path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// Serialize a unit enum to its snake_case JSON string.
pub(crate) fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

/// Parse a snake_case enum string.
pub(crate) fn parse_enum<T: DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

fn from_json<T: DeserializeOwned>(s: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// Problems listed by one `PRAGMA integrity_check` (at most this many lines kept).
pub const MAX_INTEGRITY_LINES: u32 = 20;

/// Result of the database health check ([`Store::check_and_repair`], [`Store::open_checked`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreHealth {
    /// `integrity_check` said "ok".
    Ok,
    /// Damaged indexes rebuilt with `REINDEX` (no data lost). `problems`: what the first check found.
    Reindexed { problems: Vec<String> },
    /// Still damaged after `REINDEX`. On open, the file was then moved aside (`aside`) and the readable
    /// rows copied into a fresh database (`salvaged` rows, `lost_tables` that could not be read).
    Rebuilt {
        problems: Vec<String>,
        aside: std::path::PathBuf,
        salvaged: u64,
        lost_tables: Vec<String>,
    },
    /// Still damaged and not rebuilt (periodic check on a live connection: rebuilt at the next start).
    Damaged { problems: Vec<String> },
}

impl StoreHealth {
    pub fn is_ok(&self) -> bool {
        matches!(self, StoreHealth::Ok)
    }
}

/// Write one alert row (`id` = None: chosen by SQLite). A given id replaces its own earlier copy.
fn insert_alert_row(
    conn: &Connection,
    id: Option<i64>,
    a: &Alert,
    detection: Option<&str>,
    json: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO alerts(id, ts, kind, severity, status, path, sha256, device_id, persistence_id, quarantine_id, detection, json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            id,
            a.ts,
            enum_str(&a.kind),
            enum_str(&a.severity),
            enum_str(&a.status),
            a.path,
            a.sha256,
            a.device_id,
            a.persistence_id,
            a.quarantine_id,
            detection,
            json
        ],
    )?;
    Ok(())
}

impl Store {
    /// Open (or create) the database file and apply migrations.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_checked(path).map(|(s, _)| s)
    }

    /// [`Store::open`] + integrity check: damaged indexes are rebuilt (`REINDEX`); a database still
    /// damaged after that is moved aside and its readable rows copied into a fresh one. A damaged index
    /// otherwise only shows when a query walks it ("database disk image is malformed" on the alert list
    /// while `COUNT(*)` still answers), so it is checked here, before anything reads it.
    pub fn open_checked(path: &Path) -> Result<(Self, StoreHealth)> {
        let store = match Connection::open(path)
            .map_err(StoreError::from)
            .and_then(Self::init)
        {
            Err(e) if is_corruption(&e) => {
                // A corrupt database must not crash-loop the daemon: keep it aside and start empty.
                let aside = quarantine_corrupt_db(path, pb_core::now_ts()).map_err(|io| {
                    tracing::error!(error = %io, "cannot move the corrupt state database aside");
                    e
                })?;
                tracing::error!(aside = %aside.display(), "state database corrupt: moved aside, starting with an empty one");
                let fresh = Self::init(Connection::open(path)?)?;
                let health = StoreHealth::Rebuilt {
                    problems: vec!["base illisible à l'ouverture".into()],
                    aside,
                    salvaged: 0,
                    lost_tables: vec![],
                };
                return Ok((fresh, health));
            }
            r => r?,
        };
        // Quick check at every start; the full one when the last daily check could not repair in place.
        let pending = store.kv_get(KV_REBUILD_PENDING).ok().flatten().is_some();
        let health = match store.check_and_repair(pending) {
            Ok(h) => h,
            Err(e) if is_corruption(&e) => StoreHealth::Damaged {
                problems: vec![e.to_string()],
            },
            Err(e) => return Err(e),
        };
        if pending && !matches!(health, StoreHealth::Damaged { .. }) {
            let _ = store.kv_delete(KV_REBUILD_PENDING);
        }
        let StoreHealth::Damaged { problems } = health else {
            return Ok((store, health));
        };
        // REINDEX was not enough: table pages are damaged. Keep the file aside, copy what can be read.
        drop(store);
        let aside = quarantine_corrupt_db(path, pb_core::now_ts()).map_err(|io| {
            StoreError::Task(format!("cannot move the damaged database aside: {io}"))
        })?;
        let fresh = Self::init(Connection::open(path)?)?;
        let (salvaged, lost_tables) = fresh.salvage_from(&aside);
        let _ = fresh.kv_delete(KV_REBUILD_PENDING);
        tracing::error!(
            aside = %aside.display(),
            salvaged,
            lost = ?lost_tables,
            "state database damaged: rebuilt from its readable rows"
        );
        Ok((
            fresh,
            StoreHealth::Rebuilt {
                problems,
                aside,
                salvaged,
                lost_tables,
            },
        ))
    }

    /// `PRAGMA quick_check` (`full` = false: pages and rows, linear, a few seconds at most) or
    /// `PRAGMA integrity_check` (`full`: also that every index matches its table) on this store's
    /// connection: the problems found (empty = healthy).
    pub fn integrity_problems(&self, full: bool) -> Result<Vec<String>> {
        check_pragma(&self.lock(), full)
    }

    /// Full `integrity_check` on a separate read-only connection (WAL: the daemon keeps reading and
    /// writing meanwhile), then [`Store::check_and_repair`] on the live one only if something is wrong.
    pub fn daily_check(&self) -> Result<StoreHealth> {
        let problems = match &self.path {
            Some(p) => {
                let ro = Connection::open_with_flags(
                    p,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                ro.busy_timeout(Duration::from_secs(30))?;
                match check_pragma(&ro, true) {
                    Err(e) if is_corruption(&e) => vec![e.to_string()],
                    r => r?,
                }
            }
            None => self.integrity_problems(true)?,
        };
        if problems.is_empty() {
            return Ok(StoreHealth::Ok);
        }
        self.repair(problems)
    }

    /// Check (`full`, see [`Store::integrity_problems`]) and rebuild the indexes when damaged. Never moves
    /// the file (safe on the live connection): still damaged after `REINDEX` = [`StoreHealth::Damaged`].
    pub fn check_and_repair(&self, full: bool) -> Result<StoreHealth> {
        let problems = match self.integrity_problems(full) {
            Err(e) if is_corruption(&e) => vec![e.to_string()],
            r => r?,
        };
        if problems.is_empty() {
            return Ok(StoreHealth::Ok);
        }
        self.repair(problems)
    }

    fn repair(&self, problems: Vec<String>) -> Result<StoreHealth> {
        tracing::error!(?problems, "state database damaged: rebuilding indexes");
        let reindexed = self.lock().execute_batch("REINDEX;");
        let after = match reindexed {
            Ok(()) => self.integrity_problems(true),
            Err(e) => Err(e.into()),
        };
        match after {
            Ok(rest) if rest.is_empty() => {
                tracing::warn!("state database repaired (indexes rebuilt)");
                Ok(StoreHealth::Reindexed { problems })
            }
            Ok(_) => Ok(StoreHealth::Damaged { problems }),
            Err(e) if is_corruption(&e) => Ok(StoreHealth::Damaged { problems }),
            Err(e) => Err(e),
        }
    }

    /// Copy every readable row of `old` (same schema, older or equal version) into this database, table
    /// by table. A table that cannot be read entirely is copied row by row in rowid order up to the first
    /// unreadable page. Returns (rows copied, tables with losses).
    fn salvage_from(&self, old: &Path) -> (u64, Vec<String>) {
        let conn = self.lock();
        if let Err(e) = conn.execute("ATTACH DATABASE ?1 AS old", [old.to_string_lossy()]) {
            tracing::error!(error = %e, "cannot attach the damaged database");
            return (0, vec!["*".into()]);
        }
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'schema_migrations' ORDER BY name")
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
            .unwrap_or_default();
        let mut copied = 0u64;
        let mut lost = Vec::new();
        for t in tables {
            match salvage_table(&conn, &t) {
                Ok((n, complete)) => {
                    copied += n;
                    if !complete {
                        lost.push(t);
                    }
                }
                Err(e) => {
                    tracing::warn!(table = %t, error = %e, "table not salvaged");
                    lost.push(t);
                }
            }
        }
        let _ = conn.execute_batch("DETACH DATABASE old;");
        (copied, lost)
    }

    /// In-memory database (tests).
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        // `journal_mode` returns a row; in-memory databases answer "memory".
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
        )?;
        let current: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;
        for (version, sql) in MIGRATIONS {
            if *version <= current {
                continue;
            }
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?1, ?2)",
                params![version, pb_core::now_ts()],
            )?;
            tx.commit()?;
            tracing::info!(version, "store migration applied");
        }
        let path = conn
            .path()
            .filter(|p| !p.is_empty())
            .map(std::path::PathBuf::from);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            pending: Arc::default(),
            path,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `f` on a blocking thread (for async callers).
    pub async fn run<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Store) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let s = self.clone();
        tokio::task::spawn_blocking(move || f(&s))
            .await
            .map_err(|e| StoreError::Task(e.to_string()))?
    }

    /// Current schema version.
    pub fn schema_version(&self) -> Result<i64> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?)
    }

    // -----------------------------------------------------------------------------------------
    // kv
    // -----------------------------------------------------------------------------------------

    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        self.lock().execute(
            "INSERT INTO kv(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn kv_delete(&self, key: &str) -> Result<()> {
        self.lock()
            .execute("DELETE FROM kv WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn kv_get_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.kv_get(key)?.and_then(|v| v.parse().ok()))
    }

    // -----------------------------------------------------------------------------------------
    // alerts
    // -----------------------------------------------------------------------------------------

    /// Insert an alert; returns it with its row id. `detection` = main detection name (weekly top list).
    pub fn insert_alert(&self, alert: &Alert, detection: Option<&str>) -> Result<Alert> {
        let mut conn = self.lock();
        // One transaction: a failure between the two statements would leave a row nobody can read.
        let tx = conn.transaction()?;
        let mut a = alert.clone();
        a.id = 0;
        insert_alert_row(&tx, None, &a, detection, "{}")?;
        a.id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE alerts SET json = ?1 WHERE id = ?2",
            params![serde_json::to_string(&a)?, a.id],
        )?;
        tx.commit()?;
        Ok(a)
    }

    /// [`Store::insert_alert`] that never loses the alert: refused by the database, it is kept in memory
    /// under a negative id until [`Store::flush_pending_alerts`] can write it.
    pub fn insert_or_keep_alert(&self, alert: Alert, detection: Option<String>) -> Alert {
        match self.insert_alert(&alert, detection.as_deref()) {
            Ok(a) => a,
            Err(e) => self.keep_alert(alert, detection, &e),
        }
    }

    /// Keep in memory an alert that could not be stored.
    pub fn keep_alert(&self, alert: Alert, detection: Option<String>, why: &StoreError) -> Alert {
        tracing::error!(error = %why, title = %alert.title, path = ?alert.path, "cannot store alert, kept in memory");
        self.lock_pending().push(alert, detection)
    }

    /// Try again to write the alerts kept in memory (same id); returns how many are still unsaved.
    pub fn flush_pending_alerts(&self) -> usize {
        let mut p = self.lock_pending();
        let mut done = 0;
        for (a, detection) in &p.items {
            let written = serde_json::to_string(a)
                .map_err(StoreError::from)
                .and_then(|json| {
                    insert_alert_row(&self.lock(), Some(a.id), a, detection.as_deref(), &json)
                });
            if let Err(e) = written {
                tracing::warn!(error = %e, left = p.items.len() - done, "alerts still not stored");
                break;
            }
            done += 1;
        }
        p.items.drain(..done);
        if done > 0 {
            tracing::info!(done, "alerts kept in memory are now stored");
        }
        p.items.len()
    }

    /// How many alerts were given up while the database refused writes (then forgotten).
    pub fn take_dropped_alerts(&self) -> u64 {
        std::mem::take(&mut self.lock_pending().dropped)
    }

    /// One JSON alert, if any.
    fn read_alert(&self, sql: &str, p: impl rusqlite::Params) -> Result<Option<Alert>> {
        let json: Option<String> = self.lock().query_row(sql, p, |r| r.get(0)).optional()?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    fn read_alerts(&self, sql: &str, p: impl rusqlite::Params) -> Result<Vec<Alert>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(p, |r| from_json::<Alert>(&r.get::<_, String>(0)?))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn read_count(&self, sql: &str) -> Result<u32> {
        let n: i64 = self.lock().query_row(sql, [], |r| r.get(0))?;
        Ok(n.clamp(0, u32::MAX as i64) as u32)
    }

    fn lock_pending(&self) -> MutexGuard<'_, PendingAlerts> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Unsaved alerts matching `f` (alert, `detection` key). Call before locking `conn`.
    fn pending_where(&self, f: impl Fn(&Alert, Option<&str>) -> bool) -> Vec<Alert> {
        self.lock_pending()
            .items
            .iter()
            .filter(|(a, d)| f(a, d.as_deref()))
            .map(|(a, _)| a.clone())
            .collect()
    }

    /// Replace an existing alert (by id).
    pub fn update_alert(&self, a: &Alert) -> Result<()> {
        if let Some((p, _)) = self
            .lock_pending()
            .items
            .iter_mut()
            .find(|(p, _)| p.id == a.id)
        {
            *p = a.clone();
            return Ok(());
        }
        self.lock().execute(
            "UPDATE alerts SET ts = ?2, kind = ?3, severity = ?4, status = ?5, path = ?6, sha256 = ?7, device_id = ?8,
             persistence_id = ?9, quarantine_id = ?10, json = ?11 WHERE id = ?1",
            params![
                a.id,
                a.ts,
                enum_str(&a.kind),
                enum_str(&a.severity),
                enum_str(&a.status),
                a.path,
                a.sha256,
                a.device_id,
                a.persistence_id,
                a.quarantine_id,
                serde_json::to_string(a)?
            ],
        )?;
        Ok(())
    }

    pub fn get_alert(&self, id: i64) -> Result<Option<Alert>> {
        if let Some(a) = self.pending_where(|a, _| a.id == id).pop() {
            return Ok(Some(a));
        }
        let conn = self.lock();
        let json: Option<String> = conn
            .query_row("SELECT json FROM alerts WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        Ok(match json {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    // ----- Daily reports -----

    /// Insert or replace the report of its date, then keep the newest [`DAILY_REPORTS_KEPT`].
    pub fn put_daily_report(&self, r: &DailyReport) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO daily_reports (date, generated_at, json) VALUES (?1, ?2, ?3)",
            params![r.date, r.generated_at, serde_json::to_string(r)?],
        )?;
        conn.execute(
            "DELETE FROM daily_reports WHERE date NOT IN \
             (SELECT date FROM daily_reports ORDER BY date DESC LIMIT ?1)",
            [DAILY_REPORTS_KEPT],
        )?;
        Ok(())
    }

    /// Report of `date`, or the newest one.
    pub fn get_daily_report(&self, date: Option<&str>) -> Result<Option<DailyReport>> {
        let conn = self.lock();
        let json: Option<String> = match date {
            Some(d) => conn
                .query_row("SELECT json FROM daily_reports WHERE date = ?1", [d], |r| {
                    r.get(0)
                })
                .optional()?,
            None => conn
                .query_row(
                    "SELECT json FROM daily_reports ORDER BY date DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?,
        };
        Ok(match json {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    pub fn list_daily_reports(&self, limit: u32) -> Result<Vec<DailyReportSummary>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT json FROM daily_reports ORDER BY date DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit.clamp(1, 366)], |r| {
            from_json::<DailyReport>(&r.get::<_, String>(0)?)
        })?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .map(DailyReport::summary_line)
            .collect())
    }

    /// Newest first.
    pub fn list_alerts(&self, limit: u32, include_resolved: bool) -> Result<Vec<Alert>> {
        self.list_alerts_page(limit, include_resolved, None)
    }

    /// Newest first, one page: with `before_id`, only alerts strictly after that one in the
    /// `ts DESC, id DESC` order (keyset pagination, stable while new alerts arrive). An unknown
    /// `before_id` (alert cleaned up meanwhile) gives an empty page.
    pub fn list_alerts_page(
        &self,
        limit: u32,
        include_resolved: bool,
        before_id: Option<i64>,
    ) -> Result<Vec<Alert>> {
        let Some(before) = before_id else {
            return self.list_alerts_first(limit, include_resolved);
        };
        let Some(ts) = self.alert_ts(before)? else {
            return Ok(Vec::new());
        };
        let limit = limit.min(10_000);
        let pending = self.pending_where(|a, _| {
            (a.ts, a.id) < (ts, before) && (include_resolved || a.status == AlertStatus::Open)
        });
        let conn = self.lock();
        let status = if include_resolved {
            ""
        } else {
            " AND status = 'open'"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT json FROM alerts WHERE (ts < ?1 OR (ts = ?1 AND id < ?2)){status} \
             ORDER BY ts DESC, id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(params![ts, before, limit], |r| {
            from_json::<Alert>(&r.get::<_, String>(0)?)
        })?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(page_with_pending(rows, pending, limit as usize))
    }

    fn alert_ts(&self, id: i64) -> Result<Option<i64>> {
        if let Some(a) = self.pending_where(|a, _| a.id == id).pop() {
            return Ok(Some(a.ts));
        }
        Ok(self
            .lock()
            .query_row("SELECT ts FROM alerts WHERE id = ?1", [id], |r| r.get(0))
            .optional()?)
    }

    fn list_alerts_first(&self, limit: u32, include_resolved: bool) -> Result<Vec<Alert>> {
        let limit = limit.min(10_000);
        let pending = self.pending_where(|a, _| include_resolved || a.status == AlertStatus::Open);
        let sql = if include_resolved {
            "SELECT json FROM alerts ORDER BY ts DESC, id DESC LIMIT ?1"
        } else {
            // "Open" list = what still needs the user. Acknowledged alerts stay out of it (the app drops them
            // live on the `acknowledged` event; listing them here made them all come back on every reconnection).
            // `open_alerts_by` keeps counting them on purpose: an acknowledged alert still suppresses re-raises.
            "SELECT json FROM alerts WHERE status = 'open' ORDER BY ts DESC, id DESC LIMIT ?1"
        };
        let rows = rows_or_unsaved(self.read_alerts(sql, [limit]), &pending)?;
        Ok(page_with_pending(rows, pending, limit as usize))
    }

    /// Alerts with `start <= ts < end`, newest first, at most `limit` (+ how many match in all).
    pub fn alerts_between(
        &self,
        start: i64,
        end: i64,
        include_resolved: bool,
        limit: u32,
    ) -> Result<(Vec<Alert>, u32)> {
        let pending = self.pending_where(|a, _| {
            a.ts >= start && a.ts < end && (include_resolved || a.status == AlertStatus::Open)
        });
        let conn = self.lock();
        let status = if include_resolved {
            ""
        } else {
            " AND status = 'open'"
        };
        let total: u32 = conn.query_row(
            &format!("SELECT COUNT(*) FROM alerts WHERE ts >= ?1 AND ts < ?2{status}"),
            params![start, end],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT json FROM alerts WHERE ts >= ?1 AND ts < ?2{status} ORDER BY ts DESC, id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(params![start, end, limit], |r| {
            from_json::<Alert>(&r.get::<_, String>(0)?)
        })?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let total = total.saturating_add(pending.len() as u32);
        Ok((page_with_pending(rows, pending, limit as usize), total))
    }

    /// Most recent alert with the same sha256 + path since `since` (dedupe).
    pub fn find_recent_alert(&self, sha256: &str, path: &str, since: i64) -> Result<Option<Alert>> {
        let pending = self.pending_where(|a, _| {
            a.ts >= since && a.sha256.as_deref() == Some(sha256) && a.path.as_deref() == Some(path)
        });
        let stored = self.read_alert(
            "SELECT json FROM alerts WHERE sha256 = ?1 AND path = ?2 AND ts >= ?3 ORDER BY ts DESC, id DESC LIMIT 1",
            params![sha256, path, since],
        );
        Ok(latest(rows_or_unsaved(stored, &pending)?, pending))
    }

    /// Most recent alert of `kind` matching an optional key column, since `since`.
    pub fn find_recent_alert_by(
        &self,
        kind: AlertKind,
        key: AlertKey<'_>,
        since: i64,
    ) -> Result<Option<Alert>> {
        let pending = self.pending_where(|a, d| {
            a.kind == kind && a.ts >= since && (matches!(key, AlertKey::None) || key.matches(a, d))
        });
        let (col, val) = match key {
            AlertKey::Device(d) => ("device_id", Some(d)),
            AlertKey::Persistence(p) => ("persistence_id", Some(p)),
            AlertKey::Title(t) => ("detection", Some(t)),
            AlertKey::None => ("id", None),
        };
        let stored = match val {
            Some(v) => self.read_alert(
                &format!(
                    "SELECT json FROM alerts WHERE kind = ?1 AND {col} = ?2 AND ts >= ?3 ORDER BY ts DESC, id DESC LIMIT 1"
                ),
                params![enum_str(&kind), v, since],
            ),
            None => self.read_alert(
                "SELECT json FROM alerts WHERE kind = ?1 AND ts >= ?2 ORDER BY ts DESC, id DESC LIMIT 1",
                params![enum_str(&kind), since],
            ),
        };
        Ok(latest(rows_or_unsaved(stored, &pending)?, pending))
    }

    /// Alerts referring to a quarantine entry.
    pub fn alerts_by_quarantine(&self, quarantine_id: &str) -> Result<Vec<Alert>> {
        let pending = self.pending_where(|a, _| a.quarantine_id.as_deref() == Some(quarantine_id));
        let rows = self.read_alerts(
            "SELECT json FROM alerts WHERE quarantine_id = ?1 ORDER BY id",
            [quarantine_id],
        );
        Ok(with_pending(rows_or_unsaved(rows, &pending)?, pending))
    }

    /// Open alerts referring to a persistence item / device.
    /// Not-resolved alerts whose dedupe key (`detection`) starts with `prefix`, with that key.
    pub fn open_alerts_with_key_prefix(&self, prefix: &str) -> Result<Vec<(Alert, String)>> {
        let pending: Vec<(Alert, String)> = self
            .lock_pending()
            .items
            .iter()
            .filter(|(a, _)| a.status != AlertStatus::Resolved)
            .filter_map(|(a, d)| Some((a.clone(), d.clone()?)))
            .filter(|(_, d)| d.starts_with(prefix))
            .collect();
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT json, detection FROM alerts
             WHERE detection IS NOT NULL AND substr(detection, 1, ?2) = ?1 AND status != 'resolved' ORDER BY id",
        )?;
        let rows = stmt.query_map(params![prefix, prefix.chars().count() as i64], |r| {
            Ok((
                from_json::<Alert>(&r.get::<_, String>(0)?)?,
                r.get::<_, String>(1)?,
            ))
        })?;
        let mut rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        for p in pending {
            if rows.iter().all(|(a, _)| a.id != p.0.id) {
                rows.push(p);
            }
        }
        Ok(rows)
    }

    /// Cached clean report for a verdict key (`pb_engine::VerdictStore`); refreshes its age.
    pub fn verdict_get(&self, key: &str) -> Result<Option<String>> {
        let conn = self.lock();
        let json: Option<String> = conn
            .query_row(
                "SELECT report FROM verdict_cache WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        if json.is_some() {
            // At most one write per entry and day (full scans read hundreds of thousands).
            let now = pb_core::now_ts();
            conn.execute(
                "UPDATE verdict_cache SET at = ?2 WHERE key = ?1 AND at < ?3",
                params![key, now, now - 86_400],
            )?;
        }
        Ok(json)
    }

    pub fn verdict_put(&self, key: &str, report_json: &str, now: i64) -> Result<()> {
        self.lock().execute(
            "INSERT INTO verdict_cache(key, report, at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET report = excluded.report, at = excluded.at",
            params![key, report_json, now],
        )?;
        Ok(())
    }

    pub fn verdict_count(&self) -> Result<i64> {
        Ok(self
            .lock()
            .query_row("SELECT COUNT(*) FROM verdict_cache", [], |r| r.get(0))?)
    }

    pub fn open_alerts_by(&self, key: AlertKey<'_>) -> Result<Vec<Alert>> {
        let pending =
            self.pending_where(|a, d| a.status != AlertStatus::Resolved && key.matches(a, d));
        let (col, val) = match key {
            AlertKey::Device(d) => ("device_id", d),
            AlertKey::Persistence(p) => ("persistence_id", p),
            AlertKey::Title(t) => ("detection", t),
            AlertKey::None => return Ok(vec![]),
        };
        let rows = self.read_alerts(
            &format!(
                "SELECT json FROM alerts WHERE {col} = ?1 AND status != 'resolved' ORDER BY id"
            ),
            [val],
        );
        Ok(with_pending(rows_or_unsaved(rows, &pending)?, pending))
    }

    pub fn count_open_alerts(&self) -> Result<u32> {
        let pending = self.pending_where(|a, _| a.status == AlertStatus::Open);
        let n = self.read_count("SELECT COUNT(*) FROM alerts WHERE status = 'open'");
        Ok(rows_or_unsaved(n, &pending)?.saturating_add(pending.len() as u32))
    }

    /// Open alerts of high or critical severity.
    pub fn count_open_threats(&self) -> Result<u32> {
        let pending = self
            .pending_where(|a, _| a.status == AlertStatus::Open && a.severity >= Severity::High);
        let n = self.read_count(
            "SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity IN ('high', 'critical')",
        );
        Ok(rows_or_unsaved(n, &pending)?.saturating_add(pending.len() as u32))
    }

    /// Count alerts of `kind` in `[from, to)`.
    pub fn count_alerts(&self, kind: AlertKind, from: i64, to: i64) -> Result<u64> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM alerts WHERE kind = ?1 AND ts >= ?2 AND ts < ?3",
            params![enum_str(&kind), from, to],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// Most frequent detection names of malware/suspicious alerts in `[from, to)`.
    pub fn top_detections(&self, from: i64, to: i64, limit: u32) -> Result<Vec<NamedCount>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT detection, COUNT(*) AS c FROM alerts
             WHERE kind IN ('malware', 'suspicious') AND detection IS NOT NULL AND ts >= ?1 AND ts < ?2
             GROUP BY detection ORDER BY c DESC, detection ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![from, to, limit], |r| {
            Ok(NamedCount {
                name: r.get(0)?,
                count: r.get::<_, i64>(1)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // -----------------------------------------------------------------------------------------
    // scan jobs
    // -----------------------------------------------------------------------------------------

    pub fn upsert_job(&self, j: &ScanJobSummary) -> Result<()> {
        self.lock().execute(
            "INSERT INTO scan_jobs(job_id, origin, state, started_at, finished_at, json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(job_id) DO UPDATE SET state = excluded.state, started_at = excluded.started_at,
             finished_at = excluded.finished_at, json = excluded.json",
            params![
                j.job_id,
                enum_str(&j.origin),
                enum_str(&j.state),
                j.started_at,
                j.finished_at,
                serde_json::to_string(j)?
            ],
        )?;
        Ok(())
    }

    pub fn add_finding(&self, job_id: &str, r: &ScanReport) -> Result<()> {
        self.lock().execute(
            "INSERT INTO scan_findings(job_id, path, verdict, json) VALUES (?1, ?2, ?3, ?4)",
            params![
                job_id,
                r.path,
                enum_str(&r.verdict),
                serde_json::to_string(r)?
            ],
        )?;
        Ok(())
    }

    /// Newest first.
    pub fn list_jobs(&self, limit: u32) -> Result<Vec<ScanJobSummary>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT json FROM scan_jobs ORDER BY started_at DESC, rowid DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit.min(10_000)], |r| {
            from_json::<ScanJobSummary>(&r.get::<_, String>(0)?)
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_job_summary(&self, job_id: &str) -> Result<Option<ScanJobSummary>> {
        let conn = self.lock();
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM scan_jobs WHERE job_id = ?1",
                [job_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match json {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    pub fn get_findings(&self, job_id: &str, limit: u32) -> Result<Vec<ScanReport>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT json FROM scan_findings WHERE job_id = ?1 ORDER BY id LIMIT ?2")?;
        let rows = stmt.query_map(params![job_id, limit], |r| {
            from_json::<ScanReport>(&r.get::<_, String>(0)?)
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<ScanJobDetail>> {
        let Some(summary) = self.get_job_summary(job_id)? else {
            return Ok(None);
        };
        let findings = self.get_findings(job_id, MAX_FINDINGS_RETURNED)?;
        Ok(Some(ScanJobDetail { summary, findings }))
    }

    /// Mark jobs left `queued`/`running` by a previous daemon instance as failed. Returns how many.
    pub fn fail_interrupted_jobs(&self, now: i64) -> Result<usize> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT json FROM scan_jobs WHERE state IN ('queued', 'running')")?;
        let jobs = stmt
            .query_map([], |r| from_json::<ScanJobSummary>(&r.get::<_, String>(0)?))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for mut j in jobs.iter().cloned() {
            j.state = JobState::Failed;
            j.finished_at = Some(now);
            j.current_path = None;
            conn.execute(
                "UPDATE scan_jobs SET state = 'failed', finished_at = ?2, json = ?3 WHERE job_id = ?1",
                params![j.job_id, now, serde_json::to_string(&j)?],
            )?;
        }
        Ok(jobs.len())
    }

    /// `finished_at` of the most recent finished job.
    pub fn last_scan_finished(&self) -> Result<Option<i64>> {
        Ok(self.lock().query_row(
            "SELECT MAX(finished_at) FROM scan_jobs WHERE state = 'finished'",
            [],
            |r| r.get::<_, Option<i64>>(0),
        )?)
    }

    // -----------------------------------------------------------------------------------------
    // file history
    // -----------------------------------------------------------------------------------------

    pub fn record_file(
        &self,
        path: &str,
        sha256: &str,
        size: u64,
        mtime: i64,
        verdict: Verdict,
        now: i64,
    ) -> Result<()> {
        self.lock().execute(
            "INSERT INTO file_history(path, sha256, size, mtime, first_seen, last_seen, verdict)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6)
             ON CONFLICT(path) DO UPDATE SET
                first_seen = CASE WHEN file_history.sha256 = excluded.sha256 THEN file_history.first_seen ELSE excluded.first_seen END,
                sha256 = excluded.sha256, size = excluded.size, mtime = excluded.mtime,
                last_seen = excluded.last_seen, verdict = excluded.verdict",
            params![path, sha256, size as i64, mtime, now, enum_str(&verdict)],
        )?;
        Ok(())
    }

    /// Files seen since `since`, most recent first.
    pub fn files_seen_since(&self, since: i64, limit: u32) -> Result<Vec<FileRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT path, sha256, size, mtime, first_seen, last_seen, verdict FROM file_history
             WHERE last_seen >= ?1 ORDER BY last_seen DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since, limit], |r| {
            Ok(FileRecord {
                path: r.get(0)?,
                sha256: r.get(1)?,
                size: r.get::<_, i64>(2)?.max(0) as u64,
                mtime: r.get(3)?,
                first_seen: r.get(4)?,
                last_seen: r.get(5)?,
                verdict: parse_enum(&r.get::<_, String>(6)?).unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // -----------------------------------------------------------------------------------------
    // devices
    // -----------------------------------------------------------------------------------------

    pub fn upsert_device(&self, d: &DeviceInfo) -> Result<()> {
        self.lock().execute(
            "INSERT INTO devices(id, kind, trust, baseline, last_seen, json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, trust = excluded.trust, baseline = excluded.baseline,
             last_seen = excluded.last_seen, json = excluded.json",
            params![d.id, enum_str(&d.kind), enum_str(&d.trust), d.baseline, d.last_seen, serde_json::to_string(d)?],
        )?;
        Ok(())
    }

    pub fn get_device(&self, id: &str) -> Result<Option<DeviceInfo>> {
        let conn = self.lock();
        let json: Option<String> = conn
            .query_row("SELECT json FROM devices WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        Ok(match json {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    /// Most recently seen first.
    pub fn list_devices(&self, kind: Option<DeviceKind>) -> Result<Vec<DeviceInfo>> {
        let conn = self.lock();
        let rows = match kind {
            Some(k) => {
                let mut stmt = conn
                    .prepare("SELECT json FROM devices WHERE kind = ?1 ORDER BY last_seen DESC")?;
                let v = stmt
                    .query_map([enum_str(&k)], |r| {
                        from_json::<DeviceInfo>(&r.get::<_, String>(0)?)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                v
            }
            None => {
                let mut stmt = conn.prepare("SELECT json FROM devices ORDER BY last_seen DESC")?;
                let v = stmt
                    .query_map([], |r| from_json::<DeviceInfo>(&r.get::<_, String>(0)?))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                v
            }
        };
        Ok(rows)
    }

    // -----------------------------------------------------------------------------------------
    // persistence
    // -----------------------------------------------------------------------------------------

    pub fn upsert_persistence(&self, p: &PersistenceItem) -> Result<()> {
        self.lock().execute(
            "INSERT INTO persistence(id, kind, status, last_seen, json) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, status = excluded.status,
             last_seen = excluded.last_seen, json = excluded.json",
            params![
                p.id,
                enum_str(&p.kind),
                enum_str(&p.status),
                p.last_seen,
                serde_json::to_string(p)?
            ],
        )?;
        Ok(())
    }

    pub fn get_persistence(&self, id: &str) -> Result<Option<PersistenceItem>> {
        let conn = self.lock();
        let json: Option<String> = conn
            .query_row("SELECT json FROM persistence WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match json {
            Some(j) => Some(serde_json::from_str(&j)?),
            None => None,
        })
    }

    pub fn list_persistence(&self, only_new: bool) -> Result<Vec<PersistenceItem>> {
        let conn = self.lock();
        let sql = if only_new {
            "SELECT json FROM persistence WHERE status = 'new' ORDER BY last_seen DESC"
        } else {
            "SELECT json FROM persistence ORDER BY last_seen DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            from_json::<PersistenceItem>(&r.get::<_, String>(0)?)
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn count_persistence(&self) -> Result<u64> {
        let n: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM persistence", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }

    // -----------------------------------------------------------------------------------------
    // allow / block lists, false positives
    // -----------------------------------------------------------------------------------------

    pub fn allowlist_add(&self, sha256: &str, reason: &str, now: i64) -> Result<()> {
        self.lock().execute(
            "INSERT INTO local_allowlist(sha256, reason, added_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(sha256) DO UPDATE SET reason = excluded.reason",
            params![sha256.to_ascii_lowercase(), reason, now],
        )?;
        Ok(())
    }

    pub fn allowlist_contains(&self, sha256: &str) -> Result<bool> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM local_allowlist WHERE sha256 = ?1",
            [sha256.to_ascii_lowercase()],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Every locally allowed hash (pushed into the engine).
    pub fn allowlist_all(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT sha256 FROM local_allowlist ORDER BY added_at LIMIT 1000000")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn allowlist_remove(&self, sha256: &str) -> Result<bool> {
        let n = self.lock().execute(
            "DELETE FROM local_allowlist WHERE sha256 = ?1",
            [sha256.to_ascii_lowercase()],
        )?;
        Ok(n > 0)
    }

    pub fn blocklist_add(&self, sha256: &str, name: &str, source: &str, now: i64) -> Result<()> {
        self.lock().execute(
            "INSERT INTO local_blocklist(sha256, name, source, added_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sha256) DO UPDATE SET name = excluded.name, source = excluded.source",
            params![sha256.to_ascii_lowercase(), name, source, now],
        )?;
        Ok(())
    }

    pub fn blocklist_get(&self, sha256: &str) -> Result<Option<HashListEntry>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT sha256, name, source, added_at FROM local_blocklist WHERE sha256 = ?1",
                [sha256.to_ascii_lowercase()],
                |r| {
                    Ok(HashListEntry {
                        sha256: r.get(0)?,
                        name: r.get(1)?,
                        source: r.get(2)?,
                        added_at: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn add_false_positive(
        &self,
        sha256: &str,
        path: Option<&str>,
        note: Option<&str>,
        now: i64,
    ) -> Result<()> {
        self.lock().execute(
            "INSERT INTO false_positives(ts, sha256, path, note) VALUES (?1, ?2, ?3, ?4)",
            params![now, sha256.to_ascii_lowercase(), path, note],
        )?;
        Ok(())
    }

    pub fn count_false_positives(&self, from: i64, to: i64) -> Result<u64> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM false_positives WHERE ts >= ?1 AND ts < ?2",
            params![from, to],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    // -----------------------------------------------------------------------------------------
    // daily stats
    // -----------------------------------------------------------------------------------------

    /// Add `n` to a counter of day `date` (`YYYY-MM-DD`, local time).
    pub fn bump_daily(&self, date: &str, field: StatField, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let col = field.column();
        self.lock().execute(
            &format!(
                "INSERT INTO daily_stats(date, {col}) VALUES (?1, ?2)
                 ON CONFLICT(date) DO UPDATE SET {col} = {col} + excluded.{col}"
            ),
            params![date, n as i64],
        )?;
        Ok(())
    }

    /// Raise a counter of day `date` to at least `value` (used for rolling counters such as DNS blocks).
    pub fn max_daily(&self, date: &str, field: StatField, value: u64) -> Result<()> {
        let col = field.column();
        self.lock().execute(
            &format!(
                "INSERT INTO daily_stats(date, {col}) VALUES (?1, ?2)
                 ON CONFLICT(date) DO UPDATE SET {col} = MAX({col}, excluded.{col})"
            ),
            params![date, value as i64],
        )?;
        Ok(())
    }

    /// Sum of counters for dates in `[from_date, to_date)` (ISO dates compare lexicographically).
    pub fn daily_totals(&self, from_date: &str, to_date: &str) -> Result<DailyTotals> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(SUM(files_scanned),0), COALESCE(SUM(threats),0), COALESCE(SUM(quarantined),0),
                    COALESCE(SUM(dns_blocked),0), COALESCE(SUM(persistence_new),0), COALESCE(SUM(devices_new),0),
                    COALESCE(SUM(false_positives),0), COALESCE(SUM(db_updates),0), COUNT(*)
             FROM daily_stats WHERE date >= ?1 AND date < ?2",
            params![from_date, to_date],
            |r| {
                let g = |i: usize| -> rusqlite::Result<u64> { Ok(r.get::<_, i64>(i)?.max(0) as u64) };
                Ok(DailyTotals {
                    files_scanned: g(0)?,
                    threats: g(1)?,
                    quarantined: g(2)?,
                    dns_blocked: g(3)?,
                    persistence_new: g(4)?,
                    devices_new: g(5)?,
                    false_positives: g(6)?,
                    db_updates: g(7)?,
                    days: g(8)?,
                })
            },
        )?)
    }

    // -----------------------------------------------------------------------------------------
    // update log
    // -----------------------------------------------------------------------------------------

    pub fn log_update(&self, r: &UpdateResult) -> Result<()> {
        self.lock().execute(
            "INSERT INTO update_log(ts, target, ok, new_db_version, json) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![r.finished_at, enum_str(&r.target), r.ok, r.new_db_version, serde_json::to_string(r)?],
        )?;
        Ok(())
    }

    /// Update results in `[from, to)`, oldest first.
    pub fn updates_between(&self, from: i64, to: i64) -> Result<Vec<UpdateResult>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT json FROM update_log WHERE ts >= ?1 AND ts < ?2 ORDER BY ts, id")?;
        let rows = stmt.query_map(params![from, to], |r| {
            from_json::<UpdateResult>(&r.get::<_, String>(0)?)
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // -----------------------------------------------------------------------------------------
    // osquery
    // -----------------------------------------------------------------------------------------

    /// Record a result-row hash; returns `true` when it was never seen before.
    pub fn osquery_mark_seen(&self, row_hash: &str, query: &str, now: i64) -> Result<bool> {
        let conn = self.lock();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO osquery_seen(row_hash, query, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
            params![row_hash, query, now],
        )?;
        if inserted == 0 {
            conn.execute(
                "UPDATE osquery_seen SET last_seen = ?2 WHERE row_hash = ?1",
                params![row_hash, now],
            )?;
        }
        Ok(inserted > 0)
    }

    // -----------------------------------------------------------------------------------------
    // maintenance
    // -----------------------------------------------------------------------------------------

    /// Drop old rows: file history > 90 days (and above [`FILE_HISTORY_CAP`]), jobs > 90 days, resolved alerts
    /// > 180 days, update log > 180 days, osquery rows unseen for 180 days, daily stats > 400 days.
    pub fn prune(&self, now: i64) -> Result<()> {
        let day = 86_400;
        let conn = self.lock();
        conn.execute(
            "DELETE FROM file_history WHERE last_seen < ?1",
            [now - 90 * day],
        )?;
        conn.execute(
            "DELETE FROM file_history WHERE path IN (SELECT path FROM file_history ORDER BY last_seen DESC LIMIT -1 OFFSET ?1)",
            [FILE_HISTORY_CAP],
        )?;
        conn.execute(
            "DELETE FROM scan_jobs WHERE started_at < ?1 AND state NOT IN ('queued', 'running')",
            [now - 90 * day],
        )?;
        conn.execute(
            "DELETE FROM alerts WHERE status = 'resolved' AND ts < ?1",
            [now - 180 * day],
        )?;
        conn.execute("DELETE FROM update_log WHERE ts < ?1", [now - 180 * day])?;
        // Unused for 60 days (another engine's keys never get used again), then the size cap.
        conn.execute("DELETE FROM verdict_cache WHERE at < ?1", [now - 60 * day])?;
        conn.execute(
            "DELETE FROM verdict_cache WHERE key IN (SELECT key FROM verdict_cache ORDER BY at DESC LIMIT -1 OFFSET ?1)",
            [VERDICT_CACHE_CAP],
        )?;
        conn.execute(
            "DELETE FROM osquery_seen WHERE last_seen < ?1",
            [now - 180 * day],
        )?;
        let cutoff = chrono::DateTime::from_timestamp(now - 400 * day, 0)
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        conn.execute("DELETE FROM daily_stats WHERE date < ?1", [&cutoff])?;
        // Activity report counters
        conn.execute("DELETE FROM daily_counters WHERE date < ?1", [&cutoff])?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Activity report
    // -----------------------------------------------------------------------------------------

    /// Add `n` to the named counter of day `date` (`YYYY-MM-DD`, local time).
    pub fn bump_counter(&self, date: &str, name: &str, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        self.lock().execute(
            "INSERT INTO daily_counters(date, name, value) VALUES (?1, ?2, ?3)
             ON CONFLICT(date, name) DO UPDATE SET value = value + excluded.value",
            params![date, name, n.min(i64::MAX as u64) as i64],
        )?;
        Ok(())
    }

    /// Named counters of dates in `[from_date, to_date)`: `(date, name, value)` ordered by date.
    pub fn counters_between(
        &self,
        from_date: &str,
        to_date: &str,
    ) -> Result<Vec<(String, String, u64)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT date, name, value FROM daily_counters WHERE date >= ?1 AND date < ?2 ORDER BY date, name",
        )?;
        let rows = stmt.query_map(params![from_date, to_date], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?.max(0) as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// `daily_stats` rows of dates in `[from_date, to_date)`, ordered by date.
    pub fn daily_rows(&self, from_date: &str, to_date: &str) -> Result<Vec<ReportDay>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT date, files_scanned, threats, quarantined, dns_blocked FROM daily_stats
             WHERE date >= ?1 AND date < ?2 ORDER BY date",
        )?;
        let rows = stmt.query_map(params![from_date, to_date], |r| {
            let g = |i: usize| -> rusqlite::Result<u64> { Ok(r.get::<_, i64>(i)?.max(0) as u64) };
            Ok(ReportDay {
                date: r.get(0)?,
                files_scanned: g(1)?,
                threats: g(2)?,
                quarantined: g(3)?,
                dns_blocked: g(4)?,
                vpn_connected_secs: 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Scan jobs started in `[from, to)` per origin, most frequent first.
    pub fn jobs_by_origin(&self, from: i64, to: i64) -> Result<Vec<NamedCount>> {
        self.grouped_counts(
            "SELECT origin, COUNT(*) AS c FROM scan_jobs WHERE started_at >= ?1 AND started_at < ?2
             GROUP BY origin ORDER BY c DESC, origin ASC",
            from,
            to,
        )
    }

    /// Alerts raised in `[from, to)` per kind, most frequent first.
    pub fn alerts_by_kind(&self, from: i64, to: i64) -> Result<Vec<NamedCount>> {
        self.grouped_counts(
            "SELECT kind, COUNT(*) AS c FROM alerts WHERE ts >= ?1 AND ts < ?2
             GROUP BY kind ORDER BY c DESC, kind ASC",
            from,
            to,
        )
    }

    fn grouped_counts(&self, sql: &str, from: i64, to: i64) -> Result<Vec<NamedCount>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![from, to], |r| {
            Ok(NamedCount {
                name: r.get(0)?,
                count: r.get::<_, i64>(1)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Flush the WAL into the main database file (shutdown).
    pub fn checkpoint(&self) -> Result<()> {
        self.flush_pending_alerts();
        let conn = self.lock();
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        Ok(())
    }

    // ----- Intelligence -----

    /// The `detection` key stored with an alert (intelligence alerts keep their subject there).
    pub fn alert_detection(&self, id: i64) -> Result<Option<String>> {
        if let Some((_, d)) = self.lock_pending().items.iter().find(|(a, _)| a.id == id) {
            return Ok(d.clone());
        }
        let conn = self.lock();
        let v: Option<Option<String>> = conn
            .query_row("SELECT detection FROM alerts WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v.flatten())
    }
}

/// Key used to look up alerts linked to an object.
#[derive(Debug, Clone, Copy)]
pub enum AlertKey<'a> {
    Device(&'a str),
    Persistence(&'a str),
    /// Matches the `detection` column (also used as a dedupe key for system alerts).
    Title(&'a str),
    None,
}

impl AlertKey<'_> {
    /// Same match as the SQL on the key column (`None` matches nothing).
    fn matches(&self, a: &Alert, detection: Option<&str>) -> bool {
        match *self {
            AlertKey::Device(d) => a.device_id.as_deref() == Some(d),
            AlertKey::Persistence(p) => a.persistence_id.as_deref() == Some(p),
            AlertKey::Title(t) => detection == Some(t),
            AlertKey::None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_database_is_moved_aside() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("state.db");
        let junk = vec![b'x'; 8192];
        std::fs::write(&db, &junk).unwrap();
        let store = Store::open(&db).unwrap();
        store.kv_set("k", "v").unwrap();
        assert_eq!(store.kv_get("k").unwrap().as_deref(), Some("v"));
        let aside: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("state.db.corrupt-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(std::fs::read(aside[0].path()).unwrap(), junk);
        drop(store);
        // A healthy database is reopened as is.
        let store = Store::open(&db).unwrap();
        assert_eq!(store.kv_get("k").unwrap().as_deref(), Some("v"));
    }

    #[test]
    fn healthy_database_checks_ok() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("state.db");
        let (s, h) = Store::open_checked(&db).unwrap();
        assert_eq!(h, StoreHealth::Ok);
        s.insert_alert(&alert("/x", "aa", 1), None).unwrap();
        assert_eq!(s.daily_check().unwrap(), StoreHealth::Ok);
        assert_eq!(s.check_and_repair(true).unwrap(), StoreHealth::Ok);
    }

    /// An index that no longer matches its table (the alert list walks `alerts_status_ts`): found by the
    /// full check, fixed by REINDEX without losing a row.
    #[test]
    fn damaged_index_is_rebuilt() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("state.db");
        let s = Store::open(&db).unwrap();
        for i in 0..50 {
            s.insert_alert(&alert(&format!("/f{i}"), "aa", i), None)
                .unwrap();
        }
        {
            // Swap the index definition behind SQLite's back: its entries now disagree with the table.
            let c = s.lock();
            c.execute_batch(
                "PRAGMA writable_schema=ON;
                 UPDATE sqlite_master SET sql = 'CREATE INDEX alerts_status_ts ON alerts(ts, status)'
                   WHERE name = 'alerts_status_ts';
                 PRAGMA writable_schema=OFF;",
            )
            .unwrap();
        }
        drop(s);
        let s = Store::open(&db).unwrap();
        assert!(!s.integrity_problems(true).unwrap().is_empty());
        let h = s.daily_check().unwrap();
        assert!(matches!(h, StoreHealth::Reindexed { .. }), "{h:?}");
        assert!(s.integrity_problems(true).unwrap().is_empty());
        assert_eq!(s.count_open_alerts().unwrap(), 50);
        assert_eq!(s.list_alerts(100, false).unwrap().len(), 50);
    }

    /// Damaged table pages: moved aside at open, readable rows copied into a fresh database.
    #[test]
    fn damaged_table_is_salvaged_at_open() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("state.db");
        {
            let s = Store::open(&db).unwrap();
            s.kv_set("keep", "me").unwrap();
            let c = s.lock();
            let tx = c.unchecked_transaction().unwrap();
            for i in 0..20_000 {
                tx.execute(
                    "INSERT INTO kv(key, value) VALUES (?1, ?2)",
                    params![format!("filler/{i:08}"), format!("{i:0100}")],
                )
                .unwrap();
            }
            tx.commit().unwrap();
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }
        // Scribble over a page in the middle of the file (the filler rows fill most of it).
        let mut bytes = std::fs::read(&db).unwrap();
        let page = 4096;
        let mid = (bytes.len() / page / 2) * page;
        for b in &mut bytes[mid..mid + page] {
            *b = 0xA5;
        }
        std::fs::write(&db, &bytes).unwrap();

        let (s, h) = Store::open_checked(&db).unwrap();
        let StoreHealth::Rebuilt {
            aside, salvaged, ..
        } = h
        else {
            panic!("expected a rebuild, got {h:?}");
        };
        assert!(aside.exists());
        assert!(salvaged > 10_000, "salvaged {salvaged}");
        assert_eq!(s.kv_get("keep").unwrap().as_deref(), Some("me"));
        assert!(s.integrity_problems(true).unwrap().is_empty());
        assert_eq!(s.kv_get(KV_REBUILD_PENDING).unwrap(), None);
    }

    fn alert(path: &str, sha: &str, ts: i64) -> Alert {
        Alert {
            id: 0,
            ts,
            kind: AlertKind::Malware,
            severity: Severity::High,
            title: "t".into(),
            message: "m".into(),
            path: Some(path.into()),
            sha256: Some(sha.into()),
            device_id: None,
            persistence_id: None,
            quarantine_id: None,
            process_pid: None,
            process_path: None,
            process_started_at: None,
            network_id: None,
            open_section: None,
            status: AlertStatus::Open,
            actions: vec![AlertAction::Acknowledge],
        }
    }

    fn job(id: &str, state: JobState, started: i64) -> ScanJobSummary {
        ScanJobSummary {
            job_id: id.into(),
            origin: ScanOrigin::Manual,
            paths: vec!["/tmp".into()],
            state,
            started_at: started,
            finished_at: None,
            files_scanned: 0,
            bytes_scanned: 0,
            threats: 0,
            errors: 0,
            current_path: None,
        }
    }

    #[test]
    fn migrations_are_idempotent_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s.sqlite");
        let s = Store::open(&p).unwrap();
        assert_eq!(s.schema_version().unwrap(), MIGRATIONS.last().unwrap().0);
        s.kv_set("a", "1").unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.schema_version().unwrap(), MIGRATIONS.last().unwrap().0);
        assert_eq!(s.kv_get("a").unwrap().as_deref(), Some("1"));
        assert_eq!(s.kv_get_i64("a").unwrap(), Some(1));
        s.kv_delete("a").unwrap();
        assert_eq!(s.kv_get("a").unwrap(), None);
    }

    #[test]
    fn verdict_cache_roundtrip_and_prune() {
        let s = Store::open_in_memory().unwrap();
        let day = 86_400;
        let now = pb_core::now_ts();
        assert_eq!(s.verdict_get("k1").unwrap(), None);
        s.verdict_put("k1", "{\"a\":1}", now - 100 * day).unwrap();
        s.verdict_put("k2", "{\"b\":2}", now - 10 * day).unwrap();
        s.verdict_put("k2", "{\"b\":3}", now - 10 * day).unwrap();
        assert_eq!(s.verdict_get("k2").unwrap().as_deref(), Some("{\"b\":3}"));
        assert_eq!(s.verdict_count().unwrap(), 2);
        // k1 unused for 100 days: pruned; k2 was just read (age refreshed): kept.
        s.prune(now).unwrap();
        assert_eq!(s.verdict_get("k1").unwrap(), None);
        assert!(s.verdict_get("k2").unwrap().is_some());
    }

    #[test]
    fn alerts_between_filters_by_time_and_status() {
        let s = Store::open_in_memory().unwrap();
        let ids: Vec<i64> = [100, 200, 300, 400]
            .iter()
            .map(|ts| {
                s.insert_alert(&alert(&format!("/f{ts}"), "aa", *ts), None)
                    .unwrap()
                    .id
            })
            .collect();
        let mut resolved = s.get_alert(ids[2]).unwrap().unwrap();
        resolved.status = AlertStatus::Resolved;
        s.update_alert(&resolved).unwrap();
        // [200, 400): newest first, end excluded.
        let (l, total) = s.alerts_between(200, 400, true, 10).unwrap();
        assert_eq!(l.iter().map(|a| a.ts).collect::<Vec<_>>(), vec![300, 200]);
        assert_eq!(total, 2);
        let (l, total) = s.alerts_between(200, 400, false, 10).unwrap();
        assert_eq!(l.iter().map(|a| a.ts).collect::<Vec<_>>(), vec![200]);
        assert_eq!(total, 1);
        // Limit: the newest, total still counts everything.
        let (l, total) = s.alerts_between(i64::MIN, i64::MAX, true, 2).unwrap();
        assert_eq!(l.iter().map(|a| a.ts).collect::<Vec<_>>(), vec![400, 300]);
        assert_eq!(total, 4);
    }

    #[test]
    fn alerts_keyset_pages_cover_everything_once() {
        let s = Store::open_in_memory().unwrap();
        // Same timestamp twice: the id breaks the tie, nothing is skipped or repeated.
        let mut ids = Vec::new();
        for (i, ts) in [100, 200, 200, 300, 400].into_iter().enumerate() {
            ids.push(
                s.insert_alert(&alert(&format!("/p{i}"), &format!("h{i}"), ts), None)
                    .unwrap()
                    .id,
            );
        }
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = s.list_alerts_page(2, true, cursor).unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|a| a.id);
            seen.extend(page.into_iter().map(|a| (a.ts, a.id)));
        }
        assert_eq!(seen.len(), 5);
        let mut sorted = seen.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(seen, sorted, "newest first, ties by id");
        // Unknown cursor (cleaned up meanwhile): empty page, not an error.
        assert!(s
            .list_alerts_page(10, true, Some(999_999))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn alerts_roundtrip_dedupe_and_counts() {
        let s = Store::open_in_memory().unwrap();
        let a = s
            .insert_alert(&alert("/x", "aa", 100), Some("Fam.A"))
            .unwrap();
        assert!(a.id > 0);
        let b = s
            .insert_alert(&alert("/y", "bb", 200), Some("Fam.A"))
            .unwrap();
        assert_eq!(s.get_alert(a.id).unwrap().unwrap(), a);
        assert_eq!(s.count_open_alerts().unwrap(), 2);
        let list = s.list_alerts(10, false).unwrap();
        assert_eq!(
            list.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![b.id, a.id]
        );
        assert!(s.find_recent_alert("aa", "/x", 50).unwrap().is_some());
        assert!(s.find_recent_alert("aa", "/x", 150).unwrap().is_none());
        assert!(s.find_recent_alert("aa", "/y", 0).unwrap().is_none());

        let mut r = b.clone();
        r.status = AlertStatus::Resolved;
        r.quarantine_id = Some("q1".into());
        s.update_alert(&r).unwrap();
        assert_eq!(s.list_alerts(10, false).unwrap().len(), 1);
        assert_eq!(s.list_alerts(10, true).unwrap().len(), 2);
        assert_eq!(s.alerts_by_quarantine("q1").unwrap(), vec![r]);
        assert_eq!(s.count_open_alerts().unwrap(), 1);
        // Acknowledged: out of the open list (no comeback on reconnection), still in the full history.
        let mut k = a.clone();
        k.status = AlertStatus::Acknowledged;
        s.update_alert(&k).unwrap();
        assert!(s.list_alerts(10, false).unwrap().is_empty());
        assert_eq!(s.list_alerts(10, true).unwrap().len(), 2);
        assert_eq!(s.count_open_alerts().unwrap(), 0);
        k.status = AlertStatus::Open;
        s.update_alert(&k).unwrap();
        assert_eq!(s.count_alerts(AlertKind::Malware, 0, 1000).unwrap(), 2);
        let top = s.top_detections(0, 1000, 5).unwrap();
        assert_eq!(
            top,
            vec![NamedCount {
                name: "Fam.A".into(),
                count: 2
            }]
        );
    }

    fn refuse_alerts(s: &Store) {
        s.lock()
            .execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .unwrap();
    }

    #[test]
    fn refused_alerts_stay_readable_then_are_stored_under_the_same_id() {
        let s = Store::open_in_memory().unwrap();
        let stored = s.insert_alert(&alert("/a", "aa", 100), None).unwrap();
        refuse_alerts(&s);
        let mut kept = alert("/b", "bb", 200);
        kept.quarantine_id = Some("q9".into());
        kept.device_id = Some("hid:9".into());
        let kept = s.insert_or_keep_alert(kept, Some("Fam.B".into()));
        assert!(kept.id < 0);
        // Another handle on the same store sees it, through every way of reading alerts.
        let s = s.clone();
        assert_eq!(s.get_alert(kept.id).unwrap().as_ref(), Some(&kept));
        assert_eq!(
            s.list_alerts(10, false).unwrap(),
            vec![kept.clone(), stored.clone()]
        );
        assert_eq!(
            s.alerts_between(150, 300, false, 10).unwrap(),
            (vec![kept.clone()], 1)
        );
        assert_eq!(
            s.find_recent_alert("bb", "/b", 0).unwrap().as_ref(),
            Some(&kept)
        );
        assert!(s.find_recent_alert("bb", "/b", 201).unwrap().is_none());
        for key in [
            AlertKey::Device("hid:9"),
            AlertKey::Title("Fam.B"),
            AlertKey::None,
        ] {
            let found = s.find_recent_alert_by(AlertKind::Malware, key, 0).unwrap();
            assert_eq!(found.as_ref(), Some(&kept), "{key:?}");
        }
        assert_eq!(
            s.open_alerts_by(AlertKey::Title("Fam.B")).unwrap(),
            vec![kept.clone()]
        );
        assert!(s.open_alerts_by(AlertKey::None).unwrap().is_empty());
        assert_eq!(
            s.open_alerts_with_key_prefix("Fam").unwrap(),
            vec![(kept.clone(), "Fam.B".to_string())]
        );
        assert_eq!(s.alerts_by_quarantine("q9").unwrap(), vec![kept.clone()]);
        assert_eq!(
            s.alert_detection(kept.id).unwrap().as_deref(),
            Some("Fam.B")
        );
        assert_eq!(s.count_open_alerts().unwrap(), 2);
        // The user can answer it meanwhile.
        let mut done = kept.clone();
        done.status = AlertStatus::Resolved;
        s.update_alert(&done).unwrap();
        assert_eq!(s.count_open_alerts().unwrap(), 1);
        assert_eq!(s.flush_pending_alerts(), 1, "still refused");
        s.lock().execute_batch("DROP TRIGGER refuse;").unwrap();
        assert_eq!(s.flush_pending_alerts(), 0);
        assert_eq!(s.get_alert(done.id).unwrap(), Some(done.clone()));
        assert_eq!(s.list_alerts(10, true).unwrap(), vec![done, stored]);
        // Ids given by the database stay positive.
        let next = s.insert_alert(&alert("/c", "cc", 300), None).unwrap();
        assert!(next.id > 0);
    }

    #[test]
    fn pages_mix_stored_and_unsaved_alerts() {
        let s = Store::open_in_memory().unwrap();
        for i in 0..5 {
            s.insert_alert(&alert(&format!("/s{i}"), "aa", 100 + i / 2), None)
                .unwrap();
        }
        refuse_alerts(&s);
        for i in 0..5 {
            s.insert_or_keep_alert(alert(&format!("/k{i}"), "bb", 100 + i / 2), None);
        }
        let all = s.list_alerts(100, false).unwrap();
        assert_eq!(all.len(), 10);
        let (mut paged, mut cursor) = (Vec::new(), None);
        loop {
            let page = s.list_alerts_page(3, false, cursor).unwrap();
            let Some(last) = page.last() else { break };
            cursor = Some(last.id);
            paged.extend(page);
        }
        assert_eq!(paged, all);
    }

    #[test]
    fn unsaved_alerts_are_bounded_and_the_severe_ones_stay() {
        let s = Store::open_in_memory().unwrap();
        refuse_alerts(&s);
        let mut first = alert("/critical", "aa", 1);
        first.severity = Severity::Critical;
        let first = s.insert_or_keep_alert(first, None);
        for i in 0..PENDING_ALERTS_CAP + 10 {
            let mut a = alert(&format!("/low{i}"), "bb", 2);
            a.severity = Severity::Low;
            s.insert_or_keep_alert(a, None);
        }
        assert_eq!(s.count_open_alerts().unwrap() as usize, PENDING_ALERTS_CAP);
        assert_eq!(s.get_alert(first.id).unwrap(), Some(first));
        assert_eq!(s.take_dropped_alerts(), 11);
        assert_eq!(s.take_dropped_alerts(), 0);
    }

    #[test]
    fn unreadable_table_does_not_hide_unsaved_alerts() {
        let s = Store::open_in_memory().unwrap();
        s.lock()
            .execute_batch("ALTER TABLE alerts RENAME TO gone;")
            .unwrap();
        assert!(
            s.list_alerts(10, false).is_err(),
            "nothing to show: an error"
        );
        assert!(s.count_open_alerts().is_err());
        let mut a = alert("/x", "aa", 100);
        a.severity = Severity::High;
        let a = s.insert_or_keep_alert(a, Some("Fam".into()));
        assert_eq!(s.list_alerts(10, false).unwrap(), vec![a.clone()]);
        assert_eq!(s.count_open_alerts().unwrap(), 1);
        assert_eq!(s.count_open_threats().unwrap(), 1);
        assert_eq!(
            s.open_alerts_by(AlertKey::Title("Fam")).unwrap(),
            vec![a.clone()]
        );
        let by = s.find_recent_alert_by(AlertKind::Malware, AlertKey::Title("Fam"), 0);
        assert_eq!(by.unwrap(), Some(a.clone()));
        assert_eq!(s.find_recent_alert("aa", "/x", 0).unwrap(), Some(a));
    }

    #[test]
    fn half_written_alert_leaves_no_row() {
        let s = Store::open_in_memory().unwrap();
        s.lock()
            .execute_batch("CREATE TRIGGER refuse BEFORE UPDATE ON alerts BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .unwrap();
        assert!(s.insert_alert(&alert("/x", "aa", 1), None).is_err());
        assert!(s.list_alerts(10, true).unwrap().is_empty());
    }

    #[test]
    fn alert_lookup_by_key() {
        let s = Store::open_in_memory().unwrap();
        let mut a = alert("/x", "aa", 100);
        a.kind = AlertKind::Device;
        a.device_id = Some("hid:1".into());
        s.insert_alert(&a, None).unwrap();
        assert!(s
            .find_recent_alert_by(AlertKind::Device, AlertKey::Device("hid:1"), 0)
            .unwrap()
            .is_some());
        assert!(s
            .find_recent_alert_by(AlertKind::Device, AlertKey::Device("hid:2"), 0)
            .unwrap()
            .is_none());
        assert!(s
            .find_recent_alert_by(AlertKind::Device, AlertKey::None, 0)
            .unwrap()
            .is_some());
        assert_eq!(
            s.open_alerts_by(AlertKey::Device("hid:1")).unwrap().len(),
            1
        );
    }

    #[test]
    fn jobs_findings_and_interrupted() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_job(&job("j1", JobState::Running, 10)).unwrap();
        let mut j2 = job("j2", JobState::Finished, 20);
        j2.finished_at = Some(25);
        s.upsert_job(&j2).unwrap();
        s.add_finding(
            "j1",
            &ScanReport {
                path: "/a".into(),
                verdict: Verdict::Malicious,
                ..Default::default()
            },
        )
        .unwrap();
        let d = s.get_job("j1").unwrap().unwrap();
        assert_eq!(d.findings.len(), 1);
        assert_eq!(s.list_jobs(10).unwrap()[0].job_id, "j2");
        assert_eq!(s.fail_interrupted_jobs(30).unwrap(), 1);
        let j1 = s.get_job_summary("j1").unwrap().unwrap();
        assert_eq!(j1.state, JobState::Failed);
        assert_eq!(j1.finished_at, Some(30));
        assert_eq!(s.last_scan_finished().unwrap(), Some(25));
        assert!(s.get_job("nope").unwrap().is_none());
    }

    #[test]
    fn file_history_and_prune() {
        let s = Store::open_in_memory().unwrap();
        let now = 1_000_000_000;
        s.record_file("/a", "h1", 10, 5, Verdict::Clean, now - 100 * 86_400)
            .unwrap();
        s.record_file("/b", "h2", 10, 5, Verdict::Clean, now - 10)
            .unwrap();
        s.record_file("/b", "h2", 11, 6, Verdict::Suspicious, now)
            .unwrap();
        let recent = s.files_seen_since(now - 86_400, 100).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].first_seen, now - 10);
        assert_eq!(recent[0].verdict, Verdict::Suspicious);
        s.prune(now).unwrap();
        assert_eq!(s.files_seen_since(0, 100).unwrap().len(), 1);
    }

    #[test]
    fn devices_and_persistence() {
        let s = Store::open_in_memory().unwrap();
        let d = DeviceInfo {
            id: "vol:1".into(),
            kind: DeviceKind::Volume,
            name: "KEY".into(),
            vendor: None,
            vendor_id: None,
            product_id: None,
            serial: None,
            transport: None,
            details: Default::default(),
            first_seen: 1,
            last_seen: 2,
            connected: true,
            trust: DeviceTrust::Unknown,
            baseline: false,
        };
        s.upsert_device(&d).unwrap();
        let mut d2 = d.clone();
        d2.trust = DeviceTrust::Trusted;
        s.upsert_device(&d2).unwrap();
        assert_eq!(
            s.get_device("vol:1").unwrap().unwrap().trust,
            DeviceTrust::Trusted
        );
        assert_eq!(s.list_devices(Some(DeviceKind::Volume)).unwrap().len(), 1);
        assert_eq!(s.list_devices(Some(DeviceKind::Hid)).unwrap().len(), 0);
        assert_eq!(s.list_devices(None).unwrap().len(), 1);

        let p = PersistenceItem {
            id: "abcd".into(),
            kind: PersistenceKind::LaunchAgent,
            label: Some("com.x".into()),
            path: "/Library/LaunchAgents/com.x.plist".into(),
            program: None,
            arguments: vec![],
            user: None,
            signing: None,
            program_sha256: None,
            first_seen: 1,
            last_seen: 1,
            status: PersistenceStatus::New,
            verdict: None,
        };
        s.upsert_persistence(&p).unwrap();
        assert_eq!(s.list_persistence(true).unwrap().len(), 1);
        let mut p2 = p.clone();
        p2.status = PersistenceStatus::Approved;
        s.upsert_persistence(&p2).unwrap();
        assert!(s.list_persistence(true).unwrap().is_empty());
        assert_eq!(
            s.get_persistence("abcd").unwrap().unwrap().status,
            PersistenceStatus::Approved
        );
        assert_eq!(s.count_persistence().unwrap(), 1);
    }

    #[test]
    fn hash_lists_and_fps() {
        let s = Store::open_in_memory().unwrap();
        s.allowlist_add("ABCD", "fp", 1).unwrap();
        assert!(s.allowlist_contains("abcd").unwrap());
        assert_eq!(s.allowlist_all().unwrap(), vec!["abcd".to_string()]);
        assert!(s.allowlist_remove("abcd").unwrap());
        assert!(!s.allowlist_contains("abcd").unwrap());
        s.blocklist_add("ef01", "VT:12", "virustotal", 2).unwrap();
        assert_eq!(s.blocklist_get("EF01").unwrap().unwrap().name, "VT:12");
        s.add_false_positive("ab", Some("/p"), None, 10).unwrap();
        assert_eq!(s.count_false_positives(0, 11).unwrap(), 1);
        assert_eq!(s.count_false_positives(11, 20).unwrap(), 0);
    }

    #[test]
    fn daily_stats_accumulate() {
        let s = Store::open_in_memory().unwrap();
        s.bump_daily("2026-10-19", StatField::FilesScanned, 10)
            .unwrap();
        s.bump_daily("2026-10-19", StatField::FilesScanned, 5)
            .unwrap();
        s.bump_daily("2026-10-20", StatField::Threats, 1).unwrap();
        s.max_daily("2026-10-20", StatField::DnsBlocked, 7).unwrap();
        s.max_daily("2026-10-20", StatField::DnsBlocked, 3).unwrap();
        s.bump_daily("2026-10-27", StatField::Threats, 9).unwrap();
        let t = s.daily_totals("2026-10-19", "2026-10-26").unwrap();
        assert_eq!(t.files_scanned, 15);
        assert_eq!(t.threats, 1);
        assert_eq!(t.dns_blocked, 7);
        assert_eq!(t.days, 2);
    }

    #[test]
    fn update_log_and_osquery() {
        let s = Store::open_in_memory().unwrap();
        let r = UpdateResult {
            target: UpdateTarget::Db,
            ok: true,
            started_at: 1,
            finished_at: 2,
            messages: vec!["ok".into()],
            new_db_version: Some("2026.10.25.1".into()),
        };
        s.log_update(&r).unwrap();
        assert_eq!(s.updates_between(0, 10).unwrap(), vec![r]);
        assert!(s.osquery_mark_seen("h", "q", 1).unwrap());
        assert!(!s.osquery_mark_seen("h", "q", 2).unwrap());
    }

    #[tokio::test]
    async fn run_on_blocking_thread() {
        let s = Store::open_in_memory().unwrap();
        s.run(|s| s.kv_set("k", "v")).await.unwrap();
        let v = s.run(|s| s.kv_get("k")).await.unwrap();
        assert_eq!(v.as_deref(), Some("v"));
    }

    #[test]
    fn enum_helpers() {
        assert_eq!(enum_str(&AlertKind::Malware), "malware");
        assert_eq!(
            parse_enum::<Verdict>("suspicious"),
            Some(Verdict::Suspicious)
        );
        assert_eq!(parse_enum::<Verdict>("nope"), None);
    }
}
