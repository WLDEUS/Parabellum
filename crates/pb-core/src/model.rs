//! Shared data model. Serialized as JSON over IPC and stored (as JSON columns) in SQLite.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------------------------
// Verdicts & detections
// ---------------------------------------------------------------------------------------------

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Clean,
    Suspicious,
    Malicious,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionEngine {
    /// SHA-256 match in the Parabellum hash database (MalwareBazaar etc.).
    HashDb,
    /// ClamAV (`clamscan`) signature.
    #[serde(rename = "clamav")]
    ClamAv,
    /// YARA-X rule.
    Yara,
    /// Mach-O static classifier.
    Ml,
    /// Built-in heuristic (e.g. unsigned binary in a LaunchAgent, script dropper patterns).
    Heuristic,
    /// VirusTotal hash lookup (opt-in).
    VirusTotal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub engine: DetectionEngine,
    /// Signature / rule / family name, e.g. `MacOS.Stealer.AMOS`.
    pub name: String,
    pub severity: Severity,
    /// 0.0 – 1.0
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    #[serde(rename = "macho")]
    MachO,
    /// Universal (fat) Mach-O.
    #[serde(rename = "fat_macho")]
    FatMachO,
    Dmg,
    Pkg,
    Zip,
    /// Shell / Python / AppleScript / JXA / Perl / Ruby… (shebang or extension).
    Script,
    /// Mach-O dylib / bundle are reported as MachO; this is for `.app` directories.
    AppBundle,
    Document,
    Archive,
    #[default]
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SigningInfo {
    pub signed: bool,
    /// Signature verifies (not tampered).
    pub valid: bool,
    pub adhoc: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// Leaf authority, e.g. `Developer ID Application: Foo (TEAMID)` or `Software Signing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// Gatekeeper / notarization assessment (`spctl`), when it was computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notarized: Option<bool>,
    /// Signed by Apple itself (platform binary / `Software Signing`).
    pub apple: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ScanReport {
    /// File path. For archive / DMG / PKG members: `<container path>!/<inner path>`.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub size: u64,
    pub kind: FileKind,
    pub verdict: Verdict,
    /// Combined score 0.0 – 1.0 (see pb-engine scoring).
    pub score: f32,
    #[serde(default)]
    pub detections: Vec<Detection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningInfo>,
    /// Scan error (unreadable file, timeout, limit hit…). A report with an error is never `malicious`
    /// unless a detection was made before the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
    /// Result came from the scan cache.
    #[serde(default)]
    pub cached: bool,
}

// ---------------------------------------------------------------------------------------------
// Scan jobs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanOrigin {
    Manual,
    Downloads,
    Volume,
    Realtime,
    Scheduled,
    RetroHunt,
    /// Mercenary-spyware trace check (Zero Breach Toolkit, run as the console user).
    Spyware,
    /// Whole-Mac scan asked by you (`full_scan`). The automatic one is [`ScanOrigin::Scheduled`].
    FullScan,
    /// iPhone backup checked with MVT (`iphone_check`, run as the console user).
    Iphone,
}

/// An iPhone backup on this Mac (`iphone_backups`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IphoneBackup {
    /// Folder name under `MobileSync/Backup` (the device UDID, `-<date>` for an archived copy).
    pub id: String,
    /// "iPhone de Q" (Info.plist `Device Name`), empty when unknown.
    pub device_name: String,
    /// "iPhone16,1"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    /// "26.1"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ios_version: Option<String>,
    /// Unix time of the backup (Info.plist `Last Backup Date`, else the folder's).
    pub last_backup: i64,
    /// Protected by a backup password (Manifest.plist `IsEncrypted`): needed to check it.
    pub encrypted: bool,
    /// Bytes on disk (approximate), what the decrypted copy needs in free space.
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Finished,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanJobSummary {
    pub job_id: String,
    pub origin: ScanOrigin,
    pub paths: Vec<String>,
    pub state: JobState,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    /// Files with verdict != clean.
    pub threats: u64,
    pub errors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanJobDetail {
    pub summary: ScanJobSummary,
    /// Non-clean reports and reports with errors only.
    pub findings: Vec<ScanReport>,
}

// ---------------------------------------------------------------------------------------------
// Quarantine
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// UUID v4.
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub detections: Vec<Detection>,
    pub quarantined_at: i64,
    pub owner_uid: u32,
    pub owner_gid: u32,
    /// Original permission bits (st_mode & 0o7777).
    pub mode: u32,
    /// Why it was quarantined: "auto", "user", "persistence"…
    pub reason: String,
}

// ---------------------------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Malware,
    Suspicious,
    Persistence,
    Device,
    Network,
    Update,
    System,
    /// Behaviour detection: info-stealer, ransomware (decoy files, mass encryption).
    Behavior,
    /// Privacy: data breaches, GDPR request follow-up.
    Privacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    #[default]
    Open,
    Acknowledged,
    Resolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    Acknowledge,
    Quarantine,
    /// Allow this file hash from now on (local allowlist) and restore it if quarantined.
    Allow,
    Restore,
    TrustDevice,
    BlockDevice,
    ApprovePersistence,
    /// Unload the launch item and quarantine its plist + program.
    RemovePersistence,
    ReportFalsePositive,
    Dismiss,
    /// Kill the process named in the alert (`process_pid` + `process_path`, re-checked before signalling).
    KillProcess,
    /// Resume a process Parabellum suspended (SIGCONT).
    ResumeProcess,
    /// Mark the network named in the alert (`network_id`) as trusted.
    TrustNetwork,
    // ----- Intelligence -----
    /// "Autoriser ce domaine": never flag / block the domain of this domain-model alert again.
    AllowDomain,
    /// "C'est normal": add the behaviour of this anomaly alert to the baseline.
    MarkNormal,
    // ----- Local network -----
    /// "Je connais cet appareil": mark the LAN device of the alert (`device_id` = `lan:<mac>`, on
    /// `network_id`) as known.
    TrustLanDevice,
    // ----- Travel mode -----
    /// Enable travel mode (VPN always on, kill switch, DNS blocking, stealth firewall).
    EnableTravelMode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// SQLite row id (0 before insertion).
    pub id: i64,
    pub ts: i64,
    pub kind: AlertKind,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
    pub status: AlertStatus,
    /// Actions the UI should offer for this alert.
    pub actions: Vec<AlertAction>,
    /// Process involved (behaviour alerts): pid at detection time and executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    /// Start time of that process (opaque, from the kernel): with the pid it identifies the process, so a
    /// later kill / resume never hits another process that reused the pid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_started_at: Option<i64>,
    /// Network involved (network / VPN alerts), `gw:<router MAC>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    // ----- Monthly report: navigation hint -----
    /// App section the alert leads to (sidebar id, optionally `?key=value&…`, e.g.
    /// `report?period=month&month=2026-10`). Informational nudges set it instead of an action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_section: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// Mounted filesystem (USB key, external disk, SD card, network share, DMG).
    Volume,
    /// USB / SPI keyboard, mouse, or any HID interface.
    Hid,
    /// Other USB device (hub, storage controller, serial, ethernet adapter…).
    Usb,
    Bluetooth,
    NetworkInterface,
    Thunderbolt,
    WifiNetwork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTrust {
    #[default]
    Unknown,
    Trusted,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Stable identifier, e.g. `hid:05ac:0281:<serial-or-location>`, `vol:<volume uuid>`,
    /// `bt:<address>`, `net:<bsd name>:<mac>`, `wifi:<ssid>`.
    pub id: String,
    pub kind: DeviceKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// "USB", "SPI", "Bluetooth", "Thunderbolt", "Virtual", "Network"…
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Free-form extra properties (mount point, filesystem, BSD name, MAC, RSSI…).
    #[serde(default)]
    pub details: BTreeMap<String, String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub connected: bool,
    pub trust: DeviceTrust,
    /// Present when Parabellum first ran (never alerted on).
    pub baseline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceChange {
    /// Never seen before.
    New,
    Connected,
    Disconnected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvent {
    pub device: DeviceInfo,
    pub change: DeviceChange,
    /// Already present in the first snapshot of its source when monitoring started: not a connection that has
    /// just happened. Internal to the daemon (never sent to clients). Set for every polled source, volumes
    /// included; not for devices announced by IOKit notifications (USB, HID, Thunderbolt).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub initial: bool,
}

// ---------------------------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceKind {
    LaunchAgent,
    LaunchDaemon,
    LoginItem,
    /// Background Task Management item (`sfltool dumpbtm`, eslogger `btm_launch_item_add`).
    BackgroundItem,
    Cron,
    Periodic,
    ShellProfile,
    ConfigurationProfile,
    BrowserExtension,
    SystemExtension,
    KernelExtension,
    AuthorizationPlugin,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceStatus {
    /// Existed at first run.
    Baseline,
    #[default]
    New,
    Approved,
    Removed,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistenceItem {
    /// Stable id: hex SHA-256 of `kind|path|label` truncated to 16 hex chars.
    pub id: String,
    pub kind: PersistenceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Plist / config / profile path that creates the persistence.
    pub path: String,
    /// Program that will be executed, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
    /// User owning it (for per-user items).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_sha256: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub status: PersistenceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceChangeKind {
    Added,
    Modified,
    Removed,
}

// ---------------------------------------------------------------------------------------------
// Components (third-party tools managed by the updater) & DB
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentState {
    NotInstalled,
    Installed,
    UpdateAvailable,
    Updating,
    Error,
    Disabled,
    /// Installed but needs a user action (approve system extension, enable browser extension…).
    NeedsUserAction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentStatus {
    /// Machine name: `clamav`, `osquery`, `dnscrypt-proxy`, `lulu`, `blockblock`, `oversight`,
    /// `parabellum`, `threat-db`, `ml-model`, `ublock-chrome`, `ublock-safari`, `zero-breach-toolkit`.
    pub name: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    pub state: ComponentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<i64>,
    pub auto_update: bool,
    /// Required for full protection (shown prominently when missing).
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Where the user can act (store page, System Settings deep link, release page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
}

/// One macOS security setting checked by the daemon (`posture` command).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureCheck {
    /// Stable machine id: `sip`, `gatekeeper`, `filevault`, `firewall`, `security_updates`,
    /// `macos_updates`, `xprotect`, `guest_account`, `remote_login`, `screen_sharing`.
    pub id: String,
    pub title: String,
    /// The setting is in its safe state (false also when the check could not run: see `severity` info).
    pub ok: bool,
    /// Severity of the alert raised while `ok` is false (`info` = could not be checked).
    pub severity: Severity,
    /// What was observed (French).
    pub detail: String,
    /// How to fix it (French, "Réglages Système > …"); empty when `ok`.
    #[serde(default)]
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DbStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub malware_hashes: u64,
    pub yara_rules: u64,
    pub blocked_domains: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clamav_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_model_version: Option<String>,
    // --- ML model info (ml-files) ---
    /// The ML classifiers of the threat DB as seen by the engine (Mach-O, scripts). Empty when the
    /// daemon predates this field or no engine is loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<ModelInfo>,
}

// --- ML model info (ml-files) ---

/// One ML classifier shipped in the threat DB (`DbStatus.models`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ModelInfo {
    /// `macho` | `script`.
    pub name: String,
    /// French UI label, e.g. `Classifieur Mach-O`.
    pub display_name: String,
    /// Loaded and used by the engine (when `ml.enabled`).
    pub loaded: bool,
    /// Model version label (training date `YYYY.MM.DD`, or `sha256:…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Feature layout version compiled into the daemon.
    pub features_version: u32,
    /// Effective decision threshold on the raw score (max of the model's and `ml.suspicious_threshold`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f32>,
    /// Number of trees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trees: Option<u32>,
    /// Probability calibration method (`platt`, `isotonic`) when the model ships one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration: Option<String>,
    /// Unix time of the training run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trained_at: Option<i64>,
    /// Holdout metrics recorded by the trainer.
    #[serde(default)]
    pub metrics: ModelMetrics,
    /// Why the model is not loaded (French), when it is present but unusable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Holdout evaluation of a model (`ml/*model_meta.json` `metrics`); every field optional.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ModelMetrics {
    /// ROC AUC (older metadata calls it `auc`).
    #[serde(alias = "auc", skip_serializing_if = "Option::is_none")]
    pub roc_auc: Option<f64>,
    /// Area under the precision-recall curve (average precision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_auc: Option<f64>,
    /// Detection rate at the shipped threshold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpr_at_threshold: Option<f64>,
    /// False-positive rate at the shipped threshold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fpr_at_threshold: Option<f64>,
    /// Best detection rate reachable with at most 0.1 % false positives on the holdout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpr_at_fpr_0_1: Option<f64>,
    /// Brier score of the calibrated probability on the holdout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brier: Option<f64>,
    /// Malicious / clean samples in the whole dataset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_pos: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_neg: Option<u64>,
    /// Malicious / clean samples in the holdout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holdout_pos: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holdout_neg: Option<u64>,
    /// Holdout = malicious samples first seen at or after this Unix time (time split).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holdout_since: Option<i64>,
    /// Distinct malware families in the dataset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub families: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateTarget {
    Db,
    Components,
    App,
    All,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub target: UpdateTarget,
    pub ok: bool,
    pub started_at: i64,
    pub finished_at: i64,
    /// Human-readable lines (one per component / step).
    pub messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_db_version: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// DNS & ad blocking
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DnsStatus {
    pub enabled: bool,
    /// dnscrypt-proxy process alive and answering.
    pub running: bool,
    pub listen: String,
    pub blocked_domains: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queries_blocked_24h: Option<u64>,
    /// Network services whose DNS servers we changed (restored when disabled).
    #[serde(default)]
    pub managed_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The proxy stopped answering and the original DNS servers were restored (fail-open): filtering is
    /// off until it recovers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed_open: bool,
    /// DNS blocking paused until this Unix time (`dns_pause`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<i64>,
    /// The private relay is asked for (`dns.private_relay`).
    #[serde(default)]
    pub private_relay: bool,
    /// The queries really go through a relay right now: proxy confirmed healthy in relay mode and system
    /// DNS pointing at it. `false` during a fallback to direct encrypted DNS.
    #[serde(default)]
    pub relay_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionState {
    NotInstalled,
    InstalledDisabled,
    Enabled,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AdblockStatus {
    pub chrome_ublock: ExtensionState,
    pub safari_ublock: ExtensionState,
    pub dns: DnsStatus,
    pub chrome_store_url: String,
    pub safari_store_url: String,
}

// ---------------------------------------------------------------------------------------------
// Daemon status & reports
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    #[default]
    Active,
    /// Paused by the user (until `paused_until`).
    Paused,
    /// Running but something important is missing (no DB, no Full Disk Access, monitor down…).
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RealtimeStatus {
    pub fsevents: bool,
    pub eslogger: bool,
    pub full_disk_access: bool,
    pub persistence_monitor: bool,
    pub device_monitor: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct StatusInfo {
    pub version: String,
    pub protection: ProtectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<i64>,
    /// Why protection is degraded (empty when active).
    #[serde(default)]
    pub issues: Vec<String>,
    pub realtime: RealtimeStatus,
    pub db: DbStatus,
    pub open_alerts: u32,
    pub quarantined: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan: Option<i64>,
    /// End of the last completed full scan (manual or automatic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_full_scan: Option<i64>,
    pub dns_enabled: bool,
    pub on_battery: bool,
    pub components_needing_attention: u32,
    pub ml_enabled: bool,
    pub uptime_secs: u64,
    /// Resident memory of the daemon, bytes.
    pub rss_bytes: u64,
    // ----- Travel mode -----
    /// Travel mode is on (details: `travel_status`).
    #[serde(default)]
    pub travel_active: bool,
    /// Travel mode is on at its stricter level, high risk.
    #[serde(default)]
    pub high_risk: bool,
    // ----- macguard merge -----
    /// Things to look at that do not degrade protection (late ClamAV / DNS list / component update…).
    /// The menu bar icon turns orange for these, red only for open threats.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Open alerts of high or critical severity (the menu bar icon turns red).
    #[serde(default)]
    pub open_threats: u32,
    /// Last successful update of each source (threat DB, ClamAV signatures, DNS lists, components).
    #[serde(default)]
    pub update_sources: Vec<UpdateSourceStatus>,
    /// Where hostile files are parsed: `sandbox`, `user` or `off` (see `scan.isolation`).
    #[serde(default)]
    pub scan_isolation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_message: Option<String>,
    /// On-demand clamd: `stopped`, `starting`, `running`, `failed`, `absent`, `off`.
    #[serde(default)]
    pub clamd_state: String,
}

/// Freshness of one update source (`StatusInfo.update_sources`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct UpdateSourceStatus {
    /// `db`, `clamav`, `dns_lists`, `components`.
    pub source: String,
    /// French label.
    pub label: String,
    /// Updated automatically (disabled sources are never stale).
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// No success for more than [`UPDATE_STALE_SECS`].
    pub stale: bool,
}

/// A source with no successful update for this long is late (macguard: "warns after 3 days").
pub const UPDATE_STALE_SECS: i64 = 3 * 86_400;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NamedCount {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct WeeklyReport {
    pub week_start: i64,
    pub week_end: i64,
    pub files_scanned: u64,
    pub threats_detected: u64,
    pub quarantined: u64,
    pub false_positives_reported: u64,
    pub persistence_new: u64,
    pub devices_new: u64,
    pub db_updates: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_version: Option<String>,
    #[serde(default)]
    pub component_updates: Vec<String>,
    #[serde(default)]
    pub top_detections: Vec<NamedCount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_blocked_queries: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// VPN & networks
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VpnState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    /// The last attempt failed (see `VpnStatus::message`); retried with backoff while the VPN is wanted.
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchState {
    /// Not enabled in the configuration, or the VPN is not wanted right now.
    #[default]
    Off,
    /// Rules loaded, the tunnel is up: only tunnel / LAN / VPN-server traffic leaves the Mac.
    Armed,
    /// Rules loaded, the tunnel is down: Internet traffic is blocked until it comes back.
    Blocking,
    /// pf could not be configured (see `VpnStatus::message`).
    Error,
}

/// Imported VPN profile, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfileInfo {
    /// Display name (link fragment / `[Interface]` comment / server).
    pub name: String,
    /// `shadowsocks`, `vless`, `vmess`, `trojan`, `hysteria2`, `tuic`, `wireguard`.
    pub protocol: String,
    pub server: String,
    pub port: u16,
    /// Transport / security summary, e.g. `tls+ws`, `reality`, `udp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    pub imported_at: i64,
    /// Weak settings the server imposes (no TLS, certificate not checked, broken cipher): shown at
    /// import and next to the profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A network the Mac joined, identified by its router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// `gw:<router MAC>` (stable for a given router; also works on Ethernet, no location permission).
    pub id: String,
    /// Wi-Fi name when macOS reveals it, else `Ethernet` / interface name.
    pub name: String,
    /// BSD interface (`en0`).
    pub interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// Wi-Fi security as reported by macOS (`WPA2 Personal`, `None`…), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    pub trusted: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    /// The Mac is on this network right now.
    pub current: bool,
}

/// One check of a leak test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakCheck {
    /// `tunnel`, `ipv4`, `ipv6`, `dns`, `kill_switch`.
    pub id: String,
    pub ok: bool,
    /// What was observed (French).
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakTestResult {
    pub ts: i64,
    /// Every check passed.
    pub ok: bool,
    pub vpn_connected: bool,
    /// Public IPv4 seen by the Internet now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ipv6: Option<String>,
    /// Public IPv4 of this network without the VPN (remembered per network).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_ipv4: Option<String>,
    /// System DNS servers in use (`scutil --dns`).
    #[serde(default)]
    pub dns_servers: Vec<String>,
    pub checks: Vec<LeakCheck>,
}

/// A VPN configured in macOS (Network settings), as listed by `scutil --nc list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalVpnService {
    pub name: String,
    /// Provider bundle id (`com.liguangming.Shadowrocket`, `com.wireguard.macos`…), when shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub state: VpnState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct VpnStatus {
    pub mode: crate::config::VpnMode,
    pub backend: crate::config::VpnBackend,
    pub state: VpnState,
    /// The daemon wants the tunnel up right now (mode + network + manual override).
    pub wanted: bool,
    /// `Some(true)`: connected by hand; `Some(false)`: disconnected by hand until the next network change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_override: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<VpnProfileInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_since: Option<i64>,
    /// Tunnel interface (`utun5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub kill_switch: KillSwitchState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_leak_test: Option<LeakTestResult>,
    /// sing-box binary installed (backend `sing_box`).
    pub engine_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TorState {
    #[default]
    Off,
    /// The chosen applications are blocked until Tor is ready.
    Starting,
    /// Tor has been joined. It says nothing of this very moment: the client does not notice a network that is down.
    Connected,
    /// Tor was connected and no longer is: the chosen applications are blocked meanwhile.
    Reconnecting,
    /// See `TorStatus::message`. While `enabled`, the network stays blocked and the daemon keeps retrying.
    Error,
}

/// An application sent through Tor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TorAppInfo {
    pub path: String,
    pub name: String,
    /// Shows pages with WebKit: Apple's shared network service goes through Tor too, Safari included.
    pub uses_webkit: bool,
    /// The application is no longer there.
    pub missing: bool,
}

/// A program started by a chosen application, outside its bundle: it is NOT sent through Tor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TorUncovered {
    /// Name of the chosen application.
    pub app: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TorStatus {
    pub enabled: bool,
    pub state: TorState,
    /// Progress of the connection to Tor, 0..=100.
    pub percent: u8,
    pub apps: Vec<TorAppInfo>,
    pub uncovered: Vec<TorUncovered>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// What the computer a VPN key is started on does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VpnKeyKind {
    /// It becomes this Mac's Internet exit.
    #[default]
    Exit,
    /// It browses the Internet through this Mac.
    Guest,
}

/// A VPN key: a USB key that turns the computer it is started on into this Mac's Internet exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VpnKeyInfo {
    /// 8 lowercase hexadecimal digits.
    pub id: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// The remote computer shares its connection right now.
    pub connected: bool,
    /// Address the remote computer connects from, while connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// Local SOCKS5 proxy (127.0.0.1) whose exit is the remote computer.
    pub socks_port: u16,
    /// Chosen as the VPN exit.
    pub in_use: bool,
    #[serde(default)]
    pub kind: VpnKeyKind,
    /// One-time key: the first successful connection uses it up.
    #[serde(default)]
    pub once: bool,
    /// When a one-time key was used: no new connection is accepted, the one in progress goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VpnKeyStatus {
    /// The dedicated SSH listener runs (only while a key is valid).
    pub listening: bool,
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub keys: Vec<VpnKeyInfo>,
}

/// One file to write on the USB key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnKeyFile {
    /// Relative path, `/` separators.
    pub path: String,
    pub content: String,
    pub executable: bool,
}

impl std::fmt::Debug for VpnKeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnKeyFile")
            .field("path", &self.path)
            .field("content", &"<hidden>")
            .field("executable", &self.executable)
            .finish()
    }
}

/// Result of a key creation. The passphrase and the private key exist nowhere else: shown / written once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnKeyBundle {
    pub key: VpnKeyInfo,
    pub passphrase: String,
    /// `host:port` tried by the remote computer, in order.
    pub addresses: Vec<String>,
    pub files: Vec<VpnKeyFile>,
}

impl std::fmt::Debug for VpnKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnKeyBundle")
            .field("key", &self.key)
            .field("passphrase", &"<hidden>")
            .field("addresses", &self.addresses)
            .field("files", &self.files)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Behaviour guard (stealers, ransomware) & snapshots
// ---------------------------------------------------------------------------------------------

/// APFS local snapshot (`tmutil listlocalsnapshots /`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Full name, e.g. `com.apple.TimeMachine.2026-10-29-120000.local`.
    pub name: String,
    /// Creation time parsed from the name (local time), when possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Created by Parabellum (vs. Time Machine / the system).
    pub ours: bool,
}

/// Format of an alert report (`export_alerts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertExportFormat {
    /// Self-contained page (also the source of the PDF made by the app).
    #[default]
    Html,
    /// One row per alert: RFC 4180, UTF-8 with BOM (Excel), cells neutralised against formula injection.
    Csv,
    Json,
    Markdown,
}

impl AlertExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }

    pub fn mime(self) -> &'static str {
        match self {
            Self::Html => "text/html",
            Self::Csv => "text/csv",
            Self::Json => "application/json",
            Self::Markdown => "text/markdown",
        }
    }
}

/// Result of `export_alerts`: the rendered report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertExport {
    pub format: AlertExportFormat,
    /// Suggested name, e.g. `Parabellum – alertes 2026-11-21.csv`.
    pub file_name: String,
    pub mime: String,
    pub content: String,
    /// Alerts in the report.
    pub count: u32,
    /// Alerts matching the filters (more than `count` when truncated).
    pub total: u32,
    /// Only the most recent `count` fit in one answer.
    pub truncated: bool,
}

/// Result of `purge_snapshots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SnapshotPurge {
    /// Names of the deleted snapshots.
    pub deleted: Vec<String>,
    /// `name: error` of those `tmutil` could not delete.
    #[serde(default)]
    pub failed: Vec<String>,
    /// Older snapshots left alone (taken before the files existed).
    pub kept: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GuardStatus {
    pub stealer_detection: bool,
    pub ransomware_detection: bool,
    /// Decoy files in place.
    #[serde(default)]
    pub canaries: Vec<String>,
    pub snapshots_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_error: Option<String>,
    /// Processes suspended by Parabellum, waiting for a decision.
    #[serde(default)]
    pub suspended: Vec<SuspendedProcess>,
    /// Detections in the last 7 days.
    pub detections_7d: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspendedProcess {
    pub pid: i32,
    pub path: String,
    pub since: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<i64>,
}

// ---------------------------------------------------------------------------------------------
// Privacy: identity, data brokers, GDPR requests, breaches, aliases
// ---------------------------------------------------------------------------------------------

/// The person data brokers must erase. Stored by the daemon (root-only); masked over IPC unless revealed
/// with administrator approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IdentityProfile {
    pub full_name: String,
    /// Every address brokers may know (the first one is used as the contact address).
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    /// Current postal address (multi-line).
    pub postal_address: String,
    pub previous_addresses: Vec<String>,
    /// `YYYY-MM-DD`, optional (some brokers need it to find you).
    pub birth_date: String,
    /// ISO country code of residence (`FR`): selects the supervisory authority (CNIL).
    pub country: String,
}

/// One organisation from the signed broker list (`privacy/brokers.json` in the threat DB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerInfo {
    /// Stable slug.
    pub id: String,
    pub name: String,
    /// Privacy / DPO contact address; brokers without one need the web form (`opt_out_url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_out_url: Option<String>,
    /// `eu`, `global`, `us`.
    pub region: String,
    /// `ads`, `addresses`, `credit`, `people-search`, `marketing`, `background-check`…
    pub category: String,
    /// `datenanfragen` (CC0) or `eraser` (MIT).
    pub source: String,
    /// Exact origins (`https://host` or `https://host:port`) where Parabellum may fill this broker's web
    /// form. Curated and signed with the list; empty: the form is always left to you.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub form_origins: Vec<String>,
    /// How to fill the form (curated, signed). Never derived from a broker's email or the local model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_recipe: Option<FormRecipe>,
}

/// One broker's web form: which field receives which of your identity values, and how success shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormRecipe {
    pub fields: Vec<FormField>,
    /// CSS selector of the submit button (default: the form's own submit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<String>,
    /// Text that appears on the page after a successful submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_text: Option<String>,
    /// Path prefix of the page reached after a successful submission (same origin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_path: Option<String>,
    /// The form shows a CAPTCHA: Parabellum fills it, then you solve and send it yourself.
    #[serde(default)]
    pub captcha: bool,
}

/// One field of a [`FormRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    /// CSS selector of the input.
    pub selector: String,
    pub fill: FieldFill,
}

/// What goes into a field: one of your identity values, a tick, or a fixed option of the recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldFill {
    Identity(IdentityKey),
    /// Tick a checkbox (e.g. "I request the erasure of my data").
    Check,
    /// Pick this option of a `<select>` or radio group (fixed text, never personal data).
    Choice(String),
}

/// One value of your [`IdentityProfile`] a form may receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKey {
    FullName,
    FirstName,
    LastName,
    /// The contact address (first of `emails`).
    Email,
    /// First phone number.
    Phone,
    PostalAddress,
    Country,
    BirthDate,
}

impl IdentityKey {
    /// The data class you allow per broker (see `FormsConfig`).
    pub fn class(self) -> DataClass {
        match self {
            Self::FullName | Self::FirstName | Self::LastName => DataClass::Name,
            Self::Email => DataClass::Email,
            Self::Phone => DataClass::Phone,
            Self::PostalAddress | Self::Country => DataClass::Address,
            Self::BirthDate => DataClass::BirthDate,
        }
    }
}

/// Groups of personal data a form may receive. `Name` and `Email` are allowed by default; the others only
/// for the brokers where you ticked them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Name,
    Email,
    Phone,
    Address,
    BirthDate,
}

/// Where the form's URL came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormSource {
    /// `opt_out_url` of the signed broker list.
    SignedList,
    /// A broker's authenticated answer that quotes our Message-ID.
    MailMessageId,
    /// A broker's authenticated answer with our `PB-` reference, from the broker's site.
    MailReference,
    /// A broker's authenticated answer matched by its domain alone: never enough to act on.
    MailDomain,
}

/// How the app runs a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormMode {
    /// Filled, then shown to you with a screenshot; sent when you press Send.
    Review,
    /// Sent without review: you confirmed this broker's current recipe before.
    Auto,
    /// The page has a CAPTCHA: filled, then opened for you to solve and send.
    Handoff,
}

/// One field as the app must fill it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedField {
    pub selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IdentityKey>,
    pub fill: PlannedValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedValue {
    Text(String),
    Check,
    Choice(String),
}

/// Everything the app needs to fill one form, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormPlan {
    pub request_id: String,
    pub broker_id: String,
    pub broker_name: String,
    pub url: String,
    /// Every navigation, redirect and the form's `action` must stay on one of these (exact origins).
    pub origins: Vec<String>,
    pub source: FormSource,
    pub mode: FormMode,
    pub fields: Vec<PlannedField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success_path: Option<String>,
    /// Fingerprint of the recipe and origins (what you confirm).
    pub recipe_hash: String,
}

/// What the app reports after running a plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormResult {
    pub request_id: String,
    /// The recipe fingerprint of the plan that was run.
    pub recipe_hash: String,
    /// `false`: you cancelled the review, or the page check stopped before sending.
    pub submitted: bool,
    /// You pressed Send on the review (confirms this broker's recipe for later automatic runs).
    pub confirmed_by_user: bool,
    /// Page reached after sending.
    pub final_url: String,
    /// The recipe's success text was found on that page.
    pub success_text_seen: bool,
    /// SHA-256 of the server's leaf certificate, hex.
    pub tls_sha256: String,
    /// Why the app stopped (page check, navigation refused, timeout…).
    pub error: Option<String>,
    /// File names of the before/after screenshots (app's temporary folder: they show your identity,
    /// so they are never copied into the root-only directory).
    pub screenshots: Vec<String>,
}

/// The daemon's verdict on a [`FormResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormOutcome {
    /// Sent and the success marker was seen on an allowed origin.
    Sent,
    /// Not sent (cancelled, page check, CAPTCHA left to you): the request stays `needs_form`.
    NotSent,
    /// Sent but no success marker: the request goes to `needs_you`.
    Unconfirmed,
    /// The page ended outside the allowed origins: form filling pauses.
    Offsite,
}

/// Answer to `privacy_form_result`: the daemon's verdict and the request as updated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormReport {
    pub outcome: FormOutcome,
    pub request: RemovalRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemovalStatus {
    /// Waiting for the daily sending quota.
    #[default]
    Queued,
    /// Draft written, waiting for you to send it (drafts mode).
    DraftReady,
    /// Sent (or marked sent); the one-month deadline runs.
    Sent,
    /// Deadline passed: reminder sent / drafted.
    Reminded,
    /// Reminder unanswered: CNIL complaint suggested.
    Escalated,
    /// The broker confirmed the erasure (or said it holds nothing).
    Completed,
    /// The broker refused or asked for something you do not want to give.
    Refused,
    /// The broker only accepts its web form: do it by hand, then mark it completed.
    NeedsForm,
    /// The broker answered and asks for something only you can decide (identity document, more data,
    /// an unclear answer): read it, then set the status by hand. Never answered automatically.
    NeedsYou,
    /// Sending failed (see `last_error`).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRequest {
    /// UUID v4.
    pub id: String,
    pub broker_id: String,
    pub broker_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_email: Option<String>,
    pub status: RemovalStatus,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<i64>,
    /// Legal answer deadline (sent + one month).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminded_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_out_url: Option<String>,
    /// Draft file (drafts mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Last answer read by the mail agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_kind: Option<ReplyKind>,
    /// One-line summary of that answer (model output, display only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_summary: Option<String>,
}

/// What a broker's answer says (mail agent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyKind {
    /// The data was erased.
    Erased,
    /// The broker holds no data about you.
    NoData,
    /// Receipt acknowledged, answer to come.
    Acknowledged,
    /// The broker wants an identity document.
    IdentityRequested,
    /// The broker wants more information (account id, address…).
    InfoRequested,
    /// The broker only accepts its web form.
    FormRequired,
    /// The broker refuses.
    Refused,
    /// Out-of-office / automatic answer.
    AutoReply,
    /// Delivery failure (the broker address bounced).
    Bounce,
    /// Anything else (read it yourself).
    Other,
}

/// One answer handled by the mail agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAgentEvent {
    pub ts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub broker_name: String,
    pub kind: ReplyKind,
    /// `rules` (headers) or the model name.
    pub classified_by: String,
    pub summary: String,
    /// Status after the answer was applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_status: Option<RemovalStatus>,
}

/// State of the mail agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MailAgentState {
    #[default]
    Disabled,
    /// Waiting for the Mac to be idle (and on mains power).
    Waiting,
    Running,
    /// Last run failed (see `last_error`).
    Error,
}

/// `mail_agent_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MailAgentStatus {
    pub state: MailAgentState,
    pub model: String,
    pub ollama_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ollama_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Messages read / matched to a request / requests changed during the last run.
    pub last_fetched: u32,
    pub last_matched: u32,
    pub last_updated: u32,
    /// Requests waiting for you (`needs_you`, `needs_form`, `refused` with an unread answer).
    pub needs_you: u32,
    /// Newest first (at most 200).
    pub events: Vec<MailAgentEvent>,
}

/// Counters of the removal campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RemovalSummary {
    pub total: u64,
    pub queued: u64,
    pub waiting_answer: u64,
    pub overdue: u64,
    pub completed: u64,
    pub needs_action: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_send_at: Option<i64>,
}

/// A ready-to-send email (drafts mode, reminders): the app / CLI writes it as an `.eml` or opens a
/// `mailto:` link, as the user — the daemon never writes into the home folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDraft {
    pub request_id: String,
    pub to: String,
    pub subject: String,
    /// Plain-text body (UTF-8, `\n` line breaks).
    pub body: String,
}

/// GDPR complaint draft for the supervisory authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplaintDraft {
    pub authority: String,
    /// Where to file it (CNIL online form).
    pub url: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachFinding {
    pub email: String,
    /// Breach name as given by the provider.
    pub breach: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_date: Option<String>,
    /// Exposed data classes (`Passwords`, `Email addresses`…), when the provider says.
    #[serde(default)]
    pub data_classes: Vec<String>,
    pub first_seen: i64,
    /// Seen for the first time by the last check.
    pub new: bool,
    /// You said it is settled (password changed everywhere, or account closed). Nothing verifies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handled_at: Option<i64>,
}

/// Online visibility (docs/VISIBILITY.md): what the state on this Mac says can be found about you. The
/// score is a range from 0 to 100, higher = more exposed; both ends absent = nothing verified yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VisibilityReport {
    pub computed_at: i64,
    /// What was observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low: Option<u32>,
    /// The same, assuming the worst of everything unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high: Option<u32>,
    /// Leaks, accounts, brokers, in this order.
    pub areas: Vec<VisibilityArea>,
    /// Most serious first.
    pub actions: Vec<VisibilityAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibilityArea {
    pub kind: VisibilityAreaKind,
    pub state: VisibilityState,
    /// Points this area can add to the score.
    pub max: u32,
    pub low: u32,
    pub high: u32,
    /// Your addresses (leaks, accounts) or the organisations (brokers).
    pub total: u32,
    /// How many of them were verified.
    pub checked: u32,
    /// Open leaks, distinct sites, or organisations that refused or did not answer in time.
    pub found: u32,
    /// Oldest lookup still valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<i64>,
    pub source: VisibilitySource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityAreaKind {
    Leaks,
    Accounts,
    Brokers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityState {
    Unknown,
    Partial,
    Known,
}

/// Where an area's facts come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilitySource {
    XposedOrNot,
    Hibp,
    ErasureRequests,
}

/// One line of the "what to fix first" list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibilityAction {
    pub kind: VisibilityActionKind,
    pub severity: Severity,
    pub count: u32,
    /// Breach or organisation names (at most 10); never your addresses.
    pub names: Vec<String>,
}

/// Declared in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityActionKind {
    ChangePasswords,
    WatchLastingData,
    Complain,
    AnswerBrokers,
    SendRequests,
    /// No address at all: leaks cannot be looked up.
    AddAddress,
    CheckAddresses,
    ContactBrokers,
    ReviewAccounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAlias {
    /// Provider id of the alias.
    pub id: String,
    pub email: String,
    /// What it is for (site name).
    pub label: String,
    pub provider: crate::config::AliasProvider,
    pub created_at: i64,
    pub active: bool,
}

// ---------------------------------------------------------------------------------------------
// Intelligence: domain model, behavioural baseline, model inventory
// ---------------------------------------------------------------------------------------------

/// What an anomaly is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Launched a program it never launched before.
    Exec,
    /// Launched a shell / script interpreter it never launched before.
    Interpreter,
    /// Was launched by an unusual parent.
    LaunchedBy,
    /// Wrote to a category of location it never wrote to before.
    File,
    /// Ran at an unusual time of day.
    Hour,
}

/// One behavioural novelty (after the learning period).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BehaviorAnomaly {
    pub id: String,
    pub ts: i64,
    /// Executable (path with the home folder shown as `~`).
    pub process: String,
    pub kind: AnomalyKind,
    /// French one-line description of the main novelty.
    pub summary: String,
    /// French descriptions of every novelty of the event.
    #[serde(default)]
    pub details: Vec<String>,
    /// 0..1
    pub score: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<i64>,
    pub marked_normal: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BehaviorStatus {
    pub enabled: bool,
    /// Still learning (nothing reported yet).
    pub learning: bool,
    /// 0..1
    pub learning_progress: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_until: Option<i64>,
    pub events_observed: u64,
    /// Executables with a profile.
    pub profiles: u32,
    /// Distinct behaviours known on this Mac.
    pub behaviors: u32,
    pub anomalies_24h: u32,
    pub anomalies_7d: u32,
    /// Size of the baseline file on disk.
    pub baseline_bytes: u64,
    /// Newest first.
    #[serde(default)]
    pub recent_anomalies: Vec<BehaviorAnomaly>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A never-seen domain the model found suspicious.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlaggedDomain {
    pub domain: String,
    pub registrable: String,
    /// 0..1
    pub score: f32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub hits: u32,
    /// French explanations (brand imitated, random-looking name, abused TLD…).
    #[serde(default)]
    pub reasons: Vec<String>,
    /// In the ML DNS blocklist.
    pub blocked: bool,
    /// Allowed by the user ("Autoriser ce domaine").
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DomainIntelStatus {
    pub enabled: bool,
    /// DNS blocking is on: query names go through the local proxy and can be scored.
    pub dns_active: bool,
    /// A trained model is loaded (otherwise conservative rules only).
    pub model_loaded: bool,
    pub block_enabled: bool,
    pub alert_threshold: f32,
    pub block_threshold: f32,
    /// Distinct names scored since the daemon started / in the last 24 h.
    pub scored_total: u64,
    pub scored_24h: u64,
    pub flagged_total: u64,
    /// Domains currently in the ML blocklist.
    pub blocked_count: u32,
    /// Highest scores first.
    #[serde(default)]
    pub top_flagged: Vec<FlaggedDomain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A predictive model and its evaluation (the Mach-O / script models are added by their owners).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntelModelInfo {
    /// `domain`, `behavior`, `macho`, `script`…
    pub id: String,
    /// French display name.
    pub name: String,
    pub loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f32>,
    /// Evaluation metrics recorded by the trainer (`auc`, `tpr_at_threshold`, `fpr_at_threshold`…).
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
    /// French one-liner (what it does, where it runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct IntelligenceStatus {
    pub behavior: BehaviorStatus,
    pub domains: DomainIntelStatus,
    #[serde(default)]
    pub models: Vec<IntelModelInfo>,
}

/// Result of scoring one domain on demand.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainVerdictInfo {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrable: Option<String>,
    /// `None` when the name is not scored (see `skipped`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    pub flagged: bool,
    pub would_block: bool,
    /// `model` or `heuristic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub allowed: bool,
}

// ---------------------------------------------------------------------------------------------
// Local network inventory ("Réseau local")
// ---------------------------------------------------------------------------------------------

/// Best guess of what a device of the local network is (vendor, Bonjour services, ports, names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LanDeviceType {
    Router,
    Computer,
    Phone,
    Tablet,
    Tv,
    Speaker,
    Printer,
    Camera,
    Nas,
    Console,
    Iot,
    #[default]
    Unknown,
}

/// How the last scan of a network was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LanScanMode {
    /// Only the system caches (ARP / NDP): no packet sent. Default on untrusted networks.
    #[default]
    Passive,
    /// Light sweep of the subnet (one UDP datagram per address, rate-limited), IPv6 all-nodes ping and
    /// Bonjour browsing, then the caches.
    Active,
}

/// A device seen on a local network (identified by its MAC address on that network).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDevice {
    /// Lowercase `aa:bb:cc:dd:ee:ff` (the device id on its network).
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
    /// Bonjour host name (`Apple-TV.local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Bonjour service instance name (`Salon`, `Imprimante du bureau`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns_name: Option<String>,
    /// Name given by the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Manufacturer from the IEEE OUI list (none for private addresses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Locally administered address ("adresse privée" of iOS / Android / macOS / Windows): no vendor, and
    /// the same device may come back with another address.
    #[serde(default)]
    pub private_mac: bool,
    #[serde(default)]
    pub device_type: LanDeviceType,
    /// Model announced over Bonjour (`AppleTV11,1`, `HP LaserJet …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Bonjour service types (`_airplay._tcp`…).
    #[serde(default)]
    pub services: Vec<String>,
    /// Open TCP ports found by the last on-demand check.
    #[serde(default)]
    pub open_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports_checked_at: Option<i64>,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Seen by the last scan.
    #[serde(default)]
    pub online: bool,
    /// The user knows this device ("Je connais cet appareil").
    #[serde(default)]
    pub trusted: bool,
    /// Present at the first scan of the network (never alerted on).
    #[serde(default)]
    pub baseline: bool,
    #[serde(default)]
    pub is_gateway: bool,
    /// This Mac.
    #[serde(default)]
    pub is_self: bool,
}

/// A network with its devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanNetwork {
    /// `gw:<router MAC>` (same fingerprint as the VPN / network guard).
    pub id: String,
    pub name: String,
    pub interface: String,
    /// `192.168.1.0/24`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    /// In `vpn.trusted_networks`.
    pub trusted: bool,
    pub current: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_mode: Option<LanScanMode>,
    pub devices: Vec<LanDevice>,
}

/// Short view of a known network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanNetworkSummary {
    pub id: String,
    pub name: String,
    pub trusted: bool,
    pub current: bool,
    pub devices: u32,
    /// Devices not marked as known.
    pub unknown: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan: Option<i64>,
}

/// `lan_status` answer, also pushed as the `lan` event while a scan runs and when it ends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LanStatus {
    /// `lan.enabled`.
    pub enabled: bool,
    pub scanning: bool,
    /// 0.0 – 1.0 while scanning.
    pub progress: f32,
    /// Current step (French), while scanning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    /// The current network (or the one asked for).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<LanNetwork>,
    #[serde(default)]
    pub networks: Vec<LanNetworkSummary>,
    /// Why the last scan was passive / did not run (French).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub interval_minutes: u32,
}

// ---------------------------------------------------------------------------------------------
// Permissions audit (TCC grants, browser extensions)
// ---------------------------------------------------------------------------------------------

/// `auth_value` of a TCC row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TccAuthValue {
    Denied,
    Allowed,
    /// Partial access (Photos "limited", Location "when in use"…).
    Limited,
    #[default]
    Unknown,
}

/// One privacy permission recorded by macOS (a row of a `TCC.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TccGrant {
    /// Stable id: 16 hex chars of the SHA-256 of `scope|service|client|target`.
    pub id: String,
    /// `kTCCServiceCamera`…
    pub service: String,
    /// French label (`Caméra`).
    pub service_label: String,
    /// Bundle id, or executable path when `client_is_path`.
    pub client: String,
    pub client_is_path: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    /// `Some(false)`: the app is no longer on this Mac (stale grant); `None`: could not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    pub auth: TccAuthValue,
    /// From the system database (`/Library/…/TCC.db`) rather than the user's.
    pub system_wide: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<i64>,
    /// Automation (`AppleEvents`): bundle id of the app it may control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningInfo>,
    pub risk: Severity,
    /// Why this risk (French).
    #[serde(default)]
    pub reasons: Vec<String>,
    /// System Settings pane where the user revokes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_url: Option<String>,
}

/// `permissions_audit` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PermissionsReport {
    pub generated_at: i64,
    pub grants: Vec<TccGrant>,
    pub system_db_read: bool,
    pub user_db_read: bool,
    /// Installed configuration profiles (from the persistence inventory): they can grant permissions
    /// silently (PPPC payloads).
    #[serde(default)]
    pub configuration_profiles: Vec<String>,
    /// What could not be read (French).
    #[serde(default)]
    pub errors: Vec<String>,
}

/// A browser extension (`parabellum permissions extensions --json`, run as the user).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtension {
    /// `<browser>:<profile>:<extension id>`.
    pub id: String,
    /// `chrome`, `brave`, `edge`, `arc`, `chromium`, `vivaldi`, `firefox`, `safari`.
    pub browser: String,
    pub profile: String,
    pub extension_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Installed from the browser's store (Chrome Web Store, addons.mozilla.org, App Store).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_store: Option<bool>,
    /// Loaded from a folder (developer mode / temporary add-on).
    pub unpacked: bool,
    /// API permissions (`cookies`, `nativeMessaging`…).
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Sites it can read and change (`<all_urls>`, `https://*.example.com/*`).
    #[serde(default)]
    pub host_permissions: Vec<String>,
    pub risk: Severity,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// `parabellum permissions extensions --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExtensionsReport {
    pub generated_at: i64,
    pub extensions: Vec<BrowserExtension>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// One TCC client resolved by `parabellum permissions resolve --json` (run as the console user for the
/// daemon, so root never reads app bundles in user-writable folders).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    /// Bundle id or path, as asked.
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `Some(false)` = not found on this Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningInfo>,
}

/// `parabellum permissions reset <service> <bundle id> --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TccResetResult {
    pub ok: bool,
    pub service: String,
    pub bundle_id: String,
    pub message: String,
}

// ---------------------------------------------------------------------------------------------
// Travel mode
// ---------------------------------------------------------------------------------------------

/// One setting travel mode changed (and will put back).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelItem {
    /// `vpn_mode`, `kill_switch`, `dns`, `firewall`, `stealth`, `block_all`.
    pub id: String,
    /// French label, e.g. `VPN toujours actif`.
    pub label: String,
}

/// State of travel mode ("Mode Voyage").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TravelStatus {
    pub active: bool,
    /// The stricter level is on ("Mode Haut risque", docs/HIGH-RISK.md).
    #[serde(default)]
    pub high_risk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// Enabled by the daemon on an untrusted network (`travel.auto_enable`), not by hand.
    #[serde(default)]
    pub automatic: bool,
    /// Name of the network it was enabled on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Settings changed by travel mode (restored when it is turned off).
    #[serde(default)]
    pub changes: Vec<TravelItem>,
    /// What could not be done (VPN not configured, firewall unreadable…), French.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Outcome of the last change (e.g. settings you modified meanwhile and that were kept), French.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The Mac is on a network that is not trusted right now.
    #[serde(default)]
    pub untrusted_network: bool,
}

// ----- Mac identity traces -----

/// Hardware (MAC) address the Mac uses on the current Wi-Fi network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WifiAddressState {
    /// Could not be read: never to be shown as protected.
    #[default]
    Unknown,
    NotConnected,
    /// Private address of macOS (locally administered).
    Private,
    /// Factory address: identifies this Mac.
    Hardware,
}

/// What identifies this Mac on the local network (docs/IDENTITY.md). Holds the **current** names only:
/// never the previous ones, a hardware address or a serial number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IdentityStatus {
    /// Previous values are saved, ready to be put back (or their record is unreadable: see `warnings`).
    #[serde(default)]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer_name: Option<String>,
    /// Bonjour name, without `.local`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_host_name: Option<String>,
    /// `None` when not set (the usual case) or unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /// Every name (Windows one included) was read and is neutral ("Mac", or "Mac-2" when macOS found it
    /// taken).
    #[serde(default)]
    pub names_neutral: bool,
    /// Bonjour announcements are switched off in the settings; `None` = unreadable. See `restart_needed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bonjour_quiet: Option<bool>,
    /// The Bonjour setting changed since the Mac started, or nothing proves that it did not: not to be shown
    /// as in effect before a restart.
    #[serde(default)]
    pub restart_needed: bool,
    #[serde(default)]
    pub wifi: WifiAddressState,
    /// Names of the active wired ports (their factory address is visible), e.g. `USB 10/100/1000 LAN`.
    /// Empty only when every wired port was read as inactive; `None` = some could not be checked and none is
    /// known to be active: never to be shown as "no cable".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wired: Option<Vec<String>>,
    /// What could not be done or read, French.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Outcome of the last change, French.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The restore just done only erased an unreadable record: the names are to be put back by hand. For the
    /// exit code of the CLI (the text is in `warnings`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_lost: bool,
}

// ---------------------------------------------------------------------------------------------
// Panic button
// ---------------------------------------------------------------------------------------------

/// What the panic button left in place on the daemon's side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PanicStatus {
    /// All network traffic is blocked, loopback excepted.
    #[serde(default)]
    pub network_cut: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
}

// ---------------------------------------------------------------------------------------------
// Activity report (week / month / custom range)
// ---------------------------------------------------------------------------------------------

/// Period of an [`ActivityReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReportPeriod {
    /// Monday 00:00 → next Monday 00:00 (local time).
    #[default]
    Week,
    /// 1st of the month 00:00 → 1st of the next month (local time).
    Month,
    /// `from` → `to` inclusive (local dates).
    Custom,
}

/// One local day of an [`ActivityReport`] (chart series).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReportDay {
    /// `YYYY-MM-DD` (local).
    pub date: String,
    pub files_scanned: u64,
    pub threats: u64,
    pub quarantined: u64,
    pub dns_blocked: u64,
    /// Seconds the VPN tunnel was up that day (sampled every 10 minutes).
    pub vpn_connected_secs: u64,
}

/// Everything Parabellum did over a period. -> IPC `report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ActivityReport {
    pub period: ReportPeriod,
    /// `[start, end)` Unix timestamps (local midnights).
    pub start: i64,
    pub end: i64,
    /// First and last day covered (`YYYY-MM-DD`, inclusive).
    pub from_date: String,
    pub to_date: String,
    /// Seconds of the period already elapsed (the current period is not over yet).
    pub elapsed_secs: u64,
    pub generated_at: i64,
    // Protection
    pub files_scanned: u64,
    pub threats_detected: u64,
    pub quarantined: u64,
    pub false_positives_reported: u64,
    pub persistence_new: u64,
    pub devices_new: u64,
    /// Scan jobs started in the period (all origins).
    pub scans: u64,
    /// Scan jobs per origin (`manual`, `realtime`, `retro_hunt`…).
    #[serde(default)]
    pub scans_by_origin: Vec<NamedCount>,
    #[serde(default)]
    pub top_detections: Vec<NamedCount>,
    pub behavior_detections: u64,
    // Updates
    pub db_updates: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_version: Option<String>,
    #[serde(default)]
    pub component_updates: Vec<String>,
    // Network
    /// `None` when DNS blocking never ran in the period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_blocked_queries: Option<u64>,
    /// Most blocked domains (from the dnscrypt-proxy log still on disk; may cover less than the period).
    #[serde(default)]
    pub top_blocked_domains: Vec<NamedCount>,
    pub vpn_connected_secs: u64,
    pub leak_tests: u64,
    pub leak_tests_failed: u64,
    pub network_alerts: u64,
    // Alerts
    pub alerts_total: u64,
    /// Alerts per kind (`malware`, `network`…), most frequent first.
    #[serde(default)]
    pub top_alert_kinds: Vec<NamedCount>,
    // Privacy
    /// GDPR campaign as it is now (not limited to the period).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<RemovalSummary>,
    pub removal_requests_sent: u64,
    pub removal_requests_completed: u64,
    pub breaches_found: u64,
    /// Names of the breaches found in the period.
    #[serde(default)]
    pub breach_names: Vec<String>,
    /// Day-by-day series (charts).
    #[serde(default)]
    pub daily: Vec<ReportDay>,
}

// ---------------------------------------------------------------------------------------------
// Mac cleaning (`parabellum clean scan|apply --json`, runs as the user, never in the daemon)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanCategory {
    /// `~/Library/Caches/<app>` (Apple / system-critical ones excluded).
    Caches,
    /// Chrome, Brave, Edge, Arc, Vivaldi, Firefox, Safari cache folders (never cookies, history, profiles).
    BrowserCaches,
    /// Xcode DerivedData / Archives / DeviceSupport, simulator caches, Homebrew, npm, Yarn, pip, cargo, Go…
    DeveloperCaches,
    /// `~/Library/Logs` and crash reports older than 30 days.
    Logs,
    /// Installers (`.dmg`, `.pkg`, app `.zip`/`.xip`) in Downloads older than 30 days. Never preselected.
    Downloads,
    /// Files over 500 MB not used for 6 months in the home folder. Never preselected.
    LargeFiles,
    /// Data of applications that are no longer installed.
    AppLeftovers,
    /// `~/.Trash` (emptying is always permanent).
    Trash,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum CleanSafety {
    /// Rebuilt automatically by the app or the system.
    #[default]
    Safe,
    /// Re-downloaded or rebuilt on demand, at a cost (time, bandwidth).
    Moderate,
    /// May be user data: listed for review, never preselected.
    Review,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanItem {
    /// Stable id: 16 hex chars of the SHA-256 of `category|path`.
    pub id: String,
    pub path: String,
    /// Display name (application, project, file name).
    pub name: String,
    /// Bytes on disk that cleaning this item would free (only the old files for logs).
    pub size: u64,
    pub files: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<i64>,
    /// Last opened (Spotlight `kMDItemLastUsedDate`, else access time), large files only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<i64>,
    pub safety: CleanSafety,
    /// Preselected in the UI / applied by `clean apply --category`.
    pub selected: bool,
    /// An application has files open in it: skipped until it quits.
    #[serde(default)]
    pub in_use: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Why it is listed / why it is not preselected (French).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanCategoryReport {
    pub category: CleanCategory,
    pub title: String,
    pub description: String,
    pub safety: CleanSafety,
    /// Sum of the items.
    pub size: u64,
    /// Sum of the preselected items.
    pub selected_size: u64,
    /// Largest first (at most 1 000).
    pub items: Vec<CleanItem>,
    /// More items exist than listed.
    #[serde(default)]
    pub truncated: bool,
    /// Items go to the Trash unless deleted permanently; `false` for the Trash itself.
    pub trashable: bool,
    /// Category could not be scanned (permissions…), in French.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanScanReport {
    pub generated_at: i64,
    pub duration_ms: u64,
    pub home: String,
    /// Everything found.
    pub total_size: u64,
    /// Preselected items ("X Go récupérables").
    pub reclaimable_size: u64,
    pub categories: Vec<CleanCategoryReport>,
    /// Things skipped (unreadable folders, time budget…), in French.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanPlanItem {
    pub category: CleanCategory,
    pub path: String,
}

/// Input of `clean apply --plan`: paths are re-validated against the category rules before acting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CleanPlan {
    pub items: Vec<CleanPlanItem>,
    /// Categories deleted permanently instead of moved to the Trash.
    #[serde(default)]
    pub permanent: Vec<CleanCategory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanOutcome {
    MovedToTrash,
    Deleted,
    /// Dry run: what would happen.
    WouldClean,
    /// Not touched (in use, nothing old enough, vanished).
    Skipped,
    /// Refused by the safety rules.
    Refused,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanItemResult {
    pub category: CleanCategory,
    pub path: String,
    pub outcome: CleanOutcome,
    /// Bytes moved to the Trash or deleted.
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CleanApplyReport {
    pub dry_run: bool,
    /// Freed now (permanent deletions, Trash emptied).
    pub freed_bytes: u64,
    /// Moved to the Trash (freed once the Trash is emptied).
    pub trashed_bytes: u64,
    pub cleaned: u64,
    pub skipped: u64,
    pub failed: u64,
    pub results: Vec<CleanItemResult>,
}

// ---------------------------------------------------------------------------------------------
// Daily report
// ---------------------------------------------------------------------------------------------

/// Overall state of the Mac in a daily report, computed (never by the model).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum DailyVerdict {
    #[default]
    Ok,
    Attention,
    Critical,
}

/// Who wrote [`DailyReport::summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SummarySource {
    #[default]
    Template,
    LocalAi,
}

/// An alert not seen yet, as listed in a daily report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyAlertLine {
    pub id: i64,
    pub ts: i64,
    pub severity: Severity,
    pub kind: AlertKind,
    pub title: String,
}

/// Measured facts of a daily report (the period is the previous local day; `*_now` fields are the
/// state when the report was built).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DailyFacts {
    pub period_start: i64,
    pub period_end: i64,
    pub protection_now: ProtectionState,
    pub issues_now: Vec<String>,
    /// Open (not seen) alerts now, by severity.
    pub unseen_critical: u32,
    pub unseen_high: u32,
    pub unseen_other: u32,
    /// Most severe, then newest, not-seen alerts (at most 5).
    pub top_unseen: Vec<DailyAlertLine>,
    pub alerts_yesterday: u64,
    pub threats_yesterday: u64,
    pub quarantined_yesterday: u64,
    pub files_scanned_yesterday: u64,
    pub persistence_new_yesterday: u64,
    pub devices_new_yesterday: u64,
    pub dns_blocked_yesterday: Option<u64>,
    pub db_version: Option<String>,
    /// Hours since the threat base was last updated.
    pub db_age_hours: Option<u64>,
    pub last_full_scan: Option<i64>,
    /// Failing macOS security settings (titles).
    pub posture_failing: Vec<String>,
    pub quarantined_now: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyReport {
    /// Local date `YYYY-MM-DD` of the morning it was built for.
    pub date: String,
    pub generated_at: i64,
    pub verdict: DailyVerdict,
    /// One line (French), computed.
    pub headline: String,
    /// 1-3 key points (French), computed: what to look at first.
    pub highlights: Vec<String>,
    /// A few sentences in plain language: template, or the local model (`summary_source`).
    pub summary: String,
    #[serde(default)]
    pub summary_source: SummarySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_model: Option<String>,
    pub facts: DailyFacts,
}

/// History list / event payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyReportSummary {
    pub date: String,
    pub generated_at: i64,
    pub verdict: DailyVerdict,
    pub headline: String,
    pub highlights: Vec<String>,
}

impl DailyReport {
    pub fn summary_line(&self) -> DailyReportSummary {
        DailyReportSummary {
            date: self.date.clone(),
            generated_at: self.generated_at,
            verdict: self.verdict,
            headline: self.headline.clone(),
            highlights: self.highlights.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_models_wire_format() {
        assert_eq!(
            serde_json::to_string(&KillSwitchState::Blocking).unwrap(),
            "\"blocking\""
        );
        assert_eq!(
            serde_json::to_string(&RemovalStatus::NeedsForm).unwrap(),
            "\"needs_form\""
        );
        assert_eq!(
            serde_json::to_string(&AlertAction::KillProcess).unwrap(),
            "\"kill_process\""
        );
        let s = VpnStatus::default();
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["mode"], "off");
        assert_eq!(v["backend"], "sing_box");
        assert!(v.get("profile").is_none());
    }

    #[test]
    fn vpn_key_bundle_debug_hides_secrets() {
        let b = VpnKeyBundle {
            key: VpnKeyInfo::default(),
            passphrase: "abcd-efgh".into(),
            addresses: vec!["192.0.2.1:8822".into()],
            files: vec![VpnKeyFile {
                path: "Cle-VPN/donnees/cle".into(),
                content: "PRIVATE".into(),
                executable: false,
            }],
        };
        let d = format!("{b:?}");
        assert!(d.contains("Cle-VPN/donnees/cle"));
        assert!(!d.contains("abcd-efgh") && !d.contains("PRIVATE"));
        let v = serde_json::to_value(&b).unwrap();
        assert!(v["key"].get("peer_ip").is_none());
        assert!(v["key"].get("used_at").is_none());
        assert_eq!(v["key"]["kind"], "exit");
        assert_eq!(serde_json::from_value::<VpnKeyBundle>(v).unwrap(), b);
    }

    #[test]
    fn vpn_key_info_of_an_older_daemon_is_read() {
        let old = r#"{"id":"0000000a","label":"b","created_at":1,"expires_at":2,"connected":false,"socks_port":17080,"in_use":false}"#;
        let k: VpnKeyInfo = serde_json::from_str(old).unwrap();
        assert_eq!((k.kind, k.once, k.used_at), (VpnKeyKind::Exit, false, None));
    }

    #[test]
    fn enums_are_snake_case() {
        assert_eq!(
            serde_json::to_string(&FileKind::FatMachO).unwrap(),
            "\"fat_macho\""
        );
        assert_eq!(
            serde_json::to_string(&FileKind::MachO).unwrap(),
            "\"macho\""
        );
        assert_eq!(
            serde_json::to_string(&DetectionEngine::ClamAv).unwrap(),
            "\"clamav\""
        );
        assert_eq!(
            serde_json::to_string(&AlertAction::RemovePersistence).unwrap(),
            "\"remove_persistence\""
        );
        assert_eq!(
            serde_json::to_string(&ExtensionState::InstalledDisabled).unwrap(),
            "\"installed_disabled\""
        );
    }

    #[test]
    fn severity_orders() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert!(Verdict::Malicious > Verdict::Suspicious && Verdict::Suspicious > Verdict::Clean);
    }

    #[test]
    fn optional_fields_omitted() {
        let r = ScanReport {
            path: "/x".into(),
            ..Default::default()
        };
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("sha256").is_none());
        assert_eq!(v["verdict"], "clean");
    }
}
