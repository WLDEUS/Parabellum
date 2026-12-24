//! IPC protocol between `parabellumd` (server) and the SwiftUI app / `parabellum` CLI (clients).
//!
//! Transport: Unix domain socket ([`crate::paths::Paths::socket`]), **one JSON object per line**
//! (UTF-8, `\n`-terminated, max [`MAX_FRAME`] bytes per line).
//!
//! Client -> daemon: a [`RequestEnvelope`]:
//! ```json
//! {"id": 7, "cmd": "scan", "paths": ["/Users/q/Downloads"], "recursive": true}
//! ```
//! Daemon -> client: either a [`ResponseEnvelope`] (has `"id"`) …
//! ```json
//! {"id": 7, "ok": true, "data": {"job_id": "…"}}
//! {"id": 8, "ok": false, "error": {"code": "not_found", "message": "no such alert"}}
//! ```
//! … or, after a `subscribe` request on that connection, pushed [`EventEnvelope`]s (have `"event"`):
//! ```json
//! {"event": "alert", "data": { …Alert… }}
//! ```
//! Clients must tell them apart by the presence of the `"event"` key.
//!
//! Security: the daemon checks the peer (uid of the console user or root, and the executable path of the
//! peer process must be the installed app or CLI) before accepting *mutating* commands — see
//! [`Request::is_mutating`]. Read-only lists stay open, but an untrusted peer gets them redacted
//! ([`hide_job`], [`hide_alert`], [`hide_quarantine_entry`]).

use crate::config::Config;
use crate::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Max size of a single JSON line.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Bumped when the protocol changes incompatibly; returned by `ping`.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    /// Proof that a human administrator approved this request: base64 of the 32-byte
    /// `AuthorizationExternalForm` of an `AuthorizationRef` that holds [`ADMIN_RIGHT`] (the app obtains
    /// it with `AuthorizationCopyRights(.interactionAllowed | .extendRights)`, i.e. a password / Touch ID
    /// prompt drawn by SecurityAgent, which synthetic input cannot drive). Required for
    /// [`Request::requires_admin`] commands unless the peer is root (`sudo parabellum …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(flatten)]
    pub request: Request,
}

/// Authorization right registered by the daemon at startup (`AuthorizationRightSet`, rule
/// `authenticate-admin`, not shared) and required for protection-weakening commands.
pub const ADMIN_RIGHT: &str = "com.wldeus.parabellum.admin";

/// All commands. The doc comment of each variant names the type of `data` in the success response.
// `SetConfig` carries the whole config inline; requests are short-lived, boxing would only obscure the API.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// -> [`PingResponse`]
    Ping,
    /// -> [`StatusInfo`]
    Status,
    /// Start an on-demand scan. -> [`JobStarted`]
    Scan {
        paths: Vec<String>,
        #[serde(default = "default_true")]
        recursive: bool,
        /// Override `scan.clamav_on_demand` for this job.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        use_clamav: Option<bool>,
        /// Record verdicts only: no quarantine, alert or process action (benchmarks, false-positive
        /// audits of installed apps).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        report_only: bool,
    },
    /// -> `null`
    CancelScan { job_id: String },
    /// Recent jobs, newest first. -> `Vec<ScanJobSummary>`
    ListJobs {
        #[serde(default = "default_limit")]
        limit: u32,
    },
    /// -> [`ScanJobDetail`]
    GetJob { job_id: String },
    /// Newest first. -> `Vec<Alert>`
    ListAlerts {
        #[serde(default = "default_limit")]
        limit: u32,
        #[serde(default)]
        include_resolved: bool,
        /// Keyset pagination: only alerts older than this one (same `ts DESC, id DESC` order). The app
        /// loads one page at a time instead of everything at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_id: Option<i64>,
    },
    /// Full alert report, rendered by the daemon (one implementation for the app and the CLI). Dates are
    /// local days `YYYY-MM-DD` (`to` inclusive); none = everything. -> [`AlertExport`]
    ExportAlerts {
        #[serde(default)]
        format: AlertExportFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        /// Resolved and acknowledged alerts too (a full report: yes).
        #[serde(default = "default_true")]
        include_resolved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_severity: Option<Severity>,
        /// `fr` (default) or `en`: labels and headings.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lang: Option<String>,
    },
    /// Apply one of the alert's `actions`. -> [`Alert`] (updated)
    ResolveAlert { alert_id: i64, action: AlertAction },
    /// -> `Vec<QuarantineEntry>`
    ListQuarantine,
    /// Manually quarantine a file. -> [`QuarantineEntry`]
    QuarantinePath { path: String },
    /// Put a quarantined file back. `allow = true` also adds its hash to the local allowlist.
    /// -> `{"restored_path": String}`
    Restore {
        entry_id: String,
        #[serde(default)]
        allow: bool,
    },
    /// Permanently delete a quarantined file (explicit user action only). -> `null`
    DeleteQuarantined { entry_id: String },
    /// Record a false positive: hash goes to the local allowlist + FP log (weekly report). -> `null`
    ReportFalsePositive {
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// -> `Vec<PersistenceItem>`
    ListPersistence {
        #[serde(default)]
        only_new: bool,
    },
    /// Approve (keep) or remove (unload + quarantine) a persistence item. -> [`PersistenceItem`]
    SetPersistenceStatus {
        item_id: String,
        status: PersistenceStatus,
    },
    /// -> `Vec<DeviceInfo>`
    ListDevices {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<DeviceKind>,
    },
    /// -> [`DeviceInfo`]
    SetDeviceTrust {
        device_id: String,
        trust: DeviceTrust,
    },
    /// Runs in the background; completion is pushed as `update_finished`. -> [`JobStarted`]
    UpdateNow { target: UpdateTarget },
    /// -> `Vec<ComponentStatus>`
    ListComponents,
    /// Install (or reinstall) a managed component by name. -> [`JobStarted`]
    InstallComponent { name: String },
    /// -> `Vec<ComponentStatus>`
    SetComponentAutoUpdate { name: String, auto_update: bool },
    /// -> [`DnsStatus`]
    GetDns,
    /// -> [`DnsStatus`]
    SetDns { enabled: bool },
    /// Pause DNS blocking for `minutes` (1..=1440) without changing the configuration; 0 resumes now.
    /// Fail-safe: a daemon restart ends the pause. -> [`DnsStatus`]
    DnsPause { minutes: u32 },
    /// -> [`AdblockStatus`]
    AdblockStatus,
    /// -> [`Config`]
    GetConfig,
    /// Replace the whole config (validated). -> [`Config`]
    ///
    /// `base` (optional): the configuration the client edited (its last `get_config` / `set_config`
    /// answer, redacted as received). With it the daemon applies only the fields `config` changed
    /// relative to `base` onto its current configuration, so changes made meanwhile by the daemon (travel
    /// mode, trusted networks, "allow this domain") are not reverted by a stale snapshot. Without it,
    /// `config` replaces the whole configuration (CLI `config set`).
    SetConfig {
        config: Config,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<Config>,
    },
    /// Pause real-time protection for `minutes` (0 = resume now). -> [`StatusInfo`]
    SetProtection { paused_minutes: u32 },
    /// Daily report of `date` (`YYYY-MM-DD`), latest when absent. -> `Option<DailyReport>`
    DailyReport {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        date: Option<String>,
    },
    /// Newest first (30 days kept). -> `Vec<DailyReportSummary>`
    ListDailyReports {
        #[serde(default = "default_daily_limit")]
        limit: u32,
    },
    /// Build today's report now (replaces today's). -> [`DailyReport`]
    GenerateDailyReport,
    /// `week_offset` 0 = current week, 1 = last week… -> [`WeeklyReport`]
    WeeklyReport {
        #[serde(default)]
        week_offset: u32,
    },
    /// Re-scan files seen in the last `days` days with the current DB. -> [`JobStarted`]
    RetroHunt {
        #[serde(default = "default_retro_days")]
        days: u32,
    },
    /// Check this Mac for traces of mercenary spyware (Zero Breach Toolkit from the threat DB, run as the
    /// console user, read-only). Progress / end are pushed as `scan_progress` / `scan_finished` with
    /// origin `spyware`; matches become alerts. -> [`JobStarted`]
    SpywareScan,
    /// iPhone backups of the console user on this Mac (Finder / `idevicebackup2`, in
    /// `~/Library/Application Support/MobileSync/Backup`). -> `Vec<IphoneBackup>`
    IphoneBackups,
    /// Check one iPhone backup for spyware traces with MVT (Mobile Verification Toolkit, installed by the
    /// user, run as the console user) and the indicator sets of the threat DB. An encrypted backup is
    /// decrypted with `password` into a temporary folder deleted at the end; the password is kept in memory
    /// only. Progress / end are pushed as `scan_progress` / `scan_finished` with origin `iphone`; matches
    /// become alerts. -> [`JobStarted`]
    IphoneCheck {
        /// [`IphoneBackup::id`].
        backup_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    /// Scan the whole Mac (see `config::FullScanConfig`): administrator approval, as progress shows every
    /// path, other users' and protected folders included. One full scan at a time (`busy` otherwise);
    /// it runs next to the other scans. -> [`JobStarted`]
    FullScan {
        /// Override `full_scan.clamav` for this job.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        use_clamav: Option<bool>,
        /// Override `full_scan.external_volumes` for this job.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_volumes: Option<bool>,
    },
    /// macOS security settings (SIP, Gatekeeper, FileVault, firewall…). `refresh` re-runs the checks
    /// (at most every 30 s) instead of returning the last results. -> `Vec<PostureCheck>`
    Posture {
        #[serde(default)]
        refresh: bool,
    },
    // ----- VPN & networks -----
    /// -> [`VpnStatus`]
    VpnStatus,
    /// Bring the tunnel up now (manual override until `vpn_disconnect`). -> [`VpnStatus`]
    VpnConnect,
    /// Take the tunnel down (manual override until the next network change). Weakens protection when the
    /// mode wants it up: admin. -> [`VpnStatus`]
    VpnDisconnect,
    /// Import the VPN profile used by the sing-box backend: a share link (`ss://`, `vless://`, `vmess://`,
    /// `trojan://`, `hysteria2://` / `hy2://`, `tuic://`, `wireguard://`) or a WireGuard `.conf` text.
    /// Replaces the previous one. Admin (it decides where all traffic goes). -> [`VpnProfileInfo`]
    VpnImportProfile { profile: String },
    /// Forget the imported profile (disconnects). Admin. -> `null`
    VpnRemoveProfile,
    /// Run a leak test now (public IPv4/IPv6, DNS servers, kill switch). -> [`LeakTestResult`]
    VpnLeakTest,
    /// VPNs configured in macOS, for the external backend. -> `Vec<ExternalVpnService>`
    VpnListServices,
    /// VPN keys (USB keys sharing another computer's connection). Reveals labels and peer addresses.
    /// -> [`VpnKeyStatus`]
    VpnKeyStatus,
    /// Create a VPN key: the files to write on the USB key and its passphrase, returned once and stored
    /// nowhere (never log the answer). Admin. -> [`VpnKeyBundle`]
    VpnKeyCreate {
        label: String,
        /// Where the other computer reaches this Mac (`host[:port]`); empty: the home address.
        #[serde(default)]
        addresses: Vec<String>,
        /// Validity in days (default 1 for a one-time key, 90 otherwise; at most 365).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_days: Option<u32>,
        /// Exit (default) or guest; a guest key is always a one-time key.
        #[serde(default)]
        kind: VpnKeyKind,
        /// One-time key: the first successful connection uses it up.
        #[serde(default)]
        once: bool,
    },
    /// Revoke a key and cut its session. Admin. -> `null`
    VpnKeyRevoke { key_id: String },
    /// Choose a key as the VPN exit (`null`: none). Admin (it decides where all traffic goes).
    /// -> [`VpnStatus`]
    VpnKeyUse {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_id: Option<String>,
    },
    /// Networks seen, current first. -> `Vec<NetworkInfo>`
    ListNetworks,
    /// Trust (admin) or stop trusting a network (`gw:<router MAC>`). -> [`NetworkInfo`]
    SetNetworkTrust { network_id: String, trusted: bool },

    // ----- Behaviour guard & snapshots -----
    /// -> [`GuardStatus`]
    GuardStatus,
    /// APFS local snapshots of the data volume, newest first. -> `Vec<SnapshotInfo>`
    ListSnapshots,
    /// -> [`SnapshotInfo`]
    CreateSnapshot,
    /// Copy `path` (inside the console user's home) as it was in `snapshot` to
    /// `~/Parabellum-Restauration/<snapshot>/<path relative to home>`; nothing is overwritten. Admin.
    /// -> `{"restored_to": String}`
    RestoreFromSnapshot { snapshot: String, path: String },
    /// Delete the local snapshots taken at or after `since` (Unix time): after « Supprimer
    /// définitivement », they may still hold the deleted files. Older ones cannot. Admin (it also
    /// removes restore points, Parabellum's anti-ransomware ones included). -> [`SnapshotPurge`]
    PurgeSnapshots { since: i64 },

    // ----- Privacy -----
    /// The identity used for GDPR requests, masked unless `reveal` (admin). -> [`IdentityProfile`]
    PrivacyGetProfile {
        #[serde(default)]
        reveal: bool,
    },
    /// Admin. -> [`IdentityProfile`] (masked)
    PrivacySetProfile { profile: IdentityProfile },
    /// Brokers of the configured regions (signed list from the threat DB). -> `Vec<BrokerInfo>`
    PrivacyListBrokers,
    /// -> `Vec<RemovalRequest>`
    PrivacyListRequests,
    /// -> [`RemovalSummary`]
    PrivacySummary,
    /// Queue erasure requests to every broker of the configured regions (or only `broker_ids`) that has no
    /// open request. Sends in your name: admin. -> [`RemovalSummary`]
    PrivacyStartRemoval {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        broker_ids: Option<Vec<String>>,
    },
    /// Record what happened (draft sent, broker answered, web form done…). -> [`RemovalRequest`]
    PrivacyUpdateRequest {
        request_id: String,
        status: RemovalStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// The email to send for a request (first letter, or the reminder once overdue). Contains your identity:
    /// admin. -> [`MailDraft`]
    PrivacyDraft { request_id: String },
    /// Complaint text for the supervisory authority (CNIL) about an unanswered request. Contains your
    /// identity: admin. -> [`ComplaintDraft`]
    PrivacyComplaint { request_id: String },
    /// May this request's web form be filled, and with what? Ineligible: the refusal text (`bad_request`),
    /// before any approval is asked. Eligible: the plan contains your identity, so the daemon answers
    /// `auth_required` without administrator approval. -> [`FormPlan`]
    PrivacyFormPlan { request_id: String },
    /// What the app did with the plan the daemon issued (only that plan is accepted, once).
    /// -> [`FormReport`]
    PrivacyFormResult { result: FormResult },
    /// Web-form settings, counters and pause reason. -> `FormsFile` (pb-privacy)
    PrivacyFormsSettings,
    /// Turn form filling on (admin: it sends in your name) or off, and set per broker the data classes
    /// allowed on top of name and email. -> `FormsFile`
    PrivacySetFormsSettings {
        enabled: bool,
        #[serde(default)]
        allowed: BTreeMap<String, BTreeSet<DataClass>>,
    },
    /// Lift the pause set after failures or a page that left its verified origins. Admin. -> `FormsFile`
    PrivacyFormsResume,
    /// Mail agent state and the answers it handled (summaries of your mail: installed app / CLI only).
    /// -> [`MailAgentStatus`]
    MailAgentStatus,
    /// Run the mail agent now (still only while the Mac is idle and, if configured, on mains power: the
    /// run starts at the next idle moment). -> [`MailAgentStatus`]
    MailAgentRun,
    /// Run the mail agent right away, while you use the Mac and on battery too (Ollama and the model run
    /// in the foreground until the run ends). -> [`MailAgentStatus`]
    MailAgentRunNow,
    /// -> `Vec<BreachFinding>`
    BreachList,
    /// Check `breach.emails` now. -> `Vec<BreachFinding>`
    BreachCheckNow,
    /// Record that a leak is settled (password changed, account closed) or not. -> `Vec<BreachFinding>`
    BreachSetHandled {
        email: String,
        breach: String,
        handled: bool,
    },
    /// What can be found about you, from the state already stored: nothing is looked up.
    /// -> [`VisibilityReport`]
    VisibilityReport,
    /// -> `Vec<EmailAlias>`
    AliasList,
    /// Create a new alias (provider from `aliases`) labelled with what it is for. -> [`EmailAlias`]
    AliasCreate { label: String },

    /// Start receiving [`EventEnvelope`]s on this connection. -> `null`
    Subscribe,

    // ----- Intelligence -----
    /// Domain model, behavioural baseline and model inventory. -> [`IntelligenceStatus`]
    IntelStatus,
    /// Score one domain now (read-only, nothing recorded). -> [`DomainVerdictInfo`]
    IntelScoreDomain { domain: String },
    /// Never flag / block this domain again (removed from the ML blocklist). Admin. -> [`IntelligenceStatus`]
    IntelAllowDomain { domain: String },
    /// Add a reported anomaly to the baseline ("C'est normal"). Admin. -> [`IntelligenceStatus`]
    IntelMarkNormal { anomaly_id: String },
    /// Forget everything learnt and start a new learning period. Admin. -> [`IntelligenceStatus`]
    IntelResetBaseline,

    // ----- Local network (LAN inventory) -----
    /// Devices of the current network (or of the known network `network_id`) and the scan state.
    /// -> [`LanStatus`]
    LanStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_id: Option<String>,
    },
    /// Scan the current network now; progress and result are pushed as `lan` events. `active`: absent =
    /// the policy (active only on trusted, non-captive networks), `true` = active even on an untrusted
    /// network (the user asked), `false` = system caches only. -> [`LanStatus`]
    LanScan {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active: Option<bool>,
    },
    /// Rename a device (empty name = clear) and / or mark it known. Marking known hides it from the
    /// "unknown" list: admin. -> [`LanDevice`]
    LanSetDevice {
        network_id: String,
        mac: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trusted: Option<bool>,
    },
    /// Forget a device (reported as new if it comes back). -> `null`
    LanForgetDevice { network_id: String, mac: String },
    /// Check the 20 most common TCP ports of an online device of the current network (only on request).
    /// -> [`LanDevice`]
    LanPorts { mac: String },

    // ----- Permissions audit -----
    /// Privacy permissions (system and console-user TCC databases), resolved and risk-scored. `refresh`
    /// re-runs the audit (at most every 30 s). Reveals data macOS reserves to Full Disk Access holders:
    /// only for the installed app / CLI (mutating class). -> [`PermissionsReport`]
    PermissionsAudit {
        #[serde(default)]
        refresh: bool,
    },

    // ----- Travel mode -----
    /// -> [`TravelStatus`]
    TravelStatus,
    /// Harden for public Wi-Fi: VPN always on + kill switch, DNS blocking, firewall on + stealth (+ block all
    /// incoming if configured). The previous state is saved and restored by `travel_disable`. -> [`TravelStatus`]
    TravelEnable,
    /// Stricter level of travel mode (docs/HIGH-RISK.md): also refuses every incoming connection and turns on
    /// the strict USB protections. From travel mode, upgrades in place: `travel_disable` still restores the
    /// settings from before travel mode. -> [`TravelStatus`]
    HighRiskEnable,
    /// Put back what travel mode changed (settings you changed meanwhile are kept). Lowers protection:
    /// admin. -> [`TravelStatus`]
    TravelDisable,

    // ----- Panic button -----
    /// -> [`PanicStatus`]
    PanicStatus,
    /// Block all network traffic but loopback until restored or the Mac restarts. No password (it is an
    /// emergency), except from the CLI. An error means the network is not cut. -> [`PanicStatus`]
    PanicCutNetwork,
    /// Give the network back: admin. -> [`PanicStatus`]
    PanicRestoreNetwork,

    // ----- Tor mode -----
    /// Applications sent through Tor (docs/TOR-MODE.md). -> [`TorStatus`]
    TorStatus,
    /// Turn the mode on with the applications of the list, and DNS blocking if needed. Answers once the tunnel is
    /// open or everything has been undone: up to a minute, more if sing-box must be installed. -> [`TorStatus`]
    TorEnable,
    /// Turn the mode off: the applications connect directly again. Admin. -> [`TorStatus`]
    TorDisable,
    /// Add an application (absolute path of its bundle). While the mode is on, the network is cut for a few
    /// seconds. -> [`TorStatus`]
    TorAddApp { path: String },
    /// Remove an application, which connects directly again: admin. -> [`TorStatus`]
    TorRemoveApp { path: String },

    // ----- Mac identity traces -----
    /// Names the Mac gives on the network, Bonjour announcements, kind of Wi-Fi address (docs/IDENTITY.md).
    /// Reveals the names: only for the installed app / CLI (mutating class). -> [`IdentityStatus`]
    IdentityStatus,
    /// Replace the names of the Mac by "Mac" and, with `quiet_bonjour`, stop Bonjour announcements (after a
    /// restart). The previous values are saved for `identity_restore`. -> [`IdentityStatus`]
    IdentityMask {
        #[serde(default)]
        quiet_bonjour: bool,
    },
    /// Put back the values from before (a name you changed meanwhile is kept): admin. -> [`IdentityStatus`]
    IdentityRestore,

    // ----- Activity report (week / month / custom) -----
    /// `week` / `month`: `offset` 0 = current one, 1 = previous… `custom`: `from` → `to` (`YYYY-MM-DD`,
    /// inclusive, at most 400 days). -> [`ActivityReport`]
    Report {
        #[serde(default)]
        period: ReportPeriod,
        #[serde(default)]
        offset: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
    },
}

fn default_true() -> bool {
    true
}
fn default_limit() -> u32 {
    100
}
fn default_daily_limit() -> u32 {
    30
}
fn default_retro_days() -> u32 {
    30
}

impl Request {
    /// Commands that weaken protection or destroy data. They need **administrator approval**: either the
    /// peer runs as root (`sudo parabellum …`) or the envelope carries a valid `auth` for [`ADMIN_RIGHT`].
    /// Without it the daemon answers [`ErrorCode::AuthRequired`]. Rationale: the console user's own
    /// processes (malware included) can run the installed CLI, so "same uid + installed binary" is not
    /// enough to allow-list malware, pause protection, trust a BadUSB device, or change the config.
    pub fn requires_admin(&self) -> bool {
        match self {
            Request::Restore { .. }
            | Request::DeleteQuarantined { .. }
            | Request::ReportFalsePositive { .. }
            | Request::SetConfig { .. }
            | Request::QuarantinePath { .. }
            | Request::SetPersistenceStatus { .. }
            | Request::FullScan { .. } => true,
            Request::VpnDisconnect
            | Request::VpnImportProfile { .. }
            | Request::VpnRemoveProfile
            | Request::VpnKeyCreate { .. }
            | Request::VpnKeyRevoke { .. }
            | Request::VpnKeyUse { .. }
            | Request::RestoreFromSnapshot { .. }
            | Request::PurgeSnapshots { .. }
            | Request::PrivacySetProfile { .. }
            | Request::PrivacyDraft { .. }
            | Request::PrivacyComplaint { .. }
            | Request::PrivacyFormsResume
            | Request::PrivacyStartRemoval { .. } => true,
            // Stopping is always possible; nothing is filled while it is off.
            Request::PrivacySetFormsSettings { enabled, .. } => *enabled,
            // Intelligence: allow-listing and teaching the baseline weaken detection.
            Request::IntelAllowDomain { .. }
            | Request::IntelMarkNormal { .. }
            | Request::IntelResetBaseline => true,
            Request::SetNetworkTrust { trusted, .. } => *trusted,
            Request::LanSetDevice { trusted, .. } => *trusted == Some(true),
            // ----- Travel mode -----
            Request::TravelDisable => true,
            Request::PanicRestoreNetwork => true,
            // ----- Tor mode -----
            Request::TorDisable | Request::TorRemoveApp { .. } => true,
            // ----- Mac identity traces -----
            Request::IdentityRestore => true,
            Request::PrivacyGetProfile { reveal } => *reveal,
            Request::SetDns { enabled } => !enabled,
            Request::DnsPause { minutes } => *minutes > 0,
            Request::SetProtection { paused_minutes } => *paused_minutes > 0,
            Request::SetDeviceTrust { trust, .. } => *trust != DeviceTrust::Blocked,
            Request::SetComponentAutoUpdate { auto_update, .. } => !auto_update,
            Request::ResolveAlert { action, .. } => matches!(
                action,
                AlertAction::Allow
                    | AlertAction::Restore
                    | AlertAction::TrustDevice
                    | AlertAction::ApprovePersistence
                    | AlertAction::RemovePersistence
                    | AlertAction::ReportFalsePositive
                    | AlertAction::ResumeProcess
                    | AlertAction::TrustNetwork
                    | AlertAction::AllowDomain
                    | AlertAction::MarkNormal
                    | AlertAction::TrustLanDevice
            ),
            _ => false,
        }
    }

    /// What the installed CLI may only do as root (`sudo`) or with administrator approval, while the app
    /// may do it directly. Any program of the user (malware included) can start the CLI, so the CLI alone
    /// must not hide alerts, stop scans, read personal data the daemon gathered with root rights
    /// (TCC database, mail-agent summaries, LAN and browsing history, findings paths), make the daemon
    /// install / run third-party software (audit IPC-1), or cut the network (the Tor mode does, for a while).
    pub fn cli_needs_admin(&self) -> bool {
        matches!(
            self,
            Request::CancelScan { .. }
                | Request::ResolveAlert { .. }
                | Request::ExportAlerts { .. }
                | Request::GetJob { .. }
                | Request::IntelStatus
                | Request::LanStatus { .. }
                | Request::LanPorts { .. }
                | Request::Report { .. }
                | Request::DailyReport { .. }
                | Request::ListDailyReports { .. }
                | Request::PermissionsAudit { .. }
                | Request::MailAgentStatus
                | Request::MailAgentRunNow
                | Request::PrivacyListRequests
                | Request::PrivacyFormPlan { .. }
                | Request::PrivacyFormResult { .. }
                | Request::PrivacyFormsSettings
                | Request::PrivacySetFormsSettings { .. }
                | Request::BreachList
                | Request::BreachSetHandled { .. }
                | Request::VisibilityReport
                | Request::AliasList
                | Request::InstallComponent { .. }
                | Request::VpnKeyStatus
                | Request::PanicCutNetwork
                | Request::TorEnable
                | Request::TorAddApp { .. }
                // ----- Mac identity traces -----
                | Request::IdentityMask { .. }
                // Refuses incoming connections and blocks devices.
                | Request::HighRiskEnable
        )
    }

    /// Commands that change state, or reveal personal data (browsing / LAN history: `IntelStatus`,
    /// `LanStatus`, `Report`, `PermissionsAudit`): they need the peer to be the installed app/CLI of the
    /// console user or root. Everything else is readable by any local process of an admin-group user
    /// (`ListJobs` / `ListAlerts` / `ListQuarantine` without paths or details, audit IPC-8).
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Request::Ping
                | Request::Status
                | Request::ListJobs { .. }
                | Request::ListAlerts { .. }
                | Request::ListQuarantine
                | Request::ListPersistence { .. }
                | Request::ListDevices { .. }
                | Request::ListComponents
                | Request::GetDns
                | Request::AdblockStatus
                | Request::GetConfig
                | Request::WeeklyReport { .. }
                | Request::Posture { .. }
                | Request::Subscribe
                | Request::VpnStatus
                | Request::VpnListServices
                | Request::ListNetworks
                | Request::GuardStatus
                | Request::ListSnapshots
                | Request::PrivacyGetProfile { reveal: false }
                | Request::PrivacyListBrokers
                | Request::PrivacySummary
                | Request::IphoneBackups
                | Request::IntelScoreDomain { .. }
                // ----- Travel mode -----
                | Request::TravelStatus
                | Request::PanicStatus
                | Request::TorStatus
        )
    }
}

/// Replaces a path or a free text hidden from an untrusted peer (audit IPC-8). Such a peer gets no
/// event carrying them either (IPC-2); the lists keep ids, dates, states and counters.
pub const HIDDEN: &str = "[masqué]";

/// Scan job as listed to an untrusted peer: no scanned path.
pub fn hide_job(j: ScanJobSummary) -> ScanJobSummary {
    // Every field is named, here and below: a new one must be classified to compile.
    let ScanJobSummary {
        job_id,
        origin,
        paths,
        state,
        started_at,
        finished_at,
        files_scanned,
        bytes_scanned,
        threats,
        errors,
        current_path: _,
    } = j;
    ScanJobSummary {
        job_id,
        origin,
        paths: if paths.is_empty() {
            paths
        } else {
            vec![HIDDEN.into()]
        },
        state,
        started_at,
        finished_at,
        files_scanned,
        bytes_scanned,
        threats,
        errors,
        current_path: None,
    }
}

/// Alert as listed to an untrusted peer: title and message quote paths, devices, networks or addresses.
pub fn hide_alert(a: Alert) -> Alert {
    // Every field is named: a new one must be classified here to compile.
    let Alert {
        id,
        ts,
        kind,
        severity,
        title: _,
        message: _,
        path: _,
        sha256: _,
        device_id: _,
        persistence_id: _,
        quarantine_id,
        status,
        actions,
        process_pid: _,
        process_path: _,
        process_started_at: _,
        network_id: _,
        open_section: _,
    } = a;
    Alert {
        id,
        ts,
        kind,
        severity,
        title: HIDDEN.into(),
        message: HIDDEN.into(),
        path: None,
        sha256: None,
        device_id: None,
        persistence_id: None,
        quarantine_id,
        status,
        actions,
        process_pid: None,
        process_path: None,
        process_started_at: None,
        network_id: None,
        open_section: None,
    }
}

/// VPN status as shown to an untrusted peer. A VPN key exit carries the key's name (chosen by the
/// user) and the address of the computer that shares its connection; messages name the key, even once
/// it is no longer the exit.
pub fn hide_vpn_status(s: VpnStatus) -> VpnStatus {
    let mut s = s;
    let key = s.profile.as_ref().is_some_and(|p| p.protocol == "vpn_key");
    if let Some(p) = s.profile.as_mut().filter(|_| key) {
        p.name = HIDDEN.into();
        p.server = HIDDEN.into();
    }
    if s.message
        .as_ref()
        .is_some_and(|m| key || m.contains("clé VPN"))
    {
        s.message = Some(HIDDEN.into());
    }
    // Always: the result outlives the exit it was measured through.
    s.last_leak_test = s.last_leak_test.map(hide_leak_test);
    s
}

/// Tor mode as shown to an untrusted peer: neither the applications nor the programs they start.
pub fn hide_tor_status(s: TorStatus) -> TorStatus {
    let TorStatus {
        enabled,
        state,
        percent,
        apps,
        uncovered,
        message,
    } = s;
    let apps = apps.into_iter().map(|a| {
        let TorAppInfo {
            path: _,
            name: _,
            uses_webkit: _,
            missing: _,
        } = a;
        TorAppInfo {
            path: HIDDEN.into(),
            name: HIDDEN.into(),
            ..Default::default()
        }
    });
    let uncovered = uncovered.into_iter().map(|u| {
        let TorUncovered { app: _, path: _ } = u;
        TorUncovered {
            app: HIDDEN.into(),
            path: HIDDEN.into(),
        }
    });
    TorStatus {
        enabled,
        state,
        percent,
        apps: apps.collect(),
        uncovered: uncovered.collect(),
        // May quote an application or a VPN.
        message: message.map(|_| HIDDEN.into()),
    }
}

/// Leak test as shown to an untrusted peer: no public address, neither that of the exit nor that of
/// the user's own network.
pub fn hide_leak_test(t: LeakTestResult) -> LeakTestResult {
    let LeakTestResult {
        ts,
        ok,
        vpn_connected,
        public_ipv4: _,
        public_ipv6: _,
        home_ipv4: _,
        dns_servers,
        checks,
    } = t;
    let checks = checks
        .into_iter()
        .map(|c| {
            let LeakCheck { id, ok, detail } = c;
            let detail = if id.starts_with("ipv") {
                HIDDEN.into()
            } else {
                detail
            };
            LeakCheck { id, ok, detail }
        })
        .collect();
    LeakTestResult {
        ts,
        ok,
        vpn_connected,
        public_ipv4: None,
        public_ipv6: None,
        home_ipv4: None,
        dns_servers,
        checks,
    }
}

/// Quarantine entry as listed to an untrusted peer: no original path, hash or detection details.
/// Entries of removed persistence items (`reason == "persistence"`) also lose their detection names:
/// those stored by earlier versions quote the item's label or path.
pub fn hide_quarantine_entry(e: QuarantineEntry) -> QuarantineEntry {
    let QuarantineEntry {
        id,
        original_path: _,
        sha256: _,
        size,
        detections,
        quarantined_at,
        owner_uid,
        owner_gid,
        mode,
        reason,
    } = e;
    let hide_name = reason == "persistence";
    let detections = detections
        .into_iter()
        .map(|d| {
            let Detection {
                engine,
                name,
                severity,
                confidence,
                details: _,
            } = d;
            Detection {
                engine,
                name: if hide_name { HIDDEN.into() } else { name },
                severity,
                confidence,
                details: None,
            }
        })
        .collect();
    QuarantineEntry {
        id,
        original_path: HIDDEN.into(),
        sha256: String::new(),
        size,
        detections,
        quarantined_at,
        owner_uid,
        owner_gid,
        mode,
        reason,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingResponse {
    pub version: String,
    pub protocol: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobStarted {
    pub job_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    NotFound,
    PermissionDenied,
    /// The command needs administrator approval (see [`Request::requires_admin`]): retry with `auth`
    /// (app) or with `sudo` (CLI).
    AuthRequired,
    Busy,
    Unavailable,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
}

impl IpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl ResponseEnvelope {
    pub fn ok<T: Serialize>(id: u64, data: &T) -> Self {
        match serde_json::to_value(data) {
            Ok(v) => Self {
                id,
                ok: true,
                data: if v.is_null() { None } else { Some(v) },
                error: None,
            },
            Err(e) => Self::err(id, IpcError::new(ErrorCode::Internal, e.to_string())),
        }
    }
    pub fn ok_empty(id: u64) -> Self {
        Self {
            id,
            ok: true,
            data: None,
            error: None,
        }
    }
    pub fn err(id: u64, error: IpcError) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(error),
        }
    }
    /// Decode `data` into the type documented for the request.
    pub fn into_result<T: serde::de::DeserializeOwned>(self) -> Result<T, IpcError> {
        if !self.ok {
            return Err(self
                .error
                .unwrap_or(IpcError::new(ErrorCode::Internal, "unknown error")));
        }
        serde_json::from_value(self.data.unwrap_or(serde_json::Value::Null))
            .map_err(|e| IpcError::new(ErrorCode::Internal, format!("bad response payload: {e}")))
    }
}

/// Events pushed to subscribed clients.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum DaemonEvent {
    Alert(Alert),
    /// Sent at most every 500 ms per running job.
    ScanProgress(ScanJobSummary),
    ScanFinished(ScanJobSummary),
    StatusChanged(StatusInfo),
    Device(DeviceEvent),
    UpdateFinished(UpdateResult),
    Component(ComponentStatus),
    Quarantined(QuarantineEntry),
    /// VPN state, kill switch, current network or leak test changed.
    Vpn(VpnStatus),
    /// Tor mode: state, progress, applications or uncovered programs changed.
    Tor(TorStatus),
    /// LAN scan progress / result.
    Lan(LanStatus),
    /// A daily report was built (the app notifies with the key points).
    DailyReport(DailyReportSummary),
}

/// Alias kept for documentation symmetry with the module docs.
pub type EventEnvelope = DaemonEvent;

/// A line received by a client: response or event.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Event(DaemonEvent),
    Response(ResponseEnvelope),
}

/// Serialize a message as one `\n`-terminated JSON line.
pub fn encode_line<T: Serialize>(msg: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut v = serde_json::to_vec(msg)?;
    v.push(b'\n');
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let r = RequestEnvelope {
            id: 7,
            auth: None,
            request: Request::Scan {
                paths: vec!["/tmp".into()],
                recursive: true,
                use_clamav: None,
                report_only: false,
            },
        };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(
            s,
            r#"{"id":7,"cmd":"scan","paths":["/tmp"],"recursive":true}"#
        );
        let back: RequestEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn unit_request_and_defaults() {
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":1,"cmd":"status"}"#).unwrap();
        assert_eq!(r.request, Request::Status);
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":2,"cmd":"list_alerts"}"#).unwrap();
        assert_eq!(
            r.request,
            Request::ListAlerts {
                limit: 100,
                include_resolved: false,
                before_id: None,
            }
        );
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":3,"cmd":"scan","paths":["/a"]}"#).unwrap();
        assert!(matches!(
            r.request,
            Request::Scan {
                recursive: true,
                ..
            }
        ));
    }

    #[test]
    fn admin_classification() {
        assert!(Request::Restore {
            entry_id: "x".into(),
            allow: false
        }
        .requires_admin());
        assert!(Request::SetDns { enabled: false }.requires_admin());
        assert!(!Request::SetDns { enabled: true }.requires_admin());
        assert!(Request::DnsPause { minutes: 10 }.requires_admin());
        assert!(!Request::DnsPause { minutes: 0 }.requires_admin());
        assert!(Request::DnsPause { minutes: 10 }.is_mutating());
        assert!(!Request::SetProtection { paused_minutes: 0 }.requires_admin());
        assert!(Request::SetProtection { paused_minutes: 10 }.requires_admin());
        assert!(!Request::SetDeviceTrust {
            device_id: "d".into(),
            trust: DeviceTrust::Blocked
        }
        .requires_admin());
        assert!(Request::SetDeviceTrust {
            device_id: "d".into(),
            trust: DeviceTrust::Trusted
        }
        .requires_admin());
        assert!(!Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::Quarantine
        }
        .requires_admin());
        assert!(Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::Allow
        }
        .requires_admin());
        assert!(!Request::Scan {
            paths: vec![],
            recursive: true,
            use_clamav: None,
            report_only: false,
        }
        .requires_admin());
        // auth travels next to id/cmd and is omitted when absent
        let e = RequestEnvelope {
            id: 1,
            auth: Some("QUJD".into()),
            request: Request::GetConfig,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(s, r#"{"id":1,"auth":"QUJD","cmd":"get_config"}"#);
        assert_eq!(serde_json::from_str::<RequestEnvelope>(&s).unwrap(), e);
    }

    #[test]
    fn spyware_and_posture_requests() {
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":1,"cmd":"spyware_scan"}"#).unwrap();
        assert_eq!(r.request, Request::SpywareScan);
        assert!(!Request::SpywareScan.requires_admin());
        assert!(Request::SpywareScan.is_mutating());
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":3,"cmd":"full_scan"}"#).unwrap();
        assert_eq!(
            r.request,
            Request::FullScan {
                use_clamav: None,
                external_volumes: None
            }
        );
        assert!(r.request.requires_admin());
        assert!(r.request.is_mutating());
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":2,"cmd":"posture"}"#).unwrap();
        assert_eq!(r.request, Request::Posture { refresh: false });
        assert!(!r.request.is_mutating());
        assert!(!r.request.requires_admin());
    }

    #[test]
    fn vpn_key_requests() {
        let parse = |s: &str| serde_json::from_str::<RequestEnvelope>(s).unwrap().request;
        let status = parse(r#"{"id":1,"cmd":"vpn_key_status"}"#);
        assert_eq!(status, Request::VpnKeyStatus);
        assert!(!status.requires_admin() && status.cli_needs_admin() && status.is_mutating());
        let create = parse(r#"{"id":2,"cmd":"vpn_key_create","label":"Bureau"}"#);
        assert_eq!(
            create,
            Request::VpnKeyCreate {
                label: "Bureau".into(),
                addresses: vec![],
                expires_days: None,
                kind: VpnKeyKind::Exit,
                once: false
            }
        );
        assert_eq!(
            parse(
                r#"{"id":3,"cmd":"vpn_key_create","label":"b","addresses":["h:1"],"expires_days":7}"#
            ),
            Request::VpnKeyCreate {
                label: "b".into(),
                addresses: vec!["h:1".into()],
                expires_days: Some(7),
                kind: VpnKeyKind::Exit,
                once: false
            }
        );
        assert_eq!(
            parse(r#"{"id":3,"cmd":"vpn_key_create","label":"b","kind":"guest","once":true}"#),
            Request::VpnKeyCreate {
                label: "b".into(),
                addresses: vec![],
                expires_days: None,
                kind: VpnKeyKind::Guest,
                once: true
            }
        );
        // `key_id`, not `id`: `id` is the request number of the envelope.
        let revoke = parse(r#"{"id":4,"cmd":"vpn_key_revoke","key_id":"0123abcd"}"#);
        assert_eq!(
            revoke,
            Request::VpnKeyRevoke {
                key_id: "0123abcd".into()
            }
        );
        let off = parse(r#"{"id":5,"cmd":"vpn_key_use"}"#);
        assert_eq!(off, Request::VpnKeyUse { key_id: None });
        assert_eq!(
            parse(r#"{"id":6,"cmd":"vpn_key_use","key_id":"0123abcd"}"#),
            Request::VpnKeyUse {
                key_id: Some("0123abcd".into())
            }
        );
        for r in [create, revoke, off] {
            assert!(r.requires_admin() && r.is_mutating(), "{r:?}");
        }
    }

    #[test]
    fn vpn_key_names_are_hidden_from_untrusted_peers() {
        let status = |protocol: &str, message: &str| VpnStatus {
            profile: Some(VpnProfileInfo {
                name: "Chez Alice".into(),
                protocol: protocol.into(),
                server: "203.0.113.7".into(),
                port: 17080,
                transport: None,
                imported_at: 0,
                warnings: vec![],
            }),
            message: Some(message.into()),
            ..Default::default()
        };
        for message in [
            "en attente de la clé VPN « Chez Alice »",
            "la clé VPN « Chez Alice » a expiré : choisissez une autre sortie",
        ] {
            let h = hide_vpn_status(status("vpn_key", message));
            let json = serde_json::to_string(&h).unwrap();
            assert!(
                !json.contains("Alice") && !json.contains("203.0.113.7"),
                "{json}"
            );
        }
        // Once revoked, the key is no longer the profile but the message still names it.
        let h = hide_vpn_status(status(
            "vless",
            "la clé VPN « Chez Alice » a été révoquée ou n'est plus la sortie choisie",
        ));
        assert_eq!(h.message.as_deref(), Some(HIDDEN));
        let mut other = status("vless", "connexion impossible");
        assert_eq!(hide_vpn_status(other.clone()), other);
        // A leak test made through a key gives the address of the computer that shares its connection.
        let check = |id: &str, detail: &str| LeakCheck {
            id: id.into(),
            ok: true,
            detail: detail.into(),
        };
        other.last_leak_test = Some(LeakTestResult {
            ts: 1,
            ok: true,
            vpn_connected: true,
            public_ipv4: Some("198.51.100.4".into()),
            public_ipv6: Some("2001:db8::4".into()),
            home_ipv4: Some("198.51.100.5".into()),
            dns_servers: vec!["127.0.0.1".into()],
            checks: vec![
                check("ipv4", "Adresse publique 198.51.100.4"),
                check("ipv6", "Adresse publique 2001:db8::4"),
                check("dns", "DNS local"),
            ],
        });
        let json = serde_json::to_string(&hide_vpn_status(other)).unwrap();
        assert!(
            !json.contains("198.51.100")
                && !json.contains("2001:db8")
                && json.contains("DNS local"),
            "{json}"
        );
    }

    #[test]
    fn protection_requests() {
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":1,"cmd":"vpn_import_profile","profile":"ss://x"}"#)
                .unwrap();
        assert!(r.request.requires_admin() && r.request.is_mutating());
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":2,"cmd":"privacy_get_profile"}"#).unwrap();
        assert_eq!(r.request, Request::PrivacyGetProfile { reveal: false });
        assert!(!r.request.requires_admin() && !r.request.is_mutating());
        let reveal = Request::PrivacyGetProfile { reveal: true };
        assert!(reveal.requires_admin() && reveal.is_mutating());
        assert!(Request::SetNetworkTrust {
            network_id: "gw:00:11:22:33:44:55".into(),
            trusted: true
        }
        .requires_admin());
        assert!(!Request::SetNetworkTrust {
            network_id: "gw:00:11:22:33:44:55".into(),
            trusted: false
        }
        .requires_admin());
        assert!(!Request::VpnConnect.requires_admin() && Request::VpnConnect.is_mutating());
        assert!(Request::VpnDisconnect.requires_admin());
        assert!(!Request::VpnStatus.is_mutating());
        assert!(Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::ResumeProcess
        }
        .requires_admin());
        assert!(!Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::KillProcess
        }
        .requires_admin());
        let r: RequestEnvelope = serde_json::from_str(
            r#"{"id":3,"cmd":"privacy_update_request","request_id":"r","status":"completed"}"#,
        )
        .unwrap();
        assert!(matches!(
            r.request,
            Request::PrivacyUpdateRequest {
                status: RemovalStatus::Completed,
                note: None,
                ..
            }
        ));
        // Web forms: turning it on or lifting a pause needs approval, turning it off never does.
        let r: RequestEnvelope = serde_json::from_str(
            r#"{"id":4,"cmd":"privacy_set_forms_settings","enabled":true,"allowed":{"acme":["phone"]}}"#,
        )
        .unwrap();
        assert!(r.request.requires_admin() && r.request.cli_needs_admin());
        let off = Request::PrivacySetFormsSettings {
            enabled: false,
            allowed: BTreeMap::new(),
        };
        assert!(!off.requires_admin() && off.is_mutating());
        assert!(Request::PrivacyFormsResume.requires_admin());
        // Sites where you have an account, and hiding one of them.
        for r in [
            r#"{"id":5,"cmd":"visibility_report"}"#,
            r#"{"id":6,"cmd":"breach_set_handled","email":"a@b.fr","breach":"Shop","handled":true}"#,
        ] {
            let r: RequestEnvelope = serde_json::from_str(r).unwrap();
            assert!(r.request.is_mutating() && r.request.cli_needs_admin());
            assert!(!r.request.requires_admin());
        }
        // Identity and broker names: installed app only, never any local process or the CLI alone.
        let plan = Request::PrivacyFormPlan {
            request_id: "r".into(),
        };
        assert!(plan.is_mutating() && plan.cli_needs_admin());
        assert!(
            Request::PrivacyFormsSettings.is_mutating()
                && Request::PrivacyFormsSettings.cli_needs_admin()
        );
        let line = String::from_utf8(encode_line(&DaemonEvent::Vpn(VpnStatus::default())).unwrap())
            .unwrap();
        assert!(line.starts_with(r#"{"event":"vpn","data":{"#));
    }

    #[test]
    fn intelligence_requests() {
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":1,"cmd":"intel_status"}"#).unwrap();
        assert_eq!(r.request, Request::IntelStatus);
        // Flagged domains = browsing history: installed app/CLI only (v2-new review #7).
        assert!(r.request.is_mutating() && !r.request.requires_admin());
        for req in [
            Request::LanStatus { network_id: None },
            Request::Report {
                period: ReportPeriod::Month,
                offset: 0,
                from: None,
                to: None,
            },
        ] {
            assert!(req.is_mutating() && !req.requires_admin(), "{req:?}");
        }
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":2,"cmd":"intel_score_domain","domain":"a.b"}"#).unwrap();
        assert!(!r.request.is_mutating() && !r.request.requires_admin());
        for req in [
            Request::IntelAllowDomain {
                domain: "a.b".into(),
            },
            Request::IntelMarkNormal {
                anomaly_id: "x".into(),
            },
            Request::IntelResetBaseline,
        ] {
            assert!(req.is_mutating() && req.requires_admin(), "{req:?}");
        }
        for action in [AlertAction::AllowDomain, AlertAction::MarkNormal] {
            assert!(Request::ResolveAlert {
                alert_id: 1,
                action
            }
            .requires_admin());
        }
        assert_eq!(
            serde_json::to_string(&AlertAction::MarkNormal).unwrap(),
            "\"mark_normal\""
        );
    }

    #[test]
    fn lan_and_permissions_requests() {
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":1,"cmd":"lan_status"}"#).unwrap();
        assert_eq!(r.request, Request::LanStatus { network_id: None });
        assert!(
            r.request.is_mutating() && !r.request.requires_admin(),
            "installed app/CLI only"
        );
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":2,"cmd":"lan_scan"}"#).unwrap();
        assert_eq!(r.request, Request::LanScan { active: None });
        assert!(r.request.is_mutating() && !r.request.requires_admin());
        let set = |trusted| Request::LanSetDevice {
            network_id: "gw:00:11:22:33:44:55".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            name: None,
            trusted,
        };
        assert!(set(Some(true)).requires_admin());
        assert!(!set(Some(false)).requires_admin() && !set(None).requires_admin());
        assert!(set(None).is_mutating());
        let s = serde_json::to_string(&RequestEnvelope {
            id: 3,
            auth: None,
            request: set(None),
        })
        .unwrap();
        assert_eq!(
            s,
            r#"{"id":3,"cmd":"lan_set_device","network_id":"gw:00:11:22:33:44:55","mac":"aa:bb:cc:dd:ee:ff"}"#
        );
        assert!(Request::LanPorts { mac: "x".into() }.is_mutating());
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":4,"cmd":"permissions_audit"}"#).unwrap();
        assert_eq!(r.request, Request::PermissionsAudit { refresh: false });
        assert!(r.request.is_mutating() && !r.request.requires_admin());
        assert!(Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::TrustLanDevice
        }
        .requires_admin());
        let line = String::from_utf8(encode_line(&DaemonEvent::Lan(LanStatus::default())).unwrap())
            .unwrap();
        assert!(line.starts_with(r#"{"event":"lan","data":{"#));
    }

    #[test]
    fn travel_requests() {
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":1,"cmd":"travel_status"}"#).unwrap();
        assert_eq!(r.request, Request::TravelStatus);
        assert!(!r.request.is_mutating() && !r.request.requires_admin());
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":2,"cmd":"travel_enable"}"#).unwrap();
        assert!(r.request.is_mutating() && !r.request.requires_admin());
        // No approval for the app (it only raises protection), but any program can start the CLI.
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":4,"cmd":"high_risk_enable"}"#).unwrap();
        assert_eq!(r.request, Request::HighRiskEnable);
        assert!(r.request.is_mutating() && !r.request.requires_admin());
        assert!(r.request.cli_needs_admin() && !Request::TravelEnable.cli_needs_admin());
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":3,"cmd":"travel_disable"}"#).unwrap();
        assert!(r.request.is_mutating() && r.request.requires_admin());
        assert!(!Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::EnableTravelMode
        }
        .requires_admin());
        assert_eq!(
            serde_json::to_string(&AlertAction::EnableTravelMode).unwrap(),
            "\"enable_travel_mode\""
        );
    }

    // ----- Mac identity traces -----
    #[test]
    fn identity_requests() {
        let parse = |s: &str| serde_json::from_str::<RequestEnvelope>(s).unwrap().request;
        let status = parse(r#"{"id":1,"cmd":"identity_status"}"#);
        assert_eq!(status, Request::IdentityStatus);
        // Reveals the names: not in the class any local process may read.
        assert!(status.is_mutating() && !status.requires_admin() && !status.cli_needs_admin());
        let mask = parse(r#"{"id":2,"cmd":"identity_mask"}"#);
        assert_eq!(
            mask,
            Request::IdentityMask {
                quiet_bonjour: false
            }
        );
        assert!(mask.is_mutating() && !mask.requires_admin() && mask.cli_needs_admin());
        assert_eq!(
            parse(r#"{"id":3,"cmd":"identity_mask","quiet_bonjour":true}"#),
            Request::IdentityMask {
                quiet_bonjour: true
            }
        );
        let restore = parse(r#"{"id":4,"cmd":"identity_restore"}"#);
        assert_eq!(restore, Request::IdentityRestore);
        assert!(restore.is_mutating() && restore.requires_admin());
        // Nothing missing may look like protection.
        let s: IdentityStatus = serde_json::from_str(r#"{"active":false}"#).unwrap();
        assert_eq!(s, IdentityStatus::default());
        assert_eq!(s.wifi, WifiAddressState::Unknown);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["wifi"], "unknown");
        for k in [
            "since",
            "computer_name",
            "bonjour_quiet",
            "wired",
            "message",
        ] {
            assert!(v.get(k).is_none(), "{k}");
        }
    }

    #[test]
    fn panic_requests() {
        let parse = |cmd: &str| -> Request {
            let line = format!(r#"{{"id":1,"cmd":"{cmd}"}}"#);
            serde_json::from_str::<RequestEnvelope>(&line)
                .unwrap()
                .request
        };
        let class = |r: &Request| (r.is_mutating(), r.requires_admin(), r.cli_needs_admin());
        let status = parse("panic_status");
        assert_eq!(status, Request::PanicStatus);
        assert_eq!(class(&status), (false, false, false));
        // No password from the app, but any program can start the CLI.
        let cut = parse("panic_cut_network");
        assert_eq!(cut, Request::PanicCutNetwork);
        assert_eq!(class(&cut), (true, false, true));
        let restore = parse("panic_restore_network");
        assert_eq!(restore, Request::PanicRestoreNetwork);
        assert!(restore.is_mutating() && restore.requires_admin());

        let json = |s: &PanicStatus| serde_json::to_string(s).unwrap();
        assert_eq!(json(&PanicStatus::default()), r#"{"network_cut":false}"#);
        let on = PanicStatus {
            network_cut: true,
            since: Some(1_800_000_000),
        };
        assert_eq!(json(&on), r#"{"network_cut":true,"since":1800000000}"#);
        assert_eq!(
            serde_json::from_str::<PanicStatus>("{}").unwrap(),
            PanicStatus::default()
        );
    }

    #[test]
    fn tor_requests() {
        let parse = |s: &str| serde_json::from_str::<RequestEnvelope>(s).unwrap().request;
        let class = |r: &Request| (r.is_mutating(), r.requires_admin(), r.cli_needs_admin());
        let path = || "/Applications/Firefox.app".to_string();
        for (line, request, expected) in [
            (
                r#"{"id":1,"cmd":"tor_status"}"#,
                Request::TorStatus,
                (false, false, false),
            ),
            (
                r#"{"id":1,"cmd":"tor_enable"}"#,
                Request::TorEnable,
                (true, false, true),
            ),
            // What weakens the protection needs an administrator.
            (
                r#"{"id":1,"cmd":"tor_disable"}"#,
                Request::TorDisable,
                (true, true, false),
            ),
            (
                r#"{"id":1,"cmd":"tor_add_app","path":"/Applications/Firefox.app"}"#,
                Request::TorAddApp { path: path() },
                (true, false, true),
            ),
            (
                r#"{"id":1,"cmd":"tor_remove_app","path":"/Applications/Firefox.app"}"#,
                Request::TorRemoveApp { path: path() },
                (true, true, false),
            ),
        ] {
            assert_eq!(parse(line), request);
            assert_eq!(class(&request), expected, "{line}");
        }
        let event = serde_json::to_value(DaemonEvent::Tor(TorStatus::default())).unwrap();
        assert_eq!(event["event"], "tor");
        assert_eq!(event["data"]["state"], "off");
    }

    #[test]
    fn report_request() {
        let r: RequestEnvelope =
            serde_json::from_str(r#"{"id":1,"cmd":"report","period":"month","offset":1}"#).unwrap();
        assert_eq!(
            r.request,
            Request::Report {
                period: ReportPeriod::Month,
                offset: 1,
                from: None,
                to: None
            }
        );
        assert!(
            r.request.is_mutating() && !r.request.requires_admin(),
            "installed app/CLI only"
        );
        let r: RequestEnvelope = serde_json::from_str(r#"{"id":2,"cmd":"report"}"#).unwrap();
        assert!(matches!(
            r.request,
            Request::Report {
                period: ReportPeriod::Week,
                offset: 0,
                ..
            }
        ));
        let s = serde_json::to_string(&Request::Report {
            period: ReportPeriod::Custom,
            offset: 0,
            from: Some("2026-10-01".into()),
            to: Some("2026-10-15".into()),
        })
        .unwrap();
        assert_eq!(
            s,
            r#"{"cmd":"report","period":"custom","offset":0,"from":"2026-10-01","to":"2026-10-15"}"#
        );
    }

    #[test]
    fn mutating_classification() {
        assert!(!Request::Status.is_mutating());
        assert!(Request::SetDns { enabled: true }.is_mutating());
        assert!(Request::Restore {
            entry_id: "x".into(),
            allow: false
        }
        .is_mutating());
    }

    #[test]
    fn server_messages_disambiguate() {
        let ev = DaemonEvent::ScanFinished(ScanJobSummary {
            job_id: "j".into(),
            origin: ScanOrigin::Manual,
            paths: vec![],
            state: JobState::Finished,
            started_at: 1,
            finished_at: Some(2),
            files_scanned: 3,
            bytes_scanned: 4,
            threats: 0,
            errors: 0,
            current_path: None,
        });
        let line = String::from_utf8(encode_line(&ev).unwrap()).unwrap();
        assert!(line.starts_with(r#"{"event":"scan_finished","data":{"#));
        match serde_json::from_str::<ServerMessage>(line.trim_end()).unwrap() {
            ServerMessage::Event(e) => assert_eq!(e, ev),
            _ => panic!("expected event"),
        }
        let resp = ResponseEnvelope::ok(
            9,
            &PingResponse {
                version: "0.1.0".into(),
                protocol: 1,
            },
        );
        let line = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<ServerMessage>(&line).unwrap() {
            ServerMessage::Response(r) => {
                let p: PingResponse = r.into_result().unwrap();
                assert_eq!(p.protocol, 1);
            }
            _ => panic!("expected response"),
        }
    }
}
