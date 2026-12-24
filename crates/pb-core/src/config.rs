//! User configuration (`config.toml`). Every section and field has a default so that a partial or
//! older file always loads (`#[serde(default)]` everywhere). The daemon is the only writer; the app
//! edits it through the `get_config` / `set_config` IPC commands.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("cannot serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("invalid value: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub scan: ScanConfig,
    /// Whole-Mac scan: on demand and automatic.
    pub full_scan: FullScanConfig,
    pub realtime: RealtimeConfig,
    pub ml: MlConfig,
    pub dns: DnsConfig,
    pub devices: DevicesConfig,
    pub persistence: PersistenceConfig,
    pub updates: UpdatesConfig,
    pub energy: EnergyConfig,
    pub privacy: PrivacyConfig,
    pub notifications: NotificationsConfig,
    pub security: SecurityConfig,
    pub vpn: VpnConfig,
    pub guard: GuardConfig,
    pub network: NetworkGuardConfig,
    pub data_removal: DataRemovalConfig,
    /// Local AI agent that reads the brokers' answers (IMAP) while the Mac is idle.
    pub mail_agent: MailAgentConfig,
    pub breach: BreachConfig,
    pub aliases: AliasConfig,
    /// Intelligence: domain model + behavioural anomaly detection.
    pub intelligence: IntelligenceConfig,
    // ----- Local network & permissions audit -----
    pub lan: LanConfig,
    pub permissions: PermissionsAuditConfig,
    // ----- Travel mode -----
    pub travel: TravelConfig,
    /// Morning report on the Mac's situation (dashboard card, notification, optional local AI summary).
    pub daily_report: DailyReportConfig,
    /// Applications sent through Tor (docs/TOR-MODE.md).
    pub tor: TorConfig,
}

impl Config {
    /// Load from disk; a missing file yields defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => Self::from_toml(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn from_toml(s: &str) -> Result<Self, ConfigError> {
        let c: Config = toml::from_str(s)?;
        c.validate()?;
        Ok(c)
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Atomic write (tmp file + rename).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, self.to_toml()?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Reject values that would make the daemon misbehave.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.scan.max_file_size_mb == 0 {
            return Err(ConfigError::Invalid(
                "scan.max_file_size_mb must be > 0".into(),
            ));
        }
        if self.scan.archive_max_depth > 10 {
            return Err(ConfigError::Invalid(
                "scan.archive_max_depth must be <= 10".into(),
            ));
        }
        if !(0.0..=1.0).contains(&self.ml.suspicious_threshold) {
            return Err(ConfigError::Invalid(
                "ml.suspicious_threshold must be within 0..1".into(),
            ));
        }
        if self.updates.daily_hour > 23 {
            return Err(ConfigError::Invalid(
                "updates.daily_hour must be 0..23".into(),
            ));
        }
        match self.dns.listen.parse::<std::net::SocketAddr>() {
            Ok(a) if a.ip().is_loopback() => {}
            _ => {
                return Err(ConfigError::Invalid(
                    "dns.listen must be a loopback socket address (127.0.0.1:53 or [::1]:53)"
                        .into(),
                ))
            }
        }
        for url in [&self.updates.db_base_url, &self.updates.app_releases_api] {
            if !url.starts_with("https://") {
                return Err(ConfigError::Invalid(format!(
                    "update URL must use https: {url}"
                )));
            }
        }
        if !(1..=7).contains(&self.security.spyware_scan_weekday) {
            return Err(ConfigError::Invalid(
                "security.spyware_scan_weekday must be 1 (Monday)..7 (Sunday)".into(),
            ));
        }
        if self.security.spyware_scan_hour > 23 {
            return Err(ConfigError::Invalid(
                "security.spyware_scan_hour must be 0..23".into(),
            ));
        }
        if !(1..=FULL_SCAN_MAX_INTERVAL_DAYS).contains(&self.full_scan.interval_days) {
            return Err(ConfigError::Invalid(format!(
                "full_scan.interval_days must be 1..{FULL_SCAN_MAX_INTERVAL_DAYS}"
            )));
        }
        if self.scan.threads > SCAN_MAX_THREADS {
            return Err(ConfigError::Invalid(format!(
                "scan.threads must be 0 (automatic) or 1..{SCAN_MAX_THREADS}"
            )));
        }
        if ![CLAMAV_ENGINE_CLAMD, CLAMAV_ENGINE_CLAMSCAN]
            .contains(&self.scan.clamav_engine.as_str())
        {
            return Err(ConfigError::Invalid(
                "scan.clamav_engine must be \"clamd\" or \"clamscan\"".into(),
            ));
        }
        if !(1..=240).contains(&self.scan.clamd_idle_minutes) {
            return Err(ConfigError::Invalid(
                "scan.clamd_idle_minutes must be 1..240".into(),
            ));
        }
        if ![ISOLATION_SANDBOX, ISOLATION_USER, ISOLATION_OFF]
            .contains(&self.scan.isolation.as_str())
        {
            return Err(ConfigError::Invalid(
                "scan.isolation must be \"sandbox\", \"user\" or \"off\"".into(),
            ));
        }
        if self
            .scan
            .watch_skip_dirs
            .iter()
            .any(|d| d.is_empty() || d.contains('/') || d == "." || d == "..")
        {
            return Err(ConfigError::Invalid(
                "scan.watch_skip_dirs: plain folder names only".into(),
            ));
        }
        if self.full_scan.idle_minutes > FULL_SCAN_MAX_IDLE_MINUTES {
            return Err(ConfigError::Invalid(format!(
                "full_scan.idle_minutes must be <= {FULL_SCAN_MAX_IDLE_MINUTES}"
            )));
        }
        if self.energy.pause_on_battery_below > 100 {
            return Err(ConfigError::Invalid(
                "energy.pause_on_battery_below must be 0..100".into(),
            ));
        }
        self.validate_protection()
    }

    /// Validation of the VPN / guard / network / privacy sections.
    fn validate_protection(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(m.into()));
        if self.vpn.leak_test_interval_minutes > 7 * 24 * 60 {
            return invalid("vpn.leak_test_interval_minutes must be <= 10080");
        }
        if let Some(s) = &self.vpn.external_service {
            if s.trim().is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
                return invalid("vpn.external_service must be a non-empty name (<= 128 chars)");
            }
        }
        for a in &self.vpn.external_server_addresses {
            if !is_host_or_ip(a) {
                return Err(ConfigError::Invalid(format!(
                    "vpn.external_server_addresses: invalid host or IP: {a}"
                )));
            }
        }
        for n in &self.vpn.trusted_networks {
            if !is_network_id(n) {
                return Err(ConfigError::Invalid(format!(
                    "vpn.trusted_networks: invalid network id: {n}"
                )));
            }
        }
        self.validate_tor()?;
        if !(15..=24 * 60).contains(&self.guard.snapshot_interval_minutes) {
            return invalid("guard.snapshot_interval_minutes must be 15..1440");
        }
        for t in &self.guard.trusted_team_ids {
            if !is_team_id(t) {
                return Err(ConfigError::Invalid(format!(
                    "guard.trusted_team_ids: invalid Team ID: {t}"
                )));
            }
        }
        if !(5..=600).contains(&self.network.poll_seconds) {
            return invalid("network.poll_seconds must be 5..600");
        }
        let d = &self.data_removal;
        if !(1..=200).contains(&d.max_emails_per_day) {
            return invalid("data_removal.max_emails_per_day must be 1..200");
        }
        if !(7..=90).contains(&d.reminder_after_days) {
            return invalid("data_removal.reminder_after_days must be 7..90");
        }
        if !(7..=90).contains(&d.escalate_after_days) {
            return invalid("data_removal.escalate_after_days must be 7..90");
        }
        if d.repeat_every_days != 0 && !(30..=730).contains(&d.repeat_every_days) {
            return invalid("data_removal.repeat_every_days must be 0 or 30..730");
        }
        for r in &d.regions {
            if !matches!(r.as_str(), "eu" | "global" | "us") {
                return Err(ConfigError::Invalid(format!(
                    "data_removal.regions: unknown region {r} (eu, global, us)"
                )));
            }
        }
        if !matches!(d.language.as_str(), "fr" | "en") {
            return invalid("data_removal.language must be fr or en");
        }
        if d.send_mode == SendMode::Smtp {
            if d.smtp_host.trim().is_empty() || !is_host_or_ip(d.smtp_host.trim()) {
                return invalid("data_removal.smtp_host is required in smtp mode");
            }
            if d.smtp_port == 0 {
                return invalid("data_removal.smtp_port must be > 0");
            }
            if !is_email(&d.from_address) {
                return invalid("data_removal.from_address must be an email address in smtp mode");
            }
        }
        if !d.from_address.is_empty() && !is_email(&d.from_address) {
            return invalid("data_removal.from_address must be an email address");
        }
        self.mail_agent.validate()?;
        if self.daily_report.hour > 23 {
            return invalid("daily_report.hour must be 0..23");
        }
        for e in &self.breach.emails {
            if !is_email(e) {
                return Err(ConfigError::Invalid(format!(
                    "breach.emails: invalid address: {e}"
                )));
            }
        }
        if !(1..=24 * 30).contains(&self.breach.check_interval_hours) {
            return invalid("breach.check_interval_hours must be 1..720");
        }
        if !self.aliases.base_url.is_empty() && !self.aliases.base_url.starts_with("https://") {
            return invalid("aliases.base_url must use https");
        }
        // ----- Intelligence -----
        let i = &self.intelligence;
        if !(1..=60).contains(&i.learning_days) {
            return invalid("intelligence.learning_days must be 1..60");
        }
        if !(0.5..=0.99).contains(&i.anomaly_threshold) {
            return invalid("intelligence.anomaly_threshold must be within 0.5..0.99");
        }
        if !(1..=100).contains(&i.max_anomaly_alerts_per_day) {
            return invalid("intelligence.max_anomaly_alerts_per_day must be 1..100");
        }
        if i.domain_allowlist.len() > 1000 {
            return invalid("intelligence.domain_allowlist: at most 1000 domains");
        }
        for d in &i.domain_allowlist {
            if !d.contains('.') || !is_host_or_ip(d) || d.chars().any(|c| c.is_ascii_uppercase()) {
                return Err(ConfigError::Invalid(format!(
                    "intelligence.domain_allowlist: invalid lowercase domain: {d}"
                )));
            }
        }
        // ----- Local network & permissions audit -----
        if !(5..=24 * 60).contains(&self.lan.scan_interval_minutes) {
            return invalid("lan.scan_interval_minutes must be 5..1440");
        }
        if !(1..=24 * 7).contains(&self.permissions.interval_hours) {
            return invalid("permissions.interval_hours must be 1..168");
        }
        Ok(())
    }
}

impl Config {
    fn validate_tor(&self) -> Result<(), ConfigError> {
        let invalid = |m: String| Err(ConfigError::Invalid(m));
        let t = &self.tor;
        if t.apps.len() > TOR_MAX_APPS {
            return invalid(format!("tor.apps: at most {TOR_MAX_APPS} applications"));
        }
        for (i, a) in t.apps.iter().enumerate() {
            if !is_app_path(a) {
                return invalid(format!(
                    "tor.apps: not an absolute application path: {}",
                    a.escape_debug()
                ));
            }
            if t.apps[..i].contains(a) {
                return invalid(format!("tor.apps: listed twice: {a}"));
            }
        }
        if t.enabled {
            if t.apps.is_empty() {
                return invalid("tor.enabled needs at least one application in tor.apps".into());
            }
            if !self.dns.enabled {
                return invalid("tor.enabled needs dns.enabled".into());
            }
            if self.vpn.mode != VpnMode::Off {
                return invalid("tor.enabled needs vpn.mode = \"off\"".into());
            }
        }
        Ok(())
    }
}

/// Absolute path of a `.app` folder, already normalised (no `.`, `..`, `//` nor trailing `/`).
pub fn is_app_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('/') else {
        return false;
    };
    s.len() <= 1024
        && !s.chars().any(char::is_control)
        && rest.split('/').all(|c| !matches!(c, "" | "." | ".."))
        && s.rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("app"))
}

/// `host`, `host.domain`, IPv4 or IPv6 literal (no scheme, port or path).
pub fn is_host_or_ip(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Network fingerprint id: `gw:<router MAC, lowercase aa:bb:cc:dd:ee:ff>`.
pub fn is_network_id(s: &str) -> bool {
    let Some(mac) = s.strip_prefix("gw:") else {
        return false;
    };
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Apple Developer Team ID: 10 uppercase letters / digits.
pub fn is_team_id(s: &str) -> bool {
    s.len() == 10
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Minimal email syntax check (`local@domain.tld`, no spaces / control characters / angle brackets).
pub fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && s.len() <= 254
        && domain.contains('.')
        && is_host_or_ip(domain)
        && !s.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';' | '"')
        })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Files larger than this are hashed but not content-scanned.
    pub max_file_size_mb: u64,
    /// Nested archive depth (zip in dmg in zip…).
    pub archive_max_depth: u32,
    /// Max total uncompressed bytes extracted from one archive (zip-bomb guard).
    pub archive_max_total_mb: u64,
    /// Max number of entries inspected per archive.
    pub archive_max_entries: u32,
    /// Folders watched for new files (`~` = console user's home).
    pub watch_paths: Vec<String>,
    /// Never scanned (prefix match after `~` expansion).
    pub exclude_paths: Vec<String>,
    /// Run ClamAV for manual and volume scans (full scans: `full_scan.clamav`).
    pub clamav_on_demand: bool,
    /// Also run ClamAV on real-time events. Cheap with `clamav_engine = "clamd"` (database loaded once,
    /// unloaded when idle); with `clamscan` every event reloads the whole database.
    pub clamav_realtime: bool,
    /// How ClamAV runs: `clamd` (started on demand by the daemon, unprivileged and sandboxed, files
    /// streamed to it, unloaded after `clamd_idle_minutes`; ~1 GB of RAM while loaded) or `clamscan`
    /// (one process per batch of 256 files, reloads the database every time).
    pub clamav_engine: String,
    /// clamd is stopped after this many minutes without a scan (1..=240).
    pub clamd_idle_minutes: u32,
    /// Where hostile files are parsed: `sandbox` (default: a worker process running as the console
    /// user, or `nobody`, inside a Seatbelt profile with no network and no writes outside its own temp
    /// folder), `user` (same worker without the Seatbelt profile) or `off` (inside the root daemon, as
    /// before). The worker falls back to `user`, then `off`, only when it cannot start at all.
    pub isolation: String,
    /// Folder names whose content real-time file events ignore (`.git`, `node_modules`…: build and
    /// package churn). What runs from them is still checked at execution.
    pub watch_skip_dirs: Vec<String>,
    /// Scan DMG contents by mounting them read-only (`hdiutil attach -readonly -nobrowse`).
    pub mount_dmg: bool,
    /// Expand PKG (`pkgutil --expand-full`) and scan scripts + payload.
    pub expand_pkg: bool,
    /// Analysis threads of folder scans (manual, full, volumes…): 0 = automatic (half the cores, at most
    /// 6), else 1..=16. One thread walks, the others analyse; ClamAV and heavy files stay one at a time.
    pub threads: u32,
}

/// Upper bound of `scan.threads`.
pub const SCAN_MAX_THREADS: u32 = 16;

/// `scan.clamav_engine` values.
pub const CLAMAV_ENGINE_CLAMD: &str = "clamd";
pub const CLAMAV_ENGINE_CLAMSCAN: &str = "clamscan";
/// `scan.isolation` values.
pub const ISOLATION_SANDBOX: &str = "sandbox";
pub const ISOLATION_USER: &str = "user";
pub const ISOLATION_OFF: &str = "off";

impl ScanConfig {
    /// ClamAV through the on-demand clamd.
    pub fn uses_clamd(&self) -> bool {
        self.clamav_engine == CLAMAV_ENGINE_CLAMD
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size_mb: 200,
            archive_max_depth: 3,
            archive_max_total_mb: 1024,
            archive_max_entries: 20_000,
            watch_paths: vec![
                "~/Downloads".into(),
                "~/Desktop".into(),
                "~/Documents".into(),
                "/Applications".into(),
                "~/Applications".into(),
                // Mail attachments (opened ones are saved here; Full Disk Access needed).
                "~/Library/Mail".into(),
                "~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads".into(),
                // Droppers like to stage payloads in temp folders.
                "/private/tmp".into(),
                "$TMPDIR".into(),
            ],
            exclude_paths: vec![],
            clamav_on_demand: true,
            clamav_realtime: true,
            clamav_engine: CLAMAV_ENGINE_CLAMD.into(),
            clamd_idle_minutes: 10,
            isolation: ISOLATION_SANDBOX.into(),
            watch_skip_dirs: vec![
                ".git".into(),
                "node_modules".into(),
                ".venv".into(),
                "__pycache__".into(),
            ],
            mount_dmg: true,
            expand_pkg: true,
            threads: 0,
        }
    }
}

/// Daily report: built once a day from the daemon's own data (alerts, scans, base, posture…), kept 30
/// days. The verdict and the key points are computed; the optional summary is written by the local
/// model (Ollama, same model as the mail agent) only when the Mac is idle on mains power, never sent out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DailyReportConfig {
    pub enabled: bool,
    /// Local hour (0..23) from which the day's report is built (or at the first wake after it).
    pub hour: u8,
    /// Plain-language summary by the local model; otherwise (or when it cannot run) a template.
    pub ai_summary: bool,
    /// One notification with the key points.
    pub notify: bool,
}

impl Default for DailyReportConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hour: 8,
            ai_summary: true,
            notify: true,
        }
    }
}

/// Upper bound of `full_scan.interval_days`.
pub const FULL_SCAN_MAX_INTERVAL_DAYS: u32 = 90;
/// Upper bound of `full_scan.idle_minutes`.
pub const FULL_SCAN_MAX_IDLE_MINUTES: u32 = 240;

/// Whole-Mac scan. Walks everything on the startup disk except the sealed system volume (`/System`,
/// signed by Apple and read-only) and other file systems (devfs, swap, network shares, backups);
/// cloud-only files are skipped rather than downloaded. On demand: IPC `full_scan`. Automatic: at most
/// every `interval_days`, started when the Mac is idle (and on mains power), at background QoS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FullScanConfig {
    /// Automatic full scan.
    pub auto: bool,
    /// Days between two completed full scans (manual ones count). 1..=90.
    pub interval_days: u32,
    /// The automatic scan starts only after this many minutes without keyboard / mouse input (0: any
    /// time). It is not stopped when you come back (background QoS). 0..=240.
    pub idle_minutes: u32,
    /// The automatic scan starts only on mains power.
    pub require_ac_power: bool,
    /// Run ClamAV too. With `scan.clamav_engine = "clamd"` the database is loaded once for the whole
    /// scan; with `clamscan` it is reloaded every 256 files, which turns a whole-disk scan into hours or
    /// days (then leave this off: hash DB, YARA-X rules and ML still check every file).
    pub clamav: bool,
    /// Also scan mounted external volumes (local file systems only; never backups or network shares).
    pub external_volumes: bool,
}

impl Default for FullScanConfig {
    fn default() -> Self {
        Self {
            auto: true,
            interval_days: 7,
            idle_minutes: 10,
            require_ac_power: true,
            clamav: true,
            external_volumes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RealtimeConfig {
    pub enabled: bool,
    /// Use Apple's `eslogger` (Endpoint Security, observe-only) for exec/create/rename/btm events.
    pub eslogger: bool,
    /// Use FSEvents on `scan.watch_paths` (works without Full Disk Access for most user folders).
    pub fsevents: bool,
    /// Automatically quarantine files whose verdict is `malicious` from a signature engine
    /// (hash DB, ClamAV, YARA rule with severity >= high). ML alone never quarantines.
    pub auto_quarantine: bool,
    /// Scan executables when they are launched (eslogger `exec`), with an in-memory cache by cdhash/sha256.
    pub scan_on_exec: bool,
    /// Without the Endpoint Security entitlement we cannot block an exec beforehand; this kills (SIGKILL)
    /// a process right after launch when its executable is `malicious` per a signature engine
    /// (never for ML-only or `suspicious` verdicts, never for Apple platform binaries).
    pub kill_malicious_processes: bool,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            eslogger: true,
            fsevents: true,
            auto_quarantine: true,
            scan_on_exec: true,
            kill_malicious_processes: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MlConfig {
    pub enabled: bool,
    /// Score above which a Mach-O is reported as `suspicious`.
    pub suspicious_threshold: f32,
    /// Only score binaries that are unsigned, ad-hoc signed or not notarized.
    pub only_untrusted: bool,
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            suspicious_threshold: 0.85,
            only_untrusted: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Route system DNS through the local dnscrypt-proxy with the merged blocklist.
    pub enabled: bool,
    pub listen: String,
    /// dnscrypt-proxy `server_names` (public resolvers list names).
    pub upstream_servers: Vec<String>,
    /// Send the encrypted queries through a relay run by another operator than the resolver (Anonymized
    /// DNSCrypt): the resolver no longer sees our IP address, the relay sees it but not the names. Only
    /// used while `enabled`; replaces `upstream_servers` by pinned servers. Falls back to direct
    /// encrypted DNS when the relays fail ([`crate::model::DnsStatus::relay_active`] tells which).
    pub private_relay: bool,
    pub block_malware: bool,
    pub block_ads: bool,
    pub block_trackers: bool,
    /// Extra user rules (exact domain or `*.domain`).
    pub custom_allow: Vec<String>,
    pub custom_block: Vec<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:53".into(),
            upstream_servers: vec![
                "cloudflare".into(),
                "quad9-doh-ip4-port443-filter-pri".into(),
            ],
            private_relay: false,
            block_malware: true,
            block_ads: true,
            block_trackers: true,
            custom_allow: vec![],
            custom_block: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DevicesConfig {
    /// Scan newly mounted external volumes (USB keys, disks, SD cards, DMGs).
    pub scan_volumes: bool,
    /// Alert when a new keyboard / HID device appears (BadUSB).
    pub alert_new_hid: bool,
    /// Best-effort: seize (block input of) unknown keyboards until approved in the app. Off by default.
    pub block_new_hid: bool,
    /// Unmount unapproved external volumes (USB keys, disks, SD cards; never disk images or network shares)
    /// as soon as they are mounted, until approved in the app. Off by default.
    pub block_new_volumes: bool,
    pub alert_bluetooth: bool,
    pub alert_network_interfaces: bool,
    pub alert_thunderbolt: bool,
    pub alert_wifi_networks: bool,
    /// Also alert for every *new* USB device that is not HID / storage.
    pub alert_other_usb: bool,
}

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            scan_volumes: true,
            alert_new_hid: true,
            block_new_hid: false,
            block_new_volumes: false,
            alert_bluetooth: true,
            alert_network_interfaces: true,
            alert_thunderbolt: true,
            alert_wifi_networks: true,
            alert_other_usb: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistenceConfig {
    pub enabled: bool,
    /// Full re-enumeration interval (events catch most changes in between).
    pub full_scan_interval_minutes: u32,
    /// Run the osquery hunting pack (if osquery is installed) once a day.
    pub osquery_hunting: bool,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            full_scan_interval_minutes: 360,
            osquery_hunting: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdatesConfig {
    /// Base URL of the threat-DB channel. `{latest}/manifest.json`, `{latest}/parabellum-db.tar.gz`,
    /// `{latest}/parabellum-db.tar.gz.minisig` are fetched from it.
    pub db_base_url: String,
    /// GitHub API URL used to discover app releases (`.pkg`).
    pub app_releases_api: String,
    /// Optional GitHub token (fine-grained, read-only, contents) when the repository is private.
    pub github_token: Option<String>,
    /// Hour (local time, 0-23) of the daily update run.
    pub daily_hour: u8,
    /// Automatically install updates of third-party components (ClamAV, osquery, dnscrypt-proxy, LuLu…).
    pub auto_update_components: bool,
    /// Automatically install new Parabellum releases (otherwise: notify only).
    pub auto_update_app: bool,
    /// Run `freshclam` as part of the daily update.
    pub freshclam: bool,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            db_base_url: "https://github.com/WLDEUS/Parabellum/releases/download/db-latest".into(),
            app_releases_api: "https://api.github.com/repos/WLDEUS/Parabellum/releases".into(),
            github_token: None,
            daily_hour: 3,
            auto_update_components: true,
            auto_update_app: false,
            freshclam: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnergyConfig {
    /// Defer scheduled / batch scans when on battery below this percentage (0 = never defer).
    pub pause_on_battery_below: u8,
    /// Run scans with background QoS (efficiency cores).
    pub background_qos: bool,
}

impl Default for EnergyConfig {
    fn default() -> Self {
        Self {
            pause_on_battery_below: 20,
            background_qos: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PrivacyConfig {
    /// Opt-in: look up the SHA-256 of suspicious files on VirusTotal (hash only, never the file).
    pub virustotal_lookup: bool,
    pub virustotal_api_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationsConfig {
    pub enabled: bool,
    /// Minimum severity that triggers a macOS notification.
    pub min_severity: crate::model::Severity,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_severity: crate::model::Severity::Medium,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Weekly mercenary-spyware check (Zero Breach Toolkit shipped in the threat DB), also run after a DB
    /// update that changes its indicators (at most daily). Deferred on low battery.
    pub spyware_scan_weekly: bool,
    /// Day of the weekly check: 1 = Monday … 7 = Sunday.
    pub spyware_scan_weekday: u8,
    /// Hour (local time, 0-23) of the weekly check.
    pub spyware_scan_hour: u8,
    /// Daily check of the macOS security settings (SIP, Gatekeeper, FileVault, firewall…), with alerts.
    pub posture_checks: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            spyware_scan_weekly: true,
            spyware_scan_weekday: 3,
            spyware_scan_hour: 13,
            posture_checks: true,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// VPN, behaviour guard, network guard, privacy (data removal, breaches, aliases)
// ---------------------------------------------------------------------------------------------

/// When the VPN must be up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VpnMode {
    /// Never connected automatically (manual `vpn_connect` still works).
    #[default]
    Off,
    /// Always connected.
    Always,
    /// Connected on every network that is not in `vpn.trusted_networks`.
    UntrustedNetworks,
}

/// Which VPN engine Parabellum drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VpnBackend {
    /// sing-box (open source, GPL-3.0) run by the daemon with a TUN interface, from the imported profile.
    #[default]
    SingBox,
    /// A VPN already configured in macOS (Shadowrocket, WireGuard, sing-box for Apple…), driven with
    /// `scutil --nc start|stop <vpn.external_service>`.
    External,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnConfig {
    pub mode: VpnMode,
    pub backend: VpnBackend,
    /// External backend: name of the macOS VPN service (`scutil --nc list`), e.g. `Shadowrocket`.
    pub external_service: Option<String>,
    /// External backend: VPN server hosts / IPs the kill switch lets through (the sing-box backend takes
    /// them from the imported profile).
    pub external_server_addresses: Vec<String>,
    /// Network fingerprints (`gw:<router MAC>`) considered safe for `untrusted_networks` mode.
    pub trusted_networks: Vec<String>,
    /// While the VPN should be up, block every packet that does not go through the tunnel (pf anchor).
    pub kill_switch: bool,
    /// Keep the local network (printers, NAS, AirDrop, DHCP) reachable outside the tunnel.
    pub allow_lan: bool,
    /// sing-box: route IPv6 into the tunnel too (otherwise IPv6 is blocked while connected).
    pub tunnel_ipv6: bool,
    /// Automatic leak test while connected, in minutes (0 = only on demand).
    pub leak_test_interval_minutes: u32,
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self {
            mode: VpnMode::Off,
            backend: VpnBackend::SingBox,
            external_service: None,
            external_server_addresses: vec![],
            trusted_networks: vec![],
            kill_switch: false,
            allow_lan: true,
            tunnel_ipv6: true,
            leak_test_interval_minutes: 60,
        }
    }
}

/// Upper bound of `tor.apps`.
pub const TOR_MAX_APPS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TorConfig {
    /// Needs `dns.enabled`, `vpn.mode = "off"` and at least one application.
    pub enabled: bool,
    /// Absolute paths of the `.app` folders sent through Tor.
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    /// Info-stealer behaviour: fake password dialogs, browser / keychain / wallet credential theft,
    /// staging + exfiltration of the loot (eslogger exec / create / rename events).
    pub stealer_detection: bool,
    /// Kill the offending process on a high-confidence match (never Apple system services).
    pub kill_on_detection: bool,
    /// Team IDs allowed to read browser / keychain data on top of the DB allowlist (password managers…).
    pub trusted_team_ids: Vec<String>,
    /// Ransomware: decoy files in the watched user folders + mass "encrypt-and-rename" detection.
    pub ransomware_detection: bool,
    /// Suspend (SIGSTOP) suspected ransomware until you decide (kill or resume) instead of only alerting.
    pub suspend_ransomware: bool,
    /// Periodic APFS local snapshots of the data volume (Time Machine local snapshots, purged by macOS
    /// after about 24 h): restore points if files get encrypted.
    pub snapshots: bool,
    pub snapshot_interval_minutes: u32,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            stealer_detection: true,
            kill_on_detection: true,
            trusted_team_ids: vec![],
            ransomware_detection: true,
            suspend_ransomware: true,
            snapshots: true,
            snapshot_interval_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkGuardConfig {
    /// Watch the current network: router identity change (ARP spoofing), another host claiming the
    /// router's MAC, a known Wi-Fi name now open (evil twin). Also feeds the VPN auto-connect.
    pub enabled: bool,
    /// Polling period of the routing table / ARP cache, seconds.
    pub poll_seconds: u32,
}

impl Default for NetworkGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_seconds: 20,
        }
    }
}

/// How GDPR erasure requests leave the Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SendMode {
    /// `.eml` drafts written to `~/Downloads/Parabellum-RGPD/`, sent by you from your mail app.
    #[default]
    Drafts,
    /// Sent by the daemon through your SMTP account (rate-limited).
    Smtp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DataRemovalConfig {
    pub enabled: bool,
    /// Broker lists: `eu` (Datenanfragen: ad-tech, address and credit brokers relevant in France / EU),
    /// `global` (international marketing data brokers), `us` (US people-search sites).
    pub regions: Vec<String>,
    pub send_mode: SendMode,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_username: String,
    /// Secret (app password); redacted over IPC.
    pub smtp_password: Option<String>,
    /// Sender address (also where brokers answer).
    pub from_address: String,
    pub max_emails_per_day: u32,
    /// Unanswered requests get a formal reminder after this many days (GDPR art. 12(3): one month).
    pub reminder_after_days: u32,
    /// Days after the reminder before a CNIL complaint is suggested.
    pub escalate_after_days: u32,
    /// Letter language: `fr` or `en` (non-French recipients always get English).
    pub language: String,
    /// Brokers re-collect data: send a new request every N days (0 = never).
    pub repeat_every_days: u32,
}

impl Default for DataRemovalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            regions: vec!["eu".into(), "global".into()],
            send_mode: SendMode::Drafts,
            smtp_host: String::new(),
            smtp_port: 587,
            smtp_username: String::new(),
            smtp_password: None,
            from_address: String::new(),
            max_emails_per_day: 20,
            reminder_after_days: 30,
            escalate_after_days: 15,
            language: "fr".into(),
            repeat_every_days: 180,
        }
    }
}

/// Local AI agent for the GDPR campaign: reads the answers in a dedicated mailbox (IMAP over TLS),
/// classifies them with a small local model (Ollama, started only while the Mac is idle) and updates the
/// requests. The model only classifies: every action is decided by fixed code, and nothing that asks for
/// your identity or more data is ever answered automatically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MailAgentConfig {
    pub enabled: bool,
    /// IMAP server of the dedicated mailbox (implicit TLS).
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_username: String,
    /// Secret (app password); redacted over IPC.
    pub imap_password: Option<String>,
    /// Folder read (never modified: messages are read with `BODY.PEEK`).
    pub mailbox: String,
    /// Exact `authserv-id` of the `Authentication-Results` added by your mail provider. Unset: told from
    /// `imap_host`. Set it when answers are ignored for lack of authentication.
    pub authserv_id: Option<String>,
    /// Ollama library model (`name:tag`, no namespace). Default: Qwen3 4B Instruct (Q4_K_M, about 2.5 GB,
    /// 16 GB Macs). See [`Self::local_model`].
    pub model: String,
    /// Run once the keyboard and mouse have been idle this long.
    pub idle_minutes: u32,
    /// Only on mains power.
    pub require_ac_power: bool,
    /// Hours between two runs when nothing changed (a run happens anyway after a campaign change).
    pub interval_hours: u32,
    /// Obsidian-compatible notes, written as the console user (`~/…` only). Empty: no notes.
    pub notes_dir: String,
    /// Messages handled per run.
    pub max_messages_per_run: u32,
}

impl Default for MailAgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_password: None,
            mailbox: "INBOX".into(),
            authserv_id: None,
            model: DEFAULT_LOCAL_MODEL.into(),
            idle_minutes: 10,
            require_ac_power: true,
            interval_hours: 6,
            notes_dir: "~/Documents/Parabellum RGPD".into(),
            max_messages_per_run: 50,
        }
    }
}

/// `name` or `name:tag` of an Ollama *library* model (no registry host, no user namespace).
pub fn is_ollama_model(s: &str) -> bool {
    let (name, tag) = s.split_once(':').unwrap_or((s, "latest"));
    let ok = |p: &str, max: usize, extra: &[u8]| {
        !p.is_empty()
            && p.len() <= max
            && p.as_bytes()[0].is_ascii_alphanumeric()
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(&b))
    };
    ok(name, 64, b"._-") && ok(&tag.to_ascii_lowercase(), 64, b"._-")
}

/// Answers directly, without a reasoning phase.
pub const DEFAULT_LOCAL_MODEL: &str = "qwen3:4b-instruct";
/// The former default. Its tag now points to a reasoning-only build that ignores `think: false` and spends
/// its answer on the reasoning (ollama/ollama#12917).
pub const FORMER_LOCAL_MODEL: &str = "qwen3:4b";

impl MailAgentConfig {
    /// The model to run: the configured one, except the former default (saved in existing settings).
    pub fn local_model(&self) -> &str {
        if self.model.trim() == FORMER_LOCAL_MODEL {
            DEFAULT_LOCAL_MODEL
        } else {
            &self.model
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(m.into()));
        if !is_ollama_model(&self.model) {
            return invalid("mail_agent.model must be an Ollama library model (name or name:tag)");
        }
        if !(1..=240).contains(&self.idle_minutes) {
            return invalid("mail_agent.idle_minutes must be 1..240");
        }
        if !(1..=168).contains(&self.interval_hours) {
            return invalid("mail_agent.interval_hours must be 1..168");
        }
        if !(1..=500).contains(&self.max_messages_per_run) {
            return invalid("mail_agent.max_messages_per_run must be 1..500");
        }
        let m = self.mailbox.trim();
        if m.is_empty()
            || m.len() > 200
            || m.chars().any(|c| c.is_control() || c == '"' || c == '\\')
        {
            return invalid("mail_agent.mailbox is invalid");
        }
        if let Some(id) = &self.authserv_id {
            let id = id.trim();
            if id.is_empty() || id.len() > 255 || !is_host_or_ip(id) {
                return invalid("mail_agent.authserv_id must be a host name (or unset)");
            }
        }
        if !self.notes_dir.is_empty() {
            let n = &self.notes_dir;
            if !n.starts_with("~/")
                || n.len() > 300
                || n.split('/').any(|c| c == "..")
                || n.chars().any(char::is_control)
            {
                return invalid("mail_agent.notes_dir must be a folder of your home (~/…)");
            }
        }
        if self.enabled {
            if self.imap_host.trim().is_empty() || !is_host_or_ip(self.imap_host.trim()) {
                return invalid("mail_agent.imap_host is required");
            }
            if self.imap_port == 0 {
                return invalid("mail_agent.imap_port must be > 0");
            }
            if self.imap_username.trim().is_empty() {
                return invalid("mail_agent.imap_username is required");
            }
        }
        Ok(())
    }
}

/// Data-breach lookup service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BreachProvider {
    /// XposedOrNot (free, no key).
    #[default]
    XposedOrNot,
    /// Have I Been Pwned (paid API key).
    Hibp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BreachConfig {
    pub enabled: bool,
    /// Addresses checked against known breaches (only the address is sent to the provider).
    pub emails: Vec<String>,
    pub provider: BreachProvider,
    /// Secret; redacted over IPC.
    pub hibp_api_key: Option<String>,
    pub check_interval_hours: u32,
}

impl Default for BreachConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            emails: vec![],
            provider: BreachProvider::XposedOrNot,
            hibp_api_key: None,
            check_interval_hours: 24 * 7,
        }
    }
}

/// Email alias service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AliasProvider {
    #[default]
    None,
    /// addy.io (open source, self-hostable).
    Addy,
    /// SimpleLogin (open source, Proton).
    SimpleLogin,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AliasConfig {
    pub provider: AliasProvider,
    /// Secret; redacted over IPC.
    pub api_key: Option<String>,
    /// Empty = the provider's public instance (`https://app.addy.io`, `https://app.simplelogin.io`);
    /// set it for a self-hosted instance.
    pub base_url: String,
    /// addy.io: alias domain (empty = account default).
    pub domain: String,
}

// ----- Intelligence -----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelligenceConfig {
    /// Score every never-seen domain with the phishing / malicious-domain model (needs DNS blocking:
    /// query names come from the local dnscrypt-proxy; scored in memory, never written to disk).
    pub domain_model: bool,
    /// Alert when a domain looks malicious.
    pub domain_alerts: bool,
    /// Opt-in: add high-confidence model verdicts to the DNS blocklist (never on the model's rules-only
    /// fallback).
    pub block_ml_domains: bool,
    /// Domains (and their subdomains) the model never flags or blocks ("Autoriser ce domaine").
    pub domain_allowlist: Vec<String>,
    /// Learn this Mac's normal behaviour (eslogger) and report novelties. Stays on the Mac.
    pub behavior_anomaly: bool,
    /// Learning period before anything is reported, days.
    pub learning_days: u32,
    /// Minimum anomaly score reported (0.5 = sensitive, 0.9 = quiet).
    pub anomaly_threshold: f32,
    /// At most this many anomaly alerts per day.
    pub max_anomaly_alerts_per_day: u32,
}

impl Default for IntelligenceConfig {
    fn default() -> Self {
        Self {
            domain_model: true,
            domain_alerts: true,
            block_ml_domains: false,
            domain_allowlist: vec![],
            behavior_anomaly: true,
            learning_days: 7,
            anomaly_threshold: 0.75,
            max_anomaly_alerts_per_day: 10,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Local network inventory & permissions audit
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanConfig {
    /// Inventory of the devices of the current network (periodic scan, alerts on trusted networks).
    pub enabled: bool,
    /// Periodic scan, minutes (skipped on low battery and while offline).
    pub scan_interval_minutes: u32,
    /// On trusted, non-captive networks the periodic scan is active (rate-limited sweep of the /24, IPv6
    /// all-nodes ping, Bonjour). Untrusted networks are only read from the system caches (ARP / NDP):
    /// sweeping a public Wi-Fi can look hostile. A scan asked from the app may be active anywhere.
    pub active_on_trusted: bool,
    /// Alert when an unknown device joins a trusted network.
    pub alert_new_devices: bool,
}

impl Default for LanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_interval_minutes: 15,
            active_on_trusted: true,
            alert_new_devices: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PermissionsAuditConfig {
    /// Periodic audit of the privacy permissions (TCC) with alerts on new high-risk grants.
    pub enabled: bool,
    pub interval_hours: u32,
    /// Alert when a new high-risk grant appears (unsigned / ad-hoc app with Accessibility, Screen Recording,
    /// Full Disk Access, Input Monitoring…).
    pub alert_high_risk: bool,
}

impl Default for PermissionsAuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: 24,
            alert_high_risk: true,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Travel mode
// ---------------------------------------------------------------------------------------------

/// `[travel]`: one-click hardening for public Wi-Fi ("Mode Voyage").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TravelConfig {
    /// On a network that is not in `vpn.trusted_networks`, raise an alert offering travel mode.
    pub suggest_on_untrusted: bool,
    /// Enable travel mode by itself on untrusted networks (DNS blocking once Internet answers, kill switch
    /// once the VPN connected). Back on a trusted network an alert offers to disable it; it is never
    /// disabled automatically (a network id can be spoofed).
    pub auto_enable: bool,
    /// Also make the application firewall block every incoming connection (AirPlay receiver, sharing…).
    pub block_all_incoming: bool,
    /// Turn AirDrop off while travelling (done by the app, as the user).
    pub airdrop_off: bool,
    /// Turn Bluetooth off while travelling (done by the app, as the user; disconnects AirPods, keyboards…).
    pub bluetooth_off: bool,
}

impl Default for TravelConfig {
    fn default() -> Self {
        Self {
            suggest_on_untrusted: true,
            auto_enable: false,
            block_all_incoming: false,
            airdrop_off: true,
            bluetooth_off: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_agent_validation() {
        let mut a = MailAgentConfig::default();
        assert!(is_ollama_model(a.local_model()));
        for (set, run) in [("qwen3:4b", "qwen3:4b-instruct"), ("qwen3:8b", "qwen3:8b")] {
            a.model = set.into();
            assert_eq!(a.local_model(), run);
        }
        assert!(
            is_ollama_model("qwen3:4b")
                && is_ollama_model("gemma3")
                && is_ollama_model("llama3.2:3b-instruct-q4_K_M")
        );
        assert!(!is_ollama_model("evil/model:latest"), "no user namespace");
        assert!(!is_ollama_model("registry.example.com/x"));
        assert!(!is_ollama_model("qwen3:4b; rm -rf /"));
        assert!(!is_ollama_model(""));
        let mut c = Config::default();
        assert!(
            c.validate().is_ok(),
            "disabled by default, nothing required"
        );
        c.mail_agent.enabled = true;
        assert!(c.validate().is_err(), "IMAP account required once enabled");
        c.mail_agent.imap_host = "imap.example.com".into();
        c.mail_agent.imap_username = "rgpd@example.com".into();
        assert!(c.validate().is_ok());
        c.mail_agent.notes_dir = "/etc/notes".into();
        assert!(c.validate().is_err());
        c.mail_agent.notes_dir = "~/../root".into();
        assert!(c.validate().is_err());
        c.mail_agent.notes_dir = String::new();
        c.mail_agent.mailbox = "INBOX\"\r\nA1 DELETE".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn full_scan_section_validates() {
        let c = Config::default();
        // ClamAV goes through the on-demand clamd: cheap enough for whole-disk scans.
        assert!(c.full_scan.auto && c.full_scan.clamav && !c.full_scan.external_volumes);
        assert!(c.scan.uses_clamd() && c.scan.isolation == ISOLATION_SANDBOX);
        assert!(Config::from_toml("[scan]\nclamav_engine = \"clamdscan\"\n").is_err());
        assert!(Config::from_toml("[scan]\nisolation = \"none\"\n").is_err());
        assert!(Config::from_toml("[scan]\nclamd_idle_minutes = 0\n").is_err());
        assert!(Config::from_toml("[scan]\nwatch_skip_dirs = [\"a/b\"]\n").is_err());
        assert!(
            Config::from_toml("[scan]\nisolation = \"off\"\nclamav_engine = \"clamscan\"\n")
                .is_ok()
        );
        assert_eq!(c.full_scan.interval_days, 7);
        assert!(Config::from_toml("[full_scan]\ninterval_days = 0\n").is_err());
        assert!(Config::from_toml("[full_scan]\ninterval_days = 91\n").is_err());
        assert!(Config::from_toml("[full_scan]\nidle_minutes = 241\n").is_err());
        assert_eq!(Config::default().scan.threads, 0);
        assert!(Config::from_toml("[scan]\nthreads = 17\n").is_err());
        assert!(Config::from_toml("[scan]\nthreads = 8\n").is_ok());
        let c = Config::from_toml("[full_scan]\nauto = false\ninterval_days = 30\n").unwrap();
        assert!(!c.full_scan.auto && c.full_scan.require_ac_power);
    }

    #[test]
    fn intelligence_section_validates() {
        let c = Config::default();
        assert!(c.intelligence.domain_model && !c.intelligence.block_ml_domains);
        assert!(Config::from_toml("[intelligence]\nlearning_days = 0\n").is_err());
        assert!(Config::from_toml("[intelligence]\nanomaly_threshold = 0.2\n").is_err());
        assert!(Config::from_toml("[intelligence]\nmax_anomaly_alerts_per_day = 0\n").is_err());
        assert!(
            Config::from_toml("[intelligence]\ndomain_allowlist = [\"example.com\"]\n").is_ok()
        );
        assert!(
            Config::from_toml("[intelligence]\ndomain_allowlist = [\"Example.com\"]\n").is_err()
        );
        assert!(Config::from_toml("[intelligence]\ndomain_allowlist = [\"localhost\"]\n").is_err());
        let c = Config::from_toml("[intelligence]\nblock_ml_domains = true\n").unwrap();
        assert!(c.intelligence.block_ml_domains && c.intelligence.learning_days == 7);
    }

    #[test]
    fn protection_sections_validate() {
        let c = Config::default();
        assert!(c.validate().is_ok());
        assert!(
            Config::from_toml("[vpn]\nmode = \"untrusted_networks\"\nkill_switch = true\n").is_ok()
        );
        assert!(
            Config::from_toml("[vpn]\ntrusted_networks = [\"gw:aa:bb:cc:dd:ee:ff\"]\n").is_ok()
        );
        assert!(
            Config::from_toml("[vpn]\ntrusted_networks = [\"gw:AA:bb:cc:dd:ee:ff\"]\n").is_err()
        );
        assert!(Config::from_toml("[vpn]\nexternal_server_addresses = [\"vpn.example.com\", \"203.0.113.7\", \"2001:db8::1\"]\n").is_ok());
        assert!(Config::from_toml("[vpn]\nexternal_server_addresses = [\"https://x\"]\n").is_err());
        assert!(Config::from_toml("[guard]\nsnapshot_interval_minutes = 5\n").is_err());
        assert!(Config::from_toml("[guard]\ntrusted_team_ids = [\"2BUA8C4S2C\"]\n").is_ok());
        assert!(Config::from_toml("[guard]\ntrusted_team_ids = [\"nope\"]\n").is_err());
        assert!(Config::from_toml("[network]\npoll_seconds = 1\n").is_err());
        assert!(Config::from_toml("[data_removal]\nregions = [\"eu\", \"mars\"]\n").is_err());
        assert!(Config::from_toml("[data_removal]\nsend_mode = \"smtp\"\n").is_err());
        assert!(Config::from_toml(
            "[data_removal]\nsend_mode = \"smtp\"\nsmtp_host = \"smtp.gmail.com\"\nfrom_address = \"q@example.com\"\n"
        )
        .is_ok());
        assert!(Config::from_toml("[breach]\nemails = [\"not an email\"]\n").is_err());
        assert!(Config::from_toml("[aliases]\nbase_url = \"http://addy.local\"\n").is_err());
    }

    #[test]
    fn tor_section_validates() {
        assert_eq!(Config::from_toml("").unwrap().tor, TorConfig::default());
        let app = "/Applications/Firefox.app".to_string();
        let mut c = Config::default();
        c.dns.enabled = true;
        c.tor = TorConfig {
            enabled: true,
            apps: vec![app.clone()],
        };
        c.validate().unwrap();
        assert_eq!(Config::from_toml(&c.to_toml().unwrap()).unwrap(), c);

        let refused = |f: &dyn Fn(&mut Config)| {
            let mut bad = c.clone();
            f(&mut bad);
            assert!(bad.validate().is_err());
            bad
        };
        for f in [
            &(|c: &mut Config| c.dns.enabled = false) as &dyn Fn(&mut Config),
            &|c| c.vpn.mode = VpnMode::Always,
            &|c| c.vpn.mode = VpnMode::UntrustedNetworks,
            &|c| c.tor.apps.clear(),
        ] {
            // Only a problem while the mode is on.
            let mut off = refused(f);
            off.tor.enabled = false;
            off.validate().unwrap();
        }
        refused(&|c| c.tor.apps.push(app.clone()));
        refused(&|c| c.tor.apps = (0..33).map(|i| format!("/A/{i}.app")).collect());
        for path in [
            "Firefox.app",
            "/Applications/Firefox",
            "/Applications/../x.app",
            "/Applications//x.app",
            "/Applications/x.app/",
            "/Applications/x\n.app",
        ] {
            refused(&|c| c.tor.apps = vec![path.into()]);
        }
    }

    #[test]
    fn syntax_helpers() {
        assert!(is_email("q.m+tag@sub.example.fr"));
        assert!(!is_email("q@localhost"));
        assert!(!is_email("a b@example.com"));
        assert!(!is_email("<x@example.com>"));
        assert!(is_host_or_ip("smtp.gmail.com") && is_host_or_ip("::1") && !is_host_or_ip("a..b"));
        assert!(is_team_id("EQHXZ8M8AV") && !is_team_id("eqhxz8m8av"));
        assert!(is_network_id("gw:00:11:22:aa:bb:cc") && !is_network_id("gw:00:11:22:aa:bb"));
    }

    #[test]
    fn default_roundtrip() {
        let c = Config::default();
        let s = c.to_toml().unwrap();
        assert_eq!(Config::from_toml(&s).unwrap(), c);
    }

    #[test]
    fn partial_file_uses_defaults() {
        let c = Config::from_toml("[dns]\nenabled = true\n").unwrap();
        assert!(c.dns.enabled);
        assert_eq!(c.scan, ScanConfig::default());
        assert_eq!(c.travel, TravelConfig::default());
        let t = Config::from_toml("[travel]\nauto_enable = true\n").unwrap();
        assert!(t.travel.auto_enable && t.travel.suggest_on_untrusted && !t.travel.bluetooth_off);
    }

    #[test]
    fn rejects_bad_values() {
        assert!(Config::from_toml("[ml]\nsuspicious_threshold = 3.0\n").is_err());
        assert!(Config::from_toml("[dns]\nlisten = \"203.0.113.5:53\"\n").is_err());
        assert!(Config::from_toml("[dns]\nlisten = \"0.0.0.0:53\"\n").is_err());
        assert!(Config::from_toml("[dns]\nlisten = \"[::1]:53\"\n").is_ok());
        assert!(Config::from_toml("[updates]\ndb_base_url = \"http://evil\"\n").is_err());
        assert!(Config::from_toml("[security]\nspyware_scan_weekday = 0\n").is_err());
        assert!(Config::from_toml("[security]\nspyware_scan_hour = 24\n").is_err());
        let c = Config::from_toml("[security]\nspyware_scan_weekly = false\n").unwrap();
        assert!(!c.security.spyware_scan_weekly && c.security.posture_checks);
    }

    #[test]
    fn lan_and_permissions_sections() {
        let c = Config::default();
        assert!(
            c.lan.enabled
                && c.lan.scan_interval_minutes == 15
                && c.permissions.interval_hours == 24
        );
        assert!(Config::from_toml("[lan]\nscan_interval_minutes = 1\n").is_err());
        assert!(Config::from_toml(
            "[lan]\nscan_interval_minutes = 60\nactive_on_trusted = false\n"
        )
        .is_ok());
        assert!(Config::from_toml("[permissions]\ninterval_hours = 0\n").is_err());
        assert!(Config::from_toml("[permissions]\nalert_high_risk = false\n").is_ok());
    }

    #[test]
    fn missing_file_is_default() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load(&d.path().join("nope.toml")).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn mail_agent_authserv_id_is_never_empty() {
        let mut c = Config::default();
        for bad in ["", "  ", "a b", "mx.example;dmarc=pass"] {
            c.mail_agent.authserv_id = Some(bad.into());
            assert!(c.mail_agent.validate().is_err(), "{bad:?}");
        }
        for ok in [None, Some("mx.example.com".to_string())] {
            c.mail_agent.authserv_id = ok;
            c.mail_agent.validate().unwrap();
        }
    }
}
