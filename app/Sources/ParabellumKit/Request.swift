import Foundation

/// Every command of `crates/pb-core/src/ipc.rs` (`Request`), encoded as
/// `{"id":N,"cmd":"<snake_case>",…fields}` — snake_case keys, nil optionals omitted, every other field
/// always present (exactly what serde produces for `RequestEnvelope`).
///
/// The comment of each case names the type of the response `data`.
public enum Request: Sendable, Equatable {
    /// → `PingResponse`
    case ping
    /// → `StatusInfo`
    case status
    /// → `JobStarted`
    case scan(paths: [String], recursive: Bool = true, useClamav: Bool? = nil)
    /// → `null`
    case cancelScan(jobId: String)
    /// → `[ScanJobSummary]`
    case listJobs(limit: Int = 100)
    /// → `ScanJobDetail`
    case getJob(jobId: String)
    /// → `[SecurityAlert]`
    case listAlerts(limit: Int = 100, includeResolved: Bool = false, beforeId: Int64? = nil)
    /// → `SecurityAlert` (updated)
    case resolveAlert(alertId: Int64, action: AlertAction)
    /// → `[QuarantineEntry]`
    case listQuarantine
    /// → `QuarantineEntry`
    case quarantinePath(path: String)
    /// → `RestoredPath`
    case restore(entryId: String, allow: Bool = false)
    /// → `null`
    case deleteQuarantined(entryId: String)
    /// → `null`
    case reportFalsePositive(sha256: String, path: String? = nil, note: String? = nil)
    /// → `[PersistenceItem]`
    case listPersistence(onlyNew: Bool = false)
    /// → `PersistenceItem`
    case setPersistenceStatus(itemId: String, status: PersistenceStatus)
    /// → `[DeviceInfo]`
    case listDevices(kind: DeviceKind? = nil)
    /// → `DeviceInfo`
    case setDeviceTrust(deviceId: String, trust: DeviceTrust)
    /// → `JobStarted` (completion pushed as `update_finished`)
    case updateNow(target: UpdateTarget)
    /// → `[ComponentStatus]`
    case listComponents
    /// → `JobStarted`
    case installComponent(name: String)
    /// → `[ComponentStatus]`
    case setComponentAutoUpdate(name: String, autoUpdate: Bool)
    /// → `DnsStatus`
    case getDns
    /// → `DnsStatus`
    case setDns(enabled: Bool)
    /// Pause DNS filtering for `minutes` (1…1440) without changing the configuration; 0 resumes.
    /// → `DnsStatus`
    case dnsPause(minutes: Int)
    /// → `AdblockStatus`
    case adblockStatus
    /// → `Config`
    case getConfig
    /// Replace the whole config. `preserving` is the raw JSON last received from `get_config`: keys this
    /// build does not know are kept (deep merge) so a newer daemon never loses settings. It is also sent
    /// as `base`: the daemon then applies only the fields this draft changed onto its current
    /// configuration, so travel mode / trusted networks / allowed domains changed meanwhile are not
    /// reverted by a stale snapshot. → `Config`
    case setConfig(Config, preserving: JSONValue? = nil)
    /// 0 = resume now. → `StatusInfo`
    case setProtection(pausedMinutes: Int)
    /// Daily report of `date` (`YYYY-MM-DD`), latest when nil. → `DailyReport?`
    case dailyReport(date: String? = nil)
    /// Newest first. → `[DailyReportSummary]`
    case listDailyReports(limit: Int = 30)
    /// Builds today's report now. → `DailyReport`
    case generateDailyReport
    /// 0 = current week. → `WeeklyReport`
    case weeklyReport(weekOffset: Int = 0)
    /// → `JobStarted`
    case retroHunt(days: Int = 30)
    /// Mercenary-spyware check (Zero Breach Toolkit); progress as `scan_progress` with origin `spyware`.
    /// → `JobStarted`
    case spywareScan
    /// iPhone backups of the console user on this Mac. → `[IphoneBackup]`
    case iphoneBackups
    /// Check an iPhone backup with MVT; `password` for an encrypted backup (memory only, never stored).
    /// Progress as `scan_progress` with origin `iphone`. → `JobStarted`
    case iphoneCheck(backupId: String, password: String? = nil)
    /// Whole-Mac scan; nil = the `[full_scan]` setting. Administrator approval. → `JobStarted`
    case fullScan(useClamav: Bool? = nil, externalVolumes: Bool? = nil)
    /// Full alert report rendered by the daemon; days `YYYY-MM-DD` (`to` inclusive). → `AlertExport`
    case exportAlerts(format: AlertExportFormat, from: String? = nil, to: String? = nil,
                      includeResolved: Bool = true, minSeverity: Severity? = nil, lang: String? = nil)
    /// Local snapshots taken since `since` (Unix time), after a secure deletion. Admin. → `SnapshotPurge`
    case purgeSnapshots(since: Int64)
    /// macOS security settings; `refresh` re-runs the checks. → `[PostureCheck]`
    case posture(refresh: Bool = false)
    /// Start receiving events on this connection. → `null`
    case subscribe

    // VPN & networks
    /// → `VpnStatus`
    case vpnStatus
    /// Tunnel up now (manual override). → `VpnStatus`
    case vpnConnect
    /// Tunnel down (manual override until the next network change). Admin. → `VpnStatus`
    case vpnDisconnect
    /// Share link (`ss://`, `vless://`, `vmess://`, `trojan://`, `hysteria2://`, `tuic://`, `wireguard://`),
    /// subscription or WireGuard `.conf` text. Admin. → `VpnProfileInfo`
    case vpnImportProfile(profile: String)
    /// Admin. → `null`
    case vpnRemoveProfile
    /// → `LeakTestResult`
    case vpnLeakTest
    /// VPNs configured in macOS. → `[ExternalVpnService]`
    case vpnListServices
    /// Networks seen, current first. → `[NetworkInfo]`
    case listNetworks
    /// Trusting needs admin. → `NetworkInfo`
    case setNetworkTrust(networkId: String, trusted: Bool)

    // VPN keys (the key is `key_id` on the wire: `id` is the envelope's request number)
    /// → `VpnKeyStatus`
    case vpnKeyStatus
    /// Admin. A guest key is always a one-time key. → `VpnKeyBundle`
    case vpnKeyCreate(
        label: String, addresses: [String], expiresDays: Int? = nil, kind: VpnKeyKind = .exit, once: Bool = false
    )
    /// Admin. → `null`
    case vpnKeyRevoke(id: String)
    /// Exit through this key; nil = back to the imported VPN profile. Admin. → `VpnStatus`
    case vpnKeyUse(id: String? = nil)

    // Behaviour guard & snapshots
    /// → `GuardStatus`
    case guardStatus
    /// Newest first. → `[SnapshotInfo]`
    case listSnapshots
    /// → `SnapshotInfo`
    case createSnapshot
    /// Copy `path` (in the console user's home) as it was in `snapshot` to `~/Parabellum-Restauration/…`.
    /// Admin. → `RestoredTo`
    case restoreFromSnapshot(snapshot: String, path: String)

    // Privacy
    /// Masked unless `reveal` (admin). → `IdentityProfile`
    case privacyGetProfile(reveal: Bool = false)
    /// Admin. → `IdentityProfile` (masked)
    case privacySetProfile(IdentityProfile)
    /// → `[BrokerInfo]`
    case privacyListBrokers
    /// → `[RemovalRequest]`
    case privacyListRequests
    /// → `RemovalSummary`
    case privacySummary
    /// Every broker of the configured regions without an open request, or only `brokerIds`. Admin.
    /// → `RemovalSummary`
    case privacyStartRemoval(brokerIds: [String]? = nil)
    /// → `RemovalRequest`
    case privacyUpdateRequest(requestId: String, status: RemovalStatus, note: String? = nil)
    /// Admin (contains your identity). → `MailDraft`
    case privacyDraft(requestId: String)
    /// Admin. → `ComplaintDraft`
    case privacyComplaint(requestId: String)
    /// Refusal text when the form is left to you; otherwise the daemon asks for administrator approval
    /// (the plan contains your identity). → `FormPlan`
    case privacyFormPlan(requestId: String)
    /// What the app did with the plan. → `FormReport`
    case privacyFormResult(FormResult)
    /// → `FormsFile`
    case privacyFormsSettings
    /// Turning it on is admin. `allowed`: broker id → data classes on top of name and email. → `FormsFile`
    case privacySetFormsSettings(enabled: Bool, allowed: [String: [DataClass]])
    /// Lift the pause. Admin. → `FormsFile`
    case privacyFormsResume
    /// Mail agent (reads the brokers' answers while the Mac is idle). -> `MailAgentStatus`
    case mailAgentStatus
    /// At the next idle moment. -> `MailAgentStatus`
    case mailAgentRun
    /// Right now, while the Mac is in use too. -> `MailAgentStatus`
    case mailAgentRunNow
    /// → `[BreachFinding]`
    case breachList
    /// → `[BreachFinding]`
    case breachCheckNow
    /// A leak is settled (password changed, account closed) or not. → `[BreachFinding]`
    case breachSetHandled(email: String, breach: String, handled: Bool)
    /// Computed from the stored state: nothing is looked up. → `VisibilityReport`
    case visibilityReport
    /// → `[EmailAlias]`
    case aliasList
    /// → `EmailAlias`
    case aliasCreate(label: String)

    // MARK: Intelligence
    /// -> `IntelligenceStatus`
    case intelStatus
    /// Score one domain now (read-only). -> `DomainVerdictInfo`
    case intelScoreDomain(domain: String)
    /// Never flag / block this domain again. Admin. -> `IntelligenceStatus`
    case intelAllowDomain(domain: String)
    /// "C'est normal": add an anomaly to the baseline. Admin. -> `IntelligenceStatus`
    case intelMarkNormal(anomalyId: String)
    /// Forget the baseline and learn again. Admin. -> `IntelligenceStatus`
    case intelResetBaseline

    // Local network & permissions audit
    /// Current network (or a known one) and the scan state. → `LanStatus`
    case lanStatus(networkId: String? = nil)
    /// Scan now (`active`: nil = policy, true = active even on an untrusted network, false = caches only);
    /// progress arrives as `lan` events. → `LanStatus`
    case lanScan(active: Bool? = nil)
    /// Rename (empty = clear) and / or mark known. Marking known is admin. → `LanDevice`
    case lanSetDevice(networkId: String, mac: String, name: String? = nil, trusted: Bool? = nil)
    /// → `null`
    case lanForgetDevice(networkId: String, mac: String)
    /// Top-20 TCP ports of an online device. → `LanDevice`
    case lanPorts(mac: String)
    /// TCC grants, risk-scored (installed app only). → `PermissionsReport`
    case permissionsAudit(refresh: Bool = false)

    // Travel mode
    /// → `TravelStatus`
    case travelStatus
    /// VPN always + kill switch, DNS blocking, stealth firewall; previous state saved. → `TravelStatus`
    case travelEnable
    /// Stricter level of travel mode, from nothing or over it; also repairs what is no longer in force. Turned
    /// off with `travelDisable`. → `TravelStatus`
    case highRiskEnable
    /// Restore what travel mode changed. Admin. → `TravelStatus`
    case travelDisable

    // Panic button
    /// → `PanicStatus`
    case panicStatus
    /// Cuts every network connection (loopback excepted) until restored or the Mac restarts. → `PanicStatus`
    case panicCutNetwork
    /// Admin. → `PanicStatus`
    case panicRestoreNetwork

    // Tor mode
    /// → `TorStatus`
    case torStatus
    /// Turns DNS blocking on too. Answers once the tunnel is open or everything has been undone. → `TorStatus`
    case torEnable
    /// The applications connect directly again. Admin. → `TorStatus`
    case torDisable
    /// `path`: absolute path of the `.app`. → `TorStatus`
    case torAddApp(path: String)
    /// The application connects directly again. Admin. → `TorStatus`
    case torRemoveApp(path: String)

    // Traces of this Mac
    /// Names of the Mac, Bonjour setting, kind of Wi-Fi address. → `IdentityStatus`
    case identityStatus
    /// Neutral names (previous ones saved); `quietBonjour` also stops Bonjour announcements after a restart.
    /// → `IdentityStatus`
    case identityMask(quietBonjour: Bool)
    /// Put the previous names and settings back. Admin. → `IdentityStatus`
    case identityRestore

    // Activity report
    /// `week` / `month`: `offset` 0 = current one. `custom`: `from` → `to` (`YYYY-MM-DD`, inclusive).
    /// → `ActivityReport`
    case report(period: ReportPeriod, offset: Int = 0, from: String? = nil, to: String? = nil)

    /// Wire name (`cmd`).
    public var command: String {
        switch self {
        case .ping: return "ping"
        case .status: return "status"
        case .scan: return "scan"
        case .cancelScan: return "cancel_scan"
        case .listJobs: return "list_jobs"
        case .getJob: return "get_job"
        case .listAlerts: return "list_alerts"
        case .resolveAlert: return "resolve_alert"
        case .listQuarantine: return "list_quarantine"
        case .quarantinePath: return "quarantine_path"
        case .restore: return "restore"
        case .deleteQuarantined: return "delete_quarantined"
        case .reportFalsePositive: return "report_false_positive"
        case .listPersistence: return "list_persistence"
        case .setPersistenceStatus: return "set_persistence_status"
        case .listDevices: return "list_devices"
        case .setDeviceTrust: return "set_device_trust"
        case .updateNow: return "update_now"
        case .listComponents: return "list_components"
        case .installComponent: return "install_component"
        case .setComponentAutoUpdate: return "set_component_auto_update"
        case .getDns: return "get_dns"
        case .setDns: return "set_dns"
        case .dnsPause: return "dns_pause"
        case .adblockStatus: return "adblock_status"
        case .getConfig: return "get_config"
        case .setConfig: return "set_config"
        case .setProtection: return "set_protection"
        case .dailyReport: return "daily_report"
        case .listDailyReports: return "list_daily_reports"
        case .generateDailyReport: return "generate_daily_report"
        case .weeklyReport: return "weekly_report"
        case .retroHunt: return "retro_hunt"
        case .spywareScan: return "spyware_scan"
        case .iphoneBackups: return "iphone_backups"
        case .iphoneCheck: return "iphone_check"
        case .fullScan: return "full_scan"
        case .purgeSnapshots: return "purge_snapshots"
        case .exportAlerts: return "export_alerts"
        case .posture: return "posture"
        case .subscribe: return "subscribe"
        case .vpnStatus: return "vpn_status"
        case .vpnConnect: return "vpn_connect"
        case .vpnDisconnect: return "vpn_disconnect"
        case .vpnImportProfile: return "vpn_import_profile"
        case .vpnRemoveProfile: return "vpn_remove_profile"
        case .vpnLeakTest: return "vpn_leak_test"
        case .vpnListServices: return "vpn_list_services"
        case .listNetworks: return "list_networks"
        case .setNetworkTrust: return "set_network_trust"
        case .vpnKeyStatus: return "vpn_key_status"
        case .vpnKeyCreate: return "vpn_key_create"
        case .vpnKeyRevoke: return "vpn_key_revoke"
        case .vpnKeyUse: return "vpn_key_use"
        case .guardStatus: return "guard_status"
        case .listSnapshots: return "list_snapshots"
        case .createSnapshot: return "create_snapshot"
        case .restoreFromSnapshot: return "restore_from_snapshot"
        case .privacyGetProfile: return "privacy_get_profile"
        case .privacySetProfile: return "privacy_set_profile"
        case .privacyListBrokers: return "privacy_list_brokers"
        case .privacyListRequests: return "privacy_list_requests"
        case .privacySummary: return "privacy_summary"
        case .privacyStartRemoval: return "privacy_start_removal"
        case .privacyUpdateRequest: return "privacy_update_request"
        case .privacyDraft: return "privacy_draft"
        case .privacyComplaint: return "privacy_complaint"
        case .privacyFormPlan: return "privacy_form_plan"
        case .privacyFormResult: return "privacy_form_result"
        case .privacyFormsSettings: return "privacy_forms_settings"
        case .privacySetFormsSettings: return "privacy_set_forms_settings"
        case .privacyFormsResume: return "privacy_forms_resume"
        case .mailAgentStatus: return "mail_agent_status"
        case .mailAgentRun: return "mail_agent_run"
        case .mailAgentRunNow: return "mail_agent_run_now"
        case .breachList: return "breach_list"
        case .breachCheckNow: return "breach_check_now"
        case .breachSetHandled: return "breach_set_handled"
        case .visibilityReport: return "visibility_report"
        case .aliasList: return "alias_list"
        case .aliasCreate: return "alias_create"
        case .intelStatus: return "intel_status"
        case .intelScoreDomain: return "intel_score_domain"
        case .intelAllowDomain: return "intel_allow_domain"
        case .intelMarkNormal: return "intel_mark_normal"
        case .intelResetBaseline: return "intel_reset_baseline"
        case .lanStatus: return "lan_status"
        case .lanScan: return "lan_scan"
        case .lanSetDevice: return "lan_set_device"
        case .lanForgetDevice: return "lan_forget_device"
        case .lanPorts: return "lan_ports"
        case .permissionsAudit: return "permissions_audit"
        // Travel mode
        case .travelStatus: return "travel_status"
        case .travelEnable: return "travel_enable"
        case .highRiskEnable: return "high_risk_enable"
        case .travelDisable: return "travel_disable"
        // Panic button
        case .panicStatus: return "panic_status"
        case .panicCutNetwork: return "panic_cut_network"
        case .panicRestoreNetwork: return "panic_restore_network"
        // Tor mode
        case .torStatus: return "tor_status"
        case .torEnable: return "tor_enable"
        case .torDisable: return "tor_disable"
        case .torAddApp: return "tor_add_app"
        case .torRemoveApp: return "tor_remove_app"
        // Traces of this Mac
        case .identityStatus: return "identity_status"
        case .identityMask: return "identity_mask"
        case .identityRestore: return "identity_restore"
        // Activity report
        case .report: return "report"
        }
    }

    /// Same classification as `Request::is_mutating` (the daemon checks the peer for these).
    public var isMutating: Bool {
        switch self {
        case .ping, .status, .listJobs, .getJob, .listAlerts, .listQuarantine, .listPersistence,
             .listDevices, .listComponents, .getDns, .adblockStatus, .getConfig, .weeklyReport, .posture,
             .subscribe:
            return false
        case .vpnStatus, .vpnListServices, .listNetworks, .guardStatus, .listSnapshots, .privacyListBrokers,
             .privacyListRequests, .privacySummary, .breachList, .aliasList:
            return false
        case .iphoneBackups:
            return false
        // intelStatus, lanStatus and report reveal browsing / LAN history: installed app/CLI only.
        // identityStatus reveals the names of the Mac: same rule.
        case .intelScoreDomain:
            return false
        // Travel mode
        case .travelStatus:
            return false
        // Panic button
        case .panicStatus:
            return false
        // Tor mode
        case .torStatus:
            return false
        case let .privacyGetProfile(reveal):
            return reveal
        default:
            return true
        }
    }

    /// Same classification as `Request::requires_admin` in Rust: protection-weakening or destructive
    /// commands. The daemon answers `auth_required` unless the envelope carries `auth` (base64 of an
    /// `AuthorizationExternalForm` holding `DaemonProtocol.adminRight`) or the peer is root.
    public var requiresAdmin: Bool {
        switch self {
        case .restore, .deleteQuarantined, .reportFalsePositive, .setConfig, .quarantinePath, .setPersistenceStatus,
             .fullScan, .purgeSnapshots:
            return true
        case .vpnDisconnect, .vpnImportProfile, .vpnRemoveProfile, .restoreFromSnapshot, .privacySetProfile,
             .privacyDraft, .privacyComplaint, .privacyStartRemoval, .privacyFormsResume:
            return true
        case let .privacySetFormsSettings(enabled, _):
            return enabled
        case .intelAllowDomain, .intelMarkNormal, .intelResetBaseline:
            return true
        case .vpnKeyCreate, .vpnKeyRevoke, .vpnKeyUse:
            return true
        // Travel mode
        case .travelDisable:
            return true
        // Panic button
        case .panicRestoreNetwork:
            return true
        // Tor mode
        case .torDisable, .torRemoveApp:
            return true
        // Traces of this Mac
        case .identityRestore:
            return true
        case let .setNetworkTrust(_, trusted):
            return trusted
        case let .lanSetDevice(_, _, _, trusted):
            return trusted == true
        case let .privacyGetProfile(reveal):
            return reveal
        case let .setDns(enabled):
            return !enabled
        case let .dnsPause(minutes):
            return minutes > 0
        case let .setProtection(pausedMinutes):
            return pausedMinutes > 0
        case let .setDeviceTrust(_, trust):
            return trust != .blocked
        case let .setComponentAutoUpdate(_, autoUpdate):
            return !autoUpdate
        case let .resolveAlert(_, action):
            switch action {
            case .allow, .restore, .trustDevice, .approvePersistence, .removePersistence, .reportFalsePositive,
                 .resumeProcess, .trustNetwork, .allowDomain, .markNormal, .trustLanDevice:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }

    /// The request envelope as a JSON tree. `auth` (omitted when nil) travels next to `id` / `cmd`.
    public func jsonObject(id: UInt64, auth: String? = nil) throws -> JSONValue {
        var o: [String: JSONValue] = [
            "id": .int(Int64(clamping: id)),
            "cmd": .string(command),
        ]
        if let auth {
            o["auth"] = .string(auth)
        }
        switch self {
        case .ping, .status, .listQuarantine, .listComponents, .getDns, .adblockStatus, .getConfig, .spywareScan,
             .subscribe, .generateDailyReport, .iphoneBackups:
            break
        case let .iphoneCheck(backupId, password):
            o["backup_id"] = .string(backupId)
            if let password { o["password"] = .string(password) }
        case .vpnStatus, .vpnConnect, .vpnDisconnect, .vpnRemoveProfile, .vpnLeakTest, .vpnListServices,
             .listNetworks, .guardStatus, .listSnapshots, .createSnapshot, .privacyListBrokers, .privacyListRequests,
             .privacySummary, .breachList, .breachCheckNow, .visibilityReport, .aliasList, .mailAgentStatus, .mailAgentRun,
             .mailAgentRunNow, .privacyFormsSettings, .privacyFormsResume:
            break
        // Travel mode
        case .travelStatus, .travelEnable, .highRiskEnable, .travelDisable:
            break
        // Panic button
        case .panicStatus, .panicCutNetwork, .panicRestoreNetwork:
            break
        // Tor mode
        case .torStatus, .torEnable, .torDisable:
            break
        case let .torAddApp(path), let .torRemoveApp(path):
            o["path"] = .string(path)
        // Traces of this Mac
        case .identityStatus, .identityRestore:
            break
        case let .identityMask(quietBonjour):
            o["quiet_bonjour"] = .bool(quietBonjour)
        case let .vpnImportProfile(profile):
            o["profile"] = .string(profile)
        case .vpnKeyStatus:
            break
        case let .vpnKeyCreate(label, addresses, expiresDays, kind, once):
            o["label"] = .string(label)
            o["addresses"] = .array(addresses.map { JSONValue.string($0) })
            if let expiresDays { o["expires_days"] = .int(Int64(expiresDays)) }
            // Daemon defaults (exit, not one-time) are left out.
            if kind != .exit { o["kind"] = .string(kind.rawValue) }
            if once { o["once"] = .bool(true) }
        case let .vpnKeyRevoke(id):
            o["key_id"] = .string(id)
        case let .vpnKeyUse(id):
            if let id { o["key_id"] = .string(id) }
        case let .setNetworkTrust(networkId, trusted):
            o["network_id"] = .string(networkId)
            o["trusted"] = .bool(trusted)
        case let .restoreFromSnapshot(snapshot, path):
            o["snapshot"] = .string(snapshot)
            o["path"] = .string(path)
        case let .breachSetHandled(email, breach, handled):
            o["email"] = .string(email)
            o["breach"] = .string(breach)
            o["handled"] = .bool(handled)
        case let .privacyGetProfile(reveal):
            o["reveal"] = .bool(reveal)
        case let .privacySetProfile(profile):
            o["profile"] = try JSONValue(encoding: profile)
        case let .privacyStartRemoval(brokerIds):
            if let brokerIds {
                o["broker_ids"] = .array(brokerIds.map { JSONValue.string($0) })
            }
        case let .privacyUpdateRequest(requestId, status, note):
            o["request_id"] = .string(requestId)
            o["status"] = .string(status.rawValue)
            if let note {
                o["note"] = .string(note)
            }
        case let .privacyDraft(requestId):
            o["request_id"] = .string(requestId)
        case let .privacyComplaint(requestId):
            o["request_id"] = .string(requestId)
        case let .privacyFormPlan(requestId):
            o["request_id"] = .string(requestId)
        case let .privacyFormResult(result):
            o["result"] = try JSONValue(encoding: result)
        case let .privacySetFormsSettings(enabled, allowed):
            o["enabled"] = .bool(enabled)
            o["allowed"] = .object(allowed.mapValues { classes in
                .array(classes.map { JSONValue.string($0.rawValue) })
            })
        case let .aliasCreate(label):
            o["label"] = .string(label)
        case .intelStatus, .intelResetBaseline:
            break
        case let .intelScoreDomain(domain), let .intelAllowDomain(domain):
            o["domain"] = .string(domain)
        case let .intelMarkNormal(anomalyId):
            o["anomaly_id"] = .string(anomalyId)
        case let .scan(paths, recursive, useClamav):
            o["paths"] = .array(paths.map { JSONValue.string($0) })
            o["recursive"] = .bool(recursive)
            if let useClamav {
                o["use_clamav"] = .bool(useClamav)
            }
        case let .exportAlerts(format, from, to, includeResolved, minSeverity, lang):
            o["format"] = .string(format.rawValue)
            if let from { o["from"] = .string(from) }
            if let to { o["to"] = .string(to) }
            o["include_resolved"] = .bool(includeResolved)
            if let minSeverity { o["min_severity"] = .string(minSeverity.rawValue) }
            if let lang { o["lang"] = .string(lang) }
        case let .purgeSnapshots(since):
            o["since"] = .int(since)
        case let .fullScan(useClamav, externalVolumes):
            if let useClamav {
                o["use_clamav"] = .bool(useClamav)
            }
            if let externalVolumes {
                o["external_volumes"] = .bool(externalVolumes)
            }
        case let .cancelScan(jobId):
            o["job_id"] = .string(jobId)
        case let .listJobs(limit):
            o["limit"] = .int(Int64(limit))
        case let .getJob(jobId):
            o["job_id"] = .string(jobId)
        case let .listAlerts(limit, includeResolved, beforeId):
            o["limit"] = .int(Int64(limit))
            o["include_resolved"] = .bool(includeResolved)
            if let beforeId { o["before_id"] = .int(beforeId) }
        case let .resolveAlert(alertId, action):
            o["alert_id"] = .int(alertId)
            o["action"] = .string(action.rawValue)
        case let .quarantinePath(path):
            o["path"] = .string(path)
        case let .restore(entryId, allow):
            o["entry_id"] = .string(entryId)
            o["allow"] = .bool(allow)
        case let .deleteQuarantined(entryId):
            o["entry_id"] = .string(entryId)
        case let .reportFalsePositive(sha256, path, note):
            o["sha256"] = .string(sha256)
            if let path {
                o["path"] = .string(path)
            }
            if let note {
                o["note"] = .string(note)
            }
        case let .listPersistence(onlyNew):
            o["only_new"] = .bool(onlyNew)
        case let .setPersistenceStatus(itemId, status):
            o["item_id"] = .string(itemId)
            o["status"] = .string(status.rawValue)
        case let .listDevices(kind):
            if let kind {
                o["kind"] = .string(kind.rawValue)
            }
        case let .setDeviceTrust(deviceId, trust):
            o["device_id"] = .string(deviceId)
            o["trust"] = .string(trust.rawValue)
        case let .updateNow(target):
            o["target"] = .string(target.rawValue)
        case let .installComponent(name):
            o["name"] = .string(name)
        case let .setComponentAutoUpdate(name, autoUpdate):
            o["name"] = .string(name)
            o["auto_update"] = .bool(autoUpdate)
        case let .setDns(enabled):
            o["enabled"] = .bool(enabled)
        case let .dnsPause(minutes):
            o["minutes"] = .int(Int64(minutes))
        case let .setConfig(config, preserving):
            let known = try JSONValue(encoding: config)
            if let preserving {
                o["config"] = preserving.merging(known)
                o["base"] = preserving
            } else {
                o["config"] = known
            }
        case let .setProtection(pausedMinutes):
            o["paused_minutes"] = .int(Int64(pausedMinutes))
        case let .dailyReport(date):
            if let date { o["date"] = .string(date) }
        case let .listDailyReports(limit):
            o["limit"] = .int(Int64(limit))
        case let .weeklyReport(weekOffset):
            o["week_offset"] = .int(Int64(weekOffset))
        case let .retroHunt(days):
            o["days"] = .int(Int64(days))
        case let .posture(refresh):
            o["refresh"] = .bool(refresh)
        case let .lanStatus(networkId):
            if let networkId {
                o["network_id"] = .string(networkId)
            }
        case let .lanScan(active):
            if let active {
                o["active"] = .bool(active)
            }
        case let .lanSetDevice(networkId, mac, name, trusted):
            o["network_id"] = .string(networkId)
            o["mac"] = .string(mac)
            if let name {
                o["name"] = .string(name)
            }
            if let trusted {
                o["trusted"] = .bool(trusted)
            }
        case let .lanForgetDevice(networkId, mac):
            o["network_id"] = .string(networkId)
            o["mac"] = .string(mac)
        case let .lanPorts(mac):
            o["mac"] = .string(mac)
        case let .permissionsAudit(refresh):
            o["refresh"] = .bool(refresh)
        // Activity report
        case let .report(period, offset, from, to):
            o["period"] = .string(period.rawValue)
            o["offset"] = .int(Int64(offset))
            if let from {
                o["from"] = .string(from)
            }
            if let to {
                o["to"] = .string(to)
            }
        }
        return .object(o)
    }

    /// One JSON object, without the trailing newline.
    public func encode(id: UInt64, auth: String? = nil) throws -> Data {
        let encoder = JSONEncoder()
        // Never `.prettyPrinted`: the protocol is one object per line.
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(jsonObject(id: id, auth: auth))
    }

    /// One `\n`-terminated JSON line, ready to be written to the socket.
    public func encodeLine(id: UInt64, auth: String? = nil) throws -> Data {
        var data = try encode(id: id, auth: auth)
        data.append(0x0A)
        return data
    }
}
