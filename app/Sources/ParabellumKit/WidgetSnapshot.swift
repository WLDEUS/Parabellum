import Foundation

/// What the desktop widget shows. Written by the app (as the user) into the widget's own sandbox container
/// — the only place a sandboxed widget can read without an App Group (which needs a paid Team ID) — and read
/// by the widget from its home directory. Foundation-only: this file is also compiled into the widget
/// extension by `scripts/build-widget.sh`.
public struct WidgetSnapshot: Codable, Sendable, Hashable {
    /// `active`, `paused`, `degraded`, `unreachable`.
    public var protection: String
    /// French, e.g. `Protection active`.
    public var protectionLabel: String
    public var openAlerts: Int
    /// French VPN state (`connecté`, `déconnecté`…); nil when no VPN is configured.
    public var vpnLabel: String?
    public var vpnConnected: Bool
    public var travelActive: Bool
    /// Unix time of the last finished scan.
    public var lastScan: Int64?
    /// Unix time this snapshot was written.
    public var updatedAt: Int64
    // Optional fields (added with the macguard widgets): an older snapshot still decodes.
    /// `ok`, `warning`, `threat`, `neutral` (same rule as the menu bar icon).
    public var level: String?
    /// Open alerts of high / critical severity.
    public var openThreats: Int?
    public var quarantined: Int?
    /// Issues then warnings, at most 3.
    public var notes: [String]?
    /// Open alerts, most severe first, at most 4.
    public var threats: [WidgetAlertLine]?
    public var lastFullScan: Int64?
    /// Update sources that are enabled.
    public var sources: [WidgetSource]?
    /// Today's report: `ok`, `attention`, `critical`.
    public var dailyVerdict: String?
    public var dailyHeadline: String?
    public var dnsEnabled: Bool?
    public var dnsPausedUntil: Int64?
    /// `sandbox`, `user`, `off`.
    public var isolation: String?

    public init(
        protection: String,
        protectionLabel: String,
        openAlerts: Int,
        vpnLabel: String?,
        vpnConnected: Bool,
        travelActive: Bool,
        lastScan: Int64?,
        updatedAt: Int64,
        level: String? = nil,
        openThreats: Int? = nil,
        quarantined: Int? = nil,
        notes: [String]? = nil,
        threats: [WidgetAlertLine]? = nil,
        lastFullScan: Int64? = nil,
        sources: [WidgetSource]? = nil,
        dailyVerdict: String? = nil,
        dailyHeadline: String? = nil,
        dnsEnabled: Bool? = nil,
        dnsPausedUntil: Int64? = nil,
        isolation: String? = nil
    ) {
        self.protection = protection
        self.protectionLabel = protectionLabel
        self.openAlerts = openAlerts
        self.vpnLabel = vpnLabel
        self.vpnConnected = vpnConnected
        self.travelActive = travelActive
        self.lastScan = lastScan
        self.updatedAt = updatedAt
        self.level = level
        self.openThreats = openThreats
        self.quarantined = quarantined
        self.notes = notes
        self.threats = threats
        self.lastFullScan = lastFullScan
        self.sources = sources
        self.dailyVerdict = dailyVerdict
        self.dailyHeadline = dailyHeadline
        self.dnsEnabled = dnsEnabled
        self.dnsPausedUntil = dnsPausedUntil
        self.isolation = isolation
    }

    enum CodingKeys: String, CodingKey {
        case protection
        case protectionLabel = "protection_label"
        case openAlerts = "open_alerts"
        case vpnLabel = "vpn_label"
        case vpnConnected = "vpn_connected"
        case travelActive = "travel_active"
        case lastScan = "last_scan"
        case updatedAt = "updated_at"
        case level
        case openThreats = "open_threats"
        case quarantined
        case notes
        case threats
        case lastFullScan = "last_full_scan"
        case sources
        case dailyVerdict = "daily_verdict"
        case dailyHeadline = "daily_headline"
        case dnsEnabled = "dns_enabled"
        case dnsPausedUntil = "dns_paused_until"
        case isolation
    }

    /// Most severe open alerts first, then newest; at most `limit`.
    public static func topThreats(_ alerts: [(id: Int64, ts: Int64, severityRank: Int, severity: String, title: String)], limit: Int = 4) -> [WidgetAlertLine] {
        alerts
            .sorted { ($0.severityRank, $0.ts) > ($1.severityRank, $1.ts) }
            .prefix(limit)
            .map { WidgetAlertLine(id: $0.id, ts: $0.ts, severity: $0.severity, title: String($0.title.prefix(120))) }
    }

    /// Bundle identifier of the widget extension (must start with the app's).
    public static let widgetBundleId = "com.wldeus.parabellum.widget"
    public static let fileName = "widget-status.json"

    /// The widget's container data directory, seen from the (non-sandboxed) app. It exists only once macOS
    /// has run the widget (added to the desktop / Notification Center); the app never creates it.
    public static func containerDataDirectory(home: URL) -> URL {
        home.appendingPathComponent("Library/Containers", isDirectory: true)
            .appendingPathComponent(widgetBundleId, isDirectory: true)
            .appendingPathComponent("Data", isDirectory: true)
    }

    public static let placeholder = WidgetSnapshot(
        protection: "active",
        protectionLabel: String(localized: "Protection active"),
        openAlerts: 0,
        vpnLabel: String(localized: "connecté"),
        vpnConnected: true,
        travelActive: false,
        lastScan: nil,
        updatedAt: 0,
        level: "ok",
        openThreats: 0,
        quarantined: 0,
        notes: [],
        threats: [],
        sources: [
            WidgetSource(label: String(localized: "Base de menaces"), lastSuccess: nil, stale: false),
            WidgetSource(label: String(localized: "Signatures ClamAV"), lastSuccess: nil, stale: false),
        ],
        dailyVerdict: "ok",
        dnsEnabled: true,
        isolation: "sandbox"
    )
}

/// One open alert shown by the widget.
public struct WidgetAlertLine: Codable, Sendable, Hashable, Identifiable {
    public var id: Int64
    public var ts: Int64
    /// `low`, `medium`, `high`, `critical`.
    public var severity: String
    public var title: String

    public init(id: Int64, ts: Int64, severity: String, title: String) {
        self.id = id
        self.ts = ts
        self.severity = severity
        self.title = title
    }
}

/// Freshness of one update source shown by the widget.
public struct WidgetSource: Codable, Sendable, Hashable, Identifiable {
    public var label: String
    public var lastSuccess: Int64?
    public var stale: Bool

    public var id: String { label }

    public init(label: String, lastSuccess: Int64?, stale: Bool) {
        self.label = label
        self.lastSuccess = lastSuccess
        self.stale = stale
    }

    enum CodingKeys: String, CodingKey {
        case label
        case lastSuccess = "last_success"
        case stale
    }
}
