import ParabellumKit
import SwiftUI

// Colors and SF Symbols for model enums (French labels live in ParabellumKit/Labels.swift).

extension Verdict {
    var color: Color {
        switch self {
        case .clean: return .green
        case .suspicious: return .orange
        case .malicious: return .red
        case .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .clean: return "checkmark.seal.fill"
        case .suspicious: return "exclamationmark.triangle.fill"
        case .malicious: return "xmark.octagon.fill"
        case .unknown: return "questionmark.circle"
        }
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .info: return .blue
        case .low: return .teal
        case .medium: return .yellow
        case .high: return .orange
        case .critical: return .red
        case .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .info: return "info.circle.fill"
        case .low: return "exclamationmark.circle"
        case .medium: return "exclamationmark.circle.fill"
        case .high: return "exclamationmark.triangle.fill"
        case .critical: return "xmark.octagon.fill"
        case .unknown: return "questionmark.circle"
        }
    }
}

extension ProtectionState {
    var color: Color {
        switch self {
        case .active: return .green
        case .paused: return .gray
        case .degraded: return .orange
        case .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .active: return "checkmark.shield.fill"
        case .paused: return "pause.circle.fill"
        case .degraded: return "exclamationmark.shield.fill"
        case .unknown: return "shield"
        }
    }
}

extension ComponentState {
    var color: Color {
        switch self {
        case .installed: return .green
        case .updateAvailable, .updating: return .blue
        case .needsUserAction: return .orange
        case .error: return .red
        case .notInstalled, .disabled, .unknown: return .gray
        }
    }
}

extension ExtensionState {
    var color: Color {
        switch self {
        case .enabled: return .green
        case .installedDisabled: return .orange
        case .notInstalled: return .red
        case .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .enabled: return "checkmark.circle.fill"
        case .installedDisabled: return "pause.circle.fill"
        case .notInstalled: return "xmark.circle.fill"
        case .unknown: return "questionmark.circle"
        }
    }
}

extension AlertKind {
    var symbol: String {
        switch self {
        case .malware: return "ladybug.fill"
        case .suspicious: return "exclamationmark.triangle"
        case .persistence: return "arrow.triangle.2.circlepath"
        case .device: return "cable.connector"
        case .network: return "network"
        case .update: return "arrow.down.circle"
        case .system: return "gearshape"
        case .behavior: return "eye.trianglebadge.exclamationmark"
        case .privacy: return "hand.raised.fill"
        case .unknown: return "bell"
        }
    }
}

extension DeviceKind {
    var symbol: String {
        switch self {
        case .volume: return "externaldrive"
        case .hid: return "keyboard"
        case .usb: return "cable.connector"
        case .bluetooth: return "antenna.radiowaves.left.and.right"
        case .networkInterface: return "network"
        case .thunderbolt: return "bolt.horizontal"
        case .wifiNetwork: return "wifi"
        case .unknown: return "questionmark.circle"
        }
    }

    /// Display order of the device sections (keyboards first: BadUSB).
    static let displayOrder: [DeviceKind] = [
        .hid, .volume, .usb, .thunderbolt, .bluetooth, .networkInterface, .wifiNetwork, .unknown,
    ]
}

extension DeviceTrust {
    var color: Color {
        switch self {
        case .unknown: return .orange
        case .trusted: return .green
        case .blocked: return .red
        }
    }
}

extension PersistenceStatus {
    var color: Color {
        switch self {
        case .new: return .orange
        case .approved, .baseline: return .green
        case .removed, .quarantined: return .gray
        case .unknown: return .gray
        }
    }
}

extension JobState {
    var color: Color {
        switch self {
        case .queued, .running: return .blue
        case .finished: return .green
        case .cancelled: return .gray
        case .failed: return .red
        case .unknown: return .gray
        }
    }
}

extension SigningInfo {
    /// One-line French summary.
    var summary: String {
        if !signed {
            return String(localized: "Non signé")
        }
        if !valid {
            return String(localized: "Signature invalide")
        }
        if apple {
            return String(localized: "Signé par Apple")
        }
        if adhoc {
            return String(localized: "Signature ad hoc")
        }
        var parts: [String] = []
        if let authority {
            parts.append(authority)
        } else if let teamId {
            parts.append("Team ID \(teamId)")
        } else {
            parts.append(String(localized: "Signé"))
        }
        if let notarized {
            parts.append(notarized ? String(localized: "notarisé") : String(localized: "non notarisé"))
        }
        return parts.joined(separator: " · ")
    }

    var isTrustworthy: Bool {
        signed && valid && !adhoc && (apple || notarized == true)
    }
}

extension VpnState {
    var color: Color {
        switch self {
        case .connected: return .green
        case .connecting, .disconnecting: return .blue
        case .error: return .red
        case .disconnected, .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .connected: return "lock.shield.fill"
        case .connecting, .disconnecting: return "arrow.triangle.2.circlepath"
        case .error: return "exclamationmark.shield.fill"
        case .disconnected, .unknown: return "shield.slash"
        }
    }
}

extension TorSituation {
    var color: Color {
        switch self {
        case .connected: return .green
        case .starting: return .blue
        case .notStarted, .reconnecting: return .orange
        case .failed: return .red
        case .off, .unknown: return .gray
        }
    }

    var symbol: String {
        switch self {
        case .connected: return "lock.shield.fill"
        case .starting: return "arrow.triangle.2.circlepath"
        case .reconnecting: return "hand.raised.fill"
        case .failed: return "exclamationmark.shield.fill"
        case .notStarted: return "exclamationmark.triangle.fill"
        case .off: return "shield.slash"
        case .unknown: return "questionmark.circle"
        }
    }
}

extension KillSwitchState {
    var color: Color {
        switch self {
        case .armed: return .green
        case .blocking: return .orange
        case .error: return .red
        case .off, .unknown: return .gray
        }
    }
}

extension RemovalStatus {
    var color: Color {
        switch self {
        case .completed: return .green
        case .sent, .reminded: return .blue
        case .queued, .draftReady: return .secondary
        case .needsForm, .needsYou: return .orange
        case .escalated, .failed, .refused: return .red
        case .unknown: return .gray
        }
    }
}
