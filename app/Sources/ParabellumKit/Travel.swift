import Foundation

// Travel mode ("Mode Voyage"): mirrors `TravelStatus` / `TravelItem` of `crates/pb-core/src/model.rs` and
// `TravelConfig` of `config.rs`, plus the pure rules of the per-user part (AirDrop, Bluetooth) the app applies.

/// One setting travel mode changed (and will put back).
public struct TravelItem: Codable, Sendable, Hashable, Identifiable {
    /// `vpn_mode`, `kill_switch`, `dns`, `firewall`, `stealth`, `block_all`, `block_new_volumes`…
    public let id: String
    public let label: String

    public init(id: String, label: String) {
        self.id = id
        self.label = label
    }
}

public struct TravelStatus: Codable, Sendable, Hashable {
    public let active: Bool
    /// The stricter level is on ("Mode Haut risque", docs/HIGH-RISK.md).
    public let highRisk: Bool
    public let since: Int64?
    /// Enabled by the daemon on an untrusted network, not by hand.
    public let automatic: Bool
    /// Name of the network it was enabled on.
    public let network: String?
    public let changes: [TravelItem]
    public let warnings: [String]
    /// Outcome of the last change (settings kept because you changed them meanwhile…).
    public let message: String?
    /// The Mac is on a network that is not trusted right now.
    public let untrustedNetwork: Bool

    public var sinceDate: Date? { since.map(Date.init(unixSeconds:)) }

    enum CodingKeys: String, CodingKey {
        case active, since, automatic, network, changes, warnings, message
        case highRisk = "high_risk"
        case untrustedNetwork = "untrusted_network"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = try c.decode(Bool.self, forKey: .active)
        highRisk = try c.decodeOr(.highRisk, false)
        since = try c.decodeIfPresent(Int64.self, forKey: .since)
        automatic = try c.decodeOr(.automatic, false)
        network = try c.decodeIfPresent(String.self, forKey: .network)
        changes = try c.decodeOr(.changes, [TravelItem]())
        warnings = try c.decodeOr(.warnings, [String]())
        message = try c.decodeIfPresent(String.self, forKey: .message)
        untrustedNetwork = try c.decodeOr(.untrustedNetwork, false)
    }
}

/// `[travel]` section.
public struct TravelConfig: Codable, Sendable, Hashable {
    /// Alert offering travel mode on networks that are not trusted.
    public var suggestOnUntrusted: Bool = true
    /// Enable it by itself on untrusted networks (restored when back on a trusted one).
    public var autoEnable: Bool = false
    /// The firewall also blocks every incoming connection (AirPlay receiver, sharing…).
    public var blockAllIncoming: Bool = false
    /// Turn AirDrop off while travelling (the app does it, as you).
    public var airdropOff: Bool = true
    /// Turn Bluetooth off while travelling (disconnects AirPods, keyboards, mice).
    public var bluetoothOff: Bool = false

    public init() {}

    enum CodingKeys: String, CodingKey {
        case suggestOnUntrusted = "suggest_on_untrusted"
        case autoEnable = "auto_enable"
        case blockAllIncoming = "block_all_incoming"
        case airdropOff = "airdrop_off"
        case bluetoothOff = "bluetooth_off"
    }

    public init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        suggestOnUntrusted = try c.decodeOr(.suggestOnUntrusted, suggestOnUntrusted)
        autoEnable = try c.decodeOr(.autoEnable, autoEnable)
        blockAllIncoming = try c.decodeOr(.blockAllIncoming, blockAllIncoming)
        airdropOff = try c.decodeOr(.airdropOff, airdropOff)
        bluetoothOff = try c.decodeOr(.bluetoothOff, bluetoothOff)
    }
}

// MARK: - Per-user part (AirDrop, Bluetooth)

/// The per-user settings travel mode touches. `nil` = unknown / not readable.
public struct TravelLocalSettings: Codable, Sendable, Hashable {
    /// `com.apple.sharingd DiscoverableMode`: `Off`, `Contacts Only`, `Everyone`.
    public var airdropMode: String?
    public var bluetoothOn: Bool?

    public init(airdropMode: String? = nil, bluetoothOn: Bool? = nil) {
        self.airdropMode = airdropMode
        self.bluetoothOn = bluetoothOn
    }

    public static let airdropOffValue = "Off"
}

/// Saved by the app (UserDefaults) while travel mode is on, so it survives a restart of the app.
public struct TravelLocalSnapshot: Codable, Sendable, Hashable {
    /// `TravelStatus.since` of the session it belongs to.
    public var session: Int64
    public var before: TravelLocalSettings
    public var applied: TravelLocalSettings
    /// High-risk level: `true` = applied, AirDrop read back as off; `false` = tried, AirDrop is still on (to
    /// retry); `nil` = not applied (also snapshots saved by older versions).
    public var highRisk: Bool?

    public init(session: Int64, before: TravelLocalSettings, applied: TravelLocalSettings, highRisk: Bool? = nil) {
        self.session = session
        self.before = before
        self.applied = applied
        self.highRisk = highRisk
    }
}

/// Same rules as the daemon (`plan_enable` / `plan_upgrade` / `plan_restore` in `travel.rs`).
public enum TravelLocalPlan {
    /// Target values; unknown current values are left alone. High-risk mode always turns AirDrop off; Bluetooth
    /// keeps following the user's option (turning it off could cut the only keyboard).
    public static func enable(
        current: TravelLocalSettings,
        config: TravelConfig,
        highRisk: Bool = false
    ) -> TravelLocalSettings {
        var t = current
        if config.airdropOff || highRisk, current.airdropMode != nil {
            t.airdropMode = TravelLocalSettings.airdropOffValue
        }
        if config.bluetoothOff, current.bluetoothOn != nil {
            t.bluetoothOn = false
        }
        return t
    }

    /// `before` / `applied` to save when high-risk mode is applied over a session that already has a snapshot:
    /// a setting still as the mode left it keeps its original `before`; one the mode had not changed, or that
    /// was changed by hand since, starts again from its current value. An unreadable current value counts as
    /// unchanged.
    public static func upgrade(
        saved: TravelLocalSnapshot,
        current: TravelLocalSettings,
        target: TravelLocalSettings
    ) -> (before: TravelLocalSettings, applied: TravelLocalSettings) {
        var before = current
        var applied = target
        if saved.before.airdropMode != saved.applied.airdropMode {
            if current.airdropMode == nil {
                before.airdropMode = saved.before.airdropMode
                applied.airdropMode = saved.applied.airdropMode
            } else if current.airdropMode == saved.applied.airdropMode {
                before.airdropMode = saved.before.airdropMode
            }
        }
        if saved.before.bluetoothOn != saved.applied.bluetoothOn {
            if current.bluetoothOn == nil {
                before.bluetoothOn = saved.before.bluetoothOn
                applied.bluetoothOn = saved.applied.bluetoothOn
            } else if current.bluetoothOn == saved.applied.bluetoothOn {
                before.bluetoothOn = saved.before.bluetoothOn
            }
        }
        return (before, applied)
    }

    /// What a load must do when a snapshot exists for the session (`saved`).
    public enum Step: Sendable, Hashable {
        case nothing
        /// Apply every setting of the level.
        case apply
        /// Only try AirDrop again: Bluetooth was handled the first time, the user may have turned it back on.
        case retryAirdrop
    }

    public static func step(saved: TravelLocalSnapshot, highRisk: Bool, again: Bool) -> Step {
        if again { return .apply }
        guard highRisk else { return .nothing }
        switch saved.highRisk {
        case .some(true): return .nothing
        case .some(false): return .retryAirdrop
        case .none: return .apply
        }
    }

    /// `applied` to save once the settings were read back: a failed step must not be "restored" later.
    public static func settle(
        applied: TravelLocalSettings,
        current: TravelLocalSettings,
        target: TravelLocalSettings,
        achieved: TravelLocalSettings
    ) -> TravelLocalSettings {
        var settled = applied
        if target.airdropMode != current.airdropMode, achieved.airdropMode != target.airdropMode {
            settled.airdropMode = current.airdropMode
        }
        if target.bluetoothOn != current.bluetoothOn, achieved.bluetoothOn != target.bluetoothOn {
            settled.bluetoothOn = current.bluetoothOn
        }
        return settled
    }

    /// `TravelLocalSnapshot.highRisk` to save, from what was read back.
    public static func highRiskMark(highRisk: Bool, achieved: TravelLocalSettings) -> Bool? {
        highRisk ? achieved.airdropMode == TravelLocalSettings.airdropOffValue : nil
    }

    /// What to set back: the previous value of each setting travel mode changed, unless you changed it since.
    public static func restore(
        before: TravelLocalSettings,
        applied: TravelLocalSettings,
        current: TravelLocalSettings
    ) -> (target: TravelLocalSettings, kept: [String]) {
        var t = current
        var kept: [String] = []
        if before.airdropMode != applied.airdropMode, current.airdropMode != before.airdropMode {
            if current.airdropMode == applied.airdropMode || current.airdropMode == nil {
                t.airdropMode = before.airdropMode
            } else {
                kept.append("AirDrop")
            }
        }
        if before.bluetoothOn != applied.bluetoothOn, current.bluetoothOn != before.bluetoothOn {
            if current.bluetoothOn == applied.bluetoothOn || current.bluetoothOn == nil {
                t.bluetoothOn = before.bluetoothOn
            } else {
                kept.append("Bluetooth")
            }
        }
        return (t, kept)
    }
}

// MARK: - High-risk mode: what the user must do

/// What Parabellum knows about one step it cannot do itself.
public enum HighRiskStepState: String, Sendable, Hashable, CaseIterable {
    /// Checked by the daemon: safe.
    case ok
    /// Checked by the daemon: to change.
    case todo
    /// Could not be checked, or cannot be: never shown as a protection.
    case unknown
    /// An undocumented macOS setting, which any program of the user can write, says it is on: a hint, not a proof.
    case detected
}

/// One line of "À faire vous-même".
public struct HighRiskStep: Sendable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Hashable, CaseIterable {
        case lockdownMode, accessories, fileVault, remoteLogin, screenSharing
    }

    public let kind: Kind
    public let state: HighRiskStepState

    public var id: Kind { kind }

    public init(kind: Kind, state: HighRiskStepState) {
        self.kind = kind
        self.state = state
    }
}

public enum HighRiskSteps {
    /// `lockdownReportedOn`: `LDMGlobalEnabled` reads true. A check missing from `posture` is unknown, never ok.
    public static func steps(posture: [PostureCheck], lockdownReportedOn: Bool) -> [HighRiskStep] {
        func checked(_ id: String) -> HighRiskStepState {
            guard let check = posture.first(where: { $0.id == id }), !check.isUnknown else { return .unknown }
            return check.ok ? .ok : .todo
        }
        return HighRiskStep.Kind.allCases.map { kind in
            switch kind {
            case .lockdownMode: return HighRiskStep(kind: kind, state: lockdownReportedOn ? .detected : .unknown)
            // No way to read it.
            case .accessories: return HighRiskStep(kind: kind, state: .unknown)
            case .fileVault: return HighRiskStep(kind: kind, state: checked("filevault"))
            case .remoteLogin: return HighRiskStep(kind: kind, state: checked("remote_login"))
            case .screenSharing: return HighRiskStep(kind: kind, state: checked("screen_sharing"))
            }
        }
    }
}
