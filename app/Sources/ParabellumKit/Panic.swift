import Foundation

// Panic button ("Bouton panique"): models of the daemon and CLI answers, what the last panic achieved, and
// the pure rule of the one-second hold. Nothing is ever deleted; a restart of the Mac always gives the
// network back.

/// `panic_status`, `panic_cut_network`, `panic_restore_network`.
public struct PanicStatus: Codable, Sendable, Hashable {
    public let networkCut: Bool
    /// Unix seconds; nil when the network is not cut.
    public let since: Int64?

    public var sinceDate: Date? { since.map(Date.init(unixSeconds:)) }

    enum CodingKeys: String, CodingKey {
        case networkCut = "network_cut"
        case since
    }

    public init(networkCut: Bool, since: Int64? = nil) {
        self.networkCut = networkCut
        self.since = since
    }
}

/// An encrypted folder that stayed open.
public struct PanicVaultFailure: Codable, Sendable, Hashable {
    public let path: String
    public let message: String

    public init(path: String, message: String) {
        self.path = path
        self.message = message
    }
}

/// `parabellum --json vault lock-all --force`.
public struct PanicVaultResult: Codable, Sendable, Hashable {
    public let locked: [String]
    public let failed: [PanicVaultFailure]

    public init(locked: [String], failed: [PanicVaultFailure]) {
        self.locked = locked
        self.failed = failed
    }
}

/// The three things the panic button does.
public enum PanicAction: String, Codable, Sendable, CaseIterable {
    case vaults, network, screen

    var label: String {
        switch self {
        case .vaults: return String(localized: "dossiers chiffrés")
        case .network: return String(localized: "coupure du réseau")
        case .screen: return String(localized: "verrouillage de l'écran")
        }
    }
}

/// What the last panic achieved: kept by the app and shown when the user is back.
public struct PanicOutcome: Codable, Sendable, Hashable {
    public let date: Date
    /// Numbers only: this is kept on disk, and the name of an encrypted folder can be sensitive by itself.
    public let lockedCount: Int
    public let stillOpenCount: Int
    /// The locking itself could not run (nothing is known about the folders).
    public let vaultError: String?
    public let networkCut: Bool
    public let networkError: String?
    /// Checked against the session state, not assumed.
    public let screenLocked: Bool

    public init(
        date: Date,
        vaults: PanicVaultResult?,
        vaultError: String? = nil,
        networkCut: Bool,
        networkError: String? = nil,
        screenLocked: Bool
    ) {
        self.date = date
        lockedCount = vaults?.locked.count ?? 0
        stillOpenCount = vaults?.failed.count ?? 0
        self.vaultError = vaults == nil ? (vaultError ?? String(localized: "erreur inconnue")) : vaultError
        self.networkCut = networkCut
        self.networkError = networkError
        self.screenLocked = screenLocked
    }

    public var failedActions: [PanicAction] {
        var actions: [PanicAction] = []
        if vaultError != nil || stillOpenCount > 0 { actions.append(.vaults) }
        if !networkCut { actions.append(.network) }
        if !screenLocked { actions.append(.screen) }
        return actions
    }

    public var succeeded: Bool { failedActions.isEmpty }

    /// One readable line per result, shown in the app only (it can quote an error).
    public var lines: [String] {
        var out: [String] = []
        if let vaultError {
            out.append(String(localized: "Dossiers chiffrés non verrouillés : \(vaultError)"))
        } else if lockedCount == 0 && stillOpenCount == 0 {
            out.append(String(localized: "Aucun dossier chiffré n'était ouvert"))
        }
        if lockedCount > 0 {
            out.append(String(localized: "Dossiers chiffrés verrouillés : \(lockedCount)"))
        }
        if stillOpenCount > 0 {
            out.append(String(localized: "Dossiers chiffrés toujours ouverts : \(stillOpenCount)"))
        }
        if networkCut {
            out.append(String(localized: "Réseau coupé"))
        } else if let networkError {
            out.append(String(localized: "Réseau non coupé : \(networkError)"))
        } else {
            out.append(String(localized: "Réseau non coupé"))
        }
        out.append(screenLocked ? String(localized: "Écran verrouillé") : String(localized: "Écran non verrouillé"))
        return out
    }

    public var summary: String { lines.joined(separator: "\n") }

    /// Text of the notification when something failed (nil otherwise). Readable on the lock screen: it
    /// says which action failed, never a folder name nor an error detail.
    public var failureNotice: String? {
        let actions = failedActions
        guard !actions.isEmpty else { return nil }
        let names = actions.map(\.label).joined(separator: ", ")
        return String(localized: "Échec : \(names). Ouvrez Parabellum pour le détail.")
    }
}

/// The hold: pressed at t0, fires once when still held `duration` later. Releasing before cancels; key
/// repeats neither restart the count nor fire again. Times are seconds of any monotonic clock.
public struct PanicHold: Sendable, Equatable {
    public static let duration: TimeInterval = 1

    private var pressedAt: TimeInterval?
    private var fired = false

    public init() {}

    public var isHeld: Bool { pressedAt != nil }

    public mutating func press(at time: TimeInterval) {
        guard pressedAt == nil else { return }
        pressedAt = time
        fired = false
    }

    /// True exactly once per press, as soon as the hold lasted long enough.
    public mutating func update(at time: TimeInterval) -> Bool {
        guard let pressedAt, !fired, time - pressedAt >= Self.duration else { return false }
        fired = true
        return true
    }

    /// Ends the press. True when it had lasted long enough but no `update` had seen it yet.
    public mutating func release(at time: TimeInterval) -> Bool {
        let fires = update(at: time)
        cancel()
        return fires
    }

    /// Ends the press without firing.
    public mutating func cancel() {
        pressedAt = nil
        fired = false
    }
}
