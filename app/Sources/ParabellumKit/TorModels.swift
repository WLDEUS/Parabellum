import Foundation

// Tor mode for chosen applications ("Mode Tor"): mirrors `TorStatus` of `crates/pb-core/src/model.rs`.
// What the mode does and does not do: docs/TOR-MODE.md.

public enum TorState: String, TolerantEnum {
    case off
    /// Tor is not joined yet.
    case starting
    /// Tor has been joined. It says nothing of this very moment: the client does not notice a network that is down.
    case connected
    /// Tor was connected and no longer is: the chosen applications are blocked meanwhile.
    case reconnecting
    /// See `TorStatus.message`. The network is only blocked while `TorStatus.enabled`.
    case error
    /// State of a newer daemon: never shown as protected.
    case unknown

    public static let fallback: TorState = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// An application sent through Tor.
public struct TorAppInfo: Codable, Sendable, Hashable, Identifiable {
    public let path: String
    public let name: String
    /// Shows pages with WebKit: Apple's shared network service goes through Tor too, Safari included.
    public let usesWebkit: Bool
    /// The application is no longer there.
    public let missing: Bool

    public var id: String { path }

    enum CodingKeys: String, CodingKey {
        case path, name, missing
        case usesWebkit = "uses_webkit"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        path = try c.decode(String.self, forKey: .path)
        name = try c.decodeOr(.name, "")
        usesWebkit = try c.decodeOr(.usesWebkit, false)
        missing = try c.decodeOr(.missing, false)
    }
}

/// A program started by a chosen application, outside its bundle: it is NOT sent through Tor.
public struct TorUncovered: Codable, Sendable, Hashable {
    /// Name of the chosen application.
    public let app: String
    public let path: String

    /// File name of the program.
    public var program: String { (path as NSString).lastPathComponent }
}

/// What the state means for the chosen applications.
public enum TorSituation: Sendable, Hashable, CaseIterable {
    /// Not enabled: they connect directly.
    case off
    /// Not enabled because of an error: they connect directly too.
    case notStarted
    case starting
    case connected
    case reconnecting
    /// Enabled and broken: the network is cut.
    case failed
    case unknown
}

/// Answer of every `tor_*` command, and payload of the `tor` event.
///
/// Missing fields decode to the least reassuring value: not enabled.
public struct TorStatus: Codable, Sendable, Hashable {
    public let enabled: Bool
    public let state: TorState
    /// Progress of the connection to Tor, 0…100.
    public let percent: Int
    public let apps: [TorAppInfo]
    public let uncovered: [TorUncovered]
    /// Shown as is.
    public let message: String?

    enum CodingKeys: String, CodingKey {
        case enabled, state, percent, apps, uncovered, message
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeOr(.enabled, false)
        state = try c.decodeOr(.state, TorState.unknown)
        percent = try c.decodeOr(.percent, 0)
        apps = try c.decodeOr(.apps, [TorAppInfo]())
        uncovered = try c.decodeOr(.uncovered, [TorUncovered]())
        message = try c.decodeIfPresent(String.self, forKey: .message)
    }

    /// `enabled` decides first: without it nothing blocks the applications, whatever `state` says.
    public var situation: TorSituation {
        guard enabled else { return state == .error ? .notStarted : .off }
        switch state {
        case .starting: return .starting
        case .connected: return .connected
        case .reconnecting: return .reconnecting
        case .error: return .failed
        case .off, .unknown: return .unknown
        }
    }

    public var headline: String {
        switch situation {
        case .off: return String(localized: "Mode Tor désactivé")
        case .notStarted: return String(localized: "Mode Tor non activé")
        case .starting: return String(localized: "Connexion à Tor en cours : \(PBFormat.percent(Double(percent) / 100))")
        case .connected: return String(localized: "Vos apps passent par Tor")
        case .reconnecting, .failed: return String(localized: "Vos apps sont bloquées")
        case .unknown: return String(localized: "État du mode Tor inconnu")
        }
    }

    public var detail: String {
        switch situation {
        case .off, .notStarted:
            return String(localized: "Vos apps se connectent en direct, sans Tor.")
        case .starting:
            return String(localized: "N'utilisez pas encore vos apps : attendez que Tor soit connecté.")
        case .connected:
            return String(localized: "Connecté au réseau Tor. Si une app était déjà ouverte, quittez-la et rouvrez-la.")
        case .reconnecting:
            return String(localized: "La connexion à Tor est perdue, Parabellum la rétablit. En attendant, vos apps ne sortent pas en direct.")
        case .failed:
            return String(localized: "Le mode Tor est en panne et Internet est coupé, pour que vos apps ne sortent pas en direct. Pour rendre Internet, désactivez le mode Tor : elles reprendront une connexion directe.")
        case .unknown:
            return String(localized: "Mettez Parabellum à jour. D'ici là, considérez que vos apps ne sont pas protégées.")
        }
    }

    /// `tor_status` has no field to get wrong: a service that calls it a bad request does not know the command.
    public static func isUnsupported(_ error: Error) -> Bool {
        guard case .daemon(let ipcError)? = error as? DaemonClientError else { return false }
        return ipcError.code == .badRequest
    }
}
