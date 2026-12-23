import Foundation

// Traces of this Mac ("Traces du Mac"): mirrors `IdentityStatus` of `crates/pb-core/src/model.rs`.
// What each observer sees and what can change: docs/IDENTITY.md.

/// Hardware (MAC) address used on Wi-Fi right now.
public enum IdentityWifi: String, TolerantEnum {
    /// Could not be read: never shown as protected.
    case unknown
    case notConnected = "not_connected"
    /// macOS uses a private address on this network (fixed or rotating: not readable).
    case privateAddress = "private"
    /// The factory address is visible on the network.
    case hardware

    public static let fallback: IdentityWifi = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// Answer of `identity_status`, `identity_mask` and `identity_restore`.
///
/// Missing fields decode to the least reassuring value: not masked, not neutral, unreadable.
public struct IdentityStatus: Codable, Sendable, Hashable {
    /// The daemon changed something and keeps the previous values, ready to be put back.
    public let active: Bool
    public let since: Int64?
    public let computerName: String?
    /// Bonjour name, without `.local`.
    public let localHostName: String?
    /// Only when one is set on this Mac.
    public let hostName: String?
    /// Every name, the Windows one included, is neutral ("Mac", or the variants macOS makes when it is taken).
    public let namesNeutral: Bool
    /// Bonjour announcements setting; nil = could not be read. Not in effect while `restartNeeded`.
    public let bonjourQuiet: Bool?
    /// The Bonjour setting changed since the last start of the Mac, or nothing proves that it did not.
    public let restartNeeded: Bool
    public let wifi: IdentityWifi
    /// Active wired ports: their factory address is visible. Empty only when every
    /// wired port was read as inactive; nil = could not be checked, never "no cable".
    public let wired: [String]?
    public let warnings: [String]
    /// Outcome of the last change.
    public let message: String?

    public var sinceDate: Date? { since.map(Date.init(unixSeconds:)) }

    /// What the running system does with Bonjour announcements; nil = unknown, or a restart is pending.
    public var effectiveBonjourQuiet: Bool? { restartNeeded ? nil : bonjourQuiet }

    enum CodingKeys: String, CodingKey {
        case active, since, wifi, wired, warnings, message
        case computerName = "computer_name"
        case localHostName = "local_host_name"
        case hostName = "host_name"
        case namesNeutral = "names_neutral"
        case bonjourQuiet = "bonjour_quiet"
        case restartNeeded = "restart_needed"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = try c.decodeOr(.active, false)
        since = try c.decodeIfPresent(Int64.self, forKey: .since)
        computerName = try c.decodeIfPresent(String.self, forKey: .computerName)
        localHostName = try c.decodeIfPresent(String.self, forKey: .localHostName)
        hostName = try c.decodeIfPresent(String.self, forKey: .hostName)
        namesNeutral = try c.decodeOr(.namesNeutral, false)
        bonjourQuiet = try c.decodeIfPresent(Bool.self, forKey: .bonjourQuiet)
        restartNeeded = try c.decodeOr(.restartNeeded, false)
        wifi = try c.decodeOr(.wifi, IdentityWifi.unknown)
        wired = try c.decodeIfPresent([String].self, forKey: .wired)
        warnings = try c.decodeOr(.warnings, [String]())
        message = try c.decodeIfPresent(String.self, forKey: .message)
    }
}
