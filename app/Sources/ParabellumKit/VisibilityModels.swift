import Foundation

// Online visibility score: mirrors `VisibilityReport` of `crates/pb-core/src/model.rs` (docs/VISIBILITY.md).

public enum VisibilityAreaKind: String, TolerantEnum {
    case leaks, accounts, brokers
    /// Sent by a newer daemon: not shown.
    case other

    public static let fallback: VisibilityAreaKind = .other
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

public enum VisibilityState: String, TolerantEnum {
    case unknown, partial, known

    public static let fallback: VisibilityState = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

public enum VisibilitySource: String, TolerantEnum {
    case xposedOrNot = "xposed_or_not"
    case hibp
    case erasureRequests = "erasure_requests"
    case other

    public static let fallback: VisibilitySource = .other
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

public enum VisibilityActionKind: String, TolerantEnum {
    case changePasswords = "change_passwords"
    case watchLastingData = "watch_lasting_data"
    case complain
    case answerBrokers = "answer_brokers"
    case sendRequests = "send_requests"
    case addAddress = "add_address"
    case checkAddresses = "check_addresses"
    case contactBrokers = "contact_brokers"
    case reviewAccounts = "review_accounts"
    case other

    public static let fallback: VisibilityActionKind = .other
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// Part of the score: your addresses (leaks, accounts) or the organisations (brokers).
public struct VisibilityArea: Codable, Sendable, Hashable, Identifiable {
    public let kind: VisibilityAreaKind
    public let state: VisibilityState
    public let max: Int
    public let low: Int
    public let high: Int
    public let total: Int
    public let checked: Int
    public let found: Int
    /// Oldest lookup still valid.
    public let checkedAt: Int64?
    public let source: VisibilitySource

    public var id: VisibilityAreaKind { kind }

    enum CodingKeys: String, CodingKey {
        case kind, state, max, low, high, total, checked, found, source
        case checkedAt = "checked_at"
    }
}

/// One line of the "what to fix first" list.
public struct VisibilityAction: Codable, Sendable, Hashable, Identifiable {
    public let kind: VisibilityActionKind
    public let severity: Severity
    public let count: Int
    /// Breach or organisation names, at most 10.
    public let names: [String]

    public var id: VisibilityActionKind { kind }
    /// The list was cut.
    public var hasMore: Bool { !names.isEmpty && count > names.count }

    enum CodingKeys: String, CodingKey {
        case kind, severity, count, names
    }
}

/// Answer of `visibility_report`. The score goes from 0 to 100, higher = more exposed.
public struct VisibilityReport: Codable, Sendable, Hashable {
    /// How the score may be shown. Anything incomplete or inconsistent is `unmeasured`, never a low score.
    public enum Score: Sendable, Hashable {
        case unmeasured
        case exact(Int)
        case range(low: Int, high: Int)
    }

    public let computedAt: Int64
    /// What was observed.
    public let low: Int?
    /// The same, assuming the worst of everything unknown.
    public let high: Int?
    public let areas: [VisibilityArea]
    /// Most serious first.
    public let actions: [VisibilityAction]

    public var score: Score {
        guard let low, let high, low >= 0, low <= high, high <= 100 else { return .unmeasured }
        return low == high ? .exact(low) : .range(low: low, high: high)
    }

    enum CodingKeys: String, CodingKey {
        case low, high, areas, actions
        case computedAt = "computed_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        computedAt = try c.decodeOr(.computedAt, 0)
        low = try c.decodeIfPresent(Int.self, forKey: .low)
        high = try c.decodeIfPresent(Int.self, forKey: .high)
        areas = try c.decodeOr(.areas, [VisibilityArea]()).filter { $0.kind != .other }
        actions = try c.decodeOr(.actions, [VisibilityAction]()).filter { $0.kind != .other }
    }
}
