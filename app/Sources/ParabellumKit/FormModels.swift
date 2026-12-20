import Foundation

// Broker web forms: mirrors the `Form*` types of `crates/pb-core/src/model.rs` and `FormsFile` of
// `crates/pb-privacy/src/forms.rs`. The daemon decides (plan) and judges (result); the app only runs the plan.

/// Where the form's address came from.
public enum FormSource: String, TolerantEnum {
    case signedList = "signed_list"
    case mailMessageId = "mail_message_id"
    case mailReference = "mail_reference"
    case mailDomain = "mail_domain"
    case unknown
    public static let fallback: FormSource = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// How to run a plan. A mode this build does not know is reviewed by the user, never sent alone.
public enum FormMode: String, TolerantEnum {
    case review, auto, handoff
    public static let fallback: FormMode = .review
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// Groups of personal data a form may receive. Not tolerant: a value this build cannot name must not be
/// sent back as a permission.
public enum DataClass: String, Codable, Sendable, Hashable, CaseIterable {
    case name, email, phone, address
    case birthDate = "birth_date"
}

/// Which identity value a field receives.
public enum IdentityKey: String, TolerantEnum {
    case fullName = "full_name"
    case firstName = "first_name"
    case lastName = "last_name"
    case email, phone
    case postalAddress = "postal_address"
    case country
    case birthDate = "birth_date"
    case unknown
    public static let fallback: IdentityKey = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }

    public var label: String {
        switch self {
        case .fullName: return String(localized: "Nom complet")
        case .firstName: return String(localized: "Prénom")
        case .lastName: return String(localized: "Nom de famille")
        case .email: return String(localized: "Adresse e-mail")
        case .phone: return String(localized: "Téléphone")
        case .postalAddress: return String(localized: "Adresse postale")
        case .country: return String(localized: "Pays")
        case .birthDate: return String(localized: "Date de naissance")
        case .unknown: return String(localized: "Autre valeur")
        }
    }
}

/// `"check"`, `{"text": …}` or `{"choice": …}`. Anything else fails the decoding: a field the app cannot
/// fill exactly as planned stops the whole form.
public enum PlannedValue: Codable, Sendable, Hashable {
    case text(String)
    case check
    case choice(String)

    private enum CodingKeys: String, CodingKey {
        case text, choice
    }

    public init(from decoder: Decoder) throws {
        if let tag = try? decoder.singleValueContainer().decode(String.self) {
            guard tag == "check" else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unknown fill \(tag)"))
            }
            self = .check
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let text = try c.decodeIfPresent(String.self, forKey: .text) {
            self = .text(text)
        } else if let choice = try c.decodeIfPresent(String.self, forKey: .choice) {
            self = .choice(choice)
        } else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unknown fill"))
        }
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .check:
            var c = encoder.singleValueContainer()
            try c.encode("check")
        case let .text(value):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(value, forKey: .text)
        case let .choice(value):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(value, forKey: .choice)
        }
    }
}

public struct PlannedField: Codable, Sendable, Hashable {
    public let selector: String
    public let key: IdentityKey?
    public let fill: PlannedValue

    public init(selector: String, key: IdentityKey? = nil, fill: PlannedValue) {
        self.selector = selector
        self.key = key
        self.fill = fill
    }
}

/// `privacy_form_plan`: everything needed to fill one form, and nothing else.
public struct FormPlan: Codable, Sendable, Hashable {
    public let requestId: String
    public let brokerId: String
    public let brokerName: String
    public let url: String
    /// Exact origins: every navigation, redirect, frame and the form's action must stay on one of them.
    public let origins: [String]
    public let source: FormSource
    public let mode: FormMode
    public let fields: [PlannedField]
    public let submit: String?
    public let successText: String?
    public let successPath: String?
    public let recipeHash: String

    public init(
        requestId: String, brokerId: String, brokerName: String, url: String, origins: [String],
        source: FormSource = .signedList, mode: FormMode, fields: [PlannedField], submit: String? = nil,
        successText: String? = nil, successPath: String? = nil, recipeHash: String
    ) {
        self.requestId = requestId
        self.brokerId = brokerId
        self.brokerName = brokerName
        self.url = url
        self.origins = origins
        self.source = source
        self.mode = mode
        self.fields = fields
        self.submit = submit
        self.successText = successText
        self.successPath = successPath
        self.recipeHash = recipeHash
    }

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case brokerId = "broker_id"
        case brokerName = "broker_name"
        case url, origins, source, mode, fields, submit
        case successText = "success_text"
        case successPath = "success_path"
        case recipeHash = "recipe_hash"
    }
}

/// `privacy_form_result`: what the app did with a plan.
public struct FormResult: Codable, Sendable, Hashable {
    public let requestId: String
    public let recipeHash: String
    public var submitted = false
    public var confirmedByUser = false
    /// Without query nor fragment (see `FormOrigin.reportable`).
    public var finalUrl = ""
    public var successTextSeen = false
    public var tlsSha256 = ""
    public var error: String?
    /// File names only.
    public var screenshots: [String] = []

    public init(requestId: String, recipeHash: String) {
        self.requestId = requestId
        self.recipeHash = recipeHash
    }

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case recipeHash = "recipe_hash"
        case submitted
        case confirmedByUser = "confirmed_by_user"
        case finalUrl = "final_url"
        case successTextSeen = "success_text_seen"
        case tlsSha256 = "tls_sha256"
        case error, screenshots
    }

    /// `error` is always written (`null`), as serde does.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(requestId, forKey: .requestId)
        try c.encode(recipeHash, forKey: .recipeHash)
        try c.encode(submitted, forKey: .submitted)
        try c.encode(confirmedByUser, forKey: .confirmedByUser)
        try c.encode(finalUrl, forKey: .finalUrl)
        try c.encode(successTextSeen, forKey: .successTextSeen)
        try c.encode(tlsSha256, forKey: .tlsSha256)
        try c.encode(error, forKey: .error)
        try c.encode(screenshots, forKey: .screenshots)
    }
}

/// The daemon's verdict.
public enum FormOutcome: String, TolerantEnum {
    case sent
    case notSent = "not_sent"
    case unconfirmed, offsite, unknown
    public static let fallback: FormOutcome = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// Answer to `privacy_form_result`.
public struct FormReport: Codable, Sendable, Hashable {
    public let outcome: FormOutcome
    public let request: RemovalRequest
}

public struct FormSubmission: Codable, Sendable, Hashable {
    public let ts: Int64
    public let day: String
    public let requestId: String
    public let brokerId: String
    public let ok: Bool

    enum CodingKeys: String, CodingKey {
        case ts, day
        case requestId = "request_id"
        case brokerId = "broker_id"
        case ok
    }
}

/// `privacy_forms_settings`: your choices, the counters and why filling is paused.
public struct FormsFile: Codable, Sendable, Hashable {
    public var format = 0
    public var enabled = false
    /// Broker id → fingerprint of the recipe you confirmed.
    public var confirmed: [String: String] = [:]
    public var allowed: [String: [DataClass]] = [:]
    public var submissions: [FormSubmission] = []
    public var failuresInARow = 0
    public var paused: String?

    public init() {}

    enum CodingKeys: String, CodingKey {
        case format, enabled, confirmed, allowed, submissions
        case failuresInARow = "failures_in_a_row"
        case paused
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        format = try c.decodeOr(.format, format)
        enabled = try c.decodeOr(.enabled, enabled)
        confirmed = try c.decodeOr(.confirmed, confirmed)
        allowed = try c.decodeOr(.allowed, allowed)
        submissions = try c.decodeOr(.submissions, submissions)
        failuresInARow = try c.decodeOr(.failuresInARow, failuresInARow)
        paused = try c.decodeIfPresent(String.self, forKey: .paused)
    }
}
