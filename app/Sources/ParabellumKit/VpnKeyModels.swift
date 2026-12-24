import Foundation

// Mirrors the VPN key types of `crates/pb-core/src/model.rs` (same conventions as Models.swift), and writes
// the files of a new key on the chosen drive.

/// What the computer a VPN key is started on does.
public enum VpnKeyKind: String, TolerantEnum {
    /// It becomes this Mac's Internet exit.
    case exit
    /// It browses the Internet through this Mac.
    case guest
    case unknown
    public static let fallback: VpnKeyKind = .unknown
    public init(from decoder: Decoder) throws { self = try Self.decodeTolerantly(from: decoder) }
}

/// What a key is doing, in the order the CLI tests it.
public enum VpnKeyState: Sendable, Hashable {
    case connected
    /// One-time key already used: no new connection is accepted.
    case used
    /// One-time key still waiting for its only connection.
    case waiting
    case idle
}

/// A VPN key known by this Mac (the private key itself is never stored here).
public struct VpnKeyInfo: Codable, Sendable, Hashable, Identifiable {
    /// 8 lowercase hex characters.
    public let id: String
    public let label: String
    public let createdAt: Int64
    public let expiresAt: Int64
    /// The remote computer is connected right now.
    public let connected: Bool
    public let peerIp: String?
    public let lastSeen: Int64?
    /// Port of the SOCKS proxy on `127.0.0.1`.
    public let socksPort: UInt16
    /// Chosen as the Internet exit.
    public let inUse: Bool
    public let kind: VpnKeyKind
    /// The first successful connection uses the key up.
    public let once: Bool
    /// When a one-time key was used; the connection in progress goes on.
    public let usedAt: Int64?

    public var expiresDate: Date { Date(unixSeconds: expiresAt) }
    public var lastSeenDate: Date? { lastSeen.map(Date.init(unixSeconds:)) }
    public var proxyAddress: String { "127.0.0.1:\(socksPort)" }

    public func isExpired(now: Date = Date()) -> Bool { expiresDate <= now }

    public func state(now: Date = Date()) -> VpnKeyState {
        if connected { return .connected }
        if usedAt != nil { return .used }
        if once && !isExpired(now: now) { return .waiting }
        return .idle
    }

    enum CodingKeys: String, CodingKey {
        case id, label, connected, kind, once
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case peerIp = "peer_ip"
        case lastSeen = "last_seen"
        case socksPort = "socks_port"
        case inUse = "in_use"
        case usedAt = "used_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        label = try c.decode(String.self, forKey: .label)
        createdAt = try c.decode(Int64.self, forKey: .createdAt)
        expiresAt = try c.decode(Int64.self, forKey: .expiresAt)
        connected = try c.decode(Bool.self, forKey: .connected)
        peerIp = try c.decodeIfPresent(String.self, forKey: .peerIp)
        lastSeen = try c.decodeIfPresent(Int64.self, forKey: .lastSeen)
        socksPort = try c.decode(UInt16.self, forKey: .socksPort)
        inUse = try c.decode(Bool.self, forKey: .inUse)
        // Absent from an older daemon: a lasting exit key.
        kind = try c.decodeIfPresent(VpnKeyKind.self, forKey: .kind) ?? .exit
        once = try c.decodeIfPresent(Bool.self, forKey: .once) ?? false
        usedAt = try c.decodeIfPresent(Int64.self, forKey: .usedAt)
    }
}

public struct VpnKeyStatus: Codable, Sendable, Hashable {
    /// The dedicated listener runs (only while a non-expired key exists).
    public let listening: Bool
    public let listenPort: UInt16
    public let message: String?
    public let keys: [VpnKeyInfo]

    enum CodingKeys: String, CodingKey {
        case listening, message, keys
        case listenPort = "listen_port"
    }
}

/// One file to put on the drive; `path` is relative, with `/` separators.
public struct VpnKeyFile: Codable, Sendable, Hashable {
    public let path: String
    public let content: String
    public let executable: Bool

    public init(path: String, content: String, executable: Bool) {
        self.path = path
        self.content = content
        self.executable = executable
    }
}

/// Answer of `vpn_key_create`: the only time the passphrase is available.
public struct VpnKeyBundle: Codable, Sendable, Hashable {
    public let key: VpnKeyInfo
    public let passphrase: String
    public let addresses: [String]
    public let files: [VpnKeyFile]

    /// An older daemon ignores `kind` and `once` and creates a lasting exit key: not the one asked for.
    public func matches(kind: VpnKeyKind, once: Bool) -> Bool {
        key.kind == kind && key.once == once
    }
}

public enum VpnKeyWriteError: Error, Equatable, LocalizedError {
    case unsafePath(String)
    case alreadyExists

    public var errorDescription: String? {
        switch self {
        case let .unsafePath(path):
            return String(localized: "Chemin de fichier refusé : \(path)")
        case .alreadyExists:
            return String(localized: "Le dossier choisi contient déjà un dossier « Cle-VPN ». Retire-le ou choisis un autre support.")
        }
    }
}

public enum VpnKeyFiles {
    /// Every file of a key lives under this folder.
    public static let rootName = "Cle-VPN"

    /// Something (folder, file or link) is already named `Cle-VPN` in `folder`.
    public static func rootExists(in folder: URL) -> Bool {
        // `attributesOfItem` does not follow a symbolic link, so a dangling one counts too.
        (try? FileManager.default.attributesOfItem(atPath: folder.appendingPathComponent(rootName).path)) != nil
    }

    /// Path components of `path`; refuses anything that could leave `Cle-VPN/`.
    static func components(of path: String) throws -> [String] {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        // An absolute path starts with an empty component.
        guard parts.count >= 2, parts[0] == rootName,
              !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." })
        else {
            throw VpnKeyWriteError.unsafePath(path)
        }
        return parts
    }

    /// Writes `files` in `folder`. Every path is checked before anything is created; `Cle-VPN` must not
    /// exist yet, and is removed again if a write fails.
    public static func write(_ files: [VpnKeyFile], to folder: URL) throws {
        let planned = try files.map { (file: $0, parts: try components(of: $0.path)) }
        if rootExists(in: folder) {
            throw VpnKeyWriteError.alreadyExists
        }
        let manager = FileManager.default
        let root = folder.appendingPathComponent(rootName, isDirectory: true)
        // Fails if it appeared meanwhile: what is removed below was created here.
        try manager.createDirectory(at: root, withIntermediateDirectories: false)
        do {
            for item in planned {
                let url = item.parts.reduce(folder) { $0.appendingPathComponent($1) }
                try manager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data(item.file.content.utf8).write(to: url, options: .withoutOverwriting)
                let mode = item.file.executable ? 0o755 : 0o600
                // FAT and exFAT drives have no permissions: macOS shows every file as executable there, and
                // the private key is encrypted. A refusal is not a failure.
                try? manager.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
            }
        } catch {
            try? manager.removeItem(at: root)
            throw error
        }
    }
}
