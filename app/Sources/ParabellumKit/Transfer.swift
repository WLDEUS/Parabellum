import Darwin
import Foundation

// Encrypted file transfer (docs/TRANSFER.md), driven by `parabellum --json transfer …` as the current user.
// The link holds the decryption key and the passwords are secrets: they only travel over the CLI's stdin,
// never as arguments (visible to every program), and are never logged.

// MARK: - Commands

/// Arguments of one `parabellum transfer` call. No case has room for a secret, on purpose: the password or
/// the link is given apart, to `TransferProcess.start`.
public enum TransferCommand: Equatable, Sendable {
    /// Seals the files and serves them over a throwaway onion service. Secret line: password (may be empty).
    case send(paths: [String], hours: Int, cleanMetadata: Bool)
    /// Seals the files into a `.age` file. Secret line: password (may be empty).
    case pack(paths: [String], outputDir: String, cleanMetadata: Bool)
    /// Adds the public address of a deposited file to its link. Secret line: the link without
    /// address, a space, the address (it may hold an access token).
    case link
    /// Downloads over Tor (or reads `file`), decrypts and extracts. Secret line: the link.
    case receive(file: String?)

    /// Durations offered for a direct transfer, in hours.
    public static let hourChoices = [1, 6, 24, 72]

    /// Everything after `parabellum --json`.
    public var arguments: [String] {
        switch self {
        case .send(let paths, let hours, let cleanMetadata):
            return ["transfer", "send", "--hours", String(hours)]
                + (cleanMetadata ? ["--clean-metadata"] : []) + ["--"] + paths
        case .pack(let paths, let outputDir, let cleanMetadata):
            return ["transfer", "pack", "--output-dir", outputDir]
                + (cleanMetadata ? ["--clean-metadata"] : []) + ["--"] + paths
        case .link:
            return ["transfer", "link"]
        case .receive(let file):
            var arguments = ["transfer", "receive"]
            if let file { arguments += ["--file", file] }
            return arguments
        }
    }
}

// MARK: - Events

public struct TransferSealed: Equatable, Sendable {
    public var bytes: Int
    public var files: Int
    /// Left out of the transfer (symbolic links, special files…).
    public var skipped: [String]
    public var cleaned: [String]
    /// Metadata that could not be removed: the recipient will see it.
    public var notCleaned: [String]

    public init(bytes: Int = 0, files: Int = 0, skipped: [String] = [], cleaned: [String] = [], notCleaned: [String] = []) {
        self.bytes = bytes
        self.files = files
        self.skipped = skipped
        self.cleaned = cleaned
        self.notCleaned = notCleaned
    }
}

public struct TransferPacked: Equatable, Sendable {
    public var file: String
    /// Link without address: secret.
    public var link: String
    public var bytes: Int

    public init(file: String, link: String, bytes: Int) {
        self.file = file
        self.link = link
        self.bytes = bytes
    }
}

/// Antivirus scan of what was received.
public enum TransferScan: Equatable, Sendable {
    /// Running in the daemon.
    case started(jobId: String)
    /// Not scanned: the daemon did not answer (or the CLI said nothing about it).
    case unavailable
}

public struct TransferReceived: Equatable, Sendable {
    public var folder: String
    /// Relative to `folder`. Names chosen by the sender. The CLI may cut a long list: see `count`.
    public var files: [String]
    /// Real number of files.
    public var count: Int
    public var bytes: Int
    public var scan: TransferScan

    /// Without `count` (older CLI), or with one that cannot be true, the names are counted.
    public init(folder: String, files: [String], count: Int? = nil, bytes: Int, scan: TransferScan = .unavailable) {
        self.folder = folder
        self.files = files
        self.count = max(count ?? 0, files.count)
        self.bytes = bytes
        self.scan = scan
    }
}

/// What the daemon's scan job says about the received files.
public enum TransferScanVerdict: Equatable, Sendable {
    case running
    case threats
    /// Every received file was scanned, without threat nor error.
    case clean
    /// Stopped, failed, errors, or fewer files scanned than received.
    case incomplete
    /// The job is about something else than the received folder: it proves nothing.
    case unrelated

    /// `job` is nil until the daemon tells about it.
    public static func of(_ job: ScanJobSummary?, for received: TransferReceived) -> TransferScanVerdict {
        guard let job else { return .running }
        guard job.paths.count == 1, normalized(job.paths[0]) == normalized(received.folder) else { return .unrelated }
        if job.state.isActive { return .running }
        if job.threats > 0 { return .threats }
        guard job.state == .finished, job.errors == 0, job.filesScanned >= received.count else { return .incomplete }
        return .clean
    }

    /// `/var`, `/tmp` and `/etc` are links into `/private`: both spellings name the same folder.
    static func normalized(_ path: String) -> String {
        var path = path
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        for root in ["/var", "/tmp", "/etc"] where path == "/private" + root || path.hasPrefix("/private" + root + "/") {
            return String(path.dropFirst("/private".count))
        }
        return path
    }
}

public struct TransferFailure: Equatable, Sendable {
    public var code: String
    public var message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }

    /// The CLI's text (French); the app's own for known codes when the interface is in English or when the
    /// CLI gave none.
    public var displayMessage: String {
        if !message.isEmpty, !AppLanguage.isEnglish { return message }
        switch code {
        case "invalid_link": return String(localized: "Ce lien de transfert n'est pas valide.")
        case "tor_unreachable": return String(localized: "Connexion à Tor impossible. Vérifiez votre connexion Internet, ou essayez un autre réseau.")
        case "onion_unreachable": return String(localized: "L'ordinateur de l'expéditeur ne répond pas : le transfert est terminé, ou son Mac est éteint.")
        case "busy": return String(localized: "Un autre transfert est déjà en cours sur ce Mac.")
        case "host_unreachable": return String(localized: "Le site où le fichier est déposé ne répond pas à travers Tor.")
        case "connection_lost", "timeout": return String(localized: "La connexion a été perdue. Réessayez.")
        case "invalid_key", "wrong_key": return String(localized: "La clé de ce lien n'ouvre pas ce fichier.")
        case "truncated", "corrupted": return String(localized: "Le fichier reçu est incomplet ou abîmé.")
        case "wrong_password": return String(localized: "Mot de passe de transfert refusé.")
        case "disk_full": return String(localized: "Espace disque insuffisant.")
        case "too_large": return String(localized: "Ce transfert est trop volumineux.")
        default: return message.isEmpty ? String(localized: "Le transfert a échoué.") : message
        }
    }
}

/// One line of the CLI's output.
public enum TransferEvent: Equatable, Sendable {
    case sealing
    case sealed(TransferSealed)
    case tor(percent: Int)
    /// The link is secret.
    case ready(link: String, expiresAt: Date?)
    case connected
    case progress(done: Int, total: Int)
    case delivered(confirmed: Bool)
    case expired
    case cancelled
    case packed(TransferPacked)
    /// The link is secret.
    case link(String)
    case opening
    case passwordRequired(retry: Bool)
    case received(TransferReceived)
    case failed(TransferFailure)

    /// Nothing follows it: the process ends.
    public var isTerminal: Bool {
        switch self {
        case .delivered, .expired, .cancelled, .packed, .link, .received, .failed: return true
        case .sealing, .sealed, .tor, .ready, .connected, .progress, .opening, .passwordRequired: return false
        }
    }

    /// Nil for blank lines, anything that is not an event, events this build does not know and events
    /// missing what makes them useful. Other missing or odd fields get a default.
    public static func decode(_ line: Data) -> TransferEvent? {
        guard let json = try? JSONValue(data: line), let name = json.text("event") else { return nil }
        switch name {
        case "sealing": return .sealing
        case "sealed":
            return .sealed(TransferSealed(
                bytes: json.count("bytes"), files: json.count("files"), skipped: json.texts("skipped"),
                cleaned: json.texts("cleaned"), notCleaned: json.texts("not_cleaned")
            ))
        case "tor": return .tor(percent: min(100, json.count("percent")))
        case "ready":
            guard let link = json.text("link") else { return nil }
            return .ready(link: link, expiresAt: json.text("expires_at").flatMap { date(iso8601: $0) })
        case "connected": return .connected
        case "progress": return .progress(done: json.count("done"), total: json.count("total"))
        case "delivered": return .delivered(confirmed: json.flag("confirmed"))
        case "expired": return .expired
        case "cancelled": return .cancelled
        case "packed":
            guard let file = json.text("file"), let link = json.text("link") else { return nil }
            return .packed(TransferPacked(file: file, link: link, bytes: json.count("bytes")))
        case "link":
            guard let link = json.text("link") else { return nil }
            return .link(link)
        case "opening": return .opening
        case "password_required": return .passwordRequired(retry: json.flag("retry"))
        case "received":
            guard let folder = json.text("folder") else { return nil }
            var scan = TransferScan.unavailable
            if let info = json["scan"], info.text("state") == "started", let jobId = info.text("job_id") {
                scan = .started(jobId: jobId)
            }
            return .received(TransferReceived(
                folder: folder, files: json.texts("files"), count: json.count("count"),
                bytes: json.count("bytes"), scan: scan
            ))
        case "error":
            let code = json.text("code") ?? ""
            if code == "cancelled" { return .cancelled }
            return .failed(TransferFailure(code: code, message: json.text("message") ?? ""))
        default: return nil
        }
    }

    /// `ISO8601DateFormatter` wants fractions of a second either always or never: they are dropped first.
    static func date(iso8601 text: String) -> Date? {
        let whole = text.replacingOccurrences(of: #"\.[0-9]+"#, with: "", options: .regularExpression)
        return ISO8601DateFormatter().date(from: whole)
    }
}

/// Never prints a link, even through `"\(event)"`.
extension TransferEvent: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        switch self {
        case .sealing: return "sealing"
        case .sealed: return "sealed"
        case .tor: return "tor"
        case .ready: return "ready"
        case .connected: return "connected"
        case .progress: return "progress"
        case .delivered: return "delivered"
        case .expired: return "expired"
        case .cancelled: return "cancelled"
        case .packed: return "packed"
        case .link: return "link"
        case .opening: return "opening"
        case .passwordRequired: return "password_required"
        case .received: return "received"
        case .failed(let failure): return "error(\(failure.code))"
        }
    }

    public var debugDescription: String { description }
}

/// Tolerant field access: a missing field or one of another type is as if absent.
private extension JSONValue {
    func text(_ key: String) -> String? {
        if case .string(let value)? = self[key] { return value }
        return nil
    }

    func texts(_ key: String) -> [String] {
        guard case .array(let values)? = self[key] else { return [] }
        var texts: [String] = []
        for case .string(let text) in values {
            texts.append(text)
        }
        return texts
    }

    /// Non-negative integer, 0 when absent.
    func count(_ key: String) -> Int {
        guard let number = self[key]?.numberValue, let value = Int(exactly: number.rounded()) else { return 0 }
        return max(0, value)
    }

    func flag(_ key: String) -> Bool {
        if case .bool(let value)? = self[key] { return value }
        return false
    }
}

// MARK: - Line splitting

/// Cuts a byte stream into lines. Works on bytes: a read may stop in the middle of a UTF-8 character.
public struct TransferLineSplitter: Sendable {
    /// A longer line is dropped (the file list of a large transfer stays far below).
    public static let maxLineLength = 32 * 1024 * 1024

    private var pending = Data()
    private var dropping = false

    public init() {}

    /// Lines completed by `chunk`, without their line break.
    public mutating func append(_ chunk: Data) -> [Data] {
        var lines: [Data] = []
        var rest = chunk
        while let end = rest.firstIndex(of: 0x0A) {
            add(rest[rest.startIndex..<end])
            if !dropping { lines.append(pending) }
            pending = Data()
            dropping = false
            rest = rest[rest.index(after: end)..<rest.endIndex]
        }
        add(rest)
        return lines
    }

    /// What follows the last line break, once the stream has ended.
    public mutating func finish() -> Data? {
        let last = pending
        pending = Data()
        dropping = false
        return last.isEmpty ? nil : last
    }

    private mutating func add(_ bytes: Data) {
        guard !dropping else { return }
        if pending.count + bytes.count > Self.maxLineLength {
            pending = Data()
            dropping = true
        } else {
            pending.append(bytes)
        }
    }
}

// MARK: - Link

/// Display helpers for a transfer link (checked for real by the CLI).
public enum TransferLink {
    /// Where the encrypted file will come from.
    public enum Source: Equatable, Sendable {
        /// The sender's computer, over Tor.
        case direct
        /// A file on this host, downloaded over Tor.
        case host(String)
        /// No address in the link: the file was handed over by other means.
        case file
    }

    /// A pasted link: same rules as a link opened from another app. The error never repeats it.
    public static func check(_ text: String) -> Result<String, ParabellumURLError> {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), case .success(let action) = ParabellumURL.parse(url),
              case .receiveTransfer(let link) = action else {
            return .failure(ParabellumURL.invalidTransferLink)
        }
        return .success(link)
    }

    public static func source(of link: String) -> Source {
        let values = parameters(link)
        if values.contains(where: { $0.name == "o" }) { return .direct }
        if let address = values.first(where: { $0.name == "u" })?.value {
            let decoded = address.removingPercentEncoding ?? address
            return .host(URLComponents(string: decoded)?.percentEncodedHost ?? "?")
        }
        return .file
    }

    /// Recognizable but useless: nothing of the key, only the start of the address.
    public static func masked(_ link: String) -> String {
        var shown: [String] = []
        for (name, value) in parameters(link) {
            switch name {
            case "v": shown.append("v=\(value.prefix(3))")
            case "o", "u": shown.append("\(name)=\(value.prefix(8))…")
            case "k": shown.append("k=••••••••")
            default: break
            }
        }
        return "parabellum://receive#" + shown.joined(separator: "&")
    }

    /// `name=value` pairs after the `#`, as written.
    static func parameters(_ link: String) -> [(name: String, value: String)] {
        guard let hash = link.firstIndex(of: "#") else { return [] }
        return link[link.index(after: hash)...].split(separator: "&", omittingEmptySubsequences: false).map { part in
            let pair = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            return (name: String(pair[0]), value: pair.count == 2 ? String(pair[1]) : "")
        }
    }
}

// MARK: - State

/// What a screen shows of one transfer, computed from its events.
public struct TransferState: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
        case idle
        // Running
        case starting, sealing, tor, ready, connected, transferring, opening
        case passwordRequired(retry: Bool)
        // Over
        case delivered(confirmed: Bool)
        case packed, linked, received, expired, cancelled
        case failed(TransferFailure)
    }

    public private(set) var phase: Phase = .idle
    public private(set) var sealed: TransferSealed?
    public private(set) var torPercent = 0
    /// Secret. Forgotten when a direct transfer ends: its address is gone too.
    public private(set) var link: String?
    public private(set) var expiresAt: Date?
    public private(set) var done = 0
    public private(set) var total = 0
    public private(set) var packed: TransferPacked?
    public private(set) var received: TransferReceived?

    public init() {}

    /// A transfer that was just launched.
    public static func started() -> TransferState {
        var state = TransferState()
        state.phase = .starting
        return state
    }

    /// The process runs (or is about to).
    public var isRunning: Bool {
        switch phase {
        case .starting, .sealing, .tor, .ready, .connected, .transferring, .opening, .passwordRequired: return true
        case .idle, .delivered, .packed, .linked, .received, .expired, .cancelled, .failed: return false
        }
    }

    /// 0…1, nil while the size is unknown.
    public var fraction: Double? {
        total > 0 ? min(1, Double(done) / Double(total)) : nil
    }

    /// A password was typed: it is being tried.
    public mutating func passwordSent() {
        if case .passwordRequired = phase { phase = .opening }
    }

    /// Events are ignored once the transfer is over.
    public mutating func apply(_ event: TransferEvent) {
        guard isRunning else { return }
        switch event {
        case .sealing: phase = .sealing
        case .sealed(let value): sealed = value
        case .tor(let percent):
            torPercent = percent
            // Tor may report again while the link is already out.
            if link == nil { phase = .tor }
        case .ready(let newLink, let expiry):
            link = newLink
            expiresAt = expiry
            phase = .ready
        case .connected: phase = .connected
        case .progress(let newDone, let newTotal):
            done = newDone
            total = newTotal
            phase = .transferring
        case .delivered(let confirmed): end(.delivered(confirmed: confirmed))
        case .expired: end(.expired)
        case .cancelled: end(.cancelled)
        case .packed(let value):
            packed = value
            phase = .packed
        case .link(let value):
            link = value
            phase = .linked
        case .opening: phase = .opening
        case .passwordRequired(let retry): phase = .passwordRequired(retry: retry)
        case .received(let value):
            received = value
            phase = .received
        case .failed(let failure): end(.failed(failure))
        }
    }

    private mutating func end(_ last: Phase) {
        link = nil
        expiresAt = nil
        phase = last
    }
}

// MARK: - Link opened from outside

/// What to do with a `parabellum://receive` link opened by another app or a web page: it must never erase
/// what the user typed or the result of a reception by itself.
public enum TransferLinkOpening: Equatable, Sendable {
    /// Nothing to lose: fill the form in.
    case fill
    /// Already the link of the form: show the form as it is.
    case keep
    /// Ask before replacing.
    case confirm
    /// A reception is running.
    case busy

    public static func decide(link: String, typedLink: String, hasFile: Bool, receiving: TransferState) -> TransferLinkOpening {
        if receiving.isRunning { return .busy }
        if case .received = receiving.phase { return .confirm }
        if typedLink == link { return .keep }
        return typedLink.isEmpty && !hasFile ? .fill : .confirm
    }
}

// MARK: - Process

/// A running `parabellum --json transfer …`. Its stdin stays open for the whole operation: closing it (or
/// this app dying) stops the transfer cleanly. Its stdout is read as it comes, its stderr thrown away.
///
/// `@unchecked Sendable`: the mutable state (`inputOpen`, `cancelled`) is only touched under `lock`, and
/// `process` is configured before it is shared.
public final class TransferProcess: @unchecked Sendable {
    /// Events in order, always ending with a terminal one. For a single consumer; a consumer that is
    /// cancelled stops the transfer.
    public let events: AsyncStream<TransferEvent>

    private let continuation: AsyncStream<TransferEvent>.Continuation
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let errors = Pipe()
    private let exited = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var inputOpen = true
    private var cancelled = false

    /// `secret` is the first line of stdin (password, possibly empty, or link). Throws when the CLI is
    /// missing, cannot be launched, or when `secret` does not fit on one line.
    public static func start(
        _ command: TransferCommand,
        secret: String,
        executable: String = ParabellumCLI.path
    ) throws -> TransferProcess {
        guard let firstLine = stdinLine(secret) else {
            throw ParabellumCLI.Failure.failed(String(localized: "Le mot de passe ne peut pas contenir de retour à la ligne."))
        }
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            throw ParabellumCLI.Failure.notInstalled
        }
        let transfer = TransferProcess(command, executable: executable)
        try transfer.launch(firstLine: firstLine)
        return transfer
    }

    private init(_ command: TransferCommand, executable: String) {
        let stream = AsyncStream.makeStream(of: TransferEvent.self)
        events = stream.stream
        continuation = stream.continuation
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = Self.arguments(command, socketPath: DaemonProtocol.socketPath)
        process.environment = Self.environment(from: ProcessInfo.processInfo.environment)
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
    }

    /// The CLI honours `$PARABELLUM_SOCKET`, which any process can set for the app (see
    /// `DaemonProtocol.socketPath`): the socket is always given. `--socket` is a global option, placed after
    /// `transfer <subcommand>` and before the `--` that starts the file names.
    static func arguments(_ command: TransferCommand, socketPath: String) -> [String] {
        var arguments = command.arguments
        arguments.insert(contentsOf: ["--socket", socketPath], at: 2)
        return ["--json"] + arguments
    }

    /// Only what the CLI needs, for the same reason (`PARABELLUM_*`, proxies, `DYLD_*`…).
    static func environment(from inherited: [String: String]) -> [String: String] {
        let kept: Set<String> = ["HOME", "TMPDIR", "USER", "LOGNAME", "LANG"]
        var environment = inherited.filter { kept.contains($0.key) || $0.key.hasPrefix("LC_") }
        environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        return environment
    }

    /// `text` as one line of stdin, nil when it would span several.
    static func stdinLine(_ text: String) -> Data? {
        var bytes = Data(text.utf8)
        guard !bytes.contains(where: { $0 == 0x0A || $0 == 0x0D || $0 == 0 }) else { return nil }
        bytes.append(0x0A)
        return bytes
    }

    private func launch(firstLine: Data) throws {
        // Writing to a process that is already gone must give an error, not a fatal signal.
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        let exited = self.exited
        process.terminationHandler = { _ in
            exited.signal()
        }
        do {
            try process.run()
        } catch {
            continuation.finish()
            throw ParabellumCLI.Failure.failed(String(localized: "lancement impossible : \(error.localizedDescription)"))
        }
        continuation.onTermination = { [weak self] reason in
            if case .cancelled = reason { self?.cancel() }
        }
        write(firstLine)
        // Threads of their own: these reads last as long as the transfer (up to 72 h).
        let errorsHandle = errors.fileHandleForReading
        Thread.detachNewThread {
            while TransferProcess.readAvailable(errorsHandle) != nil {}
        }
        Thread.detachNewThread {
            self.readEvents()
        }
    }

    /// Password typed after a `password_required` event. False when it cannot be sent.
    @discardableResult
    public func send(password: String) -> Bool {
        guard let line = Self.stdinLine(password) else { return false }
        return write(line)
    }

    /// Stops the transfer: stdin is closed, then SIGTERM if the process is still there after `grace`.
    /// `events` still ends with a terminal event.
    public func cancel(grace: TimeInterval = 5) {
        lock.lock()
        let first = !cancelled
        cancelled = true
        closeInputLocked()
        lock.unlock()
        guard first else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + grace) {
            if self.process.isRunning { self.process.terminate() }
        }
    }

    private func closeInputLocked() {
        guard inputOpen else { return }
        inputOpen = false
        try? input.fileHandleForWriting.close()
    }

    @discardableResult
    private func write(_ line: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard inputOpen else { return false }
        do {
            // A few kilobytes at most: fits in the pipe buffer, never blocks.
            try input.fileHandleForWriting.write(contentsOf: line)
            return true
        } catch {
            return false
        }
    }

    private func readEvents() {
        var splitter = TransferLineSplitter()
        var ended = false
        func emit(_ line: Data) {
            guard !ended, let event = TransferEvent.decode(line) else { return }
            ended = event.isTerminal
            continuation.yield(event)
        }
        let handle = output.fileHandleForReading
        while let chunk = Self.readAvailable(handle) {
            for line in splitter.append(chunk) {
                emit(line)
            }
        }
        if let last = splitter.finish() {
            emit(last)
        }
        exited.wait()
        lock.lock()
        let wasCancelled = cancelled
        closeInputLocked()
        lock.unlock()
        if !ended {
            if wasCancelled {
                continuation.yield(.cancelled)
            } else {
                let code = Int(process.terminationStatus)
                continuation.yield(.failed(TransferFailure(
                    code: "exited",
                    message: String(localized: "L'outil de transfert s'est arrêté sans réponse (code \(code)). Mettez Parabellum à jour si le problème persiste.")
                )))
            }
        }
        continuation.finish()
    }

    /// Whatever is available, waiting for at least one byte; nil at the end. (`FileHandle.read(upToCount:)`
    /// may wait for the full count.)
    private static func readAvailable(_ handle: FileHandle) -> Data? {
        let descriptor = handle.fileDescriptor
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { bytes in
                Darwin.read(descriptor, bytes.baseAddress, bytes.count)
            }
            if count > 0 { return Data(buffer[0..<count]) }
            if count < 0, errno == EINTR { continue }
            return nil
        }
    }
}
