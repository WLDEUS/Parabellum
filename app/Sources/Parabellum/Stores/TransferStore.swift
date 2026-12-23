import AppKit
import Foundation
import ParabellumKit
import UniformTypeIdentifiers

/// State and actions of the "Transfert" feature (encrypted file transfer by link, docs/TRANSFER.md). Owned by
/// AppModel (`model.transfer`), survives section switches. Everything runs as the user through
/// `parabellum transfer`; the links and passwords only reach the CLI's stdin and are never logged.
@MainActor
final class TransferStore: ObservableObject {
    unowned let model: AppModel

    enum Direction: Hashable {
        case send, receive
    }

    enum Mode: Hashable {
        /// Served by this Mac over a throwaway onion service.
        case direct
        /// Encrypted file the user puts online (or hands over) himself.
        case deposit
    }

    /// One CLI process at most for each.
    enum Job: Hashable {
        case send, receive, depositLink
    }

    @Published var direction: Direction = .send

    // MARK: Send

    @Published private(set) var files: [URL] = []
    @Published var mode: Mode = .direct
    @Published var cleanMetadata = true
    @Published var hours = 24
    /// Kept after a failure (sending again without it would drop a protection), forgotten once delivered.
    @Published var password = ""
    @Published var passwordConfirmation = ""
    @Published private(set) var sending = TransferState()
    /// Public address of the deposited file.
    @Published var depositAddress = "" {
        didSet { if depositAddress != oldValue, !depositLink.isRunning { depositLink = TransferState() } }
    }
    @Published private(set) var depositLink = TransferState()

    // MARK: Receive

    /// Link pasted by the user or brought by `parabellum://receive`. Secret.
    @Published var incomingLink = "" {
        didSet { if incomingLink != oldValue { linkCameFromOutside = false } }
    }
    /// The link was opened from another app or a web page, not pasted here.
    @Published private(set) var linkCameFromOutside = false
    /// Link opened from outside while the screen already held something: waits for the user's choice. Secret.
    @Published private(set) var proposedLink: String?
    /// Encrypted file the user already has.
    @Published private(set) var incomingFile: URL?
    @Published private(set) var receiving = TransferState()

    /// Stop asked, process not gone yet.
    @Published private(set) var stopping: Set<Job> = []

    private var processes: [Job: TransferProcess] = [:]

    init(model: AppModel) {
        self.model = model
    }

    // MARK: - Choices

    func add(_ urls: [URL]) {
        guard !sending.isRunning else { return }
        for url in urls where url.isFileURL && !files.contains(where: { $0.path == url.path }) {
            files.append(url)
        }
    }

    func remove(_ url: URL) {
        files.removeAll { $0 == url }
    }

    var passwordsDiffer: Bool { password != passwordConfirmation }

    var canSend: Bool { !files.isEmpty && !passwordsDiffer && !sending.isRunning }

    // MARK: - Send

    func send() {
        guard canSend else { return }
        launch(
            .send(paths: files.map(\.path), hours: hours, cleanMetadata: cleanMetadata),
            secret: password, job: .send
        )
    }

    /// Asks where to write the encrypted file, then writes it.
    func pack() {
        guard canSend else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.prompt = String(localized: "Choisir")
        panel.message = String(localized: "Dossier où écrire le fichier chiffré")
        NSApp.activate()
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        depositAddress = ""
        launch(
            .pack(paths: files.map(\.path), outputDir: folder.path, cleanMetadata: cleanMetadata),
            secret: password, job: .send
        )
    }

    /// Final link of a deposited file, from the address typed by the user.
    func makeDepositLink() {
        guard let packed = sending.packed, let address = validDepositAddress else { return }
        launch(.link, secret: "\(packed.link) \(address)", job: .depositLink)
    }

    /// The typed address when it looks like an https one (the CLI does the real check).
    var validDepositAddress: String? {
        let address = depositAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: address), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty else { return nil }
        return address
    }

    /// Back to an empty form.
    func newSending() {
        guard !sending.isRunning else { return }
        files = []
        forgetPassword()
        depositAddress = ""
        depositLink = TransferState()
        sending = TransferState()
    }

    /// Back to the form with the same files.
    func editSending() {
        guard !sending.isRunning else { return }
        sending = TransferState()
    }

    private func forgetPassword() {
        password = ""
        passwordConfirmation = ""
    }

    // MARK: - Receive

    /// `parabellum://receive#…`: any app or web page can open one, so it is only filled in.
    func open(link: String) {
        direction = .receive
        switch TransferLinkOpening.decide(
            link: link, typedLink: incomingLink, hasFile: incomingFile != nil, receiving: receiving
        ) {
        case .busy:
            model.banner = Banner(message: String(localized: "Une réception est déjà en cours : terminez-la avant d'ouvrir un autre lien."), isError: true)
        case .confirm:
            proposedLink = link
        case .keep:
            proposedLink = nil
            receiving = TransferState()
        case .fill:
            fill(link)
        }
    }

    /// The user agreed to replace what the screen holds.
    func acceptProposedLink() {
        guard let link = proposedLink, !receiving.isRunning else { return }
        fill(link)
    }

    func ignoreProposedLink() {
        proposedLink = nil
    }

    private func fill(_ link: String) {
        proposedLink = nil
        receiving = TransferState()
        incomingFile = nil
        incomingLink = link
        linkCameFromOutside = true
    }

    func chooseIncomingFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if let type = UTType(filenameExtension: "age") {
            panel.allowedContentTypes = [type]
        }
        panel.prompt = String(localized: "Choisir")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        incomingFile = url
    }

    func forgetIncomingFile() {
        incomingFile = nil
    }

    /// The user agreed: download (or open the file), decrypt, extract.
    func receive() {
        guard !receiving.isRunning, case .success(let link) = TransferLink.check(incomingLink) else { return }
        launch(.receive(file: incomingFile?.path), secret: link, job: .receive)
    }

    /// Password asked by the CLI. False when it cannot be used (line break in it).
    func submitPassword(_ typed: String) -> Bool {
        guard let process = processes[.receive], process.send(password: typed) else { return false }
        receiving.passwordSent()
        return true
    }

    func newReception() {
        guard !receiving.isRunning else { return }
        receiving = TransferState()
        incomingLink = ""
        incomingFile = nil
    }

    func scan(_ received: TransferReceived) async {
        model.section = .scan
        await model.startScan(paths: [received.folder])
    }

    func showScan(jobId: String) {
        model.selectedJobId = jobId
        model.section = .scan
    }

    // MARK: - Process

    func stop(_ job: Job) {
        guard let process = processes[job], !stopping.contains(job) else { return }
        stopping.insert(job)
        process.cancel()
    }

    private func launch(_ command: TransferCommand, secret: String, job: Job) {
        guard !state(job).isRunning else { return }
        var fresh = TransferState.started()
        let process: TransferProcess
        do {
            process = try TransferProcess.start(command, secret: secret)
        } catch {
            fresh.apply(.failed(TransferFailure(code: "launch", message: error.localizedDescription)))
            set(fresh, job)
            return
        }
        set(fresh, job)
        stopping.remove(job)
        processes[job] = process
        // A sleeping Mac would cut the transfer. Ends with the process.
        let activity = ProcessInfo.processInfo.beginActivity(
            options: [.userInitiated, .idleSystemSleepDisabled],
            reason: "Parabellum file transfer"
        )
        Task {
            for await event in process.events {
                handle(event, job: job, from: process)
            }
            ProcessInfo.processInfo.endActivity(activity)
            if processes[job] === process {
                processes[job] = nil
                stopping.remove(job)
            }
        }
    }

    private func handle(_ event: TransferEvent, job: Job, from process: TransferProcess) {
        guard processes[job] === process else { return }
        var next = state(job)
        next.apply(event)
        set(next, job)
        guard event.isTerminal else { return }
        stopping.remove(job)
        switch (job, event) {
        case (.send, .delivered):
            forgetPassword()
            notify(String(localized: "Fichiers livrés au destinataire."))
        case (.send, .packed):
            forgetPassword()
        case (.receive, .received):
            incomingLink = ""
            incomingFile = nil
            notify(String(localized: "Fichiers reçus et déchiffrés."))
        default:
            break
        }
    }

    /// The user is likely to be doing something else meanwhile.
    private func notify(_ message: String) {
        guard !NSApp.isActive else { return }
        let notifications = model.notifications
        Task { await notifications.postMessage(title: "Parabellum", body: message) }
    }

    private func state(_ job: Job) -> TransferState {
        switch job {
        case .send: return sending
        case .receive: return receiving
        case .depositLink: return depositLink
        }
    }

    private func set(_ state: TransferState, _ job: Job) {
        switch job {
        case .send: sending = state
        case .receive: receiving = state
        case .depositLink: depositLink = state
        }
    }

    // MARK: - Files and clipboard

    func reveal(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    /// Same clipboard as the vault's recovery key: this Mac only, concealed, cleared after 30 s.
    func copy(link: String) {
        model.vault.copyRecoveryKey(link)
    }
}
