import AppKit
import Foundation
import ParabellumKit
import UniformTypeIdentifiers

/// State and actions of the "Mode Tor" screen. Owned by AppModel (`model.*`), survives section switches.
@MainActor
final class TorStore: ObservableObject {
    /// The change being made, one at a time.
    enum Change: Equatable {
        case enable, disable, add
        case remove(path: String)
    }

    unowned let model: AppModel

    @Published private(set) var status: TorStatus?
    /// The last reading failed: what is shown (if anything) may be out of date.
    @Published private(set) var loadFailed = false
    /// The service is older than the Tor mode.
    @Published private(set) var needsUpdate = false
    @Published private(set) var pending: Change?

    private var loadedAt: Date?
    /// Incremented by each status received, so that a reading started before it never overwrites it.
    private var revision = 0

    static let statusKey = "tor.status"
    static let changeKey = "tor.change"
    private static let freshness: TimeInterval = 5
    /// The service gives up after 90 s; the first time, sing-box is downloaded before that. Same as the CLI.
    private static let enableTimeout: TimeInterval = 300
    /// While the mode is on, the tunnel restarts with the new list.
    private static let changeTimeout: TimeInterval = 90

    init(model: AppModel) {
        self.model = model
    }

    /// Called when the section is shown and after (re)connection; returns at once when data is fresh.
    func load() async {
        if let loadedAt, Date().timeIntervalSince(loadedAt) < Self.freshness, status != nil {
            return
        }
        await refresh()
    }

    /// Never a banner: the screen itself says that the reading failed.
    func refresh() async {
        let started = revision
        var unsupported = false
        let loaded: TorStatus? = await model.perform(Self.statusKey, quiet: true) {
            do {
                return try await self.model.call(.torStatus, as: TorStatus.self)
            } catch {
                unsupported = TorStatus.isUnsupported(error)
                throw error
            }
        }
        guard revision == started else { return }
        if let loaded {
            apply(loaded)
        } else if !Task.isCancelled {
            // Leaving the screen cancels the reading: not a failure.
            needsUpdate = unsupported
            loadFailed = !unsupported
        }
    }

    /// Answer of a command, or `tor` event.
    func apply(_ s: TorStatus) {
        revision += 1
        if status != s { status = s }
        loadedAt = Date()
        if loadFailed { loadFailed = false }
        if needsUpdate { needsUpdate = false }
    }

    // MARK: - Changes

    func enable() async {
        guard let result = await change(.enable, .torEnable, timeout: Self.enableTimeout) else { return }
        // DNS blocking may have been turned on: the next event no longer says it.
        if result.situation != .failed, let message = result.message, !message.isEmpty {
            model.banner = Banner(message: message, isError: false)
        }
        await reloadSettings()
    }

    /// Asks for an administrator.
    func disable() async {
        guard let result = await change(.disable, .torDisable, timeout: Self.changeTimeout) else { return }
        let done = String(localized: "Mode Tor désactivé : vos apps se connectent en direct.")
        model.banner = Banner(
            message: [done, result.message].compactMap { $0 }.joined(separator: " "),
            isError: false
        )
        await reloadSettings()
    }

    /// NSOpenPanel → application added to the list. The service checks it and says why it refuses one.
    func pickAndAdd() {
        guard pending == nil else { return }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: AppModel.applicationsPath, isDirectory: true)
        panel.prompt = String(localized: "Ajouter")
        panel.message = String(localized: "Choisissez l'app à faire passer par Tor")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { _ = await change(.add, .torAddApp(path: url.path), timeout: Self.changeTimeout) }
    }

    /// Asks for an administrator.
    func remove(_ app: TorAppInfo) async {
        _ = await change(.remove(path: app.path), .torRemoveApp(path: app.path), timeout: Self.changeTimeout)
    }

    private func change(_ kind: Change, _ request: Request, timeout: TimeInterval) async -> TorStatus? {
        guard pending == nil else { return nil }
        pending = kind
        defer { pending = nil }
        let result = await model.perform(Self.changeKey) {
            try await self.model.call(request, as: TorStatus.self, timeout: timeout)
        }
        if let result {
            apply(result)
        } else {
            // Part of the change may have been made before the error.
            await refresh()
        }
        return result
    }

    private func reloadSettings() async {
        await model.refreshStatus()
        await model.loadConfig()
    }
}
