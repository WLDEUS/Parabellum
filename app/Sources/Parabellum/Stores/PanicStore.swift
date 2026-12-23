import AppKit
import Combine
import Foundation
import ParabellumKit

/// The panic button: one gesture locks the encrypted folders, cuts the network and locks the screen.
/// Owned by AppModel (`model.panic`). Nothing is deleted; a restart of the Mac always gives the network back.
///
/// `trigger()` is only called by the held shortcut and by the row of the menu bar window: never by a
/// `parabellum://` link, a Service or an extension.
@MainActor
final class PanicStore: ObservableObject {
    unowned let model: AppModel

    /// Last known state of the network cut; nil until the service answered.
    @Published private(set) var status: PanicStatus?
    /// Result of the last panic, until the user closes it.
    @Published private(set) var outcome: PanicOutcome?
    @Published private(set) var isRunning = false
    /// Why the shortcut could not be registered.
    @Published private(set) var hotKeyError: String?
    @Published var hotKeyEnabled: Bool {
        didSet {
            guard hotKeyEnabled != oldValue else { return }
            UserDefaults.standard.set(hotKeyEnabled, forKey: Keys.hotKey)
            applyHotKey()
        }
    }

    private enum Keys {
        static let hotKey = "panic.hotKeyEnabled"
        static let outcome = "panic.lastOutcome"
    }

    static let restoreKey = "panic-restore"

    private lazy var hotKey = GlobalHotKey { [weak self] in self?.trigger() }
    private var started = false
    private var connectionSubscription: AnyCancellable?
    private var observers: [NSObjectProtocol] = []

    init(model: AppModel) {
        self.model = model
        let defaults = UserDefaults.standard
        hotKeyEnabled = defaults.object(forKey: Keys.hotKey) as? Bool ?? true
        if let data = defaults.data(forKey: Keys.outcome) {
            outcome = try? JSONDecoder().decode(PanicOutcome.self, from: data)
        }
    }

    /// The service says the network is cut.
    var networkIsCut: Bool { status?.networkCut ?? false }

    /// Also offered while the service has not answered yet, when the last panic did cut the network.
    var canRestoreNetwork: Bool { status?.networkCut ?? outcome?.networkCut ?? false }

    // MARK: - Lifecycle

    /// Called once at launch (AppDelegate): shortcut, state at each (re)connection and at each unlock.
    func start() {
        guard !started else { return }
        started = true
        applyHotKey()
        connectionSubscription = model.connectionPublisher
            .sink { [weak self] connection in
                guard let self, connection == .connected else { return }
                Task { await self.refresh() }
            }
        // Any process can post the first one: it only leads to reading the state again and a reminder.
        observe(DistributedNotificationCenter.default(), Notification.Name("com.apple.screenIsUnlocked"))
        observe(NSWorkspace.shared.notificationCenter, NSWorkspace.sessionDidBecomeActiveNotification)
    }

    private func observe(_ center: NotificationCenter, _ name: Notification.Name) {
        observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.sessionUnlocked() }
        })
    }

    private func applyHotKey() {
        guard started else { return }
        guard hotKeyEnabled else {
            hotKey.unregister()
            hotKeyError = nil
            return
        }
        let result = hotKey.register()
        hotKeyError = result == 0
            ? nil
            : String(localized: "Le raccourci n'a pas pu être activé, une autre app l'utilise peut-être (erreur \(Int(result))). Le bouton du panneau de menus fonctionne toujours.")
    }

    /// Asks the service. An unreachable service leaves the last known state. Sent without the approval
    /// retry of `AppModel.call`: a background refresh never shows a password prompt.
    func refresh() async {
        if let loaded = try? await model.client.call(.panicStatus, as: PanicStatus.self, timeout: 10) {
            status = loaded
        }
    }

    private func sessionUnlocked() async {
        hotKey.reset()
        await refresh()
        guard networkIsCut else { return }
        await model.notifications.postReminder(
            identifier: "pb.panic.network",
            title: String(localized: "Réseau coupé par le bouton panique"),
            body: String(localized: "Pour le rétablir : icône Parabellum de la barre des menus, puis « Rétablir le réseau ». Redémarrer le Mac le rend aussi."),
            section: SidebarSection.settings.rawValue
        )
    }

    // MARK: - Trigger

    /// Starts the three actions at once, without a question. Each runs off the main actor in its own task:
    /// none waits for another, for the interface or for an alert that is open, and a failure stops nothing.
    func trigger() {
        guard !isRunning else { return }
        isRunning = true
        let date = Date()
        let location = model.vault.location
        let socketPath = model.client.socketPath
        let screen = Task.detached(priority: .userInitiated) { await ScreenLock.lock() }
        let network = Task.detached(priority: .userInitiated) { await Self.cutNetwork(socketPath: socketPath) }
        let vaults = Task.detached(priority: .userInitiated) { await Self.lockVaults(location) }
        // A recent administrator approval must not serve whoever sits down next.
        model.authorizer.invalidate()
        // No App Nap until the three are done.
        let activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "panic")

        Task {
            let networkResult = await network.value
            if let newStatus = networkResult.status {
                status = newStatus
            }
            let screenLocked = await screen.value
            let vaultResult = await vaults.value
            let result = PanicOutcome(
                date: date,
                vaults: vaultResult.result,
                vaultError: vaultResult.error,
                networkCut: networkResult.status?.networkCut ?? false,
                networkError: networkResult.error,
                screenLocked: screenLocked
            )
            save(result)
            isRunning = false
            ProcessInfo.processInfo.endActivity(activity)
            if let notice = result.failureNotice {
                await model.notifications.postReminder(
                    identifier: "pb.panic.failure",
                    title: String(localized: "Bouton panique : tout n'a pas réussi"),
                    body: notice,
                    section: SidebarSection.settings.rawValue
                )
            }
            await model.vault.refresh()
        }
    }

    /// Own connection: the requests already waiting on the shared one cannot delay this one. No approval
    /// is attached and none is asked for.
    private nonisolated static func cutNetwork(socketPath: String) async -> (status: PanicStatus?, error: String?) {
        let client = DaemonClient(socketPath: socketPath)
        var status: PanicStatus?
        var failure: String?
        do {
            do {
                status = try await client.call(.panicCutNetwork, as: PanicStatus.self, timeout: 6)
            } catch let error as DaemonClientError where error.isConnectivityProblem {
                // No answer in time does not mean nothing was done. Asked again rather than reading the state:
                // cutting twice is harmless, and only this answer means that pf was checked.
                status = try await client.call(.panicCutNetwork, as: PanicStatus.self, timeout: 25)
            }
        } catch {
            failure = error.localizedDescription
        }
        await client.disconnect()
        if status?.networkCut == true {
            return (status, nil)
        }
        return (status, failure ?? String(localized: "le service n'a pas coupé le réseau"))
    }

    private nonisolated static func lockVaults(_ location: VaultLocation) async -> (result: PanicVaultResult?, error: String?) {
        do {
            let first = try await VaultCLI.lockAll(location)
            // An unlock already under way is not listed yet and would mount behind the locked screen.
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            let second = try await VaultCLI.lockAll(location)
            let locked = Set(first.locked).union(second.locked).subtracting(second.failed.map(\.path))
            return (PanicVaultResult(locked: locked.sorted(), failed: second.failed), nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    private func save(_ result: PanicOutcome) {
        outcome = result
        if let data = try? JSONEncoder().encode(result) {
            UserDefaults.standard.set(data, forKey: Keys.outcome)
        }
    }

    // MARK: - Back to normal

    private enum RestoreError: LocalizedError {
        case serviceUnreachable
        case stillCut

        var errorDescription: String? {
            switch self {
            case .serviceUnreachable:
                return String(localized: "Le service Parabellum ne répond pas. Redémarrer le Mac rend toujours le réseau.")
            case .stillCut:
                return String(localized: "Le réseau est toujours coupé. Redémarrer le Mac rend toujours le réseau.")
            }
        }
    }

    /// Touch ID or password, then the network is back. The result is shown as a banner.
    func restore() async {
        guard !model.isBusy(Self.restoreKey) else { return }
        let restored: PanicStatus? = await model.perform(Self.restoreKey) {
            do {
                let answer = try await self.model.call(.panicRestoreNetwork, as: PanicStatus.self)
                self.status = answer
                if answer.networkCut { throw RestoreError.stillCut }
                return answer
            } catch let error as DaemonClientError where error.isConnectivityProblem {
                throw RestoreError.serviceUnreachable
            }
        }
        if restored != nil {
            model.banner = Banner(message: String(localized: "Réseau rétabli."), isError: false)
        }
        await refresh()
        await model.refreshStatus()
    }

    /// Forgets the last result.
    func dismissOutcome() {
        outcome = nil
        UserDefaults.standard.removeObject(forKey: Keys.outcome)
    }
}
