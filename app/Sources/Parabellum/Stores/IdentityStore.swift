import Foundation
import ParabellumKit

/// State and actions of the "Traces du Mac" screen. Owned by AppModel (`model.*`), survives section switches.
@MainActor
final class IdentityStore: ObservableObject {
    unowned let model: AppModel

    @Published private(set) var status: IdentityStatus?
    /// The last reading failed: what is shown (if anything) may be out of date.
    @Published private(set) var loadFailed = false

    private var loadedAt: Date?
    /// Incremented by each change, so that a reading started before it never overwrites its result.
    private var revision = 0

    static let statusKey = "identity.status"
    static let changeKey = "identity.change"
    /// Short: the Wi-Fi address changes with the network.
    private static let freshness: TimeInterval = 5

    init(model: AppModel) {
        self.model = model
    }

    /// A change (mask, restore) is running.
    var isBusy: Bool { model.isBusy(Self.changeKey) }
    var isLoading: Bool { model.isBusy(Self.statusKey) }

    /// Called when the section is shown and after (re)connection; returns at once when data is fresh.
    func load() async {
        if let loadedAt, Date().timeIntervalSince(loadedAt) < Self.freshness, status != nil {
            return
        }
        await refresh(quiet: true)
    }

    func refresh(quiet: Bool = false) async {
        let started = revision
        let loaded = await model.perform(Self.statusKey, quiet: quiet) {
            try await self.model.call(.identityStatus, as: IdentityStatus.self)
        }
        guard revision == started else { return }
        if let loaded {
            apply(loaded)
        } else {
            loadFailed = true
        }
    }

    /// Neutral names; `quietBonjour` also stops Bonjour announcements (after a restart).
    func mask(quietBonjour: Bool) async {
        await change(.identityMask(quietBonjour: quietBonjour))
    }

    /// Puts the previous values back. Asks for an administrator.
    func restore() async {
        await change(.identityRestore)
    }

    private func change(_ request: Request) async {
        guard !isBusy else { return }
        revision += 1
        let result = await model.perform(Self.changeKey) {
            try await self.model.call(request, as: IdentityStatus.self, timeout: 60)
        }
        revision += 1
        if let result {
            apply(result)
        } else {
            // Part of the change may have been made before the error.
            await refresh(quiet: true)
        }
    }

    private func apply(_ s: IdentityStatus) {
        status = s
        loadedAt = Date()
        loadFailed = false
    }
}
