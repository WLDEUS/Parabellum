import AppKit
import Combine
import Darwin
import Foundation
import ParabellumKit

/// State and actions of the "Mode Voyage" feature. Owned by AppModel (`model.*`), survives section switches.
///
/// The daemon (root) handles VPN, kill switch, DNS and the firewall. The per-user part (AirDrop, Bluetooth) is
/// done here, as the user, whenever `StatusInfo.travelActive` or `highRisk` changes — also when the daemon enabled travel
/// mode by itself on an untrusted network, or while the app was not running (snapshot kept in UserDefaults).
@MainActor
final class TravelStore: ObservableObject {
    unowned let model: AppModel

    @Published private(set) var status: TravelStatus?
    /// Outcome of the per-user part (French), shown under the toggle.
    @Published private(set) var localMessage: String?
    /// Part of the per-user settings could not be changed (`localMessage` says which).
    @Published private(set) var localFailed = false
    /// The last reading failed: `status` may be out of date.
    @Published private(set) var loadFailed = false

    private var lastLoad: Date?
    /// Last time the high-risk level was applied here: failures are retried at most every
    /// `airdropRetryInterval`.
    private var lastHighRiskAttempt: Date?
    private var activeSubscription: AnyCancellable?
    private var statusSubscription: AnyCancellable?
    /// A reading is planned for when `reloadInterval` has passed.
    private var reloadPending = false
    private var connectionSubscription: AnyCancellable?
    private static let snapshotKey = "travelLocalSnapshot"
    private static let reloadInterval: TimeInterval = 5
    /// Each try restarts `sharingd` (AirDrop, Handoff): not in a loop when a configuration profile forces AirDrop on.
    private static let airdropRetryInterval: TimeInterval = 300

    init(model: AppModel) {
        self.model = model
    }

    var isActive: Bool { status?.active ?? model.status?.travelActive ?? false }

    /// The stricter level is on.
    var isHighRisk: Bool { status.map { $0.active && $0.highRisk } ?? model.status?.highRisk ?? false }

    /// `status` when it can be trusted: nil before the first reading, when the last one failed, or when the
    /// service is unreachable. The cards then say that the state is unknown.
    var knownStatus: TravelStatus? {
        loadFailed || model.connection != .connected ? nil : status
    }

    /// The Mac is on a network that is not trusted (from the VPN status, refreshed live).
    var onUntrustedNetwork: Bool {
        if let network = model.vpnStatus?.network {
            return !network.trusted
        }
        return status?.untrustedNetwork ?? false
    }

    var isBusy: Bool { model.isBusy("travel") }

    /// Follow `StatusInfo.travelActive` / `highRisk` and reconnections (called once from `AppModel.start()`).
    func activate() {
        guard activeSubscription == nil else { return }
        activeSubscription = model.statusPublisher
            .map { info -> [Bool]? in info.map { [$0.travelActive, $0.highRisk] } }
            .removeDuplicates()
            .sink { [weak self] level in
                guard let self, level != nil else { return }
                Task { await self.load(force: true) }
            }
        // While a level is on, what is in force can change without it changing: a protection turned off, for
        // example. Reading the travel state does not change the status, so this cannot loop.
        statusSubscription = model.statusPublisher
            .filter { $0?.travelActive == true }
            .sink { [weak self] _ in
                guard let self else { return }
                Task { await self.loadWhenDue() }
            }
        connectionSubscription = model.connectionPublisher
            .filter { $0 == .connected }
            .sink { [weak self] _ in
                guard let self else { return }
                Task { await self.load(force: true) }
            }
    }

    /// Called when the section is shown and after (re)connection; returns at once when data is fresh.
    func load() async {
        await load(force: false)
    }

    /// Reads the state again now, or once `reloadInterval` has passed since the last reading: a change that comes
    /// in between is not lost, and several give one reading.
    private func loadWhenDue() async {
        guard !reloadPending else { return }
        reloadPending = true
        if let lastLoad {
            let wait = min(Self.reloadInterval - Date().timeIntervalSince(lastLoad), Self.reloadInterval)
            if wait > 0 {
                try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
            }
        }
        reloadPending = false
        await load(force: true)
    }

    func load(force: Bool) async {
        if !force, let lastLoad, Date().timeIntervalSince(lastLoad) < Self.reloadInterval, status != nil {
            return
        }
        lastLoad = Date()
        let loaded = await model.perform("travel-status", quiet: true) {
            try await self.model.call(.travelStatus, as: TravelStatus.self)
        }
        if let loaded {
            apply(loaded)
        } else {
            loadFailed = true
        }
    }

    private func apply(_ s: TravelStatus, again: Bool = false) {
        status = s
        lastLoad = Date()
        loadFailed = false
        reconcileLocal(again: again)
    }

    func toggle() async {
        if isActive {
            await disable()
        } else {
            await enable()
        }
    }

    func enable() async {
        let result = await model.perform("travel") {
            try await self.model.call(.travelEnable, as: TravelStatus.self, timeout: 60)
        }
        guard let result else { return }
        apply(result)
        // No-op in the daemon when a level is already on: name the one in force.
        var parts = [result.highRisk ? String(localized: "Mode Haut risque activé.") : String(localized: "Mode Voyage activé.")]
        parts.append(contentsOf: result.warnings)
        model.banner = Banner(message: parts.joined(separator: " "), isError: false)
        await model.refreshStatus()
    }

    /// Turn high-risk mode on, or apply it again. Only raises protection: no administrator password.
    func enableHighRisk() async {
        let result = await model.perform("travel") {
            try await self.model.call(.highRiskEnable, as: TravelStatus.self, timeout: 60)
        }
        guard let result else { return }
        apply(result, again: true)
        var parts = [String(localized: "Mode Haut risque activé.")]
        parts.append(contentsOf: result.warnings)
        if let localMessage {
            parts.append(localMessage)
        }
        model.banner = Banner(message: parts.joined(separator: " "), isError: false)
        await model.refreshStatus()
    }

    /// Turns everything off, whichever level is on.
    func disable() async {
        let wasHighRisk = isHighRisk
        let result = await model.perform("travel") {
            try await self.model.call(.travelDisable, as: TravelStatus.self, timeout: 60)
        }
        guard let result else { return }
        apply(result)
        let done = wasHighRisk
            ? String(localized: "Mode Haut risque désactivé : réglages précédents rétablis.")
            : String(localized: "Mode Voyage désactivé : réglages précédents rétablis.")
        let message = [done, result.message, localMessage]
            .compactMap { $0 }
            .joined(separator: " ")
        model.banner = Banner(message: message, isError: false)
        await model.refreshStatus()
    }

    // MARK: - Per-user part

    private var config: TravelConfig { model.config?.travel ?? TravelConfig() }

    private var savedSnapshot: TravelLocalSnapshot? {
        get {
            guard let data = UserDefaults.standard.data(forKey: Self.snapshotKey) else { return nil }
            return try? JSONDecoder().decode(TravelLocalSnapshot.self, from: data)
        }
        set {
            if let newValue, let data = try? JSONEncoder().encode(newValue) {
                UserDefaults.standard.set(data, forKey: Self.snapshotKey)
            } else {
                UserDefaults.standard.removeObject(forKey: Self.snapshotKey)
            }
        }
    }

    /// Apply (travel on, this level not applied yet for this session) or restore (travel off, snapshot present).
    /// `again`: the user asked to apply the mode again, even if this level was already applied.
    private func reconcileLocal(again: Bool = false) {
        guard let status else { return }
        if status.active {
            let session = status.since ?? 0
            let saved = savedSnapshot.flatMap { $0.session == session ? $0 : nil }
            let step = saved.map { TravelLocalPlan.step(saved: $0, highRisk: status.highRisk, again: again) } ?? .apply
            if step == .nothing {
                return
            }
            if step == .retryAirdrop, let last = lastHighRiskAttempt, Date().timeIntervalSince(last) < Self.airdropRetryInterval {
                return
            }
            if status.highRisk {
                lastHighRiskAttempt = Date()
            }
            let config = self.config
            let bluetoothChanged = saved.map { $0.before.bluetoothOn != $0.applied.bluetoothOn } ?? false
            let current = TravelLocal.read(includeBluetooth: config.bluetoothOff || bluetoothChanged)
            var target = TravelLocalPlan.enable(current: current, config: config, highRisk: status.highRisk)
            if step == .retryAirdrop {
                target.bluetoothOn = current.bluetoothOn
            }
            var before = current
            var applied = target
            if let saved {
                // Same session: disabling must still restore the values from before the first level.
                (before, applied) = TravelLocalPlan.upgrade(saved: saved, current: current, target: target)
            }
            // Saved before changing anything; the level is only marked once AirDrop was read back.
            savedSnapshot = TravelLocalSnapshot(session: session, before: before, applied: applied)
            var failures = TravelLocal.apply(from: current, to: target)
            let achieved = TravelLocal.read(includeBluetooth: config.bluetoothOff || current.bluetoothOn != nil)
            let airdropFailure = TravelLocal.airdropFailure
            if target.airdropMode != nil, achieved.airdropMode != target.airdropMode, !failures.contains(airdropFailure) {
                // Written, but another value is in force (set by a configuration profile, for example).
                failures.append(airdropFailure)
            }
            savedSnapshot = TravelLocalSnapshot(
                session: session,
                before: before,
                applied: TravelLocalPlan.settle(applied: applied, current: current, target: target, achieved: achieved),
                highRisk: TravelLocalPlan.highRiskMark(highRisk: status.highRisk, achieved: achieved)
            )
            localFailed = !failures.isEmpty
            localMessage = failures.isEmpty ? nil : failures.joined(separator: String(localized: " ; ", comment: "List separator"))
        } else if let saved = savedSnapshot {
            let current = TravelLocal.read(includeBluetooth: saved.before.bluetoothOn != saved.applied.bluetoothOn)
            let plan = TravelLocalPlan.restore(before: saved.before, applied: saved.applied, current: current)
            let failures = TravelLocal.apply(from: current, to: plan.target)
            savedSnapshot = nil
            localFailed = !failures.isEmpty
            var parts: [String] = []
            if !plan.kept.isEmpty {
                parts.append(String(localized: "Modifiés entre-temps, conservés : \(plan.kept.joined(separator: ", "))."))
            }
            parts.append(contentsOf: failures)
            localMessage = parts.isEmpty ? nil : parts.joined(separator: " ")
        }
    }
}

/// Apple's Lockdown Mode, as the user's macOS settings report it.
enum LockdownMode {
    /// Undocumented key that any program of the user can write: only a hint, never a proof of protection.
    static func isReportedOn() -> Bool {
        CFPreferencesSynchronize(kCFPreferencesAnyApplication, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
        let value = CFPreferencesCopyValue(
            "LDMGlobalEnabled" as CFString,
            kCFPreferencesAnyApplication,
            kCFPreferencesCurrentUser,
            kCFPreferencesAnyHost
        )
        return (value as? Bool) ?? false
    }
}

/// AirDrop and Bluetooth, read and written as the logged-in user.
enum TravelLocal {
    static let sharingDomain = "com.apple.sharingd" as CFString
    static let discoverableKey = "DiscoverableMode" as CFString
    /// macOS default when the key was never written.
    static let airdropDefault = "Contacts Only"
    static var airdropFailure: String { String(localized: "AirDrop n'a pas pu être modifié") }

    static func read(includeBluetooth: Bool) -> TravelLocalSettings {
        CFPreferencesAppSynchronize(sharingDomain)
        let mode = CFPreferencesCopyAppValue(discoverableKey, sharingDomain) as? String
        return TravelLocalSettings(
            airdropMode: mode ?? airdropDefault,
            bluetoothOn: includeBluetooth ? Bluetooth.isPoweredOn() : nil
        )
    }

    /// Returns French failure messages.
    static func apply(from current: TravelLocalSettings, to target: TravelLocalSettings) -> [String] {
        var failures: [String] = []
        if let mode = target.airdropMode, mode != current.airdropMode {
            CFPreferencesSetAppValue(discoverableKey, mode as CFString, sharingDomain)
            if CFPreferencesAppSynchronize(sharingDomain) {
                // sharingd only reads the preference at launch: restart it (launchd relaunches it on demand).
                runTool("/usr/bin/killall", ["sharingd"])
            } else {
                // Not saved: forget it here too, or the next reading would return a value that is not in force.
                CFPreferencesSetAppValue(discoverableKey, current.airdropMode as CFString?, sharingDomain)
                failures.append(airdropFailure)
            }
        }
        if let on = target.bluetoothOn, on != current.bluetoothOn {
            if !Bluetooth.setPower(on) {
                failures.append(String(localized: "Bluetooth n'a pas pu être \(on ? "rallumé" : "coupé") (réglez-le dans le Centre de contrôle)"))
            }
        }
        return failures
    }

    private static func runTool(_ path: String, _ arguments: [String]) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            // Best effort: the new value applies at the next start of sharingd.
        }
    }
}

/// Bluetooth power through IOBluetooth's preference functions (private but long-standing, used by
/// `blueutil`), looked up at run time so a missing symbol only disables the feature.
enum Bluetooth {
    private typealias GetPower = @convention(c) () -> Int32
    private typealias SetPower = @convention(c) (Int32) -> Void

    private static let handle: UnsafeMutableRawPointer? = dlopen(
        "/System/Library/Frameworks/IOBluetooth.framework/IOBluetooth", RTLD_LAZY
    )

    private static func symbol<T>(_ name: String, as type: T.Type) -> T? {
        guard let handle, let sym = dlsym(handle, name) else { return nil }
        return unsafeBitCast(sym, to: type)
    }

    /// nil when the functions are unavailable.
    static func isPoweredOn() -> Bool? {
        guard let get = symbol("IOBluetoothPreferenceGetControllerPowerState", as: GetPower.self) else { return nil }
        return get() != 0
    }

    static func setPower(_ on: Bool) -> Bool {
        guard let set = symbol("IOBluetoothPreferenceSetControllerPowerState", as: SetPower.self) else { return false }
        set(on ? 1 : 0)
        // The controller takes a moment to change state.
        for _ in 0..<20 {
            if isPoweredOn() == on {
                return true
            }
            usleep(100_000)
        }
        return isPoweredOn() == on
    }
}
