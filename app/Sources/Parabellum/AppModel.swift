import Combine
import AppKit
import Foundation
import ParabellumKit
import Observation
import SwiftUI
import UserNotifications

/// Connection to `parabellumd`, driven by the event stream.
enum ConnectionState: Equatable {
    case connecting
    case connected
    case unreachable(String)
}

/// Message shown at the top of the main window.
struct Banner: Identifiable, Equatable {
    let id = UUID()
    let message: String
    let isError: Bool
}

/// Sidebar sections of the main window.
enum SidebarSection: String, CaseIterable, Identifiable, Hashable {
    case dashboard, scan, alerts, quarantine, behavior, intelligence
    case network, vpn, tor, lan
    case persistence, devices, permissions, cleaning
    case privacy, identity, vault, transfer
    case components, report, settings

    var id: String { rawValue }

    /// Sidebar group (order of `allCases` inside each group).
    var group: SidebarGroup {
        switch self {
        case .dashboard, .scan, .alerts, .quarantine, .behavior, .intelligence: return .protection
        case .network, .vpn, .tor, .lan: return .network
        case .persistence, .devices, .permissions, .cleaning: return .system
        case .privacy, .identity, .vault, .transfer: return .privacy
        case .components, .report, .settings: return .maintenance
        }
    }

    var title: String {
        switch self {
        case .dashboard: return String(localized: "Tableau de bord")
        case .scan: return String(localized: "Analyse")
        case .alerts: return String(localized: "Alertes")
        case .quarantine: return String(localized: "Quarantaine")
        case .persistence: return String(localized: "Persistance")
        case .devices: return String(localized: "Périphériques")
        case .network: return String(localized: "Réseau & pubs")
        case .vpn: return String(localized: "VPN")
        case .tor: return String(localized: "Mode Tor")
        case .behavior: return String(localized: "Vols & rançongiciels")
        case .privacy: return String(localized: "Vie privée")
        case .components: return String(localized: "Composants")
        case .report: return String(localized: "Rapport")
        case .settings: return String(localized: "Réglages")
        case .intelligence: return String(localized: "Intelligence")
        case .lan: return String(localized: "Réseau local")
        case .permissions: return String(localized: "Permissions")
        case .cleaning: return String(localized: "Nettoyage")
        case .vault: return String(localized: "Coffre")
        case .transfer: return String(localized: "Transfert")
        case .identity: return String(localized: "Traces du Mac")
        }
    }

    var symbol: String {
        switch self {
        case .dashboard: return "gauge.with.dots.needle.33percent"
        case .scan: return "magnifyingglass"
        case .alerts: return "bell.badge"
        case .quarantine: return "archivebox"
        case .persistence: return "arrow.triangle.2.circlepath"
        case .devices: return "cable.connector"
        case .network: return "network.badge.shield.half.filled"
        case .vpn: return "lock.shield"
        case .tor: return "point.3.connected.trianglepath.dotted"
        case .behavior: return "eye.trianglebadge.exclamationmark"
        case .privacy: return "hand.raised"
        case .components: return "puzzlepiece.extension"
        case .report: return "chart.bar.xaxis"
        case .settings: return "gearshape"
        case .intelligence: return "brain.head.profile"
        case .lan: return "wifi.router"
        case .permissions: return "checklist.checked"
        case .cleaning: return "sparkles"
        case .vault: return "lock.rectangle.stack"
        case .transfer: return "paperplane"
        case .identity: return "theatermasks"
        }
    }
}

enum SidebarGroup: String, CaseIterable, Identifiable {
    case protection, network, system, privacy, maintenance

    var id: String { rawValue }

    var title: String {
        switch self {
        case .protection: return String(localized: "Protection")
        case .network: return String(localized: "Réseau")
        case .system: return String(localized: "Système")
        case .privacy: return String(localized: "Vie privée")
        case .maintenance: return String(localized: "Maintenance")
        }
    }

    var sections: [SidebarSection] { SidebarSection.allCases.filter { $0.group == self } }
}

/// Owns the daemon client and every piece of state shown by the UI. Views stay thin and call these methods.
@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()
    static let onboardingDefaultsKey = "onboardingSeen"
    static let mainWindowId = "main"
    static let fullDiskAccessSettingsURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
    static let notificationSettingsURL = "x-apple.systempreferences:com.apple.Notifications-Settings.extension"
    static let kickstartCommand = "sudo launchctl kickstart -k system/\(DaemonProtocol.daemonLabel)"

    let client: DaemonClient
    // Combine feeds for the few non-SwiftUI observers (widget, travel mode): `@Observable` has no `$x`.
    @ObservationIgnored private let statusSubject = CurrentValueSubject<StatusInfo?, Never>(nil)
    @ObservationIgnored private let vpnSubject = CurrentValueSubject<VpnStatus?, Never>(nil)
    @ObservationIgnored private let connectionSubject = CurrentValueSubject<ConnectionState, Never>(.connecting)
    var statusPublisher: AnyPublisher<StatusInfo?, Never> { statusSubject.eraseToAnyPublisher() }
    var vpnPublisher: AnyPublisher<VpnStatus?, Never> { vpnSubject.eraseToAnyPublisher() }
    var connectionPublisher: AnyPublisher<ConnectionState, Never> { connectionSubject.eraseToAnyPublisher() }
    let authorizer: AdminAuthorizer
    let notifications: NotificationManager
    let keyboardPanels: KeyboardAlertPanelController

    // Connection & status
    private(set) var connection: ConnectionState = .connecting {
        didSet { if connection != oldValue { connectionSubject.send(connection) } }
    }
    private(set) var status: StatusInfo? {
        didSet { if status != oldValue { statusSubject.send(status) } }
    }

    // Alerts
    private(set) var alerts: [SecurityAlert] = []
    var includeResolvedAlerts = false
    var selectedAlertId: Int64?
    /// Why the last alert list load failed (nil once one succeeds). A failed load used to leave the list
    /// empty without a word while the counters (`status.openAlerts`) kept counting.
    private(set) var alertsLoadError: String?
    /// More (older) alerts than the pages loaded so far.
    private(set) var alertsHaveMore = false
    private(set) var loadingMoreAlerts = false

    // Scans
    private(set) var liveJobs: [String: ScanJobSummary] = [:]
    private(set) var recentJobs: [ScanJobSummary] = []
    private(set) var jobDetails: [String: ScanJobDetail] = [:]
    var activeScanJobId: String?
    var selectedJobId: String?

    // Lists
    private(set) var quarantine: [QuarantineEntry] = []
    private(set) var persistence: [PersistenceItem] = []
    private(set) var devices: [DeviceInfo] = []
    private(set) var components: [ComponentStatus] = []
    private(set) var installingComponents: Set<String> = []
    private(set) var adblock: AdblockStatus?
    private(set) var weeklyReport: WeeklyReport?
    /// Daily report shown on the dashboard (latest), and its history (30 days).
    private(set) var dailyReport: DailyReport?
    private(set) var dailyReports: [DailyReportSummary] = []
    /// macOS security settings (`posture`), shown on the dashboard.
    private(set) var posture: [PostureCheck] = []
    var reportWeekOffset = 0

    // VPN & networks
    var vpnStatus: VpnStatus? {
        didSet { if vpnStatus != oldValue { vpnSubject.send(vpnStatus) } }
    }
    var networks: [NetworkInfo] = []
    var externalVpnServices: [ExternalVpnService] = []

    // Behaviour guard & snapshots
    var guardStatus: GuardStatus?
    var snapshots: [SnapshotInfo] = []

    // Privacy
    var identity: IdentityProfile?
    var brokers: [BrokerInfo] = []
    var removalRequests: [RemovalRequest] = []
    var removalSummary: RemovalSummary?
    /// Request whose web form is being filled (one at a time).
    var runningForm: String?
    /// Filled form waiting for a decision (review sheet).
    var formReview: FormReview?
    /// Request id → why its form is left to the user (daemon's text).
    var formRefusals: [String: String] = [:]
    @ObservationIgnored var formDecision: CheckedContinuation<FormDecision, Never>?
    var mailAgent: MailAgentStatus?
    var breaches: [BreachFinding] = []
    var visibility: VisibilityReport?
    var emailAliases: [EmailAlias] = []

    // Config (+ raw JSON to preserve unknown keys on save)
    private(set) var config: Config?
    @ObservationIgnored private(set) var rawConfig: JSONValue?

    // Updates
    private(set) var updateInProgress = false
    /// Target of the update this app started ("Tout mettre à jour" reports one event per step, then the
    /// combined result: only the latter ends the spinner).
    @ObservationIgnored private var requestedUpdateTarget: UpdateTarget?
    private(set) var lastUpdate: UpdateResult?

    // UI
    var section: SidebarSection? = .dashboard
    var banner: Banner? {
        didSet { bannerDidChange(oldValue) }
    }
    var showOnboarding = false
    private(set) var inFlight: Set<String> = []
    private(set) var notificationStatus: UNAuthorizationStatus = .notDetermined

    @ObservationIgnored private var openWindowAction: OpenWindowAction?
    @ObservationIgnored private var pendingWindowOpen = false
    @ObservationIgnored private var mainWindowRequested = false
    @ObservationIgnored private weak var mainWindow: NSWindow?
    private let launchDate = Date()
    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var started = false
    @ObservationIgnored private var notifiedAlertIds: Set<Int64> = []
    private static let maxRecentJobs = 50

    // Feature stores: one ObservableObject per feature, kept here so their data survives section switches.
    // Views observe them directly (`@ObservedObject var store: XStore`), passing `model.x`.
    @ObservationIgnored private(set) lazy var lan = LanStore(model: self)
    @ObservationIgnored private(set) lazy var permissionsAudit = PermissionsStore(model: self)
    @ObservationIgnored private(set) lazy var vault = VaultStore(model: self)
    @ObservationIgnored private(set) lazy var transfer = TransferStore(model: self)
    @ObservationIgnored private(set) lazy var cleaning = CleaningStore(model: self)
    @ObservationIgnored private(set) lazy var intelligence = IntelligenceStore(model: self)
    @ObservationIgnored private(set) lazy var travel = TravelStore(model: self)
    @ObservationIgnored private(set) lazy var panic = PanicStore(model: self)
    @ObservationIgnored private(set) lazy var macTraces = IdentityStore(model: self)
    @ObservationIgnored private(set) lazy var tor = TorStore(model: self)
    // Activity report (period picker, PDF export).
    @ObservationIgnored private(set) lazy var reports = ReportStore(model: self)

    // speed: stale-while-revalidate bookkeeping (AppModel+Freshness.swift). Deliberately not @Published:
    // it must never re-render the window.
    @ObservationIgnored var freshness = FreshnessTracker()
    @ObservationIgnored var prefetchTask: Task<Void, Never>?

    // review fixes: banner visibility / expiry, connection history.
    /// The main window is on screen (set by its appear / disappear hooks).
    private(set) var mainWindowVisible = false
    /// The menu bar window is open (set by MenuBarContentView).
    @ObservationIgnored var menuBarVisible = false
    @ObservationIgnored private var bannerExpiry: Task<Void, Never>?
    /// Connected at least once: on a later disconnection the screens stay mounted (unsaved edits kept).
    private(set) var hasConnectedOnce = false

    init(client: DaemonClient = DaemonClient()) {
        self.client = client
        self.authorizer = AdminAuthorizer()
        self.notifications = NotificationManager()
        self.keyboardPanels = KeyboardAlertPanelController()
    }

    // MARK: - Lifecycle

    /// Called once from `applicationDidFinishLaunching`.
    func start() {
        guard !started else { return }
        started = true
        notifications.activate(model: self)
        keyboardPanels.model = self
        startEventStream()
        startStatusRefresh()
        Task { await refreshNotificationStatus() }
        if !UserDefaults.standard.bool(forKey: Self.onboardingDefaultsKey) {
            showOnboarding = true
            showMainWindow()
        }
        // Travel mode: apply / restore the per-user part when the daemon's state changes.
        travel.activate()
        // Desktop widget (optional extension): keep its data file fresh.
        WidgetBridge.shared.start(model: self)
        // Nettoyage: monthly "X Go récupérables" reminder.
        cleaning.startReminders()
    }

    /// Event connection: drives `connection`, keeps state in sync, triggers notifications.
    private func startEventStream() {
        eventTask?.cancel()
        let stream = client.subscribe()
        eventTask = Task { [weak self] in
            for await item in stream {
                guard let self else { return }
                self.handle(item)
            }
        }
    }

    /// The only periodic work: a status refresh every 60 s (cheap, one request).
    private func startStatusRefresh() {
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60 * 1_000_000_000)
                guard let self else { return }
                if self.connection == .connected {
                    await self.refreshStatus()
                }
            }
        }
    }

    /// "Réessayer": reconnect immediately instead of waiting for the backoff.
    func retryConnection() {
        connection = .connecting
        startEventStream()
    }

    // MARK: - Windows

    /// Captured from any SwiftUI view (menu bar label, menu content, main window).
    func registerOpenWindow(_ action: OpenWindowAction) {
        openWindowAction = action
        if pendingWindowOpen {
            pendingWindowOpen = false
            showMainWindow()
        }
    }

    func showMainWindow(section: SidebarSection? = nil) {
        if let section {
            self.section = section
        }
        mainWindowRequested = true
        guard let openWindowAction else {
            pendingWindowOpen = true
            return
        }
        openWindowAction(id: Self.mainWindowId)
        NSApp.activate()
    }

    /// SwiftUI may open/restore the `Window` scene at launch: close it unless it was asked for.
    /// Called again each time the window becomes key: only a new or reopened window has work to do.
    func mainWindowAppeared(_ window: NSWindow) {
        if mainWindowVisible && mainWindow === window { return }
        if !mainWindowRequested && Date().timeIntervalSince(launchDate) < 5 {
            window.close()
            return
        }
        mainWindow = window
        mainWindowVisible = true
        WindowFitter.shared.attach(window)
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
    }

    func mainWindowDisappeared() {
        mainWindowVisible = false
        WindowFitter.shared.detach()
        NSApp.setActivationPolicy(.accessory)
    }

    func finishOnboarding() {
        UserDefaults.standard.set(true, forKey: Self.onboardingDefaultsKey)
        showOnboarding = false
    }

    // MARK: - Derived state

    /// Menu bar colour (macguard): green all OK, orange something to look at (degraded, paused, late update,
    /// open non-threat alerts), red a threat (open high / critical alert) or the daemon unreachable.
    enum MenuBarLevel: Equatable {
        case neutral, ok, warning, threat
    }

    var menuBarLevel: MenuBarLevel {
        switch connection {
        case .connecting:
            return .neutral
        case .unreachable:
            return .threat
        case .connected:
            guard let status else { return .neutral }
            if status.openThreats > 0 { return .threat }
            switch status.protection {
            case .paused, .degraded, .unknown:
                return .warning
            case .active:
                return status.openAlerts > 0 || !status.warnings.isEmpty ? .warning : .ok
            }
        }
    }

    /// A distinct symbol per state, so the icon still reads in monochrome: a threat is no longer the same
    /// "!" as degraded protection.
    var menuBarSymbol: String {
        switch connection {
        case .connecting:
            return "shield"
        case .unreachable:
            return "xmark.shield.fill"
        case .connected:
            guard let status else { return "shield" }
            if status.openThreats > 0 { return "exclamationmark.triangle.fill" }
            switch status.protection {
            case .paused:
                return "pause.circle.fill"
            case .degraded, .unknown:
                return "exclamationmark.shield.fill"
            case .active:
                if status.openAlerts > 0 { return "bell.badge.fill" }
                return status.warnings.isEmpty ? "checkmark.shield.fill" : "exclamationmark.shield"
            }
        }
    }

    var openAlertsCount: Int {
        status?.openAlerts ?? alerts.filter { $0.status == .open }.count
    }

    var activeJobs: [ScanJobSummary] {
        liveJobs.values.filter { $0.state.isActive }.sorted { $0.startedAt > $1.startedAt }
    }

    func isBusy(_ key: String) -> Bool {
        inFlight.contains(key)
    }

    func badgeCount(for section: SidebarSection) -> Int {
        switch section {
        case .alerts:
            return openAlertsCount
        case .quarantine:
            return status?.quarantined ?? 0
        case .components:
            return status?.componentsNeedingAttention ?? 0
        case .persistence:
            return persistence.filter { $0.status == .new }.count
        case .behavior:
            return guardStatus?.suspended.count ?? 0
        case .privacy:
            return (removalSummary?.overdue ?? 0) + breaches.filter { $0.new }.count
        case .vpn:
            if let vpnStatus, vpnStatus.isBlocking || vpnStatus.state == .error {
                return 1
            }
            return 0
        default:
            return 0
        }
    }

    // MARK: - Events

    private func handle(_ item: DaemonStreamItem) {
        switch item {
        case .connected:
            connection = .connected
            if !hasConnectedOnce {
                hasConnectedOnce = true
            }
            Task { await refreshAfterConnect() }
        case .disconnected(let error):
            cancelPrefetch()
            connection = .unreachable(error.errorDescription ?? String(localized: "Service injoignable"))
            updateInProgress = false
            requestedUpdateTarget = nil
            // A restarting daemon cancels its jobs without reaching us: reloaded on reconnect.
            liveJobs.removeAll()
            installingComponents.removeAll()
        case .event(let event):
            handle(event)
        }
    }

    private func handle(_ event: DaemonEvent) {
        invalidateForEvent(event)
        switch event {
        case .alert(let alert):
            handleAlert(alert)
        case .scanProgress(let job), .scanFinished(let job):
            handleJob(job)
        case .statusChanged(let newStatus):
            if status != newStatus {
                status = newStatus
            }
        case .device(let deviceEvent):
            handleDevice(deviceEvent)
        case .updateFinished(let result):
            lastUpdate = result
            if let requested = requestedUpdateTarget, result.target != requested {
                // Intermediate step of a longer update (or a background run): status only.
                Task { await refreshStatus() }
                return
            }
            let wasOurs = requestedUpdateTarget != nil
            requestedUpdateTarget = nil
            updateInProgress = false
            guard wasOurs || !result.ok else {
                Task { await refreshStatus() }
                return
            }
            if result.ok {
                let version = result.newDbVersion.map { String(localized: " — base \($0)") } ?? ""
                banner = Banner(message: String(localized: "Mise à jour terminée\(version)."), isError: false)
            } else {
                // Every step reports a line ("ClamAV à jour", "Base : erreur…"): show them all, the failing
                // step is rarely the last one.
                let detail = result.messages.isEmpty
                    ? String(localized: "voir le journal du service")
                    : result.messages.joined(separator: " · ")
                banner = Banner(message: String(localized: "Échec de la mise à jour : \(detail)"), isError: true)
            }
            Task { await refreshStatus() }
        case .component(let component):
            upsert(component, into: &components, atTop: false)
            if component.state != .updating {
                installingComponents.remove(component.name)
            }
        case .quarantined(let entry):
            upsert(entry, into: &quarantine)
        case .vpn(let newStatus):
            vpnStatus = newStatus
        case .tor(let torStatus):
            tor.apply(torStatus)
        case .lan(let lanStatus):
            lan.apply(lanStatus)
        case .dailyReport(let summary):
            handleDailyReport(summary)
        case .unknown:
            break
        }
    }

    /// New daily report: reload it and post one notification with the key points.
    private func handleDailyReport(_ summary: DailyReportSummary) {
        Task { await loadDailyReport() }
        guard config?.notifications.enabled ?? true else { return }
        let body = ([summary.headline] + summary.highlights.prefix(2)).joined(separator: "\n")
        let notifications = self.notifications
        Task {
            await notifications.postReminder(
                identifier: "pb.daily." + summary.date,
                title: String(localized: "Rapport du jour"),
                body: body,
                section: SidebarSection.dashboard.rawValue
            )
        }
    }

    /// Latest daily report (dashboard card) and the history list.
    func loadDailyReport(date: String? = nil) async {
        await fetch("daily-report", .dailyReport(date: date), as: DailyReport?.self) { report in
            if self.dailyReport != report { self.dailyReport = report }
        }
        await fetch("daily-reports", .listDailyReports(limit: 30), as: [DailyReportSummary].self) { list in
            if self.dailyReports != list { self.dailyReports = list }
        }
    }

    /// « Générer maintenant ».
    func generateDailyReport() async {
        if let report = await perform("daily-generate", { try await self.call(.generateDailyReport, as: DailyReport.self) }) {
            dailyReport = report
            await loadDailyReport(date: report.date)
        }
    }

    private func handleAlert(_ alert: SecurityAlert) {
        if alert.status == .open || includeResolvedAlerts {
            upsert(alert, into: &alerts)
        } else {
            alerts.removeAll { $0.id == alert.id }
        }
        guard alert.status == .open, !notifiedAlertIds.contains(alert.id) else { return }
        notifiedAlertIds.insert(alert.id)
        let preferences = config?.notifications ?? NotificationsConfig()
        // Informational nudges (monthly report…) carry a section link and are always worth a banner.
        let isNudge = alert.openSection != nil
        guard preferences.enabled, isNudge || alert.severity >= preferences.minSeverity else { return }
        let notifications = self.notifications
        Task { await notifications.post(alert) }
    }

    private func handleJob(_ job: ScanJobSummary) {
        if job.state.isActive {
            liveJobs[job.jobId] = job
        } else {
            liveJobs.removeValue(forKey: job.jobId)
        }
        upsert(job, into: &recentJobs)
        if recentJobs.count > Self.maxRecentJobs {
            recentJobs.removeLast(recentJobs.count - Self.maxRecentJobs)
        }
        if !job.state.isActive && (job.jobId == activeScanJobId || job.jobId == selectedJobId) {
            Task { await loadJobDetail(job.jobId) }
        }
    }

    private func handleDevice(_ event: DeviceEvent) {
        let device = event.device
        upsert(device, into: &devices, atTop: false)
        let wantsAlert = config?.devices.alertNewHid ?? true
        if event.change == .new, wantsAlert, device.isProbableKeyboard, device.trust == .unknown, !device.baseline {
            keyboardPanels.present(device: device)
        }
    }

    func upsert<T: Identifiable>(_ item: T, into list: inout [T], atTop: Bool = true) {
        if let index = list.firstIndex(where: { $0.id == item.id }) {
            list[index] = item
        } else if atTop {
            list.insert(item, at: 0)
        } else {
            list.append(item)
        }
    }

    // MARK: - Request helper

    /// Runs one request; errors become a banner (unless `quiet`). Returns nil on failure.
    @discardableResult
    func perform<T>(_ key: String, quiet: Bool = false, _ operation: () async throws -> T) async -> T? {
        inFlight.insert(key)
        defer { inFlight.remove(key) }
        do {
            return try await operation()
        } catch {
            if !quiet {
                report(error)
            }
            return nil
        }
    }

    // MARK: - Administrator approval

    /// Every request goes through here: `requiresAdmin` commands get `auth` (system prompt, reused for
    /// ~5 min); an `auth_required` answer (expired authorization, newer daemon) is retried once with a
    /// fresh one. User cancellation throws `AdminAuthorizationError.cancelled` and nothing is sent.
    func call<T: Decodable>(
        _ request: Request,
        as type: T.Type,
        forceAuth: Bool = false,
        timeout: TimeInterval = DaemonClient.defaultTimeout
    ) async throws -> T {
        try await withAdminAuth(request, forceAuth: forceAuth) { auth in
            try await self.client.call(request, as: T.self, auth: auth, timeout: timeout)
        }
    }

    func callVoid(_ request: Request, timeout: TimeInterval = DaemonClient.defaultTimeout) async throws {
        try await withAdminAuth(request, forceAuth: false) { auth in
            try await self.client.callVoid(request, auth: auth, timeout: timeout)
        }
    }

    private func withAdminAuth<T>(
        _ request: Request,
        forceAuth: Bool,
        _ send: (String?) async throws -> T
    ) async throws -> T {
        var auth: String?
        if forceAuth || request.requiresAdmin {
            auth = try await authorizer.authorization(prompt: request.adminPrompt)
        }
        do {
            return try await send(auth)
        } catch DaemonClientError.daemon(let ipcError) where ipcError.code == .authRequired {
            // A `parabellum://` link never gets an administrator prompt on retry (e.g. a scan of a
            // protected folder): the user sees the error banner instead (v2-new review #1).
            guard urlActionDepth == 0 else {
                throw DaemonClientError.daemon(ipcError)
            }
            authorizer.invalidate()
            let fresh = try await authorizer.authorization(prompt: request.adminPrompt)
            return try await send(fresh)
        }
    }

    /// Drops the cached administrator authorization, then sends `request` with a fresh one: for
    /// irreversible actions (local snapshot purge) the ~5 min reuse is not acceptable (audit APP-3).
    func callWithFreshAuthorization<T: Decodable>(_ request: Request, as type: T.Type) async throws -> T {
        authorizer.invalidate()
        return try await call(request, as: type, forceAuth: true)
    }

    /// Runs work requested by another app without a `parabellum://` link (Services, a file opened through
    /// LaunchServices): same rule as links, no administrator prompt on an `auth_required` retry (audit
    /// IPC-2). Nothing is confirmed on the requester's behalf.
    func runExternalAction(_ body: () async -> Void) async {
        urlActionDepth += 1
        defer { urlActionDepth -= 1 }
        await body()
    }

    /// True while a link or another app's request runs.
    var handlingExternalRequest: Bool { urlActionDepth > 0 }

    // URL action security (v2-new review #1)
    /// > 0 while a `parabellum://` link runs (see `URLActionPolicy`). Not published: no view reads it.
    private var urlActionDepth = 0

    /// Runs a `parabellum://` action: drops the cached administrator authorization first when the policy
    /// asks for a fresh one, and disables the `auth_required` retry while `body` runs.
    func runURLAction(policy: URLActionPolicy, _ body: () async -> Void) async {
        if policy.freshAuthorization {
            authorizer.invalidate()
        }
        urlActionDepth += 1
        defer { urlActionDepth -= 1 }
        await body()
    }

    func report(_ error: Error) {
        if let described = describe(error) {
            banner = Banner(message: described.message, isError: described.isError)
        }
    }

    /// Banners disappear on their own (errors stay longer). An error raised while neither the main window
    /// nor the menu is on screen (background update, action whose window was closed) is also posted as a
    /// notification, or nobody would ever see it.
    private func bannerDidChange(_ previous: Banner?) {
        guard banner?.id != previous?.id else { return }
        bannerExpiry?.cancel()
        bannerExpiry = nil
        guard let banner else { return }
        if banner.isError && !menuBarVisible && !(mainWindowVisible && NSApp.isActive) {
            let notifications = self.notifications
            Task { await notifications.postMessage(title: "Parabellum", body: banner.message) }
        }
        let seconds: UInt64 = banner.isError ? 20 : 6
        let id = banner.id
        bannerExpiry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard !Task.isCancelled, let self, self.banner?.id == id else { return }
            withAnimation(.snappy) {
                self.banner = nil
            }
        }
    }

    /// User-facing text of an error (nil for a cancellation, which is not reported).
    func describe(_ error: Error) -> (message: String, isError: Bool)? {
        if error is CancellationError {
            return nil
        }
        if let authError = error as? AdminAuthorizationError {
            // Cancelling the password prompt is a normal choice: discreet, not an error.
            return (authError.errorDescription ?? String(localized: "Action annulée."), authError != .cancelled)
        }
        if let clientError = error as? DaemonClientError {
            if case .daemon(let ipcError) = clientError, ipcError.code == .permissionDenied {
                // The service's own access rule gets the app's (translated) explanation. Its other refusals
                // (file of Parabellum, binary signed by Apple…) already say why.
                let accessRule = ipcError.message.hasPrefix("commande réservée à root") // l10n-ignore: text sent by the service
                let message = accessRule
                    ? String(localized: "Refusé par le service : il n'accepte cette demande que de l'app installée dans /Applications.")
                    : ipcError.message
                return (message, true)
            }
            return (clientError.errorDescription ?? String(localized: "Erreur"), true)
        }
        return (error.localizedDescription, true)
    }

    // MARK: - Loading

    func refreshStatus() async {
        await fetch("status", .status, as: StatusInfo.self) { newStatus in
            if self.status != newStatus {
                self.status = newStatus
            }
        }
    }

    /// Alerts are loaded one page at a time (newest first; « Ouvertes » = not seen yet): the first page
    /// is what matters, older ones come when the list is scrolled to its end (`loadMoreAlerts`).
    static let alertPageSize = 100

    func loadAlerts() async {
        // Toggling "Ouvertes / Toutes" quickly starts overlapping loads: only the latest one applies.
        // A refresh keeps what was already paged in (up to 1 000) instead of collapsing the list.
        let size = min(max(Self.alertPageSize, alerts.count), 1_000)
        let request = Request.listAlerts(limit: size, includeResolved: includeResolvedAlerts)
        var failure: Error?
        let ok = await fetch("alerts", quiet: true, {
            do {
                return try await self.call(request, as: [SecurityAlert].self)
            } catch {
                failure = error
                throw error
            }
        }) { list in
            self.alertsLoadError = nil
            for alert in list {
                self.notifiedAlertIds.insert(alert.id)
            }
            self.alertsHaveMore = list.count >= size
            if self.alerts != list {
                self.alerts = list
            }
        }
        if !ok, let failure, let described = describe(failure) {
            alertsLoadError = described.message
        }
    }

    /// Next page, after the oldest alert shown. No-op while a page is loading or when all are there.
    func loadMoreAlerts() async {
        guard alertsHaveMore, !loadingMoreAlerts, let last = alerts.last else { return }
        loadingMoreAlerts = true
        defer { loadingMoreAlerts = false }
        let resolved = includeResolvedAlerts
        let request = Request.listAlerts(limit: Self.alertPageSize, includeResolved: resolved, beforeId: last.id)
        guard let page = try? await call(request, as: [SecurityAlert].self),
              resolved == includeResolvedAlerts else { return }
        alertsHaveMore = page.count >= Self.alertPageSize
        let known = Set(alerts.map(\.id))
        let fresh = page.filter { !known.contains($0.id) }
        for alert in fresh { notifiedAlertIds.insert(alert.id) }
        if !fresh.isEmpty { alerts.append(contentsOf: fresh) }
    }

    /// `get_config`. Without auth the daemon redacts secrets (`DaemonProtocol.redactedSecret`);
    /// `withSecrets` asks for administrator approval first and returns them in clear.
    @discardableResult
    func loadConfig(withSecrets: Bool = false) async -> Bool {
        // One freshness key for both variants: a load started later supersedes an earlier one.
        let ticket = freshness.begin("config")
        let loaded: (raw: JSONValue, config: Config)? = await perform(withSecrets ? "config-secrets" : "config", quiet: !withSecrets) {
            let raw = try await self.call(.getConfig, as: JSONValue.self, forceAuth: withSecrets)
            let decoded = try raw.decode(as: Config.self)
            return (raw: raw, config: decoded)
        }
        guard let loaded else {
            if freshness.isLatest("config", ticket: ticket) {
                freshness.markFailed("config")
            }
            return false
        }
        // The secrets were asked for explicitly (admin prompt): always applied, and they supersede any
        // older load still in flight.
        guard withSecrets || freshness.isLatest("config", ticket: ticket) else { return true }
        if withSecrets {
            _ = freshness.begin("config")
        }
        if config != loaded.config {
            config = loaded.config
        }
        rawConfig = loaded.raw
        freshness.markFresh("config")
        return true
    }

    func loadJobs() async {
        await fetch("jobs", .listJobs(limit: 20), as: [ScanJobSummary].self) { jobs in
            if self.recentJobs != jobs {
                self.recentJobs = jobs
            }
            // Rebuilt, not merged: a job that ended while we were disconnected must disappear.
            var live: [String: ScanJobSummary] = [:]
            for job in jobs where job.state.isActive {
                live[job.jobId] = job
            }
            if self.liveJobs != live {
                self.liveJobs = live
            }
        }
    }

    func loadJobDetail(_ jobId: String) async {
        await fetch("job-\(jobId)", .getJob(jobId: jobId), as: ScanJobDetail.self, quiet: false) { detail in
            self.jobDetails[jobId] = detail
        }
    }

    func loadQuarantine() async {
        await fetch("quarantine", .listQuarantine, as: [QuarantineEntry].self) { list in
            if self.quarantine != list {
                self.quarantine = list
            }
        }
    }

    func loadPersistence() async {
        await fetch("persistence", .listPersistence(onlyNew: false), as: [PersistenceItem].self) { list in
            if self.persistence != list {
                self.persistence = list
            }
        }
    }

    func loadDevices() async {
        await fetch("devices", .listDevices(kind: nil), as: [DeviceInfo].self) { list in
            if self.devices != list {
                self.devices = list
            }
        }
    }

    func loadComponents() async {
        await fetch("components", .listComponents, as: [ComponentStatus].self) { list in
            if self.components != list {
                self.components = list
            }
        }
    }

    func loadAdblock() async {
        await fetch("adblock", .adblockStatus, as: AdblockStatus.self) { value in
            if self.adblock != value {
                self.adblock = value
            }
        }
    }

    func loadReport() async {
        await reports.load()
    }

    // MARK: - Scans

    func startScan(paths: [String], useClamav: Bool? = nil) async {
        guard !paths.isEmpty else { return }
        let started = await perform("scan") {
            try await self.call(.scan(paths: paths, recursive: true, useClamav: useClamav), as: JobStarted.self)
        }
        if let started {
            activeScanJobId = started.jobId
            selectedJobId = started.jobId
        }
    }

    func cancelScan(_ jobId: String) async {
        await perform("cancel-\(jobId)") {
            try await self.callVoid(.cancelScan(jobId: jobId))
        }
    }

    /// NSOpenPanel → scan (files and folders, multiple selection).
    func pickAndScan(useClamav: Bool? = nil) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = String(localized: "Analyser")
        panel.message = String(localized: "Choisis les fichiers ou dossiers à analyser")
        NSApp.activate()
        guard panel.runModal() == .OK else { return }
        let paths = panel.urls.map { $0.path }
        section = .scan
        Task { await startScan(paths: paths, useClamav: useClamav) }
    }

    func scanDownloads() async {
        section = .scan
        await startScan(paths: [Self.downloadsPath])
    }

    static var downloadsPath: String {
        FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first?.path
            ?? (NSHomeDirectory() as NSString).appendingPathComponent("Downloads")
    }

    static var desktopPath: String {
        FileManager.default.urls(for: .desktopDirectory, in: .userDomainMask).first?.path
            ?? (NSHomeDirectory() as NSString).appendingPathComponent("Desktop")
    }

    static let applicationsPath = "/Applications"

    /// Mounted volumes under /Volumes that are not the internal disk (USB keys, external disks, DMGs).
    nonisolated static func externalVolumes() -> [URL] {
        let keys: [URLResourceKey] = [.volumeIsInternalKey, .volumeNameKey]
        let volumes = FileManager.default.mountedVolumeURLs(includingResourceValuesForKeys: keys, options: [.skipHiddenVolumes]) ?? []
        return volumes.filter { url in
            guard url.path.hasPrefix("/Volumes/") else { return false }
            let values = try? url.resourceValues(forKeys: Set(keys))
            return values?.volumeIsInternal != true
        }
    }

    // MARK: - Alerts

    func resolve(alertId: Int64, action: AlertAction) async {
        let updated = await perform("resolve-\(alertId)") {
            try await self.call(.resolveAlert(alertId: alertId, action: action), as: SecurityAlert.self)
        }
        if let updated {
            if updated.status == .open || includeResolvedAlerts {
                upsert(updated, into: &alerts)
            } else {
                alerts.removeAll { $0.id == updated.id }
            }
            await refreshStatus()
        }
    }

    /// Same action on several alerts, one after the other (an administrator approval is asked once and
    /// reused). Stops at the first cancelled approval; other failures are counted and reported at the end.
    func resolveMany(_ ids: [Int64], action: AlertAction) async {
        guard !ids.isEmpty else { return }
        var done = 0
        var failed = 0
        let finished: Void? = await perform("resolve-bulk") {
            for id in ids {
                do {
                    let updated = try await self.call(.resolveAlert(alertId: id, action: action), as: SecurityAlert.self)
                    if updated.status == .open || self.includeResolvedAlerts {
                        self.upsert(updated, into: &self.alerts)
                    } else {
                        self.alerts.removeAll { $0.id == updated.id }
                    }
                    done += 1
                } catch let error as AdminAuthorizationError {
                    throw error
                } catch {
                    failed += 1
                }
            }
        }
        await refreshStatus()
        if finished != nil || done > 0 {
            banner = Banner(
                message: failed == 0
                    ? String(localized: "\(action.label) : \(done) alerte(s) traitée(s).")
                    : String(localized: "\(action.label) : \(done) traitée(s), \(failed) en échec."),
                isError: failed > 0
            )
        }
    }

    // MARK: - Quarantine & false positives

    func restore(_ entry: QuarantineEntry, allow: Bool) async {
        let restored = await perform("restore-\(entry.id)") {
            try await self.call(.restore(entryId: entry.id, allow: allow), as: RestoredPath.self)
        }
        if let restored {
            quarantine.removeAll { $0.id == entry.id }
            banner = Banner(message: String(localized: "Fichier restauré : \(restored.restoredPath)"), isError: false)
            await refreshStatus()
        }
    }

    func deleteQuarantined(_ entry: QuarantineEntry) async {
        let done: Void? = await perform("delete-\(entry.id)") {
            try await self.callVoid(.deleteQuarantined(entryId: entry.id))
        }
        if done != nil {
            quarantine.removeAll { $0.id == entry.id }
            await refreshStatus()
        }
    }

    func quarantineFile(path: String) async {
        let entry = await perform("quarantine-\(path)") {
            try await self.call(.quarantinePath(path: path), as: QuarantineEntry.self)
        }
        if let entry {
            upsert(entry, into: &quarantine)
            banner = Banner(message: String(localized: "Mis en quarantaine : \(entry.fileName)"), isError: false)
            await refreshStatus()
        }
    }

    func pickAndQuarantine() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = String(localized: "Mettre en quarantaine")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await quarantineFile(path: url.path) }
    }

    func reportFalsePositive(sha256: String, path: String?) async {
        let done: Void? = await perform("fp-\(sha256)") {
            try await self.callVoid(.reportFalsePositive(sha256: sha256, path: path, note: nil))
        }
        if done != nil {
            banner = Banner(message: String(localized: "Faux positif signalé : ce fichier est désormais autorisé."), isError: false)
        }
    }

    // MARK: - Persistence & devices

    func setPersistence(_ item: PersistenceItem, status newStatus: PersistenceStatus) async {
        let updated = await perform("persistence-\(item.id)") {
            try await self.call(.setPersistenceStatus(itemId: item.id, status: newStatus), as: PersistenceItem.self)
        }
        if let updated {
            upsert(updated, into: &persistence, atTop: false)
        }
    }

    func setDeviceTrust(_ deviceId: String, trust: DeviceTrust) async {
        let updated = await perform("device-\(deviceId)") {
            try await self.call(.setDeviceTrust(deviceId: deviceId, trust: trust), as: DeviceInfo.self)
        }
        if let updated {
            upsert(updated, into: &devices, atTop: false)
        }
    }

    /// BadUSB panel: applies the decision and returns nil on success, else the message to show in the
    /// panel itself (which stays open: the user must not believe a keyboard is blocked when it is not).
    func decideKeyboardTrust(_ deviceId: String, trust: DeviceTrust) async -> String? {
        var failure: String?
        let updated = await perform("device-\(deviceId)", quiet: true) {
            do {
                return try await self.call(.setDeviceTrust(deviceId: deviceId, trust: trust), as: DeviceInfo.self)
            } catch {
                failure = self.describe(error)?.message ?? String(localized: "Action annulée.")
                throw error
            }
        }
        guard let updated else { return failure ?? String(localized: "Échec de l'opération.") }
        upsert(updated, into: &devices, atTop: false)
        return nil
    }

    // MARK: - Components, updates, protection

    func installComponent(_ name: String) async {
        // Marked before sending: the component event (event connection) can arrive before the response.
        let wasInstalling = installingComponents.contains(name)
        installingComponents.insert(name)
        let started = await perform("install-\(name)") {
            try await self.call(.installComponent(name: name), as: JobStarted.self)
        }
        if started == nil && !wasInstalling {
            installingComponents.remove(name)
        }
    }

    func setAutoUpdate(_ name: String, enabled: Bool) async {
        let list = await perform("autoupdate-\(name)") {
            try await self.call(.setComponentAutoUpdate(name: name, autoUpdate: enabled), as: [ComponentStatus].self)
        }
        if let list {
            components = list
        }
    }

    func updateNow(_ target: UpdateTarget) async {
        // Set before sending: the `update_finished` event (event connection) can arrive before the response
        // and must find the update marked as ours, or the spinner would never stop.
        let previous = (inProgress: updateInProgress, target: requestedUpdateTarget)
        updateInProgress = true
        requestedUpdateTarget = target
        let started = await perform("update") {
            try await self.call(.updateNow(target: target), as: JobStarted.self)
        }
        guard started != nil else {
            if requestedUpdateTarget == target {
                updateInProgress = previous.inProgress
                requestedUpdateTarget = previous.target
            }
            return
        }
        if updateInProgress && requestedUpdateTarget == target {
            banner = Banner(message: String(localized: "Mise à jour lancée (\(target.label.lowercased()))…"), isError: false)
        }
    }

    func retroHunt(days: Int = 30) async {
        let started = await perform("retrohunt") {
            try await self.call(.retroHunt(days: days), as: JobStarted.self)
        }
        if let started {
            activeScanJobId = started.jobId
            selectedJobId = started.jobId
            banner = Banner(message: String(localized: "Rétro-chasse lancée sur les fichiers des \(days) derniers jours."), isError: false)
        }
    }

    /// Whole-Mac scan (administrator approval asked by `call`), followed like a scan.
    func startFullScan() async {
        let started = await perform("full-scan") {
            try await self.call(.fullScan(), as: JobStarted.self)
        }
        if let started {
            activeScanJobId = started.jobId
            selectedJobId = started.jobId
            banner = Banner(
                message: String(localized: "Analyse complète lancée. Elle dure en général plusieurs heures : tu peux continuer à utiliser le Mac."),
                isError: false
            )
        }
    }

    /// A full scan (manual or automatic) is queued or running.
    var fullScanActive: Bool {
        activeJobs.contains { $0.origin == .fullScan || $0.origin == .scheduled }
    }

    /// Mercenary-spyware check (Zero Breach Toolkit, up to 30 min, followed like a scan).
    func spywareScan() async {
        let started = await perform("spyware") {
            try await self.call(.spywareScan, as: JobStarted.self)
        }
        if let started {
            activeScanJobId = started.jobId
            selectedJobId = started.jobId
            banner = Banner(
                message: String(localized: "Analyse anti-spyware lancée (Zero Breach Toolkit, jusqu'à 30 minutes). Les résultats arrivent dans les alertes."),
                isError: false
            )
        }
    }

    func loadPosture(refresh: Bool = false) async {
        await fetch("posture", .posture(refresh: refresh), as: [PostureCheck].self, quiet: !refresh) { list in
            if self.posture != list {
                self.posture = list
            }
        }
    }

    func setProtection(pausedMinutes: Int) async {
        let newStatus = await perform("protection") {
            try await self.call(.setProtection(pausedMinutes: pausedMinutes), as: StatusInfo.self)
        }
        if let newStatus {
            status = newStatus
        }
    }

    func setDns(enabled: Bool) async {
        let dns = await perform("dns") {
            try await self.call(.setDns(enabled: enabled), as: DnsStatus.self)
        }
        if let dns, let message = dns.message, !message.isEmpty {
            banner = Banner(message: message, isError: !dns.running && dns.enabled)
        }
        await refreshStatus()
        await loadAdblock()
    }

    /// Pause DNS filtering (macguard `dns pause 10m`); 0 resumes.
    func pauseDns(minutes: Int) async {
        let dns = await perform("dns") {
            try await self.call(.dnsPause(minutes: minutes), as: DnsStatus.self)
        }
        if let until = dns?.pausedUntilDate {
            banner = Banner(message: String(localized: "Blocage DNS en pause jusqu'à \(PBFormat.time(until))"), isError: false)
        }
        await refreshStatus()
        await loadAdblock()
    }

    // MARK: - Config

    /// Validates locally, sends `set_config` (keeping unknown keys), stores the daemon's answer.
    func saveConfig(_ draft: Config) async -> Bool {
        let errors = draft.validationErrors()
        guard errors.isEmpty else {
            banner = Banner(message: errors.joined(separator: "\n"), isError: true)
            return false
        }
        let preserved = rawConfig
        let saved: Void? = await perform("saveConfig") {
            let raw = try await self.call(.setConfig(draft, preserving: preserved), as: JSONValue.self)
            self.config = try raw.decode(as: Config.self)
            self.rawConfig = raw
            // Supersedes any configuration load still in flight (it would bring back the old values).
            _ = self.freshness.begin("config")
            self.freshness.markFresh("config")
        }
        if saved != nil {
            banner = Banner(message: String(localized: "Réglages enregistrés."), isError: false)
            return true
        }
        return false
    }

    // MARK: - Notifications

    func refreshNotificationStatus() async {
        notificationStatus = await notifications.authorizationStatus()
    }

    func requestNotificationPermission() async {
        _ = await notifications.requestAuthorization()
        await refreshNotificationStatus()
    }

    /// Notification button or tap.
    func handleNotificationResponse(actionIdentifier: String, alertId: Int64?, section: String? = nil) {
        if actionIdentifier == UNNotificationDismissActionIdentifier {
            return
        }
        if let section, openSectionLink(section) {
            if let alertId {
                Task { await resolve(alertId: alertId, action: .acknowledge) }
            }
            return
        }
        guard let alertId else {
            showMainWindow(section: .alerts)
            return
        }
        if actionIdentifier.hasPrefix(NotificationKeys.resolvePrefix) {
            let raw = String(actionIdentifier.dropFirst(NotificationKeys.resolvePrefix.count))
            if let action = AlertAction(rawValue: raw), action != .unknown {
                Task { await resolve(alertId: alertId, action: action) }
                return
            }
        }
        selectedAlertId = alertId
        showMainWindow(section: .alerts)
        Task { await loadAlerts() }
    }

    // MARK: - System helpers

    /// Schemes the app may hand to `NSWorkspace`. Some URLs come from data (broker forms and the CNIL link
    /// of the signed DB, component pages, daemon answers): never a `file:`, `javascript:` or arbitrary
    /// app scheme that would launch something.
    nonisolated static let allowedExternalSchemes: Set<String> = ["https", "http", "x-apple.systempreferences", "shortcuts", "macappstore"]

    nonisolated static func safeExternalURL(_ urlString: String, schemes: Set<String> = allowedExternalSchemes) -> URL? {
        guard urlString.count <= 2048,
              !urlString.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
              let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(), schemes.contains(scheme) else {
            return nil
        }
        if (scheme == "https" || scheme == "http") && (url.host ?? "").isEmpty {
            return nil
        }
        return url
    }

    func open(urlString: String) {
        guard let url = Self.safeExternalURL(urlString) else { return }
        NSWorkspace.shared.open(url)
    }

    /// Chrome Web Store links open in Chrome when installed.
    func openInChrome(urlString: String) {
        guard let url = Self.safeExternalURL(urlString, schemes: ["https"]) else { return }
        if let chrome = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.google.Chrome") {
            NSWorkspace.shared.open([url], withApplicationAt: chrome, configuration: NSWorkspace.OpenConfiguration(), completionHandler: nil)
        } else {
            NSWorkspace.shared.open(url)
        }
    }

    /// apps.apple.com links open directly in the App Store app.
    func openInAppStore(urlString: String) {
        guard Self.safeExternalURL(urlString, schemes: ["https", "macappstore"]) != nil,
              var components = URLComponents(string: urlString) else { return }
        if components.host == "apps.apple.com" {
            components.scheme = "macappstore"
        }
        if let url = components.url {
            NSWorkspace.shared.open(url)
        }
    }

    func copyToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func revealInFinder(_ path: String) {
        NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: "")
    }

    // MARK: - Section links (alert `open_section`, reminders)

    /// Opens the main window on `report?period=month&month=2026-10`-style links. False when unknown.
    @discardableResult
    func openSectionLink(_ raw: String) -> Bool {
        guard let link = SectionLink(raw), let target = SidebarSection(rawValue: link.section) else { return false }
        if target == .report {
            reports.open(link)
        }
        showMainWindow(section: target)
        return true
    }
}
