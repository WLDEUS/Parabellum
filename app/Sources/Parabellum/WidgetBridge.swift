import Combine
import Foundation
import ParabellumKit
import WidgetKit

/// Feeds the optional desktop widgets: writes a `WidgetSnapshot` into the widget extension's own sandbox
/// container (only when macOS already created it, i.e. a widget is in use) and asks WidgetKit to reload.
/// The snapshot carries what every widget shows (protection and alerts, scans and updates, quick actions).
@MainActor
final class WidgetBridge {
    static let shared = WidgetBridge()

    private var subscription: AnyCancellable?
    private var timer: AnyCancellable?
    private var lastWritten: WidgetSnapshot?
    private weak var model: AppModel?

    func start(model: AppModel) {
        guard subscription == nil else { return }
        self.model = model
        subscription = Publishers.CombineLatest3(model.statusPublisher, model.vpnPublisher, model.connectionPublisher)
            .debounce(for: .seconds(2), scheduler: RunLoop.main)
            .sink { [weak self] status, vpn, connection in
                MainActor.assumeIsolated {
                    self?.publish(status: status, vpn: vpn, connection: connection)
                }
            }
        // Alerts, the daily report and the DNS pause change without always changing the status.
        timer = Timer.publish(every: 120, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self, let model = self.model else { return }
                    self.publish(status: model.status, vpn: model.vpnStatus, connection: model.connection)
                }
            }
    }

    private func publish(status: StatusInfo?, vpn: VpnStatus?, connection: ConnectionState) {
        let dir = WidgetSnapshot.containerDataDirectory(home: FileManager.default.homeDirectoryForCurrentUser)
        var isDir: ObjCBool = false
        // Never create the container ourselves: macOS does when the widget first runs.
        guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else { return }
        let reachable = connection == .connected && status != nil
        let vpnConfigured = vpn.map { $0.profile != nil || $0.externalService != nil } ?? false
        let level: String
        switch model?.menuBarLevel ?? .neutral {
        case .neutral: level = "neutral"
        case .ok: level = "ok"
        case .warning: level = "warning"
        case .threat: level = "threat"
        }
        let open = (model?.alerts ?? []).filter { $0.status == .open && $0.severity >= .medium }
        let threats = WidgetSnapshot.topThreats(open.map {
            (id: $0.id, ts: $0.ts, severityRank: $0.severity.rank, severity: $0.severity.rawValue, title: $0.title)
        })
        let notes = Array(((status?.issues ?? []) + (status?.warnings ?? [])).prefix(3))
        let sources = (status?.updateSources ?? []).filter(\.enabled).map {
            WidgetSource(label: $0.label, lastSuccess: $0.lastSuccess, stale: $0.stale)
        }
        let daily = model?.dailyReport
        var snapshot = WidgetSnapshot(
            protection: reachable ? (status?.protection.rawValue ?? "unreachable") : "unreachable",
            protectionLabel: reachable ? (status?.protection.label ?? String(localized: "Inconnu")) : String(localized: "Service injoignable"),
            openAlerts: status?.openAlerts ?? 0,
            vpnLabel: vpnConfigured ? vpn?.state.label.lowercased() : nil,
            vpnConnected: vpn?.state == .connected,
            travelActive: status?.travelActive ?? false,
            lastScan: status?.lastScan,
            updatedAt: 0,
            level: level,
            openThreats: status?.openThreats,
            quarantined: status?.quarantined,
            notes: notes,
            threats: threats,
            lastFullScan: status?.lastFullScan,
            sources: sources,
            dailyVerdict: daily.map { $0.verdict.rawValue },
            dailyHeadline: daily.map { String($0.headline.prefix(140)) },
            dnsEnabled: status?.dnsEnabled,
            dnsPausedUntil: model?.adblock?.dns.pausedUntil,
            isolation: status?.scanIsolation
        )
        guard snapshot != lastWritten else { return }
        lastWritten = snapshot
        snapshot.updatedAt = Int64(Date().timeIntervalSince1970)
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        do {
            try data.write(to: dir.appendingPathComponent(WidgetSnapshot.fileName), options: .atomic)
            WidgetCenter.shared.reloadAllTimelines()
        } catch {
            // Widget data is best effort (container access may be refused by the user).
        }
    }
}
