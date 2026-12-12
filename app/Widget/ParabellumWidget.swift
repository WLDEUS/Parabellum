// Desktop / Notification Center widgets (WidgetKit extension). Not part of Package.swift: built by
// scripts/build-widget.sh with swiftc into Parabellum.app/Contents/PlugIns/ParabellumWidget.appex, together
// with app/Sources/ParabellumKit/WidgetSnapshot.swift. Sandboxed: it only reads the JSON the app writes into
// this extension's own container (its home directory). Every tap opens a `parabellum://` link: the app
// decides (and confirms anything that lowers protection), the widget never talks to the daemon.
//
// Widgets: « Parabellum » (protection and alerts), « Analyses et mises à jour », « Actions rapides ».
import SwiftUI
import WidgetKit

struct StatusEntry: TimelineEntry {
    let date: Date
    let snapshot: WidgetSnapshot?
}

enum SnapshotFile {
    static func load() -> WidgetSnapshot? {
        let url = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent(WidgetSnapshot.fileName)
        guard let data = try? Data(contentsOf: url), data.count < 64 * 1024 else { return nil }
        return try? JSONDecoder().decode(WidgetSnapshot.self, from: data)
    }
}

struct StatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> StatusEntry {
        StatusEntry(date: Date(), snapshot: .placeholder)
    }

    func getSnapshot(in context: Context, completion: @escaping (StatusEntry) -> Void) {
        completion(StatusEntry(date: Date(), snapshot: SnapshotFile.load() ?? .placeholder))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        // The app asks for a reload when something changes; this is only a safety net.
        let entry = StatusEntry(date: Date(), snapshot: SnapshotFile.load())
        completion(Timeline(entries: [entry], policy: .after(Date().addingTimeInterval(15 * 60))))
    }
}

// MARK: - Shared look

enum Look {
    /// Same rule as the menu bar icon: green all OK, orange something to look at, red a threat.
    static func color(_ s: WidgetSnapshot?) -> Color {
        switch level(s) {
        case "ok": return .green
        case "warning": return .orange
        case "threat": return .red
        default: return .gray
        }
    }

    static func level(_ s: WidgetSnapshot?) -> String {
        guard let s else { return "neutral" }
        if let l = s.level { return l }
        // Snapshot written by an older app.
        switch s.protection {
        case "active": return s.openAlerts > 0 ? "warning" : "ok"
        case "paused", "degraded": return "warning"
        case "unreachable": return "threat"
        default: return "neutral"
        }
    }

    static func symbol(_ s: WidgetSnapshot?) -> String {
        guard let s else { return "shield" }
        if (s.openThreats ?? 0) > 0 { return "exclamationmark.triangle.fill" }
        switch s.protection {
        case "active": return s.openAlerts > 0 ? "bell.badge.fill" : "checkmark.shield.fill"
        case "paused": return "pause.circle.fill"
        case "unreachable": return "xmark.shield.fill"
        default: return "exclamationmark.shield.fill"
        }
    }

    static func severityColor(_ severity: String) -> Color {
        switch severity {
        case "critical": return .red
        case "high": return .orange
        case "medium": return .yellow
        default: return .secondary
        }
    }

    static func date(_ unix: Int64?) -> Date? {
        unix.map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    static func ago(_ unix: Int64?) -> String {
        guard let d = date(unix) else { return String(localized: "jamais") }
        return d.formatted(.relative(presentation: .named))
    }

    static func header(_ s: WidgetSnapshot?, title: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: symbol(s))
                .font(.title3)
                .foregroundStyle(color(s))
            Text(title)
                .font(.headline)
                .lineLimit(1)
            Spacer(minLength: 0)
        }
    }

    static let missing = String(localized: "Ouvrez Parabellum une fois pour afficher l'état.")
}

extension View {
    func widgetChrome(_ url: String) -> some View {
        self
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .containerBackground(for: .widget) { Color.clear }
            .widgetURL(URL(string: url))
    }
}

// MARK: - Protection + alerts

struct StatusWidgetView: View {
    let entry: StatusEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Look.header(entry.snapshot, title: "Parabellum")
            if let s = entry.snapshot {
                Text(s.protectionLabel)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Look.color(s))
                    .lineLimit(1)
                counters(s)
                if family != .systemSmall {
                    ForEach(Array((s.notes ?? []).prefix(family == .systemLarge ? 3 : 1)), id: \.self) { n in
                        Label(n, systemImage: "exclamationmark.circle")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                            .lineLimit(1)
                    }
                }
                if family == .systemLarge {
                    threats(s)
                }
                if family != .systemSmall {
                    extras(s)
                }
            } else {
                Text(Look.missing)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .widgetChrome((entry.snapshot?.openAlerts ?? 0) > 0 ? "parabellum://open/alerts" : "parabellum://open")
    }

    @ViewBuilder
    private func counters(_ s: WidgetSnapshot) -> some View {
        let threats = s.openThreats ?? 0
        if threats > 0 {
            Label(threats > 1 ? "\(threats) menaces" : "1 menace", systemImage: "exclamationmark.triangle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.red)
        }
        if s.openAlerts > threats {
            let others = s.openAlerts - threats
            Label(others > 1 ? "\(others) alertes" : "1 alerte", systemImage: "bell.badge.fill")
                .font(.caption)
                .foregroundStyle(.orange)
        }
        if s.openAlerts == 0 {
            Label("Aucune alerte", systemImage: "bell")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        if let q = s.quarantined, q > 0, family != .systemSmall {
            Label(q > 1 ? "\(q) fichiers en quarantaine" : "1 fichier en quarantaine", systemImage: "archivebox")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func threats(_ s: WidgetSnapshot) -> some View {
        let list = s.threats ?? []
        if !list.isEmpty {
            Divider()
            Text("Alertes ouvertes")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(list) { a in
                Link(destination: URL(string: "parabellum://open/alerts")!) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Circle()
                            .fill(Look.severityColor(a.severity))
                            .frame(width: 7, height: 7)
                        Text(a.title)
                            .font(.caption)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Text(Look.ago(a.ts))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func extras(_ s: WidgetSnapshot) -> some View {
        HStack(spacing: 10) {
            if let vpn = s.vpnLabel {
                Label("VPN \(vpn)", systemImage: s.vpnConnected ? "lock.fill" : "lock.open")
            }
            if s.travelActive {
                Label("Mode Voyage", systemImage: "airplane")
                    .foregroundStyle(.cyan)
            }
            if let until = Look.date(s.dnsPausedUntil), until > Date() {
                Label("DNS en pause", systemImage: "pause.circle")
                    .foregroundStyle(.orange)
            }
        }
        .font(.caption2)
        .lineLimit(1)
    }
}

struct ParabellumStatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "ParabellumStatus", provider: StatusProvider()) { entry in
            StatusWidgetView(entry: entry)
        }
        .configurationDisplayName("Parabellum")
        .description("Protection, menaces et alertes ouvertes, quarantaine, VPN et mode Voyage.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

// MARK: - Scans + updates

struct ScansWidgetView: View {
    let entry: StatusEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Look.header(entry.snapshot, title: String(localized: "Analyses"))
            if let s = entry.snapshot {
                row(String(localized: "Dernière analyse"), Look.ago(s.lastScan), stale: false)
                row(String(localized: "Analyse complète"), Look.ago(s.lastFullScan), stale: isOld(s.lastFullScan, days: 8))
                if family != .systemSmall {
                    Divider()
                    let sources = s.sources ?? []
                    ForEach(Array(sources.prefix(family == .systemLarge ? 6 : 3))) { src in
                        row(src.label, Look.ago(src.lastSuccess), stale: src.stale)
                    }
                    if let v = s.dailyVerdict {
                        Divider()
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Image(systemName: verdictSymbol(v))
                                .foregroundStyle(verdictColor(v))
                            Text(s.dailyHeadline ?? String(localized: "Rapport du jour"))
                                .font(.caption)
                                .lineLimit(family == .systemLarge ? 3 : 1)
                        }
                    }
                    if family == .systemLarge, let iso = s.isolation, !iso.isEmpty {
                        Label(isolationText(iso), systemImage: iso == "off" ? "lock.open" : "lock.shield")
                            .font(.caption2)
                            .foregroundStyle(iso == "sandbox" ? Color.secondary : Color.orange)
                    }
                } else if (s.sources ?? []).contains(where: \.stale) {
                    Label("Mise à jour en retard", systemImage: "clock.badge.exclamationmark")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            } else {
                Text(Look.missing)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .widgetChrome("parabellum://open/scan")
    }

    private func isOld(_ unix: Int64?, days: Int) -> Bool {
        guard let d = Look.date(unix) else { return true }
        return Date().timeIntervalSince(d) > TimeInterval(days * 86_400)
    }

    private func row(_ label: String, _ value: String, stale: Bool) -> some View {
        HStack(spacing: 4) {
            Text(label)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer(minLength: 4)
            if stale {
                Image(systemName: "exclamationmark.circle.fill")
                    .foregroundStyle(.orange)
            }
            Text(value)
                .foregroundStyle(stale ? Color.orange : Color.primary)
                .lineLimit(1)
        }
        .font(.caption)
    }

    private func verdictSymbol(_ v: String) -> String {
        switch v {
        case "ok": return "checkmark.seal.fill"
        case "critical": return "exclamationmark.octagon.fill"
        default: return "exclamationmark.circle.fill"
        }
    }

    private func verdictColor(_ v: String) -> Color {
        switch v {
        case "ok": return .green
        case "critical": return .red
        default: return .orange
        }
    }

    private func isolationText(_ mode: String) -> String {
        switch mode {
        case "sandbox": return String(localized: "Analyse isolée (bac à sable)")
        case "user": return String(localized: "Analyse non privilégiée")
        default: return String(localized: "Analyse dans le daemon root")
        }
    }
}

struct ParabellumScansWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "ParabellumScans", provider: StatusProvider()) { entry in
            ScansWidgetView(entry: entry)
        }
        .configurationDisplayName("Analyses et mises à jour")
        .description("Dernières analyses, fraîcheur de chaque base et rapport du jour.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

// MARK: - Quick actions

struct QuickAction: Identifiable {
    let id: String
    let title: String
    let symbol: String
    let url: String
    let tint: Color
}

struct ActionsWidgetView: View {
    let entry: StatusEntry
    @Environment(\.widgetFamily) private var family

    private var actions: [QuickAction] {
        let s = entry.snapshot
        var a = [
            QuickAction(id: "downloads", title: String(localized: "Analyser les Téléchargements"), symbol: "arrow.down.circle.fill",
                        url: "parabellum://scan/downloads", tint: .blue),
            QuickAction(id: "update", title: String(localized: "Mettre à jour"), symbol: "arrow.triangle.2.circlepath",
                        url: "parabellum://update", tint: .teal),
        ]
        if s?.dnsEnabled ?? true {
            if let until = Look.date(s?.dnsPausedUntil), until > Date() {
                a.append(QuickAction(id: "dns", title: String(localized: "Reprendre le DNS"), symbol: "play.circle.fill",
                                     url: "parabellum://dns/resume", tint: .green))
            } else {
                a.append(QuickAction(id: "dns", title: String(localized: "Pause DNS 10 min"), symbol: "pause.circle.fill",
                                     url: "parabellum://dns/pause?minutes=10", tint: .orange))
            }
        }
        if s?.vpnLabel != nil {
            a.append(QuickAction(id: "vpn", title: s?.vpnConnected == true ? String(localized: "VPN connecté") : String(localized: "Connecter le VPN"),
                                 symbol: s?.vpnConnected == true ? "lock.fill" : "lock.open.fill",
                                 url: "parabellum://vpn/connect", tint: .indigo))
        }
        a.append(QuickAction(id: "alerts", title: String(localized: "Alertes"), symbol: "bell.badge.fill",
                             url: "parabellum://open/alerts", tint: (s?.openAlerts ?? 0) > 0 ? .red : .gray))
        a.append(QuickAction(id: "travel", title: String(localized: "Mode Voyage"), symbol: "airplane",
                             url: "parabellum://travel/on", tint: .cyan))
        return a
    }

    var body: some View {
        switch family {
        case .systemSmall:
            // A small widget has one tap target: the most useful action.
            VStack(alignment: .leading, spacing: 8) {
                Look.header(entry.snapshot, title: "Parabellum")
                Spacer(minLength: 0)
                Image(systemName: "arrow.down.circle.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.blue)
                Text("Analyser les Téléchargements")
                    .font(.caption.weight(.semibold))
                    .lineLimit(2)
            }
            .widgetChrome("parabellum://scan/downloads")
        default:
            let list = Array(actions.prefix(family == .systemLarge ? 6 : 4))
            VStack(alignment: .leading, spacing: 8) {
                Look.header(entry.snapshot, title: String(localized: "Actions rapides"))
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                    ForEach(list) { a in
                        Link(destination: URL(string: a.url)!) {
                            HStack(spacing: 6) {
                                Image(systemName: a.symbol)
                                    .foregroundStyle(a.tint)
                                Text(a.title)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(2)
                                    .minimumScaleFactor(0.8)
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, family == .systemLarge ? 12 : 7)
                            .frame(maxWidth: .infinity)
                            .background(a.tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }
                    }
                }
                Spacer(minLength: 0)
            }
            .widgetChrome("parabellum://open")
        }
    }
}

struct ParabellumActionsWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "ParabellumActions", provider: StatusProvider()) { entry in
            ActionsWidgetView(entry: entry)
        }
        .configurationDisplayName("Actions rapides")
        .description("Analyser les Téléchargements, mettre à jour, mettre le DNS en pause, VPN, alertes. Ce qui réduit la protection demande une confirmation dans l'app.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

@main
struct ParabellumWidgets: WidgetBundle {
    var body: some Widget {
        ParabellumStatusWidget()
        ParabellumScansWidget()
        ParabellumActionsWidget()
    }
}
