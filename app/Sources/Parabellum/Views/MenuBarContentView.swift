import AppKit
import ParabellumKit
import SwiftUI

/// Content of the menu bar window (`.menuBarExtraStyle(.window)`).
struct MenuBarContentView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss
    @State private var panel = PanelReference()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            if let banner = model.banner {
                // Results of the actions below (pause, DNS, VPN, update, scan) are visible here too.
                MenuBanner(banner: banner) {
                    model.banner = nil
                }
            }
            Divider()
            switch model.connection {
            case .unreachable(let message):
                UnreachableView(message: message, compact: true)
            case .connecting:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Connexion au service…").foregroundStyle(.secondary)
                }
            case .connected:
                details
                // Travel mode
                TravelMenuCard(store: model.travel)
                Divider()
                actions
            }
            PanicMenuRow(store: model.panic)
            Divider()
            footer
        }
        .padding(14)
        .frame(width: 340)
        .tint(Brand.accent)
        .background(WindowAccessor { panel.window = $0 })
        .onAppear {
            model.registerOpenWindow(openWindow)
            model.menuBarVisible = true
        }
        .onDisappear {
            model.menuBarVisible = false
        }
    }

    /// Opens the main window and closes this panel, which would otherwise stay on top of it.
    private func openMainWindow(section: SidebarSection? = nil) {
        model.showMainWindow(section: section)
        // SwiftUI's own way first: it keeps the menu bar icon's state in step.
        dismiss()
        Task { [panel] in
            try? await Task.sleep(nanoseconds: 200_000_000)
            if let window = panel.window, window.isVisible {
                window.close()
            }
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            StatusRing(progress: headerProgress, color: headerColor, symbol: model.menuBarSymbol, size: 46)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    BrandMark(size: 13)
                    Text("Parabellum")
                        .font(.headline)
                }
                Text(headerSubtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(12)
        .glassSurface(cornerRadius: Brand.Radius.card, tint: headerColor)
    }

    private var headerProgress: Double {
        guard case .connected = model.connection, let status = model.status else { return 0.1 }
        switch status.protection {
        case .active: return status.issues.isEmpty ? 1 : 0.85
        case .degraded: return 0.6
        case .paused: return 0.35
        case .unknown: return 0.1
        }
    }

    private var headerColor: Color {
        switch model.menuBarLevel {
        case .neutral: return .gray
        case .ok: return .green
        case .warning: return .orange
        case .threat: return .red
        }
    }

    private var headerSubtitle: String {
        switch model.connection {
        case .connecting:
            return String(localized: "Connexion…")
        case .unreachable:
            return String(localized: "Service injoignable")
        case .connected:
            guard let status = model.status else { return String(localized: "Chargement…") }
            if status.protection == .paused, let until = status.pausedUntilDate {
                return String(localized: "En pause jusqu'à \(PBFormat.time(until))")
            }
            return status.protection.label
        }
    }

    @ViewBuilder
    private var details: some View {
        if let status = model.status {
            VStack(alignment: .leading, spacing: 6) {
                if status.openThreats > 0 {
                    Label(
                        status.openThreats > 1
                            ? String(localized: "\(status.openThreats) menaces à traiter")
                            : String(localized: "1 menace à traiter"),
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .foregroundStyle(.red)
                    .font(.callout.weight(.semibold))
                }
                ForEach(status.issues, id: \.self) { issue in
                    Label(issue, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ForEach(status.warnings, id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.orange)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button {
                    openMainWindow(section: .alerts)
                } label: {
                    HStack {
                        Label(alertsText(status.openAlerts), systemImage: status.openAlerts > 0 ? "bell.badge.fill" : "bell")
                        Spacer()
                        Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(status.openAlerts > 0 ? Color.orange : Color.primary)

                HStack {
                    Label(dbText(status.db), systemImage: "cylinder.split.1x2")
                    Spacer()
                }
                .font(.callout)
                .foregroundStyle(.secondary)

                if let update = model.lastUpdate, !update.ok {
                    Label("Dernière mise à jour en échec", systemImage: "xmark.circle")
                        .font(.callout)
                        .foregroundStyle(.red)
                }
            }
        } else {
            ProgressView().controlSize(.small)
        }
    }

    private var actions: some View {
        VStack(alignment: .leading, spacing: 4) {
            MenuActionButton(title: String(localized: "Analyser les Téléchargements"), symbol: "arrow.down.circle") {
                Task { await model.scanDownloads() }
            }
            .disabled(model.isBusy("scan"))
            MenuActionButton(title: String(localized: "Analyser un dossier…"), symbol: "folder.badge.gearshape") {
                model.pickAndScan()
            }
            MenuActionButton(
                title: model.updateInProgress ? String(localized: "Mise à jour en cours…") : String(localized: "Mettre à jour maintenant"),
                symbol: "arrow.triangle.2.circlepath"
            ) {
                Task { await model.updateNow(.all) }
            }
            .disabled(model.updateInProgress || model.isBusy("update"))

            MenuToggleRow(
                title: String(localized: "DNS anti-pub et anti-malware"),
                symbol: "network.badge.shield.half.filled",
                isOn: dnsBinding
            )
            .disabled(model.isBusy("dns"))
            if model.status?.dnsEnabled == true {
                if let until = model.adblock?.dns.pausedUntilDate, until > Date() {
                    MenuActionButton(
                        title: String(localized: "Reprendre le blocage DNS (en pause jusqu'à \(PBFormat.time(until)))"),
                        symbol: "play.circle"
                    ) {
                        Task { await model.pauseDns(minutes: 0) }
                    }
                    .disabled(model.isBusy("dns"))
                } else {
                    MenuActionButton(title: String(localized: "Pause du blocage DNS (10 min)"), symbol: "pause.circle") {
                        Task { await model.pauseDns(minutes: 10) }
                    }
                    .disabled(model.isBusy("dns"))
                }
            }

            if let vpn = model.vpnStatus, vpn.profile != nil || vpn.externalService != nil {
                MenuToggleRow(title: String(localized: "VPN · \(vpn.state.label.lowercased())"), symbol: vpn.state.symbol, isOn: vpnBinding(vpn))
                    .foregroundStyle(vpn.isBlocking ? Color.orange : Color.primary)
                    .disabled(model.isBusy("vpn-connect") || model.isBusy("vpn-disconnect"))
            }

            if model.status?.protection == .paused {
                MenuActionButton(title: String(localized: "Reprendre la protection"), symbol: "play.circle") {
                    Task { await model.setProtection(pausedMinutes: 0) }
                }
            } else {
                HStack(spacing: 8) {
                    Image(systemName: "pause.circle").frame(width: 18)
                    Text("Pause")
                    Spacer()
                    Group {
                        Button("15 min") {
                            Task { await model.setProtection(pausedMinutes: 15) }
                        }
                        Button("1 h") {
                            Task { await model.setProtection(pausedMinutes: 60) }
                        }
                    }
                    .controlSize(.small)
                }
                .disabled(model.isBusy("protection"))
                .menuRowPadding()
            }

            // Coffre
            VaultMenuRow(store: model.vault)
        }
    }

    private var footer: some View {
        HStack {
            Button("Ouvrir Parabellum") {
                openMainWindow()
            }
            .keyboardShortcut("o")
            Spacer()
            Button("Quitter") {
                NSApp.terminate(nil)
            }
            .help("Ferme l'app de la barre de menus ; la protection (parabellumd) continue de tourner.")
        }
    }

    /// On = connected or connecting; switching off asks for administrator approval.
    private func vpnBinding(_ vpn: VpnStatus) -> Binding<Bool> {
        Binding(
            get: { vpn.state == .connected || vpn.state == .connecting },
            set: { newValue in
                Task {
                    if newValue {
                        await model.vpnConnect()
                    } else {
                        await model.vpnDisconnect()
                    }
                }
            }
        )
    }

    private var dnsBinding: Binding<Bool> {
        Binding(
            get: { model.status?.dnsEnabled ?? false },
            set: { newValue in
                Task { await model.setDns(enabled: newValue) }
            }
        )
    }

    private func alertsText(_ count: Int) -> String {
        switch count {
        case 0: return String(localized: "Aucune alerte ouverte")
        case 1: return String(localized: "1 alerte ouverte")
        default: return String(localized: "\(count) alertes ouvertes")
        }
    }

    private func dbText(_ db: DbStatus) -> String {
        guard let version = db.version else { return String(localized: "Base de menaces absente") }
        if let built = db.builtDate {
            return String(localized: "Base \(version) · \(PBFormat.relative(built))")
        }
        return String(localized: "Base \(version)")
    }
}

/// The panel's window, held weakly: SwiftUI owns it.
@MainActor
private final class PanelReference {
    weak var window: NSWindow?
}

extension View {
    /// Same insets for every row of the menu bar panel: icons and right edges line up.
    func menuRowPadding() -> some View {
        padding(.vertical, 4).padding(.horizontal, 6)
    }
}

/// Row with a switch at the right edge, aligned with `MenuActionButton`.
private struct MenuToggleRow: View {
    let title: String
    let symbol: String
    @Binding var isOn: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).frame(width: 18)
            Text(title)
            Spacer()
            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
        }
        .menuRowPadding()
    }
}

/// Full-width, menu-like button row.
struct MenuActionButton: View {
    let title: String
    let symbol: String
    let action: () -> Void
    @State private var hovering = false
    @Environment(\.isEnabled) private var isEnabled

    /// Menu-item highlight: only an enabled row reacts to the pointer.
    private var highlighted: Bool {
        hovering && isEnabled
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: symbol).frame(width: 18)
                Text(title)
                Spacer()
            }
            .menuRowPadding()
            .contentShape(Rectangle())
            .foregroundStyle(highlighted ? Color.white : Color.primary)
            .background(
                highlighted ? Color(nsColor: .selectedContentBackgroundColor) : Color.clear,
                in: RoundedRectangle(cornerRadius: Brand.Radius.row, style: .continuous)
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}

/// Compact banner of the menu bar window (errors and confirmations of its actions).
private struct MenuBanner: View {
    let banner: Banner
    let onClose: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(banner.isError ? Color.orange : Color.green)
            Text(banner.message)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(action: onClose) {
                Image(systemName: "xmark")
            }
            .buttonStyle(.borderless)
            .help("Fermer")
        }
        .padding(10)
        .glassSurface(cornerRadius: Brand.Radius.card, tint: banner.isError ? .orange : .green)
    }
}
