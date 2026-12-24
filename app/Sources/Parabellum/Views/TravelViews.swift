import AppKit
import ParabellumKit
import SwiftUI

// Travel mode ("Mode Voyage") and shortcuts: menu bar card, dashboard tile, VPN section card, settings.

/// Prominent glass card of the menu bar window: one switch for travel mode.
struct TravelMenuCard: View {
    @ObservedObject var store: TravelStore

    var body: some View {
        let active = store.isActive
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: active ? "airplane.circle.fill" : "airplane.circle")
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundStyle(active ? Brand.cyan : Color.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Mode Voyage")
                        .font(.headline)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 4)
                if store.isBusy {
                    ProgressView().controlSize(.small)
                }
                Toggle("Mode Voyage", isOn: Binding(
                    get: { store.isActive },
                    set: { _ in Task { await store.toggle() } }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .disabled(store.isBusy)
            }
            if !active && store.onUntrustedNetwork {
                Label("Réseau non approuvé : activez-le sur un Wi-Fi public", systemImage: "wifi.exclamationmark")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .padding(12)
        .glassSurface(tint: cardTint)
        .task { await store.load() }
    }

    private var cardTint: Color? {
        if store.isActive {
            return Brand.cyan
        }
        return store.onUntrustedNetwork ? Color.orange : nil
    }

    private var subtitle: String {
        guard let status = store.status, status.active else {
            return String(localized: "VPN, coupe-circuit, DNS et coupe-feu furtif en un clic")
        }
        if status.highRisk {
            return String(localized: "Actif · Haut risque")
        }
        if let network = status.network {
            return status.automatic
                ? String(localized: "Actif (automatique) · \(network)")
                : String(localized: "Actif · \(network)")
        }
        return status.automatic ? String(localized: "Actif (automatique)") : String(localized: "Actif")
    }
}

/// Dashboard tile (tap = toggle).
struct TravelDashboardTile: View {
    @ObservedObject var store: TravelStore

    var body: some View {
        Button {
            Task { await store.toggle() }
        } label: {
            StatTile(
                value: store.isActive ? String(localized: "Actif") : String(localized: "Inactif"),
                caption: caption,
                symbol: "airplane",
                tint: store.isActive ? Brand.cyan : (store.onUntrustedNetwork ? .orange : Brand.accent)
            )
        }
        .buttonStyle(.plain)
        .disabled(store.isBusy)
        .help("Wi-Fi public : VPN permanent avec coupe-circuit, blocage DNS, coupe-feu furtif, AirDrop coupé")
        .task { await store.load() }
    }

    private var caption: String {
        if store.isHighRisk {
            return String(localized: "Mode Haut risque · toucher pour rétablir")
        }
        return store.isActive
            ? String(localized: "Mode Voyage · toucher pour rétablir")
            : String(localized: "Mode Voyage · toucher pour activer")
    }
}

/// Card of the VPN section: what travel mode does / did, and the switch.
struct TravelCard: View {
    @Environment(AppModel.self) private var model
    @ObservedObject var store: TravelStore

    /// Time alone for today's activation, date and time for an older one.
    private func sinceText(_ date: Date) -> String {
        Calendar.current.isDateInToday(date) ? PBFormat.time(date) : PBFormat.dateTime(date)
    }

    var body: some View {
        Card(title: String(localized: "Mode Voyage"), symbol: "airplane", content: {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    if store.knownStatus == nil {
                        Pill(text: String(localized: "État inconnu"), color: .secondary, symbol: "questionmark.circle")
                    } else if let status = store.knownStatus, status.active {
                        Pill(text: activeText(status), color: Brand.cyan, symbol: "checkmark.circle.fill")
                        if let since = status.sinceDate {
                            Text("depuis \(sinceText(since))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Pill(text: String(localized: "Inactif"), color: .secondary)
                        if store.onUntrustedNetwork {
                            Pill(text: String(localized: "Réseau non approuvé"), color: .orange, symbol: "wifi.exclamationmark")
                        }
                    }
                    Spacer()
                    Button(store.isActive ? "Désactiver et rétablir" : "Activer") {
                        Task { await store.toggle() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isBusy)
                }
                if let status = store.knownStatus, status.active, !status.changes.isEmpty {
                    ForEach(status.changes) { change in
                        Label(change.label, systemImage: "checkmark")
                            .font(.callout)
                    }
                } else {
                    Text(explanation)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ForEach(store.knownStatus?.warnings ?? [], id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                if let message = store.knownStatus?.message {
                    Text(message).font(.caption).foregroundStyle(.secondary)
                }
                if let message = store.localMessage {
                    Text(message).font(.caption).foregroundStyle(.secondary)
                }
            }
        }, tint: Brand.cyan)
        .task { await store.load() }
    }

    private func activeText(_ status: TravelStatus) -> String {
        if status.highRisk {
            return String(localized: "Actif · Haut risque")
        }
        return status.automatic ? String(localized: "Actif (automatique)") : String(localized: "Actif")
    }

    private var explanation: String {
        let travel = model.config?.travel ?? TravelConfig()
        var items = [String(localized: "VPN permanent avec coupe-circuit"), String(localized: "blocage DNS"), String(localized: "coupe-feu activé et furtif")]
        if travel.blockAllIncoming { items.append(String(localized: "connexions entrantes bloquées")) }
        if travel.airdropOff { items.append(String(localized: "AirDrop coupé")) }
        if travel.bluetoothOff { items.append(String(localized: "Bluetooth coupé")) }
        return String(localized: "Pour les Wi-Fi publics (gare, hôtel, café) : \(items.joined(separator: ", ")). La désactivation rétablit exactement vos réglages d'avant (ceux que vous avez changés entre-temps sont conservés).")
    }
}

/// Card of the VPN section: high-risk mode (stricter level of travel mode), and what only the user can do.
/// The applied changes and the warnings are listed by `TravelCard`, just above.
struct HighRiskCard: View {
    @Environment(AppModel.self) private var model
    @ObservedObject var store: TravelStore
    @State private var confirmEnable = false
    @State private var lockdownReportedOn = false

    // The exact anchors of Lockdown Mode and Accessories are not documented: open the pane, the text gives the path.
    private static let privacySettingsURL = "x-apple.systempreferences:com.apple.preference.security"
    private static let sharingSettingsURL = "x-apple.systempreferences:com.apple.Sharing-Settings.extension"
    private static let lockdownHelpURL = "https://support.apple.com/fr-fr/105120"

    var body: some View {
        Card(title: String(localized: "Mode Haut risque"), symbol: "exclamationmark.shield", content: {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    statePill
                    Spacer()
                    buttons
                }
                if store.isHighRisk, store.localFailed, let message = store.localMessage {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Text("Pour les personnes visées personnellement : journalistes, militants, élus. Plus strict que le mode Voyage, il refuse les connexions entrantes, coupe AirDrop et bloque les nouveaux claviers et volumes externes jusqu'à votre accord. Les exceptions s'affichent en avertissement. Il ne protège pas d'un logiciel espion déjà installé.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Divider()
                HStack {
                    Text("À faire vous-même")
                        .font(.headline)
                    Spacer()
                    Button {
                        lockdownReportedOn = LockdownMode.isReportedOn()
                        Task { await model.loadPosture(refresh: true) }
                    } label: {
                        Label(model.isBusy("posture") ? "Vérification…" : "Vérifier à nouveau", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.isBusy("posture"))
                    .controlSize(.small)
                }
                ForEach(HighRiskSteps.steps(posture: model.posture, lockdownReportedOn: lockdownReportedOn)) { step in
                    stepRow(step)
                }
            }
        }, tint: Brand.cyan)
        .task {
            lockdownReportedOn = LockdownMode.isReportedOn()
            await store.load()
            await model.loadPosture()
        }
    }

    @ViewBuilder private var statePill: some View {
        if let status = store.knownStatus {
            if !status.active || !status.highRisk {
                Pill(text: String(localized: "Inactif"), color: .secondary)
            } else if status.warnings.isEmpty && !store.localFailed {
                Pill(text: String(localized: "Actif"), color: Brand.cyan, symbol: "checkmark.circle.fill")
            } else {
                Pill(text: String(localized: "Actif, voir les avertissements"), color: .orange, symbol: "exclamationmark.triangle.fill")
            }
        } else {
            Pill(text: String(localized: "État inconnu"), color: .secondary, symbol: "questionmark.circle")
        }
    }

    @ViewBuilder private var buttons: some View {
        if store.isHighRisk {
            Button("Réappliquer") {
                Task { await store.enableHighRisk() }
            }
            .disabled(store.isBusy)
            Button("Désactiver et rétablir") {
                Task { await store.disable() }
            }
            .disabled(store.isBusy)
        } else {
            Button("Activer") { confirmEnable = true }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
                .confirmationDialog(
                    "Activer le mode Haut risque ?",
                    isPresented: $confirmEnable,
                    titleVisibility: .visible
                ) {
                    Button("Activer") {
                        Task { await store.enableHighRisk() }
                    }
                    Button("Annuler", role: .cancel) {}
                } message: {
                    Text("Les connexions entrantes seront refusées : le partage de fichiers, le partage d'écran et AirPlay vers ce Mac s'arrêteront. AirDrop sera coupé. Les nouveaux claviers et disques USB seront bloqués jusqu'à votre accord dans « Périphériques ».")
                }
        }
    }

    private func stepRow(_ step: HighRiskStep) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title(step.kind))
                    .font(.callout.weight(.semibold))
                Pill(text: stateText(step), color: stateColor(step.state), symbol: stateSymbol(step.state))
                Spacer()
                if step.kind == .lockdownMode {
                    Button("En savoir plus (Apple)") {
                        model.open(urlString: Self.lockdownHelpURL)
                    }
                    .buttonStyle(.link)
                }
                Button("Ouvrir les réglages") {
                    model.open(urlString: settingsURL(step.kind))
                }
                .controlSize(.small)
            }
            Text(detail(step.kind))
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(path(step.kind))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func title(_ kind: HighRiskStep.Kind) -> String {
        switch kind {
        case .lockdownMode: return String(localized: "Mode Isolement d'Apple")
        case .accessories: return String(localized: "Accessoires : « Toujours demander »")
        case .fileVault: return String(localized: "FileVault")
        case .remoteLogin: return String(localized: "Session à distance (SSH)")
        case .screenSharing: return String(localized: "Partage d'écran")
        }
    }

    private func detail(_ kind: HighRiskStep.Kind) -> String {
        switch kind {
        case .lockdownMode:
            return String(localized: "Aucune app ne peut l'activer à votre place. Il redémarre le Mac et bloque la plupart des pièces jointes de Messages, certaines technologies du web et les appels FaceTime d'inconnus. Activez-le aussi sur votre iPhone et votre iPad.")
        case .accessories:
            return String(localized: "Sur un Mac portable avec puce Apple, macOS vous demande alors votre accord pour chaque accessoire. Parabellum ne peut pas lire ce réglage.")
        case .fileVault:
            return String(localized: "Chiffre le disque : en cas de vol, son contenu reste illisible sans votre mot de passe.")
        case .remoteLogin:
            return String(localized: "Permet de se connecter à ce Mac par SSH. À désactiver si vous ne vous en servez pas.")
        case .screenSharing:
            return String(localized: "Permet de voir et de contrôler ce Mac à distance. À désactiver si vous ne vous en servez pas.")
        }
    }

    private func path(_ kind: HighRiskStep.Kind) -> String {
        switch kind {
        case .lockdownMode: return String(localized: "Réglages Système > Confidentialité et sécurité > Mode Isolement")
        case .accessories: return String(localized: "Réglages Système > Confidentialité et sécurité > Accessoires")
        case .fileVault: return String(localized: "Réglages Système > Confidentialité et sécurité > FileVault")
        case .remoteLogin, .screenSharing: return String(localized: "Réglages Système > Général > Partage")
        }
    }

    private func settingsURL(_ kind: HighRiskStep.Kind) -> String {
        switch kind {
        case .lockdownMode, .accessories, .fileVault: return Self.privacySettingsURL
        case .remoteLogin, .screenSharing: return Self.sharingSettingsURL
        }
    }

    private func stateText(_ step: HighRiskStep) -> String {
        switch step.kind {
        case .lockdownMode:
            return step.state == .detected
                ? String(localized: "Activé selon les réglages de macOS")
                : String(localized: "Non détecté")
        case .accessories:
            return String(localized: "À vérifier")
        case .fileVault:
            switch step.state {
            case .ok: return String(localized: "Activé")
            case .todo: return String(localized: "À activer")
            case .unknown, .detected: return String(localized: "État inconnu")
            }
        case .remoteLogin, .screenSharing:
            switch step.state {
            case .ok: return step.kind == .remoteLogin ? String(localized: "Désactivée") : String(localized: "Désactivé")
            case .todo: return String(localized: "À désactiver")
            case .unknown, .detected: return String(localized: "État inconnu")
            }
        }
    }

    /// Green only for what the daemon checked.
    private func stateColor(_ state: HighRiskStepState) -> Color {
        switch state {
        case .ok: return .green
        case .todo: return .orange
        case .unknown, .detected: return .secondary
        }
    }

    private func stateSymbol(_ state: HighRiskStepState) -> String {
        switch state {
        case .ok: return "checkmark.circle.fill"
        case .todo: return "exclamationmark.triangle.fill"
        case .unknown: return "questionmark.circle"
        case .detected: return "info.circle"
        }
    }
}

/// Settings: travel mode options (part of the config draft).
struct TravelSettingsSection: View {
    @Binding var travel: TravelConfig

    var body: some View {
        Section {
            Toggle("Proposer le mode Voyage sur un réseau non approuvé", isOn: $travel.suggestOnUntrusted)
            Toggle("L'activer automatiquement sur un réseau non approuvé", isOn: $travel.autoEnable)
            Toggle("Bloquer toutes les connexions entrantes (plus strict)", isOn: $travel.blockAllIncoming)
            Toggle("Couper AirDrop", isOn: $travel.airdropOff)
            Toggle("Couper le Bluetooth (déconnecte AirPods, claviers, souris)", isOn: $travel.bluetoothOff)
        } header: {
            Text("Mode Voyage")
        } footer: {
            Text("Activé automatiquement, le blocage DNS attend qu'Internet réponde (portail de connexion du Wi-Fi) et le coupe-circuit la connexion du VPN. De retour sur un réseau approuvé (VPN > Réseaux), une alerte vous propose de le désactiver : un réseau piégé peut imiter le vôtre.")
        }
    }
}

/// Settings: ready-to-copy links and commands for the Shortcuts app, Raycast, Alfred, scripts.
struct ShortcutsSettingsSection: View {
    @Environment(AppModel.self) private var model

    private static let commands: [(title: String, command: String)] = [
        (String(localized: "État de la protection"), "/usr/local/bin/parabellum status"),
        (String(localized: "Analyser un dossier"), "/usr/local/bin/parabellum scan ~/Downloads"),
        (String(localized: "Mode Voyage"), "/usr/local/bin/parabellum travel on"),
        (String(localized: "Connecter le VPN"), "/usr/local/bin/parabellum vpn connect"),
        (String(localized: "État en JSON (pour un script)"), "/usr/local/bin/parabellum --json status"),
    ]

    var body: some View {
        Section {
            Text("Dans l'app Raccourcis : action « Ouvrir l'URL » avec un lien ci-dessous, ou « Exécuter un script shell » avec une commande. Les actions qui réduisent la protection demandent toujours votre mot de passe.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(ParabellumURL.examples, id: \.url) { example in
                copyRow(title: example.title, value: example.url)
            }
            ForEach(Self.commands, id: \.command) { item in
                copyRow(title: item.title, value: item.command)
            }
            HStack {
                Spacer()
                Button("Ouvrir Raccourcis") {
                    openShortcuts()
                }
            }
        } header: {
            Text("Raccourcis")
        }
    }

    private func copyRow(title: String, value: String) -> some View {
        LabeledContent(title) {
            HStack(spacing: 6) {
                Text(value)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Button {
                    model.copyToPasteboard(value)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .help("Copier")
            }
        }
    }

    private func openShortcuts() {
        if let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.shortcuts") {
            NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration(), completionHandler: nil)
        } else {
            model.open(urlString: "shortcuts://")
        }
    }
}
