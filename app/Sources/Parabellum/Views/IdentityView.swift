import AppKit
import ParabellumKit
import SwiftUI

/// "Traces du Mac": what each observer sees of this Mac, what can change, and what cannot be hidden
/// (docs/IDENTITY.md). Never says "anonymous", nor "hidden" for something that is only reduced.
struct IdentityView: View {
    @Environment(AppModel.self) private var model
    @ObservedObject var store: IdentityStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Ce que les autres peuvent voir de ce Mac, ce que vous pouvez changer, et ce qui reste visible.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if store.loadFailed {
                    IdentityNote(
                        text: store.status == nil
                            ? String(localized: "Impossible de lire l'état du Mac.")
                            : String(localized: "La dernière lecture a échoué : l'état affiché peut être ancien."),
                        symbol: "exclamationmark.triangle.fill",
                        color: .orange
                    )
                }
                if let status = store.status {
                    IdentityNameCard(store: store, status: status)
                    IdentityNetworkCard(status: status)
                } else if !store.loadFailed {
                    ProgressView("Lecture de l'état du Mac…")
                        .frame(maxWidth: .infinity)
                        .padding(40)
                }
                IdentityWebCard()
                IdentityLimitsCard()
            }
            .padding(20)
        }
        .navigationTitle("Traces du Mac")
        .toolbar {
            ToolbarItem {
                RefreshButton(isLoading: store.isLoading) {
                    Task { await store.refresh() }
                }
            }
        }
        .task { await store.load() }
        // Back from System Settings: the Wi-Fi address may have changed.
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await store.load() }
        }
    }
}

// MARK: - Names

private struct IdentityNameCard: View {
    @ObservedObject var store: IdentityStore
    let status: IdentityStatus
    @State private var quietBonjour = false
    @State private var confirmMask = false
    @State private var confirmBonjour = false

    /// Bonjour can be stopped along with the names (not when it already is).
    private var offersBonjour: Bool { !status.active && status.bonjourQuiet != true }

    var body: some View {
        Card(title: String(localized: "Nom du Mac"), symbol: "desktopcomputer") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(status.computerName ?? String(localized: "Impossible à lire"))
                        .font(.title3.weight(.semibold))
                        .textSelection(.enabled)
                    if status.namesNeutral {
                        Pill(text: String(localized: "Neutre"), color: .green, symbol: "checkmark.circle.fill")
                    } else {
                        Pill(text: String(localized: "Visible"), color: .orange, symbol: "eye")
                    }
                    if status.active, let since = status.sinceDate {
                        Text("depuis \(PBFormat.dateTime(since))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if let name = status.localHostName {
                    IdentityText(String(localized: "Nom sur le réseau : \(name).local"))
                }
                if let name = status.hostName {
                    IdentityText(String(localized: "Nom d'hôte : \(name)"))
                }
                IdentityText(String(localized: "Ce nom est vu par la box et les appareils du même réseau, par les Mac voisins (Finder, AirDrop), en Bluetooth et dans la liste d'appareils de votre compte Apple."))
                bonjourState
                ForEach(status.warnings, id: \.self) { warning in
                    IdentityNote(text: warning, symbol: "exclamationmark.triangle.fill", color: .orange)
                }
                if let message = status.message {
                    IdentityText(message)
                }
                if offersBonjour {
                    Divider()
                    Toggle("Couper aussi les annonces Bonjour (redémarrage requis)", isOn: $quietBonjour)
                        .toggleStyle(.checkbox)
                        .disabled(store.isBusy)
                    IdentityText(String(localized: "Les autres appareils ne trouveront plus ce Mac pour la réception AirDrop et AirPlay, ni pour le partage de fichiers, d'écran et d'imprimante."))
                }
                actions
            }
        }
    }

    /// Never says "off" (or "back on") while a restart is pending. Unreadable first: a restart would not help.
    @ViewBuilder
    private var bonjourState: some View {
        if status.bonjourQuiet == nil {
            IdentityText(String(localized: "Annonces Bonjour : impossible à lire."))
        } else if status.restartNeeded {
            IdentityNote(
                text: String(localized: "Redémarrez le Mac pour que le réglage Bonjour prenne effet."),
                symbol: "arrow.clockwise.circle.fill",
                color: .orange
            )
        } else {
            if status.effectiveBonjourQuiet == true {
                IdentityText(String(localized: "Annonces Bonjour : coupées."))
            } else {
                IdentityText(String(localized: "Annonces Bonjour : actives. Elles donnent le nom du Mac et ses services au réseau local."))
            }
        }
    }

    private var actions: some View {
        HStack(spacing: 8) {
            if !status.active || !status.namesNeutral {
                Button("Masquer") { confirmMask = true }
                    .buttonStyle(.borderedProminent)
                    .confirmationDialog(
                        "Donner un nom neutre à ce Mac ?",
                        isPresented: $confirmMask,
                        titleVisibility: .visible
                    ) {
                        Button("Masquer") { mask() }
                        Button("Annuler", role: .cancel) {}
                    } message: {
                        Text(maskConsequences)
                    }
            }
            if status.active {
                // Unreadable too: masking again repairs a setting that macOS cannot read.
                if status.bonjourQuiet != true {
                    Button("Couper les annonces Bonjour") { confirmBonjour = true }
                        .confirmationDialog(
                            "Couper les annonces Bonjour ?",
                            isPresented: $confirmBonjour,
                            titleVisibility: .visible
                        ) {
                            Button("Couper") {
                                Task { await store.mask(quietBonjour: true) }
                            }
                            Button("Annuler", role: .cancel) {}
                        } message: {
                            Text(bonjourConsequences)
                        }
                }
                Button("Rétablir") {
                    Task { await store.restore() }
                }
                .help("Remet le nom et les réglages d'avant (mot de passe administrateur)")
            }
            if store.isBusy {
                ProgressView().controlSize(.small)
            }
        }
        .disabled(store.isBusy)
    }

    private func mask() {
        // Already off: keep it off.
        let bonjour = status.bonjourQuiet == true || (offersBonjour && quietBonjour)
        Task {
            await store.mask(quietBonjour: bonjour)
            quietBonjour = false
        }
    }

    private var maskConsequences: String {
        let names = String(localized: "Le Mac s'appellera « Mac ». Ce nom change aussi dans le Finder des autres Mac, AirDrop, le Bluetooth et la liste d'appareils de votre compte Apple. L'ancienne adresse en « .local » ne répondra plus. Une box ou un routeur peut garder l'ancien nom en mémoire.")
        return offersBonjour && quietBonjour ? "\(names)\n\n\(bonjourConsequences)" : names
    }

    private var bonjourConsequences: String {
        String(localized: "Après un redémarrage, les autres appareils ne trouveront plus ce Mac pour la réception AirDrop et AirPlay, ni pour le partage de fichiers, d'écran et d'imprimante. Imprimer et se connecter ailleurs marchera toujours.")
    }
}

// MARK: - Local network

private struct IdentityNetworkCard: View {
    @Environment(AppModel.self) private var model
    let status: IdentityStatus

    private static let wifiSettingsURL = "x-apple.systempreferences:com.apple.wifi-settings-extension"

    var body: some View {
        Card(title: String(localized: "Réseau local"), symbol: "wifi.router") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text("Wi-Fi")
                        .font(.callout.weight(.medium))
                    wifiPill
                }
                if let detail = wifiDetail {
                    IdentityText(detail)
                }
                IdentityText(String(localized: "Pour changer d'adresse régulièrement : Wi-Fi › Détails (à côté du réseau) › Adresse Wi-Fi privée › Rotation. Il faut macOS 15 ou plus récent."))
                Button("Ouvrir les réglages Wi-Fi") {
                    model.open(urlString: Self.wifiSettingsURL)
                }
                Divider()
                Text("Ethernet")
                    .font(.callout.weight(.medium))
                if status.wired == nil {
                    IdentityNote(
                        text: String(localized: "Ports filaires : impossible à lire. Considérez que l'adresse d'usine est visible."),
                        symbol: "questionmark.circle",
                        color: .orange
                    )
                } else if let wired = status.wired, !wired.isEmpty {
                    IdentityNote(
                        text: String(localized: "Port filaire actif (\(wired.joined(separator: ", "))) : son adresse d'usine est visible sur le réseau. Parabellum ne peut pas la changer."),
                        symbol: "cable.connector",
                        color: .orange
                    )
                } else {
                    IdentityText(String(localized: "Aucun port filaire actif détecté. Avec un câble, l'adresse d'usine du port est visible sur le réseau et Parabellum ne peut pas la changer."))
                }
                Divider()
                IdentityText(String(localized: "Non vérifié : un identifiant client DHCP saisi à la main dans les réglages réseau."))
            }
        }
    }

    @ViewBuilder
    private var wifiPill: some View {
        switch status.wifi {
        case .privateAddress:
            Pill(text: String(localized: "Adresse privée utilisée"), color: .green, symbol: "checkmark.circle.fill")
        case .hardware:
            Pill(text: String(localized: "Adresse d'usine visible"), color: .orange, symbol: "exclamationmark.triangle.fill")
        case .notConnected:
            Pill(text: String(localized: "Non connecté"), color: .secondary)
        case .unknown:
            Pill(text: String(localized: "Impossible à lire"), color: .secondary, symbol: "questionmark.circle")
        }
    }

    private var wifiDetail: String? {
        switch status.wifi {
        case .privateAddress:
            return String(localized: "Parabellum ne peut pas lire si elle est réglée sur Fixe ou sur Rotation. Avec Fixe, ce réseau vous reconnaît à chaque connexion.")
        case .hardware:
            return String(localized: "Ce réseau voit l'adresse d'usine de la carte Wi-Fi, la même partout.")
        case .notConnected:
            return nil
        case .unknown:
            return String(localized: "Considérez que l'adresse d'usine est visible.")
        }
    }
}

// MARK: - Web

private struct IdentityWebCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(title: String(localized: "Sites web"), symbol: "globe") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Adresse IP")
                    .font(.callout.weight(.medium))
                IdentityText(String(localized: "Un VPN la cache aux sites, mais le fournisseur du VPN la voit à leur place."))
                Button("Ouvrir la page VPN") { model.section = .vpn }
                Divider()
                Text("Empreinte du navigateur")
                    .font(.callout.weight(.medium))
                IdentityText(String(localized: "Écran, polices, langue, puce graphique : ces détails aident à vous reconnaître. On peut seulement les réduire."))
                IdentityBullet(String(localized: "Safari › Réglages › Avancé : activez la protection avancée contre le pistage et l'empreinte, dans toute la navigation."))
                IdentityBullet(String(localized: "Navigateur Tor : il est fait pour que tous ses utilisateurs se ressemblent."))
                IdentityBullet(String(localized: "Chrome et les navigateurs du même type peuvent révéler le modèle de la puce."))
                Divider()
                IdentityNote(
                    text: String(localized: "Une session ouverte sur un site vous identifie quoi qu'il arrive."),
                    symbol: "person.crop.circle.badge.exclamationmark",
                    color: .orange
                )
            }
        }
    }
}

// MARK: - Limits

/// Always shown, whatever the state: people may depend on this answer.
private struct IdentityLimitsCard: View {
    var body: some View {
        Card(title: String(localized: "Ce qui ne peut pas être masqué"), symbol: "exclamationmark.shield.fill", content: {
            VStack(alignment: .leading, spacing: 10) {
                IdentityBullet(String(localized: "Toute app installée peut lire, sans autorisation : le numéro de série, l'identifiant matériel, le modèle de puce et le nom de votre compte sur ce Mac."))
                IdentityBullet(String(localized: "Apple connaît le numéro de série et votre compte Apple."))
                IdentityBullet(String(localized: "Avec un câble, l'adresse Ethernet d'usine est visible sur le réseau."))
                IdentityBullet(String(localized: "Un Bluetooth allumé se voit autour du Mac. Vous pouvez l'éteindre."))
                Divider()
                Text("Si votre sécurité dépend de l'anonymat, ne comptez pas sur cet écran seul. Utilisez un autre appareil sans vos comptes, ou un système comme Tails sur un ordinateur compatible (pas un Mac Apple Silicon).")
                    .font(.callout.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }, tint: .orange)
    }
}

// MARK: - Text helpers (already localized strings)

private struct IdentityText: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

private struct IdentityBullet: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(verbatim: "•")
                .accessibilityHidden(true)
            Text(text)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
    }
}

private struct IdentityNote: View {
    let text: String
    let symbol: String
    let color: Color

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: symbol)
                .foregroundStyle(color)
                .accessibilityHidden(true)
            Text(text)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
    }
}
