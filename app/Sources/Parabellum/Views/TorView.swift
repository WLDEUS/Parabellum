import AppKit
import ParabellumKit
import SwiftUI

/// "Mode Tor": the applications sent through Tor, whether they are blocked, and what the mode does not do
/// (docs/TOR-MODE.md). Never says "anonymous", nor that Tor works at this very moment.
struct TorView: View {
    @ObservedObject var store: TorStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if store.needsUpdate {
                    TorNote(
                        text: String(localized: "Le mode Tor demande une version plus récente du service Parabellum. Mettez Parabellum à jour."),
                        symbol: "arrow.down.circle",
                        color: .orange
                    )
                } else {
                    if store.loadFailed {
                        TorNote(
                            text: store.status == nil
                                ? String(localized: "Impossible de lire l'état du mode Tor.")
                                : String(localized: "La dernière lecture a échoué : l'état affiché peut être ancien."),
                            symbol: "exclamationmark.triangle.fill",
                            color: .orange
                        )
                    }
                    if let status = store.status {
                        TorStatusCard(store: store, status: status)
                        if status.enabled, !status.uncovered.isEmpty {
                            TorUncoveredCard(uncovered: status.uncovered)
                        }
                        TorAppsCard(store: store, status: status)
                    } else if !store.loadFailed {
                        ProgressView("Chargement…")
                            .frame(maxWidth: .infinity)
                            .padding(40)
                    }
                }
                TorLimitsCard()
            }
            .padding(20)
        }
        .navigationTitle("Mode Tor")
        .task {
            await store.load()
            // Events carry the changes; this corrects a missed one while the screen is visible.
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                guard !Task.isCancelled else { return }
                await store.load()
            }
        }
    }
}

// MARK: - State

private struct TorStatusCard: View {
    @ObservedObject var store: TorStore
    let status: TorStatus
    @State private var confirmDisable = false

    var body: some View {
        Card(title: String(localized: "État"), symbol: "point.3.connected.trianglepath.dotted") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Image(systemName: status.situation.symbol)
                        .font(.system(size: 34))
                        .foregroundStyle(status.situation.color)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(status.headline)
                            .font(.title2.weight(.semibold))
                        Text(status.detail)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let message = status.message, !message.isEmpty {
                    TorNote(
                        text: message,
                        symbol: status.state == .error ? "exclamationmark.triangle.fill" : "info.circle",
                        color: status.state == .error ? .orange : .secondary
                    )
                }
                buttons
                if let progress {
                    Text(progress)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var buttons: some View {
        HStack(spacing: 10) {
            if status.enabled {
                Button("Désactiver") { confirmDisable = true }
                    .help("Désactiver le mode Tor demande une autorisation administrateur")
            } else {
                Button("Activer") {
                    Task { await store.enable() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(status.apps.isEmpty)
            }
            if store.pending != nil {
                ProgressView().controlSize(.small)
            }
        }
        .disabled(store.pending != nil)
        // On the row: the button itself is replaced when the state changes.
        .confirmationDialog(
            "Désactiver le mode Tor ?",
            isPresented: $confirmDisable,
            titleVisibility: .visible
        ) {
            Button("Désactiver", role: .destructive) {
                Task { await store.disable() }
            }
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("Vos apps reprendront une connexion directe : les sites verront votre adresse IP.")
        }
    }

    private var progress: String? {
        switch store.pending {
        case .enable:
            return String(localized: "Activation en cours, jusqu'à 90 secondes (plus si un composant doit être téléchargé). Internet peut être coupé un moment.")
        case .disable:
            return String(localized: "Désactivation en cours…")
        case .add, .remove:
            return status.enabled
                ? String(localized: "Modification en cours : Internet est coupé quelques secondes.")
                : String(localized: "Modification en cours…")
        case nil:
            return !status.enabled && status.apps.isEmpty
                ? String(localized: "Ajoutez au moins une app pour activer le mode Tor.")
                : nil
        }
    }
}

// MARK: - Programs that connect directly

private struct TorUncoveredCard: View {
    let uncovered: [TorUncovered]

    var body: some View {
        Card(title: String(localized: "Programmes qui sortent en direct"), symbol: "exclamationmark.triangle.fill", content: {
            VStack(alignment: .leading, spacing: 8) {
                Text("Vos apps ont lancé ces programmes, qui n'en font pas partie : ils ne passent pas par Tor et montrent votre adresse IP.")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(uncovered, id: \.self) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(item.program), lancé par \(item.app)")
                            .font(.callout.weight(.medium))
                        Text(verbatim: item.path)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }
                }
            }
        }, tint: .orange)
    }
}

// MARK: - Applications

private struct TorAppsCard: View {
    @ObservedObject var store: TorStore
    let status: TorStatus

    private var webkitApps: [String] { status.apps.filter(\.usesWebkit).map(\.name) }

    var body: some View {
        Card(title: String(localized: "Apps qui passent par Tor"), symbol: "square.stack") {
            VStack(alignment: .leading, spacing: 10) {
                if status.apps.isEmpty {
                    Text("Aucune app choisie.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(status.apps) { app in
                        TorAppRow(app: app, removing: store.pending == .remove(path: app.path)) {
                            Task { await store.remove(app) }
                        }
                        Divider()
                    }
                }
                if !webkitApps.isEmpty {
                    TorNote(
                        text: String(localized: "\(webkitApps.joined(separator: ", ")) : leurs pages web passent par un service partagé d'Apple. Quand le mode Tor est actif, Safari passe donc aussi par Tor."),
                        symbol: "info.circle",
                        color: .secondary
                    )
                }
                Button {
                    store.pickAndAdd()
                } label: {
                    Label("Ajouter une app…", systemImage: "plus")
                }
            }
            .disabled(store.pending != nil)
        }
    }
}

private struct TorAppRow: View {
    let app: TorAppInfo
    let removing: Bool
    let onRemove: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                .resizable()
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)
            Text(verbatim: app.name)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(app.path)
            if app.missing {
                Pill(text: String(localized: "Absente"), color: .orange, symbol: "questionmark.circle")
                    .help("Cette app n'est plus à cet endroit")
            }
            Spacer(minLength: 8)
            if removing {
                ProgressView().controlSize(.small)
            } else {
                Button("Retirer", action: onRemove)
                    .help("L'app reprendra une connexion directe (autorisation administrateur)")
                    .accessibilityLabel("Retirer \(app.name)")
            }
        }
    }
}

// MARK: - Limits

/// Always shown, whatever the state: people may depend on this answer.
private struct TorLimitsCard: View {
    @Environment(AppModel.self) private var model

    private static let torBrowserURL = "https://www.torproject.org/fr/download/"

    var body: some View {
        Card(title: String(localized: "Ce que ce mode ne fait pas"), symbol: "exclamationmark.shield.fill", content: {
            VStack(alignment: .leading, spacing: 10) {
                TorBullet(String(localized: "Il cache votre adresse IP, pas votre navigateur : les sites peuvent encore vous reconnaître, et un compte ouvert dit qui vous êtes."))
                TorBullet(String(localized: "Les notifications et les téléchargements qu'une app confie à macOS sortent en direct."))
                TorBullet(String(localized: "Les appels et la visio (UDP) ne marchent pas dans ces apps."))
                TorBullet(String(localized: "Il ne marche pas en même temps que le VPN, et il active le blocage DNS."))
                TorBullet(String(localized: "Si son moteur s'arrête, tout Internet est coupé quelques secondes, pour que rien ne sorte en direct."))
                Divider()
                Text("Si vous courez un risque réel, utilisez Tor Browser.")
                    .font(.callout.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Button("Télécharger Tor Browser") {
                    model.open(urlString: Self.torBrowserURL)
                }
                .buttonStyle(.link)
            }
        }, tint: .orange)
    }
}

// MARK: - Text helpers (already localized strings)

private struct TorBullet: View {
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

private struct TorNote: View {
    let text: String
    let symbol: String
    let color: Color

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: symbol)
                .foregroundStyle(color)
                .accessibilityHidden(true)
            Text(text)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
    }
}
