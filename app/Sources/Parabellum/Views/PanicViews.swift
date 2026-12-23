import ParabellumKit
import SwiftUI

// Panic button: row of the menu bar window (held for one second), result card, settings.

/// Row of the menu bar window, whatever the state of the connection: the button, or the way back once the
/// network is cut.
struct PanicMenuRow: View {
    @ObservedObject var store: PanicStore

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if store.canRestoreNetwork || store.outcome != nil {
                PanicResultCard(store: store)
            }
            if store.isRunning {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Bouton panique : verrouillage en cours…")
                }
                .padding(.horizontal, 6)
            } else if !store.canRestoreNetwork {
                PanicHoldButton(store: store)
            }
        }
        .task { await store.refresh() }
    }
}

/// Held for one second (the row fills up meanwhile); a click only says so. VoiceOver cannot hold: its action
/// asks for a confirmation in the row instead.
struct PanicHoldButton: View {
    @ObservedObject var store: PanicStore
    @State private var progress: Double = 0
    @State private var showHint = false
    @State private var confirming = false

    var body: some View {
        if confirming {
            confirmation
        } else {
            row
        }
    }

    private var row: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.octagon.fill")
                .foregroundStyle(.red)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text("Bouton panique")
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(showHint ? Color.orange : Color.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 6)
        .background {
            Rectangle()
                .fill(Color.red.opacity(0.3))
                .scaleEffect(x: progress, y: 1, anchor: .leading)
        }
        .glassSurface(cornerRadius: Brand.Radius.row, tint: .red)
        .clipShape(RoundedRectangle(cornerRadius: Brand.Radius.row, style: .continuous))
        .contentShape(Rectangle())
        .onLongPressGesture(minimumDuration: PanicHold.duration, maximumDistance: 60) {
            showHint = false
            store.trigger()
        } onPressingChanged: { pressing in
            pressingChanged(pressing)
        }
        .help("Verrouille les dossiers chiffrés, coupe le réseau et verrouille l'écran. Les modifications non enregistrées dans ces dossiers sont perdues.")
        .onDisappear {
            progress = 0
            showHint = false
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Bouton panique")
        .accessibilityHint("Verrouille les dossiers chiffrés, le réseau et l'écran, après une confirmation")
        .accessibilityAddTraits(.isButton)
        .accessibilityAction { confirming = true }
    }

    /// The fill lasts as long as the hold; let go too early, it empties and the hint shows.
    private func pressingChanged(_ pressing: Bool) {
        showHint = !pressing
        let animation: Animation = pressing ? .linear(duration: PanicHold.duration) : .easeOut(duration: 0.15)
        withAnimation(animation) {
            progress = pressing ? 1 : 0
        }
    }

    private var confirmation: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Déclencher le bouton panique ? Les modifications non enregistrées dans les dossiers chiffrés seront perdues.")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Annuler") { confirming = false }
                Spacer()
                Button("Déclencher", role: .destructive) {
                    confirming = false
                    store.trigger()
                }
            }
        }
        .padding(6)
        .onDisappear { confirming = false }
    }

    private var subtitle: String {
        if showHint {
            return String(localized: "Maintenez pour déclencher")
        }
        return store.hotKeyEnabled && store.hotKeyError == nil
            ? String(localized: "Maintenir 1 seconde, ou \(GlobalHotKey.display)")
            : String(localized: "Maintenir 1 seconde")
    }
}

/// What the last panic did, and the button that gives the network back.
struct PanicResultCard: View {
    @Environment(AppModel.self) private var model
    @ObservedObject var store: PanicStore

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: store.networkIsCut ? "network.slash" : "exclamationmark.octagon")
                .font(.headline)
            if store.networkIsCut, let since = store.status?.sinceDate {
                Text("depuis \(PBFormat.dateTime(since))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let outcome = store.outcome {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Résultat du \(PBFormat.dateTime(outcome.date)) :")
                        .foregroundStyle(.secondary)
                    Text(outcome.summary)
                        .foregroundStyle(outcome.succeeded ? Color.primary : Color.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption)
            }
            HStack {
                if store.canRestoreNetwork {
                    Button("Rétablir le réseau") {
                        Task { await store.restore() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isBusy(PanicStore.restoreKey))
                    if model.isBusy(PanicStore.restoreKey) {
                        ProgressView().controlSize(.small)
                    }
                }
                Spacer()
                if store.outcome != nil && !store.canRestoreNetwork {
                    Button("Masquer") { store.dismissOutcome() }
                }
            }
            if store.canRestoreNetwork {
                Text("Redémarrer le Mac rend toujours le réseau.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassSurface(tint: store.networkIsCut ? .red : .orange)
    }

    private var title: String {
        store.networkIsCut
            ? String(localized: "Réseau coupé par le bouton panique")
            : String(localized: "Dernier bouton panique")
    }
}

/// Settings: the shortcut (kept on this Mac, not in the service's configuration) and what the button does.
struct PanicSettingsSection: View {
    @ObservedObject var store: PanicStore

    var body: some View {
        Section {
            if store.canRestoreNetwork || store.outcome != nil {
                PanicResultCard(store: store)
            }
            Toggle("Raccourci \(GlobalHotKey.display), à maintenir 1 seconde", isOn: $store.hotKeyEnabled)
            if let message = store.hotKeyError {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
            Text("Verrouille en même temps le coffre et tous les dossiers chiffrés ouverts, coupe tout le réseau et verrouille l'écran, sans rien demander. Le bouton est aussi dans le panneau de la barre des menus.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Label("Les modifications non enregistrées dans les fichiers des dossiers chiffrés sont perdues.", systemImage: "exclamationmark.triangle")
                .font(.callout)
                .foregroundStyle(.orange)
        } header: {
            Text("Bouton panique")
        } footer: {
            Text("Rien n'est supprimé. Pour rétablir le réseau : Touch ID ou votre mot de passe. Redémarrer le Mac rend toujours le réseau.")
        }
    }
}
