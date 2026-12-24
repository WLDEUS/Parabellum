import AppKit
import ParabellumKit
import SwiftUI

/// VPN screen: USB keys that make another computer the Internet exit of this Mac, or let a guest browse
/// through this Mac.
struct VpnKeySection: View {
    @Environment(AppModel.self) private var model
    @State private var status: VpnKeyStatus?
    @State private var showCreate = false
    @State private var keyToRevoke: VpnKeyInfo?

    var body: some View {
        Card(title: String(localized: "Clé VPN"), symbol: "externaldrive.connected.to.line.below") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Une clé USB à lancer sur un autre ordinateur, avec l'accord de son propriétaire : elle en fait ta sortie Internet ou, pour une clé invité, le fait naviguer à travers ce Mac. Rien n'y est installé.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let message = status?.message, !message.isEmpty {
                    Label(message, systemImage: "info.circle")
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                keyList
                Button {
                    showCreate = true
                } label: {
                    Label("Créer une clé…", systemImage: "plus")
                }
                .help("Créer une clé demande une autorisation administrateur")
            }
        }
        .task {
            // Live while the screen is visible (cheap read-only request).
            while !Task.isCancelled {
                await reload()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
        .sheet(isPresented: $showCreate, onDismiss: { Task { await reload() } }) {
            VpnKeyCreateSheet(listenPort: status?.listenPort ?? 8822)
                .environment(model)
        }
        .confirmationDialog(
            "Révoquer cette clé ?",
            isPresented: Binding(get: { keyToRevoke != nil }, set: { if !$0 { keyToRevoke = nil } }),
            presenting: keyToRevoke
        ) { key in
            Button("Révoquer", role: .destructive) {
                Task {
                    await model.revokeVpnKey(key.id)
                    await reload()
                }
            }
            Button("Annuler", role: .cancel) {}
        } message: { key in
            Text("La clé « \(key.label) » ne pourra plus jamais se connecter à ce Mac.")
        }
    }

    @ViewBuilder
    private var keyList: some View {
        if let status {
            if status.keys.isEmpty {
                Text("Aucune clé pour l'instant.").foregroundStyle(.secondary)
            } else {
                ForEach(status.keys) { key in
                    VpnKeyRow(
                        key: key,
                        onUse: { id in
                            Task {
                                await model.useVpnKey(id)
                                await reload()
                            }
                        },
                        onRevoke: { keyToRevoke = key }
                    )
                    Divider()
                }
                Text("Clé perdue : sans son code elle est inutilisable, mais révoque-la quand même ; elle contient l'adresse de ce Mac.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func reload() async {
        if let loaded = await model.fetchVpnKeyStatus(), loaded != status {
            status = loaded
        }
    }
}

private struct VpnKeyRow: View {
    @Environment(AppModel.self) private var model
    let key: VpnKeyInfo
    /// nil: go back to the imported VPN profile.
    let onUse: (String?) -> Void
    let onRevoke: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: key.kind == .guest ? "person.crop.circle" : "externaldrive")
                .foregroundStyle(key.inUse ? Color.accentColor : Color.secondary)
                .frame(width: 20)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(verbatim: key.label).fontWeight(key.inUse ? .semibold : .regular)
                    Pill(text: stateText, color: stateColor)
                    if key.inUse {
                        Pill(text: String(localized: "Sortie actuelle"), color: .accentColor)
                    }
                    if key.isExpired() {
                        Pill(text: String(localized: "Expirée"), color: .orange)
                    }
                }
                Text(verbatim: kindText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("Expire le \(PBFormat.dateTime(key.expiresDate))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let usedAt = key.usedAt {
                    Text("Utilisée le \(PBFormat.dateTime(Date(unixSeconds: usedAt))) : aucune nouvelle connexion n'est acceptée.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // A guest key opens no port here and is never an exit.
                if key.kind == .exit {
                    HStack(spacing: 6) {
                        Text("Mandataire local (SOCKS)")
                            .foregroundStyle(.secondary)
                        Text(verbatim: key.proxyAddress)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    .font(.caption)
                }
            }
            Spacer()
            if key.inUse {
                Button("Ne plus utiliser") { onUse(nil) }
                    .disabled(model.isBusy("vpn-key-use"))
            } else if key.kind == .exit {
                Button("Utiliser comme sortie") { onUse(key.id) }
                    .disabled(model.isBusy("vpn-key-use") || key.isExpired() || key.state() == .used)
            }
            Button("Révoquer…", role: .destructive) { onRevoke() }
                .disabled(model.isBusy("vpn-key-revoke"))
        }
    }

    private var stateText: String {
        switch key.state() {
        case .connected:
            if let ip = key.peerIp {
                return String(localized: "Connectée · \(ip)")
            }
            return String(localized: "Connectée")
        case .used:
            return String(localized: "Utilisée")
        case .waiting:
            return String(localized: "En attente")
        case .idle:
            return String(localized: "Non connectée")
        }
    }

    private var stateColor: Color {
        switch key.state() {
        case .connected: return .green
        case .waiting: return .accentColor
        case .used, .idle: return .secondary
        }
    }

    private var kindText: String {
        switch key.kind {
        case .guest: return String(localized: "Invité, usage unique")
        case .exit:
            return key.once
                ? String(localized: "Sortie Internet, usage unique")
                : String(localized: "Sortie Internet")
        case .unknown: return String(localized: "Sorte de clé inconnue")
        }
    }
}

/// Kind, name, address and validity, then the drive; the passphrase of the new key is shown once.
private struct VpnKeyCreateSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let listenPort: UInt16
    @State private var kind = VpnKeyKind.exit
    @State private var onceChosen = false
    @State private var label = ""
    @State private var address = ""
    @State private var daysText = "90"
    @State private var creating = false
    @State private var created: VpnKeyBundle?
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let created {
                passphraseView(created)
            } else {
                form
            }
        }
        .padding(20)
        .frame(width: 520)
        // Neither the creation nor the only display of the passphrase is closed by accident.
        .interactiveDismissDisabled(creating || created != nil)
    }

    @ViewBuilder
    private var form: some View {
        Text("Créer une clé VPN").font(.title3.weight(.semibold))
        Picker("Sorte de clé", selection: $kind) {
            Text("Sortie Internet").tag(VpnKeyKind.exit)
            Text("Invité").tag(VpnKeyKind.guest)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .disabled(creating)
        if kind == .guest {
            Text("L'ordinateur où la clé est branchée navigue à travers ce Mac, sans accès au Mac ni au réseau local.")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            Label(
                "Le trafic de l'invité sort en ton nom : par le VPN s'il est connecté, sinon par ta connexion. Pour les sites visités, c'est toi.",
                systemImage: "exclamationmark.triangle.fill"
            )
            .font(.callout)
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
        } else {
            Text("L'ordinateur où la clé est branchée devient la sortie Internet de ce Mac.")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
        }
        Toggle("Usage unique : la première connexion consomme la clé", isOn: Binding(
            get: { once },
            set: { onceChosen = $0 }
        ))
        .disabled(creating || kind == .guest)
        if kind == .guest {
            Text("Une clé invité est toujours à usage unique.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        Text("Nom")
        TextField("Nom", text: $label)
            .textFieldStyle(.roundedBorder)
            .labelsHidden()
        Text("Adresse où joindre ce Mac depuis l'extérieur (facultatif)")
        TextField("Adresse publique de ce réseau", text: $address)
            .textFieldStyle(.roundedBorder)
            .labelsHidden()
        Text("Vide : l'adresse publique de ce réseau. La box doit rediriger le port TCP \(String(listenPort)) vers ce Mac.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        Text("Validité en jours (1 à 365)")
        TextField("Validité en jours (1 à 365)", text: $daysText)
            .textFieldStyle(.roundedBorder)
            .labelsHidden()
            .frame(width: 90)
            // The usual validity follows the choice, unless another value was typed.
            .onChange(of: once) { wasOnce, isOnce in
                if daysText == Self.usualDays(once: wasOnce) {
                    daysText = Self.usualDays(once: isOnce)
                }
            }
        HStack {
            Spacer()
            Button("Annuler") {
                dismiss()
            }
            .keyboardShortcut(.cancelAction)
            .disabled(creating)
            Button {
                create()
            } label: {
                if creating {
                    ProgressView().controlSize(.small)
                } else {
                    Text("Choisir le support et créer…")
                }
            }
            .keyboardShortcut(.defaultAction)
            .buttonStyle(.borderedProminent)
            .disabled(creating || !isValid)
        }
    }

    @ViewBuilder
    private func passphraseView(_ bundle: VpnKeyBundle) -> some View {
        Text("Clé créée : voici son code").font(.title3.weight(.semibold))
        Text(verbatim: bundle.passphrase)
            .font(.system(.title2, design: .monospaced))
            .textSelection(.enabled)
        Button {
            model.vault.copyRecoveryKey(bundle.passphrase)
            copied = true
        } label: {
            Label("Copier", systemImage: "doc.on.doc")
        }
        if copied {
            Text("Copié (effacé du presse-papiers dans 30 s)")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        if bundle.key.once {
            Text("Une seule connexion : la première consomme la clé.")
                .fixedSize(horizontal: false, vertical: true)
        }
        Label("Note-le maintenant : il n'est enregistré nulle part.", systemImage: "exclamationmark.triangle.fill")
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
        Text("Envoie-le séparément de la clé. Il est demandé à chaque lancement sur l'ordinateur distant.")
            .fixedSize(horizontal: false, vertical: true)
        HStack {
            Spacer()
            Button("Terminé") {
                dismiss()
            }
            .buttonStyle(.borderedProminent)
        }
    }

    /// A guest key is always a one-time key.
    private var once: Bool {
        kind == .guest || onceChosen
    }

    private static func usualDays(once: Bool) -> String {
        once ? "1" : "90"
    }

    private var trimmedLabel: String {
        label.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var days: Int? {
        guard let value = Int(daysText.trimmingCharacters(in: .whitespaces)), (1 ... 365).contains(value) else { return nil }
        return value
    }

    private var isValid: Bool {
        !trimmedLabel.isEmpty && trimmedLabel.count <= 32 && days != nil
    }

    private func create() {
        guard let days, let folder = model.chooseVpnKeyFolder() else { return }
        let name = trimmedLabel
        let addresses = address.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
        let chosenKind = kind
        let chosenOnce = once
        creating = true
        Task {
            created = await model.createVpnKey(
                label: name, addresses: addresses, days: days, kind: chosenKind, once: chosenOnce, folder: folder
            )
            creating = false
        }
    }
}

// MARK: - Requests

extension AppModel {
    /// Quiet: polled every few seconds while the VPN screen is visible.
    func fetchVpnKeyStatus() async -> VpnKeyStatus? {
        await perform("vpn-key-status", quiet: true) {
            try await self.call(.vpnKeyStatus, as: VpnKeyStatus.self)
        }
    }

    /// Directory of the drive that will receive the key; nil when cancelled or already holding a key.
    func chooseVpnKeyFolder() -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.directoryURL = URL(fileURLWithPath: "/Volumes", isDirectory: true)
        panel.prompt = String(localized: "Choisir")
        panel.message = String(localized: "Support (clé USB) où écrire la clé VPN")
        NSApp.activate()
        guard panel.runModal() == .OK, let folder = panel.url else { return nil }
        // Checked before the key is created, so that nothing has to be revoked.
        if VpnKeyFiles.rootExists(in: folder) {
            report(VpnKeyWriteError.alreadyExists)
            return nil
        }
        return folder
    }

    /// Creates the key and writes its files in `folder`. A key that is not the one asked for, or that could
    /// not be written, is revoked.
    func createVpnKey(
        label: String, addresses: [String], days: Int, kind: VpnKeyKind, once: Bool, folder: URL
    ) async -> VpnKeyBundle? {
        let created = await perform("vpn-key-create") {
            try await self.call(
                .vpnKeyCreate(label: label, addresses: addresses, expiresDays: days, kind: kind, once: once),
                as: VpnKeyBundle.self,
                timeout: 60
            )
        }
        guard let bundle = created else { return nil }
        guard bundle.matches(kind: kind, once: once) else {
            // Nothing is written on the drive.
            let revoked = await revokeUnwantedVpnKey(bundle.key.id)
            banner = Banner(
                message: revoked
                    ? String(localized: "Le service est trop ancien pour cette sorte de clé, mets Parabellum à jour. Rien n'a été écrit, la clé créée a été révoquée.")
                    : String(localized: "Le service est trop ancien pour cette sorte de clé, mets Parabellum à jour. Rien n'a été écrit, mais la clé créée n'a pas pu être révoquée : révoque-la dans la liste."),
                isError: true
            )
            return nil
        }
        do {
            try VpnKeyFiles.write(bundle.files, to: folder)
        } catch {
            let reason = error.localizedDescription
            let revoked = await revokeUnwantedVpnKey(bundle.key.id)
            banner = Banner(
                message: revoked
                    ? String(localized: "La clé n'a pas pu être écrite, elle a été révoquée : \(reason)")
                    : String(localized: "La clé n'a pas pu être écrite ni révoquée, révoque-la dans la liste : \(reason)"),
                isError: true
            )
            return nil
        }
        return bundle
    }

    /// Silent revocation of a key just created; false when it failed.
    private func revokeUnwantedVpnKey(_ id: String) async -> Bool {
        let done: Void? = await perform("vpn-key-revoke", quiet: true) {
            try await self.callVoid(.vpnKeyRevoke(id: id), timeout: 60)
        }
        return done != nil
    }

    func revokeVpnKey(_ id: String) async {
        let done: Void? = await perform("vpn-key-revoke") {
            try await self.callVoid(.vpnKeyRevoke(id: id), timeout: 60)
        }
        if done != nil {
            banner = Banner(message: String(localized: "Clé VPN révoquée."), isError: false)
            await loadVpnStatus()
        }
    }

    /// nil: go back to the imported VPN profile.
    func useVpnKey(_ id: String?) async {
        let status = await perform("vpn-key-use") {
            try await self.call(.vpnKeyUse(id: id), as: VpnStatus.self, timeout: 60)
        }
        if let status {
            vpnStatus = status
            if status.state == .error, let message = status.message {
                banner = Banner(message: message, isError: true)
            }
        }
    }
}
