import AppKit
import ParabellumKit
import SwiftUI

// Transfert: files sent to someone with a link, encrypted end to end, over Tor or through a file the user
// puts online (docs/TRANSFER.md).

struct TransferView: View {
    @ObservedObject var store: TransferStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Envoyez des fichiers à quelqu'un avec un simple lien : chiffrés sur ce Mac, sans compte et sans serveur de Parabellum.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Picker("Sens du transfert", selection: $store.direction) {
                    Text("Envoyer").tag(TransferStore.Direction.send)
                    Text("Recevoir").tag(TransferStore.Direction.receive)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 320)
                switch store.direction {
                case .send: TransferSendSection(store: store)
                case .receive: TransferReceiveSection(store: store)
                }
            }
            .padding(24)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Transfert")
    }
}

// MARK: - Send

private struct TransferSendSection: View {
    @ObservedObject var store: TransferStore

    var body: some View {
        switch store.sending.phase {
        case .idle:
            TransferFilesCard(store: store)
            TransferOptionsCard(store: store)
        case .starting, .sealing, .tor, .ready, .connected, .transferring, .opening, .passwordRequired:
            TransferSendProgressCard(store: store)
        case .packed, .linked:
            if let packed = store.sending.packed {
                TransferPackedCard(store: store, packed: packed)
            }
        case .delivered(let confirmed):
            TransferOutcomeCard(
                title: String(localized: "Livré"),
                message: confirmed
                    ? String(localized: "Le destinataire a tout reçu. Le lien ne fonctionne plus.")
                    : String(localized: "Tout a été envoyé, mais le destinataire n'a pas confirmé la réception : demandez-lui. Le lien ne fonctionne plus."),
                symbol: "checkmark.circle.fill",
                tint: confirmed ? .green : .orange
            ) {
                Button("Nouvel envoi") { store.newSending() }
                    .buttonStyle(.borderedProminent)
            }
        case .expired:
            retry(title: String(localized: "Délai dépassé"), message: String(localized: "Personne n'a récupéré les fichiers à temps. Le lien ne fonctionne plus."))
        case .cancelled:
            retry(title: String(localized: "Envoi arrêté"), message: String(localized: "Le lien ne fonctionne plus."))
        case .failed(let failure):
            retry(title: String(localized: "L'envoi a échoué"), message: failure.displayMessage)
        case .received:
            EmptyView()
        }
    }

    private func retry(title: String, message: String) -> some View {
        TransferOutcomeCard(title: title, message: message, symbol: "exclamationmark.triangle.fill", tint: .orange) {
            Button("Revenir à l'envoi") { store.editSending() }
                .buttonStyle(.borderedProminent)
        }
    }
}

private struct TransferFilesCard: View {
    @ObservedObject var store: TransferStore

    var body: some View {
        Card(title: String(localized: "Fichiers à envoyer"), symbol: "doc.on.doc") {
            VStack(alignment: .leading, spacing: 10) {
                TransferDropZone { store.add($0) }
                ForEach(store.files, id: \.self) { url in
                    HStack(spacing: 8) {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                            .resizable()
                            .frame(width: 18, height: 18)
                        Text(url.lastPathComponent)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Button {
                            store.remove(url)
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                        .help("Retirer")
                    }
                }
            }
        }
    }
}

/// Dashed drop target for Finder files and folders, with a "Choisir…" fallback.
private struct TransferDropZone: View {
    let onURLs: ([URL]) -> Void
    @State private var targeted = false

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "paperplane")
                .font(.system(size: 28, weight: .semibold))
                .foregroundStyle(Brand.accent)
                .symbolRenderingMode(.hierarchical)
            Text("Déposez des fichiers ou des dossiers ici")
                .font(.headline)
            Button("Choisir…") { choose() }
                .buttonStyle(.link)
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 130)
        .background(
            RoundedRectangle(cornerRadius: Brand.Radius.card, style: .continuous)
                .fill(Brand.accent.opacity(targeted ? 0.14 : 0.04))
        )
        .overlay(
            RoundedRectangle(cornerRadius: Brand.Radius.card, style: .continuous)
                .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
                .foregroundStyle(targeted ? Brand.accent : Color.secondary.opacity(0.45))
        )
        .animation(.snappy(duration: 0.18), value: targeted)
        .dropDestination(for: URL.self) { urls, _ in
            let files = urls.filter(\.isFileURL)
            guard !files.isEmpty else { return false }
            onURLs(files)
            return true
        } isTargeted: { targeted = $0 }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = String(localized: "Choisir")
        NSApp.activate()
        guard panel.runModal() == .OK else { return }
        onURLs(panel.urls)
    }
}

private struct TransferOptionsCard: View {
    @ObservedObject var store: TransferStore

    var body: some View {
        Card(title: String(localized: "Options d'envoi"), symbol: "slider.horizontal.3") {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Picker("Mode d'envoi", selection: $store.mode) {
                        Text("Direct (anonyme, par Tor)").tag(TransferStore.Mode.direct)
                        Text("Fichier à déposer (GitHub, clé USB, cloud)").tag(TransferStore.Mode.deposit)
                    }
                    .pickerStyle(.radioGroup)
                    switch store.mode {
                    case .direct:
                        note(String(localized: "Le destinataire télécharge depuis ce Mac, par Tor : aucun de vous ne voit l'adresse IP de l'autre. Vous devez être en ligne en même temps."))
                    case .deposit:
                        note(String(localized: "Parabellum écrit un fichier chiffré que vous mettez où vous voulez. L'hébergeur voit votre compte et votre adresse IP, pas le contenu."))
                    }
                }
                if store.mode == .direct {
                    Picker("Lien valable", selection: $store.hours) {
                        ForEach(TransferCommand.hourChoices, id: \.self) { hours in
                            if hours == 1 {
                                Text("1 heure").tag(hours)
                            } else {
                                Text("\(hours) heures").tag(hours)
                            }
                        }
                    }
                    .frame(maxWidth: 260)
                }
                VStack(alignment: .leading, spacing: 6) {
                    Toggle("Retirer les métadonnées reconnues (photos, documents Office)", isOn: $store.cleanMetadata)
                    note(String(localized: "Position, auteur, appareil… dans les JPEG, PNG, WebP et documents Office. Il peut en rester : vérifiez un fichier sensible avant de l'envoyer. Les PDF et les vidéos ne sont pas nettoyés. Vos originaux ne changent pas."))
                }
                VStack(alignment: .leading, spacing: 6) {
                    SecureField("Mot de passe (facultatif)", text: $store.password)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 360)
                    if !store.password.isEmpty {
                        SecureField("Confirmation", text: $store.passwordConfirmation)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)
                        if let problem = PasswordPolicy.problem(store.password) {
                            Text(problem.message).font(.caption).foregroundStyle(.orange)
                        }
                    }
                    if store.passwordsDiffer {
                        Text("Les deux mots de passe diffèrent.").font(.caption).foregroundStyle(.orange)
                    }
                    note(String(localized: "Donnez-le par un autre canal que le lien (de vive voix, au téléphone) : il protège les fichiers si le lien est intercepté."))
                }
                Button {
                    switch store.mode {
                    case .direct: store.send()
                    case .deposit: store.pack()
                    }
                } label: {
                    switch store.mode {
                    case .direct: Label("Créer le lien", systemImage: "paperplane.fill")
                    case .deposit: Label("Créer le fichier chiffré…", systemImage: "lock.doc.fill")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!store.canSend)
            }
        }
        .onChange(of: store.password) { _, new in
            // The confirmation field is hidden: what it holds must not block the button.
            if new.isEmpty { store.passwordConfirmation = "" }
        }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Steps, link and state of the recipient while a transfer runs.
private struct TransferSendProgressCard: View {
    @ObservedObject var store: TransferStore

    private var state: TransferState { store.sending }

    var body: some View {
        Card(title: String(localized: "Envoi en cours"), symbol: "paperplane") {
            VStack(alignment: .leading, spacing: 14) {
                TransferActivity(state: state)
                if let sealed = state.sealed {
                    TransferSealedSummary(sealed: sealed)
                }
                if let link = state.link {
                    TransferLinkBox(store: store, link: link)
                    if let expiresAt = state.expiresAt {
                        Text("Lien valable jusqu'au \(PBFormat.dateTime(expiresAt))")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Label("Gardez ce Mac allumé et Parabellum ouvert jusqu'à la livraison.", systemImage: "powerplug")
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                TransferStopButton(store: store, job: .send)
            }
        }
    }
}

/// Encrypted file written: what to do with it, then the final link.
private struct TransferPackedCard: View {
    @ObservedObject var store: TransferStore
    let packed: TransferPacked

    var body: some View {
        Card(title: String(localized: "Fichier chiffré prêt"), symbol: "lock.doc.fill", content: {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    Text((packed.file as NSString).lastPathComponent)
                        .font(.system(.callout, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(PBFormat.bytes(packed.bytes))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        store.reveal(packed.file)
                    } label: {
                        Label("Afficher dans le Finder", systemImage: "folder")
                    }
                }
                if let sealed = store.sending.sealed {
                    TransferSealedSummary(sealed: sealed)
                }
                Text("Mettez ce fichier en ligne, puis collez ici son adresse de téléchargement.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    TextField("Adresse https du fichier déposé", text: $store.depositAddress)
                        .textFieldStyle(.roundedBorder)
                        .disabled(store.depositLink.isRunning)
                        .onSubmit { store.makeDepositLink() }
                    Button("Obtenir le lien") { store.makeDepositLink() }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.validDepositAddress == nil || store.depositLink.isRunning)
                }
                if case .failed(let failure) = store.depositLink.phase {
                    Label(failure.displayMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                Text("Sur GitHub, joignez le fichier à une release plutôt qu'à un commit : elle se supprime, un commit reste dans l'historique. Votre compte et la date sont visibles de tous.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let link = store.depositLink.link {
                    TransferLinkBox(store: store, link: link)
                }
                Divider()
                HStack {
                    Text("Vous donnez le fichier autrement (clé USB, messagerie) ? Le destinataire a aussi besoin du lien sans adresse.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    TransferCopyButton(store: store, link: packed.link, title: String(localized: "Copier le lien sans adresse"))
                }
                Text("Ces liens contiennent la clé et ne sont pas enregistrés : copiez celui qu'il vous faut avant un nouvel envoi.")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Nouvel envoi") { store.newSending() }
            }
        }, tint: .green)
    }
}

/// What was sealed, and above all what still says something about the sender.
private struct TransferSealedSummary: View {
    let sealed: TransferSealed

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Fichiers chiffrés : \(sealed.files) (\(PBFormat.bytes(sealed.bytes)))")
                .foregroundStyle(.secondary)
            if !sealed.cleaned.isEmpty {
                Text("Métadonnées reconnues et retirées : \(names(sealed.cleaned))")
                    .foregroundStyle(.secondary)
            }
            if !sealed.notCleaned.isEmpty {
                Label("Métadonnées non retirées : \(names(sealed.notCleaned))", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
            if !sealed.skipped.isEmpty {
                Label("Non envoyés : \(names(sealed.skipped))", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
    }

    /// First names, then how many more.
    private func names(_ all: [String]) -> String {
        let shown = all.prefix(5).joined(separator: ", ")
        return all.count > 5 ? "\(shown)… (+\(all.count - 5))" : shown
    }
}

/// Masked link, copy button and the warning that goes with it.
private struct TransferLinkBox: View {
    @ObservedObject var store: TransferStore
    let link: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Text(TransferLink.masked(link))
                    .font(.system(.callout, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                TransferCopyButton(store: store, link: link, title: String(localized: "Copier le lien"), prominent: true)
            }
            Label("Ce lien contient la clé : qui l'a peut lire les fichiers. Envoyez-le par une messagerie chiffrée.", systemImage: "key.fill")
                .font(.callout)
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .glassSurface(tint: .orange)
    }
}

private struct TransferCopyButton: View {
    @ObservedObject var store: TransferStore
    let link: String
    let title: String
    var prominent = false
    @State private var copied = false

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            if prominent {
                button.buttonStyle(.borderedProminent)
            } else {
                button
            }
            if copied {
                Text("Copié. Effacé du presse-papiers dans 30 s.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var button: some View {
        Button {
            store.copy(link: link)
            copied = true
        } label: {
            Label(title, systemImage: "doc.on.doc")
        }
    }
}

// MARK: - Receive

private struct TransferReceiveSection: View {
    @ObservedObject var store: TransferStore

    var body: some View {
        // Hidden meanwhile: a running reception cannot be replaced.
        if store.proposedLink != nil, !store.receiving.isRunning {
            TransferProposedLinkCard(store: store)
        }
        switch store.receiving.phase {
        case .idle:
            TransferConsentCard(store: store)
        case .starting, .sealing, .tor, .ready, .connected, .transferring, .opening:
            Card(title: String(localized: "Réception en cours"), symbol: "tray.and.arrow.down") {
                VStack(alignment: .leading, spacing: 14) {
                    TransferActivity(state: store.receiving)
                    TransferStopButton(store: store, job: .receive)
                }
            }
        case .passwordRequired(let retry):
            TransferPasswordCard(store: store, retry: retry)
        case .received:
            if let received = store.receiving.received {
                TransferReceivedCard(store: store, received: received)
            }
        case .cancelled:
            retry(title: String(localized: "Réception arrêtée"), message: String(localized: "Aucun fichier n'a été gardé."))
        case .failed(let failure):
            retry(title: String(localized: "La réception a échoué"), message: failure.displayMessage)
            TransferConsentCard(store: store)
        case .expired, .delivered, .packed, .linked:
            retry(title: String(localized: "La réception a échoué"), message: String(localized: "Le lien ne fonctionne plus."))
        }
    }

    private func retry(title: String, message: String) -> some View {
        TransferOutcomeCard(title: title, message: message, symbol: "exclamationmark.triangle.fill", tint: .orange) {
            Button("Nouvelle réception") { store.newReception() }
        }
    }
}

/// A link opened from outside never replaces what the screen holds by itself.
private struct TransferProposedLinkCard: View {
    @ObservedObject var store: TransferStore

    private var consequence: String {
        if case .received = store.receiving.phase {
            return String(localized: "L'utiliser ferme l'écran « Fichiers reçus » et le résultat de l'analyse. Les fichiers restent dans leur dossier.")
        }
        return String(localized: "L'utiliser remplace le lien ou le fichier déjà choisi.")
    }

    var body: some View {
        Card(title: String(localized: "Un autre lien de transfert a été ouvert"), symbol: "arrow.up.forward.app", content: {
            VStack(alignment: .leading, spacing: 12) {
                Text(consequence)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button("Utiliser ce lien") { store.acceptProposedLink() }
                    Button("Ignorer") { store.ignoreProposedLink() }
                }
            }
        }, tint: .orange)
    }
}

/// Link, origin, and the user's agreement: nothing starts before « Recevoir ».
private struct TransferConsentCard: View {
    @ObservedObject var store: TransferStore

    private var checked: Result<String, ParabellumURLError>? {
        store.incomingLink.isEmpty ? nil : TransferLink.check(store.incomingLink)
    }

    private var ready: Bool {
        guard case .success(let link)? = checked else { return false }
        return store.incomingFile != nil || TransferLink.source(of: link) != .file
    }

    var body: some View {
        Card(title: String(localized: "Recevoir des fichiers"), symbol: "tray.and.arrow.down") {
            VStack(alignment: .leading, spacing: 14) {
                SecureField("Lien reçu (parabellum://receive…)", text: $store.incomingLink)
                    .textFieldStyle(.roundedBorder)
                if store.linkCameFromOutside {
                    Label("Ce lien vient d'une autre app ou d'une page web.", systemImage: "arrow.up.forward.app")
                        .font(.callout)
                }
                if let checked {
                    switch checked {
                    case .success(let link):
                        source(TransferLink.source(of: link))
                    case .failure(let error):
                        Text(error.message).font(.callout).foregroundStyle(.orange)
                    }
                }
                HStack(spacing: 10) {
                    if let file = store.incomingFile {
                        Label(file.lastPathComponent, systemImage: "lock.doc")
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Button("Retirer") { store.forgetIncomingFile() }
                            .buttonStyle(.link)
                    } else {
                        Button("J'ai déjà le fichier…") { store.chooseIncomingFile() }
                    }
                }
                Label("N'acceptez que si vous attendiez ce lien. Le chiffrement ne dit pas qui l'a envoyé.", systemImage: "hand.raised.fill")
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .glassSurface(tint: .orange)
                HStack(spacing: 12) {
                    Button {
                        store.receive()
                    } label: {
                        Label("Recevoir", systemImage: "tray.and.arrow.down.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!ready)
                    Text("Les fichiers iront dans un nouveau dossier de Téléchargements.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func source(_ source: TransferLink.Source) -> some View {
        Group {
            switch source {
            case .direct:
                Text("Origine : l'ordinateur de l'expéditeur, par Tor.")
            case .host(let host):
                Text("Origine : \(host), par Tor.")
            case .file:
                Text("Ce lien ne contient pas d'adresse : choisissez le fichier chiffré qu'on vous a remis.")
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct TransferPasswordCard: View {
    @ObservedObject var store: TransferStore
    let retry: Bool
    @State private var typed = ""
    @State private var refused = false

    var body: some View {
        Card(title: String(localized: "Mot de passe demandé"), symbol: "key.fill") {
            VStack(alignment: .leading, spacing: 12) {
                Text("L'expéditeur a protégé ces fichiers par un mot de passe. Demandez-le-lui par un autre canal que le lien.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if retry || refused {
                    Text("Mot de passe refusé. Réessayez.")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                HStack {
                    SecureField("Mot de passe", text: $typed)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 360)
                        .onSubmit { submit() }
                    Button("Déchiffrer") { submit() }
                        .buttonStyle(.borderedProminent)
                        .disabled(typed.isEmpty)
                }
                TransferStopButton(store: store, job: .receive)
            }
        }
    }

    private func submit() {
        guard !typed.isEmpty else { return }
        refused = !store.submitPassword(typed)
        typed = ""
    }
}

private struct TransferReceivedCard: View {
    @ObservedObject var store: TransferStore
    let received: TransferReceived

    var body: some View {
        Card(title: String(localized: "Fichiers reçus"), symbol: "checkmark.circle.fill", content: {
            VStack(alignment: .leading, spacing: 12) {
                Text("Nombre de fichiers : \(received.count) (\(PBFormat.bytes(received.bytes)))")
                Text((received.folder as NSString).abbreviatingWithTildeInPath)
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                TransferScanStatus(store: store, received: received)
                HStack(spacing: 10) {
                    Button {
                        store.reveal(received.folder)
                    } label: {
                        Label("Afficher dans le Finder", systemImage: "folder")
                    }
                    Button("Nouvelle réception") { store.newReception() }
                }
            }
        }, tint: .green)
    }
}

/// Antivirus scan of the received folder, followed live when the daemon runs it.
private struct TransferScanStatus: View {
    @Environment(AppModel.self) private var model
    @ObservedObject var store: TransferStore
    let received: TransferReceived

    var body: some View {
        switch received.scan {
        case .unavailable:
            HStack(spacing: 10) {
                Label("Non analysé : le service Parabellum ne répond pas", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Analyser") {
                    Task { await store.scan(received) }
                }
            }
        case .started(let jobId):
            let verdict = TransferScanVerdict.of(model.recentJobs.first { $0.jobId == jobId }, for: received)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    result(verdict)
                    if verdict != .unrelated {
                        Button("Voir l'analyse") { store.showScan(jobId: jobId) }
                            .buttonStyle(.link)
                    }
                    if verdict == .unrelated || verdict == .incomplete {
                        Button("Analyser") {
                            Task { await store.scan(received) }
                        }
                    }
                }
                if verdict == .running {
                    Text("Pas encore ouvert ? Attendez la fin de l'analyse.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func result(_ verdict: TransferScanVerdict) -> some View {
        switch verdict {
        case .running:
            ProgressView().controlSize(.small)
            Text("Analyse en cours")
        case .threats:
            Label("Analyse terminée : fichiers suspects trouvés. N'ouvrez rien avant d'avoir vu le détail.", systemImage: "xmark.octagon.fill")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        case .clean:
            Label("Analyse terminée : aucune menace trouvée", systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
        case .incomplete:
            Label("Analyse incomplète", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        case .unrelated:
            Label("Ce dossier n'a pas été analysé", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
    }
}

// MARK: - Shared

/// Current step, with a bar when the size is known.
private struct TransferActivity: View {
    let state: TransferState

    private var label: String {
        switch state.phase {
        case .starting: return String(localized: "Préparation…")
        case .sealing: return String(localized: "Chiffrement des fichiers…")
        case .tor: return String(localized: "Connexion à Tor… \(PBFormat.percent(Double(state.torPercent) / 100))")
        case .ready: return String(localized: "En attente du destinataire")
        case .connected: return String(localized: "Destinataire connecté")
        case .transferring:
            return String(localized: "Transfert : \(PBFormat.bytes(state.done)) sur \(PBFormat.bytes(state.total))")
        case .opening, .passwordRequired: return String(localized: "Déchiffrement et vérification…")
        case .idle, .delivered, .packed, .linked, .received, .expired, .cancelled, .failed: return ""
        }
    }

    private var fraction: Double? {
        switch state.phase {
        case .tor: return Double(state.torPercent) / 100
        case .transferring: return state.fraction
        default: return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                if fraction == nil {
                    ProgressView().controlSize(.small)
                }
                Text(label)
                    .font(.headline)
                    .monospacedDigit()
            }
            if let fraction {
                ProgressView(value: fraction)
            }
        }
    }
}

private struct TransferStopButton: View {
    @ObservedObject var store: TransferStore
    let job: TransferStore.Job

    var body: some View {
        Button(role: .cancel) {
            store.stop(job)
        } label: {
            if store.stopping.contains(job) {
                Text("Arrêt…")
            } else {
                Text("Arrêter")
            }
        }
        .disabled(store.stopping.contains(job))
    }
}

/// End of a transfer: icon, title, explanation, what to do next.
private struct TransferOutcomeCard<Actions: View>: View {
    let title: String
    let message: String
    let symbol: String
    let tint: Color
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        Card(title: title, symbol: symbol, content: {
            VStack(alignment: .leading, spacing: 12) {
                Text(message)
                    .fixedSize(horizontal: false, vertical: true)
                actions()
            }
        }, tint: tint)
    }
}
