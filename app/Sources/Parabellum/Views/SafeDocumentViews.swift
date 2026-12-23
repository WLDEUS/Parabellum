import AppKit
import ParabellumKit
import SwiftUI
import UniformTypeIdentifiers

/// State of « Ouvrir un document suspect », shared so that leaving the screen keeps a running conversion.
///
/// The app never reads, previews or opens the source file: it only asks for its type, then hands the path
/// to the CLI, which converts it in an isolated process. Only the copy can be opened from here.
@MainActor
final class SafeDocumentStore: ObservableObject {
    static let shared = SafeDocumentStore()

    enum Phase {
        case idle
        /// Asked by a link or the Finder: waits for the click on « Convertir ».
        case pending(path: String)
        case converting(path: String)
        case done(SafeDocumentReport)
        case failed(path: String, message: String)
    }

    @Published private(set) var phase: Phase = .idle
    /// The window over the Analyse screen (closing it keeps a running conversion).
    @Published var isPresented = false

    var isConverting: Bool {
        if case .converting = phase { return true }
        return false
    }

    /// File chosen or dropped in the app: converted right away.
    func convert(_ path: String) {
        isPresented = true
        guard !isConverting, checkRegularFile(path) else { return }
        phase = .converting(path: path)
        Task {
            do {
                phase = .done(try await ParabellumCLI.convertDocument(path))
            } catch {
                phase = .failed(path: path, message: Self.message(for: error))
            }
        }
    }

    /// File named by a `parabellum://` link (any app or web page can open one): nothing runs without a click.
    func offer(_ path: String) {
        isPresented = true
        guard !isConverting else { return }
        guard checkRegularFile(path) else {
            // Without the path: a web page could put its own message there.
            if case .failed(_, let message) = phase { phase = .failed(path: "", message: message) }
            return
        }
        phase = .pending(path: path)
    }

    func reset() {
        guard !isConverting else { return }
        phase = .idle
    }

    /// File metadata only: the content is never read here.
    private func checkRegularFile(_ path: String) -> Bool {
        let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isRegularFileKey])
        if values?.isRegularFile == true { return true }
        let code = FileManager.default.fileExists(atPath: path) ? "not_regular" : "not_found"
        phase = .failed(path: path, message: Self.message(for: SafeDocumentError(code: code)))
        return false
    }

    private static func message(for error: Error) -> String {
        if let failure = error as? SafeDocumentError {
            return failure.localizedDescription
        }
        if let failure = error as? ParabellumCLI.Failure, case .notInstalled = failure {
            return failure.localizedDescription
        }
        return SafeDocumentError(code: "unknown").localizedDescription
    }
}

/// Row of the Analyse screen: opens the window below. The screen does not scroll, so the texts and the
/// result live in a sheet.
@MainActor
struct SafeDocumentRow: View {
    @ObservedObject private var store = SafeDocumentStore.shared

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "doc.badge.ellipsis")
                .font(.title2)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text("Ouvrir un document suspect").font(.headline)
                Text("Copie en images d'un PDF, faite dans un processus isolé")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if store.isConverting {
                ProgressView().controlSize(.small)
            }
            Button("Convertir un PDF…") {
                store.isPresented = true
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
        .sheet(isPresented: $store.isPresented) {
            VStack(alignment: .trailing, spacing: 14) {
                SafeDocumentCard()
                Button("Fermer") {
                    store.isPresented = false
                }
                .keyboardShortcut(.cancelAction)
            }
            .padding(20)
            .frame(width: 560)
        }
    }
}

/// Convert a suspicious PDF into an image-only copy.
@MainActor
struct SafeDocumentCard: View {
    @ObservedObject private var store = SafeDocumentStore.shared
    @State private var isDropTargeted = false

    var body: some View {
        Card(title: String(localized: "Ouvrir un document suspect"), symbol: "doc.badge.ellipsis") {
            VStack(alignment: .leading, spacing: 8) {
                Text("Parabellum fait une copie en images du PDF dans un processus isolé, sans réseau ni accès à tes fichiers ; tu lis la copie, pas l'original.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Label("Le risque baisse beaucoup, mais ne disparaît pas : le contenu peut rester trompeur (faux RIB, faux numéro).", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                phaseView
            }
        }
        .overlay {
            if isDropTargeted {
                RoundedRectangle(cornerRadius: Brand.Radius.card, style: .continuous)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard !store.isConverting, urls.count == 1, let url = urls.first, url.isFileURL else { return false }
            store.convert(url.path)
            return true
        } isTargeted: { targeted in
            isDropTargeted = targeted
        }
    }

    @ViewBuilder
    private var phaseView: some View {
        switch store.phase {
        case .idle:
            HStack {
                Button("Choisir un PDF…") {
                    pickDocument()
                }
                Text("ou glisse un seul fichier ici")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        case .pending(let path):
            pathText(path)
            HStack {
                Button("Convertir") {
                    store.convert(path)
                }
                Button("Annuler") {
                    store.reset()
                }
            }
        case .converting(let path):
            pathText(path)
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Conversion en cours, jusqu'à 3 minutes…")
                    .foregroundStyle(.secondary)
            }
        case .done(let report):
            resultView(report)
        case .failed(let path, let message):
            if !path.isEmpty {
                pathText(path)
            }
            Label(message, systemImage: "xmark.octagon.fill")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Choisir un PDF…") {
                    pickDocument()
                }
            }
        }
    }

    @ViewBuilder
    private func resultView(_ report: SafeDocumentReport) -> some View {
        Label("Copie créée : \(report.pages) page(s).", systemImage: "checkmark.circle.fill")
            .foregroundStyle(.green)
        pathText(report.output)
        if report.truncated {
            Label("Copie incomplète : \(report.pages) pages sur \(report.pagesTotal).", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
        if report.annotationsSkipped {
            Label("Les annotations et les champs de formulaire sont absents de la copie : une valeur saisie peut manquer.", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        Text("La copie perd les liens, la sélection du texte et la signature électronique.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        HStack {
            Button("Ouvrir la copie") {
                NSWorkspace.shared.open(URL(fileURLWithPath: report.output))
            }
            Button("Afficher dans le Finder") {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: report.output)])
            }
            Button("Autre document") {
                store.reset()
            }
        }
    }

    /// Path; line breaks, control and invisible formatting characters (right-to-left override…) are shown as
    /// « � » so that a file name cannot disguise itself.
    private func pathText(_ path: String) -> some View {
        var shown = String.UnicodeScalarView()
        for scalar in path.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .format, .control, .lineSeparator, .paragraphSeparator: shown.append("\u{FFFD}")
            default: shown.append(scalar)
            }
        }
        return Text(String(shown))
            .font(.caption.monospaced())
            .textSelection(.enabled)
            .lineLimit(3)
            .truncationMode(.middle)
    }

    private func pickDocument() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.pdf]
        panel.prompt = String(localized: "Convertir")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        store.convert(url.path)
    }
}
