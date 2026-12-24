import AppKit
import ParabellumKit
import SwiftUI

/// What the Finder asks for (right-click › Parabellum, Quick Actions / Services, double-click on a
/// `.coffre`): scan, clean metadata, encrypt a folder, open / lock an encrypted folder, delete for good.
///
/// Everything that destroys or encrypts goes through a window of this app that the user confirms: a
/// `parabellum://` link can come from any app or web page, so a link alone never deletes anything.
@MainActor
final class FinderActions: ObservableObject {
    static let shared = FinderActions()

    enum Screen: Identifiable, Equatable {
        case encrypt(URL)
        case unlock(URL, CoffreKeys.Keys, message: String?)

        var id: String {
            switch self {
            case .encrypt(let url): return "encrypt:" + url.path
            case .unlock(let url, _, _): return "unlock:" + url.path
            }
        }
    }

    @Published var screen: Screen?
    private var panel: NSPanel?
    private var model: AppModel { AppModel.shared }

    // MARK: - Entry points

    func scan(_ urls: [URL]) async {
        guard !urls.isEmpty else { return }
        model.showMainWindow(section: .scan)
        await model.startScan(paths: urls.map(\.path))
    }

    /// Fills in the « Ouvrir un document suspect » card; the conversion waits for the user's click.
    func openSafeDocument(_ url: URL) {
        model.showMainWindow(section: .scan)
        SafeDocumentStore.shared.offer(url.path)
    }

    /// Cleaned copies next to the originals, then shown in the Finder.
    func cleanMetadata(_ urls: [URL]) async {
        let files = urls.filter { !$0.hasDirectoryPath }
        guard !files.isEmpty else {
            notify(String(localized: "Choisissez des fichiers (photos, PDF, documents) : les dossiers ne sont pas nettoyés."), isError: true)
            return
        }
        let reports = await model.cleanMetadata(urls: files)
        let outputs = reports.compactMap(\.output).map { URL(fileURLWithPath: $0) }
        let failed = reports.filter { $0.error != nil }
        let incomplete = reports.filter(\.isIncomplete)
        if !outputs.isEmpty {
            NSWorkspace.shared.activateFileViewerSelecting(outputs)
        }
        if let first = incomplete.first, failed.isEmpty {
            let name = (first.input as NSString).lastPathComponent
            notify(String(localized: "\(outputs.count) copie(s) créée(s), dont \(incomplete.count) au nettoyage incomplet. Dans « \(name) », il peut rester : \(first.remaining.joined(separator: ", "))."), isError: true)
        } else if failed.isEmpty {
            notify(String(localized: "\(outputs.count) copie(s) sans métadonnées créée(s) à côté des originaux."), isError: false)
        } else {
            notify(String(localized: "\(outputs.count - incomplete.count) fichier(s) nettoyé(s), \(incomplete.count) incomplet(s), \(failed.count) en échec : \(failed[0].error ?? "")"), isError: true)
        }
    }

    /// A folder or a regular file (not a link, not an encrypted folder already).
    func encrypt(_ url: URL) {
        let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])
        let usable = values.map { $0.isSymbolicLink != true && ($0.isDirectory == true || $0.isRegularFile == true) } ?? false
        guard usable, !CoffrePackage.isPackage(url) else {
            notify(String(localized: "Choisissez un dossier ou un fichier à chiffrer."), isError: true)
            return
        }
        present(.encrypt(url))
    }

    /// Dry run then the usual confirmation (in the Coffre section), with the snapshot option.
    func shred(_ urls: [URL]) async {
        guard !urls.isEmpty else { return }
        model.showMainWindow(section: .vault)
        // Only reached from a link, a Service or the Finder menu: another app asked.
        await model.vault.prepareShred(urls: urls, requestedByOtherApp: true)
    }

    /// Touch ID first when this folder has it, else the password / key file window.
    /// `fromOutside`: asked by the Finder or another app (double-click, `open x.coffre`, a
    /// `parabellum://coffre/open` link), not by a click in this app. Touch ID then waits for an in-app
    /// confirmation naming the folder: any process can trigger the genuine prompt otherwise, and the
    /// mounted folder is readable by every process of the user (audit APP-4).
    func openCoffre(_ url: URL, fromOutside: Bool = false) async {
        guard CoffrePackage.isPackage(url) else { return }
        let location = CoffrePackage.location(url)
        if let status = try? await VaultCLI.status(location, recent: 0), status.mounted, let mount = status.mountPoint {
            NSWorkspace.shared.open(URL(fileURLWithPath: mount))
            return
        }
        let keys = CoffreKeys.load(package: url)
        var message: String?
        if keys.hasTouchID, fromOutside, !confirmOutsideOpen(url) {
            return
        }
        if keys.hasTouchID {
            do {
                let password = try await CoffreKeys.passwordWithTouchID(
                    from: keys,
                    reason: String(localized: "ouvrir le dossier chiffré « \(url.deletingPathExtension().lastPathComponent) »")
                )
                if await attach(url, password: password) { return }
                message = String(localized: "Le mot de passe enregistré pour Touch ID ne fonctionne plus : saisissez-le.")
            } catch CoffreKeys.Failure.cancelled {
                message = nil
            } catch {
                message = error.localizedDescription
            }
        }
        present(.unlock(url, keys, message: message))
    }

    private func confirmOutsideOpen(_ url: URL) -> Bool {
        NSApp.activate()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Ouvrir le dossier chiffré « \(url.deletingPathExtension().lastPathComponent) » ?")
        alert.informativeText = String(localized: "L'ouverture vient du Finder ou d'une autre app. Une fois ouvert, son contenu est lisible par les apps de votre session. Si vous n'avez pas demandé à l'ouvrir, annulez.")
        alert.addButton(withTitle: String(localized: "Ouvrir avec Touch ID"))
        alert.addButton(withTitle: String(localized: "Annuler"))
        return alert.runModal() == .alertFirstButtonReturn
    }

    func lockCoffre(_ url: URL) async {
        let result = await model.perform("coffre-lock") {
            try await VaultCLI.detach(CoffrePackage.location(url), force: false)
        }
        if result != nil {
            notify(String(localized: "Dossier chiffré verrouillé : \(url.deletingPathExtension().lastPathComponent)"), isError: false)
        }
    }

    // MARK: - Work behind the windows

    /// Unlocks and shows the folder. False on a wrong password (the window says so).
    func attach(_ url: URL, password: String) async -> Bool {
        do {
            let status = try await VaultCLI.attach(CoffrePackage.location(url), password: password)
            if let mount = status.mountPoint {
                NSWorkspace.shared.open(URL(fileURLWithPath: mount))
            }
            return true
        } catch let error as VaultCLIError where error.isBadPassword {
            return false
        } catch {
            notify(error.localizedDescription, isError: true)
            return true
        }
    }

    /// A key file stored next to the encrypted package (same folder, or inside what is encrypted) opens
    /// it for anyone who finds the folder: refused.
    nonisolated static func keyFileBesidePackage(_ destination: URL, source: URL) -> Bool {
        let dest = destination.standardizedFileURL.resolvingSymlinksInPath()
        let src = source.standardizedFileURL.resolvingSymlinksInPath()
        let packageFolder = src.deletingLastPathComponent()
        return dest.deletingLastPathComponent().path == packageFolder.path
            || dest.path.hasPrefix(src.path + "/")
    }

    struct EncryptOptions {
        var password: String
        var touchID: Bool
        var keyFileDestination: URL?
        var deleteOriginal: Bool
    }

    /// Encrypts, adds the chosen ways in, then hands the original to « Supprimer définitivement ».
    /// Returns an error message to show in the window, nil when done.
    func runEncryption(_ source: URL, _ options: EncryptOptions) async -> String? {
        let result: FolderEncryption
        do {
            result = try await VaultCLI.encryptFolder(source: source.path, password: options.password)
        } catch {
            return error.localizedDescription
        }
        let package = URL(fileURLWithPath: result.package)
        var keys = CoffreKeys.Keys()
        var warnings: [String] = []
        if options.touchID {
            do {
                keys.slots.append(try CoffreKeys.touchIDSlot(password: options.password))
            } catch {
                warnings.append(String(localized: "Touch ID non ajouté : \(error.localizedDescription)"))
            }
        }
        if let destination = options.keyFileDestination {
            let keyFile = CoffreKeys.newKeyFile()
            do {
                // `.atomic` and `.withoutOverwriting` cannot be combined (the write always failed):
                // created exclusively, never replacing an existing file (audit APP-8).
                try keyFile.write(to: destination, options: [.withoutOverwriting])
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
                keys.slots.append(try CoffreKeys.keyFileSlot(password: options.password, keyFile: keyFile))
            } catch {
                warnings.append(String(localized: "Fichier clé non créé : \(error.localizedDescription)"))
            }
        }
        if !keys.slots.isEmpty {
            do {
                try CoffreKeys.save(keys, package: package)
            } catch {
                warnings.append(String(localized: "Accès sans mot de passe non enregistrés : \(error.localizedDescription)"))
            }
        }
        close()
        NSWorkspace.shared.activateFileViewerSelecting([package])
        let summary = String(localized: "Dossier chiffré : \(package.lastPathComponent) (\(result.files) fichier(s) vérifié(s)).")
        notify(([summary] + warnings).joined(separator: " "), isError: !warnings.isEmpty)
        if options.deleteOriginal {
            model.showMainWindow(section: .vault)
            await model.vault.prepareShred(urls: [source], source: .originals)
        }
        return nil
    }

    // MARK: - Window

    func present(_ screen: Screen) {
        self.screen = screen
        let panel = self.panel ?? makePanel()
        self.panel = panel
        switch screen {
        case .encrypt(let url):
            let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? url.hasDirectoryPath
            panel.title = isDir
                ? String(localized: "Chiffrer un dossier")
                : String(localized: "Chiffrer un fichier")
        case .unlock: panel.title = String(localized: "Ouvrir un dossier chiffré")
        }
        panel.center()
        NSApp.activate()
        panel.makeKeyAndOrderFront(nil)
    }

    func close() {
        screen = nil
        panel?.orderOut(nil)
    }

    private func makePanel() -> NSPanel {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 480, height: 420),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.contentView = NSHostingView(rootView: FinderActionsRoot(actions: self))
        return panel
    }

    /// Banner in the app plus a notification: the Finder is usually in front.
    private func notify(_ message: String, isError: Bool) {
        model.banner = Banner(message: message, isError: isError)
        let notifications = model.notifications
        Task { await notifications.postMessage(title: "Parabellum", body: message) }
    }
}
