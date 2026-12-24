import AppKit
import Foundation
import ParabellumKit

/// VPN, behaviour guard and privacy actions. Same pattern as AppModel: one request per method, errors
/// become a banner, administrator approval asked by `call` when the command needs it.
extension AppModel {
    // MARK: - VPN & networks

    func loadVpnStatus() async {
        await fetch("vpn-status", .vpnStatus, as: VpnStatus.self) { status in
            if self.vpnStatus != status {
                self.vpnStatus = status
            }
        }
    }

    /// Status and networks in parallel, then the external services when relevant.
    func loadVpn() async {
        await concurrently(
            { await self.loadVpnStatus() },
            { await self.loadNetworks() }
        )
        if wantsExternalVpnServices {
            await loadExternalVpnServices()
        }
    }

    func loadNetworks() async {
        await fetch("networks", .listNetworks, as: [NetworkInfo].self) { list in
            if self.networks != list {
                self.networks = list
            }
        }
    }

    func loadExternalVpnServices() async {
        await fetch("vpn-services", .vpnListServices, as: [ExternalVpnService].self) { list in
            if self.externalVpnServices != list {
                self.externalVpnServices = list
            }
        }
    }

    func vpnConnect() async {
        let status = await perform("vpn-connect") {
            try await self.call(.vpnConnect, as: VpnStatus.self, timeout: 60)
        }
        if let status {
            vpnStatus = status
            if status.state == .error, let message = status.message {
                banner = Banner(message: message, isError: true)
            }
        }
    }

    func vpnDisconnect() async {
        let status = await perform("vpn-disconnect") {
            try await self.call(.vpnDisconnect, as: VpnStatus.self, timeout: 60)
        }
        if let status {
            vpnStatus = status
        }
    }

    /// Imports a share link / subscription / WireGuard `.conf`. Returns true on success.
    @discardableResult
    func importVpnProfile(_ text: String) async -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let info = await perform("vpn-import") {
            try await self.call(.vpnImportProfile(profile: trimmed), as: VpnProfileInfo.self, timeout: 60)
        }
        guard let info else { return false }
        banner = Banner(message: String(localized: "Profil importé : \(info.name) (\(info.protocolName), \(info.server):\(info.port))."), isError: false)
        await loadVpnStatus()
        return true
    }

    /// NSOpenPanel → WireGuard `.conf` (or a text file holding links) → import.
    func pickAndImportVpnFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = String(localized: "Importer")
        panel.message = String(localized: "Fichier WireGuard (.conf) ou fichier texte contenant un lien de partage")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= 1_000_000, let text = try? String(contentsOf: url, encoding: .utf8) else {
            banner = Banner(message: String(localized: "Fichier illisible ou trop gros (1 Mo maximum)."), isError: true)
            return
        }
        Task { await importVpnProfile(text) }
    }

    func removeVpnProfile() async {
        let done: Void? = await perform("vpn-remove") {
            try await self.callVoid(.vpnRemoveProfile)
        }
        if done != nil {
            banner = Banner(message: String(localized: "Profil VPN supprimé."), isError: false)
            await loadVpnStatus()
        }
    }

    func runLeakTest() async {
        let result = await perform("vpn-leak") {
            try await self.call(.vpnLeakTest, as: LeakTestResult.self, timeout: 90)
        }
        if let result {
            banner = Banner(
                message: result.ok ? String(localized: "Test de fuite réussi : aucune fuite détectée.") : String(localized: "Test de fuite : au moins un point à corriger (détails dans la section VPN)."),
                isError: !result.ok
            )
            await loadVpnStatus()
        }
    }

    func setNetworkTrust(_ id: String, trusted: Bool) async {
        let updated = await perform("network-\(id)") {
            try await self.call(.setNetworkTrust(networkId: id, trusted: trusted), as: NetworkInfo.self)
        }
        if let updated {
            upsert(updated, into: &networks, atTop: false)
            await loadVpnStatus()
            await loadConfig()
        }
    }

    // MARK: - Behaviour guard & snapshots

    /// Guard status and snapshots in parallel (the snapshot list runs `tmutil` in the daemon).
    func loadGuard() async {
        await concurrently(
            { await self.loadGuardStatus() },
            { await self.loadSnapshots() }
        )
    }

    func loadGuardStatus() async {
        await fetch("guard", .guardStatus, as: GuardStatus.self) { status in
            if self.guardStatus != status {
                self.guardStatus = status
            }
        }
    }

    func loadSnapshots() async {
        await fetch("snapshots", .listSnapshots, as: [SnapshotInfo].self, timeout: 60) { list in
            if self.snapshots != list {
                self.snapshots = list
            }
        }
    }

    func createSnapshot() async {
        let snapshot = await perform("snapshot-create") {
            try await self.call(.createSnapshot, as: SnapshotInfo.self, timeout: 120)
        }
        if let snapshot {
            banner = Banner(message: String(localized: "Instantané créé : \(snapshot.name)"), isError: false)
            await loadGuard()
        }
    }

    /// Picks a file or folder of the home folder, then copies its version from `snapshot` next to it
    /// (`~/Parabellum-Restauration/…`, nothing is overwritten).
    func pickAndRestore(from snapshot: SnapshotInfo) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser
        panel.prompt = String(localized: "Restaurer")
        panel.message = String(localized: "Fichier ou dossier de ton dossier personnel à récupérer tel qu'il était dans l'instantané")
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let path = url.path
        Task { await restore(path: path, from: snapshot) }
    }

    func restore(path: String, from snapshot: SnapshotInfo) async {
        let restored = await perform("snapshot-restore") {
            try await self.call(.restoreFromSnapshot(snapshot: snapshot.name, path: path), as: RestoredTo.self, timeout: 1900)
        }
        if let restored {
            banner = Banner(message: String(localized: "Copie restaurée : \(restored.restoredTo)"), isError: false)
            revealInFinder(restored.restoredTo)
        }
    }

    // MARK: - Privacy

    /// The five privacy lists in parallel (`onlyStale`: skip what is fresh or already loading).
    func loadPrivacy(onlyStale: Bool = false) async {
        func due(_ key: String) -> Bool {
            !onlyStale || (needsRefresh(key) && !isBusy(key))
        }
        let summary = due("privacy"), profile = due("privacy-profile"), brokers = due("brokers")
        let breaches = due("breaches"), aliases = due("aliases"), mailAgent = due("mail-agent")
        let visibility = due("visibility")
        await concurrently(
            { if summary { await self.loadRemovalRequests() } },
            {
                guard profile else { return }
                await self.fetch("privacy-profile", .privacyGetProfile(reveal: false), as: IdentityProfile.self) { value in
                    if self.identity != value {
                        self.identity = value
                    }
                }
            },
            {
                guard brokers else { return }
                await self.fetch("brokers", .privacyListBrokers, as: [BrokerInfo].self) { list in
                    if self.brokers != list {
                        self.brokers = list
                    }
                }
            },
            {
                guard breaches else { return }
                await self.fetch("breaches", .breachList, as: [BreachFinding].self) { list in
                    if self.breaches != list {
                        self.breaches = list
                    }
                }
            },
            { if visibility { await self.loadVisibility() } },
            {
                guard aliases else { return }
                await self.fetch("aliases", .aliasList, as: [EmailAlias].self) { list in
                    if self.emailAliases != list {
                        self.emailAliases = list
                    }
                }
            },
            {
                guard mailAgent, self.config?.mailAgent.enabled == true else { return }
                await self.fetch("mail-agent", .mailAgentStatus, as: MailAgentStatus.self) { value in
                    if self.mailAgent != value {
                        self.mailAgent = value
                    }
                }
            }
        )
    }

    /// Ask the mail agent to run at the next idle moment.
    func runMailAgentNow() async {
        let value = await perform("mail-agent-run") {
            try await self.call(.mailAgentRun, as: MailAgentStatus.self)
        }
        if let value {
            mailAgent = value
            banner = Banner(message: String(localized: "L'agent lira la boîte RGPD au prochain moment d'inactivité du Mac."), isError: false)
        }
    }

    /// Run the mail agent right away (Mac in use, battery included), then follow the run until it ends.
    func runMailAgentImmediately() async {
        let value = await perform("mail-agent-run-now") {
            try await self.call(.mailAgentRunNow, as: MailAgentStatus.self)
        }
        guard let value else { return }
        mailAgent = value
        banner = Banner(
            message: String(localized: "L'agent lit la boîte RGPD maintenant. Au premier passage, Ollama et le modèle (≈ 2,5 Go) sont téléchargés."),
            isError: false
        )
        // Follow the run: status every 5 s while it runs (at most 30 min).
        for _ in 0 ..< 360 {
            try? await Task.sleep(nanoseconds: 5 * 1_000_000_000)
            await fetch("mail-agent", .mailAgentStatus, as: MailAgentStatus.self) { value in
                if self.mailAgent != value {
                    self.mailAgent = value
                }
            }
            if mailAgent?.state != .running { break }
        }
        await refresh(section: .privacy, force: true)
    }

    /// Folder of the Obsidian notes (`~/…` expanded for the current user), if configured.
    var mailAgentNotesFolder: URL? {
        guard let dir = config?.mailAgent.notesDir, dir.hasPrefix("~/") else { return nil }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(String(dir.dropFirst(2)), isDirectory: true)
    }

    /// GDPR summary + requests (one key: they are shown together).
    func loadRemovalRequests() async {
        await fetch("privacy", { () async throws -> (summary: RemovalSummary, requests: [RemovalRequest]) in
            async let summary = self.call(.privacySummary, as: RemovalSummary.self)
            async let requests = self.call(.privacyListRequests, as: [RemovalRequest].self)
            return (summary: try await summary, requests: try await requests)
        }, apply: { loaded in
            if self.removalSummary != loaded.summary {
                self.removalSummary = loaded.summary
            }
            if self.removalRequests != loaded.requests {
                self.removalRequests = loaded.requests
            }
        })
    }

    /// Identity in clear (administrator approval) for editing.
    func revealIdentity() async -> IdentityProfile? {
        await perform("privacy-reveal") {
            try await self.call(.privacyGetProfile(reveal: true), as: IdentityProfile.self)
        }
    }

    @discardableResult
    func saveIdentity(_ profile: IdentityProfile) async -> Bool {
        let saved = await perform("privacy-save") {
            try await self.call(.privacySetProfile(profile), as: IdentityProfile.self)
        }
        guard let saved else { return false }
        identity = saved
        banner = Banner(message: String(localized: "Identité enregistrée (stockée par le service, lisible par root uniquement)."), isError: false)
        return true
    }

    func startRemoval(brokerIds: [String]? = nil) async {
        let summary = await perform("privacy-start") {
            try await self.call(.privacyStartRemoval(brokerIds: brokerIds), as: RemovalSummary.self)
        }
        if let summary {
            removalSummary = summary
            banner = Banner(message: String(localized: "\(summary.queued) demande(s) d'effacement en file d'attente sur \(summary.total)."), isError: false)
            await loadPrivacy()
        }
    }

    func updateRequest(_ request: RemovalRequest, status: RemovalStatus, note: String? = nil) async {
        let updated = await perform("request-\(request.id)") {
            try await self.call(.privacyUpdateRequest(requestId: request.id, status: status, note: note), as: RemovalRequest.self)
        }
        if let updated {
            upsert(updated, into: &removalRequests, atTop: false)
            await perform("privacy-summary", quiet: true) {
                self.removalSummary = try await self.call(.privacySummary, as: RemovalSummary.self)
            }
        }
    }

    /// Folder where the `.eml` drafts are written (the user's own Downloads).
    static var draftsFolder: URL {
        let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
        return downloads.appendingPathComponent("Parabellum-RGPD", isDirectory: true)
    }

    /// Writes the email of one request as an `.eml` and opens it in Mail (new message ready to send).
    func openDraft(for request: RemovalRequest) async {
        guard let url = await writeDraft(for: request) else { return }
        NSWorkspace.shared.open(url)
        banner = Banner(message: String(localized: "E-mail ouvert dans Mail. Envoie-le, puis marque la demande comme envoyée."), isError: false)
        await loadPrivacy()
    }

    /// Writes every pending email (first letters and reminders) into the drafts folder and shows it.
    func writeAllDrafts() async {
        let pending = removalRequests.filter { request in
            request.canDraft && (request.status == .queued || request.status == .draftReady || request.isOverdue())
        }
        guard !pending.isEmpty else {
            banner = Banner(message: String(localized: "Aucun e-mail à préparer pour l'instant."), isError: false)
            return
        }
        var written = 0
        for request in pending {
            if await writeDraft(for: request) != nil {
                written += 1
            } else {
                break
            }
        }
        if written > 0 {
            NSWorkspace.shared.open(Self.draftsFolder)
            banner = Banner(
                message: String(localized: "\(written) e-mail(s) prêts dans Téléchargements › Parabellum-RGPD : ouvre chacun dans Mail et envoie-le, puis marque les demandes comme envoyées."),
                isError: false
            )
        }
        await loadPrivacy()
    }

    private func writeDraft(for request: RemovalRequest) async -> URL? {
        let draft = await perform("draft-\(request.id)") {
            try await self.call(.privacyDraft(requestId: request.id), as: MailDraft.self)
        }
        guard let draft else { return nil }
        let folder = Self.draftsFolder
        let file = folder.appendingPathComponent(MailDraft.fileName(brokerName: request.brokerName, requestId: request.id))
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try draft.emlData().write(to: file, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            return file
        } catch {
            report(error)
            return nil
        }
    }

    func complaint(for request: RemovalRequest) async -> ComplaintDraft? {
        await perform("complaint-\(request.id)") {
            try await self.call(.privacyComplaint(requestId: request.id), as: ComplaintDraft.self)
        }
    }

    /// Computed by the daemon from what it already knows: cheap, nothing leaves the Mac.
    func loadVisibility() async {
        await fetch("visibility", .visibilityReport, as: VisibilityReport.self) { value in
            if self.visibility != value {
                self.visibility = value
            }
        }
    }

    func setBreach(_ finding: BreachFinding, handled: Bool) async {
        let list = await perform("breach-handled-\(finding.id)") {
            try await self.call(
                .breachSetHandled(email: finding.email, breach: finding.breach, handled: handled),
                as: [BreachFinding].self
            )
        }
        if let list {
            breaches = list
        }
    }

    func checkBreachesNow() async {
        let list = await perform("breach-check") {
            try await self.call(.breachCheckNow, as: [BreachFinding].self, timeout: 120)
        }
        if let list {
            breaches = list
            let fresh = list.filter { $0.new }.count
            banner = Banner(
                message: fresh > 0 ? String(localized: "\(fresh) nouvelle(s) fuite(s) trouvée(s).") : String(localized: "Aucune nouvelle fuite pour tes adresses."),
                isError: fresh > 0
            )
        }
    }

    func createAlias(label: String) async -> EmailAlias? {
        let alias = await perform("alias-create") {
            try await self.call(.aliasCreate(label: label), as: EmailAlias.self, timeout: 60)
        }
        if let alias {
            upsert(alias, into: &emailAliases)
            copyToPasteboard(alias.email)
            banner = Banner(message: String(localized: "Alias créé et copié : \(alias.email)"), isError: false)
        }
        return alias
    }

    // MARK: - Local tools (as the user)

    func cleanMetadata(urls: [URL]) async -> [CleanReport] {
        let paths = urls.map(\.path)
        guard !paths.isEmpty else { return [] }
        let reports = await perform("metadata") {
            try await ParabellumCLI.cleanMetadata(paths)
        }
        return reports ?? []
    }

    func checkPassword(_ password: String) async -> Int? {
        await perform("pwned") {
            try await PwnedPasswords.check(password)
        }
    }

    func checkPasswordExport(url: URL) async -> [LeakedPasswordEntry]? {
        await perform("pwned-csv") {
            try await ParabellumCLI.checkPasswordExport(url.path)
        }
    }
}
