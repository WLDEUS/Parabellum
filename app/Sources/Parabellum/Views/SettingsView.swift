import ParabellumKit
import SwiftUI
import UserNotifications

/// Form bound to a local copy of `Config`; "Enregistrer" sends `set_config` (unknown keys preserved).
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var draft = Config()
    @State private var loaded = false
    @State private var saving = false

    private var isDirty: Bool {
        guard let config = model.config else { return false }
        return draft != Self.normalized(config)
    }

    var body: some View {
        VStack(spacing: 0) {
            if loaded {
                Form {
                    LanguageSettingsSection()
                    scanSection
                    finderSection
                    fullScanSection
                    dailyReportSection
                    realtimeSection
                    mlSection
                    dnsSection
                    devicesSection
                    persistenceSection
                    updatesSection
                    energySection
                    securitySection
                    Group {
                        vpnSection
                        guardSection
                        networkGuardSection
                        dataRemovalSection
                        mailAgentSection
                        breachSection
                        aliasesSection
                    }
                    privacySection
                    notificationsSection
                    // Intelligence
                    intelligenceSection
                    // Local network & permissions audit
                    Group {
                        lanSection
                        permissionsAuditSection
                    }
                    // Travel mode & shortcuts
                    Group {
                        TravelSettingsSection(travel: $draft.travel)
                        ShortcutsSettingsSection()
                        PanicSettingsSection(store: model.panic)
                    }
                }
                .formStyle(.grouped)
                Divider()
                bottomBar
            } else if model.isFirstLoad("config") {
                ProgressView("Chargement des réglages…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView {
                    Label("Réglages indisponibles", systemImage: "gearshape")
                } description: {
                    Text("Le service Parabellum n'a pas renvoyé la configuration.")
                } actions: {
                    Button("Réessayer") {
                        Task { await model.refresh(section: .settings, force: true) }
                    }
                    .disabled(model.isBusy("config"))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle("Réglages")
        .onAppear {
            // The cached configuration shows at once; a stale one is reloaded in the background.
            if !loaded {
                resetDraft()
            }
            model.revalidateSection(.settings)
        }
        .onChange(of: model.config) { oldValue, _ in
            // Follow a configuration reloaded in the background unless the user is editing (draft no longer
            // equal to what was shown).
            let untouched = oldValue.map { draft == Self.normalized($0) } ?? true
            if !loaded || untouched {
                resetDraft()
            }
        }
    }

    /// The draft shown for `config` (an unknown minimum severity is shown as the default).
    private static func normalized(_ config: Config) -> Config {
        var copy = config
        if copy.notifications.minSeverity == .unknown {
            copy.notifications.minSeverity = .medium
        }
        return copy
    }

    private func resetDraft() {
        guard let config = model.config else { return }
        draft = Self.normalized(config)
        loaded = true
    }

    private var bottomBar: some View {
        HStack {
            let errors = draft.validationErrors()
            if let first = errors.first {
                Label(first, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            } else if isDirty {
                Text("Modifications non enregistrées").foregroundStyle(.secondary)
            }
            Spacer()
            Button("Annuler") {
                resetDraft()
            }
            .disabled(!isDirty || saving)
            Button {
                saving = true
                let toSave = draft
                Task {
                    if await model.saveConfig(toSave) {
                        resetDraft()
                    }
                    saving = false
                }
            } label: {
                Label("Enregistrer", systemImage: "lock.fill")
            }
            .help("Enregistrer demande une autorisation administrateur")
            .keyboardShortcut("s", modifiers: .command)
            .buttonStyle(.borderedProminent)
            .disabled(!isDirty || saving || !errors.isEmpty)
        }
        .padding(12)
    }

    // MARK: Sections

    private var scanSection: some View {
        Section {
            Toggle("Utiliser ClamAV pour les analyses manuelles et des volumes", isOn: $draft.scan.clamavOnDemand)
            Stepper(value: $draft.scan.threads, in: 0...ScanConfig.maxThreads) {
                LabeledContent(
                    "Analyse en parallèle",
                    value: draft.scan.threads == 0
                        ? String(localized: "automatique")
                        : String(localized: "\(draft.scan.threads) fil(s)")
                )
            }
            Toggle("Utiliser aussi ClamAV en temps réel", isOn: $draft.scan.clamavRealtime)
            Picker("Moteur ClamAV", selection: $draft.scan.clamavEngine) {
                Text("clamd à la demande (rapide, ~1 Go pendant les analyses)").tag("clamd")
                Text("clamscan (léger, recharge la base à chaque lot)").tag("clamscan")
            }
            if draft.scan.clamavEngine == "clamd" {
                Stepper(value: $draft.scan.clamdIdleMinutes, in: 1...240) {
                    LabeledContent("Décharger clamd après", value: String(localized: "\(draft.scan.clamdIdleMinutes) min d'inactivité"))
                }
            }
            Picker("Isolation de l'analyse", selection: $draft.scan.isolation) {
                Text("Bac à sable (recommandé)").tag("sandbox")
                Text("Processus non privilégié seulement").tag("user")
                Text("Dans le daemon root (ancien mode)").tag("off")
            }
            if let s = model.status, !s.scanIsolation.isEmpty {
                LabeledContent("Isolation active", value: isolationLabel(s.scanIsolation))
                    .foregroundStyle(s.scanIsolation == draft.scan.isolation ? Color.secondary : Color.orange)
            }
            Toggle("Analyser le contenu des DMG (montage en lecture seule)", isOn: $draft.scan.mountDmg)
            Toggle("Analyser le contenu des PKG (scripts et charge utile)", isOn: $draft.scan.expandPkg)
            Stepper(value: $draft.scan.maxFileSizeMb, in: 1...4096, step: 10) {
                LabeledContent("Taille max. analysée", value: String(localized: "\(draft.scan.maxFileSizeMb) Mo"))
            }
            Stepper(value: $draft.scan.archiveMaxDepth, in: 0...10) {
                LabeledContent("Archives imbriquées (profondeur)", value: "\(draft.scan.archiveMaxDepth)")
            }
            Stepper(value: $draft.scan.archiveMaxTotalMb, in: 16...16_384, step: 64) {
                LabeledContent("Décompression max. par archive", value: String(localized: "\(draft.scan.archiveMaxTotalMb) Mo"))
            }
            Stepper(value: $draft.scan.archiveMaxEntries, in: 100...1_000_000, step: 1000) {
                LabeledContent("Entrées max. par archive", value: PBFormat.count(draft.scan.archiveMaxEntries))
            }
            StringListEditor(title: String(localized: "Dossiers surveillés (~ = ton dossier personnel)"), placeholder: "~/Downloads", items: $draft.scan.watchPaths)
            StringListEditor(title: String(localized: "Exclusions (préfixes de chemin)"), placeholder: "~/Projets/vm", items: $draft.scan.excludePaths)
            StringListEditor(title: String(localized: "Dossiers ignorés en temps réel (noms)"), placeholder: "node_modules", items: $draft.scan.watchSkipDirs)
        } header: {
            Text("Analyse")
        } footer: {
            Text("Au-delà de la taille max., les fichiers sont seulement hachés. Les limites d'archives protègent contre les bombes de décompression. Isolation : les fichiers sont ouverts, décompressés et analysés par un processus à tes droits (jamais root), sans réseau ni écriture hors de son dossier temporaire. $TMPDIR = ton dossier temporaire ; dans les dossiers temporaires, seuls les exécutables, scripts, archives et installeurs sont analysés.")
        }
    }

    private func isolationLabel(_ mode: String) -> String {
        switch mode {
        case "sandbox": return String(localized: "bac à sable")
        case "user": return String(localized: "non privilégiée, sans bac à sable")
        default: return String(localized: "dans le daemon root")
        }
    }

    private var finderSection: some View {
        Section {
            FinderExtensionStatusView()
        } header: {
            Text("Finder")
        } footer: {
            Text("Clic droit sur un fichier ou un dossier › Parabellum : analyser, supprimer les métadonnées, chiffrer, supprimer définitivement. Les mêmes actions sont aussi dans Clic droit › Services.")
        }
    }

    private var fullScanSection: some View {
        Section {
            Toggle("Analyse complète automatique", isOn: $draft.fullScan.auto)
            Group {
                Stepper(value: $draft.fullScan.intervalDays, in: 1...FullScanConfig.maxIntervalDays) {
                    LabeledContent("Au plus tous les", value: String(localized: "\(draft.fullScan.intervalDays) jour(s)"))
                }
                Stepper(value: $draft.fullScan.idleMinutes, in: 0...FullScanConfig.maxIdleMinutes, step: 5) {
                    LabeledContent(
                        "Démarrer après une inactivité de",
                        value: draft.fullScan.idleMinutes == 0
                            ? String(localized: "aucune condition")
                            : String(localized: "\(draft.fullScan.idleMinutes) min")
                    )
                }
                Toggle("Seulement sur secteur", isOn: $draft.fullScan.requireAcPower)
            }
            .disabled(!draft.fullScan.auto)
            Toggle("Inclure les volumes externes montés", isOn: $draft.fullScan.externalVolumes)
            Toggle(
                draft.scan.clamavEngine == "clamd"
                    ? String(localized: "Utiliser ClamAV")
                    : String(localized: "Utiliser ClamAV (beaucoup plus lent sur un disque entier avec clamscan)"),
                isOn: $draft.fullScan.clamav
            )
        } header: {
            Text("Analyse complète")
        } footer: {
            Text("Tout le disque de démarrage sauf le volume système scellé d'Apple ; les fichiers iCloud non téléchargés sont ignorés plutôt que rapatriés. L'analyse automatique tourne en basse priorité et continue quand tu reprends le Mac. Une analyse automatique annulée n'est pas relancée avant le lendemain ; une analyse complète manuelle repousse la suivante.")
        }
    }

    private var dailyReportSection: some View {
        Section {
            Toggle("Rapport du jour", isOn: $draft.dailyReport.enabled)
            Group {
                Stepper(value: $draft.dailyReport.hour, in: 0...23) {
                    LabeledContent("Préparé à partir de", value: String(localized: "\(draft.dailyReport.hour) h"))
                }
                Toggle("Notification avec les points clés", isOn: $draft.dailyReport.notify)
                Toggle("Résumé rédigé par le modèle local", isOn: $draft.dailyReport.aiSummary)
            }
            .disabled(!draft.dailyReport.enabled)
        } header: {
            Text("Rapport du jour")
        } footer: {
            Text("Le verdict et les points clés sont calculés par Parabellum. Le modèle local (le même que l'agent courrier, installé au premier usage) ne fait que les reformuler, quand le Mac est inactif sur secteur ; il ne reçoit que des compteurs, jamais de noms de fichiers. Rien ne quitte le Mac.")
        }
    }

    private var realtimeSection: some View {
        Section {
            Toggle("Protection temps réel", isOn: $draft.realtime.enabled)
            Group {
                Toggle("FSEvents (dossiers surveillés)", isOn: $draft.realtime.fsevents)
                Toggle("eslogger (Endpoint Security, observation)", isOn: $draft.realtime.eslogger)
                Toggle("Analyser les exécutables à leur lancement", isOn: $draft.realtime.scanOnExec)
                Toggle("Quarantaine automatique des fichiers malveillants", isOn: $draft.realtime.autoQuarantine)
                Toggle("Tuer immédiatement un processus malveillant détecté au lancement", isOn: $draft.realtime.killMaliciousProcesses)
            }
            .disabled(!draft.realtime.enabled)
        } header: {
            Text("Temps réel")
        } footer: {
            Text("Sans entitlement Endpoint Security, Parabellum ne peut pas bloquer avant l'exécution : il détecte, met en quarantaine et peut tuer le processus juste après son lancement (jamais sur un verdict ML seul ni pour un binaire Apple).")
        }
    }

    private var mlSection: some View {
        Section {
            Toggle("Classifieur ML sur les exécutables Mach-O", isOn: $draft.ml.enabled)
            Toggle("Seulement les binaires non signés, ad hoc ou non notarisés", isOn: $draft.ml.onlyUntrusted)
                .disabled(!draft.ml.enabled)
            LabeledContent("Seuil « suspect »") {
                HStack {
                    Slider(value: $draft.ml.suspiciousThreshold, in: 0.5...0.99, step: 0.01)
                        .frame(maxWidth: 240)
                    Text(String(format: "%.2f", draft.ml.suspiciousThreshold))
                        .monospacedDigit()
                        .frame(width: 40, alignment: .trailing)
                }
            }
            .disabled(!draft.ml.enabled)
        } header: {
            Text("Apprentissage automatique")
        } footer: {
            Text("Le ML ne rend jamais un fichier « malveillant » et ne met rien en quarantaine : il signale seulement des fichiers suspects.")
        }
    }

    private var dnsSection: some View {
        Section {
            Toggle("Blocage DNS global", isOn: $draft.dns.enabled)
            Toggle("Bloquer les domaines malveillants et de phishing", isOn: $draft.dns.blockMalware)
            Toggle("Bloquer les publicités", isOn: $draft.dns.blockAds)
            Toggle("Bloquer les traqueurs et la télémétrie", isOn: $draft.dns.blockTrackers)
            Toggle(isOn: $draft.dns.privateRelay) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Passer par un relais DNS privé")
                    Text("Le résolveur ne voit plus ton adresse IP, et le relais ne voit pas les sites demandés. Ton fournisseur d'accès voit toujours à quels sites tu te connectes : ce n'est pas un VPN. Si les relais ne répondent plus, le DNS chiffré direct reprend, puis le relais est réessayé.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .disabled(!draft.dns.enabled)
            TextField("Adresse d'écoute", text: $draft.dns.listen)
            if draft.dns.privateRelay {
                Text("Utilisés seulement sans relais")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            StringListEditor(title: String(localized: "Résolveurs amont (noms dnscrypt-proxy)"), placeholder: "cloudflare", items: $draft.dns.upstreamServers)
            StringListEditor(title: String(localized: "Toujours autoriser"), placeholder: String(localized: "exemple.fr ou *.exemple.fr"), items: $draft.dns.customAllow)
            StringListEditor(title: String(localized: "Toujours bloquer"), placeholder: "pub.exemple.com", items: $draft.dns.customBlock)
        } header: {
            Text("DNS anti-pub et anti-malware")
        } footer: {
            Text("Si le résolveur local tombe, les DNS d'origine sont restaurés : Internet n'est jamais coupé.")
        }
    }

    private var devicesSection: some View {
        Section {
            Toggle("Analyser les volumes externes à leur montage", isOn: $draft.devices.scanVolumes)
            Toggle("Alerter pour tout nouveau clavier / HID (BadUSB)", isOn: $draft.devices.alertNewHid)
            Toggle("Bloquer les nouveaux claviers jusqu'à approbation (expérimental)", isOn: $draft.devices.blockNewHid)
            Toggle("Démonter les nouveaux volumes externes jusqu'à approbation", isOn: $draft.devices.blockNewVolumes)
            Toggle("Alerter pour les nouveaux périphériques Bluetooth", isOn: $draft.devices.alertBluetooth)
            Toggle("Alerter pour les nouvelles interfaces réseau", isOn: $draft.devices.alertNetworkInterfaces)
            Toggle("Alerter pour les nouveaux périphériques Thunderbolt", isOn: $draft.devices.alertThunderbolt)
            Toggle("Alerter pour les nouveaux réseaux Wi-Fi", isOn: $draft.devices.alertWifiNetworks)
            Toggle("Alerter pour les autres nouveaux périphériques USB", isOn: $draft.devices.alertOtherUsb)
        } header: {
            Text("Périphériques")
        }
    }

    private var persistenceSection: some View {
        Section {
            Toggle("Surveiller la persistance (LaunchAgents, éléments de connexion…)", isOn: $draft.persistence.enabled)
            Stepper(value: $draft.persistence.fullScanIntervalMinutes, in: 15...1440, step: 15) {
                LabeledContent("Énumération complète toutes les", value: PBFormat.duration(seconds: draft.persistence.fullScanIntervalMinutes * 60))
            }
            .disabled(!draft.persistence.enabled)
            Toggle("Chasse quotidienne avec osquery (si installé)", isOn: $draft.persistence.osqueryHunting)
        } header: {
            Text("Persistance")
        }
    }

    private var updatesSection: some View {
        Section {
            Picker("Heure de la mise à jour quotidienne", selection: $draft.updates.dailyHour) {
                ForEach(0..<24, id: \.self) { hour in
                    Text(hour < 10 ? "0\(hour):00" : "\(hour):00").tag(hour)
                }
            }
            Toggle("Mettre à jour automatiquement les composants tiers", isOn: $draft.updates.autoUpdateComponents)
            Toggle("Installer automatiquement les nouvelles versions de Parabellum", isOn: $draft.updates.autoUpdateApp)
            Toggle("Mettre à jour les signatures ClamAV (freshclam)", isOn: $draft.updates.freshclam)
            TextField("URL de la base de menaces", text: $draft.updates.dbBaseUrl)
            TextField("API des releases de l'app", text: $draft.updates.appReleasesApi)
            secretField(String(localized: "Jeton GitHub (dépôt privé, optionnel)"), $draft.updates.githubToken)
        } header: {
            Text("Mises à jour")
        } footer: {
            Text("La base est vérifiée (signature minisign) avant d'être activée ; la version précédente est gardée pour revenir en arrière.")
        }
    }

    private var energySection: some View {
        Section {
            Stepper(value: $draft.energy.pauseOnBatteryBelow, in: 0...100, step: 5) {
                LabeledContent(
                    "Reporter les analyses sur batterie sous",
                    value: draft.energy.pauseOnBatteryBelow == 0 ? String(localized: "jamais") : "\(draft.energy.pauseOnBatteryBelow) %"
                )
            }
            Toggle("Analyses en priorité basse (cœurs efficience)", isOn: $draft.energy.backgroundQos)
        } header: {
            Text("Énergie")
        }
    }

    private static let weekdays = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]

    private var securitySection: some View {
        Section {
            Toggle("Analyse anti-spyware hebdomadaire (Zero Breach Toolkit)", isOn: $draft.security.spywareScanWeekly)
            Picker("Jour", selection: $draft.security.spywareScanWeekday) {
                ForEach(1...7, id: \.self) { day in
                    Text(Self.weekdays[day - 1]).tag(day)
                }
            }
            .disabled(!draft.security.spywareScanWeekly)
            Stepper(value: $draft.security.spywareScanHour, in: 0...23) {
                LabeledContent("Heure", value: "\(draft.security.spywareScanHour) h")
            }
            .disabled(!draft.security.spywareScanWeekly)
            Toggle("Vérifier chaque jour les réglages de sécurité de macOS", isOn: $draft.security.postureChecks)
        } header: {
            Text("Sécurité")
        } footer: {
            Text("L'analyse anti-spyware tourne en lecture seule, sans réseau, avec tes droits (jamais en root). Elle est aussi relancée quand ses indicateurs changent (au plus une fois par jour).")
        }
    }

    // MARK: Protection sections (VPN, guard, network, privacy services)

    private var vpnSection: some View {
        Section {
            Picker("Connexion automatique", selection: $draft.vpn.mode) {
                ForEach(VpnMode.allCases, id: \.self) { mode in
                    Text(mode.label).tag(mode)
                }
            }
            Picker("Moteur", selection: $draft.vpn.backend) {
                ForEach(VpnBackend.allCases, id: \.self) { backend in
                    Text(backend.label).tag(backend)
                }
            }
            if draft.vpn.backend == .external {
                externalServicePicker
                StringListEditor(
                    title: String(localized: "Serveurs du VPN autorisés par le kill switch (nom ou IP)"),
                    placeholder: "vpn.exemple.com",
                    items: $draft.vpn.externalServerAddresses
                )
            } else {
                Toggle("Faire passer IPv6 dans le tunnel (sinon IPv6 est bloqué pendant la connexion)", isOn: $draft.vpn.tunnelIpv6)
            }
            Toggle("Kill switch : bloquer tout trafic hors du tunnel quand le VPN doit être actif", isOn: $draft.vpn.killSwitch)
            Toggle("Laisser passer le réseau local (imprimante, NAS, AirDrop)", isOn: $draft.vpn.allowLan)
            Stepper(value: $draft.vpn.leakTestIntervalMinutes, in: 0...1440, step: 15) {
                LabeledContent(
                    "Test de fuite automatique",
                    value: draft.vpn.leakTestIntervalMinutes == 0 ? String(localized: "à la demande") : String(localized: "toutes les \(PBFormat.duration(seconds: draft.vpn.leakTestIntervalMinutes * 60))")
                )
            }
            LabeledContent("Réseaux de confiance", value: String(localized: "\(draft.vpn.trustedNetworks.count) (gérés dans la section VPN)"))
        } header: {
            Text("VPN")
        } footer: {
            Text("sing-box (open source) reprend les liens de ton fournisseur ou de Shadowrocket. Le kill switch utilise le pare-feu pf de macOS ; il est retiré si le service s'arrête, pour ne jamais te laisser sans Internet.")
        }
    }

    @ViewBuilder
    private var externalServicePicker: some View {
        let names = model.externalVpnServices.map(\.name)
        Picker("VPN configuré dans macOS", selection: $draft.vpn.externalService) {
            Text("Aucun").tag(String?.none)
            ForEach(names, id: \.self) { name in
                Text(name).tag(String?.some(name))
            }
            if let current = draft.vpn.externalService, !names.contains(current) {
                Text("\(current) (introuvable)").tag(String?.some(current))
            }
        }
    }

    private var guardSection: some View {
        Section {
            Toggle("Détecter les vols de mots de passe, cookies et portefeuilles (infostealers)", isOn: $draft.behaviorGuard.stealerDetection)
            Toggle("Arrêter le programme sur une détection sûre", isOn: $draft.behaviorGuard.killOnDetection)
                .disabled(!draft.behaviorGuard.stealerDetection)
            StringListEditor(
                title: String(localized: "Team ID autorisés à lire les données des navigateurs (gestionnaires de mots de passe…)"),
                placeholder: "2BUA8C4S2C",
                items: $draft.behaviorGuard.trustedTeamIds
            )
            Toggle("Détecter les rançongiciels (fichiers leurres, rafales de chiffrement)", isOn: $draft.behaviorGuard.ransomwareDetection)
            Toggle("Suspendre le programme suspect jusqu'à ma décision", isOn: $draft.behaviorGuard.suspendRansomware)
                .disabled(!draft.behaviorGuard.ransomwareDetection)
            Toggle("Instantanés APFS automatiques", isOn: $draft.behaviorGuard.snapshots)
            Stepper(value: $draft.behaviorGuard.snapshotIntervalMinutes, in: 15...1440, step: 15) {
                LabeledContent("Un instantané toutes les", value: PBFormat.duration(seconds: draft.behaviorGuard.snapshotIntervalMinutes * 60))
            }
            .disabled(!draft.behaviorGuard.snapshots)
        } header: {
            Text("Vols de données et rançongiciels")
        } footer: {
            Text("Les binaires Apple et les applications signées par un Team ID de confiance ne sont jamais arrêtés.")
        }
    }

    // MARK: Intelligence

    private var anomalySensitivity: Binding<Double> {
        Binding(
            get: { draft.intelligence.anomalyThreshold },
            set: { draft.intelligence.anomalyThreshold = ($0 * 100).rounded() / 100 }
        )
    }

    private var intelligenceSection: some View {
        Section {
            Toggle("Analyser les domaines jamais vus (hameçonnage, typosquatting)", isOn: $draft.intelligence.domainModel)
            Toggle("M'alerter quand un domaine semble malveillant", isOn: $draft.intelligence.domainAlerts)
                .disabled(!draft.intelligence.domainModel)
            Toggle("Bloquer les domaines jugés malveillants avec une haute confiance", isOn: $draft.intelligence.blockMlDomains)
                .disabled(!draft.intelligence.domainModel)
            StringListEditor(
                title: String(localized: "Domaines autorisés (jamais signalés par le modèle)"),
                placeholder: "exemple.fr",
                items: $draft.intelligence.domainAllowlist
            )
            Toggle("Apprendre le fonctionnement normal de ce Mac et signaler les nouveautés", isOn: $draft.intelligence.behaviorAnomaly)
            Stepper(value: $draft.intelligence.learningDays, in: 1...60) {
                LabeledContent("Période d'apprentissage", value: String(localized: "\(draft.intelligence.learningDays) j"))
            }
            .disabled(!draft.intelligence.behaviorAnomaly)
            LabeledContent("Seuil d'alerte") {
                HStack {
                    Slider(value: anomalySensitivity, in: 0.5...0.95, step: 0.05) {
                        EmptyView()
                    } minimumValueLabel: {
                        Text("Sensible").font(.caption)
                    } maximumValueLabel: {
                        Text("Discret").font(.caption)
                    }
                    Text(String(format: "%.2f", draft.intelligence.anomalyThreshold))
                        .monospacedDigit()
                        .frame(width: 36, alignment: .trailing)
                }
            }
            .disabled(!draft.intelligence.behaviorAnomaly)
            Stepper(value: $draft.intelligence.maxAnomalyAlertsPerDay, in: 1...100) {
                LabeledContent("Alertes d'anomalie par jour, au plus", value: "\(draft.intelligence.maxAnomalyAlertsPerDay)")
            }
            .disabled(!draft.intelligence.behaviorAnomaly)
        } header: {
            Text("Intelligence")
        } footer: {
            Text("Les domaines passent par le DNS de Parabellum (blocage DNS activé) et sont évalués en mémoire, jamais enregistrés. La référence comportementale reste sur ce Mac. Le blocage ne s'applique qu'aux verdicts du modèle entraîné, jamais aux règles de secours.")
        }
    }

    private var networkGuardSection: some View {
        Section {
            Toggle("Surveiller le réseau (usurpation de la box, faux point d'accès)", isOn: $draft.networkGuard.enabled)
            Stepper(value: $draft.networkGuard.pollSeconds, in: 5...600, step: 5) {
                LabeledContent("Vérification toutes les", value: "\(draft.networkGuard.pollSeconds) s")
            }
            .disabled(!draft.networkGuard.enabled)
        } header: {
            Text("Réseau")
        }
    }

    private var dataRemovalSection: some View {
        Section {
            Toggle("Demander l'effacement de mes données aux courtiers (RGPD)", isOn: $draft.dataRemoval.enabled)
            if hasMaskedIdentifiers {
                maskedIdentifiersRow
            }
            Group {
                ForEach(DataRemovalConfig.knownRegions, id: \.self) { region in
                    Toggle("Courtiers : \(PrivacyLabels.region(region))", isOn: regionBinding(region))
                }
                Picker("Envoi", selection: $draft.dataRemoval.sendMode) {
                    ForEach(SendMode.allCases, id: \.self) { mode in
                        Text(mode.label).tag(mode)
                    }
                }
                TextField("Adresse d'expédition (les réponses y arrivent)", text: $draft.dataRemoval.fromAddress)
                if draft.dataRemoval.sendMode == .smtp {
                    TextField("Serveur SMTP", text: $draft.dataRemoval.smtpHost, prompt: Text("smtp.gmail.com"))
                    TextField("Port SMTP", value: $draft.dataRemoval.smtpPort, format: .number)
                    TextField("Identifiant SMTP", text: $draft.dataRemoval.smtpUsername)
                    secretField(String(localized: "Mot de passe d'application SMTP"), $draft.dataRemoval.smtpPassword)
                    Stepper(value: $draft.dataRemoval.maxEmailsPerDay, in: 1...200) {
                        LabeledContent("E-mails par jour au maximum", value: "\(draft.dataRemoval.maxEmailsPerDay)")
                    }
                }
                Stepper(value: $draft.dataRemoval.reminderAfterDays, in: 7...90) {
                    LabeledContent("Relance sans réponse après", value: String(localized: "\(draft.dataRemoval.reminderAfterDays) jours"))
                }
                Stepper(value: $draft.dataRemoval.escalateAfterDays, in: 7...90) {
                    LabeledContent("Plainte CNIL proposée après la relance", value: String(localized: "\(draft.dataRemoval.escalateAfterDays) jours"))
                }
                Stepper(value: $draft.dataRemoval.repeatEveryDays, in: 0...720, step: 30) {
                    LabeledContent(
                        "Renouveler les demandes",
                        value: draft.dataRemoval.repeatEveryDays == 0 ? String(localized: "jamais") : String(localized: "tous les \(draft.dataRemoval.repeatEveryDays) jours")
                    )
                }
                Picker("Langue des courriers", selection: $draft.dataRemoval.language) {
                    Text("Français").tag("fr")
                    Text("Anglais").tag("en")
                }
            }
            .disabled(!draft.dataRemoval.enabled)
        } header: {
            Text("Effacement auprès des courtiers en données")
        } footer: {
            Text("L'organisme a un mois pour répondre (article 12 du RGPD). Les courtiers recollectent les données : renouveler les demandes tous les six mois est raisonnable. Les organismes hors UE reçoivent toujours le courrier en anglais.")
        }
    }

    private var mailAgentSection: some View {
        Section {
            Toggle("Lire les réponses des organismes avec un agent local", isOn: $draft.mailAgent.enabled)
            Group {
                TextField("Serveur IMAP de la boîte dédiée", text: $draft.mailAgent.imapHost, prompt: Text("imap.gmail.com"))
                TextField("Port IMAP (TLS)", value: $draft.mailAgent.imapPort, format: .number)
                TextField("Identifiant", text: $draft.mailAgent.imapUsername)
                secretField(String(localized: "Mot de passe d'application IMAP"), $draft.mailAgent.imapPassword)
                TextField("Dossier", text: $draft.mailAgent.mailbox)
                TextField("Modèle (Ollama)", text: $draft.mailAgent.model)
                Stepper(value: $draft.mailAgent.idleMinutes, in: 1...240) {
                    LabeledContent("Démarrer après une inactivité de", value: "\(draft.mailAgent.idleMinutes) min")
                }
                Toggle("Seulement sur secteur", isOn: $draft.mailAgent.requireAcPower)
                Stepper(value: $draft.mailAgent.intervalHours, in: 1...168) {
                    LabeledContent("Au plus une passe toutes les", value: "\(draft.mailAgent.intervalHours) h")
                }
                TextField("Notes Obsidian (dossier, vide = aucune)", text: $draft.mailAgent.notesDir)
            }
            .disabled(!draft.mailAgent.enabled)
        } header: {
            Text("Agent courrier (RGPD)")
        } footer: {
            Text("Un petit modèle local (Ollama, environ 2,5 Go) démarre seulement quand le Mac est inactif, lit les réponses de la boîte dédiée sans les marquer comme lues et met les demandes à jour. Il ne répond jamais à ta place : pièce d'identité, informations ou formulaire te sont signalés. Utilise une adresse réservée aux demandes RGPD.")
        }
    }

    private var breachSection: some View {
        Section {
            Toggle("Surveiller mes adresses dans les fuites de données", isOn: $draft.breach.enabled)
            if hasMaskedIdentifiers {
                maskedIdentifiersRow
            }
            StringListEditor(title: String(localized: "Adresses surveillées"), placeholder: String(localized: "prenom.nom@exemple.fr"), items: $draft.breach.emails)
            Picker("Service", selection: $draft.breach.provider) {
                ForEach(BreachProvider.allCases, id: \.self) { provider in
                    Text(provider.label).tag(provider)
                }
            }
            if draft.breach.provider == .hibp {
                secretField(String(localized: "Clé API Have I Been Pwned"), $draft.breach.hibpApiKey)
            }
            Picker("Vérification", selection: $draft.breach.checkIntervalHours) {
                Text("Chaque jour").tag(24)
                Text("Tous les 3 jours").tag(72)
                Text("Chaque semaine").tag(168)
                Text("Chaque mois").tag(720)
                if ![24, 72, 168, 720].contains(draft.breach.checkIntervalHours) {
                    Text("Toutes les \(draft.breach.checkIntervalHours) h").tag(draft.breach.checkIntervalHours)
                }
            }
        } header: {
            Text("Fuites de données")
        } footer: {
            Text("Seule l'adresse e-mail est envoyée au service, jamais de mot de passe.")
        }
    }

    private var aliasesSection: some View {
        Section {
            Picker("Service d'alias", selection: $draft.aliases.provider) {
                ForEach(AliasProvider.allCases, id: \.self) { provider in
                    Text(provider.label).tag(provider)
                }
            }
            if draft.aliases.provider != .disabled {
                secretField(String(localized: "Clé API"), $draft.aliases.apiKey)
                TextField("Instance auto-hébergée (https://…, vide = service public)", text: $draft.aliases.baseUrl)
                if draft.aliases.provider == .addy {
                    TextField("Domaine des alias (vide = celui du compte)", text: $draft.aliases.domain)
                }
            }
        } header: {
            Text("Alias e-mail")
        } footer: {
            Text("addy.io et SimpleLogin sont open source. Une adresse par site : tu la coupes si elle fuit.")
        }
    }

    /// Addresses arrive masked (`c***1a2b@…`) unless the config was fetched with administrator approval;
    /// sending them back unchanged keeps the stored values.
    private var hasMaskedIdentifiers: Bool {
        draft.breach.emails.contains { $0.contains("***") }
            || draft.dataRemoval.fromAddress.contains("***")
            || draft.dataRemoval.smtpUsername.contains("***")
    }

    private var maskedIdentifiersRow: some View {
        LabeledContent("Adresses masquées") {
            Button("Afficher…") {
                Task { await revealSecrets() }
            }
            .disabled(model.isBusy("config-secrets"))
            .help("Demande une autorisation administrateur pour afficher et modifier les adresses")
        }
    }

    /// Region on/off over `data_removal.regions` (order kept as in `knownRegions`).
    private func regionBinding(_ region: String) -> Binding<Bool> {
        Binding(
            get: { draft.dataRemoval.regions.contains(region) },
            set: { enabled in
                var set = Set(draft.dataRemoval.regions)
                if enabled {
                    set.insert(region)
                } else {
                    set.remove(region)
                }
                draft.dataRemoval.regions = DataRemovalConfig.knownRegions.filter { set.contains($0) }
                    + draft.dataRemoval.regions.filter { !DataRemovalConfig.knownRegions.contains($0) && set.contains($0) }
            }
        )
    }

    private var privacySection: some View {
        Section {
            Toggle("Vérifier l'empreinte des fichiers suspects sur VirusTotal", isOn: $draft.privacy.virustotalLookup)
            secretField(String(localized: "Clé API VirusTotal"), $draft.privacy.virustotalApiKey)
                .disabled(!draft.privacy.virustotalLookup)
        } header: {
            Text("Confidentialité")
        } footer: {
            Text("Seule l'empreinte SHA-256 est envoyée, jamais le fichier. Désactivé par défaut.")
        }
    }

    private var notificationsSection: some View {
        Section {
            Toggle("Notifications macOS", isOn: $draft.notifications.enabled)
            Picker("Gravité minimale", selection: $draft.notifications.minSeverity) {
                ForEach(Severity.known, id: \.self) { severity in
                    Text(severity.label).tag(severity)
                }
            }
            .disabled(!draft.notifications.enabled)
            if model.notificationStatus == .denied {
                HStack {
                    Label("Notifications refusées dans Réglages Système", systemImage: "bell.slash")
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Ouvrir Réglages") {
                        model.open(urlString: AppModel.notificationSettingsURL)
                    }
                }
            } else if model.notificationStatus == .notDetermined {
                Button("Autoriser les notifications") {
                    Task { await model.requestNotificationPermission() }
                }
            }
        } header: {
            Text("Notifications")
        }
    }

    /// Secret config field. Secrets arrive redacted (`********`) unless the config was fetched with
    /// administrator approval: then show "définie" and a "Modifier…" button that asks for it.
    @ViewBuilder
    private func secretField(_ title: String, _ value: Binding<String?>) -> some View {
        if value.wrappedValue == DaemonProtocol.redactedSecret {
            LabeledContent(title) {
                HStack(spacing: 8) {
                    Label("définie", systemImage: "lock.fill")
                        .foregroundStyle(.secondary)
                    Button("Modifier…") {
                        Task { await revealSecrets() }
                    }
                    .disabled(model.isBusy("config-secrets"))
                    .help("Demande une autorisation administrateur pour afficher et modifier la valeur")
                }
            }
        } else {
            SecureField(title, text: optionalText(value), prompt: Text(value.wrappedValue == nil ? "non définie" : ""))
        }
    }

    /// Fetches the config with administrator approval and puts the clear secrets into the draft
    /// (other unsaved edits are kept).
    private func revealSecrets() async {
        let before = model.config
        guard await model.loadConfig(withSecrets: true), let fresh = model.config else { return }
        // Masked identifiers (`c***1a2b@…`) still untouched in the draft get their clear value.
        if let before {
            if draft.breach.emails == before.breach.emails {
                draft.breach.emails = fresh.breach.emails
            }
            if draft.dataRemoval.fromAddress == before.dataRemoval.fromAddress {
                draft.dataRemoval.fromAddress = fresh.dataRemoval.fromAddress
            }
            if draft.dataRemoval.smtpUsername == before.dataRemoval.smtpUsername {
                draft.dataRemoval.smtpUsername = fresh.dataRemoval.smtpUsername
            }
            if draft.mailAgent.imapUsername == before.mailAgent.imapUsername {
                draft.mailAgent.imapUsername = fresh.mailAgent.imapUsername
            }
        }
        if draft.updates.githubToken == DaemonProtocol.redactedSecret {
            draft.updates.githubToken = fresh.updates.githubToken
        }
        if draft.privacy.virustotalApiKey == DaemonProtocol.redactedSecret {
            draft.privacy.virustotalApiKey = fresh.privacy.virustotalApiKey
        }
        if draft.dataRemoval.smtpPassword == DaemonProtocol.redactedSecret {
            draft.dataRemoval.smtpPassword = fresh.dataRemoval.smtpPassword
        }
        if draft.mailAgent.imapPassword == DaemonProtocol.redactedSecret {
            draft.mailAgent.imapPassword = fresh.mailAgent.imapPassword
        }
        if draft.breach.hibpApiKey == DaemonProtocol.redactedSecret {
            draft.breach.hibpApiKey = fresh.breach.hibpApiKey
        }
        if draft.aliases.apiKey == DaemonProtocol.redactedSecret {
            draft.aliases.apiKey = fresh.aliases.apiKey
        }
    }

    /// `String?` ⇄ text field ("" = nil).
    private func optionalText(_ binding: Binding<String?>) -> Binding<String> {
        Binding(
            get: { binding.wrappedValue ?? "" },
            set: { newValue in
                let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                binding.wrappedValue = trimmed.isEmpty ? nil : trimmed
            }
        )
    }
}

// MARK: - Local network & permissions audit

extension SettingsView {
    var lanSection: some View {
        Section {
            Toggle("Inventorier les appareils du réseau local", isOn: $draft.lan.enabled)
            Stepper(value: $draft.lan.scanIntervalMinutes, in: 5...1440, step: 5) {
                LabeledContent("Analyse automatique toutes les", value: "\(draft.lan.scanIntervalMinutes) min")
            }
            .disabled(!draft.lan.enabled)
            Toggle("Analyse active sur les réseaux de confiance", isOn: $draft.lan.activeOnTrusted)
                .disabled(!draft.lan.enabled)
            Toggle("Alerter quand un appareil inconnu rejoint un réseau de confiance", isOn: $draft.lan.alertNewDevices)
                .disabled(!draft.lan.enabled)
        } header: {
            Text("Réseau local")
        } footer: {
            Text("Sur les réseaux non fiables (Wi-Fi public…), seuls les caches système sont lus : aucun paquet n'est envoyé. L'analyse active envoie un petit paquet à chaque adresse du réseau (64 par seconde au plus) et interroge Bonjour. Elle est suspendue sur batterie faible.")
        }
    }

    var permissionsAuditSection: some View {
        Section {
            Toggle("Auditer régulièrement les permissions des apps", isOn: $draft.permissionsAudit.enabled)
            Stepper(value: $draft.permissionsAudit.intervalHours, in: 1...168) {
                LabeledContent("Audit toutes les", value: "\(draft.permissionsAudit.intervalHours) h")
            }
            .disabled(!draft.permissionsAudit.enabled)
            Toggle("Alerter quand une app à risque obtient un accès sensible", isOn: $draft.permissionsAudit.alertHighRisk)
                .disabled(!draft.permissionsAudit.enabled)
        } header: {
            Text("Permissions")
        } footer: {
            Text("Accessibilité, enregistrement de l'écran, accès complet au disque, surveillance du clavier… accordés à une app non signée ou signée « ad hoc » déclenchent une alerte.")
        }
    }
}

/// Réglages › Finder: real state of the extension (PlugInKit), and a repair that registers it again,
/// turns it on and restarts the Finder.
struct FinderExtensionStatusView: View {
    @State private var state: FinderExtensionSupport.State?
    @State private var repairing = false

    var body: some View {
        LabeledContent("Menu « Parabellum » du clic droit") {
            HStack(spacing: 8) {
                if state == nil || repairing {
                    ProgressView().controlSize(.small)
                }
                Text(label).foregroundStyle(state == .enabled ? Color.green : Color.secondary)
            }
        }
        HStack {
            Button("Réparer le menu du Finder") {
                repairing = true
                Task {
                    let reached = await FinderExtensionSupport.repair(force: true)
                    state = reached
                    repairing = false
                }
            }
            .disabled(repairing || state == .missing)
            Button("Réglages des extensions du Finder…") {
                FinderExtensionSupport.openSettings()
            }
        }
        .task { state = await FinderExtensionSupport.state() }
    }

    private var label: String {
        switch state {
        case .none: return String(localized: "vérification…")
        case .enabled?: return String(localized: "activé")
        case .disabledByUser?: return String(localized: "désactivé dans les Réglages")
        case .undecided?: return String(localized: "en attente d'activation")
        case .unregistered?: return String(localized: "non enregistré par macOS")
        case .missing?: return String(localized: "absent de cette version de l'app")
        }
    }
}
