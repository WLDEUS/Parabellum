import AppKit
import ParabellumKit
import SwiftUI

/// Tableau de bord › « Analyser mon iPhone » : pick an iPhone backup made on this Mac, give its password
/// when it is encrypted, and let the daemon check it with MVT (`iphone_check`). The password goes to the
/// daemon in memory only (never stored); the decrypted copy is deleted at the end of the job.
struct IphoneCheckSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var backups: [IphoneBackup] = []
    @State private var loaded = false
    @State private var selection: String?
    @State private var password = ""
    @State private var working = false
    @State private var error: String?

    private var selected: IphoneBackup? {
        backups.first { $0.id == selection }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Analyser mon iPhone", systemImage: "iphone.gen3.radiowaves.left.and.right")
                .font(.title3.weight(.semibold))
            Text("iOS ne laisse aucune app inspecter l'iPhone lui-même : Parabellum analyse une sauvegarde faite sur ce Mac avec MVT (Amnesty International), à la recherche de traces de logiciels espions connus (Pegasus, Predator…). Les sauvegardes iCloud ne sont pas accessibles.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if !loaded {
                ProgressView("Recherche des sauvegardes…")
                    .frame(maxWidth: .infinity, minHeight: 120)
            } else if backups.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Aucune sauvegarde d'iPhone sur ce Mac.").font(.headline)
                    Text("Branche l'iPhone, ouvre-le dans le Finder, coche « Sauvegarder toutes les données de l'iPhone sur ce Mac » et « Chiffrer la sauvegarde locale » (plus de données vérifiables), puis « Sauvegarder maintenant ». Remets ensuite la sauvegarde iCloud si tu l'utilises.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Ouvrir le Finder") {
                        NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Library/CoreServices/Finder.app"))
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                Form {
                    Picker("Sauvegarde", selection: $selection) {
                        ForEach(backups) { b in
                            Text(title(b)).tag(Optional(b.id))
                        }
                    }
                    if let b = selected {
                        LabeledContent("Taille", value: PBFormat.bytes(Int(clamping: b.sizeBytes)))
                        if b.encrypted {
                            SecureField("Mot de passe de la sauvegarde", text: $password)
                            Text("Celui choisi dans le Finder en cochant « Chiffrer la sauvegarde locale ». Il n'est pas enregistré ; la copie déchiffrée (il faut autant d'espace libre que la sauvegarde) est supprimée à la fin.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text("Sauvegarde non chiffrée : MVT pourra vérifier moins de données (pas d'historique Safari complet, de trousseau ni de données de santé).")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .formStyle(.grouped)
            }

            Text("MVT doit être installé une fois : dans le Terminal, « brew install pipx && pipx install mvt ». Les indicateurs viennent de la base de menaces signée de Parabellum ; rien n'est envoyé.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if working {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button("Annuler", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Analyser") { Task { await start() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || selected == nil || (selected?.encrypted == true && password.isEmpty))
            }
        }
        .padding(22)
        .frame(width: 540)
        .task { await load() }
    }

    private func title(_ b: IphoneBackup) -> String {
        let name = b.deviceName.isEmpty ? "iPhone" : b.deviceName
        let ios = b.iosVersion.map { " · iOS \($0)" } ?? ""
        let lock = b.encrypted ? " · " + String(localized: "chiffrée") : ""
        return "\(name) · \(PBFormat.dateTime(b.date))\(ios)\(lock)"
    }

    private func load() async {
        do {
            backups = try await model.call(.iphoneBackups, as: [IphoneBackup].self)
            selection = backups.first?.id
        } catch {
            self.error = model.describe(error)?.message
        }
        loaded = true
    }

    private func start() async {
        guard let b = selected else { return }
        error = nil
        working = true
        defer { working = false }
        do {
            let started = try await model.call(
                .iphoneCheck(backupId: b.id, password: b.encrypted ? password : nil),
                as: JobStarted.self
            )
            password = ""
            model.activeScanJobId = started.jobId
            model.selectedJobId = started.jobId
            model.section = .scan
            model.banner = Banner(
                message: String(localized: "Analyse de l'iPhone lancée (MVT). Elle prend souvent 5 à 30 minutes ; les résultats arrivent dans les alertes."),
                isError: false
            )
            dismiss()
        } catch {
            self.error = model.describe(error)?.message
        }
    }
}
