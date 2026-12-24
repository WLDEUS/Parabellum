import ParabellumKit
import SwiftUI

/// "Visibilité": what can be found about you online according to what Parabellum already knows, and what to
/// fix first (docs/VISIBILITY.md). Opening it looks nothing up. Never says "anonymous" or "invisible".
struct VisibilityTab: View {
    @Environment(AppModel.self) private var model
    /// Opens another tab of the privacy screen.
    let open: (PrivacyView.Tab) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if model.loadFailed("visibility") {
                Card(title: String(localized: "Ta visibilité en ligne"), symbol: "eye") {
                    DataUnavailableRow {
                        Task { await model.loadVisibility() }
                    }
                }
            } else if let report = model.visibility {
                VisibilityActionsCard(actions: report.actions, open: open)
                VisibilityScoreCard(report: report)
                VisibilityLimitsCard()
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity)
                    .padding(40)
            }
        }
        .task { await model.loadVisibility() }
        .onChange(of: model.breaches) { _, _ in reload() }
        .onChange(of: model.removalRequests) { _, _ in reload() }
        .onChange(of: model.config?.breach) { _, _ in reload() }
    }

    private func reload() {
        Task { await model.loadVisibility() }
    }
}

// MARK: - What to fix first

private struct VisibilityActionsCard: View {
    let actions: [VisibilityAction]
    let open: (PrivacyView.Tab) -> Void

    var body: some View {
        Card(title: String(localized: "À régler en premier"), symbol: "list.number") {
            VStack(alignment: .leading, spacing: 0) {
                if actions.isEmpty {
                    Text("Rien à régler dans ce que Parabellum a pu vérifier.")
                        .foregroundStyle(.secondary)
                }
                ForEach(actions) { action in
                    VisibilityActionRow(action: action, open: open)
                    if action.id != actions.last?.id {
                        Divider()
                    }
                }
            }
        }
    }
}

private struct VisibilityActionRow: View {
    @Environment(AppModel.self) private var model
    let action: VisibilityAction
    let open: (PrivacyView.Tab) -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: action.severity.symbol)
                .foregroundStyle(action.severity.color)
                .frame(width: 20)
                .accessibilityLabel(Text(action.severity.label))
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.semibold)
                Text(advice)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if !action.names.isEmpty {
                    Text(verbatim: action.names.joined(separator: ", ") + (action.hasMore ? "…" : ""))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            buttons
        }
        .padding(.vertical, 8)
    }

    @ViewBuilder
    private var buttons: some View {
        switch action.kind {
        case .changePasswords, .watchLastingData, .reviewAccounts:
            Button("Voir les fuites") { open(.breaches) }
        case .complain, .answerBrokers, .sendRequests, .contactBrokers:
            Button("Voir les demandes") { open(.removal) }
        case .addAddress:
            Button("Réglages") { model.section = .settings }
        case .checkAddresses:
            VStack(alignment: .trailing, spacing: 6) {
                Button("Réglages") { model.section = .settings }
                if model.config?.breach.emails.isEmpty == false {
                    Button("Vérifier maintenant") {
                        Task { await model.checkBreachesNow() }
                    }
                    .disabled(model.isBusy("breach-check"))
                }
            }
        case .other:
            EmptyView()
        }
    }

    private var title: String {
        let n = action.count
        switch action.kind {
        case .changePasswords: return String(localized: "Mots de passe à changer : \(n)")
        case .watchLastingData: return String(localized: "Données durables dans des fuites : \(n)")
        case .complain: return String(localized: "Organismes sans réponse dans les délais : \(n)")
        case .answerBrokers: return String(localized: "Organismes qui attendent une action de ta part ou refusent : \(n)")
        case .sendRequests: return String(localized: "Demandes d'effacement à envoyer : \(n)")
        case .addAddress: return String(localized: "Ajoute une adresse e-mail à surveiller")
        case .checkAddresses: return String(localized: "Adresses e-mail non vérifiées : \(n)")
        case .contactBrokers: return String(localized: "Courtiers en données à contacter : \(n)")
        case .reviewAccounts: return String(localized: "Anciens comptes à revoir : \(n)")
        case .other: return ""
        }
    }

    private var advice: String {
        switch action.kind {
        case .changePasswords:
            return String(localized: "Change-les sur le site et partout où tu les as réutilisés, puis marque la fuite comme réglée.")
        case .watchLastingData:
            return String(localized: "Téléphone, adresse ou papiers ne se changent pas : méfie-toi des messages et des appels qui les citent.")
        case .complain:
            return String(localized: "Le délai légal est passé : relance, ou prépare une plainte CNIL.")
        case .answerBrokers:
            return String(localized: "Un formulaire, une question ou un refus que toi seul peux traiter.")
        case .sendRequests:
            return String(localized: "Des brouillons attendent d'être envoyés, ou un envoi a échoué.")
        case .addAddress:
            return String(localized: "Sans adresse, Parabellum ne peut rien chercher dans les fuites. Chaque adresse surveillée est envoyée au service de recherche choisi.")
        case .checkAddresses:
            return String(localized: "Jamais cherchées dans les fuites, ou depuis trop longtemps. Ajoute-les aux adresses surveillées : chaque adresse sera envoyée au service de recherche choisi.")
        case .contactBrokers:
            return String(localized: "Ils n'ont pas reçu de demande, ou l'effacement date et ils ont pu recollecter tes données.")
        case .reviewAccounts:
            return String(localized: "Ces sites ont connu une fuite : ferme les comptes qui ne te servent plus.")
        case .other:
            return ""
        }
    }
}

// MARK: - Score

private struct VisibilityScoreCard: View {
    let report: VisibilityReport

    var body: some View {
        Card(title: String(localized: "Score de visibilité"), symbol: "eye") {
            VStack(alignment: .leading, spacing: 10) {
                Text(headline).font(.title2.weight(.semibold))
                switch report.score {
                case .unmeasured:
                    Text("Aucune adresse n'a été cherchée dans les fuites et aucun courtier n'a répondu.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                case let .exact(value):
                    VisibilityBar(low: value, high: value, max: 100)
                    scale
                case let .range(low, high):
                    VisibilityBar(low: low, high: high, max: 100)
                    scale
                    Text("La partie claire est ce que Parabellum n'a pas pu vérifier : elle est comptée comme si elle était mauvaise.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Divider()
                ForEach(report.areas) { area in
                    VisibilityAreaRow(area: area)
                }
            }
        }
    }

    private var scale: some View {
        Text("Plus c'est haut, plus tu es exposé.")
            .font(.caption)
            .foregroundStyle(.secondary)
    }

    private var headline: String {
        switch report.score {
        case .unmeasured: return String(localized: "Pas encore mesurable")
        case let .exact(value): return String(localized: "\(value) sur 100")
        case let .range(low, high): return String(localized: "Entre \(low) et \(high) sur 100")
        }
    }
}

/// Solid up to what was observed, light up to the worst case.
private struct VisibilityBar: View {
    let low: Int
    let high: Int
    let max: Int

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.secondary.opacity(0.15))
                Capsule().fill(Color.orange.opacity(0.35)).frame(width: width(high, in: geo.size.width))
                Capsule().fill(Color.orange).frame(width: width(low, in: geo.size.width))
            }
        }
        .frame(height: 8)
        .accessibilityHidden(true)
    }

    private func width(_ value: Int, in total: CGFloat) -> CGFloat {
        guard max > 0 else { return 0 }
        return total * CGFloat(Swift.min(Swift.max(value, 0), max)) / CGFloat(max)
    }
}

private struct VisibilityAreaRow: View {
    let area: VisibilityArea

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Text(title).fontWeight(.medium)
                Pill(text: stateLabel, color: area.state == .known ? .blue : .secondary)
                Spacer()
                Text(points)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            VisibilityBar(low: area.low, high: area.high, max: area.max)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 4)
    }

    private var title: String {
        switch area.kind {
        case .leaks: return String(localized: "Fuites de données")
        case .accounts: return String(localized: "Comptes exposés")
        case .brokers: return String(localized: "Courtiers en données")
        case .other: return ""
        }
    }

    private var stateLabel: String {
        switch area.state {
        case .unknown: return String(localized: "Inconnu")
        case .partial: return String(localized: "Vérifié en partie")
        case .known: return String(localized: "Vérifié")
        }
    }

    private var points: String {
        area.low == area.high
            ? String(localized: "\(area.low) points sur \(area.max)")
            : String(localized: "\(area.low) à \(area.high) points sur \(area.max)")
    }

    private var detail: String {
        switch area.kind {
        case .leaks:
            return String(localized: "Fuites non réglées : \(area.found). Adresses vérifiées : \(area.checked) sur \(area.total).") + lookup
        case .accounts:
            return String(localized: "Sites où une fuite montre que tu as eu un compte : \(area.found).") + lookup
        case .brokers:
            return String(localized: "Refus ou retards : \(area.found). Organismes dont l'état est connu : \(area.checked) sur \(area.total). Source : tes demandes d'effacement.")
        case .other:
            return ""
        }
    }

    /// Where the leaks come from, and the oldest lookup counted.
    private var lookup: String {
        let source: String
        switch area.source {
        case .xposedOrNot: source = "XposedOrNot"
        case .hibp: source = "Have I Been Pwned"
        case .erasureRequests, .other: return ""
        }
        guard let checkedAt = area.checkedAt else {
            return " " + String(localized: "Service choisi : \(source).")
        }
        return " " + String(localized: "Plus ancienne recherche comptée : \(source), \(PBFormat.dateTime(unixSeconds: checkedAt)).")
    }
}

private struct VisibilityLimitsCard: View {
    var body: some View {
        Card(title: String(localized: "Ce que ce score ne voit pas"), symbol: "questionmark.circle") {
            VStack(alignment: .leading, spacing: 6) {
                Text("Les réseaux sociaux, les moteurs de recherche, les registres publics et les fuites non publiées ne sont pas couverts. Un score bas ne prouve pas que rien n'est trouvable.")
                Text("Ouvrir cet écran n'envoie rien : il lit seulement ce que Parabellum sait déjà.")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}
