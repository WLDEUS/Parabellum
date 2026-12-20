import ParabellumKit
import SwiftUI

/// First form sent to a broker (or first one after its recipe changed): what goes where, before sending.
struct FormReviewSheet: View {
    let review: FormReview
    let decide: (FormDecision) -> Void

    private var plan: FormPlan { review.plan }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Formulaire de \(plan.brokerName)").font(.title3.weight(.semibold))
            Label(origin, systemImage: "lock.fill")
                .font(.callout.monospaced())
                .textSelection(.enabled)
            Text("Relis ce qui sera envoyé. Après cet envoi, les prochains formulaires de cet organisme partiront sans relecture, tant que sa recette ne change pas.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 6) {
                ForEach(Array(plan.fields.enumerated()), id: \.offset) { _, field in
                    GridRow {
                        Text(field.key?.label ?? field.selector).foregroundStyle(.secondary)
                        Text(value(field.fill)).textSelection(.enabled)
                    }
                }
            }
            ScrollView {
                if let image = review.screenshot {
                    Image(nsImage: image)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                        .accessibilityLabel("Page remplie, avant l'envoi")
                } else {
                    Text("Capture de la page indisponible.")
                        .foregroundStyle(.secondary)
                        .padding()
                }
            }
            .frame(maxWidth: .infinity, minHeight: 260)
            .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            HStack {
                Button("Annuler", role: .cancel) { decide(.cancel) }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button {
                    decide(.browser)
                } label: {
                    Label("Ouvrir dans le navigateur", systemImage: "safari")
                }
                // No default key: sending takes a deliberate click.
                Button {
                    decide(.send)
                } label: {
                    Label("Envoyer", systemImage: "paperplane.fill")
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 680, height: 720)
    }

    private var origin: String {
        URL(string: plan.url).flatMap(FormOrigin.of) ?? plan.url
    }

    private func value(_ fill: PlannedValue) -> String {
        switch fill {
        case let .text(text): return text
        case .check: return String(localized: "Coché")
        case let .choice(choice): return choice
        }
    }
}
