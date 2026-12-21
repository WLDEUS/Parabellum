import AppKit
import Foundation
import ParabellumKit

/// A filled form waiting for your decision.
struct FormReview: Identifiable {
    let id = UUID()
    let plan: FormPlan
    let screenshot: NSImage?
}

enum FormDecision {
    case send, browser, cancel
}

/// Broker web forms. The daemon decides whether a form may be filled and with what, the app fills it
/// (`FormRunner`), the daemon judges the result.
extension AppModel {
    /// Fills the web form of a request, shows it for review when the plan asks for it, sends it and reports.
    func fillForm(for request: RemovalRequest) async {
        guard runningForm == nil, !handlingExternalRequest else { return }
        runningForm = request.id
        defer { runningForm = nil }
        formRefusals[request.id] = nil
        let plan: FormPlan
        do {
            plan = try await formPlan(requestId: request.id)
        } catch DaemonClientError.daemon(let error) {
            formRefusals[request.id] = error.message
            return
        } catch {
            report(error)
            return
        }
        var result = FormResult(requestId: plan.requestId, recipeHash: plan.recipeHash)
        if plan.mode == .handoff {
            openForm(plan)
        } else {
            await run(plan, into: &result)
        }
        await reportForm(result, brokerName: plan.brokerName)
    }

    /// Answer of the review sheet (also called when it is dismissed another way).
    func decideForm(_ decision: FormDecision) {
        formReview = nil
        let waiting = formDecision
        formDecision = nil
        waiting?.resume(returning: decision)
    }

    /// Asked without approval first: the daemon then says at once why a form is left to the user. The
    /// approval of the last minutes is reused for the plan itself.
    private func formPlan(requestId: String) async throws -> FormPlan {
        let command = Request.privacyFormPlan(requestId: requestId)
        do {
            return try await client.call(command, as: FormPlan.self)
        } catch DaemonClientError.daemon(let error) where error.code == .authRequired {
            return try await call(command, as: FormPlan.self, forceAuth: true)
        }
    }

    private func run(_ plan: FormPlan, into result: inout FormResult) async {
        let runner = FormRunner(plan: plan)
        defer { runner.close() }
        do {
            // Review mode: the live page stays empty until "Envoyer" (the sheet shows the plan's values).
            try await runner.prepare(fill: plan.mode != .review)
            let before = await runner.snapshot()
            result.screenshots += Self.saveScreenshot(before, requestId: plan.requestId, step: "before")
            if plan.mode == .review {
                switch await review(plan, before) {
                case .send:
                    result.confirmedByUser = true
                    try await runner.fillPage()
                case .browser:
                    openForm(plan)
                    runner.fill(&result)
                    return
                case .cancel:
                    runner.fill(&result)
                    return
                }
            }
            try await runner.submit()
        } catch let error as FormRunError {
            result.error = error.message
        } catch {
            result.error = error.localizedDescription
        }
        runner.fill(&result)
        if result.submitted {
            result.screenshots += Self.saveScreenshot(await runner.snapshot(), requestId: plan.requestId, step: "after")
        }
    }

    private func review(_ plan: FormPlan, _ screenshot: NSImage?) async -> FormDecision {
        await withCheckedContinuation { continuation in
            formDecision = continuation
            formReview = FormReview(plan: plan, screenshot: screenshot)
        }
    }

    private func openForm(_ plan: FormPlan) {
        guard let url = URL(string: plan.url), FormOrigin.isAllowed(url, plan.origins) else { return }
        open(urlString: plan.url)
        banner = Banner(message: String(localized: "Formulaire ouvert dans le navigateur. Envoie-le, puis marque la demande comme envoyée."), isError: false)
    }

    /// The result must reach the daemon (deadline, "never twice"): a few tries, then the user is told.
    private func reportForm(_ result: FormResult, brokerName: String) async {
        var last: Error?
        for attempt in 0 ..< 3 {
            if attempt > 0 {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
            do {
                let answer = try await call(.privacyFormResult(result), as: FormReport.self)
                upsert(answer.request, into: &removalRequests, atTop: false)
                announce(answer, result, brokerName)
                await loadRemovalRequests()
                return
            } catch {
                last = error
                // The daemon answered: asking again would not change it.
                if case DaemonClientError.daemon = error { break }
            }
        }
        if result.submitted {
            banner = Banner(
                message: String(localized: "Formulaire envoyé à \(brokerName), mais pas enregistré par le service. Marque la demande comme envoyée pour ne pas l'envoyer deux fois."),
                isError: true
            )
        } else if let last {
            report(last)
        }
    }

    private func announce(_ answer: FormReport, _ result: FormResult, _ brokerName: String) {
        switch answer.outcome {
        case .sent:
            banner = Banner(message: String(localized: "Formulaire envoyé à \(brokerName). Le délai de réponse d'un mois commence."), isError: false)
        case .unconfirmed:
            banner = Banner(message: String(localized: "Formulaire envoyé à \(brokerName) sans confirmation visible : vérifie sur le site."), isError: true)
        case .offsite:
            banner = Banner(message: String(localized: "La page de \(brokerName) a quitté les adresses vérifiées : remplissage arrêté et mis en pause."), isError: true)
        case .notSent, .unknown:
            if let error = result.error {
                banner = Banner(message: String(localized: "Formulaire de \(brokerName) non envoyé : \(error)"), isError: true)
            }
        }
    }

    /// PNG readable by the user only, in the temporary folder (macOS empties it): it shows your identity.
    /// Returns the file name, or nothing.
    private static func saveScreenshot(_ image: NSImage?, requestId: String, step: String) -> [String] {
        guard let tiff = image?.tiffRepresentation,
              let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:])
        else { return [] }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("Parabellum-formulaires", isDirectory: true)
        let id = requestId.filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(8)
        let name = "form-\(id)-\(Int(Date().timeIntervalSince1970))-\(step).png"
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let file = folder.appendingPathComponent(name)
            guard FileManager.default.createFile(atPath: file.path, contents: png, attributes: [.posixPermissions: 0o600]) else { return [] }
            return [name]
        } catch {
            return []
        }
    }
}
