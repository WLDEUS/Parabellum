import Foundation
import ParabellumKit
import XCTest

/// Broker web forms: payloads of the Rust daemon and the origin rules.
final class FormModelsTests: XCTestCase {
    func testPlan() throws {
        let plan = try Fixtures.decode(FormPlan.self, from: "form_plan.json")
        XCTAssertEqual(plan.mode, .review)
        XCTAssertEqual(plan.source, .signedList)
        XCTAssertEqual(plan.origins, ["https://optout.acme.example"])
        XCTAssertEqual(plan.fields.map(\.fill), [.text("Camille Martin"), .check, .choice("Effacement")])
        XCTAssertEqual(plan.fields.map(\.key), [.fullName, nil, nil])
        XCTAssertEqual(plan.successText, "Votre demande a bien été reçue")
        XCTAssertNil(plan.successPath)
        XCTAssertEqual(try JSONDecoder().decode(FormPlan.self, from: JSONEncoder().encode(plan)), plan)
    }

    func testUnknownValuesNeverSendAlone() throws {
        XCTAssertEqual(try JSONDecoder().decode([FormMode].self, from: Data(#"["turbo"]"#.utf8)), [.review])
        for fill in [#""untick""#, #"{"script":"x"}"#, "{}"] {
            XCTAssertThrowsError(try JSONDecoder().decode(PlannedField.self, from: Data(#"{"selector":"a","fill":\#(fill)}"#.utf8)), fill)
        }
    }

    func testReportAndSettings() throws {
        let report = try Fixtures.decode(FormReport.self, from: "form_report.json")
        XCTAssertEqual(report.outcome, .unconfirmed)
        XCTAssertEqual(report.request.status, .needsYou)
        let file = try JSONDecoder().decode(FormsFile.self, from: Data("""
        {"format":1,"enabled":true,"confirmed":{"acme":"ab"},"allowed":{"acme":["phone","birth_date"]},
         "submissions":[{"ts":1,"day":"2026-12-20","request_id":"r","broker_id":"acme","ok":true}],
         "failures_in_a_row":1,"paused":"2 échecs de suite"}
        """.utf8))
        XCTAssertEqual(file.allowed["acme"], [.phone, .birthDate])
        XCTAssertEqual(file.submissions.first?.requestId, "r")
        XCTAssertEqual(file.paused, "2 échecs de suite")
        XCTAssertFalse(try JSONDecoder().decode(FormsFile.self, from: Data("{}".utf8)).enabled)
    }

    func testClassification() {
        XCTAssertFalse(Request.privacyFormPlan(requestId: "r").requiresAdmin)
        XCTAssertTrue(Request.privacyFormPlan(requestId: "r").isMutating)
        XCTAssertTrue(Request.privacyFormsSettings.isMutating)
        XCTAssertTrue(Request.privacyFormsResume.requiresAdmin)
        XCTAssertTrue(Request.privacySetFormsSettings(enabled: true, allowed: [:]).requiresAdmin)
        XCTAssertFalse(Request.privacySetFormsSettings(enabled: false, allowed: [:]).requiresAdmin)
    }

    func testOriginsAreExact() throws {
        let origins = ["https://optout.acme.example"]
        func allowed(_ s: String) throws -> Bool { FormOrigin.isAllowed(try XCTUnwrap(URL(string: s), s), origins) }
        XCTAssertTrue(try allowed("https://optout.acme.example/rgpd?x=1#y"))
        XCTAssertTrue(try allowed("https://OPTOUT.acme.example:443/"))
        for bad in [
            "http://optout.acme.example/", "https://acme.example/", "https://a.optout.acme.example/",
            "https://optout.acme.example.evil.example/", "https://optout.acme.example:8443/",
            "https://optout.acme.example@evil.example/", "https://user@optout.acme.example/",
            "data:text/html,x", "javascript:alert(1)", "about:blank", "file:///etc/passwd",
        ] {
            XCTAssertFalse(try allowed(bad), bad)
        }
    }

    func testBlockingRules() throws {
        let json = try XCTUnwrap(FormBlocklist.rules(origins: ["https://optout.acme.example", "https://a.example:8443"]))
        let rules = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: [String: Any]]])
        XCTAssertEqual(rules.map { $0["action"]?["type"] as? String }, ["block"] + Array(repeating: "ignore-previous-rules", count: 4))
        XCTAssertEqual(rules.map { $0["trigger"]?["url-filter"] as? String }, [
            ".*", "^data:", "^blob:", #"^https://optout\.acme\.example/"#, #"^https://a\.example:8443/"#,
        ])
        // Anything that is not a plain origin: no rules, so no page.
        for bad in [[], ["http://a.example"], ["https://a.example/"], ["https://a.example/.*"], ["https://.*"], ["https://u@a.example"]] {
            XCTAssertNil(FormBlocklist.rules(origins: bad), "\(bad)")
        }
    }

    /// The audit log must not become a second copy of the identity (GET forms put values in the query).
    func testReportedAddressHasNoQuery() throws {
        func reportable(_ s: String) throws -> String { FormOrigin.reportable(try XCTUnwrap(URL(string: s))) }
        XCTAssertEqual(try reportable("https://a.example:8443/merci?email=c@x.fr#n"), "https://a.example:8443/merci")
        XCTAssertEqual(try reportable("data:text/html,secret"), "data:")
        XCTAssertTrue(FormOrigin.matchesSuccessPath(try XCTUnwrap(URL(string: "https://a.example/merci/1")), "/merci"))
        XCTAssertFalse(FormOrigin.matchesSuccessPath(try XCTUnwrap(URL(string: "https://a.example/rgpd")), "/merci"))
        XCTAssertFalse(FormOrigin.matchesSuccessPath(try XCTUnwrap(URL(string: "https://a.example/rgpd")), nil))
    }
}
