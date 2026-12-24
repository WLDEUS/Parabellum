import XCTest

@testable import ParabellumKit

final class SafeDocumentTests: XCTestCase {
    private func parse(_ json: String) throws -> SafeDocumentReport {
        try SafeDocumentReport.parse(Data(json.utf8))
    }

    private func errorCode(_ json: String, file: StaticString = #filePath, line: UInt = #line) -> String? {
        do {
            _ = try parse(json)
            XCTFail("accepté : \(json)", file: file, line: line)
            return nil
        } catch {
            return (error as? SafeDocumentError)?.code
        }
    }

    func testDecodesSuccess() throws {
        let report = try parse("""
        {"source":"/u/a.pdf","output":"/u/a (copie sûre).pdf","pages":3,"pages_total":5,\
        "truncated":true,"annotations_skipped":true,"size_bytes":123}
        """)
        XCTAssertEqual(report.source, "/u/a.pdf")
        XCTAssertEqual(report.output, "/u/a (copie sûre).pdf")
        XCTAssertEqual(report.pages, 3)
        XCTAssertEqual(report.pagesTotal, 5)
        XCTAssertTrue(report.truncated)
        XCTAssertTrue(report.annotationsSkipped)
        XCTAssertEqual(report.sizeBytes, 123)
    }

    func testDecodesMinimalSuccess() throws {
        let report = try parse(#"{"output":"/u/copie.pdf"}"#)
        XCTAssertEqual(report.pages, 0)
        XCTAssertEqual(report.pagesTotal, 0)
        XCTAssertFalse(report.truncated)
        XCTAssertFalse(report.annotationsSkipped)
    }

    func testErrorCodes() {
        let codes = [
            "as_root", "not_found", "not_regular", "too_large", "unsupported", "protected", "invalid", "crashed",
            "timeout", "memory", "isolation", "protocol", "output", "unavailable",
        ]
        let generic = SafeDocumentError(code: "something_new").errorDescription
        for code in codes {
            XCTAssertEqual(errorCode("{\"error\":{\"code\":\"\(code)\",\"message\":\"x\"}}"), code)
            XCTAssertNotEqual(SafeDocumentError(code: code).errorDescription, generic, code)
        }
        for code in ["timeout", "memory", "protocol"] {
            XCTAssertEqual(SafeDocumentError(code: code).errorDescription, SafeDocumentError(code: "crashed").errorDescription)
        }
    }

    func testUnknownCodeIsGenericAndIgnoresCliText() {
        XCTAssertEqual(errorCode(#"{"error":{"code":"something_new","message":"texte du CLI"}}"#), "something_new")
        XCTAssertEqual(
            SafeDocumentError(code: "something_new").errorDescription,
            SafeDocumentError(code: "unknown").errorDescription
        )
        XCTAssertFalse(SafeDocumentError(code: "something_new").localizedDescription.contains("texte du CLI"))
    }

    func testRejectsGarbage() {
        XCTAssertEqual(errorCode("not json"), "unknown")
        XCTAssertEqual(errorCode("{}"), "unknown")
        XCTAssertEqual(errorCode("[1]"), "unknown")
        XCTAssertEqual(errorCode(#"{"output":"relative.pdf"}"#), "unknown")
        XCTAssertEqual(errorCode(#"{"source":"/u/a.pdf","output":"/u/a.pdf"}"#), "unknown")
    }

    func testDocumentLinks() {
        func result(_ link: String) -> Result<ParabellumURLAction, ParabellumURLError> {
            ParabellumURL.parse(URL(string: link)!)
        }
        XCTAssertEqual(
            result("parabellum://document?path=/Users/me/facture.pdf"),
            .success(.safeDocument(path: "/Users/me/facture.pdf"))
        )
        for link in [
            "parabellum://document",
            "parabellum://document?path=/a.pdf&path=/b.pdf",
            "parabellum://document?path=relative.pdf",
            "parabellum://document?path=/Users/me/../a.pdf",
            "parabellum://document?path=/a.pdf&convert=1",
        ] {
            if case .success = result(link) {
                XCTFail("accepté : \(link)")
            }
        }
    }

    func testDocumentLinkLowersNothing() {
        let action = ParabellumURLAction.safeDocument(path: "/a.pdf")
        XCTAssertNil(action.protectionLoweringRequest)
        XCTAssertFalse(action.policy.requiresConfirmation)
        XCTAssertFalse(action.policy.freshAuthorization)
        XCTAssertFalse(action.policy.retryOnAuthRequired)
    }
}
