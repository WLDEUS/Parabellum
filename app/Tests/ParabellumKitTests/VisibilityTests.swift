import Foundation
import ParabellumKit
import XCTest

/// Visibility score payloads (fixtures from `gen_fixtures.rs`).
final class VisibilityTests: XCTestCase {
    private func decode(_ json: String) throws -> VisibilityReport {
        try JSONDecoder().decode(VisibilityReport.self, from: Data(json.utf8))
    }

    func testFixture() throws {
        let r = try Fixtures.decode(VisibilityReport.self, from: "visibility_report.json")
        XCTAssertEqual(r.score, .range(low: 25, high: 75))
        XCTAssertEqual(r.areas.map(\.kind), [.leaks, .accounts, .brokers])
        XCTAssertEqual(r.areas[0].source, .xposedOrNot)
        XCTAssertEqual(r.areas[0].checkedAt, 1_793_000_000)
        XCTAssertEqual(r.areas[2].source, .erasureRequests)
        XCTAssertNil(r.areas[2].checkedAt)
        XCTAssertEqual(r.actions.map(\.kind), [.changePasswords, .answerBrokers, .checkAddresses, .contactBrokers])
        XCTAssertEqual(r.actions[0].severity, .high)
        XCTAssertFalse(r.actions[0].hasMore)
        XCTAssertFalse(r.actions[2].hasMore, "addresses are counted, never named")
        XCTAssertTrue(r.actions[3].hasMore)
    }

    /// Nothing verified, or an answer that makes no sense, never looks like a good score.
    func testMissingScoreIsUnmeasured() throws {
        XCTAssertEqual(try Fixtures.decode(VisibilityReport.self, from: "visibility_report_default.json").score, .unmeasured)
        for json in ["{}", #"{"low":0}"#, #"{"high":0}"#, #"{"low":40,"high":10}"#, #"{"low":-1,"high":3}"#, #"{"low":0,"high":101}"#] {
            XCTAssertEqual(try decode(json).score, .unmeasured, json)
        }
        XCTAssertEqual(try decode(#"{"low":0,"high":0}"#).score, .exact(0))
    }

    func testUnknownValuesFromANewerDaemon() throws {
        let r = try decode("""
        {"low":1,"high":2,
         "areas":[{"kind":"social","state":"known","max":5,"low":0,"high":0,"total":1,"checked":1,"found":0,"source":"x"},
                  {"kind":"leaks","state":"new","max":50,"low":0,"high":0,"total":1,"checked":1,"found":0,"source":"x"}],
         "actions":[{"kind":"new_one","severity":"high","count":1,"names":[]}]}
        """)
        XCTAssertEqual(r.areas.map(\.kind), [.leaks])
        XCTAssertEqual(r.areas[0].state, .unknown)
        XCTAssertTrue(r.actions.isEmpty)
    }

    func testSettledBreach() throws {
        XCTAssertEqual(try Fixtures.decode([BreachFinding].self, from: "breaches.json").map(\.isHandled), [false])
        XCTAssertEqual(try Fixtures.decode([BreachFinding].self, from: "breaches_handled.json").map(\.isHandled), [true])
    }

    func testPersonalDataStaysBetweenTheAppAndTheDaemon() {
        XCTAssertTrue(Request.visibilityReport.isMutating)
        XCTAssertFalse(Request.visibilityReport.requiresAdmin)
    }
}
