import Foundation
import ParabellumKit
import XCTest

/// "Traces du Mac" payloads (fixtures from `gen_fixtures.rs`) and requests.
final class IdentityTests: XCTestCase {
    private func decode(_ json: String) throws -> IdentityStatus {
        try JSONDecoder().decode(IdentityStatus.self, from: Data(json.utf8))
    }

    func testFixturesDecode() throws {
        XCTAssertTrue(try Fixtures.decode(IdentityStatus.self, from: "identity_status.json").active)
        let s = try Fixtures.decode(IdentityStatus.self, from: "identity_status_default.json")
        XCTAssertFalse(s.active)
        XCTAssertEqual(s.wifi, .unknown)
    }

    func testFullStatus() throws {
        let s = try decode("""
        {"active":true,"since":1793000200,"computer_name":"Mac","local_host_name":"Mac-2","host_name":"mac.lan",
         "names_neutral":true,"bonjour_quiet":true,"restart_needed":false,"wifi":"private",
         "wired":["en7"],"warnings":["w"],"message":"m"}
        """)
        XCTAssertTrue(s.active)
        XCTAssertEqual(s.sinceDate, Date(timeIntervalSince1970: 1_793_000_200))
        XCTAssertEqual(s.computerName, "Mac")
        XCTAssertEqual(s.localHostName, "Mac-2")
        XCTAssertEqual(s.hostName, "mac.lan")
        XCTAssertTrue(s.namesNeutral)
        XCTAssertEqual(s.bonjourQuiet, true)
        XCTAssertEqual(s.effectiveBonjourQuiet, true)
        XCTAssertFalse(s.restartNeeded)
        XCTAssertEqual(s.wifi, .privateAddress)
        XCTAssertEqual(s.wired, ["en7"])
        XCTAssertEqual(s.warnings, ["w"])
        XCTAssertEqual(s.message, "m")
    }

    /// Nothing missing may look like protection.
    func testMissingFieldsAreNotReassuring() throws {
        let s = try decode("{}")
        XCTAssertFalse(s.active)
        XCTAssertNil(s.since)
        XCTAssertNil(s.computerName)
        XCTAssertFalse(s.namesNeutral)
        XCTAssertNil(s.bonjourQuiet)
        XCTAssertNil(s.effectiveBonjourQuiet)
        XCTAssertFalse(s.restartNeeded)
        XCTAssertEqual(s.wifi, .unknown)
        XCTAssertNil(s.wired, "unreadable is not \"no cable\"")
        XCTAssertEqual(try decode(#"{"wired":[]}"#).wired, [])
        XCTAssertTrue(s.warnings.isEmpty)
        XCTAssertNil(try decode(#"{"bonjour_quiet":null}"#).bonjourQuiet)
    }

    func testWifiValues() throws {
        XCTAssertEqual(try decode(#"{"wifi":"hardware"}"#).wifi, .hardware)
        XCTAssertEqual(try decode(#"{"wifi":"not_connected"}"#).wifi, .notConnected)
        XCTAssertEqual(try decode(#"{"wifi":"unknown"}"#).wifi, .unknown)
        XCTAssertEqual(try decode(#"{"wifi":"rotating"}"#).wifi, .unknown, "value of a newer daemon")
    }

    /// Bonjour is neither off nor back on before the restart.
    func testBonjourUnknownUntilRestart() throws {
        for quiet in [true, false] {
            let s = try decode("{\"bonjour_quiet\":\(quiet),\"restart_needed\":true}")
            XCTAssertEqual(s.bonjourQuiet, quiet)
            XCTAssertNil(s.effectiveBonjourQuiet)
        }
    }

    func testRequestsClassification() {
        XCTAssertTrue(Request.identityStatus.isMutating, "reveals the names of the Mac: installed app/CLI only")
        XCTAssertTrue(Request.identityMask(quietBonjour: true).isMutating)
        XCTAssertTrue(Request.identityRestore.isMutating)
        XCTAssertFalse(Request.identityStatus.requiresAdmin)
        XCTAssertFalse(Request.identityMask(quietBonjour: true).requiresAdmin)
        XCTAssertTrue(Request.identityRestore.requiresAdmin)
    }

    func testRequestsEncoding() throws {
        XCTAssertEqual(
            try JSONValue(data: Request.identityStatus.encode(id: 1)),
            .object(["id": .int(1), "cmd": .string("identity_status")])
        )
        XCTAssertEqual(
            try JSONValue(data: Request.identityMask(quietBonjour: true).encode(id: 2)),
            .object(["id": .int(2), "cmd": .string("identity_mask"), "quiet_bonjour": .bool(true)])
        )
        XCTAssertEqual(
            try JSONValue(data: Request.identityMask(quietBonjour: false).encode(id: 3))["quiet_bonjour"],
            .bool(false)
        )
        XCTAssertEqual(
            try JSONValue(data: Request.identityRestore.encode(id: 4)),
            .object(["id": .int(4), "cmd": .string("identity_restore")])
        )
    }
}
