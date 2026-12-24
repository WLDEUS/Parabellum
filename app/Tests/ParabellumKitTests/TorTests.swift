import Foundation
import ParabellumKit
import XCTest

/// "Mode Tor" payloads (fixtures from `gen_fixtures.rs`), requests and state texts.
final class TorTests: XCTestCase {
    private func decode(_ json: String) throws -> TorStatus {
        try JSONDecoder().decode(TorStatus.self, from: Data(json.utf8))
    }

    private func status(enabled: Bool, _ state: String, percent: Int = 0) throws -> TorStatus {
        try decode("{\"enabled\":\(enabled),\"state\":\"\(state)\",\"percent\":\(percent),\"apps\":[],\"uncovered\":[]}")
    }

    // MARK: Decoding

    func testFixtureDecodes() throws {
        let s = try Fixtures.decode(TorStatus.self, from: "tor_status.json")
        XCTAssertTrue(s.enabled)
        XCTAssertEqual(s.state, .reconnecting)
        XCTAssertEqual(s.percent, 45)
        XCTAssertEqual(s.message, "Tor : réseau injoignable")
        XCTAssertEqual(s.apps.map(\.path), ["/Applications/Firefox.app", "/Applications/Ancienne.app"])
        XCTAssertEqual(s.apps.map(\.name), ["Firefox", "Ancienne"])
        XCTAssertEqual(s.apps.map(\.missing), [false, true])
        XCTAssertEqual(s.apps.map(\.usesWebkit), [false, true])
        XCTAssertEqual(s.uncovered.map(\.app), ["Firefox"])
        XCTAssertEqual(s.uncovered.map(\.path), ["/usr/bin/git"])
        XCTAssertEqual(s.uncovered.map(\.program), ["git"])
    }

    func testDefaultFixtureIsOff() throws {
        let s = try Fixtures.decode(TorStatus.self, from: "tor_status_default.json")
        XCTAssertFalse(s.enabled)
        XCTAssertEqual(s.state, .off)
        XCTAssertTrue(s.apps.isEmpty)
        XCTAssertTrue(s.uncovered.isEmpty)
        XCTAssertNil(s.message)
        XCTAssertEqual(s.situation, .off)
    }

    func testEventDecodes() throws {
        let line = try XCTUnwrap(Fixtures.lines("tor_event.jsonl").first)
        guard case .event(let event) = try ServerMessage.parse(line) else { return XCTFail("événement attendu") }
        XCTAssertEqual(event.name, "tor")
        XCTAssertEqual(event, .tor(try Fixtures.decode(TorStatus.self, from: "tor_status.json")))
    }

    /// Nothing missing or unknown may look like protection.
    func testUnknownIsNotReassuring() throws {
        XCTAssertEqual(try decode("{}").situation, .off)
        XCTAssertEqual(try status(enabled: true, "bridging").state, .unknown)
        XCTAssertEqual(try status(enabled: true, "bridging").situation, .unknown)
        XCTAssertEqual(try decode(#"{"enabled":true}"#).situation, .unknown)
    }

    func testConfigSection() throws {
        XCTAssertEqual(try Fixtures.decode(Config.self, from: "config.json").tor, TorConfig())
        let config = try JSONDecoder().decode(Config.self, from: Data(#"{"tor":{"enabled":true,"apps":["/***1.app"]}}"#.utf8))
        XCTAssertTrue(config.tor.enabled)
        XCTAssertEqual(config.tor.apps, ["/***1.app"])
        XCTAssertEqual(try JSONValue(encoding: config)["tor"]?["apps"], .array([.string("/***1.app")]))
    }

    // MARK: State texts

    /// Without `enabled` nothing blocks the applications, whatever the state.
    func testSituations() throws {
        let cases: [(Bool, String, TorSituation, String)] = [
            (false, "off", .off, "Mode Tor désactivé"),
            (false, "error", .notStarted, "Mode Tor non activé"),
            (false, "connected", .off, "Mode Tor désactivé"),
            (true, "connected", .connected, "Vos apps passent par Tor"),
            (true, "reconnecting", .reconnecting, "Vos apps sont bloquées"),
            (true, "error", .failed, "Vos apps sont bloquées"),
            (true, "off", .unknown, "État du mode Tor inconnu"),
        ]
        for (enabled, state, situation, headline) in cases {
            let s = try status(enabled: enabled, state)
            XCTAssertEqual(s.situation, situation, "\(enabled) \(state)")
            XCTAssertEqual(s.headline, headline, "\(enabled) \(state)")
            XCTAssertFalse(s.detail.isEmpty)
        }
    }

    func testStartingShowsProgress() throws {
        let s = try status(enabled: true, "starting", percent: 42)
        XCTAssertEqual(s.situation, .starting)
        XCTAssertTrue(s.headline.contains("42"), s.headline)
    }

    func testDetailSaysWhetherAppsAreDirect() throws {
        XCTAssertTrue(try status(enabled: true, "connected").detail.hasPrefix("Connecté au réseau Tor."))
        for state in ["reconnecting", "error"] {
            XCTAssertTrue(try status(enabled: true, state).detail.contains("ne sortent pas en direct"), state)
        }
        for state in ["off", "error"] {
            XCTAssertTrue(try status(enabled: false, state).detail.contains("se connectent en direct"), state)
        }
    }

    // MARK: Requests

    /// Same lines and classes as the Rust test of `ipc.rs`.
    func testRequests() throws {
        let path = "/Applications/Firefox.app"
        let cases: [(Request, String, Bool, Bool)] = [
            (.torStatus, #"{"id":1,"cmd":"tor_status"}"#, false, false),
            (.torEnable, #"{"id":1,"cmd":"tor_enable"}"#, true, false),
            (.torDisable, #"{"id":1,"cmd":"tor_disable"}"#, true, true),
            (.torAddApp(path: path), #"{"id":1,"cmd":"tor_add_app","path":"/Applications/Firefox.app"}"#, true, false),
            (.torRemoveApp(path: path), #"{"id":1,"cmd":"tor_remove_app","path":"/Applications/Firefox.app"}"#, true, true),
        ]
        for (request, line, mutating, admin) in cases {
            XCTAssertEqual(try JSONValue(data: request.encode(id: 1)), try JSONValue(data: Data(line.utf8)))
            XCTAssertEqual(request.isMutating, mutating, line)
            XCTAssertEqual(request.requiresAdmin, admin, line)
        }
    }

    func testOlderServiceIsRecognized() {
        let unknown = IpcError(code: .badRequest, message: "requête invalide : unknown variant `tor_status`")
        XCTAssertTrue(TorStatus.isUnsupported(DaemonClientError.daemon(unknown)))
        XCTAssertFalse(TorStatus.isUnsupported(DaemonClientError.daemon(IpcError(code: .unavailable, message: "x"))))
        XCTAssertFalse(TorStatus.isUnsupported(DaemonClientError.notRunning))
        XCTAssertFalse(TorStatus.isUnsupported(CancellationError()))
    }
}
