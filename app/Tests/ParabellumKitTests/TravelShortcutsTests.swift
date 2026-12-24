import Foundation
import ParabellumKit
import XCTest

/// Travel mode payloads (from `gen_fixtures.rs`), its per-user rules, and the `parabellum://` URL parser.
final class TravelShortcutsTests: XCTestCase {
    // MARK: Travel mode

    func testTravelStatusFixture() throws {
        let s = try Fixtures.decode(TravelStatus.self, from: "travel_status.json")
        XCTAssertTrue(s.active)
        XCTAssertEqual(s.since, 1_793_000_200)
        XCTAssertFalse(s.automatic)
        XCTAssertEqual(s.network, "Gare-WiFi-Gratuit")
        XCTAssertEqual(s.changes.map(\.id), ["vpn_mode", "stealth"])
        XCTAssertEqual(s.warnings.count, 1)
        XCTAssertNil(s.message)
        XCTAssertTrue(s.untrustedNetwork)
    }

    func testTravelStatusDefaultFixture() throws {
        let s = try Fixtures.decode(TravelStatus.self, from: "travel_status_default.json")
        XCTAssertFalse(s.active)
        XCTAssertNil(s.since)
        XCTAssertTrue(s.changes.isEmpty)
    }

    func testStatusInfoTravelFlag() throws {
        XCTAssertTrue(try Fixtures.decode(StatusInfo.self, from: "status.json").travelActive)
    }

    func testTravelConfigDefaultsMatchRust() throws {
        let config = try Fixtures.decode(Config.self, from: "config.json")
        XCTAssertEqual(config.travel, TravelConfig())
        let encoded = try JSONValue(encoding: config.travel)
        XCTAssertEqual(encoded["suggest_on_untrusted"], .bool(true))
        XCTAssertEqual(encoded["bluetooth_off"], .bool(false))
    }

    func testTravelRequestsClassification() throws {
        XCTAssertFalse(Request.travelStatus.isMutating)
        XCTAssertTrue(Request.travelEnable.isMutating)
        XCTAssertFalse(Request.travelEnable.requiresAdmin)
        XCTAssertTrue(Request.travelDisable.requiresAdmin)
        XCTAssertFalse(Request.resolveAlert(alertId: 1, action: .enableTravelMode).requiresAdmin)
        let line = try JSONValue(data: Request.travelEnable.encode(id: 3))
        XCTAssertEqual(line["cmd"]?.stringValue, "travel_enable")
    }

    func testLocalPlanEnableAndRestore() {
        var config = TravelConfig()
        config.bluetoothOff = true
        let before = TravelLocalSettings(airdropMode: "Contacts Only", bluetoothOn: true)
        let applied = TravelLocalPlan.enable(current: before, config: config)
        XCTAssertEqual(applied, TravelLocalSettings(airdropMode: "Off", bluetoothOn: false))
        // Untouched since: everything goes back.
        let back = TravelLocalPlan.restore(before: before, applied: applied, current: applied)
        XCTAssertEqual(back.target, before)
        XCTAssertTrue(back.kept.isEmpty)
        // Bluetooth turned back on by hand while travelling: kept as is, AirDrop restored.
        var current = applied
        current.airdropMode = "Off"
        current.bluetoothOn = true
        let r = TravelLocalPlan.restore(before: before, applied: applied, current: current)
        XCTAssertEqual(r.target.bluetoothOn, true)
        XCTAssertEqual(r.target.airdropMode, "Contacts Only")
        XCTAssertTrue(r.kept.isEmpty, "back to the previous value: nothing to report")
        // AirDrop set to Everyone by hand: kept and reported.
        current.airdropMode = "Everyone"
        let k = TravelLocalPlan.restore(before: before, applied: applied, current: current)
        XCTAssertEqual(k.target.airdropMode, "Everyone")
        XCTAssertEqual(k.kept, ["AirDrop"])
        // Unknown values are never touched.
        let unknown = TravelLocalPlan.enable(current: TravelLocalSettings(), config: config)
        XCTAssertEqual(unknown, TravelLocalSettings())
    }

    // MARK: High-risk mode

    func testHighRiskStatusAndRequest() throws {
        let s = try Fixtures.decode(TravelStatus.self, from: "travel_status_high_risk.json")
        XCTAssertTrue(s.active)
        XCTAssertTrue(s.highRisk)
        XCTAssertEqual(s.changes.map(\.id), ["block_all", "block_new_volumes"])
        XCTAssertFalse(try Fixtures.decode(TravelStatus.self, from: "travel_status.json").highRisk)
        // A daemon that does not know the level.
        let old = try JSONDecoder().decode(TravelStatus.self, from: Data(#"{"active":true}"#.utf8))
        XCTAssertFalse(old.highRisk)
        XCTAssertTrue(Request.highRiskEnable.isMutating)
        XCTAssertFalse(Request.highRiskEnable.requiresAdmin)
    }

    func testHighRiskStatusInfoFlag() throws {
        guard case .object(var object) = try Fixtures.decode(JSONValue.self, from: "status.json") else {
            return XCTFail("status.json n'est pas un objet")
        }
        object["high_risk"] = .bool(true)
        XCTAssertTrue(try JSONValue.object(object).decode(as: StatusInfo.self).highRisk)
        // Older daemon.
        object["high_risk"] = nil
        XCTAssertFalse(try JSONValue.object(object).decode(as: StatusInfo.self).highRisk)
    }

    func testHighRiskFailedAirdropIsRetriedAndRestoredRight() {
        let original = TravelLocalSettings(airdropMode: "Everyone", bluetoothOn: true)
        let target = TravelLocalSettings(airdropMode: "Off", bluetoothOn: false)
        // Bluetooth went off, AirDrop did not.
        let achieved = TravelLocalSettings(airdropMode: "Everyone", bluetoothOn: false)
        let applied = TravelLocalPlan.settle(applied: target, current: original, target: target, achieved: achieved)
        XCTAssertEqual(applied, achieved)
        var saved = TravelLocalSnapshot(
            session: 1, before: original, applied: applied,
            highRisk: TravelLocalPlan.highRiskMark(highRisk: true, achieved: achieved)
        )
        XCTAssertEqual(saved.highRisk, false)
        XCTAssertEqual(TravelLocalPlan.step(saved: saved, highRisk: true, again: false), .retryAirdrop)
        // The retry works: both original values are still the ones to put back.
        let retry = TravelLocalSettings(airdropMode: "Off", bluetoothOn: false)
        let plan = TravelLocalPlan.upgrade(saved: saved, current: achieved, target: retry)
        XCTAssertEqual(plan.before, original)
        XCTAssertEqual(plan.applied, retry)
        saved.highRisk = TravelLocalPlan.highRiskMark(highRisk: true, achieved: retry)
        XCTAssertEqual(saved.highRisk, true)
        XCTAssertEqual(TravelLocalPlan.step(saved: saved, highRisk: true, again: false), .nothing)
        XCTAssertEqual(TravelLocalPlan.step(saved: saved, highRisk: true, again: true), .apply)
    }

    func testHighRiskStepForTravelSnapshot() {
        let saved = TravelLocalSnapshot(session: 1, before: TravelLocalSettings(), applied: TravelLocalSettings())
        XCTAssertEqual(TravelLocalPlan.step(saved: saved, highRisk: false, again: false), .nothing)
        XCTAssertEqual(TravelLocalPlan.step(saved: saved, highRisk: true, again: false), .apply)
        XCTAssertNil(TravelLocalPlan.highRiskMark(highRisk: false, achieved: TravelLocalSettings(airdropMode: "Off")))
    }

    func testHighRiskVolumeOption() throws {
        let config = try Fixtures.decode(Config.self, from: "config.json")
        XCTAssertFalse(config.devices.blockNewVolumes)
        XCTAssertEqual(try JSONValue(encoding: config.devices)["block_new_volumes"], .bool(false))
        let on = try JSONDecoder().decode(DevicesConfig.self, from: Data(#"{"block_new_volumes":true}"#.utf8))
        XCTAssertTrue(on.blockNewVolumes)
        XCTAssertFalse(on.blockNewHid)
    }

    func testHighRiskTurnsAirdropOffButNotBluetooth() {
        var config = TravelConfig()
        config.airdropOff = false
        let current = TravelLocalSettings(airdropMode: "Everyone", bluetoothOn: true)
        XCTAssertEqual(TravelLocalPlan.enable(current: current, config: config), current)
        XCTAssertEqual(
            TravelLocalPlan.enable(current: current, config: config, highRisk: true),
            TravelLocalSettings(airdropMode: "Off", bluetoothOn: true)
        )
        // Unknown values are never touched.
        XCTAssertEqual(
            TravelLocalPlan.enable(current: TravelLocalSettings(), config: config, highRisk: true),
            TravelLocalSettings()
        )
    }

    func testHighRiskUpgradeKeepsOriginalValues() {
        let off = TravelLocalSettings(airdropMode: "Off", bluetoothOn: false)
        let original = TravelLocalSettings(airdropMode: "Contacts Only", bluetoothOn: true)
        let saved = TravelLocalSnapshot(session: 1, before: original, applied: off)
        // Still as travel mode left them: the original values are kept, and go back at the end.
        let same = TravelLocalPlan.upgrade(saved: saved, current: off, target: off)
        XCTAssertEqual(same.before, original)
        XCTAssertEqual(same.applied, off)
        XCTAssertEqual(TravelLocalPlan.restore(before: same.before, applied: same.applied, current: off).target, original)
        // Changed by hand while travelling: that value is the one to put back.
        let byHand = TravelLocalSettings(airdropMode: "Everyone", bluetoothOn: false)
        let changed = TravelLocalPlan.upgrade(saved: saved, current: byHand, target: off)
        XCTAssertEqual(changed.before, TravelLocalSettings(airdropMode: "Everyone", bluetoothOn: true))
        XCTAssertEqual(changed.applied, off)
        // Not readable any more: counts as unchanged.
        let unread = TravelLocalPlan.upgrade(saved: saved, current: TravelLocalSettings(), target: TravelLocalSettings())
        XCTAssertEqual(unread.before, original)
        XCTAssertEqual(unread.applied, off)
        // Not changed by travel mode (option off): starts from the current value.
        let untouched = TravelLocalSettings(airdropMode: "Everyone")
        let first = TravelLocalPlan.upgrade(
            saved: TravelLocalSnapshot(session: 1, before: untouched, applied: untouched),
            current: untouched,
            target: TravelLocalSettings(airdropMode: "Off")
        )
        XCTAssertEqual(first.before, untouched)
        XCTAssertEqual(first.applied, TravelLocalSettings(airdropMode: "Off"))
    }

    func testHighRiskSnapshotCompatibility() throws {
        // Saved by an older version: no `highRisk` key.
        let old = Data(#"{"session":7,"before":{"airdropMode":"Everyone"},"applied":{"airdropMode":"Off"}}"#.utf8)
        var snapshot = try JSONDecoder().decode(TravelLocalSnapshot.self, from: old)
        XCTAssertEqual(snapshot.session, 7)
        XCTAssertNil(snapshot.highRisk)
        snapshot.highRisk = true
        // Paths read by scripts/uninstall.sh.
        let json = try JSONValue(encoding: snapshot)
        XCTAssertEqual(json["before"]?["airdropMode"], .string("Everyone"))
        XCTAssertEqual(json["applied"]?["airdropMode"], .string("Off"))
        XCTAssertEqual(json["highRisk"], .bool(true))
    }

    private func check(_ id: String, ok: Bool, severity: String) throws -> PostureCheck {
        let json = #"{"id":"\#(id)","title":"t","ok":\#(ok),"severity":"\#(severity)","detail":"d"}"#
        return try JSONDecoder().decode(PostureCheck.self, from: Data(json.utf8))
    }

    func testHighRiskStepsNeverClaimWhatIsUnknown() throws {
        // Nothing read yet: no step is ok.
        let none = HighRiskSteps.steps(posture: [], lockdownReportedOn: false)
        XCTAssertEqual(none.map(\.kind), HighRiskStep.Kind.allCases)
        XCTAssertTrue(none.allSatisfy { $0.state == .unknown })

        let posture = [
            try check("filevault", ok: true, severity: "medium"),
            try check("remote_login", ok: false, severity: "medium"),
            // Not checked by the daemon: severity `info`.
            try check("screen_sharing", ok: false, severity: "info"),
        ]
        let steps = HighRiskSteps.steps(posture: posture, lockdownReportedOn: true)
        XCTAssertEqual(steps.map(\.state), [.detected, .unknown, .ok, .todo, .unknown])
    }

    // MARK: URL scheme

    private func parse(_ s: String) -> Result<ParabellumURLAction, ParabellumURLError> {
        ParabellumURL.parse(URL(string: s)!)
    }

    private func action(_ s: String, file: StaticString = #filePath, line: UInt = #line) -> ParabellumURLAction? {
        switch parse(s) {
        case .success(let a): return a
        case .failure(let e):
            XCTFail("\(s) refusé : \(e.message)", file: file, line: line)
            return nil
        }
    }

    private func rejected(_ s: String, file: StaticString = #filePath, line: UInt = #line) {
        if case .success(let a) = parse(s) {
            XCTFail("\(s) accepté : \(a)", file: file, line: line)
        }
    }

    func testFinderURLActions() {
        XCTAssertEqual(action("parabellum://clean?path=/Users/me/a.jpg&path=/Users/me/b.pdf"),
                       .cleanMetadata(paths: ["/Users/me/a.jpg", "/Users/me/b.pdf"]))
        XCTAssertEqual(action("parabellum://encrypt?path=/Users/me/Projets"), .encrypt(path: "/Users/me/Projets"))
        XCTAssertEqual(action("parabellum://shred?path=/Users/me/secret.txt"), .shred(paths: ["/Users/me/secret.txt"]))
        XCTAssertEqual(action("parabellum://coffre/open?path=/Users/me/Projets.coffre"), .openCoffre(path: "/Users/me/Projets.coffre"))
        XCTAssertEqual(action("parabellum://coffre/lock?path=/Users/me/Projets.coffre"), .lockCoffre(path: "/Users/me/Projets.coffre"))
        rejected("parabellum://encrypt?path=/a&path=/b")
        rejected("parabellum://encrypt")
        rejected("parabellum://shred?path=relative")
        rejected("parabellum://shred?path=/Users/me/../etc")
        rejected("parabellum://clean?path=/a&force=1")
        // A link alone never destroys: no confirmation policy needed, each opens its own window.
        XCTAssertNil(ParabellumURLAction.shred(paths: ["/x"]).protectionLoweringRequest)
        XCTAssertFalse(ParabellumURLAction.encrypt(path: "/x").policy.requiresConfirmation)
    }

    func testDnsPauseLinks() {
        XCTAssertEqual(action("parabellum://dns/pause"), .dnsPause(minutes: 10))
        XCTAssertEqual(action("parabellum://dns/pause?minutes=30"), .dnsPause(minutes: 30))
        XCTAssertEqual(action("parabellum://dns/resume"), .dnsResume)
        rejected("parabellum://dns/pause?minutes=0")
        rejected("parabellum://dns/pause?minutes=1441")
        rejected("parabellum://dns/pause?minutes=10&x=1")
        // A link that lowers protection is confirmed in the app and needs a fresh authorization.
        XCTAssertTrue(ParabellumURLAction.dnsPause(minutes: 10).policy.requiresConfirmation)
        XCTAssertTrue(ParabellumURLAction.dnsPause(minutes: 10).policy.freshAuthorization)
        XCTAssertFalse(ParabellumURLAction.dnsResume.policy.requiresConfirmation)
    }

    func testURLActions() {
        XCTAssertEqual(action("parabellum://scan/downloads"), .scanDownloads)
        XCTAssertEqual(action("PARABELLUM://Scan/Downloads"), .scanDownloads)
        XCTAssertEqual(action("parabellum:scan/downloads"), .scanDownloads)
        XCTAssertEqual(action("parabellum://vpn/connect"), .vpnConnect)
        XCTAssertEqual(action("parabellum://vpn/disconnect"), .vpnDisconnect)
        XCTAssertEqual(action("parabellum://travel/on"), .travelOn)
        XCTAssertEqual(action("parabellum://travel/off/"), .travelOff)
        XCTAssertEqual(action("parabellum://pause?minutes=15"), .pause(minutes: 15))
        XCTAssertEqual(action("parabellum://pause"), .pause(minutes: 15))
        XCTAssertEqual(action("parabellum://resume"), .resume)
        XCTAssertEqual(action("parabellum://update"), .update(target: .all))
        XCTAssertEqual(action("parabellum://update?target=db"), .update(target: .db))
        XCTAssertEqual(action("parabellum://open"), .open(section: nil))
        XCTAssertEqual(action("parabellum://open/alerts"), .open(section: "alerts"))
    }

    func testURLScanPaths() {
        XCTAssertEqual(
            action("parabellum://scan?path=/Users/camille/Downloads/Mon%20fichier.dmg"),
            .scan(paths: ["/Users/camille/Downloads/Mon fichier.dmg"])
        )
        XCTAssertEqual(
            action("parabellum://scan?path=/a&path=/b/c"),
            .scan(paths: ["/a", "/b/c"])
        )
        rejected("parabellum://scan")
        rejected("parabellum://scan?path=")
        rejected("parabellum://scan?path=relative/file")
        rejected("parabellum://scan?path=/Users/../etc/passwd")
        rejected("parabellum://scan?path=/Users/./x")
        rejected("parabellum://scan?path=/a//b")
        rejected("parabellum://scan?path=/a%00b")
        rejected("parabellum://scan?path=/a%0Ab")
        rejected("parabellum://scan?path=/a&recursive=false")
        let many = (0...ParabellumURL.maxPaths).map { "path=/f\($0)" }.joined(separator: "&")
        rejected("parabellum://scan?\(many)")
    }

    func testURLRejectsOddInput() {
        rejected("https://scan/downloads")
        rejected("parabellum://")
        rejected("parabellum://format/disk")
        rejected("parabellum://vpn")
        rejected("parabellum://vpn/connect?x=1")
        rejected("parabellum://pause?minutes=0")
        rejected("parabellum://pause?minutes=-5")
        rejected("parabellum://pause?minutes=1e3")
        rejected("parabellum://pause?minutes=99999")
        rejected("parabellum://pause?minutes=10&minutes=20")
        rejected("parabellum://update?target=everything")
        rejected("parabellum://open/../settings")
        rejected("parabellum://open/al3rts")
        rejected("parabellum://open/a/b")
        rejected("parabellum://user:pw@resume")
        rejected("parabellum://resume:8080")
    }

    // MARK: Widget

    func testWidgetSnapshotWireFormatAndPath() throws {
        var snapshot = WidgetSnapshot.placeholder
        snapshot.openAlerts = 2
        snapshot.lastScan = 1_793_000_060
        let json = try JSONValue(encoding: snapshot)
        XCTAssertEqual(json["protection_label"]?.stringValue, "Protection active")
        XCTAssertEqual(json["open_alerts"], .int(2))
        XCTAssertEqual(json["travel_active"], .bool(false))
        let back = try JSONDecoder().decode(WidgetSnapshot.self, from: JSONEncoder().encode(snapshot))
        XCTAssertEqual(back, snapshot)
        let dir = WidgetSnapshot.containerDataDirectory(home: URL(fileURLWithPath: "/Users/camille"))
        XCTAssertEqual(dir.path, "/Users/camille/Library/Containers/com.wldeus.parabellum.widget/Data")
        XCTAssertTrue(WidgetSnapshot.widgetBundleId.hasPrefix("com.wldeus.parabellum."))
    }

    func testURLExamplesAllParse() {
        for example in ParabellumURL.examples {
            XCTAssertNotNil(action(example.url), example.title)
        }
    }

    // MARK: URL action policy (v2-new review #1)

    func testURLPolicyLoweringActionsNeedConfirmationAndFreshAuth() {
        for url in ["parabellum://vpn/disconnect", "parabellum://travel/off", "parabellum://pause?minutes=10080"] {
            guard let a = action(url) else { continue }
            let p = a.policy
            XCTAssertTrue(p.requiresConfirmation, url)
            XCTAssertTrue(p.freshAuthorization, url)
            XCTAssertFalse(p.retryOnAuthRequired, url)
            XCTAssertNotNil(p.confirmationTitle, url)
        }
        XCTAssertEqual(
            ParabellumURLAction.pause(minutes: 10080).policy.confirmationTitle,
            "Un lien demande de mettre la protection en pause pendant 7 j."
        )
    }

    func testURLPolicyScanNeverRetriesAuth() {
        let p = ParabellumURLAction.scan(paths: ["/Library/Keychains"]).policy
        XCTAssertFalse(p.requiresConfirmation)
        XCTAssertFalse(p.retryOnAuthRequired)
        XCTAssertNil(p.confirmationTitle)
    }

    func testURLPolicyMatchesRequestClassification() {
        let all: [ParabellumURLAction] = [
            .scan(paths: ["/tmp/x"]), .scanDownloads, .vpnConnect, .vpnDisconnect, .travelOn, .travelOff,
            .pause(minutes: 1), .resume, .update(target: .all), .open(section: nil),
        ]
        for a in all {
            XCTAssertFalse(a.policy.retryOnAuthRequired, "\(a)")
            XCTAssertEqual(a.policy.requiresConfirmation, a.protectionLoweringRequest?.requiresAdmin ?? false, "\(a)")
        }
        XCTAssertFalse(ParabellumURLAction.resume.policy.requiresConfirmation)
        XCTAssertFalse(ParabellumURLAction.travelOn.policy.requiresConfirmation)
    }
}
