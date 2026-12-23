import Foundation
import ParabellumKit
import XCTest

/// Panic button: the one-second hold, the daemon / CLI answers, the summary shown on return.
final class PanicTests: XCTestCase {
    // MARK: Hold

    func testReleaseBeforeOneSecondCancels() {
        var hold = PanicHold()
        hold.press(at: 100)
        XCTAssertTrue(hold.isHeld)
        XCTAssertFalse(hold.update(at: 100.5))
        XCTAssertFalse(hold.release(at: 100.99))
        XCTAssertFalse(hold.isHeld)
        XCTAssertFalse(hold.update(at: 102), "plus rien après la relâche")
        // A new press starts from zero.
        hold.press(at: 103)
        XCTAssertFalse(hold.update(at: 103.9))
        XCTAssertTrue(hold.update(at: 104))
    }

    func testFiresOncePerPress() {
        var hold = PanicHold()
        hold.press(at: 10)
        XCTAssertTrue(hold.update(at: 11))
        XCTAssertFalse(hold.update(at: 11.05))
        XCTAssertFalse(hold.update(at: 60))
        XCTAssertFalse(hold.release(at: 61))
        hold.press(at: 70)
        XCTAssertTrue(hold.update(at: 71.2))
    }

    func testKeyRepeatsDoNotRestartTheHold() {
        var hold = PanicHold()
        hold.press(at: 0)
        for step in 1...9 {
            hold.press(at: Double(step) / 10)
        }
        XCTAssertTrue(hold.update(at: 1))
        hold.press(at: 1.1)
        XCTAssertFalse(hold.update(at: 5), "une répétition ne redéclenche pas")
    }

    func testReleaseAfterTheThresholdStillFires() {
        var hold = PanicHold()
        hold.press(at: 0)
        XCTAssertFalse(hold.update(at: 0.98))
        XCTAssertTrue(hold.release(at: 1.02))
        XCTAssertFalse(hold.release(at: 1.03))
    }

    func testCancelledOrNeverPressedDoesNotFire() {
        var hold = PanicHold()
        XCTAssertFalse(hold.update(at: 50))
        XCTAssertFalse(hold.release(at: 50))
        hold.press(at: 60)
        hold.cancel()
        XCTAssertFalse(hold.update(at: 70))
    }

    // MARK: Decoding

    func testStatusDecoding() throws {
        let cut = try JSONDecoder().decode(PanicStatus.self, from: Data(#"{"network_cut":true,"since":1793000000}"#.utf8))
        XCTAssertTrue(cut.networkCut)
        XCTAssertEqual(cut.sinceDate, Date(timeIntervalSince1970: 1_793_000_000))
        let normal = try JSONDecoder().decode(PanicStatus.self, from: Data(#"{"network_cut":false,"since":null}"#.utf8))
        XCTAssertEqual(normal, PanicStatus(networkCut: false))
        XCTAssertNil(normal.sinceDate)
    }

    func testLockAllDecoding() throws {
        let json = #"{"locked":["/Users/q/Coffre.sparsebundle"],"failed":[{"path":"/Users/q/Paie.coffre","message":"volume occupé"}]}"#
        let result = try VaultCLI.decode(PanicVaultResult.self, from: Data(json.utf8))
        XCTAssertEqual(result.locked, ["/Users/q/Coffre.sparsebundle"])
        XCTAssertEqual(result.failed, [PanicVaultFailure(path: "/Users/q/Paie.coffre", message: "volume occupé")])
        let empty = try VaultCLI.decode(PanicVaultResult.self, from: Data(#"{"locked":[],"failed":[]}"#.utf8))
        XCTAssertEqual(empty, PanicVaultResult(locked: [], failed: []))
        let error = Data(#"{"error":{"code":"other","message":"hdiutil introuvable"}}"#.utf8)
        XCTAssertThrowsError(try VaultCLI.decode(PanicVaultResult.self, from: error))
    }

    // MARK: Outcome

    func testSuccessfulOutcome() throws {
        let outcome = PanicOutcome(
            date: Date(timeIntervalSince1970: 1_793_000_000),
            vaults: PanicVaultResult(locked: ["/Users/q/Impôts.coffre", "/Users/q/Paie.coffre"], failed: []),
            networkCut: true,
            screenLocked: true
        )
        XCTAssertTrue(outcome.succeeded)
        XCTAssertNil(outcome.failureNotice)
        XCTAssertEqual(outcome.lines.count, 3)
        XCTAssertTrue(outcome.summary.contains("2"), outcome.summary)
        // Kept in the app's defaults: no folder name in there.
        let saved = String(decoding: try JSONEncoder().encode(outcome), as: UTF8.self)
        XCTAssertFalse(saved.contains("Paie") || saved.contains("coffre"), saved)
        let copy = try JSONDecoder().decode(PanicOutcome.self, from: JSONEncoder().encode(outcome))
        XCTAssertEqual(copy, outcome)
    }

    func testNothingOpenIsNotAFailure() {
        let outcome = PanicOutcome(
            date: Date(), vaults: PanicVaultResult(locked: [], failed: []), networkCut: true, screenLocked: true
        )
        XCTAssertTrue(outcome.succeeded)
        XCTAssertEqual(outcome.lines.count, 3)
    }

    func testFailuresAreNamedWithoutFolders() throws {
        let outcome = PanicOutcome(
            date: Date(),
            vaults: PanicVaultResult(locked: [], failed: [PanicVaultFailure(path: "/Users/q/Paie.coffre", message: "volume occupé")]),
            networkCut: false,
            networkError: "service injoignable",
            screenLocked: true
        )
        XCTAssertEqual(outcome.failedActions, [.vaults, .network])
        XCTAssertEqual(outcome.stillOpenCount, 1)
        XCTAssertFalse(outcome.summary.contains("Paie"), outcome.summary)
        XCTAssertTrue(outcome.summary.contains("service injoignable"), outcome.summary)
        // The notification shows on the lock screen.
        let notice = try XCTUnwrap(outcome.failureNotice)
        XCTAssertFalse(notice.contains("Paie"), notice)
        XCTAssertFalse(notice.contains("occupé"), notice)
    }

    func testUnknownVaultResultIsAFailure() {
        let outcome = PanicOutcome(date: Date(), vaults: nil, networkCut: true, screenLocked: false)
        XCTAssertNotNil(outcome.vaultError)
        XCTAssertEqual(outcome.failedActions, [.vaults, .screen])
    }

    // MARK: Requests

    /// Cutting needs no password, restoring does.
    func testRequests() throws {
        let expected: [(request: Request, command: String, admin: Bool, mutating: Bool)] = [
            (.panicStatus, "panic_status", false, false),
            (.panicCutNetwork, "panic_cut_network", false, true),
            (.panicRestoreNetwork, "panic_restore_network", true, true),
        ]
        for item in expected {
            XCTAssertEqual(item.request.requiresAdmin, item.admin, item.command)
            XCTAssertEqual(item.request.isMutating, item.mutating, item.command)
            let sent = try JSONValue(data: item.request.encode(id: 7))
            XCTAssertEqual(sent, .object(["id": .int(7), "cmd": .string(item.command)]))
        }
    }
}
