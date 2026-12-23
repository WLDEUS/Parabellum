import Foundation
import ParabellumKit
import XCTest

/// VPN key payloads, requests and the files written on the drive.
final class VpnKeyTests: XCTestCase {
    private var folder = URL(fileURLWithPath: "/nonexistent")

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("vpn-key-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: folder.appendingPathComponent(path).path)
    }

    private func mode(_ path: String) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: folder.appendingPathComponent(path).path)
        return try XCTUnwrap(attributes[.posixPermissions] as? Int)
    }

    // MARK: Files

    func testWritesFilesWithModes() throws {
        try VpnKeyFiles.write([
            VpnKeyFile(path: "Cle-VPN/Demarrer-Mac.command", content: "#!/bin/sh\n", executable: true),
            VpnKeyFile(path: "Cle-VPN/donnees/cle", content: "secret\n", executable: false),
        ], to: folder)
        XCTAssertEqual(try mode("Cle-VPN/Demarrer-Mac.command"), 0o755)
        XCTAssertEqual(try mode("Cle-VPN/donnees/cle"), 0o600)
        let written = try String(contentsOf: folder.appendingPathComponent("Cle-VPN/donnees/cle"), encoding: .utf8)
        XCTAssertEqual(written, "secret\n")
    }

    func testRefusesUnsafePathsBeforeWritingAnything() {
        let paths = [
            "/etc/passwd", "../x", "Cle-VPN/../x", "Cle-VPN/./x", "Cle-VPN//x", "Cle-VPN/x/", "Cle-VPN",
            "autre/x", "",
        ]
        for path in paths {
            let files = [
                VpnKeyFile(path: "Cle-VPN/ok", content: "a", executable: false),
                VpnKeyFile(path: path, content: "b", executable: false),
            ]
            XCTAssertThrowsError(try VpnKeyFiles.write(files, to: folder), path) { error in
                XCTAssertEqual(error as? VpnKeyWriteError, .unsafePath(path))
            }
            XCTAssertFalse(exists("Cle-VPN"), path)
        }
    }

    func testRefusesAnExistingFolderAndKeepsIt() throws {
        let existing = folder.appendingPathComponent("Cle-VPN", isDirectory: true)
        try FileManager.default.createDirectory(at: existing, withIntermediateDirectories: false)
        let files = [VpnKeyFile(path: "Cle-VPN/x", content: "a", executable: false)]
        XCTAssertThrowsError(try VpnKeyFiles.write(files, to: folder)) { error in
            XCTAssertEqual(error as? VpnKeyWriteError, .alreadyExists)
        }
        XCTAssertTrue(exists("Cle-VPN"))
        XCTAssertFalse(exists("Cle-VPN/x"))
    }

    func testAFailedWriteRemovesWhatWasWritten() {
        let file = VpnKeyFile(path: "Cle-VPN/x", content: "a", executable: false)
        XCTAssertThrowsError(try VpnKeyFiles.write([file, file], to: folder))
        XCTAssertFalse(exists("Cle-VPN"))
    }

    // MARK: Protocol

    func testStatusDecoding() throws {
        let json = """
        {"listening":true,"listen_port":8822,"keys":[{"id":"0a1b2c3d","label":"Bureau","created_at":1,
        "expires_at":2,"connected":false,"socks_port":17080,"in_use":true}]}
        """
        let status = try JSONDecoder().decode(VpnKeyStatus.self, from: Data(json.utf8))
        XCTAssertEqual(status.listenPort, 8822)
        XCTAssertNil(status.message)
        XCTAssertNil(status.keys[0].peerIp)
        XCTAssertTrue(status.keys[0].inUse)
        XCTAssertEqual(status.keys[0].proxyAddress, "127.0.0.1:17080")
    }

    func testRequests() throws {
        XCTAssertEqual(
            try Request.vpnKeyCreate(label: "Bureau", addresses: [], expiresDays: 90).jsonObject(id: 1),
            .object([
                "id": .int(1), "cmd": .string("vpn_key_create"), "label": .string("Bureau"),
                "addresses": .array([]), "expires_days": .int(90),
            ])
        )
        XCTAssertEqual(
            try Request.vpnKeyUse(id: nil).jsonObject(id: 2),
            .object(["id": .int(2), "cmd": .string("vpn_key_use")])
        )
        XCTAssertEqual(
            try Request.vpnKeyRevoke(id: "0a1b2c3d").jsonObject(id: 3),
            .object(["id": .int(3), "cmd": .string("vpn_key_revoke"), "key_id": .string("0a1b2c3d")])
        )
        XCTAssertEqual(Request.vpnKeyStatus.command, "vpn_key_status")
        XCTAssertEqual(Request.vpnKeyRevoke(id: "a").command, "vpn_key_revoke")
        XCTAssertFalse(Request.vpnKeyStatus.requiresAdmin)
        XCTAssertTrue(Request.vpnKeyCreate(label: "x", addresses: []).requiresAdmin)
        XCTAssertTrue(Request.vpnKeyRevoke(id: "a").requiresAdmin)
        XCTAssertTrue(Request.vpnKeyUse(id: nil).requiresAdmin)
    }
}
