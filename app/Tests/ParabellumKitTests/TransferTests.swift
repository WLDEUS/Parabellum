import Foundation
@testable import ParabellumKit
import XCTest

final class TransferTests: XCTestCase {
    private let key = "AGE-SECRET-KEY-PQ-1TESTONLY"
    private var onionLink: String { "parabellum://receive#v=1&o=abcdefghijklmnop.onion&k=\(key)" }

    private func event(_ json: String) -> TransferEvent? {
        TransferEvent.decode(Data(json.utf8))
    }

    // MARK: Events

    func testDecodesEveryEvent() {
        XCTAssertEqual(event(#"{"event":"sealing"}"#), .sealing)
        XCTAssertEqual(
            event(#"{"event":"sealed","bytes":2048,"files":3,"skipped":["lien"],"cleaned":["a.jpg"],"not_cleaned":["b.pdf"]}"#),
            .sealed(TransferSealed(bytes: 2048, files: 3, skipped: ["lien"], cleaned: ["a.jpg"], notCleaned: ["b.pdf"]))
        )
        XCTAssertEqual(event(#"{"event":"tor","percent":45}"#), .tor(percent: 45))
        let expiry = Date(timeIntervalSince1970: 1_798_027_200) // 2026-12-23T12:00:00Z
        for text in ["2026-12-23T12:00:00Z", "2026-12-23T12:00:00.123456789Z", "2026-12-23T13:00:00+01:00"] {
            XCTAssertEqual(event(#"{"event":"ready","link":"L","expires_at":""# + text + #""}"#), .ready(link: "L", expiresAt: expiry), text)
        }
        XCTAssertEqual(event(#"{"event":"connected"}"#), .connected)
        XCTAssertEqual(event(#"{"event":"progress","done":10,"total":5000000000}"#), .progress(done: 10, total: 5_000_000_000))
        XCTAssertEqual(event(#"{"event":"delivered","confirmed":true}"#), .delivered(confirmed: true))
        XCTAssertEqual(event(#"{"event":"expired"}"#), .expired)
        XCTAssertEqual(event(#"{"event":"cancelled"}"#), .cancelled)
        XCTAssertEqual(
            event(#"{"event":"packed","file":"/tmp/t.age","link":"L","bytes":7}"#),
            .packed(TransferPacked(file: "/tmp/t.age", link: "L", bytes: 7))
        )
        XCTAssertEqual(event(#"{"event":"link","link":"L"}"#), .link("L"))
        XCTAssertEqual(event(#"{"event":"opening"}"#), .opening)
        XCTAssertEqual(event(#"{"event":"password_required","retry":true}"#), .passwordRequired(retry: true))
        XCTAssertEqual(
            event(#"{"event":"received","folder":"/d","files":["a","b/c"],"bytes":9,"scan":{"state":"started","job_id":"j1"}}"#),
            .received(TransferReceived(folder: "/d", files: ["a", "b/c"], bytes: 9, scan: .started(jobId: "j1")))
        )
        XCTAssertEqual(
            event(#"{"event":"error","code":"busy","message":"Occupé."}"#),
            .failed(TransferFailure(code: "busy", message: "Occupé."))
        )
    }

    func testReceivedFilesAreNotScannedUnlessTheCLISaysSo() {
        for scan in ["", #","scan":{"state":"unavailable"}"#, #","scan":{"state":"started"}"#, #","scan":"started""#] {
            XCTAssertEqual(
                event(#"{"event":"received","folder":"/d","files":[],"bytes":0"# + scan + "}"),
                .received(TransferReceived(folder: "/d", files: [], bytes: 0, scan: .unavailable)), scan
            )
        }
    }

    func testDecodingIsTolerant() {
        XCTAssertNil(event(""))
        XCTAssertNil(event("not json"))
        XCTAssertNil(event("[1]"))
        XCTAssertNil(event(#"{"event":"from_the_future","x":1}"#))
        XCTAssertNil(event(#"{"event":"ready"}"#))
        XCTAssertEqual(event(#"{"event":"sealing","new_field":[1]}"#), .sealing)
        XCTAssertEqual(event(#"{"event":"sealed","files":"?"}"#), .sealed(TransferSealed()))
        XCTAssertEqual(event(#"{"event":"tor","percent":250}"#), .tor(percent: 100))
        XCTAssertEqual(event(#"{"event":"progress","done":-1,"total":1e300}"#), .progress(done: 0, total: 0))
        XCTAssertEqual(event(#"{"event":"error","code":"cancelled"}"#), .cancelled)
    }

    func testEventDescriptionHidesTheLink() {
        let events: [TransferEvent] = [
            .ready(link: onionLink, expiresAt: nil), .link(onionLink),
            .packed(TransferPacked(file: "/f", link: onionLink, bytes: 1)),
        ]
        for event in events {
            XCTAssertFalse("\(event)".contains(key))
            XCTAssertFalse(String(reflecting: event).contains(key))
        }
    }

    // MARK: Lines

    func testSplitsLinesCutInsideACharacter() {
        let bytes = Data("{\"n\":\"été\"}\n\n{\"n\":\"🙂\"}\nfin".utf8)
        // Every possible cut, then one byte at a time.
        for cut in 0...bytes.count {
            var splitter = TransferLineSplitter()
            let lines = splitter.append(Data(bytes.prefix(cut))) + splitter.append(bytes.dropFirst(cut))
            XCTAssertEqual(lines.map { String(decoding: $0, as: UTF8.self) }, ["{\"n\":\"été\"}", "", "{\"n\":\"🙂\"}"], "\(cut)")
            XCTAssertEqual(splitter.finish(), Data("fin".utf8))
            XCTAssertNil(splitter.finish())
        }
        var splitter = TransferLineSplitter()
        var lines: [Data] = []
        for byte in bytes {
            lines += splitter.append(Data([byte]))
        }
        XCTAssertEqual(lines.count, 3)
        XCTAssertEqual(lines.last, Data("{\"n\":\"🙂\"}".utf8))
    }

    // MARK: Arguments

    func testArguments() {
        XCTAssertEqual(
            TransferCommand.send(paths: ["/a", "--hours"], hours: 6, cleanMetadata: true).arguments,
            ["transfer", "send", "--hours", "6", "--clean-metadata", "--", "/a", "--hours"]
        )
        XCTAssertEqual(
            TransferCommand.pack(paths: ["/a"], outputDir: "/out", cleanMetadata: false).arguments,
            ["transfer", "pack", "--output-dir", "/out", "--", "/a"]
        )
        XCTAssertEqual(
            TransferCommand.link.arguments,
            ["transfer", "link"]
        )
        XCTAssertEqual(TransferCommand.receive(file: nil).arguments, ["transfer", "receive"])
        XCTAssertEqual(TransferCommand.receive(file: "/t.age").arguments, ["transfer", "receive", "--file", "/t.age"])
    }

    func testStdinLine() {
        XCTAssertEqual(TransferProcess.stdinLine(""), Data([0x0A]))
        XCTAssertEqual(TransferProcess.stdinLine("é"), Data([0xC3, 0xA9, 0x0A]))
        XCTAssertNil(TransferProcess.stdinLine("a\nb"))
        XCTAssertNil(TransferProcess.stdinLine("a\r\nb"))
    }

    // MARK: Process (a shell script stands for the CLI)

    private func script(_ body: String) throws -> String {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("pb-transfer-\(UUID().uuidString).sh")
        try Data("#!/bin/sh\n\(body)\n".utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        addTeardownBlock { _ = try? FileManager.default.removeItem(at: url) }
        return url.path
    }

    func testProcessGivesSecretsOnStdinOnly() async throws {
        let cli = try script("""
        case "$*" in *motdepasse*) exit 9;; esac
        [ "$1 $2 $3" = "--json transfer receive" ] || exit 8
        read -r first
        [ "$first" = "motdepasse1" ] || exit 7
        echo 'noise' >&2
        echo '{"event":"password_required","retry":false}'
        read -r second
        [ "$second" = "motdepasse2" ] || exit 6
        printf '{"event":"received","folder":"/d","files":["a"],"bytes":1}'
        """)
        let process = try TransferProcess.start(.receive(file: nil), secret: "motdepasse1", executable: cli)
        var events: [TransferEvent] = []
        for await event in process.events {
            events.append(event)
            if event == .passwordRequired(retry: false) {
                XCTAssertTrue(process.send(password: "motdepasse2"))
            }
        }
        XCTAssertEqual(events, [
            .passwordRequired(retry: false),
            .received(TransferReceived(folder: "/d", files: ["a"], bytes: 1)),
        ])
    }

    func testCancelClosesStdin() async throws {
        let cli = try script("""
        read -r first
        echo '{"event":"sealing"}'
        cat > /dev/null
        echo '{"event":"cancelled"}'
        """)
        let process = try TransferProcess.start(.receive(file: nil), secret: "", executable: cli)
        var events: [TransferEvent] = []
        for await event in process.events {
            events.append(event)
            if event == .sealing { process.cancel(grace: 30) }
        }
        XCTAssertEqual(events, [.sealing, .cancelled])
        XCTAssertFalse(process.send(password: "x"))
    }

    func testProcessWithoutAnswerFails() async throws {
        let cli = try script("exit 3")
        let process = try TransferProcess.start(.receive(file: nil), secret: "", executable: cli)
        var events: [TransferEvent] = []
        for await event in process.events {
            events.append(event)
        }
        guard events.count == 1, case .failed(let failure) = events[0] else {
            return XCTFail("\(events)")
        }
        XCTAssertEqual(failure.code, "exited")
    }

    // MARK: State

    func testSendState() {
        var state = TransferState()
        state.apply(.sealing)
        XCTAssertEqual(state.phase, .idle, "nothing was launched")
        state = .started()
        XCTAssertTrue(state.isRunning)
        state.apply(.sealing)
        state.apply(.sealed(TransferSealed(bytes: 4, files: 1)))
        state.apply(.tor(percent: 50))
        XCTAssertEqual(state.phase, .tor)
        state.apply(.ready(link: onionLink, expiresAt: nil))
        state.apply(.tor(percent: 100))
        XCTAssertEqual(state.phase, .ready)
        XCTAssertNil(state.fraction)
        state.apply(.progress(done: 1, total: 4))
        XCTAssertEqual(state.fraction, 0.25)
        state.apply(.delivered(confirmed: true))
        XCTAssertEqual(state.phase, .delivered(confirmed: true))
        XCTAssertFalse(state.isRunning)
        XCTAssertNil(state.link)
        state.apply(.expired)
        XCTAssertEqual(state.phase, .delivered(confirmed: true))
    }

    func testReceiveStateAsksForThePassword() {
        var state = TransferState.started()
        state.apply(.passwordRequired(retry: false))
        XCTAssertTrue(state.isRunning)
        state.passwordSent()
        XCTAssertEqual(state.phase, .opening)
        state.apply(.passwordRequired(retry: true))
        XCTAssertEqual(state.phase, .passwordRequired(retry: true))
    }

    // MARK: Links

    private func parse(_ text: String) -> Result<ParabellumURLAction, ParabellumURLError> {
        guard let url = URL(string: text) else { return .failure(ParabellumURL.invalidTransferLink) }
        return ParabellumURL.parse(url)
    }

    func testReceiveLink() {
        let links = [
            onionLink,
            "parabellum://receive#v=1&k=\(key)",
            "parabellum://receive#v=1&u=https%3A%2F%2Fexample%2Eorg%2Ft%2Eage&k=\(key)",
        ]
        for link in links {
            XCTAssertEqual(parse(link), .success(.receiveTransfer(link: link)))
        }
        // Rewritten by the program that passed it on.
        XCTAssertEqual(parse("PARABELLUM://Receive/#v=1&k=\(key)"), .success(.receiveTransfer(link: "parabellum://receive#v=1&k=\(key)")))
        // The app asks in its own screen: neither administrator nor protection confirmation.
        let policy = ParabellumURLAction.receiveTransfer(link: onionLink).policy
        XCTAssertFalse(policy.requiresConfirmation)
        XCTAssertFalse(policy.freshAuthorization)
    }

    func testReceiveLinkRejectionsNeverRepeatTheKey() {
        let rejected = [
            "parabellum://receive",
            "parabellum://receive#",
            "parabellum://receive?k=\(key)",
            "parabellum://receive?x=1#v=1&k=\(key)",
            "parabellum://receive?#v=1&k=\(key)",
            "parabellum://receive/\(key)#v=1&k=\(key)",
            "parabellum:receive#v=1&k=\(key)",
            "parabellum:recieve#v=1&k=\(key)",
            "parabellum://recieve/\(key)",
            "parabellum://scan?\(key)=1",
            "parabellum://user@receive#v=1&k=\(key)",
            "parabellum://receive:80#v=1&k=\(key)",
            "parabellum://receive#v=1&k=\(key)&x=1",
            "parabellum://receive#v=1&k=\(key)&k=\(key)",
            "parabellum://receive#v=1&k=\(key)&",
            "parabellum://receive#v=1&k=\(key)" + String(repeating: "A", count: ParabellumURL.maxTransferLinkLength),
        ]
        for link in rejected {
            guard case .failure(let error) = parse(link) else {
                XCTFail("accepted: \(link.prefix(80))")
                continue
            }
            XCTAssertFalse(error.message.lowercased().contains(key.lowercased()), link)
        }
    }

    func testOtherActionsKeepTheirFragmentBehaviour() {
        XCTAssertEqual(parse("parabellum://resume#x"), .success(.resume))
    }

    func testPastedLink() {
        XCTAssertEqual(TransferLink.check("  \(onionLink)\n"), .success(onionLink))
        for text in ["", "hello", "https://example.org/#k=\(key)", "parabellum://resume"] {
            XCTAssertEqual(TransferLink.check(text), .failure(ParabellumURL.invalidTransferLink), text)
        }
    }

    func testLinkDisplay() {
        XCTAssertEqual(TransferLink.masked(onionLink), "parabellum://receive#v=1&o=abcdefgh…&k=••••••••")
        XCTAssertEqual(TransferLink.source(of: onionLink), .direct)
        XCTAssertEqual(TransferLink.source(of: "parabellum://receive#v=1&k=\(key)"), .file)
        XCTAssertEqual(
            TransferLink.source(of: "parabellum://receive#v=1&u=https%3A%2F%2Fexample%2Eorg%2Ft%2Eage&k=\(key)"),
            .host("example.org")
        )
    }
}
