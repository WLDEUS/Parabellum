import AppKit
import XCTest

@testable import Parabellum

/// SwiftUI shows a closed `Window` again without rebuilding its views: the accessor must report it each
/// time it becomes key, or the app stays without a Dock icon or menu bar after a reopening.
@MainActor
final class WindowAccessorTests: XCTestCase {
    func testReportsTheWindowAgainWhenItBecomesKey() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 100, height: 100),
            styleMask: [.titled], backing: .buffered, defer: true
        )
        window.isReleasedWhenClosed = false
        let view = WindowReportingView()
        var reported: [NSWindow] = []
        let first = expectation(description: "reported when added to the window")
        view.onWindow = { window in
            reported.append(window)
            if reported.count == 1 { first.fulfill() }
        }
        window.contentView?.addSubview(view)
        wait(for: [first], timeout: 2)

        NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: window)
        XCTAssertEqual(reported.count, 2)
        XCTAssertTrue(reported.allSatisfy { $0 === window })

        view.removeFromSuperview()
        NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: window)
        XCTAssertEqual(reported.count, 2)
    }
}
