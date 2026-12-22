import AppKit
import ParabellumKit
import SwiftUI

@main
struct ParabellumApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    private var model: AppModel { AppModel.shared }

    @MainActor init() {
        // Before any scene is built: a second copy must not add a menu bar icon or restore a window.
        // State restoration off: the main window opens on request only (menu bar, link, notification).
        UserDefaults.standard.register(defaults: [
            "NSQuitAlwaysKeepsWindows": false,
            "ApplePersistenceIgnoreState": true,
        ])
        SingleInstance.claim()
    }

    var body: some Scene {
        MenuBarExtra(isInserted: .constant(!SingleInstance.isSecondary)) {
            MenuBarContentView()
                .environment(model)
        } label: {
            MenuBarLabel(model: model)
        }
        .menuBarExtraStyle(.window)

        Window("Parabellum", id: AppModel.mainWindowId) {
            MainWindowView()
                .environment(model)
        }
        .defaultSize(width: 1040, height: 700)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Réglages…") {
                    model.showMainWindow(section: .settings)
                }
                .keyboardShortcut(",", modifiers: .command)
            }
        }
    }
}

/// Menu bar icon reflecting the protection state. Also captures `openWindow` as early as possible.
struct MenuBarLabel: View {
    var model: AppModel
    @Environment(\.openWindow) private var openWindow

    @AppStorage("menuBarColor") private var colored = true

    var body: some View {
        Image(nsImage: MenuBarIcon.image(symbol: model.menuBarSymbol, level: model.menuBarLevel, colored: colored))
            .accessibilityLabel(MenuBarIcon.accessibilityLabel(model.menuBarLevel))
            .onAppear {
                model.registerOpenWindow(openWindow)
            }
    }
}

/// Menu bar images are template (monochrome) unless built as a non-template `NSImage`.
enum MenuBarIcon {
    static func color(_ level: AppModel.MenuBarLevel) -> NSColor? {
        switch level {
        case .neutral: return nil
        case .ok: return .systemGreen
        case .warning: return .systemOrange
        case .threat: return .systemRed
        }
    }

    static func image(symbol: String, level: AppModel.MenuBarLevel, colored: Bool) -> NSImage {
        let base = NSImage(systemSymbolName: symbol, accessibilityDescription: "Parabellum")
            ?? NSImage(systemSymbolName: "shield", accessibilityDescription: "Parabellum")
            ?? NSImage()
        let size = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
        guard colored, let c = color(level) else {
            let img = base.withSymbolConfiguration(size) ?? base
            img.isTemplate = true
            return img
        }
        let conf = size.applying(NSImage.SymbolConfiguration(paletteColors: [c]))
        let img = base.withSymbolConfiguration(conf) ?? base
        img.isTemplate = false
        return img
    }

    static func accessibilityLabel(_ level: AppModel.MenuBarLevel) -> String {
        switch level {
        case .neutral: return "Parabellum"
        case .ok: return String(localized: "Parabellum : tout va bien")
        case .warning: return String(localized: "Parabellum : à surveiller")
        case .threat: return String(localized: "Parabellum : menace ou protection indisponible")
        }
    }
}
