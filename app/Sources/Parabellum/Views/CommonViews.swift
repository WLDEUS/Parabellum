import AppKit
import ParabellumKit
import SwiftUI

/// Small colored capsule.
struct Pill: View {
    let text: String
    let color: Color
    var symbol: String?

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
            }
            Text(text)
        }
        .font(.caption.weight(.semibold))
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .foregroundStyle(color)
        .background(color.opacity(0.14), in: Capsule(style: .continuous))
    }
}

struct VerdictBadge: View {
    let verdict: Verdict

    var body: some View {
        Pill(text: verdict.label, color: verdict.color, symbol: verdict.symbol)
    }
}

struct SeverityBadge: View {
    let severity: Severity

    var body: some View {
        Pill(text: severity.label, color: severity.color, symbol: severity.symbol)
    }
}

/// "Label    value" row for detail panes.
struct InfoRow: View {
    let label: String
    let value: String
    var monospaced = false
    var selectable = true

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(width: 150, alignment: .leading)
            Group {
                if selectable {
                    Text(value).textSelection(.enabled)
                } else {
                    Text(value)
                }
            }
            .font(monospaced ? .system(.body, design: .monospaced) : .body)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Detections table used by scans, quarantine and alerts.
struct DetectionList: View {
    let detections: [Detection]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(detections.enumerated()), id: \.offset) { _, detection in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: detection.severity.symbol)
                        .foregroundStyle(detection.severity.color)
                    Text(detection.name)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                    Text(detection.engine.label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(PBFormat.percent(detection.confidence))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let details = detection.details {
                        Text(details)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
        }
    }
}

/// Banner at the top of the main window (errors and confirmations).
struct BannerView: View {
    let banner: Banner
    let onClose: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(banner.isError ? Color.orange : Color.green)
            Text(banner.message)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                onClose()
            } label: {
                Image(systemName: "xmark")
            }
            .buttonStyle(.borderless)
            .help("Fermer")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .floatingSurface(cornerRadius: Brand.Radius.card, tint: banner.isError ? .orange : .green)
        .padding(.horizontal, 16)
        .padding(.top, 10)
        .transition(.move(edge: .top).combined(with: .opacity))
    }
}

/// Section card used by the dashboard and other screens.
struct Card<Content: View>: View {
    let title: String
    var symbol: String?
    @ViewBuilder let content: () -> Content

    var tint: Color = Brand.accent

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                if let symbol {
                    Image(systemName: symbol)
                        .font(.headline)
                        .foregroundStyle(tint)
                }
                Text(title)
                    .font(.headline)
                Spacer(minLength: 0)
            }
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassSurface()
    }
}

/// Full screen: the data could not be loaded (which is not the same as an empty list).
struct DataUnavailableView: View {
    let retry: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label("Données indisponibles", systemImage: "exclamationmark.triangle")
        } description: {
            Text("Le service n'a pas fourni ces données. Elles ne sont pas forcément vides.")
        } actions: {
            Button("Réessayer", action: retry)
        }
    }
}

/// One-line version of `DataUnavailableView`, for cards.
struct DataUnavailableRow: View {
    let retry: () -> Void

    var body: some View {
        HStack {
            Label("Indisponible : le service n'a pas fourni ces données.", systemImage: "exclamationmark.triangle")
                .foregroundStyle(.secondary)
            Spacer()
            Button("Réessayer", action: retry)
        }
    }
}

/// Toolbar refresh button with a spinner while loading.
struct RefreshButton: View {
    let isLoading: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            if isLoading {
                ProgressView().controlSize(.small)
            } else {
                Label("Actualiser", systemImage: "arrow.clockwise")
            }
        }
        .help("Actualiser")
        .disabled(isLoading)
    }
}

/// Gives access to the hosting `NSWindow`: when the view joins it, then each time the window becomes key.
/// SwiftUI keeps a closed `Window` and shows the same one again without rebuilding its views, so a single
/// callback at creation would miss every reopening.
struct WindowAccessor: NSViewRepresentable {
    let onWindow: (NSWindow) -> Void

    func makeNSView(context: Context) -> WindowReportingView {
        let view = WindowReportingView()
        view.onWindow = onWindow
        return view
    }

    func updateNSView(_ nsView: WindowReportingView, context: Context) {
        nsView.onWindow = onWindow
    }
}

final class WindowReportingView: NSView {
    var onWindow: ((NSWindow) -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        let center = NotificationCenter.default
        center.removeObserver(self, name: NSWindow.didBecomeKeyNotification, object: nil)
        guard let window else { return }
        center.addObserver(self, selector: #selector(report), name: NSWindow.didBecomeKeyNotification, object: window)
        // Not during the view update that inserts this view.
        DispatchQueue.main.async { [weak self] in self?.report() }
    }

    @objc private func report() {
        if let window {
            onWindow?(window)
        }
    }
}

/// Edits a list of strings (paths, domains, resolvers) one line per item.
struct StringListEditor: View {
    let title: String
    var placeholder = ""
    @Binding var items: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
            ForEach(Array(items.enumerated()), id: \.offset) { index, _ in
                HStack {
                    // In a grouped Form the title would show as a row label: the placeholder is a prompt.
                    TextField("", text: binding(for: index), prompt: Text(verbatim: placeholder))
                        .labelsHidden()
                        .accessibilityLabel(title)
                        .textFieldStyle(.roundedBorder)
                        .multilineTextAlignment(.leading)
                    Button {
                        if index < items.count {
                            items.remove(at: index)
                        }
                    } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                    .help("Retirer")
                }
            }
            Button {
                items.append("")
            } label: {
                Label("Ajouter", systemImage: "plus.circle")
            }
            .buttonStyle(.borderless)
        }
    }

    private func binding(for index: Int) -> Binding<String> {
        Binding(
            get: { index < items.count ? items[index] : "" },
            set: { newValue in
                if index < items.count {
                    items[index] = newValue
                }
            }
        )
    }
}
