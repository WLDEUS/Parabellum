import AppKit
import ParabellumKit
import SwiftUI

// Parabellum design system: system-adaptive colours, grouped surfaces, brand mark.
//
// The app follows the native macOS look: the user's accent colour, system fonts and semantic colours. The
// brand colours are reserved for the brand mark.
//
// Surfaces: on macOS 26 (built with Xcode 26 / Swift 6.2) they use Apple's native Liquid Glass
// (`glassEffect`); on macOS 14–15, or with an older toolchain, grouped surfaces are a flat system fill with
// a hairline border (like System Settings), and floating ones (banners, bars) a material with a soft shadow.

// MARK: - Brand

enum Brand {
    /// The user's system accent colour (buttons, selection, links).
    static let accent = Color.accentColor

    /// Adaptive system colours used to tell categories apart.
    static let indigo = Color.indigo
    static let cyan = Color.teal
    static let violet = Color.purple

    /// Signature gradient, reserved for the brand mark.
    static let gradient = LinearGradient(
        colors: [
            Color(red: 0.36, green: 0.36, blue: 1.00),
            Color(red: 0.55, green: 0.30, blue: 0.95),
            Color(red: 0.13, green: 0.83, blue: 0.93),
        ],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static let motto = "Si vis pacem, para bellum"

    /// Corner radii (continuous corners everywhere).
    enum Radius {
        static let card: CGFloat = 10
        static let control: CGFloat = 6
        static let row: CGFloat = 5
    }
}

// MARK: - Glass surfaces

struct GlassSurface<S: InsettableShape>: ViewModifier {
    let shape: S
    var tint: Color?

    @ViewBuilder
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
            if #available(macOS 26.0, *) {
                content.glassEffect(glass, in: shape)
            } else {
                fallback(content)
            }
        #else
            fallback(content)
        #endif
    }

    #if compiler(>=6.2)
        @available(macOS 26.0, *)
        private var glass: Glass {
            var g = Glass.regular
            if let tint {
                g = g.tint(tint.opacity(0.18))
            }
            return g
        }
    #endif

    private func fallback(_ content: Content) -> some View {
        content
            .background {
                ZStack {
                    shape.fill(Color(nsColor: .quaternarySystemFill))
                    if let tint {
                        shape.fill(tint.opacity(0.08))
                    }
                }
            }
            .overlay {
                shape.strokeBorder(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 0.5)
            }
    }
}

/// Surface of what floats over the content (banners, disconnected bar): it must stay legible above text.
struct FloatingSurface: ViewModifier {
    let cornerRadius: CGFloat
    var tint: Color?

    private var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    }

    @ViewBuilder
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
            if #available(macOS 26.0, *) {
                content.modifier(GlassSurface(shape: shape, tint: tint))
            } else {
                fallback(content)
            }
        #else
            fallback(content)
        #endif
    }

    private func fallback(_ content: Content) -> some View {
        content
            .background {
                ZStack {
                    // The shadow belongs to the slab, not to the content: on `content` it is recomputed
                    // from every glyph and icon on every scrolled frame, on the shape it is one path.
                    shape.fill(.regularMaterial)
                        .shadow(color: .black.opacity(0.15), radius: 8, x: 0, y: 3)
                    if let tint {
                        shape.fill(tint.opacity(0.08))
                    }
                }
            }
            .overlay {
                shape.strokeBorder(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 0.5)
            }
    }
}

extension View {
    /// Rounded grouped surface (cards, panels).
    func glassSurface(cornerRadius: CGFloat = Brand.Radius.card, tint: Color? = nil) -> some View {
        modifier(GlassSurface(shape: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous), tint: tint))
    }

    /// Surface floating over the content (banners, bars).
    func floatingSurface(cornerRadius: CGFloat = Brand.Radius.card, tint: Color? = nil) -> some View {
        modifier(FloatingSurface(cornerRadius: cornerRadius, tint: tint))
    }
}

// MARK: - Brand mark

/// Shield emblem with the brand gradient.
struct BrandMark: View {
    var size: CGFloat = 28

    var body: some View {
        ZStack {
            Image(systemName: "shield.fill")
                .font(.system(size: size, weight: .semibold))
                .foregroundStyle(Brand.gradient)
            Image(systemName: "bolt.fill")
                .font(.system(size: size * 0.42, weight: .heavy))
                .foregroundStyle(.white.opacity(0.95))
                .offset(y: -size * 0.02)
        }
        .accessibilityHidden(true)
    }
}

/// "Parabellum" wordmark with the motto underneath.
struct BrandWordmark: View {
    var showMotto = true

    var body: some View {
        HStack(spacing: 10) {
            BrandMark(size: 26)
            VStack(alignment: .leading, spacing: 1) {
                Text("Parabellum")
                    .font(.headline)
                if showMotto {
                    Text(Brand.motto)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

// MARK: - Hero status ring

/// Large protection gauge: a ring filled to `progress` in `color`, with the state symbol in its centre.
struct StatusRing: View {
    let progress: Double
    let color: Color
    let symbol: String
    var size: CGFloat = 112

    var body: some View {
        ZStack {
            Circle()
                .stroke(color.opacity(0.18), lineWidth: size * 0.075)
            Circle()
                .trim(from: 0, to: max(0.02, min(1, progress)))
                .stroke(color, style: StrokeStyle(lineWidth: size * 0.075, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Image(systemName: symbol)
                .font(.system(size: size * 0.32, weight: .semibold))
                .foregroundStyle(color)
                .symbolRenderingMode(.hierarchical)
        }
        .frame(width: size, height: size)
        .animation(.smooth(duration: 0.8), value: progress)
        .accessibilityHidden(true)
    }
}

// MARK: - Stat tile

/// Compact metric (value + caption) on a grouped surface.
struct StatTile: View {
    let value: String
    let caption: String
    var symbol: String?
    var tint: Color = Brand.accent

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(tint)
                    // Symbols differ in height: a fixed one keeps the tiles of a row aligned.
                    .frame(height: 18)
            }
            Text(value)
                .font(.title2.weight(.semibold))
                .monospacedDigit()
                .contentTransition(.numericText())
            Text(caption)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2, reservesSpace: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .glassSurface()
    }
}
