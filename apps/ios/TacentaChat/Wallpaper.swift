import SwiftUI

// What can be behind a chat. The same drawings as Wallpaper.kt: made here
// from a few shapes, so choosing one asks no server for it.

/// A dot or a heart. Across and its size go by the width, down by the height.
struct WallpaperShape {
    let heart: Bool
    let x, y, size: Double
    let color: Int
    let alpha: Double
}

private func dot(_ x: Double, _ y: Double, _ size: Double, _ color: Int, _ alpha: Double) -> WallpaperShape {
    WallpaperShape(heart: false, x: x, y: y, size: size, color: color, alpha: alpha)
}

private func heart(_ x: Double, _ y: Double, _ size: Double, _ color: Int, _ alpha: Double) -> WallpaperShape {
    WallpaperShape(heart: true, x: x, y: y, size: size, color: color, alpha: alpha)
}

/// `key` is kept with the chat; `name` is read aloud.
struct Wallpaper {
    let key, name: String
    let top, bottom: Int
    let shapes: [WallpaperShape]

    static let all = [
        Wallpaper(key: "sunset", name: "Sunset", top: 0x4B3B78, bottom: 0xF7A072, shapes: [
            dot(0.72, 0.62, 0.16, 0xFFE3A3, 0.9), dot(0.72, 0.62, 0.24, 0xFFE3A3, 0.25),
            dot(0.15, 1.22, 0.75, 0x5A3A5E, 1), dot(0.95, 1.28, 0.8, 0x3E2A4C, 1),
        ]),
        Wallpaper(key: "night", name: "Night sky", top: 0x0B1030, bottom: 0x2C4A78, shapes: [
            dot(0.76, 0.16, 0.1, 0xF4F0D8, 1), dot(0.71, 0.145, 0.09, 0x101738, 1),
            dot(0.1, 0.08, 0.006, 0xFFFFFF, 0.8), dot(0.28, 0.2, 0.008, 0xFFFFFF, 0.8),
            dot(0.45, 0.07, 0.005, 0xFFFFFF, 0.8), dot(0.55, 0.27, 0.007, 0xFFFFFF, 0.8),
            dot(0.9, 0.33, 0.006, 0xFFFFFF, 0.8), dot(0.18, 0.38, 0.005, 0xFFFFFF, 0.8),
            dot(0.38, 0.45, 0.008, 0xFFFFFF, 0.8), dot(0.68, 0.5, 0.005, 0xFFFFFF, 0.8),
            dot(0.85, 0.6, 0.007, 0xFFFFFF, 0.8), dot(0.08, 0.62, 0.006, 0xFFFFFF, 0.8),
            dot(0.5, 0.7, 0.005, 0xFFFFFF, 0.8), dot(0.25, 0.8, 0.006, 0xFFFFFF, 0.8),
            dot(0.75, 0.85, 0.005, 0xFFFFFF, 0.8),
        ]),
        Wallpaper(key: "bubbles", name: "Bubbles", top: 0x06324F, bottom: 0x1593B5, shapes: [
            dot(0.15, 0.9, 0.12, 0xFFFFFF, 0.18), dot(0.42, 0.95, 0.16, 0xFFFFFF, 0.14),
            dot(0.78, 0.88, 0.14, 0xFFFFFF, 0.18), dot(0.95, 0.98, 0.12, 0xFFFFFF, 0.14),
            dot(0.3, 0.74, 0.06, 0xFFFFFF, 0.2), dot(0.62, 0.72, 0.08, 0xFFFFFF, 0.16),
            dot(0.88, 0.66, 0.05, 0xFFFFFF, 0.2), dot(0.1, 0.6, 0.04, 0xFFFFFF, 0.2),
            dot(0.48, 0.56, 0.03, 0xFFFFFF, 0.22), dot(0.72, 0.46, 0.035, 0xFFFFFF, 0.18),
            dot(0.25, 0.4, 0.025, 0xFFFFFF, 0.2), dot(0.55, 0.3, 0.02, 0xFFFFFF, 0.2),
        ]),
        Wallpaper(key: "hills", name: "Hills", top: 0xAEDDF2, bottom: 0xEAF6E6, shapes: [
            dot(0.22, 0.16, 0.1, 0xFFE08A, 1), dot(0.2, 1.12, 0.7, 0x8CC48A, 1),
            dot(0.9, 1.16, 0.75, 0x6FB07A, 1), dot(0.5, 1.36, 0.95, 0x559A68, 1),
        ]),
        Wallpaper(key: "hearts", name: "Hearts", top: 0xFBE9E1, bottom: 0xF8DDD5, shapes: [
            heart(0.25, 0.14, 0.1, 0xE58F88, 0.7), heart(0.78, 0.24, 0.06, 0xE58F88, 0.5),
            heart(0.5, 0.42, 0.05, 0xE58F88, 0.4), heart(0.14, 0.56, 0.07, 0xE58F88, 0.5),
            heart(0.82, 0.6, 0.13, 0xE58F88, 0.7), heart(0.35, 0.82, 0.2, 0xE58F88, 0.6),
            heart(0.9, 0.92, 0.07, 0xE58F88, 0.5),
        ]),
        Wallpaper(key: "dots", name: "Dots", top: 0xE4ECEE, bottom: 0xD6E3E6, shapes: (0...16).flatMap { row in (0...8).map { dot((Double($0) + (row % 2 == 1 ? 0.5 : 0)) / 8, Double(row) / 16, 0.014, 0x2F8C98, 0.28) } }),
        Wallpaper(key: "sea", name: "Sea", top: 0xF6E7C8, bottom: 0xBFE3EA, shapes: [
            dot(0.7, 0.3, 0.09, 0xFFFFFF, 0.9), dot(-0.05, 0.82, 0.17, 0x6CC0CF, 1),
            dot(0.17, 0.82, 0.17, 0x6CC0CF, 1), dot(0.39, 0.82, 0.17, 0x6CC0CF, 1),
            dot(0.61, 0.82, 0.17, 0x6CC0CF, 1), dot(0.83, 0.82, 0.17, 0x6CC0CF, 1),
            dot(1.05, 0.82, 0.17, 0x6CC0CF, 1), dot(0.06, 0.91, 0.17, 0x3FA3B8, 1),
            dot(0.28, 0.91, 0.17, 0x3FA3B8, 1), dot(0.5, 0.91, 0.17, 0x3FA3B8, 1),
            dot(0.72, 0.91, 0.17, 0x3FA3B8, 1), dot(0.94, 0.91, 0.17, 0x3FA3B8, 1),
            dot(1.16, 0.91, 0.17, 0x3FA3B8, 1), dot(-0.05, 1.0, 0.17, 0x23859D, 1),
            dot(0.17, 1.0, 0.17, 0x23859D, 1), dot(0.39, 1.0, 0.17, 0x23859D, 1),
            dot(0.61, 1.0, 0.17, 0x23859D, 1), dot(0.83, 1.0, 0.17, 0x23859D, 1),
            dot(1.05, 1.0, 0.17, 0x23859D, 1),
        ]),
        Wallpaper(key: "grey", name: "Grey", top: 0xD3D6DA, bottom: 0xBFC3C9, shapes: []),
    ]
}

/// Behind the messages: a wallpaper, or the person's own photo; nothing for
/// nil. Darker at night.
struct ChatBackground: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.colorScheme) private var look
    let name: String?
    @State private var photo: UIImage?

    var body: some View {
        ZStack {
            if let wallpaper = Wallpaper.all.first(where: { $0.key == name }) {
                Canvas { Self.draw(wallpaper, in: $0, $1) }
                night
            } else if let photo {
                // The colour takes the room there is; the photo fills it.
                Color.clear.overlay { Image(uiImage: photo).resizable().scaledToFill() }.clipped()
                night
            }
        }
        .accessibilityHidden(true)
        .task(id: name) { photo = name.flatMap(model.photo) }
    }

    @ViewBuilder private var night: some View {
        if look == .dark { Color.black.opacity(0.45) }
    }

    private static func draw(_ wallpaper: Wallpaper, in canvas: GraphicsContext, _ size: CGSize) {
        canvas.fill(Path(CGRect(origin: .zero, size: size)), with: .linearGradient(
            Gradient(colors: [color(wallpaper.top), color(wallpaper.bottom)]),
            startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
        for s in wallpaper.shapes {
            let (x, y, r) = (s.x * size.width, s.y * size.height, s.size * size.width)
            let path = s.heart ? heart(x, y, r) : Path(ellipseIn: CGRect(x: x - r, y: y - r, width: 2 * r, height: 2 * r))
            canvas.fill(path, with: .color(color(s.color).opacity(s.alpha)))
        }
    }

    private static func heart(_ x: Double, _ y: Double, _ r: Double) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: x, y: y + r))
        path.addCurve(to: CGPoint(x: x, y: y - 0.4 * r), control1: CGPoint(x: x - 1.6 * r, y: y - 0.1 * r),
                      control2: CGPoint(x: x - 0.7 * r, y: y - 1.2 * r))
        path.addCurve(to: CGPoint(x: x, y: y + r), control1: CGPoint(x: x + 0.7 * r, y: y - 1.2 * r),
                      control2: CGPoint(x: x + 1.6 * r, y: y - 0.1 * r))
        return path
    }

    private static func color(_ hex: Int) -> Color {
        Color(red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255)
    }
}
