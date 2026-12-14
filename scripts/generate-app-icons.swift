// From the repository root, build this file together with macOS/ZeroVault/VaultMark.swift,
// then run the resulting executable to regenerate the AppIcon PNGs.
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

private let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!

private func gradient(_ colors: [UInt32], locations: [CGFloat]? = nil) -> CGGradient {
    CGGradient(colorsSpace: colorSpace, colors: colors.map { sRGBColor($0) } as CFArray,
               locations: locations)!
}

private enum Appearance {
    case standard, dark, tinted

    var background: [UInt32] {
        switch self {
        case .standard: VaultMarkFinish.graphite
        case .dark: [0x383e43, 0x23292e, 0x101419]
        case .tinted: [0x393939, 0x262626, 0x121212]
        }
    }

    var dial: [(color: UInt32, location: CGFloat)] {
        switch self {
        case .standard, .dark: VaultMarkFinish.silver
        case .tinted: [(0xf8f8f8, 0), (0xe2e2e2, 0.40), (0xbcbcbc, 0.70), (0xd5d5d5, 1)]
        }
    }
}

private func drawBrushing(_ context: CGContext, in bounds: CGRect, strength: CGFloat) {
    var grain: UInt32 = 813
    for y in stride(from: bounds.minY, to: bounds.maxY, by: 2) {
        grain = 1_664_525 &* grain &+ 1_013_904_223
        let intensity = CGFloat((grain >> 24) & 127) / 127
        let tone: UInt32 = grain & 0x80000000 == 0 ? 0x000000 : 0xffffff
        context.setFillColor(sRGBColor(tone, alpha: strength * intensity))
        context.fill(CGRect(x: bounds.minX, y: y, width: bounds.width, height: 1))
    }
}

private func drawIcon(pixels: Int, mac: Bool, appearance: Appearance, development: Bool) -> CGImage {
    let alpha = mac ? CGImageAlphaInfo.premultipliedLast : .noneSkipLast
    let context = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
                            bytesPerRow: 0, space: colorSpace, bitmapInfo: alpha.rawValue)!
    let scale = CGFloat(pixels) / 1024
    context.translateBy(x: 0, y: CGFloat(pixels))
    context.scaleBy(x: scale, y: -scale)

    let canvas = CGRect(x: 0, y: 0, width: 1024, height: 1024)
    let tile = mac ? canvas.insetBy(dx: 92, dy: 92) : canvas
    let tilePath = CGPath(roundedRect: tile, cornerWidth: mac ? 192 : 0, cornerHeight: mac ? 192 : 0, transform: nil)

    if mac {
        context.saveGState()
        context.setShadow(offset: CGSize(width: 0, height: -10 * scale), blur: 20 * scale,
                          color: sRGBColor(0x000000, alpha: 0.38))
        context.setFillColor(sRGBColor(0x181d22))
        context.addPath(tilePath)
        context.fillPath()
        context.restoreGState()
    }

    context.addPath(tilePath)
    context.clip()
    context.drawLinearGradient(gradient(appearance.background), start: CGPoint(x: 105, y: 55), end: CGPoint(x: 804, y: 979),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    if pixels >= 256 && appearance != .tinted {
        drawBrushing(context, in: tile, strength: 0.085)
    }

    if mac {
        context.addPath(tilePath)
        context.setStrokeColor(sRGBColor(0xe4e9ec, alpha: 0.29))
        context.setLineWidth(4)
        context.strokePath()
    }

    if pixels >= 64 { drawDialPlate(context, appearance: appearance) }

    let mark = canvas.insetBy(dx: 229, dy: 229)
    context.saveGState()
    let markPath = VaultMarkGeometry.path(in: mark)
    let stroke = mark.width * VaultMarkGeometry.strokeRatio
    context.setLineCap(.round)
    context.setLineJoin(.round)
    if pixels >= 64 {
        context.saveGState()
        context.translateBy(x: 0, y: 6)
        context.setLineWidth(stroke + 5)
        context.setStrokeColor(sRGBColor(0x07090a, alpha: 0.80))
        context.addPath(markPath)
        context.strokePath()
        context.restoreGState()
    }

    context.setLineWidth(stroke)
    context.addPath(markPath)
    context.replacePathWithStrokedPath()
    context.clip()
    let dial = appearance.dial
    context.drawLinearGradient(gradient(dial.map { $0.color }, locations: dial.map { $0.location }),
                               start: CGPoint(x: 420, y: 286), end: CGPoint(x: 593, y: 754),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    if pixels >= 256 && appearance != .tinted {
        drawBrushing(context, in: mark, strength: 0.13)
    }
    context.restoreGState()
    if development {
        let badge = CGRect(x: 318, y: mac ? 744 : 762, width: 388, height: 150)
        context.setFillColor(sRGBColor(appearance == .tinted ? 0xffffff : 0x60e4ce))
        context.addPath(CGPath(roundedRect: badge, cornerWidth: 42, cornerHeight: 42, transform: nil))
        context.fillPath()
        if pixels >= 32 {
            context.translateBy(x: badge.minX + 51, y: badge.minY + 35)
            context.setStrokeColor(sRGBColor(0x10252a))
            context.setLineWidth(20)
            context.setLineCap(.square)
            context.setLineJoin(.round)
            context.move(to: .zero)
            context.addLine(to: CGPoint(x: 0, y: 80))
            context.addArc(center: CGPoint(x: 28, y: 40), radius: 40, startAngle: .pi / 2, endAngle: -.pi / 2, clockwise: true)
            context.closePath()
            context.addLines(between: [CGPoint(x: 168, y: 0), CGPoint(x: 112, y: 0), CGPoint(x: 112, y: 80), CGPoint(x: 168, y: 80)])
            context.addLines(between: [CGPoint(x: 112, y: 40), CGPoint(x: 156, y: 40)])
            context.addLines(between: [CGPoint(x: 210, y: 0), CGPoint(x: 247, y: 80), CGPoint(x: 284, y: 0)])
            context.strokePath()
        }
    }
    return context.makeImage()!
}

private func drawDialPlate(_ context: CGContext, appearance: Appearance) {
    let rim = CGRect(x: 203, y: 203, width: 618, height: 618)
    let face = rim.insetBy(dx: 8, dy: 8)
    context.setFillColor(sRGBColor(0x080b0d, alpha: 0.58))
    context.fillEllipse(in: rim.offsetBy(dx: 0, dy: 5))

    context.saveGState()
    context.addEllipse(in: rim)
    context.clip()
    let rimColors: [UInt32] = appearance == .tinted ? [0x6a6a6a, 0x222222, 0x535353] : [0x727c83, 0x242a2e, 0x565e63]
    context.drawLinearGradient(gradient(rimColors), start: CGPoint(x: 342, y: rim.minY),
                               end: CGPoint(x: 653, y: rim.maxY),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])

    context.addEllipse(in: face)
    context.clip()
    let faceColors: [UInt32] = appearance == .tinted ? [0x191919, 0x303030] : [0x191e22, 0x343b40]
    context.drawLinearGradient(gradient(faceColors), start: face.origin,
                               end: CGPoint(x: face.maxX, y: face.maxY),
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    context.restoreGState()

    // At small sizes the Z and split ring carry the entire mark.
    let center = CGPoint(x: rim.midX, y: rim.midY)
    context.setLineCap(.round)
    for index in 0..<12 {
        let angle = Double(index) * .pi / 6
        let cardinal = index.isMultiple(of: 3)
        let inner: CGFloat = cardinal ? 328 : 335
        context.setLineWidth(cardinal ? 7 : 4)
        context.setStrokeColor(sRGBColor(0xe1e6ea, alpha: cardinal ? 0.43 : 0.19))
        context.move(to: CGPoint(x: center.x + inner * sin(angle), y: center.y - inner * cos(angle)))
        context.addLine(to: CGPoint(x: center.x + 348 * sin(angle), y: center.y - 348 * cos(angle)))
        context.strokePath()
    }
}

@main
private enum GenerateAppIcons {
    static func main() throws {
        let development = CommandLine.arguments.contains("--dev")
        let name = development ? "AppIconDev" : "AppIcon"
        let folder = URL(fileURLWithPath: "macOS/ZeroVault/Assets.xcassets/\(name).appiconset", isDirectory: true)
        for pixels in [16, 32, 64, 128, 256, 512, 1024] {
            try write(drawIcon(pixels: pixels, mac: true, appearance: .standard, development: development), to: folder.appendingPathComponent("Mac-\(pixels).png"))
        }
        for (name, appearance) in [("iOS", Appearance.standard), ("iOS-Dark", .dark), ("iOS-Tinted", .tinted)] {
            try write(drawIcon(pixels: 1024, mac: false, appearance: appearance, development: development), to: folder.appendingPathComponent(name + ".png"))
        }
    }

    private static func write(_ image: CGImage, to url: URL) throws {
        guard let destination = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSURLErrorKey: url])
        }
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination) else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSURLErrorKey: url])
        }
    }
}
