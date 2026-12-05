import CoreGraphics

func sRGBColor(_ rgb: UInt32, alpha: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat(rgb >> 16) / 255, green: CGFloat((rgb >> 8) & 255) / 255,
            blue: CGFloat(rgb & 255) / 255, alpha: alpha)
}

enum VaultMarkFinish {
    static let graphite: [UInt32] = [0x555d64, 0x363d43, 0x181d22]
    static let silver: [(color: UInt32, location: CGFloat)] = [
        (0xeaedf0, 0), (0xc9d0d5, 0.40), (0xa2adb5, 0.70), (0xc0c8ce, 1)
    ]
}

enum VaultMarkGeometry {
    static let strokeRatio: CGFloat = 0.08

    // The dial openings align with the diagonal of the Z.
    static func path(in bounds: CGRect) -> CGPath {
        let unit = min(bounds.width, bounds.height)
        let transform = CGAffineTransform(scaleX: unit, y: unit)
            .concatenating(CGAffineTransform(translationX: bounds.midX - unit / 2, y: bounds.midY - unit / 2))
        let path = CGMutablePath()
        for start in [-33.0, 147.0] {
            let arc = CGMutablePath()
            arc.addArc(center: CGPoint(x: 0.5, y: 0.5), radius: 0.42,
                       startAngle: start * .pi / 180, endAngle: (start + 163) * .pi / 180,
                       clockwise: false)
            path.addPath(arc)
        }
        path.move(to: CGPoint(x: 0.33, y: 0.35))
        path.addLine(to: CGPoint(x: 0.67, y: 0.35))
        path.addLine(to: CGPoint(x: 0.33, y: 0.65))
        path.addLine(to: CGPoint(x: 0.67, y: 0.65))
        let scaledPath = CGMutablePath()
        scaledPath.addPath(path, transform: transform)
        return scaledPath
    }
}
