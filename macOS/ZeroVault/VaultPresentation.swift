import SwiftUI
import VaultCore

enum VaultPalette {
    static let accent = Color(cgColor: sRGBColor(0x41515e))
    static let steel = adaptive(light: 0x4b5b69, dark: 0xb0bfcc)
    static let teal = adaptive(light: 0x425f58, dark: 0x9dbab0)
    static let brass = adaptive(light: 0x765a36, dark: 0xc7ae86)
    static let login = adaptive(light: 0x245d99, dark: 0x9ecbff)
    static let passkey = adaptive(light: 0x24654e, dark: 0x9de3c0)
    static let verification = adaptive(light: 0x6246a0, dark: 0xcfbcff)
    static let ssh = adaptive(light: 0x21646c, dark: 0x96dde3)
    static let wallet = adaptive(light: 0x874369, dark: 0xf0b0d1)
    static let token = adaptive(light: 0x913e31, dark: 0xffbaa9)
    static let environment = adaptive(light: 0x52632e, dark: 0xc7de9a)

    #if os(macOS)
    static let sidebar = adaptive(light: 0xeef1f4, dark: 0x262b30)
    static let library = adaptive(light: 0xffffff, dark: 0x2d3339)
    static let detail = adaptive(light: 0xf7f9fb, dark: 0x343a40)
    static let card = adaptive(light: 0xffffff, dark: 0x3c434b)
    static let gate = adaptive(light: 0xf9f9f9, dark: 0x1a1a1a)
    #endif

    private static func adaptive(light: UInt32, dark: UInt32) -> Color {
        #if os(macOS)
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(cgColor: sRGBColor(isDark ? dark : light)) ?? .labelColor
        })
        #else
        Color(uiColor: UIColor { traits in
            UIColor(cgColor: sRGBColor(traits.userInterfaceStyle == .dark ? dark : light))
        })
        #endif
    }
}

struct VaultBadge: View {
    let title: String
    var symbol: String? = nil
    var foreground: Color = .secondary
    var tint: Color? = nil
    var wrap: Bool = false

    var body: some View {
        HStack(spacing: 4) {
            if let symbol { Image(systemName: symbol).accessibilityHidden(true) }
            Text(title).lineLimit(wrap ? nil : 1)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.caption.weight(.medium))
        .foregroundStyle(foreground)
        .padding(.horizontal, 7).padding(.vertical, 3)
        .background {
            if let tint {
                Capsule().fill(tint.opacity(0.13))
                    .overlay { Capsule().strokeBorder(tint.opacity(0.24)) }
            }
            else { Capsule().fill(.quaternary) }
        }
    }
}

struct VaultTagBadge: View {
    let name: String
    var wrap: Bool = false

    var body: some View {
        VaultBadge(title: name, wrap: wrap)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("标签，" + name)
            .help(name)
    }
}

struct VaultTagPreview: View {
    let tags: [String]

    var body: some View {
        if !tags.isEmpty {
            ViewThatFits(in: .horizontal) {
                if tags.count > 1 { badges(2).fixedSize(horizontal: true, vertical: false) }
                badges(1)
            }
        }
    }

    private func badges(_ count: Int) -> some View {
        HStack(spacing: 4) {
            ForEach(tags.prefix(count), id: \.self) { VaultTagBadge(name: $0) }
            if tags.count > count {
                let remaining = tags.count - count
                Text("+\(remaining)").font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                    .fixedSize().accessibilityLabel("另有 \(remaining) 个标签")
            }
        }
    }
}

struct VaultBadgeFlow: Layout {
    private let spacing: CGFloat = 6

    private func arrangement(_ subviews: Subviews, width: CGFloat) -> (size: CGSize, frames: [CGRect]) {
        var frames: [CGRect] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var requiredWidth: CGFloat = 0
        for subview in subviews {
            let ideal = subview.sizeThatFits(.unspecified)
            let size = ideal.width <= width ? ideal : subview.sizeThatFits(ProposedViewSize(width: width, height: nil))
            if x > 0, x + size.width > width {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            requiredWidth = max(requiredWidth, x + size.width)
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        return (CGSize(width: requiredWidth, height: y + rowHeight), frames)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrangement(subviews, width: proposal.width ?? .infinity).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (subview, frame) in zip(subviews, arrangement(subviews, width: bounds.width).frames) {
            subview.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                          anchor: .topLeading, proposal: ProposedViewSize(frame.size))
        }
    }
}

struct EntryTypeAppearance {
    let title: String
    let symbol: String
    let color: Color

    static let enclaveSSH = Self(title: "硬件 SSH", symbol: "cpu", color: VaultPalette.brass)
    static let deleted = Self(title: "已删除", symbol: "trash", color: .secondary)
}

extension Entry.Kind {
    var typeAppearance: EntryTypeAppearance {
        let (symbol, color) = switch self {
        case .note: ("doc.text", VaultPalette.steel)
        case .login: ("person.crop.rectangle", VaultPalette.login)
        case .ssh: ("terminal", VaultPalette.ssh)
        case .sshPublic: ("key.viewfinder", VaultPalette.ssh)
        case .environment: ("curlybraces", VaultPalette.environment)
        case .token: ("chevron.left.forwardslash.chevron.right", VaultPalette.token)
        case .seed: ("wallet.bifold", VaultPalette.wallet)
        case .hardware: ("key.horizontal", VaultPalette.brass)
        case .totp: ("timer", VaultPalette.verification)
        case .passkey: ("person.badge.key", VaultPalette.passkey)
        }
        return EntryTypeAppearance(title: label, symbol: symbol, color: color)
    }
}

extension Entry {
    var typeAppearance: EntryTypeAppearance { kind == .ssh && isDeviceBound ? .enclaveSSH : kind.typeAppearance }

    var libraryOrder: Int {
        switch kind {
        case .ssh: isDeviceBound ? 0 : 1
        case .sshPublic: 2
        case .login: 3
        case .totp: 4
        case .passkey: 5
        case .seed: 6
        case .hardware: 7
        case .environment, .token: 8
        case .note: 9
        }
    }

    func matchesLibrarySearch(_ query: String, verifiedAddresses: WalletAddresses?) -> Bool {
        guard !query.isEmpty else { return true }
        var fields = [title, username, service ?? "", kind.label, sshComment ?? ""] + tags
        if let hardware { fields.append(hardware.serial) }
        if let verifiedAddresses {
            fields += [verifiedAddresses.eth, verifiedAddresses.sol, verifiedAddresses.btc]
        }
        return fields.contains { $0.localizedCaseInsensitiveContains(query) }
    }
}

struct VaultEntryTypeCaption: View {
    let type: EntryTypeAppearance
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.backgroundProminence) private var backgroundProminence

    var body: some View {
        Text(type.title)
            .font(.caption.weight(.semibold))
            .foregroundStyle(contrast == .increased || backgroundProminence == .increased ? .primary : type.color)
    }
}

struct VaultGlyph: View {
    let symbol: String
    var color: Color = .accentColor
    var size: CGFloat = 36
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.backgroundProminence) private var backgroundProminence

    var body: some View {
        let tile = RoundedRectangle(cornerRadius: size * 0.28)
        let foreground = contrast == .increased || backgroundProminence == .increased ? Color.primary : color
        Image(systemName: symbol)
            .symbolRenderingMode(.monochrome)
            .font(.system(size: size * 0.48, weight: .semibold))
            .foregroundStyle(foreground)
            .frame(width: size, height: size)
            .background(foreground.opacity(0.12), in: tile)
            .overlay { tile.strokeBorder(foreground.opacity(0.16)).allowsHitTesting(false) }
            .accessibilityHidden(true)
    }
}

struct VaultHeading: View {
    let title: String
    let subtitle: String
    let symbol: String
    var color: Color = .accentColor
    var titleFont: Font = .title2.weight(.semibold)
    var domain: AssetDomainBadge.Domain? = nil
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VaultGlyph(symbol: symbol, color: color, size: 44)
            VStack(alignment: .leading, spacing: 3) {
                let name = Text(title).font(titleFont).lineLimit(domain == nil ? nil : 2)
                    .accessibilityAddTraits(.isHeader)
                if let domain {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 8) {
                            name.fixedSize(horizontal: true, vertical: false)
                            AssetDomainBadge(domain: domain, expanded: true)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            name
                            AssetDomainBadge(domain: domain, expanded: true)
                        }
                    }
                    .help(title)
                } else {
                    name
                }
                if !subtitle.isEmpty { Text(subtitle).font(.subheadline).foregroundStyle(.secondary) }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(minHeight: 44, alignment: .leading)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct VaultDetailSurface<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        #if os(macOS)
        ScrollView {
            VStack(alignment: .leading, spacing: 18) { content }
                .labeledContentStyle(VaultDetailFieldStyle())
                .frame(maxWidth: 720, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background(VaultPalette.detail)
        #else
        Form { content }.formStyle(.grouped)
        #endif
    }
}

struct VaultDetailSection<Content: View>: View {
    var title: String? = nil
    @ViewBuilder var content: Content

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 10) {
            if let title { Text(title).font(.headline).accessibilityAddTraits(.isHeader) }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        #else
        Section { content } header: {
            if let title { Text(title) }
        }
        #endif
    }
}

#if os(macOS)
private struct VaultDetailFieldStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        let label = configuration.label.font(.callout).foregroundStyle(.secondary)
        let value = configuration.content
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                label.fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 0)
                value.fixedSize(horizontal: true, vertical: false)
            }
            VStack(alignment: .leading, spacing: 4) {
                label
                value.fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.body)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 8)
        .overlay(alignment: .bottom) { Divider() }
    }
}

struct VaultFloatingSurface<Surface: Shape>: ViewModifier {
    let shape: Surface
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        if reduceTransparency || contrast == .increased {
            content.background(Color(nsColor: .windowBackgroundColor), in: shape)
                .overlay { shape.stroke(Color(nsColor: .separatorColor)) }
        } else {
            #if compiler(>=6.2)
            if #available(macOS 26.0, *) {
                content.glassEffect(.regular, in: shape)
            } else {
                material(content)
            }
            #else
            material(content)
            #endif
        }
    }

    private func material(_ content: Content) -> some View {
        content.background(.regularMaterial, in: shape)
            .overlay { shape.stroke(Color(nsColor: .separatorColor)) }
    }
}
#endif

private struct VaultActionStyle: ViewModifier {
    let prominent: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    @ViewBuilder func body(content: Content) -> some View {
        #if os(macOS) && compiler(>=6.2)
        if #available(macOS 26.0, *), !reduceTransparency, contrast != .increased {
            if prominent { content.buttonStyle(.glassProminent).buttonBorderShape(.capsule) }
            else { content.buttonStyle(.glass).buttonBorderShape(.capsule) }
        } else {
            standard(content)
        }
        #else
        standard(content)
        #endif
    }

    @ViewBuilder private func standard(_ content: Content) -> some View {
        if prominent { content.buttonStyle(.borderedProminent) }
        else { content.buttonStyle(.bordered) }
    }
}

struct VaultIconAction: View {
    let title: String
    let systemImage: String
    var color: Color = .secondary
    let action: () -> Void
    @Environment(\.isEnabled) private var isEnabled
    #if os(macOS)
    @State private var hovering = false
    #endif

    init(_ title: String, systemImage: String, color: Color = .secondary, action: @escaping () -> Void) {
        self.title = title
        self.systemImage = systemImage
        self.color = color
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .labelStyle(.iconOnly)
                .symbolRenderingMode(.monochrome)
                .foregroundStyle(isEnabled ? color : .secondary.opacity(0.5))
                #if os(macOS)
                .font(.system(size: 14, weight: .medium))
                .frame(width: 28, height: 28)
                .background {
                    if hovering && isEnabled {
                        RoundedRectangle(cornerRadius: 6).fill(.quaternary)
                    }
                }
                #else
                .frame(minWidth: 44, minHeight: 44)
                #endif
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(title)
        #if os(macOS)
        .help(title)
        .onHover { hovering = $0 }
        #endif
    }
}

struct VaultMark: View {
    let size: CGFloat

    var body: some View {
        let tile = RoundedRectangle(cornerRadius: size * 0.24)
        let glyphSize = size * 0.69
        let mark = Path(VaultMarkGeometry.path(in: CGRect(x: 0, y: 0, width: glyphSize, height: glyphSize)))
        let silver = VaultMarkFinish.silver.map { rgb, location in
            Gradient.Stop(color: Color(cgColor: sRGBColor(rgb)), location: location)
        }
        mark.stroke(
            LinearGradient(stops: silver, startPoint: .topLeading, endPoint: .bottomTrailing),
            style: StrokeStyle(lineWidth: glyphSize * VaultMarkGeometry.strokeRatio, lineCap: .round, lineJoin: .round)
        )
        .frame(width: glyphSize, height: glyphSize)
        .shadow(color: .black.opacity(0.65), radius: size * 0.016, y: size * 0.014)
        .frame(width: size, height: size)
        .background {
            let graphite = VaultMarkFinish.graphite.map { Color(cgColor: sRGBColor($0)) }
            ZStack {
                tile.fill(LinearGradient(colors: graphite, startPoint: .topLeading, endPoint: .bottomTrailing))
                Circle()
                    .fill(LinearGradient(colors: [Color.black.opacity(0.65), Color.white.opacity(0.045)],
                                         startPoint: .topLeading, endPoint: .bottomTrailing))
                    .overlay { Circle().strokeBorder(.white.opacity(0.16)) }
                    .frame(width: size * 0.77, height: size * 0.77)
            }
        }
        .overlay { tile.strokeBorder(.white.opacity(0.24)) }
        .accessibilityHidden(true)
    }
}

struct VaultEntryGate<Actions: View>: View {
    let title: String
    let subtitle: String
    var statusSymbol: String? = nil
    @ViewBuilder var actions: Actions

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(spacing: 24) {
                    VaultMark(size: 84)
                        .overlay(alignment: .bottomTrailing) {
                            if let statusSymbol {
                                Image(systemName: statusSymbol)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(.primary)
                                    .frame(width: 28, height: 28)
                                    .background(.background, in: Circle())
                                    .overlay { Circle().strokeBorder(.quaternary) }
                                    .offset(x: 5, y: 5)
                                    .accessibilityHidden(true)
                            }
                        }
                    VStack(spacing: 8) {
                        Text(title).font(.largeTitle.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        Text(subtitle).font(.body).foregroundStyle(.secondary)
                    }.multilineTextAlignment(.center)
                    VStack(spacing: 12) { actions }
                        .controlSize(.large)
                        .tint(VaultPalette.accent)
                        .frame(maxWidth: 288)
                }
                .padding(24)
                .frame(maxWidth: .infinity)
                .frame(minHeight: proxy.size.height)
            }.scrollBounceBehavior(.basedOnSize)
        }
        .background {
            ZStack {
                #if os(macOS)
                VaultPalette.gate
                #else
                Color(uiColor: .systemBackground)
                #endif
                RadialGradient(colors: [VaultPalette.steel.opacity(0.075), .clear], center: .center,
                               startRadius: 8, endRadius: 360)
            }.accessibilityHidden(true)
        }
    }
}

extension View {
    #if os(macOS)
    func vaultInsetPanel(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10)
        return background {
            shape.fill(VaultPalette.card)
            if let tint { shape.fill(tint.opacity(0.07)) }
        }
        .overlay {
            shape.strokeBorder(tint?.opacity(0.28) ?? Color(nsColor: .separatorColor))
                .allowsHitTesting(false)
        }
    }
    #endif

    func vaultAction(prominent: Bool = false) -> some View {
        modifier(VaultActionStyle(prominent: prominent))
    }

    @ViewBuilder func vaultSidebarAction() -> some View {
        #if os(macOS)
        self.frame(maxWidth: .infinity, minHeight: 27, alignment: .leading)
            .contentShape(Rectangle())
        #else
        self.frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle())
        #endif
    }
}
