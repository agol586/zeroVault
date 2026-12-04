import SwiftUI
import VaultCore

#if os(macOS)
enum WorkspaceColor {
    static let sidebar = adaptive(gray: 0.935, dark: 0.12)
    static let detail = adaptive(gray: 0.975, dark: 0.10)
    static let card = adaptive(gray: 1.0, dark: 0.15)

    private static func adaptive(gray: CGFloat, dark: CGFloat) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(white: isDark ? dark : gray, alpha: 1)
        })
    }
}
#endif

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

extension Entry.Kind {
    var symbol: String {
        switch self {
        case .note: "note.text"
        case .login: "globe"
        case .ssh: "terminal"
        case .sshPublic: "doc.badge.key"
        case .environment: "curlybraces"
        case .token: "key.horizontal"
        case .seed: "wallet.bifold.fill"
        case .hardware: "key.fill"
        case .totp: "shield.lefthalf.filled"
        case .passkey: "touchid"
        }
    }

    var iconColor: Color {
        switch self {
        case .note: .secondary
        case .seed: .purple
        case .hardware: .orange
        case .login: .blue
        case .passkey: .green
        case .ssh, .sshPublic: .teal
        case .token, .environment: .pink
        case .totp: .indigo
        }
    }
}

extension Entry {
    var librarySymbol: String { kind == .ssh && isDeviceBound ? "cpu" : kind.symbol }
    var libraryColor: Color { kind == .ssh && isDeviceBound ? .orange : kind.iconColor }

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

struct VaultGlyph: View {
    let symbol: String
    var color: Color = .accentColor
    var size: CGFloat = 36
    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.46, weight: .medium))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: size * 0.26))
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
        .background(WorkspaceColor.detail)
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
        let label = configuration.label.foregroundStyle(.secondary)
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
        .font(.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 7)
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

// A combination dial identifies the vault even when its contents are hidden.
struct VaultDial: View {
    var symbol = "lock.fill"
    var body: some View {
        ZStack {
            Circle().fill(Color.indigo.opacity(0.09))
            Circle().strokeBorder(Color.indigo.opacity(0.18))
            Canvas { context, size in
                let radius = size.width / 2
                for index in 0..<36 {
                    let angle = Double(index) * .pi / 18
                    let inner = radius - (index.isMultiple(of: 3) ? 7 : 3)
                    var line = Path()
                    line.move(to: CGPoint(x: radius + inner * sin(angle), y: radius - inner * cos(angle)))
                    line.addLine(to: CGPoint(x: radius + radius * sin(angle), y: radius - radius * cos(angle)))
                    context.stroke(line, with: .color(.indigo.opacity(0.55)), lineWidth: 1)
                }
            }.padding(6)
            Image(systemName: symbol).font(.system(size: 23, weight: .medium)).foregroundStyle(.indigo)
        }.frame(width: 76, height: 76).accessibilityHidden(true)
    }
}

struct VaultEntryGate<Actions: View>: View {
    let title: String
    let subtitle: String
    var symbol = "lock.fill"
    @ViewBuilder var actions: Actions

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(spacing: 22) {
                    VaultDial(symbol: symbol)
                    VStack(spacing: 6) {
                        Text(title).font(.largeTitle.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        Text(subtitle).font(.body).foregroundStyle(.secondary)
                    }.multilineTextAlignment(.center)
                    VStack(spacing: 12) { actions }
                        .controlSize(.large)
                        .frame(maxWidth: 288)
                }
                .padding(24)
                .frame(maxWidth: .infinity)
                .frame(minHeight: proxy.size.height)
            }.scrollBounceBehavior(.basedOnSize)
        }
        .background {
            RadialGradient(colors: [.indigo.opacity(0.065), .clear], center: .center,
                           startRadius: 8, endRadius: 360).accessibilityHidden(true)
        }
    }
}

extension View {
    #if os(macOS)
    func vaultInsetPanel(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10)
        return background {
            shape.fill(WorkspaceColor.card)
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
