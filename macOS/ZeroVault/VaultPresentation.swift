import SwiftUI
import VaultCore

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
        case .login: "person.crop.rectangle"
        case .ssh: "terminal"
        case .sshPublic: "doc.badge.key"
        case .environment: "curlybraces"
        case .token: "key.horizontal"
        case .seed: "list.number"
        case .hardware: "externaldrive"
        case .totp: "timer"
        case .passkey: "person.badge.key"
        }
    }

    var iconColor: Color {
        switch self {
        case .note, .seed: .orange
        case .login, .passkey: .blue
        case .ssh, .sshPublic, .environment: .indigo
        case .token, .hardware, .totp: .teal
        }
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
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VaultGlyph(symbol: symbol, color: color, size: 44)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(titleFont).accessibilityAddTraits(.isHeader)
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
            VStack(alignment: .leading, spacing: 22) { content }
                .labeledContentStyle(VaultDetailFieldStyle())
                .frame(maxWidth: 720, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background(Color(nsColor: .textBackgroundColor))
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
