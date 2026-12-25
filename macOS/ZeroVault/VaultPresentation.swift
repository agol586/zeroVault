import SwiftUI
import VaultCore

enum VaultPalette {
    // Light/dark pairs keep at least 4.5:1 against the sidebar, library, detail and card backgrounds (WCAG AA).
    static let accent = adaptive(light: 0x0b57a4, dark: 0x7ab8ff)
    static let steel = adaptive(light: 0x2c5f8a, dark: 0x8cc4f0)
    static let teal = adaptive(light: 0x0b6b5a, dark: 0x4fd1b5)
    static let brass = adaptive(light: 0x8a5a00, dark: 0xf0b840)
    static let login = adaptive(light: 0x0b5fc7, dark: 0x7db7ff)
    static let passkey = adaptive(light: 0x127a4f, dark: 0x4fdc9c)
    static let verification = adaptive(light: 0x6a35c8, dark: 0xc4a8ff)
    static let ssh = adaptive(light: 0x0a6f80, dark: 0x4fd0e6)
    static let wallet = adaptive(light: 0xb02a74, dark: 0xff8fc4)
    static let token = adaptive(light: 0xb8321f, dark: 0xff8f78)
    static let environment = adaptive(light: 0x456b08, dark: 0xa8dc4f)
    static let info = login
    static let success = adaptive(light: 0x1a7a37, dark: 0x4cd97a)
    static let warning = adaptive(light: 0x9a5200, dark: 0xffb340)
    static let danger = adaptive(light: 0xc4281c, dark: 0xff9088)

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
                Capsule().fill(tint.opacity(0.16))
                    .overlay { Capsule().strokeBorder(tint.opacity(0.4)) }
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
            .accessibilityLabel(L("标签，%@", name))
            .help(name)
    }
}

struct VaultStatusIcon: View {
    let title: String
    let symbol: String
    var tooltip: String? = nil

    var body: some View {
        Image(systemName: symbol)
            .font(.caption.weight(.medium))
            .fixedSize()
            .accessibilityLabel(title)
            .help(tooltip ?? title)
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

    static var enclaveSSH: Self { Self(title: L("硬件 SSH"), symbol: "cpu", color: VaultPalette.brass) }
    static var deleted: Self { Self(title: L("已删除"), symbol: "trash", color: .secondary) }
}

extension Entry.Kind {
    var typeAppearance: EntryTypeAppearance {
        let (symbol, color) = switch self {
        case .sharedNote: ("doc.text", VaultPalette.steel)
        case .login: ("person.crop.rectangle", VaultPalette.login)
        case .ssh: ("terminal", VaultPalette.ssh)
        case .sshPublic: ("key.viewfinder", VaultPalette.ssh)
        case .environment: ("curlybraces", VaultPalette.environment)
        case .secret: ("lock.doc", VaultPalette.teal)
        case .seed: ("wallet.bifold", VaultPalette.wallet)
        case .hardware: ("key.horizontal", VaultPalette.brass)
        case .passkey: ("person.badge.key", VaultPalette.passkey)
        }
        return EntryTypeAppearance(title: localizedLabel, symbol: symbol, color: color)
    }

    static let creatable: [Self] = [.secret, .login, .ssh, .environment, .seed]

    var creationKind: Self { self == .sshPublic ? .ssh : self }

    var creationLabel: String {
        switch self {
        case .ssh: L("SSH 密钥")
        case .seed: L("钱包助记词")
        default: localizedLabel
        }
    }
}

extension Entry {
    var typeAppearance: EntryTypeAppearance { kind == .ssh && isDeviceBound ? .enclaveSSH : kind.typeAppearance }

    var libraryOrder: Int {
        switch kind {
        case .ssh: isDeviceBound ? 0 : 1
        case .sshPublic: 2
        case .login: 3
        case .passkey: 4
        case .seed: 5
        case .hardware: 6
        case .environment, .secret: 7
        case .sharedNote: 8
        }
    }

    func matchesLibrarySearch(_ query: String, verifiedAddresses: WalletAddresses?) -> Bool {
        guard !query.isEmpty else { return true }
        var fields = [title, username, service ?? "", kind.label, kind.localizedLabel, sshComment ?? ""] + tags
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
            .background(foreground.opacity(0.16), in: tile)
            .overlay { tile.strokeBorder(foreground.opacity(0.3)).allowsHitTesting(false) }
            .accessibilityHidden(true)
    }
}

#if os(macOS)
struct VaultIDRow: View {
    let id: UUID

    var body: some View {
        HStack(spacing: 8) {
            Text(L("保险箱 ID"))
            Text(verbatim: id.uuidString).monospaced().textSelection(.enabled).speechSpellsOutCharacters()
        }
        .font(.caption).foregroundStyle(.secondary)
    }
}
#endif

struct VaultIdentifier: View {
    let label: String
    let id: UUID

    init(_ label: String, _ id: UUID) {
        self.label = label
        self.id = id
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.footnote).foregroundStyle(.secondary)
            Text(verbatim: id.uuidString)
                .font(.footnote.monospaced())
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .speechSpellsOutCharacters()
        }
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
    var fillsWorkspace = false
    @ViewBuilder var content: Content

    var body: some View {
        #if os(macOS)
        if fillsWorkspace {
            GeometryReader { viewport in
                scrollContent(minHeight: viewport.size.height)
            }
        } else {
            scrollContent(minHeight: nil)
        }
        #else
        Form { content }.formStyle(.grouped)
        #endif
    }

    #if os(macOS)
    private func scrollContent(minHeight: CGFloat?) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) { content }
                .labeledContentStyle(VaultDetailFieldStyle())
                .frame(maxWidth: fillsWorkspace ? .infinity : 720, alignment: .leading)
                .padding(24)
                .frame(maxWidth: .infinity, minHeight: minHeight, alignment: .topLeading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .background(VaultPalette.detail)
    }
    #endif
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
struct VaultDetailFieldStyle: LabeledContentStyle {
    var verticalPadding: CGFloat = 8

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
        .padding(.vertical, verticalPadding)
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

enum VaultMotion {
    static func snappy(reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : .snappy(duration: 0.18)
    }

    static func gentle(reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : .easeOut(duration: 0.16)
    }
}

enum VaultTextContentType {
    #if os(macOS)
    static let plainText = NSTextContentType(rawValue: "local.zerovault.plainText")
    #else
    static let plainText = UITextContentType(rawValue: "local.zerovault.plainText")
    #endif
}

enum VaultFormFieldKind: Equatable {
    /// Non-credential plain text (vault name, title, tags, domain, serial, comment, etc.).
    /// Isolated from macOS/iOS Password AutoFill username heuristics.
    case plainText
    /// Account username field for login credentials.
    case username
    /// Existing master or backup password entry.
    case password
    /// New master, backup, or login password creation.
    case newPassword
    /// Non-password secret (PIN, PUK, recovery code, API token, TOTP seed, mnemonic, SSH private key).
    case secret

    var isMaskedByDefault: Bool {
        switch self {
        case .plainText, .username: false
        case .password, .newPassword, .secret: true
        }
    }
}

extension View {
    #if os(macOS)
    @MainActor func serviceSheetSize(width: CGFloat, height: CGFloat) -> some View {
        let available = NSScreen.main?.visibleFrame.insetBy(dx: 24, dy: 40)
        return frame(width: min(width, available?.width ?? width),
                     height: min(height, available?.height ?? height))
    }
    #endif

    func resetRevealOnExit(_ requested: Binding<Bool>, phase: ScenePhase) -> some View {
        onChange(of: phase, initial: true) { _, next in
            if next != .active { requested.wrappedValue = false }
        }
        .onDisappear { requested.wrappedValue = false }
    }
}

/// Shared form input module for grouped SwiftUI `Form`s across macOS and iOS.
/// Follows macOS HIG grouped-Form conventions: leading label, trailing rounded-border control
/// column with consistent width so controls align with Pickers/Toggles, leading text alignment
/// inside the input box (keeping trailing spaces visible), Password AutoFill isolation,
/// and optional masked-value reveal with auto-hide when leaving the active scene.
struct VaultFormField<Trailing: View>: View {
    static var defaultControlWidth: CGFloat { 260 }

    let label: String
    @Binding var text: String
    let prompt: String?
    let kind: VaultFormFieldKind
    let revealable: Bool
    let revealLabel: String
    let monospacedWhenRevealed: Bool
    let fieldIdentifier: String?
    let controlWidth: CGFloat
    private let hasTrailing: Bool
    @ViewBuilder let trailing: () -> Trailing

    @State private var revealRequested = false
    @Environment(\.scenePhase) private var phase
    private var revealed: Bool { phase == .active && revealRequested }

    init(
        _ label: String,
        text: Binding<String>,
        prompt: String? = nil,
        kind: VaultFormFieldKind = .plainText,
        revealable: Bool = false,
        revealLabel: String = L("内容"),
        monospacedWhenRevealed: Bool = true,
        fieldIdentifier: String? = nil,
        controlWidth: CGFloat = VaultFormField<EmptyView>.defaultControlWidth,
        @ViewBuilder trailing: @escaping () -> Trailing
    ) {
        self.label = label
        self._text = text
        self.prompt = prompt
        self.kind = kind
        self.revealable = revealable && kind.isMaskedByDefault
        self.revealLabel = revealLabel
        self.monospacedWhenRevealed = monospacedWhenRevealed
        self.fieldIdentifier = fieldIdentifier
        self.controlWidth = controlWidth
        self.hasTrailing = Trailing.self != EmptyView.self
        self.trailing = trailing
    }

    private var usesLabeledRow: Bool {
        #if os(macOS)
        true
        #else
        revealable || hasTrailing
        #endif
    }

    private var promptText: Text? {
        usesLabeledRow ? prompt.map(Text.init) : nil
    }

    @ViewBuilder private var inputControl: some View {
        if kind.isMaskedByDefault && !revealed {
            maskedControl
        } else {
            plainControl
        }
    }

    @ViewBuilder private var maskedControl: some View {
        let base = SecureField(label, text: $text, prompt: promptText)
        let styled = applyIdentifier(base)
        #if os(macOS)
        styled.vaultPlainTextInput()
        #else
        switch kind {
        case .password:
            styled.textContentType(.password)
        case .newPassword:
            styled.textContentType(.newPassword)
        case .secret, .plainText, .username:
            styled.vaultPlainTextInput()
        }
        #endif
    }

    @ViewBuilder private var plainControl: some View {
        let base = TextField(label, text: $text, prompt: promptText)
        let identified = applyIdentifier(base)
        let typed: some View = Group {
            if kind == .username {
                identified
            } else {
                identified.vaultPlainTextInput()
            }
        }
        if kind.isMaskedByDefault {
            typed
                .font(monospacedWhenRevealed ? .body.monospaced() : .body)
                .privacySensitive()
        } else {
            typed
        }
    }

    @ViewBuilder private func applyIdentifier<V: View>(_ view: V) -> some View {
        if let fieldIdentifier {
            view.accessibilityIdentifier(fieldIdentifier)
        } else {
            view
        }
    }

    @ViewBuilder private var revealButton: some View {
        if revealable {
            VaultIconAction(
                revealed ? L("隐藏%@", revealLabel) : L("显示%@", revealLabel),
                systemImage: revealed ? "eye.slash" : "eye"
            ) {
                revealRequested.toggle()
            }
            .disabled(text.isEmpty)
        }
    }

    @ViewBuilder private var styledInput: some View {
        #if os(macOS)
        inputControl
            .labelsHidden()
            .textFieldStyle(.roundedBorder)
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        #else
        inputControl
            .labelsHidden()
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        #endif
    }

    @ViewBuilder private var controlRow: some View {
        Group {
            if revealable || hasTrailing {
                HStack(spacing: 6) {
                    styledInput
                    revealButton
                    trailing()
                }
            } else {
                styledInput
            }
        }
        #if os(macOS)
        .frame(width: controlWidth, alignment: .trailing)
        #endif
    }

    var body: some View {
        Group {
            if usesLabeledRow {
                LabeledContent(label) {
                    controlRow
                }
            } else {
                inputControl
            }
        }
        .resetRevealOnExit($revealRequested, phase: phase)
        .onChange(of: text) { _, value in
            if value.isEmpty { revealRequested = false }
        }
    }
}

extension VaultFormField where Trailing == EmptyView {
    init(
        _ label: String,
        text: Binding<String>,
        prompt: String? = nil,
        kind: VaultFormFieldKind = .plainText,
        revealable: Bool = false,
        revealLabel: String = L("内容"),
        monospacedWhenRevealed: Bool = true,
        fieldIdentifier: String? = nil,
        controlWidth: CGFloat = VaultFormField<EmptyView>.defaultControlWidth
    ) {
        self.init(
            label,
            text: text,
            prompt: prompt,
            kind: kind,
            revealable: revealable,
            revealLabel: revealLabel,
            monospacedWhenRevealed: monospacedWhenRevealed,
            fieldIdentifier: fieldIdentifier,
            controlWidth: controlWidth,
            trailing: { EmptyView() }
        )
    }
}

struct VaultFormNameGuard: Equatable {
    private(set) var lastCommittedName = ""
    private(set) var lockedByPasswordFocus = false

    mutating func syncProgrammatic(_ value: String) {
        lastCommittedName = value
        lockedByPasswordFocus = false
    }

    mutating func focusChanged(isName: Bool, isPassword: Bool) {
        if isName {
            lockedByPasswordFocus = false
        } else if isPassword {
            lockedByPasswordFocus = true
        }
    }

    mutating func reconcile(oldValue: String, newValue: String, nameFocused: Bool) -> String {
        if nameFocused {
            lockedByPasswordFocus = false
            lastCommittedName = newValue
            return newValue
        }
        if lockedByPasswordFocus {
            return lastCommittedName
        }
        if !oldValue.isEmpty && newValue.isEmpty {
            return lastCommittedName.isEmpty ? oldValue : lastCommittedName
        }
        lastCommittedName = newValue
        return newValue
    }
}

struct VaultIconAction: View {
    let title: String
    let systemImage: String
    var color: Color = .secondary
    let action: () -> Void
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
        .onHover { over in
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { hovering = over }
        }
        #endif
    }
}

/// Secondary explanation behind an info button: tooltip + popover on macOS, 44pt touch target on iOS.
struct VaultInfoTip: View {
    let text: String
    @State private var shown = false

    init(_ text: String) { self.text = text }

    var body: some View {
        Button { shown = true } label: {
            Label(L("说明"), systemImage: "info.circle")
                .labelStyle(.iconOnly)
                .foregroundStyle(VaultPalette.steel)
                #if !os(macOS)
                .frame(minWidth: 44, minHeight: 44)
                #endif
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(L("说明"))
        .accessibilityHint(text)
        #if os(macOS)
        .help(text)
        #endif
        .popover(isPresented: $shown) {
            Text(text).font(.callout).padding(14).frame(maxWidth: 280, alignment: .leading)
                .presentationCompactAdaptation(.popover)
        }
    }
}

struct VaultCopyAction: View {
    let title: String
    var color: Color = .secondary
    let labelSymbol: String?
    let action: () -> Bool
    @State private var copiedToken: UUID?
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ title: String, color: Color = .secondary, labelSymbol: String? = nil, action: @escaping () -> Bool) {
        self.title = title
        self.color = color
        self.labelSymbol = labelSymbol
        self.action = action
    }

    private var copied: Bool { copiedToken != nil }

    private func copy() {
        guard action() else { copiedToken = nil; return }
        withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
            copiedToken = UUID()
        }
    }

    var body: some View {
        let feedbackColor: Color = contrast == .increased ? .primary : VaultPalette.teal
        let symbol = copied ? "checkmark" : (labelSymbol ?? "doc.on.doc")
        Group {
            if labelSymbol != nil {
                Button(action: copy) {
                    Label {
                        Text(copied ? L("已复制") : title)
                            .foregroundStyle(copied ? feedbackColor : Color.primary)
                    } icon: {
                        Image(systemName: symbol)
                            .foregroundStyle(copied ? feedbackColor : .secondary)
                            .frame(width: 16)
                    }
                    .labelStyle(.titleAndIcon)
                }
                .buttonStyle(.bordered)
            } else {
                VaultIconAction(copied ? L("已复制") : title, systemImage: symbol,
                                color: copied ? feedbackColor : color, action: copy)
            }
        }
        .accessibilityValue(copied ? L("已复制") : "")
        .task(id: copiedToken) {
            guard copiedToken != nil else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                copiedToken = nil
            }
        }
    }
}

struct VaultFilterChip: View {
    let title: String
    var symbol: String? = nil
    var accessibilityRemoveLabel: String? = nil
    let onRemove: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @State private var hovering = false
    #endif

    var body: some View {
        Button(action: onRemove) {
            HStack(spacing: 4) {
                if let symbol {
                    Image(systemName: symbol)
                        .font(.caption.weight(.semibold))
                        .accessibilityHidden(true)
                }
                Text(title).lineLimit(1)
                Image(systemName: "xmark")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .font(.caption.weight(.medium))
            .foregroundStyle(.primary)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background {
                #if os(macOS)
                Capsule().fill(VaultPalette.steel.opacity(hovering ? 0.22 : 0.13))
                    .overlay { Capsule().strokeBorder(VaultPalette.steel.opacity(hovering ? 0.35 : 0.22)) }
                #else
                Capsule().fill(VaultPalette.steel.opacity(0.14))
                    .overlay { Capsule().strokeBorder(VaultPalette.steel.opacity(0.24)) }
                #endif
            }
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(accessibilityRemoveLabel ?? L("清除筛选：%@", title))
        #if os(macOS)
        .help(L("点击移除筛选：%@", title))
        .onHover { over in
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { hovering = over }
        }
        #endif
    }
}

#if os(macOS)
private struct VaultSidebarRowModifier: ViewModifier {
    let selected: Bool
    @State private var hovering = false
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7)
        content
            .padding(.horizontal, 6)
            .vaultSidebarAction()
            .background {
                if selected {
                    shape.fill(VaultPalette.steel.opacity(contrast == .increased ? 0.24 : 0.16))
                        .overlay {
                            if contrast == .increased {
                                shape.strokeBorder(Color.primary.opacity(0.4))
                            }
                        }
                } else if hovering {
                    shape.fill(VaultPalette.steel.opacity(0.09))
                }
            }
            .onHover { over in
                withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { hovering = over }
            }
    }
}
#endif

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

    /// Marks a field with a custom non-credential content type so macOS/iOS Password AutoFill
    /// neither pairs plain-text fields as usernames nor attaches the system Password AutoFill
    /// popover to ZeroVault's own password fields.
    func vaultPlainTextInput() -> some View {
        textContentType(VaultTextContentType.plainText)
    }

    #if os(macOS)
    func vaultSidebarRow(selected: Bool) -> some View {
        modifier(VaultSidebarRowModifier(selected: selected))
    }
    #endif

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
