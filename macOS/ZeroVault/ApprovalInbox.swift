#if os(macOS)
import SwiftUI
import VaultCore

// Input here belongs to the referenced request, not necessarily the main window's vault.
final class ApprovalPanel: NSPanel {
    private static let maxContentSize = CGSize(width: 600, height: 800)

    @MainActor
    static func make<Content: View>(
        rootView: Content,
        styleMask: NSWindow.StyleMask,
        title: String? = nil
    ) -> ApprovalPanel {
        let (controller, size) = makeHostingController(for: rootView, fullSize: styleMask.contains(.fullSizeContentView))
        let window = ApprovalPanel(contentRect: NSRect(origin: .zero, size: size),
                                   styleMask: styleMask, backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.hidesOnDeactivate = false
        if let title { window.title = title }
        window.apply(controller, size: size)
        return window
    }

    // The system sheet is centred on the display, even with a side Dock.
    // Reserve space for its password variant as well as the Touch ID prompt.
    static func signingFrame(size: CGSize, screen: CGRect, visible: CGRect) -> CGRect? {
        let bounds = visible.insetBy(dx: 12, dy: 12)
        guard size.width <= bounds.width, size.height <= bounds.height else { return nil }
        let top = bounds.maxY - size.height
        if top >= screen.midY + 180 {
            return CGRect(x: bounds.midX - size.width / 2, y: top, width: size.width, height: size.height)
        }
        let right = bounds.maxX - size.width
        if right >= screen.midX + 180 {
            return CGRect(x: right, y: top, width: size.width, height: size.height)
        }
        if bounds.minX + size.width <= screen.midX - 180 {
            return CGRect(x: bounds.minX, y: top, width: size.width, height: size.height)
        }
        return nil
    }

    static func signingPanel(model: VaultWorkspace, request: SSHAgentRequest,
                             screen: CGRect, visible: CGRect) -> ApprovalPanel? {
        for width: CGFloat in [520, 360] {
            let card = SSHSigningCard(model: model, request: request, width: width)
            let window = make(rootView: card, styleMask: [.titled, .fullSizeContentView], title: L("SSH 签名请求"))
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            if let frame = signingFrame(size: window.frame.size, screen: screen, visible: visible) {
                window.setFrameOrigin(frame.origin)
                return window
            }
        }
        return nil
    }

    @MainActor
    func replaceContent<Content: View>(with rootView: Content) {
        let (controller, size) = Self.makeHostingController(for: rootView)
        apply(controller, size: size)
    }

    @MainActor
    private static func makeHostingController<Content: View>(for rootView: Content, fullSize: Bool = false) -> (NSHostingController<Content>, CGSize) {
        let controller = NSHostingController(rootView: rootView)
        // Disable automatic window resizing; macOS 27's windowDidLayout/updateAnimatedWindowSize re-enters CoreAutoLayout.
        controller.sizingOptions = []
        if fullSize { controller.safeAreaRegions = [] }
        return (controller, controller.sizeThatFits(in: maxContentSize))
    }

    @MainActor
    private func apply<Content: View>(_ controller: NSHostingController<Content>, size: CGSize) {
        contentViewController = controller
        if size.width > 0, size.height > 0 { setContentSize(size) }
    }
}

struct ApprovalCountdown: View {
    let deadline: ContinuousClock.Instant?

    static func spokenTime(_ seconds: Int) -> String {
        guard seconds > 0 else { return L("审批超时") }
        return L("审批剩余 %d 秒", seconds)
    }

    var body: some View {
        if let deadline {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let seconds = deadline.secondsRemaining(at: .now)
                Label(seconds > 0 ? L("剩余 %d 秒", seconds) : L("审批超时"), systemImage: "timer")
                    .accessibilityLabel(Text(verbatim: Self.spokenTime(seconds)))
                    .font(.caption.weight(.medium)).monospacedDigit()
                    .foregroundStyle(seconds <= 10 ? VaultPalette.warning : Color.secondary)
                    .fixedSize()
            }
        }
    }
}

extension SSHSigningEvent {
    var purposeLabel: String {
        switch purpose {
        case .login: L("SSH 登录")
        case .git: L("Git 签名")
        case .sshsig: L("SSHSIG 签名")
        case nil: L("SSH 签名 · 用途未知")
        }
    }
}

extension SSHAgentRequest {
    var selectionSummary: String? {
        guard let selection else { return nil }
        let source = selection.bridgePID.map { "zv mcp · PID " + String($0) } ?? "zv"
        return source + " · " + ApprovalReference.short(selection.id)
    }

    var approvalPurpose: String {
        switch purpose {
        case .login(let user, let host): L("SSH 登录 · %@", user) + (host.map { "@" + $0 } ?? "")
        case .signature(let namespace): namespace == "git" ? L("Git 签名") : L("SSHSIG · %@", namespace)
        case nil: L("SSH 签名 · 用途未知")
        }
    }
}

struct ApprovalReference: View {
    let id: UUID

    static func short(_ id: UUID) -> String { "#" + id.uuidString.prefix(8) }

    var body: some View {
        Text(verbatim: Self.short(id))
            .font(.caption.monospaced()).foregroundStyle(.secondary).fixedSize()
            .help(id.uuidString)
            .accessibilityLabel(Text(L("记录编号")))
            .accessibilityValue(Text(verbatim: String(id.uuidString.prefix(8))))
    }
}

struct ApprovalHeading: View {
    let title: String
    let subtitle: String
    let symbol: String
    let deadline: ContinuousClock.Instant?
    var recordID: UUID? = nil

    var body: some View {
        HStack(spacing: 12) {
            VaultGlyph(symbol: symbol, color: VaultPalette.ssh, size: 40)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 0)
            VStack(alignment: .trailing, spacing: 3) {
                if let recordID { ApprovalReference(id: recordID) }
                ApprovalCountdown(deadline: deadline)
            }
        }
    }
}

/// The workspace owns the decision and deadline. This presenter owns only the visible card.
@MainActor
final class CLIApprovalPresenter {
    private let reveal: @MainActor (NSPanel) -> Void
    private var panel: NSPanel?

    init(reveal: @escaping @MainActor (NSPanel) -> Void = { window in
        if !NSApp.isActive { NSApp.requestUserAttention(.informationalRequest) }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }) {
        self.reveal = reveal
    }

    func show(model: VaultWorkspace, prompt: CLIPrompt) {
        if let panel { reveal(panel); return }
        let window = ApprovalPanel.make(
            rootView: CLIPromptView(model: model, prompt: prompt)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle()),
            styleMask: [.titled],
            title: prompt.isMCP ? L("MCP 请求") : L("zv 请求")
        )
        window.center()
        panel = window
        reveal(window)
    }

    func hide() {
        panel?.orderOut(nil)
        panel?.contentViewController = nil
        panel = nil
    }
}

@MainActor
final class ApprovalInboxPresenter {
    private var panel: NSPanel?

    func hide() {
        panel?.orderOut(nil)
        panel?.contentViewController = nil
        panel = nil
    }

    func show(model: VaultWorkspace, expanded: Bool) {
        guard let screen = NSScreen.main else { return }
        if let panel, panel.isVisible, !expanded || panel.styleMask.contains(.titled) {
            if expanded {
                NSApp.activate(ignoringOtherApps: true)
                panel.makeKeyAndOrderFront(nil)
            } else {
                panel.orderFrontRegardless()
            }
            return
        }
        hide()
        let window = ApprovalPanel.make(
            rootView: ApprovalInbox(model: model, expanded: expanded)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle()),
            styleMask: expanded ? [.titled, .closable] : [.borderless, .nonactivatingPanel],
            title: L("ZeroVault · 待审批")
        )
        panel = window
        if expanded {
            window.center()
            NSApp.activate(ignoringOtherApps: true)
            window.makeKeyAndOrderFront(nil)
        } else {
            window.isOpaque = false
            window.backgroundColor = .clear
            window.level = .floating
            window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
            let frame = screen.visibleFrame
            window.setFrameTopLeftPoint(NSPoint(x: frame.maxX - window.frame.width - 16, y: frame.maxY - 16))
            window.orderFrontRegardless()
        }
    }
}

struct ApprovalGroup: Identifiable {
    let box: Box
    let locked: Bool
    let requests: [UUID]
    var id: UUID { box.id }
}

extension VaultWorkspace {
    var approvalGroups: [ApprovalGroup] {
        var entries = sshRequests.map { ($0.box, $0.id) }
        for prompt in cliPrompts {
            if let box = prompt.targetBox { entries.append((box, prompt.id)) }
        }
        let now = ContinuousClock.now
        entries.sort { (approvalDeadlines[$0.1] ?? now) < (approvalDeadlines[$1.1] ?? now) }
        var seen = Set<UUID>()
        let active = unlockedSessions
        return entries.compactMap { box, _ in
            guard seen.insert(box.id).inserted else { return nil }
            return ApprovalGroup(box: box, locked: active[box.id]?.box != box,
                                 requests: entries.filter { $0.0 == box }.map { $0.1 })
        }
    }
}

struct ApprovalInbox: View {
    @ObservedObject var model: VaultWorkspace
    let expanded: Bool
    var embedded = false
    var history: ((ApprovalActivity) -> Void)?
    var returning: ApprovalActivity?
    @FocusState private var focusedRequest: UUID?

    var body: some View {
        if expanded {
            VStack(alignment: .leading, spacing: 10) {
                Text(L("全部待审批（%d）", model.pendingApprovalCount)).font(.title3.bold())
                Text(L("选择请求查看详情。超时后请重新发起请求。")).font(.callout).foregroundStyle(.secondary)
                ForEach(model.approvalGroups) { group in
                    Label(group.box.name, systemImage: group.locked ? "lock" : "lock.open")
                        .font(.headline).lineLimit(1).truncationMode(.middle).help(group.box.name)
                    ForEach(group.requests, id: \.self) { id in
                        requestRow(id, locked: group.locked)
                    }
                }
                if model.cliPresentedID != nil && model.cliPrompts.count > 1 {
                    Text(L("请先完成当前 CLI 或 MCP 请求。")).font(.caption).foregroundStyle(.secondary)
                }
                if model.sshSigningID != nil || model.sshPresentedID != nil {
                    Text(L("请先完成当前 SSH 请求。")).font(.caption).foregroundStyle(.secondary)
                }
            }.padding(embedded ? 0 : 18).frame(width: embedded ? nil : 460).fixedSize(horizontal: false, vertical: true)
        } else {
            HStack(spacing: 12) {
                let ids = model.approvalIDs
                Button { model.showApprovalInbox(matching: ids) } label: {
                    HStack(spacing: 12) {
                        VaultGlyph(symbol: "bell.badge.fill", color: VaultPalette.ssh)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("ZeroVault · " + L("待审批（%d）", model.pendingApprovalCount)).font(.headline)
                            ApprovalCountdown(deadline: model.approvalDeadlines.values.min())
                        }
                        Spacer()
                        Text(L("查看")).foregroundStyle(Color.accentColor)
                    }.contentShape(Rectangle())
                }
                Button(action: model.hideApprovalInbox) {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }.help(L("隐藏提醒")).accessibilityLabel(L("隐藏提醒"))
            }
            .buttonStyle(.plain).padding(14).frame(width: 336)
            .background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 14))
        }
    }

    private func requestRow(_ id: UUID, locked: Bool) -> some View {
        HStack {
            if let prompt = model.cliPrompts.first(where: { $0.id == id }) {
                let summary = prompt.inboxSummary
                row(summary.title, summary.subtitle, summary.symbol, id) { model.focusCLI(prompt) }
                    .disabled(model.cliPresentedID != nil && model.cliPresentedID != id)
            } else if let request = model.sshRequests.first(where: { $0.id == id }) {
                let blocked = (model.sshSigningID != nil && model.sshParallelID != id) || (model.sshPresentedID != nil && model.sshPresentedID != id)
                row(locked ? "SSH · " + L("解锁") : request.approvalPurpose,
                    [request.requestReference, locked ? nil : request.selectionSummary, request.applicationName, request.process]
                    .compactMap { $0 }.joined(separator: " · "), "signature", id) {
                        model.presentSSHRequest(request)
                    }.disabled(blocked)
            }
            if let history, let link = model.approvalLink(id), let box = model.unlockedSessions[link.box]?.box {
                Button {
                    guard model.approvalLink(id) == link else { return }
                    history(link)
                } label: {
                    Label(L("查看「%@」的活动记录", box.name), systemImage: "list.bullet.rectangle")
                        .lineLimit(1).truncationMode(.middle)
                }.help(L("查看「%@」的活动记录", box.name))
            }
        }
        .task(id: returning) {
            guard let returning, model.approvalLink(id) == returning else { return }
            focusedRequest = id
        }
    }

    private func row(_ title: String, _ subtitle: String, _ symbol: String, _ id: UUID,
                     action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                ApprovalHeading(title: title, subtitle: subtitle, symbol: symbol, deadline: model.approvalDeadlines[id])
                    .lineLimit(2)
                Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
            }.padding(12).background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 10))
        }.buttonStyle(.plain).focused($focusedRequest, equals: id)
    }
}
extension DeviceBiometricsStatus {
    var approvalProblem: String? {
        switch self {
        case .available: nil
        case .unavailable: L("Touch ID 当前不可用。请打开 Mac 上盖或连接已配对的 Touch ID 键盘。")
        case .notEnrolled: L("请先在系统设置中录入 Touch ID 或 Face ID。")
        case .lockedOut: L("请先在系统中解除生物识别锁定，再重试。")
        }
    }
}

extension SSHSigningEvent.Result {
    var sshLabel: String {
        switch self {
        case .unfinished: L("结果未确认")
        case .queueFull: L("审批队列已满")
        case .signed: L("签名成功")
        case .refused: L("已拒绝")
        case .timedOut: L("请求超时")
        case .cancelled: L("授权已取消")
        case .systemCancelled: L("系统中断了身份验证")
        case .appCancelled: L("应用中断了身份验证")
        case .biometryUnavailable: L("Touch ID 当前不可用")
        case .biometryLocked: L("Touch ID 已锁定")
        case .biometryNotEnrolled: L("尚未录入 Touch ID")
        case .authenticationFailed: L("身份验证失败")
        case .enrollmentRequired: L("本箱未启用本机验证")
        case .changed: L("授权或条目已变更")
        case .failed: L("签名失败")
        }
    }

    var sshFailureMessage: String {
        switch self {
        case .queueFull: return L("本次请求未进入审批。请先处理待审批请求，再重试。")
        case .systemCancelled, .biometryUnavailable:
            return L("%@。如果 Mac 已合盖，请打开上盖或连接已配对的 Touch ID 键盘，然后重新运行命令。", sshLabel)
        case .biometryLocked:
            return L("请先在系统中解除生物识别锁定，再重试。")
        case .biometryNotEnrolled:
            return L("请先在系统设置中录入 Touch ID 或 Face ID。")
        default:
            return L("%@。请重新运行命令以发起新请求。", sshLabel)
        }
    }
}

struct SSHSigningStatus: View {
    let failure: String?
    let dismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let failure {
                Label(L("SSH 签名未完成"), systemImage: "exclamationmark.triangle.fill")
                    .font(.headline).foregroundStyle(VaultPalette.warning)
                Text(failure).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button(L("完成"), action: dismiss).keyboardShortcut(.defaultAction)
                }
            } else {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(L("正在验证身份并签名…")).font(.headline)
                }
            }
        }.padding(20).frame(width: 420, alignment: .leading)
    }
}
#endif
