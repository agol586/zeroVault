#if os(macOS)
import SwiftUI
import VaultCore

struct ApprovalCountdown: View {
    let deadline: ContinuousClock.Instant?

    static func seconds(until deadline: ContinuousClock.Instant, now: ContinuousClock.Instant) -> Int {
        let remaining = now.duration(to: deadline).components
        return max(0, Int(remaining.seconds) + (remaining.attoseconds > 0 ? 1 : 0))
    }

    var body: some View {
        if let deadline {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let seconds = Self.seconds(until: deadline, now: .now)
                Label(L("剩余 %d 秒", seconds), systemImage: "timer")
                    .font(.caption.weight(.medium)).monospacedDigit()
                    .foregroundStyle(seconds <= 10 ? VaultPalette.warning : Color.secondary)
                    .fixedSize()
            }
        }
    }
}

extension SSHAgentRequest {
    var approvalPurpose: String {
        switch purpose {
        case .login(let user, let host): L("SSH 登录 · %@", user) + (host.map { "@" + $0 } ?? "")
        case .signature(let namespace): namespace == "git" ? L("Git 签名") : L("SSHSIG · %@", namespace)
        case nil: L("SSH 签名 · 用途未知")
        }
    }
}

struct ApprovalHeading: View {
    let title: String
    let subtitle: String
    let symbol: String
    let deadline: ContinuousClock.Instant?

    var body: some View {
        HStack(spacing: 12) {
            VaultGlyph(symbol: symbol, color: VaultPalette.ssh, size: 40)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 0)
            ApprovalCountdown(deadline: deadline)
        }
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
        if !expanded, let panel, panel.isVisible {
            panel.orderFrontRegardless()
            return
        }
        hide()
        let window = NSPanel(contentRect: .zero,
                             styleMask: expanded ? [.titled, .closable] : [.borderless, .nonactivatingPanel],
                             backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.hidesOnDeactivate = false
        window.title = L("ZeroVault · 待审批")
        let controller = NSHostingController(rootView: ApprovalInbox(model: model, expanded: expanded))
        controller.sizingOptions = [.preferredContentSize, .minSize, .maxSize]
        window.contentViewController = controller
        window.setContentSize(controller.view.fittingSize)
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

struct ApprovalInbox: View {
    @ObservedObject var model: VaultWorkspace
    let expanded: Bool

    var body: some View {
        if expanded {
            VStack(alignment: .leading, spacing: 10) {
                Text(L("待审批（%d）", model.pendingApprovalCount)).font(.title3.bold())
                Text(L("选择请求查看详情。超时后将自动拒绝。")).font(.callout).foregroundStyle(.secondary)
                if let prompt = model.cliPrompt {
                    switch prompt {
                    case .unlock(let request, _):
                        row(prompt.isMCP ? L("MCP 请求") : L("zv 请求"), L("解锁") + " · " + request.vault,
                            "lock.open", prompt.id) { model.focusCLI(prompt) }
                    case .approve(let request):
                        row(prompt.isMCP ? L("MCP 请求") : L("zv 请求"), request.box.name + " · " + request.source,
                            "terminal", prompt.id) { model.focusCLI(prompt) }
                    }
                }
                ForEach(model.sshRequests) { request in
                    let blocked = model.sshSigningID != nil || (model.sshPresentedID != nil && model.sshPresentedID != request.id)
                    row(request.approvalPurpose, [request.applicationName, request.process, request.requestID]
                        .compactMap { $0 }.joined(separator: " · "), "signature", request.id) {
                            model.presentSSHRequest(request)
                        }.disabled(blocked)
                }
                if model.sshSigningID != nil || model.sshPresentedID != nil {
                    Text(L("请先完成当前 SSH 请求。")).font(.caption).foregroundStyle(.secondary)
                }
            }.padding(18).frame(width: 460).fixedSize(horizontal: false, vertical: true)
        } else {
            HStack(spacing: 12) {
                Button(action: model.showApprovalInbox) {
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

    private func row(_ title: String, _ subtitle: String, _ symbol: String, _ id: UUID,
                     action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                ApprovalHeading(title: title, subtitle: subtitle, symbol: symbol, deadline: model.approvalDeadlines[id])
                    .lineLimit(2)
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }.padding(12).background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 10))
        }.buttonStyle(.plain)
    }
}
extension DeviceBiometricsStatus {
    var sshProblem: String? {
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
        case .enrollmentRequired: L("本箱未启用生物识别")
        case .changed: L("授权或条目已变更")
        case .failed: L("签名失败")
        }
    }

    var sshFailureMessage: String {
        switch self {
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
