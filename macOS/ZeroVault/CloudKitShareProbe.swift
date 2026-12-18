#if os(macOS)
import AppKit
import CloudKit
import SwiftUI
import VaultCore

protocol CloudKitInvitationRecipient: Sendable {
    func acceptSharedInvitation(_ metadata: CKShare.Metadata, generation: UUID) async throws -> SharedVaultRef
}

@MainActor
final class CloudKitSharingPanel: NSObject, ObservableObject, NSCloudSharingServiceDelegate {
    struct Pending: Identifiable {
        let id = UUID()
        let container: String
        let recordID: CKRecord.ID
        let generation: UUID
        let accept: @MainActor (any CloudKitInvitationRecipient) async throws -> SharedVaultRef
    }

    static let shared = CloudKitSharingPanel()
    @Published var presented = false
    @Published private var invitations: [Pending] = []
    var pending: Pending? {
        guard let first = invitations.first, first.generation == CloudVaultSync.accountGeneration() else { return nil }
        return first
    }
    var pendingCount: Int { pending == nil ? 0 : invitations.count }
    @Published private(set) var panelError: String?
    struct PanelChange: Equatable {
        let id = UUID()
        let vaultID: UUID?
    }
    @Published private(set) var panelChanged: PanelChange?
    private(set) var managedVaultID: UUID?
    private var service: NSSharingService?
    private var activeInvitation: CloudKitVaultInvitation?

    func endSession() {
        service?.delegate = nil
        service = nil
        activeInvitation = nil
        managedVaultID = nil
        panelChanged = nil
        presented = false
        panelError = nil
    }

    func accountDidChange() {
        endSession()
        let generation = CloudVaultSync.accountGeneration()
        invitations.removeAll { $0.generation != generation }
        presented = pending != nil
    }

    func receive(_ metadata: CKShare.Metadata) {
        let generation = CloudVaultSync.accountGeneration()
        receive(Pending(container: metadata.containerIdentifier, recordID: metadata.share.recordID, generation: generation) {
            try await $0.acceptSharedInvitation(metadata, generation: generation)
        })
    }

    func receive(_ invitation: Pending) {
        guard invitation.generation == CloudVaultSync.accountGeneration() else { return }
        invitations.removeAll { $0.generation != invitation.generation }
        if let existing = invitations.firstIndex(where: {
            $0.container == invitation.container && $0.recordID == invitation.recordID
        }) {
            invitations[existing] = invitation
        } else {
            invitations.append(invitation)
        }
        presented = true
    }

    func dismissInvitation(_ id: UUID) {
        invitations.removeAll { $0.id == id }
    }

    func show(_ invitation: CloudKitVaultInvitation, vaultID: UUID? = nil) throws {
        try invitation.validateForPresentation()
        let options = CKAllowedSharingOptions(allowedParticipantPermissionOptions: .readOnly,
                                              allowedParticipantAccessOptions: .specifiedRecipientsOnly)
        let provider = NSItemProvider()
        provider.registerCKShare(invitation.share, container: invitation.container, allowedSharingOptions: options)
        guard let service = NSSharingService(named: .cloudSharing), service.canPerform(withItems: [provider]) else {
            throw VaultSyncError.configuration
        }
        panelError = nil
        self.service?.delegate = nil
        self.service = service
        activeInvitation = invitation
        managedVaultID = vaultID
        service.delegate = self
        service.perform(withItems: [provider])
    }

    func clearError(for vaultID: UUID) {
        if managedVaultID == vaultID { panelError = nil }
    }

    nonisolated func options(for service: NSSharingService, share provider: NSItemProvider) -> NSSharingService.CloudKitOptions {
        [.allowPrivate, .allowReadOnly]
    }

    nonisolated func sharingService(_ service: NSSharingService, didSave share: CKShare) {
        changed(ObjectIdentifier(service), shareID: share.recordID)
    }

    nonisolated func sharingService(_ service: NSSharingService, didStopSharing share: CKShare) {
        changed(ObjectIdentifier(service), shareID: share.recordID)
    }

    private nonisolated func changed(_ serviceID: ObjectIdentifier, shareID: CKRecord.ID) {
        Task { @MainActor in
            guard let service, ObjectIdentifier(service) == serviceID, let invitation = activeInvitation,
                  invitation.share.recordID == shareID, invitation.isCurrentAccount else { return }
            let message: String?
            do { try await invitation.verify(); message = nil }
            catch { message = L(error) }
            guard self.service === service, activeInvitation?.share.recordID == shareID,
                  invitation.isCurrentAccount else { return }
            panelError = message
            panelChanged = PanelChange(vaultID: managedVaultID)
        }
    }

    nonisolated func sharingService(_ service: NSSharingService, didCompleteForItems items: [Any], error: (any Error)?) {
        guard let error else { return }
        let message = L(error)
        let serviceID = ObjectIdentifier(service)
        Task { @MainActor in
            guard let service = self.service, ObjectIdentifier(service) == serviceID,
                  activeInvitation?.isCurrentAccount == true else { return }
            panelError = message
        }
    }
}

#if DEBUG
extension CloudKitShareProbeTransport: CloudKitInvitationRecipient {
    func acceptSharedInvitation(_ metadata: CKShare.Metadata, generation: UUID) async throws -> SharedVaultRef {
        try await accept(metadata, accountGeneration: generation)
    }
}

@MainActor enum CloudKitShareProbe {
    static let shared = CloudKitSharingPanel()
}

struct CloudKitShareProbeView: View {
    @ObservedObject var probe: CloudKitSharingPanel
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @AppStorage("CloudKitShareProbeID") private var savedID = ""
    @AppStorage("CloudKitShareProbeNamespace") private var savedNamespace = ""
    @AppStorage("CloudKitShareProbeStopped") private var stopped = false
    @State private var viewer: SharedVaultRef?
    @State private var busy = false
    @State private var status = ""
    @State private var failed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VaultHeading(title: L("CloudKit 共享验收"), subtitle: "", symbol: "person.2")
            Text(L("仅使用 mock 标记。")).font(.footnote).foregroundStyle(.secondary)
            Form {
                if let cloud = model.cloud {
                    owner(cloud.shareProbeTransport())
                    recipient(cloud.shareProbeTransport())
                } else {
                    Text(L("此构建无法使用 iCloud。"))
                }
            }
            .formStyle(.grouped)
            .disabled(busy)
            if let message = probe.panelError {
                Text(message).foregroundStyle(VaultPalette.danger)
            }
            if !status.isEmpty {
                Text(status).foregroundStyle(failed ? VaultPalette.danger : .primary)
                    .accessibilityIdentifier("cloudkitShareProbe.status")
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(busy)
            }
        }
        .padding(24)
        .frame(width: 515, height: 465)
        .interactiveDismissDisabled(busy)
        .onChange(of: probe.panelChanged) { _, change in
            guard change != nil, !busy, let id = UUID(uuidString: savedID), let transport = model.cloud?.shareProbeTransport() else { return }
            verify(transport, id: id)
        }
        .onChange(of: model.iCloudAccountGeneration) { _, _ in
            probe.accountDidChange()
            viewer = nil
            status = L("iCloud 账号已更改，请重新打开邀请。")
        }
    }

    private func owner(_ transport: CloudKitShareProbeTransport) -> some View {
        Section("Owner") {
            Button(L("创建或继续共享测试…")) {
                run {
                    let namespace = try await transport.accountNamespace()
                    guard savedNamespace.isEmpty || savedNamespace == namespace else { throw VaultSyncError.account }
                    let id = UUID(uuidString: savedID) ?? UUID()
                    savedNamespace = namespace
                    savedID = id.uuidString
                    try probe.show(await transport.invitation(id: id, namespace: namespace, create: true))
                    return L("初始标记已回读。")
                }
            }.disabled(stopped)
            if let id = UUID(uuidString: savedID) {
                Text(id.uuidString).font(.caption.monospaced()).textSelection(.enabled)
                Button(L("管理现有分享…")) {
                    run {
                        try probe.show(await transport.invitation(id: id, namespace: savedNamespace, create: false))
                        return L("现有分享已验证为私有只读。")
                    }
                }.disabled(stopped)
                Button(L("发布后续标记")) {
                    run {
                        try await transport.publishLater(id: id, namespace: savedNamespace)
                        return L("后续标记已回读。")
                    }
                }.disabled(stopped)
                Button(L("复查云端分享状态")) { verify(transport, id: id) }
                if stopped {
                    Button(L("准备下一轮测试")) {
                        savedID = ""
                        savedNamespace = ""
                        stopped = false
                        status = ""
                    }
                }
            }
        }
    }

    private func recipient(_ transport: CloudKitShareProbeTransport) -> some View {
        Section("Viewer") {
            if let pending = probe.pending {
                Button(L("接受私有只读邀请")) {
                    run {
                        let ref = try await pending.accept(transport)
                        guard probe.pending?.id == pending.id else { throw VaultSyncError.interrupted }
                        viewer = ref
                        probe.dismissInvitation(pending.id)
                        return L("云端已确认参加者只读。")
                    }
                }
            }
            if let viewer {
                Text(viewer.id.uuidString).font(.caption.monospaced()).textSelection(.enabled)
                Button(L("读取云端标记")) {
                    run {
                        let found = try await transport.readMarkers(viewer)
                        if found.initial && found.later { return L("已读到初始和后续标记。") }
                        return found.initial ? L("已读到初始标记。") : L("尚未读到初始标记。")
                    }
                }
                Button(L("验证云端拒绝 Viewer 写入")) {
                    run {
                        guard try await transport.verifyServerDeniesWrite(viewer) else { throw VaultSyncError.record }
                        return L("CloudKit 已拒绝写入。")
                    }
                }
            } else if probe.pending == nil {
                Text(L("在这台 Mac 上点击系统分享邀请。")).foregroundStyle(.secondary)
            }
        }
    }

    private func verify(_ transport: CloudKitShareProbeTransport, id: UUID) {
        run {
            switch try await transport.ownerStatus(id: id, namespace: savedNamespace) {
            case .preparing:
                guard !stopped else { throw VaultSyncError.missing }
                return L("共享尚未建立，可继续使用原测试箱。")
            case .active(let count):
                stopped = false
                return L("确认私有只读，%d 位参加者。", count)
            case .stopped:
                stopped = true
                return L("确认云端分享已停止。")
            }
        }
    }

    private func run(_ operation: @escaping @MainActor () async throws -> String) {
        guard !busy else { return }
        busy = true
        failed = false
        status = ""
        let generation = CloudVaultSync.accountGeneration()
        Task {
            defer { busy = false }
            do {
                let text = try await operation()
                guard CloudVaultSync.accountGeneration() == generation else { viewer = nil; return }
                status = text
            } catch {
                guard CloudVaultSync.accountGeneration() == generation else { viewer = nil; return }
                failed = true
                status = L(error)
            }
        }
    }
}
#endif
#endif
