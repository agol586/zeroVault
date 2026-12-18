#if os(macOS)
import CloudKit
import SwiftUI
import VaultCore

protocol SharedCloudAccess: CloudKitInvitationRecipient {
    func sharedAccount(_ expected: String?) async throws -> SharedVaultAccount
    func sharedVaults() async throws -> [SharedVaultRef]
    func createSharedVault(id: UUID, account: String) async throws -> SharedVaultRef
    func sharedConnection(_ ref: SharedVaultRef) async throws -> SharedVaultConnection
    func sharedInvitation(_ ref: SharedVaultRef, account: String) async throws -> CloudKitVaultInvitation
    func recoveredOwnerRef(_ invite: SharedInvite, account: String) async throws -> SharedVaultRef
    func ownerShareExists(_ ref: SharedVaultRef, account: String) async throws -> Bool
    func stopSharedVault(_ ref: SharedVaultRef, account: String) async throws
    func sharedVaultIsActive(_ ref: SharedVaultRef, account: String) async throws -> Bool
}

extension CloudVaultSync: SharedCloudAccess {}

/// Each operation belongs to one unlocked personal vault and one iCloud account generation.
@MainActor
struct SharedActionContext {
    let model: VaultWorkspace
    let session: Session
    let store: VaultStore
    let generation: UUID
    var account: SharedVaultAccount?

    func check() throws {
        try Task.checkCancellation()
        guard model.session == session, !model.lockIfExpired() else { throw VaultError.locked }
        guard CloudVaultSync.accountGeneration() == generation else { throw VaultSyncError.account }
    }

    var cloud: any SharedCloudAccess {
        get throws {
            try check()
            guard let service = model.sharedCloud else { throw VaultSyncError.configuration }
            return service
        }
    }

    func connection(_ ref: SharedVaultRef) async throws -> SharedVaultConnection {
        let connection = try await cloud.sharedConnection(ref)
        try check()
        guard connection.account == account?.account, connection.ref == ref else { throw VaultSyncError.account }
        return connection
    }
}

extension SharedRegistration {
    var canManageParticipants: Bool {
        role == .owner && retirement != .retired && !pending && !progressUnavailable && members.contains(device.deviceID)
    }

    var cloudRef: SharedVaultRef {
        SharedVaultRef(id: id, location: location, writable: role == .owner)
    }
}

extension SharedViewerAccess {
    var availableNotes: [Revision] {
        guard case let .available(revisions) = self else { return [] }
        return revisions.filter { $0.value?.kind == .sharedNote }
    }
}

@MainActor
final class SharedVaultWorkspace: ObservableObject {
    @Published private(set) var registrations: [SharedRegistration] = []
    @Published private(set) var cacheIDs: [UUID] = []
    @Published private(set) var recoveryIDs: [UUID] = []
    @Published private(set) var confirmedRecovery: UUID?
    @Published private(set) var pairingCompleted = UUID()
    @Published private(set) var accepted: [SharedVaultRef] = []
    @Published private(set) var viewer: SharedViewerAccess? {
        didSet {
            if case .available = viewer { return }
            if let sharedClipboardChange, let clipboardOwner, clipboardOwner.clipboardChange == sharedClipboardChange {
                clipboardOwner.clearClipboard()
            }
            clipboardOwner = nil
            sharedClipboardChange = nil
        }
    }
    private weak var clipboardOwner: VaultWorkspace?
    private var sharedClipboardChange: Int?
    private var verifiedGeneration: UUID?
    @Published private(set) var selectedID: UUID? {
        didSet { if oldValue != selectedID { clearedCacheID = nil } }
    }
    @Published private(set) var clearedCacheID: UUID?
    @Published private(set) var busy = false
    @Published private(set) var failure: String?
    @Published private(set) var status: String?

    private var task: Task<Void, Never>?
    private var account: String?
    private var interruptedSelection: (id: UUID, account: String)?
    private var foregroundGeneration = UUID()
    private var isForeground = true
    private var verifyOnCompletion = false
    private var pendingPanelCheck: UUID?

    func foreground(_ active: Bool, model: VaultWorkspace) {
        guard isForeground != active else { return }
        foregroundGeneration = UUID()
        isForeground = active
        viewer = nil
        guard active, clearedCacheID == nil else { return }
        if busy {
            verifyOnCompletion = true
        } else if let record = selectedRegistration {
            refreshSelection(record, model: model)
        }
    }

    func close() {
        task?.cancel()
        isForeground = true
        verifyOnCompletion = false
        pendingPanelCheck = nil
        task = nil
        busy = false
        account = nil
        interruptedSelection = nil
        cacheIDs = []
        recoveryIDs = []
        foregroundGeneration = UUID()
        clearAccountViews()
        failure = nil
        status = nil
    }

    private func clearAccountViews() {
        viewer = nil
        selectedID = nil
        confirmedRecovery = nil
        registrations = []
        accepted = []
    }

    func perform(_ model: VaultWorkspace, verifyOnline: Bool = true, restoreSelection: Bool = false,
                 _ operation: @escaping (SharedActionContext) async throws -> Void) {
        guard !busy, let session = model.session, let store = model.store else { return }
        let generation = CloudVaultSync.accountGeneration()
        if !restoreSelection { interruptedSelection = nil }
        // Foreground and CloudKit callbacks are not user input.
        guard !model.lockIfExpired() else { return }
        busy = true
        failure = nil
        status = nil
        task = Task {
            var context = SharedActionContext(model: model, session: session, store: store, generation: generation)
            var message: String?
            do {
                try context.check()
                if verifyOnline {
                    let current: SharedVaultAccount
                    do { current = try await context.cloud.sharedAccount(nil) }
                    catch {
                        try context.check()
                        if let record = selectedRegistration {
                            interruptedSelection = (record.id, record.account)
                        }
                        account = nil
                        clearAccountViews()
                        throw error
                    }
                    try context.check()
                    if let expected = account ?? interruptedSelection?.account, expected != current.account {
                        interruptedSelection = nil
                        clearAccountViews()
                        self.account = current.account
                        throw VaultSyncError.account
                    }
                    context.account = current
                    account = current.account
                }
                try await operation(context)
            } catch { message = L(error) }
            do {
                try context.check()
                let caches = try await store.localSharedViewerCacheIDs(session)
                try context.check()
                cacheIDs = caches
                let records = try await store.sharedRegistrations(session).filter { $0.account == account }
                try context.check()
                registrations = records
                let recoverable = try await store.recoverableSharedOwnerIDs(session)
                try context.check()
                recoveryIDs = recoverable
            } catch {
                guard !Task.isCancelled, model.session == session,
                      context.generation == CloudVaultSync.accountGeneration() else { return }
                message = message ?? L(error)
            }
            failure = message
            if let message {
                viewer = nil
                AccessibilityNotification.Announcement(message).post()
            }
            busy = false
            task = nil
            if restoreSelection, message == nil, let previous = interruptedSelection {
                interruptedSelection = nil
                if registrations.contains(where: { $0.account == previous.account && $0.id == previous.id }) {
                    select(previous.id, model: model)
                    return
                }
            }
            if let id = pendingPanelCheck {
                pendingPanelCheck = nil
                panelDidChange(vault: id, model: model)
            }
            if verifyOnCompletion {
                verifyOnCompletion = false
                if message == nil, isForeground, clearedCacheID == nil, let record = selectedRegistration {
                    refreshSelection(record, model: model)
                }
            }
        }
    }

    func load(_ model: VaultWorkspace) { perform(model) { _ in } }

    private var selectedRegistration: SharedRegistration? {
        registrations.first { $0.id == selectedID }
    }

    func reload(_ model: VaultWorkspace) {
        if let record = selectedRegistration, record.retirement != .retired {
            refreshSelection(record, model: model)
        } else {
            perform(model, restoreSelection: true) { _ in }
        }
    }

    func select(_ id: UUID?, model: VaultWorkspace) {
        guard !busy else { return }
        selectedID = id
        confirmedRecovery = nil
        viewer = nil
        failure = nil
        status = nil
        if let record = selectedRegistration {
            refreshSelection(record, model: model)
        }
    }

    private func refreshSelection(_ record: SharedRegistration, model: VaultWorkspace) {
        if record.role == .viewer {
            refresh(record, model: model)
        } else if record.role == .owner, record.retirement != .retired {
            // A share can be stopped while the sheet is closed or another vault is selected.
            reconcile(record, action: .inspect, model: model)
        }
    }

    func create(_ model: VaultWorkspace) {
        perform(model) { context in
            guard let account = context.account else { throw VaultSyncError.account }
            let id = try await context.store.sharedCreationID(context.session, account: account)
            let ref = try await context.cloud.createSharedVault(id: id, account: account.account)
            let link = try await context.connection(ref)
            let record = try await context.store.prepareSharedOwner(context.session, connection: link)
            try context.check()
            model.syncAfterPersonalEdit(context.session)
            self.selectedID = record.id
            try await context.store.retrySharedPublication(context.session, connection: link)
            try context.check()
            self.status = L("共享箱已创建，可以邀请成员。")
        }
    }

    func discover(_ model: VaultWorkspace) {
        perform(model) { context in
            let refs = try await context.cloud.sharedVaults()
            let records = try await context.store.sharedRegistrations(context.session)
            try context.check()
            let candidates = refs.filter { !$0.writable }
            let locations = Dictionary(grouping: candidates, by: \.id)
            var conflicts = false
            var seen = Set<UUID>()
            self.accepted = candidates.filter { ref in
                if let record = records.first(where: { $0.id == ref.id }) {
                    guard record.account == self.account, record.cloudRef == ref else { conflicts = true; return false }
                } else if locations[ref.id]?.contains(where: { $0 != ref }) == true {
                    conflicts = true
                    return false
                }
                return seen.insert(ref.id).inserted
            }
            if conflicts {
                self.status = L("已忽略与其他云端位置冲突的邀请。")
            } else if self.accepted.isEmpty {
                self.status = L("此 Apple ID 尚无已接受的只读邀请。")
            }
        }
    }

    func accept(_ pending: CloudKitSharingPanel.Pending, model: VaultWorkspace) {
        perform(model) { context in
            guard pending.generation == context.generation else { throw VaultSyncError.account }
            guard CloudKitSharingPanel.shared.pending?.id == pending.id else { throw VaultSyncError.interrupted }
            let ref = try await pending.accept(context.cloud)
            let records = try await context.store.sharedRegistrations(context.session)
            try context.check()
            guard CloudKitSharingPanel.shared.pending?.id == pending.id else { throw VaultSyncError.interrupted }
            guard !self.accepted.contains(where: { $0.id == ref.id && $0 != ref }),
                  !records.contains(where: { $0.id == ref.id && ($0.account != self.account || $0.cloudRef != ref) })
            else { throw SharedVaultError.pairing }
            if !self.accepted.contains(ref) { self.accepted.append(ref) }
            CloudKitSharingPanel.shared.dismissInvitation(pending.id)
            self.selectedID = ref.id
            self.viewer = nil
            if records.contains(where: { $0.cloudRef == ref }) { self.verifyOnCompletion = true }
        }
    }

    func join(_ ref: SharedVaultRef, payload: String, code: String, model: VaultWorkspace) {
        let opening = foregroundGeneration
        perform(model) { context in
            let link = try await context.connection(ref)
            let record = try await context.store.joinSharedViewer(context.session, connection: link, inviteText: payload, code: code)
            try context.check()
            self.selectedID = record.id
            self.pairingCompleted = UUID()
            self.viewer = try await self.readViewer(context, link: link, opening: opening)
        }
    }

    func refresh(_ record: SharedRegistration, model: VaultWorkspace) {
        guard !busy, selectedID == record.id, record.role == .viewer else { return }
        let opening = foregroundGeneration
        clearedCacheID = nil
        viewer = nil
        perform(model) { context in
            let link = try await context.connection(record.cloudRef)
            self.viewer = try await self.readViewer(context, link: link, opening: opening)
        }
    }

    private func readViewer(_ context: SharedActionContext, link: SharedVaultConnection, opening: UUID) async throws -> SharedViewerAccess? {
        let result = try await context.store.refreshSharedViewer(context.session, connection: link)
        try context.check()
        guard foregroundGeneration == opening else {
            verifyOnCompletion = isForeground
            return nil
        }
        verifiedGeneration = context.generation
        return isForeground ? result : nil
    }

    func copyNote(_ revision: UUID, in vault: UUID, model: VaultWorkspace) {
        guard model.session != nil, selectedID == vault, isForeground,
              verifiedGeneration == CloudVaultSync.accountGeneration(),
              let note = viewer?.availableNotes.first(where: { $0.id == revision })?.value else { return }
        guard model.copySecret(note.secret, session: model.session) else { return }
        clipboardOwner = model
        sharedClipboardChange = model.clipboardChange
    }

    func clearCache(_ id: UUID, model: VaultWorkspace) {
        guard !busy, cacheIDs.contains(id), selectedID == nil || selectedID == id else { return }
        viewer = nil
        perform(model, verifyOnline: false) { context in
            try await context.store.clearSharedViewerCache(context.session, id: id)
            try context.check()
            self.verifyOnCompletion = false
            if self.selectedID == id {
                self.clearedCacheID = id
            } else {
                self.status = L("本机共享缓存已清除。")
            }
        }
    }

    func recover(_ id: UUID, stop: Bool, model: VaultWorkspace) {
        guard !stop || confirmedRecovery == id else { return }
        confirmedRecovery = nil
        perform(model) { context in
            let invite = try await context.store.recoverableSharedOwnerInvite(context.session, id: id)
            guard let account = self.account else { throw VaultSyncError.account }
            let ref = try await context.cloud.recoveredOwnerRef(invite, account: account)
            try context.check()
            if try await context.cloud.ownerShareExists(ref, account: account) {
                try context.check()
                if !stop {
                    self.confirmedRecovery = id
                    self.status = L("已核验旧箱和云端所有者，可停止旧分享。")
                    return
                }
                try await context.cloud.stopSharedVault(ref, account: account)
            }
            try context.check()
            self.status = L("确认云端分享已停止。")
        }
    }

    private func isSelectedOwner(_ record: SharedRegistration) -> Bool {
        guard let current = selectedRegistration else { return false }
        return current.role == .owner && current.retirement != .retired &&
            current.cloudRef == record.cloudRef && current.account == record.account
    }

    func manage(_ record: SharedRegistration, model: VaultWorkspace) {
        guard isSelectedOwner(record) else { return }
        perform(model) { context in
            let records = try await context.store.sharedRegistrations(context.session)
            guard let confirmed = records.first(where: { $0.id == record.id && $0.account == self.account }),
                  confirmed.canManageParticipants else {
                throw VaultSyncError.disabled
            }
            let link = try await context.connection(record.cloudRef)
            let invitation = try await context.cloud.sharedInvitation(record.cloudRef, account: record.account)
            try context.check()
            // The native panel can stop the share even when opened to add a participant.
            if confirmed.retirement == .active {
                try await context.store.setSharedRetirement(context.session, connection: link, to: .pending)
            }
            try context.check()
            try CloudKitSharingPanel.shared.show(invitation, vaultID: record.id)
        }
    }

    func stop(_ record: SharedRegistration, model: VaultWorkspace) {
        guard isSelectedOwner(record) else { return }
        perform(model) { context in
            let account = try await context.cloud.sharedAccount(record.account)
            try context.check()
            try await context.store.setSharedRetirement(context.session, id: record.id, account: account, to: .pending)
            try await context.cloud.stopSharedVault(record.cloudRef, account: account.account)
            try context.check()
            try await context.store.setSharedRetirement(context.session, id: record.id, account: account, to: .retired)
            try context.check()
            self.status = L("确认云端分享已停止。")
        }
    }

    func panelDidChange(vault: UUID?, model: VaultWorkspace) {
        guard let vault, selectedID == vault else { return }
        if busy {
            pendingPanelCheck = vault
        } else if let record = registrations.first(where: { $0.id == vault && $0.role == .owner && $0.retirement != .retired }) {
            reconcile(record, action: .panelChanged, model: model)
        }
    }

    enum ShareCheck { case inspect, panelChanged, resume }

    func reconcile(_ record: SharedRegistration, action: ShareCheck, model: VaultWorkspace) {
        guard isSelectedOwner(record) else { return }
        perform(model) { context in
            guard let account = context.account, account.account == record.account else { throw VaultSyncError.account }
            // A native panel may finish after the owner explicitly resumed publishing.
            if action == .panelChanged {
                try await context.store.setSharedRetirement(context.session, id: record.id, account: account, to: .pending)
            }
            let active = try await context.cloud.sharedVaultIsActive(record.cloudRef, account: account.account)
            try context.check()
            CloudKitSharingPanel.shared.clearError(for: record.id)
            if !active && record.retirement == .active && action != .panelChanged {
                try await context.store.setSharedRetirement(context.session, id: record.id, account: account, to: .pending)
            }
            if active && action != .resume {
                if record.retirement == .pending || action == .panelChanged {
                    self.status = L("分享仍有效。完成账号管理后可继续发布。")
                }
                return
            }
            try await context.store.setSharedRetirement(context.session, id: record.id, account: account, to: active ? .active : .retired)
            try context.check()
            self.status = active ? L("已恢复发布。") : L("确认云端分享已停止。")
        }
    }

    func retry(_ record: SharedRegistration, model: VaultWorkspace) {
        guard isSelectedOwner(record), let action = record.pendingAction,
              selectedRegistration?.pendingAction == action else { return }
        perform(model) { context in
            let link = try await context.connection(record.cloudRef)
            try await context.store.retrySharedPublication(context.session, connection: link)
            let updated = try await context.store.sharedRegistrations(context.session)
                .first { $0.id == record.id && $0.account == record.account }
            try context.check()
            guard let updated, !updated.pending else { throw VaultSyncError.interrupted }
            switch action {
            case .creation:
                self.status = L("共享箱已创建，可以邀请成员。")
            case .approval(let id):
                guard updated.members.contains(id) else { throw VaultSyncError.interrupted }
                self.pairingCompleted = UUID()
                self.status = L("已批准这台 Mac 读取共享历史和后续笔记。")
            case .removal(let id):
                guard !updated.members.contains(id) else { throw VaultSyncError.interrupted }
                self.status = L("设备已移出。可在系统面板中移除不再需要的 Apple ID，并按需轮换已共享的凭据。")
            case .note:
                self.status = L("云端已确认发布。")
            }
        }
    }

    func approve(_ record: SharedRegistration, payload: String, code: String, model: VaultWorkspace) {
        guard isSelectedOwner(record) else { return }
        perform(model) { context in
            let link = try await context.connection(record.cloudRef)
            try await context.store.approveSharedViewer(context.session, connection: link, deviceText: payload, code: code)
            try context.check()
            self.pairingCompleted = UUID()
            self.status = L("已批准这台 Mac 读取共享历史和后续笔记。")
        }
    }

    func revoke(_ record: SharedRegistration, device: UUID, model: VaultWorkspace) {
        guard isSelectedOwner(record), selectedRegistration?.members.contains(device) == true else { return }
        perform(model) { context in
            let link = try await context.connection(record.cloudRef)
            try await context.store.removeSharedViewer(context.session, connection: link, deviceID: device)
            try context.check()
            self.status = L("设备已移出。可在系统面板中移除不再需要的 Apple ID，并按需轮换已共享的凭据。")
        }
    }

    func publish(_ record: SharedRegistration, note: Revision, model: VaultWorkspace) {
        guard isSelectedOwner(record) else { return }
        perform(model) { context in
            let link = try await context.connection(record.cloudRef)
            try await context.store.copySharedNote(context.session, connection: link, revisionID: note.id)
            try context.check()
            self.status = L("云端已确认发布。")
        }
    }
}
#endif
