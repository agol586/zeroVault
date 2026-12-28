import SwiftUI
import AuthenticationServices
import Combine
import CryptoKit
import CloudKit
import LocalAuthentication
import Network
import UniformTypeIdentifiers
import VaultCore

extension ContinuousClock.Instant {
    func secondsRemaining(at now: Self) -> Int {
        let remaining = now.duration(to: self).components
        return max(0, Int(remaining.seconds) + (remaining.attoseconds > 0 ? 1 : 0))
    }
}

enum VaultSyncPresentation: Equatable {
    case off, pending, syncing, synced(Date), paused, attention

    var title: String {
        switch self {
        case .off: L("未开启")
        case .pending: L("待同步")
        case .syncing: L("正在同步")
        case .synced(let date): L("已同步 · %@", L10n.timestamp(date))
        case .paused: L("已暂停")
        case .attention: L("需处理")
        }
    }

    static func resolve(summary: VaultSyncSummary?, state: VaultSyncState = .idle,
                        busy: Bool = false, pending: Bool = false, attention: Bool = false) -> Self {
        if attention || summary?.remoteMissing == true || summary?.removalPending == true ||
            summary?.hasDeferredRevisions == true || summary?.migration != nil { return .attention }
        if busy { return .syncing }
        if state.needsAttention { return .attention }
        guard let summary else { return state.isRetrying ? .pending : .off }
        guard summary.enabled else { return .paused }
        if !pending, !state.isRetrying, !summary.hasPendingChanges, let date = summary.lastSyncedAt {
            return .synced(date)
        }
        return .pending
    }
}

#if os(macOS)
extension NSPasteboard {
    func writeLocalText(_ text: String) -> Int? {
        let item = NSPasteboardItem()
        guard !text.isEmpty, item.setString(text, forType: .string),
              item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType")) else { return nil }
        return replaceLocalContents { writeObjects([item]) }
    }

    func replaceLocalContents(_ write: () -> Bool) -> Int? {
        // Only the count returned at preparation belongs to this write.
        let owner = prepareForNewContents(with: .currentHostOnly)
        guard write(), changeCount == owner else { return nil }
        return owner
    }
}
#endif

enum VaultPanel {
    case create, edit(UUID, [Revision]), backup, restore(Data, independent: Bool = false), password, biometrics
}

// Reopening the same item must start a fresh draft, even during sheet dismissal.
struct VaultPresentation: Identifiable {
    let id = UUID()
    let panel: VaultPanel
    let session: Session?
}

// A menu or confirmation may outlive the displayed entry. Keep no secret in the target.
struct EntryActionTarget {
    let session: Session
    let item: UUID
    let revision: UUID
    let heads: Set<UUID>
    let title: String

    init(_ revision: Revision, session: Session, among versions: [Revision]? = nil) {
        self.session = session
        item = revision.item
        self.revision = revision.id
        heads = Set((versions ?? [revision]).map(\.id))
        title = revision.value?.title ?? ""
    }
}

struct VersionHistoryTarget: Identifiable {
    let id = UUID()
    let session: Session
    let item: UUID
}

struct VersionChoice {
    let revision: RevisionSummary
    let heads: Set<UUID>
    let currentRestrictions: [EnvironmentRestrictions]

    init(_ revision: RevisionSummary, in rows: [RevisionSummary]) {
        self.revision = revision
        let current = rows.filter(\.isHead)
        heads = Set(current.map(\.id))
        currentRestrictions = current.compactMap(\.environmentRestrictions)
    }
}

extension UTType {
    static let vaultBackup = UTType(exportedAs: "local.zerovault.backup", conformingTo: .data)
}

struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.vaultBackup] }
    let id = UUID()
    let data: Data
    let filename: String?
    init(_ export: (data: Data, filename: String)) { data = export.data; filename = export.filename }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw VaultError.io }
        self.data = data
        filename = configuration.file.preferredFilename
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}

// One worker coordinates and reads. Cancellation may arrive on any thread.
final class CoordinatedFileRead: @unchecked Sendable {
    private let coordinator: NSFileCoordinator
    private let cancellation = Progress(parent: nil)

    init(coordinator: NSFileCoordinator = NSFileCoordinator()) {
        self.coordinator = coordinator
    }

    enum Purpose: Sendable {
        case backup, ssh

        var limit: Int { self == .backup ? VaultStore.archiveLimit : 256 * 1024 }
        var sizeError: Error { self == .backup ? VaultError.backupSizeLimit : AssetError.key }
        var invalidError: Error { self == .backup ? VaultError.invalid : AssetError.key }
    }

    func read(at url: URL, as purpose: Purpose) async throws -> Data {
        try await withTaskCancellationHandler {
            try await Task.detached(priority: .userInitiated) { try self.readCoordinated(at: url, purpose: purpose) }.value
        } onCancel: {
            self.cancellation.cancel()
            DispatchQueue.global(qos: .userInitiated).async { self.coordinator.cancel() }
        }
    }

    private func readCoordinated(at url: URL, purpose: Purpose) throws -> Data {
        guard !cancellation.isCancelled else { throw CancellationError() }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var result: Result<Data, Error>?
        coordinator.coordinate(readingItemAt: url, options: .withoutChanges, error: &coordinationError) { fileURL in
            result = Result {
                guard !cancellation.isCancelled else { throw CancellationError() }
                let values = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values.isRegularFile == true else { throw purpose.invalidError }
                if let size = values.fileSize, size > purpose.limit { throw purpose.sizeError }
                let file = try FileHandle(forReadingFrom: fileURL)
                defer { try? file.close() }
                var bytes = Data()
                while true {
                    guard !cancellation.isCancelled else { throw CancellationError() }
                    let limit = min(256 * 1024, purpose.limit + 1 - bytes.count)
                    guard let chunk = try file.read(upToCount: limit), !chunk.isEmpty else { break }
                    guard bytes.count + chunk.count <= purpose.limit else { throw purpose.sizeError }
                    bytes.append(chunk)
                }
                guard !bytes.isEmpty else { throw purpose.invalidError }
                return bytes
            }
        }
        guard !cancellation.isCancelled else { throw CancellationError() }
        if let coordinationError { throw coordinationError }
        guard let result else { throw VaultError.io }
        return try result.get()
    }
}

extension SyncBackendKind {
    var displayName: String { self == .googleDrive ? "Google Drive" : "iCloud" }
    var pickerTitle: String { self == .googleDrive ? displayName : L("iCloud（默认推荐）") }
    var symbol: String { self == .googleDrive ? "externaldrive.badge.icloud" : "icloud" }
}

struct GoogleDriveBuildConfiguration {
    static func diagnostic(info: [String: Any]) -> String {
        let bundle = info["CFBundleIdentifier"] as? String ?? "—"
        guard let client = info["ZeroVaultGoogleDriveClientID"] as? String,
              GoogleDriveVaultSync.defaultRedirectURI(for: client) != nil else {
            return L("请为开发版 %@ 配置 Google OAuth 客户端 ID。", bundle)
        }
        return L("请检查 %@ 的 Google OAuth 回调是否与客户端 ID 匹配。", bundle)
    }

    let clientID: String
    let redirectURI: String

    init?(info: [String: Any]) {
        guard let clientID = info["ZeroVaultGoogleDriveClientID"] as? String,
              let redirectURI = GoogleDriveVaultSync.defaultRedirectURI(for: clientID),
              let scheme = URL(string: redirectURI)?.scheme,
              let types = info["CFBundleURLTypes"] as? [[String: Any]],
              types.contains(where: { ($0["CFBundleURLSchemes"] as? [String])?.contains(scheme) == true }) else { return nil }
        self.clientID = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        self.redirectURI = redirectURI
    }
}

private struct ActiveSyncBackendKey: EnvironmentKey {
    static let defaultValue: SyncBackendKind = .cloudKit
}

extension EnvironmentValues {
    var activeSyncBackend: SyncBackendKind {
        get { self[ActiveSyncBackendKey.self] }
        set { self[ActiveSyncBackendKey.self] = newValue }
    }
}

/// Persistent, backend-agnostic sync state. Never auto-dismisses.
enum VaultSyncState: Equatable {
    case idle
    case syncing(vaultName: String)
    case synced(vaultName: String)
    case paused
    case passwordConflict(SyncPasswordConflict)
    case remoteMissing
    case unsupportedFormat(SyncFormatIssue)
    case error(message: String, kind: SyncErrorKind = .permanent)

    var allowsAutomaticSync: Bool {
        switch self {
        case .idle, .syncing, .synced: true
        case .error(_, let kind): kind == .retryable || kind == .offline
        case .paused, .passwordConflict, .remoteMissing, .unsupportedFormat: false
        }
    }

    var passwordReview: SyncPasswordConflict? {
        if case .passwordConflict(let conflict) = self { return conflict }
        return nil
    }

    var isRetrying: Bool {
        if case .error(_, let kind) = self, kind == .retryable || kind == .offline { return true }
        return false
    }

    var requiresCloudAccount: Bool {
        if case .error(_, .auth) = self { return true }
        return false
    }

    var formatIssue: SyncFormatIssue? {
        if case .unsupportedFormat(let issue) = self { return issue }
        return nil
    }

    static func failure(_ error: Error) -> Self {
        switch error {
        case let issue as SyncFormatIssue: .unsupportedFormat(issue)
        case VaultSyncError.passwords(let conflict): .passwordConflict(conflict)
        case VaultSyncError.remoteDataLost: .remoteMissing
        default: .error(message: L(error), kind: SyncErrorKind(error: error))
        }
    }

    /// States that need user attention and may surface in the floating bar.
    var needsAttention: Bool {
        switch self {
        case .passwordConflict, .remoteMissing, .unsupportedFormat: true
        case .error(_, let kind): kind != .retryable && kind != .offline
        default: false
        }
    }

    var isOffline: Bool {
        if case .error(_, .offline) = self { return true }
        return false
    }
}

/// Transient operation feedback.
struct WorkspaceToast: Identifiable, Equatable {
    enum Severity { case info, success, warning, error }
    let id: UUID
    let severity: Severity
    let text: String
    let autoDismissAfter: Duration?

    init(severity: Severity = .info, text: String, autoDismissAfter: Duration? = nil) {
        id = UUID()
        self.severity = severity
        self.text = text
        self.autoDismissAfter = autoDismissAfter
    }
}

/// A draft tracks only its successful write, never a second copy of the secret.
@MainActor struct DraftClipboard {
    private var change: Int?
    private(set) var feedbackID = UUID()

    func remaining(in model: VaultWorkspace) -> Int {
        guard let change, change == model.clipboardChange else { return 0 }
        return model.clipboardSeconds
    }

    mutating func copy(_ value: String, in model: VaultWorkspace, session: Session?) -> Bool {
        guard model.copySecret(value, session: session) else { return false }
        change = model.clipboardChange
        return true
    }

    mutating func replace(_ current: inout String, with next: String, in model: VaultWorkspace) {
        // Swift String equality treats canonically equivalent passwords as identical.
        if !current.utf8.elementsEqual(next.utf8) { invalidate(in: model) }
        current = next
    }

    mutating func invalidate(in model: VaultWorkspace) {
        guard let change else { return }
        self.change = nil
        feedbackID = UUID()
        if change == model.clipboardChange { model.clearClipboard() }
    }
}

enum ICloudServiceState: Equatable {
    case unavailable, checking, connected(String), signedOut, offline, needsAttention(String)

    var title: String {
        switch self {
        case .unavailable: L("不可用")
        case .checking: L("正在检查")
        case .connected: L("已连接")
        case .signedOut: L("未登录")
        case .offline: L("离线")
        case .needsAttention: L("需确认账号")
        }
    }
}

@MainActor final class VaultWorkspace: ObservableObject {
    @Published var boxes: [Box] = [] {
        didSet {
            #if os(macOS)
            for box in oldValue where !boxes.contains(box) { forgetSSH(box) }
            disabledSSH = Set(boxes.compactMap { sshPreferences.bool(forKey: "DisableOrdinarySSH." + $0.id.uuidString) ? $0.id : nil })
            #endif
        }
    }
    @Published private(set) var unreadableVaultFiles: [String] = []
    @Published private(set) var directoryError: String?
    var directoryNeedsAttention: Bool { directoryError != nil || !unreadableVaultFiles.isEmpty }
    @Published private(set) var unreadableRevisions = 0
    @Published private(set) var unavailableRevisions = 0
    @Published private(set) var unverifiedInventory = false
    @Published var credentialRefresh: VaultContents.CredentialRefresh = .current
    private var suggestionUpdate = UUID()
    @Published private(set) var suggestionsFailed = false
    var autoFillIssue: String? {
        switch credentialRefresh {
        case .current:
            if hasDamagedRevisions { return L("本机历史不完整") }
            return suggestionsFailed ? L("系统未能更新自动填充建议。请在“系统支持情况”中选择“重新检测”以重试。") : nil
        case .suspended: return L("本箱已暂停自动填充。修复本机历史并重新读取后再试。")
        case .failed: return L("自动填充索引未能更新。系统可能仍提供旧凭据，请核对后再使用。")
        }
    }
    var hasDamagedRevisions: Bool { unreadableRevisions > unavailableRevisions }
    var entryRecoveryNotice: String {
        if unverifiedInventory {
            return L("无法验证本机条目清单。此保险箱已设为只读，无法新增或删除条目。可从加密备份恢复到独立副本，或新建保险箱。原文件会保留。")
        }
        return hasDamagedRevisions ? L("无法验证条目历史，原箱已保留。若刚升级 Alpha 版本，请用原版本导出加密备份。") : Self.unavailableNotice
    }
    var canModifyEntries: Bool { session != nil && !busy && !hasDamagedRevisions }
    static var unavailableNotice: String { L("部分条目的格式暂不支持，已隐藏。同步和加密备份会保留这些条目的原始数据。") }
    @Published var selected: Box?
    #if os(macOS)
    let sharedVaults = SharedVaultWorkspace()
    var sharedCloud: (any SharedCloudAccess)?
    @Published var showingSharedVaults = false {
        didSet {
            if oldValue && !showingSharedVaults {
                sharedVaults.close()
                if let deferred = deferredRename {
                    deferredRename = nil
                    Task { [weak self] in
                        guard let self, self.session == deferred, !self.cloudBusy else { return }
                        _ = await self.applyPendingNameIfSafe(deferred)
                    }
                }
            }
        }
    }
    #endif
    // A detail can be closed and reopened before SwiftUI processes a change.
    // Invalidate old actions synchronously, without retaining a copy of the entry.
    private(set) var detailID = UUID()
    @Published var session: Session? {
        didSet {
            guard session != oldValue else { return }
            if session != nil { lastActivity = .now }
            detailID = UUID()
            if let presentation, presentation.session != session { panel = nil }
            historyTarget = nil
            if clipboardChange != nil { clearClipboard() }
            #if os(macOS)
            if let session, case .unlock(_, let id) = cliPrompts.first(where: { $0.targetBox == session.box }), id != cliUnlockID {
                finishCLI(id, result: .failure(CancellationError()))
            }
            if oldValue != nil {
                sharedVaults.close()
                showingSharedVaults = false
                CloudKitSharingPanel.shared.endSession()
            }
            #endif
            walletIndexTask?.cancel()
            verifiedWalletAddresses = [:]
            invalidWalletRevisionIDs = []
            walletIndexFailed = false
            cancelSyncSetup()
            if let oldValue { cancelQueuedSync(for: oldValue, foregroundOnly: true) }
            localSyncPending = nil
            backgroundSyncStates = backgroundSyncStates.filter { !$0.key.isExpired }
            cloudSyncEnabled = nil
            vaultSyncBackend = nil
            vaultSyncSummary = nil
            vaultSyncSettingsError = nil
            cloudCopyRecovery = nil
            syncState = session.flatMap { backgroundSyncStates.removeValue(forKey: $0)?.status } ?? .idle
            dismissedSyncAlert = nil
        }
    }
    @Published var heads: [Revision] = [] {
        didSet {
            let previous = itemID.flatMap { id in allGroups.first { $0.item == id }?.versions }
            allGroups = Self.grouped(heads)
            if let itemID, previous != allGroups.first(where: { $0.item == itemID })?.versions {
                detailID = UUID()
            }
            groups = allGroups.filter { !$0.versions.isDeletedItem }
            validateClipboard(previous: oldValue)
            availableTags = Entry.uniqueTags(heads.flatMap { $0.value?.tags ?? [] })
                .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            updateWalletAddressIndex(previous: oldValue)
            cachedReview = nil
            orderedPasswordFindings = PasswordAudit.findings(heads)
            passwordFindings = Dictionary(uniqueKeysWithValues: orderedPasswordFindings.map { ($0.id, $0) })
        }
    }
    @Published private(set) var verifiedWalletAddresses: [UUID: WalletAddresses] = [:]
    @Published private(set) var invalidWalletRevisionIDs: Set<UUID> = []
    @Published private(set) var walletIndexFailed = false
    private var walletIndexTask: Task<Void, Never>?

    private func updateWalletAddressIndex(previous: [Revision]) {
        walletIndexTask?.cancel()
        walletIndexTask = nil
        guard let session, let store else { return }
        let wallets = allGroups.compactMap { group -> Revision? in
            guard group.versions.count == 1, let revision = group.versions.first,
                  revision.value?.kind == .seed, revision.value?.hasWalletRecoveryVerification == true else { return nil }
            return revision
        }
        let oldWallets = Dictionary(previous.filter { $0.value?.kind == .seed }.map { ($0.id, $0) },
                                    uniquingKeysWith: { first, _ in first })
        let unchanged = Set(wallets.filter { oldWallets[$0.id] == $0 }.map(\.id))
        verifiedWalletAddresses = verifiedWalletAddresses.filter { unchanged.contains($0.key) }
        invalidWalletRevisionIDs = []
        walletIndexFailed = false
        let pending = wallets.filter { verifiedWalletAddresses[$0.id] == nil }
        guard !pending.isEmpty else { return }
        walletIndexTask = Task {
            do {
                let checked = try await store.receiveAddresses(for: pending, session: session)
                guard !Task.isCancelled, self.session == session else { return }
                verifiedWalletAddresses.merge(checked) { _, new in new }
                invalidWalletRevisionIDs = Set(pending.map(\.id)).subtracting(checked.keys)
            } catch {
                guard !Task.isCancelled, self.session == session else { return }
                walletIndexFailed = true
            }
        }
    }

    private var cachedReview: PasswordReviewIndex?
    var passwordReview: PasswordReviewIndex {
        if let cachedReview { return cachedReview }
        let review = PasswordReviewIndex(model: self)
        cachedReview = review
        return review
    }

    private(set) var orderedPasswordFindings: [PasswordFinding] = []
    private(set) var passwordFindings: [UUID: PasswordFinding] = [:]
    @Published var deletedTitles: [UUID:String] = [:]
    @Published var historyTarget: VersionHistoryTarget? {
        didSet { if oldValue?.id != historyTarget?.id { detailID = UUID() } }
    }
    @Published var itemID: UUID? {
        didSet {
            guard oldValue != itemID else { return }
            detailID = UUID()
            historyTarget = nil
            #if os(macOS)
            // A context-menu copy may belong to a different row.
            if let oldValue, clipboardSource?.item == oldValue { clearClipboard() }
            #endif
        }
    }
    @Published var restorePreview: RestorePreview?
    var panel: VaultPanel? {
        get { presentation?.panel }
        set { presentation = newValue.map { VaultPresentation(panel: $0, session: session) } }
    }

    // Both the lock screen and modal forms own pending authentication work.
    private var presentationTask: Task<Void, Never>?
    private func cancelPresentationTask() {
        presentationTask?.cancel()
        presentationTask = nil
    }

    @Published var presentation: VaultPresentation? {
        didSet {
            if oldValue?.id != presentation?.id {
                detailID = UUID()
                cancelPresentationTask()
            }
            if panel != nil, readingBackup { cancelBackupImport() }
            guard case .restore = oldValue?.panel, let preview = restorePreview else { return }
            restorePreview = nil
            Task { [store] in await store?.cancelRestore(preview) }
        }
    }
    @Published var error: String?
    enum Activity { case working, unlocking, readingDirectory }
    @Published var activity: Activity?
    var busy: Bool {
        #if os(macOS)
        if approvingSSH || cliBusy { return true }
        #endif
        return activity != nil || readingBackup
    }
    @Published private var removingCopy: CloudCopyTarget?
    @Published private(set) var settingUpSync = false
    private var syncSetupTask: Task<Void, Never>?
    private var syncSetupID: UUID?
    private var suppressDriveAccountSync = false
    private var syncPauseEpochs: [UUID: UUID] = [:]
    @Published private(set) var cloudCopyRecovery: CloudCopyRecovery?
    private var drainingSync: [UUID: CheckedContinuation<Void, Never>] = [:]
    @Published private var syncWriters: [UUID: Set<SyncBackendKind>] = [:]
    private func hasSyncWriter(_ backend: SyncBackendKind) -> Bool { syncWriters.values.contains { $0.contains(backend) } }
    var syncingBoxIDs: Set<UUID> { Set(syncWriters.keys) }
    private var syncQueue: [(session: Session, backend: SyncBackendKind, foregroundOnly: Bool,
                             resume: CheckedContinuation<Bool, Never>)] = []
    private var retryAfter: [SyncBackendKind: ContinuousClock.Instant] = [:]
    private var retryDelay: [SyncBackendKind: Int] = [:]
    private var scheduledSync: [UUID: Task<Void, Never>] = [:]
    private var nextPoll: [Session: ContinuousClock.Instant] = [:]
    private var networkMonitor: NWPathMonitor?
    @Published private var networkAvailable: Bool?
    private var backgroundSyncStates: [Session: (backend: SyncBackendKind, status: VaultSyncState)] = [:]
    var cloudBusy: Bool {
        guard let session else { return false }
        return settingUpSync || removingCopy?.session.box.id == session.box.id || syncWriters[session.box.id] != nil ||
            syncQueue.contains { $0.session == session }
    }
    @Published var syncState: VaultSyncState = .idle {
        didSet {
            guard syncState != oldValue, syncState.needsAttention, let text = syncStatusText else { return }
            AccessibilityNotification.Announcement(text).post()
        }
    }
    @Published var dismissedSyncAlert: VaultSyncState?
    @Published private(set) var cloudSyncEnabled: Bool?
    @Published private(set) var vaultSyncBackend: SyncBackendKind?
    @Published private(set) var vaultSyncSummary: VaultSyncSummary?
    @Published private(set) var vaultSyncSettingsError: String?
    @Published var selectedSyncBackend: SyncBackendKind = {
        let raw = UserDefaults.standard.string(forKey: "SyncBackendPreference") ?? ""
        return SyncBackendKind(rawValue: raw) ?? .cloudKit
    }() {
        didSet { UserDefaults.standard.set(selectedSyncBackend.rawValue, forKey: "SyncBackendPreference") }
    }
    @Published private(set) var googleDriveSignedIn = false
    @Published private(set) var googleDriveAccountSummary: String?
    @Published private(set) var googleDriveAccountBusy = false
    @Published private(set) var iCloudServiceState = ICloudServiceState.unavailable
    @Published private(set) var pendingICloudUpdates = Set<UUID>()
    var iCloudServiceStatus: String { iCloudServiceState.title }
    var cloudServiceStatus: String {
        if googleDriveSignedIn {
            if case .connected = iCloudServiceState { return L("已连接 2 个服务") }
            return "Google Drive"
        }
        if case .connected = iCloudServiceState { return "iCloud" }
        if case .unavailable = iCloudServiceState, googleDrive != nil { return L("未登录") }
        return iCloudServiceStatus
    }
    private var iCloudCheckID: UUID?
    @Published private(set) var iCloudAccountGeneration = CloudVaultSync.accountGeneration()
    @Published private(set) var googleDriveAccountGeneration = UUID()
    private var iCloudAccountObserver: AnyCancellable?
    private var googleDriveAccountObserver: AnyCancellable?
    var cloudDomainEnabled: Bool { cloudSyncEnabled == true }
    var activeSyncBackend: SyncBackendKind { vaultSyncBackend ?? selectedSyncBackend }
    var syncDisplayName: String { activeSyncBackend.displayName }
    var activeSyncServiceReady: Bool { syncAvailabilityIssue(for: activeSyncBackend) == nil }

    func syncAvailabilityIssue(for backend: SyncBackendKind) -> String? {
        switch backend {
        case .cloudKit:
            return cloud == nil ? L("此构建无法使用 iCloud。") : nil
        case .googleDrive:
            guard googleDrive != nil else { return L("此构建无法使用 Google Drive。") }
            return googleDriveSignedIn ? nil : L("在「云账号」中登录 Google 账号。")
        }
    }

    func syncPresentation(for box: Box, summary: VaultSyncSummary?, unreadable: Bool = false) -> VaultSyncPresentation {
        let current = session?.box.id == box.id
        let active = unlockedSessions[box.id]
        let state = current ? syncState : active.flatMap { backgroundSyncStates[$0]?.status } ?? .idle
        let offline = isOffline(summary)
        return .resolve(summary: summary, state: state,
                        busy: syncingBoxIDs.contains(box.id) || (current && cloudBusy),
                        pending: offline || pendingICloudUpdates.contains(box.id) ||
                            (current && localSyncPending == session),
                        attention: unreadable || (current && (hasDamagedRevisions || vaultSyncSettingsError != nil)) ||
                            (summary?.enabled == true && !offline &&
                             (summary?.backend == .googleDrive ? !googleDriveSignedIn : iCloudServiceState == .signedOut)))
    }

    private var localSyncPending: Session?
    var vaultSyncPresentation: VaultSyncPresentation {
        guard let box = session?.box ?? selected else { return .off }
        return syncPresentation(for: box, summary: vaultSyncSummary)
    }

    private func isOffline(_ summary: VaultSyncSummary?) -> Bool {
        (summary?.backend == .cloudKit && iCloudServiceState == .offline) ||
            (summary?.backend == .googleDrive && networkAvailable == false)
    }

    func syncReason(for box: Box, summary: VaultSyncSummary?) -> String? {
        let state = session?.box.id == box.id ? syncState : unlockedSessions[box.id].flatMap { backgroundSyncStates[$0]?.status } ?? .idle
        var reasons: [String] = []
        if summary?.enabled == true && unlockedSessions[box.id] == nil { reasons.append(L("保险箱已锁定")) }
        if state.isOffline || isOffline(summary) { reasons.append(L("离线")) }
        return reasons.isEmpty ? nil : reasons.joined(separator: " · ")
    }
    var syncStatusText: String? {
        switch syncState {
        case .idle: nil
        case .syncing(let name): L("正在同步「%@」", name)
        case .synced(let name): L("已同步「%@」", name)
        case .paused: L("本箱已暂停同步")
        case .passwordConflict(let conflict): L(VaultSyncError.passwords(conflict))
        case .remoteMissing: L("云端副本已丢失，本箱同步已暂停。")
        case .unsupportedFormat(let issue): L(issue)
        case .error(_, .retryable), .error(_, .offline): L("连接恢复后自动重试")
        case .error(let message, _): message
        }
    }

    private(set) var usesSampleStore = false
    var cloud: CloudVaultSync?
    var googleDrive: GoogleDriveVaultSync?
    private(set) var cloudConfigurationInvalid = false
    #if os(macOS)
    @Published private(set) var sockets: DeveloperSockets?
    @Published private(set) var sshRequests: [SSHAgentRequest] = []
    @Published private(set) var approvingSSH = false
    @Published private(set) var sshApprovalError: String?
    var approvalLocalAuthAvailable: () -> Bool = { VaultStore.localAuthenticationAvailable }
    var approvalBiometricStatus: () -> DeviceBiometricsStatus = { VaultStore.biometricStatus }
    @Published var sshBiometricProblem: String?

    func checkSSHBiometrics(_ request: SSHAgentRequest) {
        guard sshPresentedID == request.id, !approvingSSH else { return }
        let problem = request.requiresBiometrics ? approvalBiometricStatus().approvalProblem : nil
        if problem != sshBiometricProblem { sshBiometricProblem = problem }
    }

    private var sshSocketID: UUID?
    private var sshIdentities: [SSHAgentIdentity] = []
    private var knownSSH: [Box: [SSHAgentIdentity]] = [:]
    private var sshGeneration = UUID()
    private var sshBoxGenerations = [UUID: UUID]()
    private var sshPreferences: UserDefaults { multiVaultDefaults ?? .standard }
    @Published private var disabledSSH = Set<UUID>()
    var allowsOrdinarySSH: Bool { session.map { !disabledSSH.contains($0.box.id) } ?? false }

    func setOrdinarySSH(_ enabled: Bool, for target: Session) {
        guard session == target, !target.isExpired else { return }
        let box = target.box
        let key = "DisableOrdinarySSH." + box.id.uuidString
        if enabled {
            sshBoxGenerations[box.id] = UUID()
            sshPreferences.removeObject(forKey: key)
            disabledSSH.remove(box.id)
            knownSSH[box] = VaultStore.sshCandidates(heads).map(\.publicOnly)
        } else {
            sshPreferences.set(true, forKey: key)
            disabledSSH.insert(box.id)
            forgetSSH(box)
        }
    }

    private func cancelSSH(for box: Box) {
        sshBoxGenerations[box.id] = UUID()
        cancelParallelSSH(for: box)
        for request in sshRequests where request.box == box {
            finishSSHRequest(request.id, result: .failure(CancellationError()), cancelling: true)
        }
    }

    private func forgetSSH(_ box: Box) {
        cancelSSH(for: box)
        knownSSH[box] = nil
        filesByBox[box.id] = nil
        try? sockets?.clearSSHIdentityFiles(for: box)
    }
    var hasSkippedSSHKeys: Bool {
        guard sockets != nil, session != nil else { return false }
        let listed = Set(sshIdentities.map(\.item))
        return heads.contains { $0.value?.kind == .ssh && !listed.contains($0.item) }
    }

    @Published private var filesByBox: [UUID: [UUID: SSHIdentityFilePaths]] = [:]
    var sshIdentityFiles: [UUID: SSHIdentityFilePaths]? { selected.flatMap { filesByBox[$0.id] } }
    @Published private(set) var sshIdentityFilesError: String?
    @Published private var sshKnownHosts: String?
    var hasSSHKnownHosts: Bool { sshKnownHosts != nil }
    private struct SSHWaiter {
        let continuation: CheckedContinuation<SSHApprovalAuthorization, Error>
        let initiallyUnlocked: Bool
        let initiatedByVault: Bool
        let foreground: Bool
    }
    private var sshWaiters: [UUID: SSHWaiter] = [:]

    final class ParallelEnd: @unchecked Sendable {
        private let lock = NSLock()
        private var error: Error?
        var reason: Error? { lock.withLock { error } }
        func finish(_ reason: SSHAgentRequest.End?) {
            lock.withLock {
                if error == nil { error = reason ?? CancellationError() }
            }
        }
    }
    private struct ParallelSSH {
        let request: SSHAgentRequest
        let end: ParallelEnd
    }
    private var sshParallel: [UUID: ParallelSSH] = [:]
    @Published private(set) var sshParallelID: UUID?
    static let parallelAutoAuthKey = "SSHParallelAutoAuth"
    var sshParallelAutoAuth: Bool {
        get { sshPreferences.object(forKey: Self.parallelAutoAuthKey) as? Bool ?? true }
        set { objectWillChange.send(); sshPreferences.set(newValue, forKey: Self.parallelAutoAuthKey) }
    }

    struct ParallelSSHGates {
        var unlocked, foreground, idle, noCompetition, knownPurpose, lowRisk, biometricReady, enabled, initiatedByVault: Bool
    }
    /// All gates must pass (and vault-initiated self-tests stay on their own path).
    /// Otherwise the card falls back to the manual "Allow once" flow.
    nonisolated static func allowsParallelSSHAuth(_ g: ParallelSSHGates) -> Bool {
        g.unlocked && g.foreground && g.idle && g.noCompetition && g.knownPurpose && g.lowRisk
            && g.biometricReady && g.enabled && !g.initiatedByVault
    }

    private func beginParallelSSH(_ request: SSHAgentRequest, userOpened: Bool) -> Bool {
        guard let waiter = sshWaiters[request.id], waiter.initiallyUnlocked,
              let deadline = approvalDeadlines[request.id], deadline > .now,
              let session = unlockedSessions[request.box.id], session.box == request.box else { return false }
        let gates = ParallelSSHGates(
            unlocked: !session.isExpired,
            foreground: waiter.foreground || userOpened || request.selection?.pairingApproved == true,
            idle: sshPresentedID == nil && sshSigningID == nil && cliPrompt == nil && !busy && panel == nil
                && (userOpened || sshRequests.count == 1) && sshParallel.isEmpty && cliPresentedID == nil,
            noCompetition: !request.hasCompetingAuthentication,
            knownPurpose: request.purpose != nil,
            lowRisk: !request.highRisk && !request.requiresBiometricSetup,
            biometricReady: request.requiresBiometrics ? approvalBiometricStatus().approvalProblem == nil
                : approvalLocalAuthAvailable(),
            enabled: sshParallelAutoAuth,
            initiatedByVault: waiter.initiatedByVault)
        guard Self.allowsParallelSSHAuth(gates), let screen = NSScreen.main ?? NSScreen.screens.first,
              let window = ApprovalPanel.signingPanel(model: self, request: request, screen: screen.frame,
                                                       visible: screen.visibleFrame) else { return false }
        // Keep the original timer and queue slot. Automatic presentation is not user activity.
        let end = ParallelEnd()
        sshWaiters[request.id] = nil
        sshParallel[request.id] = ParallelSSH(request: request, end: end)
        sshParallelID = request.id
        sshPresentedID = request.id
        sshSigningID = request.id
        sshApprovalError = nil
        closeSSHPanelWindowOnly()
        sshPanel = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        waiter.continuation.resume(returning: SSHApprovalAuthorization(
            session: session, parallel: true, deadline: deadline, endReason: { end.reason }))
        return true
    }

    /// Ends one in-flight one-step request and dismisses its system prompt. `reason == nil` means cancelled.
    private func endParallelSSH(_ id: UUID, reason: SSHAgentRequest.End?) {
        guard let entry = sshParallel[id] else { return }
        entry.end.finish(reason)
        let box = entry.request.box
        Task { [weak self] in await self?.store?.invalidateSSHContext(id: id, for: box) }
    }

    private func cancelParallelSSH(for box: Box? = nil) {
        for (id, entry) in sshParallel where box == nil || entry.request.box == box { endParallelSSH(id, reason: nil) }
    }

    func settleParallelSSH(_ id: UUID, error: Error?) {
        guard let entry = sshParallel.removeValue(forKey: id) else { return }
        sshTimeouts.removeValue(forKey: id)?.cancel()
        sshRequests.removeAll { $0.id == id }
        if pendingApprovalCount == 0 { inbox.hide() }
        approvalDeadlines[id] = nil
        if sshParallelID == id { sshParallelID = nil }
        if sshPresentedID == id { sshPresentedID = nil }
        var closes = error == nil || entry.end.reason != nil || error is SSHAgentRequest.End || error is CancellationError
        if case VaultError.locked? = error { closes = true }
        if closes { closeSSHPanel() }
        if desktopCanPromptSSH, pendingApprovalCount > 0, sshPresentedID == nil, cliPresentedID == nil {
            inbox.show(model: self, expanded: false)
        }
    }

    private func closeSSHPanelWindowOnly() {
        sshPanel?.orderOut(nil)
        sshPanel = nil
    }
    private var sshTimeouts: [UUID: Task<Void, Never>] = [:]
    @Published private(set) var sshPresentedID: UUID?
    private let inbox = ApprovalInboxPresenter()
    private(set) var approvalDeadlines: [UUID: ContinuousClock.Instant] = [:]
    var pendingApprovalCount: Int { sshRequests.count + cliPrompts.count }

    var approvalIDs: Set<UUID> { Set(sshRequests.map(\.id) + cliPrompts.map(\.id)) }

    func showApprovalInbox() { showApprovalInbox(matching: approvalIDs) }

    func showApprovalInbox(matching snapshot: Set<UUID>) {
        // A menu item rendered for a previous queue must never open a replacement request.
        guard snapshot == approvalIDs else { return }
        guard desktopCanPromptSSH, pendingApprovalCount > 0 else { return }
        if pendingApprovalCount == 1 {
            if let prompt = cliPrompt { focusCLI(prompt); return }
            if let request = sshRequests.first, sshSigningID == nil || sshParallelID == request.id {
                presentSSHRequest(request)
                return
            }
        }
        inbox.show(model: self, expanded: true)
    }

    func hideApprovalInbox() { inbox.hide() }

    private func currentCLI(_ prompt: CLIPrompt, at now: ContinuousClock.Instant = .now) -> CLIPrompt? {
        guard let current = cliPrompts.first(where: { $0.id == prompt.id }) else { return nil }
        guard isPending(current.id, at: now) else {
            finishCLI(current.id, result: .failure(CLIError.timedOut))
            return nil
        }
        return current
    }

    func focusCLI(_ prompt: CLIPrompt, at now: ContinuousClock.Instant = .now) {
        guard desktopCanPromptSSH, let current = currentCLI(prompt, at: now),
              cliPresentedID == nil || cliPresentedID == current.id else { return }
        cliPresentedID = current.id
        inbox.hide()
        cliPresenter.show(model: self, prompt: current)
    }

    private func isPending(_ id: UUID, at now: ContinuousClock.Instant = .now) -> Bool {
        guard let deadline = approvalDeadlines[id] else { return false }
        return now < deadline
    }

    private func startApprovalTimer(_ id: UUID, until limit: ContinuousClock.Instant? = nil, expire: @escaping @MainActor (VaultWorkspace) -> Void) -> Task<Void, Never> {
        let deadline = limit ?? ContinuousClock.now.advanced(by: .seconds(45))
        approvalDeadlines[id] = deadline
        return Task { [weak self] in
            do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
            if let self { expire(self) }
        }
    }

    @Published private(set) var sshSigningID: UUID?
    private var sshApprovalTask: Task<Void, Never>?
    private var sshPanel: ApprovalPanel?
    @Published var sshSetupSession: Session?
    var openSSHSetupWindow: (() -> Void)?
    @Published private(set) var cliPrompts: [CLIPrompt] = []
    var cliPrompt: CLIPrompt? { cliPrompts.first }
    @Published private(set) var cliPresentedID: UUID?
    @Published private(set) var cliPromptError: String?
    @Published private(set) var cliUnlockID: UUID?
    var cliBusy: Bool { cliUnlockID != nil }
    private var cliContinuations: [UUID: CheckedContinuation<CLIPrompt.Answer, Error>] = [:]
    private var cliTimeouts: [UUID: Task<Void, Never>] = [:]
    private var cliUnlockTask: Task<Void, Never>?
    private let cliPresenter: CLIApprovalPresenter
    enum ServicePage: String, Identifiable {
        case settings, agent, cloud, support
        var id: String { rawValue }
    }
    var activityTrip: ActivityTrip?
    @Published var servicePage: ServicePage?
    var canOpenServices: Bool {
        ready && desktopCanPromptSSH && !busy && panel == nil && !exporting && historyTarget == nil
            && !showingSharedVaults && switchConfirmation == nil
    }
    var canLockAll: Bool {
        !unlockedSessions.isEmpty || activity == .unlocking || pendingApprovalCount > 0 || cliBusy || approvingSSH
    }

    func acceptsVaultAction(_ origin: UnlockSelection) -> Bool {
        guard let token = origin.session, token.box == selected, !token.isExpired else { return false }
        return origin == unlockSelection && canOpenServices && servicePage == nil
    }

    var visibleApprovalCount: Int { desktopCanPromptSSH ? pendingApprovalCount : 0 }

    func openService(_ page: ServicePage, bringForward: () -> Void = {}) {
        guard canOpenServices else { return }
        servicePage = page
        bringForward()
    }

    func mainWindowClosed() {
        servicePage = nil
        lock()
    }

    @Published private var screenLocked = false
    @Published private var sleeping = false
    @Published private var desktopSessionActive = true
    var desktopCanPromptSSH: Bool { !screenLocked && !sleeping && desktopSessionActive }
    private var desktopNotifications: [AnyCancellable] = []
    private var autoLockTimer: AnyCancellable?

    nonisolated static let agentStartupKey = "StartLocalAgentOnLaunch"
    nonisolated static let agentDirectory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("zv")
    @Published private(set) var agentStartupError: String?
    var agentStatusLabel: String {
        if agentStartupError != nil { return L("启动失败") }
        return sockets == nil ? L("未启动") : L("运行中")
    }
    private var agentShutdown: Task<Void, Never>?

    func startConfiguredAgent(defaults: UserDefaults = .standard, directory: URL = VaultWorkspace.agentDirectory) {
        if defaults.bool(forKey: Self.agentStartupKey) { startSockets(directory: directory) }
    }

    func startSockets(directory: URL = VaultWorkspace.agentDirectory) {
        guard sockets == nil, let store else { return }
        agentStartupError = nil
        do {
            let id = UUID()
            sockets = try DeveloperSockets(directory: directory, trustedCLIHashes: BundledCLIIdentity.cdHashes,
                                           store: store, sshReply: { [weak self] packet, peer in
                guard let self else { throw VaultError.locked }
                return try await self.sshReply(packet, peer: peer, socketID: id)
            }, cli: cliHost(socketID: id))
            sshSocketID = id
            sshIdentities = session.map { VaultStore.sshAgentIdentities(heads, boxName: $0.box.name) } ?? []
            if let session, allowsOrdinarySSH { knownSSH[session.box] = VaultStore.sshCandidates(heads).map(\.publicOnly) }
        } catch {
            let message = L(error)
            agentStartupError = message
            notify(message, severity: .error, autoDismissAfter: .seconds(6))
        }
    }

    func stopSockets() {
        guard let current = sockets else { return }
        sshSocketID = nil
        current.stop()
        sockets = nil
        clearAgentSelection()
        if let store {
            let previous = agentShutdown
            agentShutdown = Task {
                await previous?.value
                await store.stopDeveloperAccess()
            }
        }
    }

    private func clearAgentSelection(disconnect: Bool = true) {
        if disconnect { sockets?.disconnectClients() }
        clearSSHMapping()
        cancelSSHRequests()
    }

    private func clearSSHMapping() {
        try? sockets?.clearSSHIdentityFiles()
        sshIdentities = []
        sshGeneration = UUID()
        sshBoxGenerations.removeAll()
        knownSSH.removeAll()
        filesByBox.removeAll()
        sshIdentityFilesError = nil
        sshKnownHosts = nil
    }

    func clearSSHKnownHosts() { sshKnownHosts = nil }

    func loadSSHKnownHosts(_ url: URL, for session: Session, agent: DeveloperSockets) throws {
        guard self.session == session, sockets === agent else { throw VaultError.locked }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        sshKnownHosts = try SSHRequestPurpose.readKnownHosts(from: url)
    }

    func setSSHIdentityFilesEnabled(_ enabled: Bool) {
        guard let sockets, let session, allowsOrdinarySSH else { return }
        sshIdentityFilesError = nil
        if enabled {
            publishSSHIdentityFiles(for: session.box)
        } else {
            do {
                try sockets.clearSSHIdentityFiles(for: session.box)
                filesByBox[session.box.id] = nil
            } catch { sshIdentityFilesError = L("无法清除 OpenSSH 选钥文件。") }
        }
    }

    private func publishSSHIdentityFiles(for box: Box, identities: [SSHAgentIdentity]? = nil) {
        guard let sockets else { return }
        do {
            filesByBox[box.id] = try sockets.publishSSHIdentityFiles(identities ?? sshIdentities, for: box)
            if selected == box { sshIdentityFilesError = nil }
        } catch {
            try? sockets.clearSSHIdentityFiles(for: box)
            filesByBox[box.id] = nil
            if selected == box { sshIdentityFilesError = L("无法更新 OpenSSH 选钥文件。") }
        }
    }

    private func sshSession(socketID: UUID, box: Box) -> Session? {
        guard sshSocketID == socketID, selected == box, session?.box == box, !lockIfExpired() else { return nil }
        return session
    }

    private func sshReply(_ packet: Data, peer: SSHAgentPeer, socketID: UUID) async throws -> Data {
        guard sshSocketID == socketID, desktopCanPromptSSH, let store else { throw VaultError.locked }
        // A packet observing expiry must not enter the next generation’s queue.
        guard !lockIfExpired() else { throw VaultError.locked }
        let deadline = ContinuousClock.now + .seconds(45)
        let generation = sshGeneration
        let versions = sshBoxGenerations
        let active = unlockedSessions
        let routes = try await store.sshDirectory(active, known: knownSSH, disabled: disabledSSH, selection: peer.selection)
        guard generation == sshGeneration, sshSocketID == socketID, active == unlockedSessions,
              versions == sshBoxGenerations, desktopCanPromptSSH else { throw VaultError.locked }
        if peer.selection == nil {
            knownSSH = routes.entries.mapValues { $0.map(\.publicOnly) }
        }
        if packet == Data([11]) { return routes.enumeration() }
        let (box, identity) = try routes.resolve(packet)
        guard selected == box || keepsVaultsUnlocked else { throw VaultError.locked }
        let id = UUID()
        let started = sshBoxGenerations[box.id] ?? sshGeneration
        let inForeground = peer.isForeground(applicationPID: NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0)
        let applicationName = peer.processAncestry.lazy.compactMap {
            NSRunningApplication(processIdentifier: $0)?.localizedName
        }.first
        do {
            let reply = try await store.agentApprovedReply(packet, box: box, identities: [identity], peer: peer.identifier,
                                              revealComments: active[box.id] != nil, id: id,
                                              applicationName: applicationName, knownHosts: selected == box ? sshKnownHosts : nil,
                                              selection: peer.selection, beforeDelivery: { [weak self] in
                guard let self else { throw VaultError.locked }
                try await self.validateSSHDelivery(packet, box: box, identity: identity, selection: peer.selection,
                                                   socketID: socketID, epoch: started, id: id, deadline: deadline)
            }) { [weak self] request in
                guard let self else { throw VaultError.locked }
                return try await self.waitForSSHApproval(
                    request, socketID: socketID, epoch: started, deadline: deadline,
                    initiatedByVault: peer.initiatedByVault, foreground: inForeground, initiallyUnlocked: active[box.id] != nil)
            }
            try Task.checkCancellation()
            guard started == (sshBoxGenerations[box.id] ?? sshGeneration), sshSocketID == socketID,
                  desktopCanPromptSSH, unlockedSessions[box.id] != nil else { throw VaultError.locked }
            guard deadline > .now else { throw SSHAgentRequest.End.timedOut }
            if sshSigningID == id { closeSSHPanel() }
            return reply
        } catch {
            settleParallelSSH(id, error: error)
            if sshSigningID == id, error is SSHAgentRequest.End { closeSSHPanel() }
            if sshSigningID == id {
                sshSigningID = nil
                let result = SSHSigningEvent.Result(error: error)
                showSSHStatus(failure: result.sshFailureMessage)
            }
            throw error
        }
    }

    private func validateSSHDelivery(_ packet: Data, box: Box, identity: SSHAgentIdentity,
                                     selection: SSHSelectionReference?, socketID: UUID, epoch started: UUID,
                                     id: UUID, deadline: ContinuousClock.Instant) async throws {
        guard let store, sshSocketID == socketID, desktopCanPromptSSH,
              unlockedSessions[box.id] != nil else { throw VaultError.locked }
        let latest = unlockedSessions
        let current = try await store.sshDirectory(latest, known: knownSSH, disabled: disabledSSH, selection: selection)
        let (owner, key) = try current.resolve(packet)
        try Task.checkCancellation()
        if let end = sshParallel[id]?.end.reason { throw end }
        guard deadline > .now else { throw SSHAgentRequest.End.timedOut }
        guard started == (sshBoxGenerations[box.id] ?? sshGeneration), sshSocketID == socketID,
              desktopCanPromptSSH, latest == unlockedSessions, owner == box,
              key.publicOnly == identity.publicOnly else { throw VaultError.changed }
        // Close the rejection window in the same MainActor turn as the final check.
        settleParallelSSH(id, error: nil)
    }

    private func waitForSSHApproval(_ request: SSHAgentRequest, socketID: UUID, epoch started: UUID,
                                    deadline: ContinuousClock.Instant, initiatedByVault: Bool, foreground: Bool,
                                    initiallyUnlocked: Bool) async throws -> SSHApprovalAuthorization {
        if let previous = sshParallel[request.id] {
            if let end = previous.end.reason { throw end }
            settleParallelSSH(request.id, error: nil)
        }
        guard started == (sshBoxGenerations[request.box.id] ?? sshGeneration), sshSocketID == socketID, desktopCanPromptSSH, selected == request.box || keepsVaultsUnlocked else { throw VaultError.locked }
        guard deadline > .now else { throw SSHAgentRequest.End.timedOut }
        if initiatedByVault, let session = sshSession(socketID: socketID, box: request.box) {
            return SSHApprovalAuthorization(session: session, deadline: deadline)
        }
        guard started == (sshBoxGenerations[request.box.id] ?? sshGeneration) else { throw VaultError.locked }
        return try await enqueueSSHApproval(request, deadline: deadline, initiatedByVault: initiatedByVault,
                                            foreground: foreground, initiallyUnlocked: initiallyUnlocked)
    }

    func enqueueSSHApproval(_ request: SSHAgentRequest, deadline: ContinuousClock.Instant, initiatedByVault: Bool,
                            foreground: Bool, initiallyUnlocked: Bool) async throws -> SSHApprovalAuthorization {
        guard pendingApprovalCount < 4, sshRequests.filter({ $0.process == request.process }).count < 2 else { throw ApprovalError.queueFull }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                sshWaiters[request.id] = SSHWaiter(continuation: continuation,
                                                  initiallyUnlocked: initiallyUnlocked, initiatedByVault: initiatedByVault, foreground: foreground)
                sshTimeouts[request.id] = startApprovalTimer(request.id, until: deadline) {
                    $0.rejectSSHRequest(request, at: deadline)
                }
                sshRequests.append(request)
                if foreground, !request.hasCompetingAuthentication, sshPresentedID == nil, cliPrompt == nil {
                    presentSSHRequest(request, userOpened: false)
                } else if !foreground, request.selection?.pairingApproved == true, desktopCanPromptSSH,
                          beginParallelSSH(request, userOpened: false) {
                    inbox.hide()
                }
                if desktopCanPromptSSH, sshPresentedID != request.id {
                    inbox.show(model: self, expanded: false)
                }
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.finishSSHRequest(request.id, result: .failure(CancellationError())) }
        }
    }

    func presentSSHRequest(_ selectedRequest: SSHAgentRequest, userOpened: Bool = true) {
        if desktopCanPromptSSH, sshParallelID == selectedRequest.id, isPending(selectedRequest.id), let sshPanel {
            inbox.hide()
            NSApp.activate(ignoringOtherApps: true)
            sshPanel.makeKeyAndOrderFront(nil)
            return
        }
        guard let request = sshRequests.first(where: { $0.id == selectedRequest.id }),
              desktopCanPromptSSH, sshPresentedID == nil || sshPresentedID == request.id, sshSigningID == nil,
              sshWaiters[request.id] != nil else { return }
        guard isPending(request.id) else {
            finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.timedOut))
            return
        }
        inbox.hide()
        if sshPresentedID == request.id, let sshPanel {
            NSApp.activate(ignoringOtherApps: true)
            sshPanel.makeKeyAndOrderFront(nil)
            return
        }
        if beginParallelSSH(request, userOpened: userOpened) { return }
        closeSSHPanel()
        sshPresentedID = request.id
        checkSSHBiometrics(request)
        sshApprovalError = nil
        let window = ApprovalPanel.make(
            rootView: SSHApprovalView(model: self, request: request)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle()),
            styleMask: [.titled],
            title: L("SSH 签名请求")
        )
        window.center()
        sshPanel = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func rejectSSHRequest(_ request: SSHAgentRequest, at now: ContinuousClock.Instant = .now) {
        if sshParallel[request.id] != nil {
            endParallelSSH(request.id, reason: isPending(request.id, at: now) ? .refused : .timedOut)
            return
        }
        let reason: SSHAgentRequest.End = isPending(request.id, at: now) ? .refused : .timedOut
        finishSSHRequest(request.id, result: .failure(reason))
    }

    func submitSSHRequest(_ request: SSHAgentRequest, password: String?, allowMacPassword: Bool) {
        guard sshPresentedID == request.id, sshWaiters[request.id] != nil, desktopCanPromptSSH,
              !busy, let store else { return }
        guard isPending(request.id) else {
            finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.timedOut))
            return
        }
        if selected == request.box {
            guard recordActivity() else { return }
        } else if let other = unlockedSessions[request.box.id], !other.recordUserActivity() { return }
        checkSSHBiometrics(request)
        guard sshBiometricProblem == nil else { return }
        let started = sshBoxGenerations[request.box.id] ?? sshGeneration
        let barrier = pendingLock
        sshApprovalError = nil
        approvingSSH = true
        sshApprovalTask = Task { [weak self] in
            guard let self else { return }
            var unlocked: Session?
            do {
                await barrier?.value
                try Task.checkCancellation()
                guard self.isPending(request.id) else { throw SSHAgentRequest.End.timedOut }
                let approved: Session
                if let session = self.unlockedSessions[request.box.id], session.box == request.box {
                    approved = session
                } else {
                    if let password { approved = try await store.unlock(request.box, password: password) }
                    else { approved = try await store.unlockDevice(request.box, allowMacPassword: allowMacPassword) }
                    unlocked = approved
                    let contents = try await store.contents(approved)
                    try Task.checkCancellation()
                    guard (self.sshBoxGenerations[request.box.id] ?? self.sshGeneration) == started, self.desktopCanPromptSSH,
                          self.sshWaiters[request.id] != nil else { throw VaultError.locked }
                    guard self.isPending(request.id) else { throw SSHAgentRequest.End.timedOut }
                    if self.selected == request.box {
                        self.show(contents, session: approved)
                    } else if !self.retainBackgroundSession(approved) { throw VaultError.locked }
                    // Unlock and sign are separate decisions under the original deadline.
                    if !request.requiresBiometricSetup {
                        self.approvingSSH = false
                        self.sshApprovalTask = nil
                        return
                    }
                }
                if self.session == approved { self.lastActivity = ContinuousClock.now }
                self.sshApprovalTask = nil
                if request.requiresBiometricSetup {
                    // Enrollment changes future requests only. Never resume this client with a signing session.
                    self.finishSSHRequest(request.id, result: .failure(VaultError.deviceRequired))
                    self.sshSetupSession = approved
                    self.openSSHSetupWindow?()
                    return
                }
                self.sshSigningID = request.id
                self.finishSSHRequest(request.id, result: .success(approved))
            } catch {
                if let unlocked { await store.endSession(unlocked) }
                if case SSHAgentRequest.End.timedOut = error {
                    self.finishSSHRequest(request.id, result: .failure(error))
                } else if let code = (error as? LAError)?.code, [.userCancel, .systemCancel, .appCancel].contains(code),
                   self.sshPresentedID == request.id {
                    self.sshSigningID = request.id
                    self.finishSSHRequest(request.id, result: .failure(error))
                } else if self.sshPresentedID == request.id {
                    self.approvingSSH = false
                    self.sshApprovalTask = nil
                    self.sshApprovalError = L(error)
                }
            }
        }
    }

    private func finishSSHRequest(_ id: UUID, result: Result<Session, Error>, cancelling: Bool = false) {
        guard let waiter = sshWaiters.removeValue(forKey: id) else { return }
        let deadline = approvalDeadlines[id]
        sshTimeouts.removeValue(forKey: id)?.cancel()
        approvalDeadlines[id] = nil
        sshRequests.removeAll { $0.id == id }
        if pendingApprovalCount == 0 { inbox.hide() }
        if sshPresentedID == id {
            sshApprovalTask?.cancel()
            sshApprovalTask = nil
            sshPresentedID = nil
            approvingSSH = false
            sshApprovalError = nil
            sshBiometricProblem = nil
            if sshSigningID == id {
                showSSHStatus(failure: nil)
            } else {
                closeSSHPanel()
            }
            if desktopCanPromptSSH, pendingApprovalCount > 0, !cancelling {
                inbox.show(model: self, expanded: false)
            }
        }
        waiter.continuation.resume(with: result.map { SSHApprovalAuthorization(session: $0, deadline: deadline) })
    }

    private func closeSSHPanel() {
        sshSigningID = nil
        sshPanel?.orderOut(nil)
        sshPanel = nil
    }

    private func showSSHStatus(failure: String?) {
        guard let sshPanel else { return }
        let status = SSHSigningStatus(failure: failure) { [weak self] in self?.closeSSHPanel() }
        sshPanel.replaceContent(with: status)
    }

    private func activeCLISession(socketID: UUID) async -> Session? {
        await agentShutdown?.value
        guard let selected, desktopCanPromptSSH else { return nil }
        return sshSession(socketID: socketID, box: selected)
    }

    private func cliHost(socketID: UUID) -> CLIHost {
        var host = CLIHost(session: { [weak self] in await self?.activeCLISession(socketID: socketID) },
                unlock: { [weak self] request in
            guard let self, let box = request.target, request.vault == box.name else { throw VaultError.locked }
            guard case .session(let session) = try await self.presentCLI(.unlock(request, UUID()), socketID: socketID, box: box)
            else { throw VaultError.locked }
            return session
        }, approve: { [weak self] request in
            guard let self else { throw VaultError.locked }
            guard case .decision(let decision) = try await self.presentCLI(.approve(request), socketID: socketID, box: request.box)
            else { throw VaultError.locked }
            return decision
        })
        host.resolve = { [weak self] box in
            guard let self else { throw VaultError.locked }
            return try await self.resolveCLI(box, socketID: socketID)
        }
        return host
    }

    func canTargetCLI(_ box: Box) -> Bool {
        guard boxes.contains(box) else { return false }
        if selected == box || keepsVaultsUnlocked { return true }
        // A cold launch may preselect an unrelated locked vault.
        return session == nil && unlockedSessions.isEmpty && panel == nil && activity == nil
            && !readingBackup && sshRequests.isEmpty && sshSigningID == nil
    }

    // Navigation can change while an approval is open. Only revocation of
    // this vault or replacement of the entire listener invalidates its ticket.
    private var cliGenerations: [UUID: UUID] = [:]
    private func cliGeneration(for box: Box) -> UUID {
        if let id = cliGenerations[box.id] { return id }
        let id = UUID()
        cliGenerations[box.id] = id
        return id
    }

    private func resolveCLI(_ box: Box, socketID: UUID) async throws -> (Session?, UUID) {
        let started = cliGeneration(for: box)
        await agentShutdown?.value
        await pendingLock?.value
        try Task.checkCancellation()
        guard started == cliGeneration(for: box), desktopCanPromptSSH, socketID == sshSocketID, canTargetCLI(box) else { throw VaultError.locked }
        return (unlockedSessions[box.id], started)
    }

    private func presentCLI(_ prompt: CLIPrompt, socketID: UUID, box: Box) async throws -> CLIPrompt.Answer {
        guard sshSocketID == socketID, desktopCanPromptSSH, canTargetCLI(box) else { throw VaultError.locked }
        let deadline: ContinuousClock.Instant?
        let peer: SSHAgentPeer?
        switch prompt {
        case .unlock(let request, _):
            guard request.generation == cliGeneration(for: box), unlockedSessions[box.id] == nil else { throw VaultError.locked }
            deadline = request.deadline
            peer = request.peer
        case .approve(let request):
            guard request.generation == cliGeneration(for: box), unlockedSessions[box.id] != nil else { throw VaultError.locked }
            deadline = request.deadline
            peer = request.peer
        }
        guard let deadline, deadline > .now else { throw CLIError.timedOut }
        guard !cliPrompts.contains(where: { $0.targetBox == box }), pendingApprovalCount < 4 else { throw ApprovalError.queueFull }
        let foreground = peer?.isForeground(applicationPID: NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0) == true
        let id = prompt.id
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                cliContinuations[id] = continuation
                cliTimeouts[id] = startApprovalTimer(id, until: deadline) {
                    $0.finishCLI(id, result: .failure(CLIError.timedOut))
                }
                cliPrompts.append(prompt)
                // Never replace the key window while the user is reviewing an SSH request.
                if !foreground || pendingApprovalCount > 1 || sshPresentedID != nil || sshSigningID != nil {
                    inbox.show(model: self, expanded: false)
                    return
                }
                focusCLI(prompt)
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.finishCLI(id, result: .failure(CancellationError())) }
        }
    }

    func cancelCLI(_ prompt: CLIPrompt) {
        guard let current = currentCLI(prompt) else { return }
        finishCLI(current.id, result: .failure(CancellationError()))
    }

    func answerCLI(_ prompt: CLIPrompt, _ decision: CLIApprovalDecision) {
        guard let current = currentCLI(prompt), desktopCanPromptSSH else { return }
        // Rejecting an unlock must also cancel the device authentication in progress.
        if case .unlock = current {
            finishCLI(prompt.id, result: .failure(ApprovalError.denied))
        } else {
            guard case .approve(let request) = current, request.generation == cliGeneration(for: request.box),
                  let active = unlockedSessions[request.box.id], active.recordUserActivity() else {
                finishCLI(prompt.id, result: .failure(VaultError.locked))
                return
            }
            if active == session { lastActivity = .now }
            finishCLI(prompt.id, result: .success(.decision(decision)))
        }
    }

    func submitCLIUnlock(_ prompt: CLIPrompt, password: String?, allowMacPassword: Bool) {
        guard desktopCanPromptSSH, case .unlock(let request, _) = currentCLI(prompt), !busy,
              let store, let box = request.target, request.generation == cliGeneration(for: box), canTargetCLI(box),
              unlockedSessions[box.id] == nil else { return }
        if session == nil { lastActivity = .now }
        let started = cliGeneration(for: box), barrier = pendingLock
        cliPromptError = nil
        cliUnlockID = prompt.id
        cliUnlockTask = Task { [weak self] in
            guard let self else { return }
            var unlocked: Session?
            do {
                await barrier?.value
                try Task.checkCancellation()
                guard self.isPending(prompt.id) else { throw CLIError.timedOut }
                let session: Session
                if let password { session = try await store.unlock(box, password: password) }
                else { session = try await store.unlockDevice(box, allowMacPassword: allowMacPassword) }
                unlocked = session
                let contents = try await store.contents(session)
                try Task.checkCancellation()
                guard self.cliGeneration(for: box) == started, self.canTargetCLI(box), self.desktopCanPromptSSH,
                      self.cliUnlockID == prompt.id else { throw VaultError.locked }
                guard self.isPending(prompt.id) else { throw CLIError.timedOut }
                if self.selected == nil || self.selected == box || !self.keepsVaultsUnlocked {
                    if self.selected != box && !self.keepsVaultsUnlocked { self.clearSSHMapping() }
                    self.selected = box
                    self.show(contents, session: session)
                    self.lastActivity = ContinuousClock.now
                } else if !self.retainBackgroundSession(session) {
                    throw VaultError.locked
                }
                self.finishCLI(prompt.id, result: .success(.session(session)))
            } catch {
                if let unlocked { await store.endSession(unlocked) }
                guard self.cliUnlockID == prompt.id else { return }
                switch error {
                case CLIError.timedOut, LAError.userCancel, LAError.systemCancel, LAError.appCancel:
                    self.finishCLI(prompt.id, result: .failure(error))
                default:
                    self.cliUnlockID = nil
                    self.cliUnlockTask = nil
                    self.cliPromptError = L(error)
                }
            }
        }
    }

    private func finishCLI(_ id: UUID, result: Result<CLIPrompt.Answer, Error>, cancelling: Bool = false) {
        guard let continuation = cliContinuations.removeValue(forKey: id) else { return }
        cliTimeouts.removeValue(forKey: id)?.cancel()
        if cliUnlockID == id {
            if case .failure = result { cliUnlockTask?.cancel() }
            cliUnlockTask = nil
            cliUnlockID = nil
        }
        approvalDeadlines[id] = nil
        cliPrompts.removeAll { $0.id == id }
        if pendingApprovalCount == 0 { inbox.hide() }
        if cliPresentedID == id {
            cliPresentedID = nil
            cliPromptError = nil
            cliPresenter.hide()
        }
        if !cancelling, desktopCanPromptSSH, pendingApprovalCount > 0, sshPresentedID == nil, cliPresentedID == nil {
            inbox.show(model: self, expanded: false)
        }
        continuation.resume(with: result)
    }

    func cancelCLIRequests(for box: Box) {
        cliGenerations[box.id] = nil
        guard let prompt = cliPrompts.first(where: { $0.targetBox == box }) else { return }
        finishCLI(prompt.id, result: .failure(CancellationError()), cancelling: true)
    }

    private func cancelSSHRequests() {
        cliGenerations.removeAll()
        for cliPrompt in cliPrompts { finishCLI(cliPrompt.id, result: .failure(CancellationError()), cancelling: true) }
        cancelParallelSSH()
        closeSSHPanel()
        for request in sshRequests { finishSSHRequest(request.id, result: .failure(CancellationError()), cancelling: true) }
    }
    #endif
    private var loadingDirectory = false
    @Published var ready = false
    @Published var document: BackupDocument?
    @Published var exporting = false
    @Published private(set) var toast: WorkspaceToast?
    private var toastTask: Task<Void, Never>?
    @Published var epoch = UUID()
    var store: VaultStore?
    var lastActivity = ContinuousClock.now
    private var pendingLock: Task<Void, Never>?
    @Published private var backupReader: Task<Void, Never>?
    var readingBackup: Bool { backupReader != nil }

    private var clipboardTask: Task<Void, Never>?
    private var clipboardSource: (item: UUID, linkedFactor: UUID?)?

    // Use the previous snapshot for comparison without retaining copied secrets.
    private func validateClipboard(previous: [Revision]) {
        guard let source = clipboardSource else { return }
        guard let row = previous.first(where: { $0.item == source.item }),
              groups.first(where: { $0.item == source.item })?.versions == [row] else {
            clearClipboard()
            return
        }
        if let factor = source.linkedFactor,
           PasswordAudit.timeCode(for: row, in: heads)?.revisionID != factor ||
            previous.first(where: { $0.id == factor }) != heads.first(where: { $0.id == factor }) {
            clearClipboard()
        }
    }
    private(set) var clipboardChange: Int?
    @Published var clipboardSeconds = 0
    #if os(macOS)
    private let clipboard: NSPasteboard

    init(clipboard: NSPasteboard = .general,
         distributed: NotificationCenter = DistributedNotificationCenter.default(),
         workspace: NotificationCenter = NSWorkspace.shared.notificationCenter,
         application: NotificationCenter = .default,
         cliPresenter: CLIApprovalPresenter? = nil) {
        self.cliPresenter = cliPresenter ?? CLIApprovalPresenter()
        self.clipboard = clipboard
        autoLockTimer = Timer.publish(every: 5, on: .main, in: .common).autoconnect().sink { [weak self] _ in
            self?.tick()
        }
        let events: [(AnyPublisher<Notification, Never>, ReferenceWritableKeyPath<VaultWorkspace, Bool>, Bool)] = [
            (distributed.publisher(for: Notification.Name("com.apple.screenIsLocked")).eraseToAnyPublisher(), \.screenLocked, true),
            (distributed.publisher(for: Notification.Name("com.apple.screenIsUnlocked")).eraseToAnyPublisher(), \.screenLocked, false),
            (workspace.publisher(for: NSWorkspace.willSleepNotification).eraseToAnyPublisher(), \.sleeping, true),
            (workspace.publisher(for: NSWorkspace.didWakeNotification).eraseToAnyPublisher(), \.sleeping, false),
            (workspace.publisher(for: NSWorkspace.sessionDidResignActiveNotification).eraseToAnyPublisher(), \.desktopSessionActive, false),
            (workspace.publisher(for: NSWorkspace.sessionDidBecomeActiveNotification).eraseToAnyPublisher(), \.desktopSessionActive, true)
        ]
        desktopNotifications = events.map { publisher, property, value in
            publisher.receive(on: DispatchQueue.main).sink { [weak self] _ in
                guard let self else { return }
                self[keyPath: property] = value
                if property == \VaultWorkspace.sleeping && !value { self.checkCloudUpdates() }
                if !self.desktopCanPromptSSH {
                    self.servicePage = nil
                    self.lock()
                } else if !self.sshRequests.isEmpty {
                    self.inbox.show(model: self, expanded: false)
                }
            }
        }
        application.publisher(for: NSApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.tick() }
            .store(in: &desktopNotifications)
        application.publisher(for: NSApplication.willTerminateNotification)
            .sink { [weak self] _ in
                self?.lock()
                self?.stopSockets()
            }
            .store(in: &desktopNotifications)
    }
    #endif

    @discardableResult
    func copyTimeCode(_ code: String, expiresAt: Date, session expected: Session,
                      source: Revision, factorID: UUID) -> Bool {
        guard session == expected, !lockIfExpired() else { return false }
        guard let current = PasswordAudit.timeCode(for: source, in: heads),
              current.revisionID == factorID else { return false }
        let now = Date()
        guard current.token.expiration(at: now) == expiresAt, current.token.code(at: now) == code,
              copySecret(code, from: source, session: expected, expiresAt: expiresAt) else { return false }
        if factorID != source.id { clipboardSource?.linkedFactor = factorID }
        return true
    }

    @discardableResult
    func copySecret(_ text: String, from revision: Revision? = nil, session expected: Session?,
                    expiresAt: Date? = nil) -> Bool {
        guard let expected, session == expected, !text.isEmpty else { return false }
        if let revision {
            guard let group = groups.first(where: { $0.item == revision.item }),
                  group.versions == [revision] else { return false }
        }
        let now = Date()
        let expiration = min(expiresAt ?? .distantFuture, now.addingTimeInterval(30))
        let lifetime = expiration.timeIntervalSince(now)
        guard lifetime > 0, recordActivity() else { return false }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(lifetime))
        clearClipboard()
        #if os(macOS)
        let board = clipboard
        guard let owner = board.writeLocalText(text) else { return false }
        clipboardChange = owner
        #else
        let board = UIPasteboard.general
        board.setItems([[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true, .expirationDate: expiration])
        clipboardChange = board.changeCount
        #endif
        clipboardSource = revision.map { ($0.item, nil) }
        clipboardSeconds = deadline.secondsRemaining(at: clock.now)
        clipboardTask = Task { [weak self] in
            while !Task.isCancelled {
                // Recompute after a delayed wake instead of replaying missed ticks.
                let remaining = deadline.secondsRemaining(at: clock.now)
                guard let self else { return }
                guard remaining > 0, board.changeCount == self.clipboardChange else {
                    self.clearClipboard()
                    return
                }
                if self.clipboardSeconds != remaining { self.clipboardSeconds = remaining }
                let next = deadline.advanced(by: .seconds(1 - remaining))
                do { try await clock.sleep(until: next, tolerance: .zero) }
                catch { return }
            }
        }
        return true
    }

    func notify(_ text: String, severity: WorkspaceToast.Severity = .info, autoDismissAfter: Duration? = nil) {
        let toast = WorkspaceToast(severity: severity, text: text, autoDismissAfter: autoDismissAfter)
        toastTask?.cancel()
        toastTask = nil
        self.toast = toast
        if severity == .warning || severity == .error {
            AccessibilityNotification.Announcement(text).post()
        }
        guard let delay = autoDismissAfter else { return }
        toastTask = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch { return }
            self?.dismissToast(toast.id)
        }
    }
    /// Clears the current toast, or only the toast with `id` so a stale timer cannot remove a newer one.
    func dismissToast(_ id: UUID? = nil) {
        guard id == nil || toast?.id == id else { return }
        toastTask?.cancel()
        toastTask = nil
        toast = nil
    }
    func clearClipboard() {
        clipboardSource = nil
        clipboardTask?.cancel()
        clipboardTask = nil
        clipboardSeconds = 0
        defer { clipboardChange = nil }
        #if os(macOS)
        let board = clipboard
        if let clipboardChange, board.changeCount == clipboardChange { board.clearContents() }
        #else
        let board = UIPasteboard.general
        if let clipboardChange, board.changeCount == clipboardChange { board.items = [] }
        #endif
    }
    // Push delivery and the foreground workspace must always open the same catalog.
    static func vaultDirectory(in root: URL) throws -> URL {
        #if os(macOS) && DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
        guard Bundle.main.bundleIdentifier == "agol586.zerovault.dev" else { throw VaultError.invalid }
        return root.appendingPathComponent("ZeroVault/MultiVaultAcceptance/Vaults", isDirectory: true)
        #else
        return root.appendingPathComponent("ZeroVault/Vaults", isDirectory: true)
        #endif
    }

    func start() async {
        guard !ready, !loadingDirectory else { return }
        loadingDirectory = true
        directoryError = nil
        defer { loadingDirectory = false }
        do {
            #if DEBUG && os(macOS)
            let proSample = CommandLine.arguments.contains("--pro-sample")
            let tagSample = Bundle.main.bundleIdentifier == "local.zerovault.tagsdemo" || CommandLine.arguments.contains("--tag-sample")
            let librarySample = Bundle.main.bundleIdentifier == "local.zerovault.librarydemo" || CommandLine.arguments.contains("--library-sample")
            if librarySample || proSample || tagSample {
                let (sample, session, item): (VaultStore, Session, UUID?)
                if librarySample {
                    let (store, active) = try await VaultStore.librarySample()
                    (sample, session, item) = (store, active, nil)
                } else {
                    (sample, session, item) = try await (proSample ? VaultStore.proSample() : VaultStore.tagSample())
                }
                usesSampleStore = true
                enableMultiVaultTesting(defaults: .standard)
                store = sample
                boxes = [session.box]
                selected = session.box
                show(try await sample.contents(session), session: session)
                itemID = item ?? groups.first?.item
                ready = true
                return
            }
            #endif
            let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
            let db = try VaultStore(directory: Self.vaultDirectory(in: root), localizePrompt: { L($0) },
                                    localizeAuthentication: { L10n.authenticationReason($0) })
            #if os(macOS) && DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
            guard let group = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultAppGroup") as? String,
                  !group.isEmpty, let preferences = UserDefaults(suiteName: group) else { throw VaultError.invalid }
            enableMultiVaultTesting(defaults: preferences)
            #endif
            let container = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String
            try await loadDirectory(db, cloudContainerID: container)
        } catch { directoryError = L(error) }
    }

    func loadDirectory(_ db: VaultStore, cloudContainerID: String?) async throws {
        let catalog = try await db.catalog()
        boxes = catalog.boxes
        unreadableVaultFiles = catalog.unreadableFiles
        directoryError = nil
        selected = boxes.first
        store = db
        #if os(macOS)
        startConfiguredAgent()
        #endif
        if let cloudContainerID, !cloudContainerID.isEmpty {
            do {
                cloud = try CloudVaultSync(containerID: cloudContainerID, store: db)
                #if os(macOS)
                sharedCloud = cloud
                #endif
                iCloudAccountObserver = NotificationCenter.default.publisher(for: CloudVaultSync.accountDidChangeNotification)
                    .receive(on: DispatchQueue.main)
                    .sink { [weak self] _ in self?.iCloudAccountDidChange() }
                iCloudAccountGeneration = CloudVaultSync.accountGeneration()
                #if os(macOS)
                iCloudServiceState = .checking
                Task { await refreshICloudAccount() }
                #endif
            }
            catch { cloudConfigurationInvalid = true }
        }
        if let configuration = GoogleDriveBuildConfiguration(info: Bundle.main.infoDictionary ?? [:]) {
            let service = GoogleDriveVaultSync(clientID: configuration.clientID, redirectURI: configuration.redirectURI, store: db)
            googleDrive = service
            googleDriveAccountObserver = NotificationCenter.default.publisher(for: GoogleDriveVaultSync.accountDidChangeNotification)
                .receive(on: DispatchQueue.main)
                .sink { [weak self] _ in self?.googleDriveAccountDidChange() }
            let generation = service.accountGeneration()
            googleDriveAccountGeneration = generation
            let signedIn = await service.isSignedIn()
            if service.accountGeneration() == generation { googleDriveSignedIn = signedIn }
        }
        ready = true
    }

    func rescanDirectory() {
        run(activity: .readingDirectory) { store in
            do {
                let catalog = try await store.catalog()
                return {
                    self.boxes = catalog.boxes
                    self.unreadableVaultFiles = catalog.unreadableFiles
                    self.directoryError = nil
                    if let selected = self.selected, catalog.boxes.contains(selected) {
                        if self.session?.isExpired == true { self.lockCurrent() }
                        return
                    }
                    if self.selected != nil {
                        #if os(macOS)
                        if !self.keepsVaultsUnlocked { self.clearAgentSelection() }
                        #endif
                        self.lockCurrent()
                    }
                    self.selected = catalog.boxes.first
                }
            } catch { return { self.directoryError = L(error) } }
        }
    }

    private func recordCommittedBox(_ box: Box) {
        if !boxes.contains(box) {
            var updated = boxes.filter { !$0.conflictsInCatalog(with: box) }
            updated.append(box)
            boxes = updated.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        if let selected, selected != box, selected.conflictsInCatalog(with: box) {
            #if os(macOS)
            if !keepsVaultsUnlocked { clearAgentSelection() }
            #endif
            self.selected = box
        } else if selected == nil {
            selected = box
        }
    }

    func accountGeneration(for backend: SyncBackendKind) -> UUID {
        switch backend {
        case .cloudKit: CloudVaultSync.accountGeneration()
        case .googleDrive: googleDrive?.accountGeneration() ?? googleDriveAccountGeneration
        }
    }

    func iCloudAccountDidChange() {
        let generation = CloudVaultSync.accountGeneration()
        guard iCloudAccountGeneration != generation else { return }
        iCloudAccountGeneration = generation
        pendingICloudUpdates.removeAll()
        #if os(macOS)
        sharedVaults.close()
        CloudKitSharingPanel.shared.accountDidChange()
        showingSharedVaults = session != nil && CloudKitSharingPanel.shared.pending != nil
        clearClipboard()
        #endif
        iCloudServiceState = .checking
        resetSyncStatus(afterAccountChange: .cloudKit)
        Task {
            await refreshICloudAccount()
            guard case .connected = iCloudServiceState else { return }
            for active in unlockedSessions.values {
                guard accountGeneration(for: .cloudKit) == generation else { return }
                await synchronize(active, backend: .cloudKit, queueIfBusy: true)
            }
        }
    }

    private func googleDriveAccountDidChange() {
        guard let googleDrive else { return }
        let generation = googleDrive.accountGeneration()
        guard googleDriveAccountGeneration != generation else { return }
        googleDriveAccountGeneration = generation
        updateDriveAccount(signedIn: false)
        resetSyncStatus(afterAccountChange: .googleDrive)
        let origin = suppressDriveAccountSync ? nil : session
        let navigation = epoch
        let pauseEpoch = origin.flatMap { syncPauseEpochs[$0.box.id] }
        Task {
            let signedIn = await googleDrive.isSignedIn()
            guard googleDrive.accountGeneration() == generation else { return }
            googleDriveSignedIn = signedIn
            guard signedIn else { return }
            await refreshGoogleDriveAccount()
            guard googleDrive.accountGeneration() == generation, googleDriveSignedIn, epoch == navigation,
                  let origin, session == origin, syncPauseEpochs[origin.box.id] == pauseEpoch,
                  vaultSyncBackend == .googleDrive else { return }
            await synchronize(origin, backend: .googleDrive, queueIfBusy: true, requiredEpoch: navigation,
                              accountGeneration: generation)
        }
    }

    func refreshICloudAccount() async {
        guard let cloud else { return }
        await checkICloudAccount { try await cloud.accountSnapshot() }
    }

    func checkICloudAccount(_ probe: () async throws -> (summary: String, pending: Set<UUID>)) async {
        let generation = accountGeneration(for: .cloudKit)
        let checkID = UUID()
        iCloudCheckID = checkID
        let previous = iCloudServiceState
        iCloudServiceState = .checking
        let result: ICloudServiceState
        var pending = Set<UUID>()
        do {
            let snapshot = try await probe()
            result = .connected(snapshot.summary)
            pending = snapshot.pending
        } catch {
            let code = (error as? CKError)?.code
            if error as? VaultSyncError == .signedOut || code == .notAuthenticated {
                result = .signedOut
            } else if code == .networkUnavailable || (error as? URLError)?.code == .notConnectedToInternet {
                result = .offline
            } else {
                result = .needsAttention(L(error))
            }
        }
        guard iCloudCheckID == checkID, accountGeneration(for: .cloudKit) == generation else { return }
        if !Task.isCancelled { pendingICloudUpdates = pending }
        iCloudServiceState = Task.isCancelled ? previous : result
    }

    func updateDriveAccount(signedIn: Bool, summary: String? = nil) {
        googleDriveSignedIn = signedIn
        googleDriveAccountSummary = signedIn ? summary : nil
    }

    func refreshGoogleDriveAccount() async {
        guard let googleDrive, googleDriveSignedIn else { return }
        let generation = googleDrive.accountGeneration()
        do {
            let summary = try await googleDrive.accountSummary()
            guard !Task.isCancelled, googleDrive.accountGeneration() == generation else { return }
            updateDriveAccount(signedIn: true, summary: summary)
        } catch VaultSyncError.authRequired {
            guard !Task.isCancelled, googleDrive.accountGeneration() == generation else { return }
            updateDriveAccount(signedIn: false)
        } catch {
            // A temporarily unavailable Drive connection can still be retried with the stored credentials.
        }
    }

    func signInGoogleDrive(resumeSync: Bool = true) async throws {
        _ = try await connectGoogleDrive(expecting: nil, resumeSync: resumeSync)
    }

    func signOutGoogleDrive() async throws {
        guard let googleDrive, !googleDriveAccountBusy else { return }
        googleDriveAccountBusy = true
        defer { googleDriveAccountBusy = false }
        try await googleDrive.signOut()
        googleDriveAccountDidChange()
    }

    private func connectGoogleDrive(expecting expected: UUID?, resumeSync: Bool) async throws -> UUID {
        guard let googleDrive else { throw VaultSyncError.configuration }
        guard !googleDriveAccountBusy else { throw VaultError.changed }
        googleDriveAccountBusy = true
        suppressDriveAccountSync = !resumeSync
        defer { suppressDriveAccountSync = false; googleDriveAccountBusy = false }
        let connected = try await googleDrive.signIn(expecting: expected)
        googleDriveAccountDidChange()
        guard googleDrive.accountGeneration() == connected else { throw VaultSyncError.account }
        googleDriveSignedIn = true
        return connected
    }

    @discardableResult
    func startSyncSetup(_ origin: Session, backend: SyncBackendKind, enable: Bool = true,
                        signIn: ((UUID) async throws -> UUID)? = nil,
                        perform: SyncExchange? = nil) -> Task<Void, Never>? {
        guard session == origin, !origin.isExpired, !cloudBusy, !hasDamagedRevisions else { return nil }
        let id = UUID()
        let navigation = epoch
        let requestedAccount = accountGeneration(for: backend)
        syncSetupID = id
        settingUpSync = true
        let task = Task {
            defer {
                if syncSetupID == id { cancelSyncSetup() }
            }
            @MainActor func current() -> Bool {
                !Task.isCancelled && syncSetupID == id && epoch == navigation && session == origin && !origin.isExpired
            }
            guard current(), accountGeneration(for: backend) == requestedAccount else { return }
            do {
                let expected: UUID
                if backend == .googleDrive && (!googleDriveSignedIn || signIn != nil) {
                    if let signIn { expected = try await signIn(requestedAccount) }
                    else { expected = try await connectGoogleDrive(expecting: requestedAccount, resumeSync: false) }
                } else {
                    expected = requestedAccount
                }
                guard current(), accountGeneration(for: backend) == expected else { return }
                await synchronize(origin, backend: backend, enable: enable, manual: true, perform: perform,
                                  requiredEpoch: navigation, accountGeneration: expected)
            } catch is CancellationError {
            } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
            } catch {
                if current() { applySyncError(error, for: origin) }
            }
        }
        syncSetupTask = task
        return task
    }

    private func cancelSyncSetup() {
        syncSetupTask?.cancel()
        syncSetupTask = nil
        syncSetupID = nil
        settingUpSync = false
    }

    func pausePersonalSync(_ origin: Session) async throws {
        guard let store, session == origin, !origin.isExpired else { throw VaultError.changed }
        cancelSyncSetup()
        syncPauseEpochs[origin.box.id] = UUID()
        cancelQueuedSync(for: origin)
        try await store.pauseSync(origin.box)
        await refreshCloudDomain(origin)
        if session == origin { syncState = vaultSyncSummary == nil ? .idle : .paused }
    }

    private func resetSyncStatus(afterAccountChange backend: SyncBackendKind) {
        retryAfter[backend] = nil
        retryDelay[backend] = nil
        nextPoll.removeAll()
        backgroundSyncStates = backgroundSyncStates.filter { $0.value.backend != backend }
        guard activeSyncBackend == backend else { return }
        cloudCopyRecovery = nil
        syncState = storedSyncStatus
        dismissedSyncAlert = nil
    }

    private func applySyncError(_ error: Error, for active: Session) {
        guard session == active else { return }
        syncState = .failure(error)
        if case VaultSyncError.authRequired = error {
            updateDriveAccount(signedIn: false)
        }
    }

    // Apply UI changes only if the originating window session is still current.
    func run(activity: Activity = .working, for origin: VaultPresentation? = nil,
             _ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        func isCurrent() -> Bool {
            guard let origin else { return true }
            return presentation?.id == origin.id && session == origin.session
        }
        guard let store, !busy, isCurrent() else { return }
        let started = epoch
        let barrier = pendingLock
        guard recordActivity() else { return }
        func canApply() -> Bool {
            epoch == started && !Task.isCancelled && !lockIfExpired() && isCurrent()
        }
        self.activity = activity
        error = nil
        let task = Task {
            defer {
                if epoch == started {
                    presentationTask = nil
                    self.activity = nil
                }
            }
            await barrier?.value
            guard canApply() else { return }
            do {
                let apply = try await operation(store)
                if canApply() { apply() }
            } catch {
                if canApply() { self.error = L(error) }
            }
        }
        if origin != nil || activity == .unlocking { presentationTask = task }
    }

    func enableBiometrics(for origin: VaultPresentation, password: String, algorithm: DeviceEnvelopeAlgorithm,
                          onSuccess: @escaping @MainActor (BiometricEnrollment?) -> Void) {
        guard let session = origin.session else { return }
        run(for: origin) { store in
            try await store.enableBiometrics(session, password: password, algorithm: algorithm)
            let enrollment = try await store.biometricEnrollment(session.box)
            return { onSuccess(enrollment) }
        }
    }

    func changePassword(for origin: VaultPresentation, current: String, new: String) {
        guard case .password = origin.panel, let session = origin.session else { return }
        run(for: origin) { store in
            try await store.changePassword(session, current: current, new: new)
            // A committed password change must lock the original session even if the sheet closed.
            await store.endSession(session)
            if self.session == session {
                self.clearSessionPresentation()
                self.notify(L("主密码已更新，请重新解锁。"), severity: .success, autoDismissAfter: .seconds(6))
            }
            return {}
        }
    }

    #if os(macOS)
    nonisolated static var deviceOwnerAuthUnavailable: String {
        DeviceBiometricsStatus.unavailable.unavailableGuidance ?? ""
    }
    #endif

    func runMnemonicReveal(for origin: VaultPresentation? = nil,
                           authStatus: @escaping () -> DeviceBiometricsStatus = { VaultStore.localAuthenticationStatus },
                           _ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        #if os(macOS)
        run(for: origin) { core in
            guard authStatus() != .unavailable else {
                return { self.error = Self.deviceOwnerAuthUnavailable }
            }
            do { return try await operation(core) }
            catch {
                let code = (error as? LAError)?.code
                guard code == .biometryNotAvailable || (code == .systemCancel && authStatus() == .unavailable) else {
                    throw error
                }
                return { self.error = Self.deviceOwnerAuthUnavailable }
            }
        }
        #else
        run(for: origin, operation)
        #endif
    }

    // Only the isolated sample launch and workspace tests install these preferences.
    private var multiVaultDefaults: UserDefaults?
    @Published private(set) var multiVaultTesting = false
    private static let disabledKey = "MultiVault.Acceptance.Disabled"
    private static let keepKey = "MultiVault.Sample.KeepUnlocked"
    @Published private(set) var keepsVaultsUnlocked = false
    @Published private(set) var backgroundSessions: [UUID: Session] = [:]
    var unlockedSessions: [UUID: Session] {
        var result = backgroundSessions.filter { !$0.value.isExpired }
        if let session, !session.isExpired { result[session.box.id] = session }
        return result
    }
    func enableMultiVaultTesting(defaults: UserDefaults) {
        multiVaultDefaults = defaults
        multiVaultTesting = !defaults.bool(forKey: Self.disabledKey)
        keepsVaultsUnlocked = multiVaultTesting && defaults.bool(forKey: Self.keepKey)
    }

    // Withdrawing the feature invalidates even the selected vault. The user's
    // normal switch preference, by contrast, keeps that vault open.
    func disableMultiVaultTesting() async {
        guard multiVaultTesting, let defaults = multiVaultDefaults else { return }
        lock()
        defaults.set(true, forKey: Self.disabledKey)
        defaults.removeObject(forKey: Self.keepKey)
        multiVaultTesting = false
        keepsVaultsUnlocked = false
        await pendingLock?.value
    }

    @discardableResult
    func retainBackgroundSession(_ value: Session) -> Bool {
        guard keepsVaultsUnlocked, !value.isExpired, boxes.contains(value.box),
              session?.box.id != value.box.id else { return false }
        backgroundSessions[value.box.id] = value
        return true
    }

    func lockSession(_ value: Session) {
        if session == value { lockCurrent(); return }
        guard backgroundSessions[value.box.id] == value else { return }
        value.invalidate()
        #if os(macOS)
        cancelSSH(for: value.box)
        cancelCLIRequests(for: value.box)
        #endif
        backgroundSessions[value.box.id] = nil
        if let store { Task { await store.endSession(value) } }
    }

    struct SwitchConfirmation: Identifiable {
        let id = UUID()
        let epoch: UUID
        let current: Session?
        let target: Box?
        let affected: [Session]
    }
    @Published var switchConfirmation: SwitchConfirmation?

    func requestSingleMode() {
        guard keepsVaultsUnlocked, !busy, panel == nil else { return }
        let affected = backgroundSessions.values.filter { !$0.isExpired }.sorted { $0.box.name < $1.box.name }
        switchConfirmation = SwitchConfirmation(epoch: epoch, current: session, target: nil, affected: affected)
    }

    func resolveSwitch(_ request: SwitchConfirmation, keep: Bool) {
        guard switchConfirmation?.id == request.id, epoch == request.epoch,
              session == request.current, panel == nil, !busy, let multiVaultDefaults else { return }
        switchConfirmation = nil
        if let box = request.target {
            guard boxes.contains(box), let session, !session.isExpired else { return }
            keepsVaultsUnlocked = keep
            multiVaultDefaults.set(keep, forKey: Self.keepKey)
            switchSelection(to: box)
        } else {
            guard !keep, keepsVaultsUnlocked else { return }
            let active = Set(backgroundSessions.values.filter { !$0.isExpired })
            guard active == Set(request.affected) else { requestSingleMode(); return }
            keepsVaultsUnlocked = false
            multiVaultDefaults.set(false, forKey: Self.keepKey)
            for value in active { lockSession(value) }
        }
    }

    func lock() { lock(all: true) }

    func lockCurrent() { lock(all: false) }

    private func lock(all: Bool) {
        let target = session
        let box = selected
        target?.invalidate()
        let previous = pendingLock
        let core = store
        let cleanup = all ? core?.beginLockAll() : nil
        if all {
            for value in backgroundSessions.values { value.invalidate() }
            backgroundSessions.removeAll()
        }
        pendingLock = Task {
            await previous?.value
            if all { await cleanup?.value }
            else if let target { await core?.endSession(target) }
            else if let box { await core?.lock(box) }
        }
        clearSessionPresentation(clearAll: all)
    }

    private func clearSessionPresentation(clearAll: Bool = false, retainingSession: Bool = false) {
        switchConfirmation = nil
        cancelPresentationTask()
        cancelBackupImport()
        clearClipboard()
        #if os(macOS)
        activityTrip = nil
        if clearAll {
            clearAgentSelection()
        } else {
            if !retainingSession, let box = session?.box ?? selected {
                cancelSSH(for: box)
                cancelCLIRequests(for: box)
            }
            if retainingSession { sshKnownHosts = nil }
            sshIdentities = []
        }
        sshSetupSession = nil
        #endif
        epoch = UUID()
        panel = nil
        heads = []; deletedTitles = [:]
        unreadableRevisions = 0
        unavailableRevisions = 0
        unverifiedInventory = false
        suggestionUpdate = UUID()
        suggestionsFailed = false
        credentialRefresh = .current
        itemID = nil
        session = nil
        document = nil
        exporting = false
        activity = nil
        error = nil
        dismissToast()
    }
    func select(_ box: Box) {
        guard selected != box else { return }
        // The modal editor owns save/discard. Never dismiss it for a menu shortcut.
        if case .edit = panel { return }
        if multiVaultTesting, !keepsVaultsUnlocked, let session,
           !session.isExpired, panel == nil, !busy {
            switchConfirmation = SwitchConfirmation(epoch: epoch, current: session, target: box, affected: [session])
            return
        }
        switchSelection(to: box)
    }

    private func switchSelection(to box: Box) {
        if keepsVaultsUnlocked, let current = session, !current.isExpired {
            clearSessionPresentation(retainingSession: true)
            if !retainBackgroundSession(current) {
                current.invalidate()
                Task { [store] in await store?.endSession(current) }
            }
        } else {
            #if os(macOS)
            if !keepsVaultsUnlocked { clearAgentSelection() }
            #endif
            lockCurrent()
        }
        selected = box
        guard let retained = backgroundSessions[box.id], retained.box == box, !retained.isExpired else { return }
        run(activity: .unlocking) { core in
            do {
                let contents = try await core.contents(retained)
                return {
                    guard self.backgroundSessions[box.id] == retained, !retained.isExpired,
                          self.selected == box, self.session == nil else { return }
                    self.backgroundSessions[box.id] = nil
                    self.show(contents, session: retained)
                }
            } catch {
                self.lockSession(retained)
                throw error
            }
        }
    }

    #if os(macOS)
    enum LocalVaultChange { case rename(String), remove(VaultStore.LocalRemovalPreview) }

    func changeLocalVault(_ target: Session, change: LocalVaultChange, password: String) async throws {
        guard let store, session == target, selected == target.box, !busy, !cloudBusy,
              !exporting, panel == nil, recordActivity() else { throw VaultError.changed }
        let started = epoch
        activity = .working
        defer { if epoch == started { activity = nil } }
        let replacement: Box?
        switch change {
        case .rename(let name):
            replacement = try await store.renameLocalVault(target, to: name, password: password)
        case .remove(let reviewed):
            try await store.removeLocalVault(target, password: password, reviewed: reviewed)
            replacement = nil
        }
        // Reflect a committed catalog change even if the window locked during the operation.
        forgetSSH(target.box)
        if session == target { lockCurrent() }
        if let replacement {
            recordCommittedBox(replacement)
        } else {
            boxes.removeAll { $0 == target.box }
            pendingICloudUpdates.remove(target.box.id)
            if selected == target.box { selected = nil }
        }
    }
    #endif

    func createVault(for origin: VaultPresentation, name: String, password: String,
                     enableDeviceAuthentication: Bool = false) {
        guard case .create = origin.panel else { return }
        let started = epoch
        run(for: origin) { store in
            let session = try await store.createAndUnlock(name: name, password: password, replacing: self.keepsVaultsUnlocked ? nil : origin.session)
            self.recordCommittedBox(session.box)
            @MainActor func stillCurrent() -> Bool { self.epoch == started && self.presentation?.id == origin.id }
            @MainActor func abandon() async {
                // Publication revoked the previous session even if the form was dismissed.
                if self.epoch == started, self.session == origin.session, !self.keepsVaultsUnlocked { self.clearSessionPresentation() }
                await store.endSession(session)
            }
            guard stillCurrent() else { await abandon(); return {} }
            var enrollmentFailed = false
            if enableDeviceAuthentication {
                do {
                    try await store.enableBiometrics(session, password: password, algorithm: .p256)
                } catch {
                    enrollmentFailed = true
                }
            }
            guard stillCurrent() else { await abandon(); return {} }
            return {
                self.clearSessionPresentation(clearAll: !self.keepsVaultsUnlocked, retainingSession: self.keepsVaultsUnlocked)
                if let old = origin.session { self.retainBackgroundSession(old) }
                self.selected = session.box
                self.session = session
                if enrollmentFailed {
                    self.notify(L("保险箱已创建，但未能启用本机验证。可在保险箱设置中稍后启用。"),
                                severity: .warning, autoDismissAfter: .seconds(8))
                }
            }
        }
    }
    #if DEBUG
    func generateDebugSamples() {
        let active = session
        run { core in
            let (box, count) = try await core.generateDebugSamples(activeSession: active)
            let boxes = try await core.catalog().boxes
            let contents: VaultContents? = if let active, active.box == box { try await core.contents(active) } else { nil }
            return {
                self.boxes = boxes
                if let active, let contents {
                    self.show(contents, session: active, afterEdit: true)
                    if self.toast != nil { return }
                }
                if self.selected == nil { self.select(box) }
                self.notify(L("已在 DefaultVault 生成 %d 条示例记录。示例箱初始口令：%@", count, VaultStore.debugSamplePassword),
                            severity: .success)
            }
        }
    }
    #endif

    // SwiftUI can reset the binding separately from its completion callback.
    var backupExportPresented: Binding<Bool> {
        guard let id = document?.id else { return .constant(false) }
        return Binding(get: { self.document?.id == id && self.exporting },
                       set: { if self.document?.id == id { self.exporting = $0 } })
    }

    func finishBackupExport(_ id: UUID?, result: Result<URL, Error>? = nil) {
        guard let id, document?.id == id else { return }
        document = nil
        exporting = false
        switch result {
        case .success(let url):
            notify(L("已保存 %@ · %@", url.lastPathComponent, L10n.timestamp(Date())),
                   severity: .success, autoDismissAfter: .seconds(5))
        case .failure(let failure):
            if (failure as? CocoaError)?.code != .userCancelled { error = L(failure) }
        case nil: break
        }
    }

    func importBackup(at url: URL, independent: Bool, reader: CoordinatedFileRead = CoordinatedFileRead()) {
        guard store != nil, !busy, panel == nil, !exporting else { return }
        let barrier = pendingLock
        guard recordActivity() else { return }
        error = nil
        backupReader = Task {
            defer { if !Task.isCancelled, readingBackup { backupReader = nil } }
            await barrier?.value
            guard !Task.isCancelled else { return }
            do {
                let data = try await reader.read(at: url, as: .backup)
                guard !Task.isCancelled, !lockIfExpired() else { return }
                backupReader = nil
                panel = .restore(data, independent: independent)
            } catch {
                if !Task.isCancelled { self.error = L(error) }
            }
        }
    }

    func cancelBackupImport() {
        backupReader?.cancel()
        backupReader = nil
    }

    func updateRestorePreview(for origin: VaultPresentation,
                              load: @escaping @MainActor (VaultStore) async throws -> RestorePreview,
                              onSuccess: @escaping @MainActor () -> Void) {
        guard case .restore = origin.panel else { return }
        run(for: origin) { store in
            let plan = try await load(store)
            guard self.presentation?.id == origin.id else {
                await store.cancelRestore(plan)
                return {}
            }
            return {
                self.restorePreview = plan
                onSuccess()
            }
        }
    }

    private func refreshReplacedVault(_ box: Box) {
        refreshSystemIdentities()
        #if os(macOS)
        forgetSSH(box)
        if selected?.id == box.id {
            sshIdentities = []
            if sshIdentityFiles != nil { publishSSHIdentityFiles(for: box) }
        }
        #endif
    }

    func restoreBackup(for origin: VaultPresentation, alias: String, password: String) {
        guard case .restore = origin.panel, let preview = restorePreview else { return }
        run(for: origin) { store in
            guard self.restorePreview == preview else { return {} }
            let (box, revokedTitles) = try await store.restoreWithAccessNotice(preview, alias: alias, newPassword: password)
            self.recordCommittedBox(box)
            let replaced = preview.route == .new || (preview.route == .merge(box) && preview.hasChanges)
            if replaced { self.refreshReplacedVault(box) }
            // A committed replacement invalidates the displayed contents even if the sheet closed.
            if self.presentation?.id != origin.id {
                if replaced, self.session == origin.session, self.session?.box.conflictsInCatalog(with: box) == true {
                    self.lockCurrent()
                }
                if self.store === store, self.selected?.id == box.id { self.notifyRevokedAccess(revokedTitles, box: box) }
            }
            return {
                if case .merge = preview.route, !preview.hasChanges {
                    self.select(box)
                    self.panel = nil
                    self.notify(L("「%@」已是最新。", box.name), severity: .success, autoDismissAfter: .seconds(5))
                    return
                }
                if self.selected == box { self.lockCurrent() }
                else { self.select(box) }
                if !revokedTitles.isEmpty {
                    self.notifyRevokedAccess(revokedTitles, box: box)
                } else {
                    self.notify(preview.conflicts > 0
                                ? L("已恢复「%@」。解锁后可在条目列表查看冲突。", box.name)
                                : L("已恢复「%@」，解锁后可查看条目。", box.name),
                                severity: preview.conflicts > 0 ? .warning : .success,
                                autoDismissAfter: preview.conflicts > 0 ? nil : .seconds(5))
                }
            }
        }
    }

    private func notifyRevokedAccess(_ titles: [String], box: Box) {
        guard !titles.isEmpty else { return }
        notify(L("「%@」中的条目已更新，需在此设备重新审批：%@", box.name, titles.joined(separator: " · ")),
               severity: .info, autoDismissAfter: .seconds(8))
    }

    func show(_ contents: VaultContents, session: Session, afterEdit: Bool = false, preservingToast: Bool = false) {
        self.session = session
        let previousHeads = heads
        heads = contents.heads
        #if os(macOS)
        if sockets != nil {
            let ids = Set((heads + previousHeads).filter { $0.value?.kind == .ssh }.map(\.item))
            let current = heads.filter { ids.contains($0.item) }
            if current != previousHeads.filter({ ids.contains($0.item) }) || sshIdentities.isEmpty {
                sshIdentities = VaultStore.sshAgentIdentities(current, boxName: session.box.name)
                if allowsOrdinarySSH { knownSSH[session.box] = VaultStore.sshCandidates(heads).map(\.publicOnly) }
                if sshIdentityFiles != nil { publishSSHIdentityFiles(for: session.box) }
            }
        }
        #endif
        deletedTitles = contents.deletedTitles
        unreadableRevisions = contents.unreadableRevisions
        unavailableRevisions = contents.unavailableRevisions
        unverifiedInventory = contents.unverifiedInventory
        credentialRefresh = contents.credentialRefresh
        if credentialRefresh != .current, let autoFillIssue {
            notify(autoFillIssue, severity: .warning)
        } else if !preservingToast { dismissToast() }
        refreshSystemIdentities()
        if afterEdit { syncAfterPersonalEdit(session) }
    }

    func recordAutoFillChange(published: Bool) {
        suggestionUpdate = UUID()
        credentialRefresh = .current
        suggestionsFailed = !published
    }

    @discardableResult
    func refreshSystemIdentities(
        publish: @escaping @Sendable (VaultStore) async throws -> Void = { try await $0.refreshSystemIdentities() }
    ) -> Task<Void, Never>? {
        guard !usesSampleStore, let store else { return nil }
        let request = UUID()
        suggestionUpdate = request
        return Task { [weak self] in
            let failed: Bool
            do { try await publish(store); failed = false }
            catch { failed = true }
            // A newer enrollment, revocation or lock owns the visible state.
            guard let self, self.suggestionUpdate == request else { return }
            self.suggestionsFailed = failed
        }
    }

    func syncAfterPersonalEdit(_ session: Session, perform: SyncExchange? = nil) {
        if case .synced = syncState { syncState = .idle }
        if cloudDomainEnabled { localSyncPending = session }
        scheduleCloudCheck(session, after: .seconds(2), perform: perform)
    }

    func monitorSyncConnectivity() {
        guard networkMonitor == nil else { return }
        let monitor = NWPathMonitor()
        networkMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            let available = path.status == .satisfied
            Task { @MainActor [weak self] in
                self?.updateSyncConnectivity(available)
            }
        }
        monitor.start(queue: DispatchQueue(label: "ZeroVault.SyncConnectivity"))
    }

    func updateSyncConnectivity(_ available: Bool) {
        let recovered = networkAvailable == false && available
        networkAvailable = available
        if recovered { checkCloudUpdates() }
    }

    func checkCloudUpdates(dueOnly: Bool = false) {
        nextPoll = nextPoll.filter { unlockedSessions[$0.key.box.id] == $0.key }
        for active in unlockedSessions.values where !dueOnly || (nextPoll[active] ?? .now) <= .now {
            if dueOnly && scheduledSync[active.box.id] != nil { continue }
            scheduleCloudCheck(active, after: .zero)
        }
    }

    private func scheduleCloudCheck(_ active: Session, after delay: Duration, perform: SyncExchange? = nil) {
        let id = active.box.id
        scheduledSync[id]?.cancel()
        scheduledSync[id] = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch { return }
            guard let self, !Task.isCancelled else { return }
            self.scheduledSync[id] = nil
            await self.synchronize(active, queueIfBusy: true, perform: perform)
        }
    }

    var unlockSelection: UnlockSelection {
        UnlockSelection(box: selected?.id, epoch: epoch, session: session)
    }

    private func unlockTarget(_ origin: UnlockSelection) -> Box? {
        guard origin == unlockSelection, session == nil, panel == nil else { return nil }
        return selected
    }

    func unlockDevice(_ origin: UnlockSelection, gate: UnlockGate,
                      localAuthAvailable: @escaping () -> Bool = { VaultStore.localAuthenticationAvailable },
                      updateGate: @escaping (UnlockGate) -> Void) {
        guard let box = unlockTarget(origin), gate.checkedBoxID == box.id, !gate.needsMasterConfirmation else { return }
        run(activity: .unlocking) { core in
            guard self.unlockTarget(origin) == box else { return {} }
            let session: Session
            do {
                session = try await core.unlockDevice(box, allowMacPassword: gate.allowsMacPassword)
            } catch {
                var updated = gate
                let notice = updated.handle(error, localAuthAvailable: localAuthAvailable())
                return {
                    guard self.unlockTarget(origin) == box else { return }
                    updateGate(updated)
                    self.error = notice
                }
            }
            return try await self.finishUnlock(session, for: origin, in: core)
        }
    }
    func unlock(_ origin: UnlockSelection, password: String) {
        guard let box = unlockTarget(origin) else { return }
        run(activity: .unlocking) { core in
            guard self.unlockTarget(origin) == box else { return {} }
            let session = try await core.unlock(box, password: password)
            return try await self.finishUnlock(session, for: origin, in: core)
        }
    }

    private func finishUnlock(_ session: Session, for origin: UnlockSelection, in core: VaultStore) async throws -> @MainActor () -> Void {
        do {
            try Task.checkCancellation()
            let contents = try await core.contents(session)
            guard !Task.isCancelled, unlockTarget(origin) == session.box else {
                await core.endSession(session)
                return {}
            }
            return { self.show(contents, session: session) }
        } catch {
            await core.endSession(session)
            throw error
        }
    }

    func reloadEntries() {
        guard let session else { return }
        run { core in
            let contents = try await core.contents(session)
            return { self.show(contents, session: session) }
        }
    }
    private var storedSyncStatus: VaultSyncState {
        if vaultSyncSummary?.remoteMissing == true { return .remoteMissing }
        return vaultSyncSummary?.enabled == false ? .paused : .idle
    }

    func refreshCloudDomain(_ active: Session) async {
        guard let store else { return }
        do {
            let summary = try await store.syncSummary(active.box)
            guard session == active else { return }
            cloudSyncEnabled = summary?.enabled ?? false
            vaultSyncBackend = summary?.backend
            vaultSyncSummary = summary
            localSyncPending = nil
            if summary?.enabled != true || summary?.backend != .cloudKit { pendingICloudUpdates.remove(active.box.id) }
            let hadSettingsError = vaultSyncSettingsError.map { syncState == .error(message: $0) } ?? false
            vaultSyncSettingsError = nil
            if (summary?.enabled == false && !syncState.needsAttention) || summary?.remoteMissing == true ||
                syncState == .remoteMissing || syncState == .paused || hadSettingsError {
                syncState = storedSyncStatus
            }
        } catch {
            guard session == active else { return }
            cloudSyncEnabled = nil
            vaultSyncBackend = nil
            vaultSyncSummary = nil
            let message = L("无法读取本箱的同步设置：%@", L(error))
            vaultSyncSettingsError = message
            syncState = .error(message: message)
        }
    }

    func finishCloudImport(_ box: Box, from source: VaultStore) async throws -> VaultSyncSummary? {
        guard store === source else { return nil }
        recordCommittedBox(box)
        refreshReplacedVault(box)
        if session?.box.conflictsInCatalog(with: box) == true { lockCurrent() }
        return try await source.syncSummary(box)
    }

    struct CloudCopyTarget: Identifiable {
        let id = UUID()
        let session: Session
        let accountGeneration: UUID
        let paused: VaultSyncSummary
    }

    var cloudCopyTarget: CloudCopyTarget? {
        guard !hasDamagedRevisions, let session, let paused = vaultSyncSummary, paused.canRemoveCloudCopy else { return nil }
        return CloudCopyTarget(session: session, accountGeneration: accountGeneration(for: paused.backend), paused: paused)
    }

    func matchesCloudCopy(_ target: CloudCopyTarget) -> Bool {
        !hasDamagedRevisions && session == target.session &&
            target.paused.bindingMatches(vaultSyncSummary) &&
            accountGeneration(for: target.paused.backend) == target.accountGeneration
    }

    func synchronizeForRemoval(_ target: CloudCopyTarget, perform: SyncExchange? = nil) async -> Bool {
        guard matchesCloudCopy(target), !target.paused.removalPending else { return false }
        let completed = await synchronize(target.session, backend: target.paused.backend,
                                          enable: !target.paused.enabled, manual: true, perform: perform,
                                          requiredEpoch: epoch, accountGeneration: target.accountGeneration)
        guard completed, case .synced = syncState, let refreshed = cloudCopyTarget,
              refreshed.session == target.session, refreshed.accountGeneration == target.accountGeneration,
              refreshed.paused.backend == target.paused.backend, refreshed.paused.enabled,
              !refreshed.paused.hasDeferredRevisions, !refreshed.paused.removalPending else { return false }
        return true
    }

    func inspectCloudCopy(_ target: CloudCopyTarget) async throws -> CloudCopyInventory {
        guard matchesCloudCopy(target) else { throw VaultError.changed }
        switch target.paused.backend {
        case .cloudKit:
            guard let cloud else { throw VaultSyncError.configuration }
            return try await cloud.inspectPersonalCopy(target.session, reviewed: target.paused)
        case .googleDrive:
            guard let googleDrive else { throw VaultSyncError.configuration }
            return try await googleDrive.inspectPersonalCopy(target.session, reviewed: target.paused)
        }
    }

    func removeCloudCopy(_ target: CloudCopyTarget, password: String, inventory: CloudCopyInventory) async throws {
        guard removingCopy == nil, matchesCloudCopy(target), recordActivity() else { throw VaultError.changed }
        removingCopy = target
        defer { removingCopy = nil }
        let id = target.session.box.id
        if syncWriters[id] != nil {
            await withCheckedContinuation { drainingSync[id] = $0 }
        }
        guard matchesCloudCopy(target), !Task.isCancelled else { throw VaultError.changed }
        let result: CloudCopyRecovery
        do {
            switch target.paused.backend {
            case .cloudKit:
                guard let cloud else { throw VaultSyncError.configuration }
                result = try await cloud.deletePersonalCopy(target.session, reviewed: target.paused, password: password, inventory: inventory)
            case .googleDrive:
                guard let googleDrive else { throw VaultSyncError.configuration }
                result = try await googleDrive.deletePersonalCopy(target.session, reviewed: target.paused, password: password, inventory: inventory)
            }
        } catch {
            if session == target.session {
                await refreshCloudDomain(target.session)
                if vaultSyncSummary?.removalPending == true { scheduleCloudCheck(target.session, after: .seconds(2)) }
            }
            throw error
        }
        guard removingCopy?.id == target.id, session == target.session,
              accountGeneration(for: target.paused.backend) == target.accountGeneration else { throw VaultError.changed }
        cloudCopyRecovery = result
        syncState = .idle
        await refreshCloudDomain(target.session)
        guard session == target.session, removingCopy?.id == target.id, vaultSyncSettingsError == nil else { throw VaultError.changed }
    }

    // Reserve one writer per vault and one network round per backend. Waiting
    // sessions never hold the store actor or block local edits.
    private func cancelQueuedSync(for session: Session, foregroundOnly: Bool = false) {
        let cancelled = syncQueue.filter { $0.session == session && (!foregroundOnly || $0.foregroundOnly) }
        syncQueue.removeAll { $0.session == session && (!foregroundOnly || $0.foregroundOnly) }
        for request in cancelled { request.resume.resume(returning: false) }
    }

    private func releaseSyncWriter(_ id: UUID) {
        syncWriters[id] = nil
        drainingSync.removeValue(forKey: id)?.resume()
        while let index = syncQueue.firstIndex(where: {
            syncWriters[$0.session.box.id] == nil && !hasSyncWriter($0.backend)
        }) {
            let next = syncQueue.remove(at: index)
            syncWriters[next.session.box.id] = [next.backend]
            next.resume.resume(returning: true)
        }
    }

    func receiveCloudChange(zone: String?, perform: SyncExchange? = nil) async {
        guard let active = unlockedSessions.values.first(where: { zone == "ZeroVault1-" + $0.box.id.uuidString }) else {
            await refreshICloudAccount()
            return
        }
        await synchronize(active, backend: .cloudKit, queueIfBusy: true, perform: perform)
    }

    private func reconcileCloudCopy(_ active: Session, summary: VaultSyncSummary) async throws -> CloudCopyRecovery {
        switch summary.backend {
        case .cloudKit:
            guard let cloud else { throw VaultSyncError.configuration }
            return try await cloud.recoverPersonalCopy(active, reviewed: summary)
        case .googleDrive:
            guard let googleDrive else { throw VaultSyncError.configuration }
            return try await googleDrive.recoverPersonalCopy(active, reviewed: summary)
        }
    }

    func cancelCloudCopyRemoval(_ target: CloudCopyTarget, stopChangedRemoval: Bool = false) async throws {
        guard removingCopy == nil, matchesCloudCopy(target), recordActivity() else { throw VaultError.changed }
        removingCopy = target
        defer { removingCopy = nil }
        let id = target.session.box.id
        if syncWriters[id] != nil {
            await withCheckedContinuation { drainingSync[id] = $0 }
        }
        guard matchesCloudCopy(target), !Task.isCancelled else { throw VaultError.changed }
        switch target.paused.backend {
        case .cloudKit:
            guard let cloud else { throw VaultSyncError.configuration }
            try await cloud.cancelPersonalCopyRemoval(target.session, reviewed: target.paused,
                                                     stopChangedRemoval: stopChangedRemoval, accountGeneration: target.accountGeneration)
        case .googleDrive:
            guard let googleDrive else { throw VaultSyncError.configuration }
            try await googleDrive.cancelPersonalCopyRemoval(target.session, reviewed: target.paused,
                                                           stopChangedRemoval: stopChangedRemoval, accountGeneration: target.accountGeneration)
        }
        guard removingCopy?.id == target.id, session == target.session,
              accountGeneration(for: target.paused.backend) == target.accountGeneration else { throw VaultError.changed }
        cloudCopyRecovery = nil
        syncState = .paused
        await refreshCloudDomain(target.session)
    }

    func migrateSync(_ active: Session, from source: SyncBackendKind, to target: SyncBackendKind,
                     cancel: Bool = false) async {
        let id = active.box.id
        guard session == active, let store, let cloud, let googleDrive, !cloudBusy,
              removingCopy == nil,
              syncWriters[id] == nil,
              !hasSyncWriter(source),
              !hasSyncWriter(target),
              syncAvailabilityIssue(for: source) == nil,
              syncAvailabilityIssue(for: target) == nil else { return }
        syncWriters[id] = [source, target]
        syncState = .syncing(vaultName: active.box.name)
        defer { releaseSyncWriter(id) }
        await runMigration(active, store: store) {
            switch (source, target, cancel) {
            case (.cloudKit, .googleDrive, false): try await googleDrive.migrate(active, from: cloud)
            case (.googleDrive, .cloudKit, false): try await cloud.migrate(active, from: googleDrive)
            case (.cloudKit, .googleDrive, true): try await googleDrive.cancelMigration(active, from: cloud)
            case (.googleDrive, .cloudKit, true): try await cloud.cancelMigration(active, from: googleDrive)
            default: throw VaultSyncError.migration
            }
        }
    }

    func runMigration(_ active: Session, store: VaultStore,
                      perform: () async throws -> Void) async {
        // A source merge can commit revocations before a later network step fails.
        var revoked: [String] = []
        defer {
            if self.store === store, unlockedSessions[active.box.id] == active, !active.isExpired {
                notifyRevokedAccess(revoked, box: active.box)
            }
        }
        do {
            try await perform()
            revoked = await store.takeRevisionAccessNotice(for: active)
            guard self.store === store, unlockedSessions[active.box.id] == active, !active.isExpired else { return }
            if await applyPendingNameIfSafe(active) { return }
            guard session == active else { return }
            let contents = try await store.contents(active)
            guard session == active else { return }
            show(contents, session: active)
            syncState = .synced(vaultName: active.box.name)
        } catch {
            revoked += await store.takeRevisionAccessNotice(for: active)
            guard self.store === store, session == active else { return }
            applySyncError(error, for: active)
        }
        await refreshCloudDomain(active)
    }

    typealias SyncExchange = @MainActor (Session, SyncBackendKind, Bool, PasswordChoice) async throws -> Void

    private func exchange(_ active: Session, _ target: SyncBackendKind, _ enable: Bool, _ choice: PasswordChoice,
                          generation: UUID) async throws {
        switch target {
        case .cloudKit:
            guard let cloud else { throw VaultSyncError.configuration }
            try await cloud.synchronize(active, enable: enable, passwordChoice: choice, accountGeneration: generation)
        case .googleDrive:
            guard let googleDrive else { throw VaultSyncError.configuration }
            try await googleDrive.synchronize(active, enable: enable, passwordChoice: choice, accountGeneration: generation)
        }
    }

    #if os(macOS)
    private var deferredRename: Session?
    #endif

    private func applyPendingNameIfSafe(_ active: Session) async -> Bool {
        guard let store, unlockedSessions[active.box.id] == active, !active.isExpired else { return false }
        if session == active {
            #if os(macOS)
            if showingSharedVaults {
                deferredRename = active
                return false
            }
            #endif
            guard panel == nil, historyTarget == nil, !exporting, !busy else { return false }
        }
        do {
            guard let replacement = try await store.applySyncedName(active) else { return false }
            #if os(macOS)
            forgetSSH(active.box)
            #endif
            lockSession(active)
            recordCommittedBox(replacement)
            notify(L("「%@」已更名为「%@」，请重新解锁。", active.box.name, replacement.name), severity: .success)
            return true
        } catch {
            if !active.isExpired { notify(L("条目已同步，保险箱改名待处理。%@", L(error)), severity: .warning) }
            return false
        }
    }

    @discardableResult
    func synchronize(_ active: Session, backend: SyncBackendKind? = nil, enable: Bool = false,
                     choice: PasswordChoice = .automatic, queueIfBusy: Bool = false, manual: Bool = false,
                     perform: SyncExchange? = nil, requiredEpoch: UUID? = nil, accountGeneration expected: UUID? = nil) async -> Bool {
        let id = active.box.id
        guard let store, unlockedSessions[id] == active, removingCopy?.session.box.id != id else { return false }
        guard manual || perform != nil || networkAvailable != false else { return false }
        let pauseEpoch = syncPauseEpochs[id]

        func allowed() -> Bool {
            guard !Task.isCancelled, !active.isExpired, unlockedSessions[id] == active,
                  syncPauseEpochs[id] == pauseEpoch else { return false }
            if let requiredEpoch, requiredEpoch != epoch || session != active { return false }
            if session == active { return !hasDamagedRevisions && (manual || syncState.allowsAutomaticSync) }
            guard !enable, !manual, case .automatic = choice else { return false }
            return backgroundSyncStates[active]?.status.allowsAutomaticSync != false
        }
        // Capture both before the store hop. A queued round must not follow an account change.
        let iCloudGeneration = accountGeneration(for: .cloudKit)
        let driveGeneration = accountGeneration(for: .googleDrive)
        let target: SyncBackendKind
        var recovery: VaultSyncSummary?
        if enable {
            target = backend ?? selectedSyncBackend
        } else {
            do {
                guard let summary = try await store.syncSummary(active.box), !summary.remoteMissing,
                      summary.enabled || summary.removalPending else {
                    if session == active { await refreshCloudDomain(active) }
                    return false
                }
                guard backend == nil || backend == summary.backend else { return false }
                target = summary.backend
                if summary.removalPending { recovery = summary }
            } catch {
                if session == active { await refreshCloudDomain(active) }
                return false
            }
        }
        func mayCheck() -> Bool {
            if recovery != nil && session == active && syncState == .paused { return true }
            return allowed()
        }
        guard mayCheck(), perform != nil || syncAvailabilityIssue(for: target) == nil,
              removingCopy?.session.box.id != id else { return false }
        let generation = target == .cloudKit ? iCloudGeneration : driveGeneration
        guard expected == nil || generation == expected else { return false }
        func valid() -> Bool {
            !Task.isCancelled && !active.isExpired && unlockedSessions[id] == active && accountGeneration(for: target) == generation &&
                syncPauseEpochs[id] == pauseEpoch && (requiredEpoch == nil || (requiredEpoch == epoch && session == active))
        }
        if syncWriters[id] != nil || hasSyncWriter(target) {
            guard (syncWriters[id] == nil || queueIfBusy || manual),
                  !syncQueue.contains(where: { $0.session == active }) else { return false }
            let reserved = await withCheckedContinuation { syncQueue.append((active, target, requiredEpoch != nil, $0)) }
            guard reserved else { return false }
        } else {
            syncWriters[id] = [target]
        }
        defer { releaseSyncWriter(id) }
        guard valid(), mayCheck(), removingCopy?.session.box.id != id else { return false }
        if !enable && recovery == nil {
            do {
                guard try await store.syncSummary(active.box)?.enabled == true, valid(), allowed() else { return false }
            } catch {
                if valid() { applySyncError(error, for: active) }
                return false
            }
        }
        if !manual, let deadline = retryAfter[target], deadline > .now {
            if scheduledSync[id] == nil {
                scheduleCloudCheck(active, after: ContinuousClock.now.duration(to: deadline), perform: perform)
            }
            return false
        }
        nextPoll[active] = .now + .seconds(target == .googleDrive ? 300 : 60)
        if let recovery {
            do {
                let result = try await reconcileCloudCopy(active, summary: recovery)
                retryAfter[target] = nil
                retryDelay[target] = nil
                guard valid(), session == active else { return false }
                cloudCopyRecovery = result
                syncState = result == .removed ? .idle : .paused
                await refreshCloudDomain(active)
            } catch {
                guard valid() else { return false }
                let kind = SyncErrorKind(error: error)
                if kind == .retryable || kind == .offline { deferCloudRetry(active, target: target, error: error) }
                else if session == active { applySyncError(error, for: active) }
            }
            return false
        }
        if session == active {
            syncState = .syncing(vaultName: active.box.name)
            dismissedSyncAlert = nil
        }
        var completed = false
        var revokedTitles: [String] = []
        defer {
            if self.store === store, unlockedSessions[id] == active, !active.isExpired {
                notifyRevokedAccess(revokedTitles, box: active.box)
            }
        }
        do {
            if let perform { try await perform(active, target, enable, choice) }
            else { try await exchange(active, target, enable, choice, generation: generation) }
            revokedTitles = await store.takeRevisionAccessNotice(for: active)
            guard valid() else { return false }
            retryDelay[target] = nil
            retryAfter[target] = nil
            if target == .cloudKit {
                pendingICloudUpdates.remove(id)
                if perform == nil && !UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") {
                    UserDefaults.standard.set(true, forKey: "CloudNotificationsEnabled")
                    registerCloudNotifications()
                }
            }
            if await applyPendingNameIfSafe(active) { return false }
            guard valid() else { return false }
            let status: VaultSyncState = syncQueue.contains { $0.session == active } ? .idle : .synced(vaultName: active.box.name)
            if session != active {
                let index = await store.refreshCredentialIndex(active)
                guard valid() else { return false }
                refreshSystemIdentities()
                #if os(macOS)
                if let listener = sockets, !disabledSSH.contains(id), session != active {
                    let routes = try await store.sshDirectory([id: active], known: [:], disabled: [], selection: nil)
                    guard valid() else { return false }
                    if sockets === listener, !disabledSSH.contains(id), session != active {
                        knownSSH[active.box] = routes.entries[active.box]?.map(\.publicOnly)
                        if filesByBox[id] != nil {
                            publishSSHIdentityFiles(for: active.box, identities: routes.uniqueIdentities(for: active.box))
                        }
                    }
                }
                #endif
                if session != active {
                    backgroundSyncStates[active] = (target, status)
                    if index != .current {
                        notify(L("「%@」的自动填充索引更新失败。切换到该箱重试。", active.box.name), severity: .warning)
                    }
                    return false
                }
            }
            let previous = heads
            let contents = try await store.contents(active)
            guard valid(), session == active else { return false }
            if heads == previous { show(contents, session: active, preservingToast: true) }
            completed = true
            syncState = status
            if enable, selectedSyncBackend != target { selectedSyncBackend = target }
        } catch {
            revokedTitles += await store.takeRevisionAccessNotice(for: active)
            guard valid() else { return false }
            let kind = SyncErrorKind(error: error)
            if kind == .retryable || kind == .offline { deferCloudRetry(active, target: target, error: error, perform: perform) }
            switch error {
            case VaultError.invalid, VaultError.authentication:
                lockSession(active)
                return false
            default: break
            }
            guard session == active else { backgroundSyncStates[active] = (target, .failure(error)); return false }
            applySyncError(error, for: active)
        }
        await refreshCloudDomain(active)
        return completed && valid()
    }

    private func deferCloudRetry(_ active: Session, target: SyncBackendKind, error: Error, perform: SyncExchange? = nil) {
        let exponential = min(300, (retryDelay[target] ?? 2) * 2)
        retryDelay[target] = exponential
        let requested: Double
        if case VaultSyncError.retryAfter(let seconds) = error { requested = seconds }
        else { requested = (error as? CKError)?.retryAfterSeconds ?? 0 }
        let delay = Duration.seconds(max(Double(exponential), min(3600, requested)))
        retryAfter[target] = .now + delay
        scheduleCloudCheck(active, after: delay, perform: perform)
    }
    static let lockIntervals = Session.lockIntervals
    var autoLockMinutes: Int {
        get {
            guard let selected else { return 5 }
            return Session.autoLockMinutes(for: selected)
        }
        set {
            guard let selected, Self.lockIntervals.contains(newValue), recordActivity() else { return }
            objectWillChange.send()
            UserDefaults.standard.set(newValue, forKey: "LockMinutes." + selected.id.uuidString)
            session?.recordUserActivity()
        }
    }
    func showHistory(for item: UUID, session: Session) {
        guard self.session == session, panel == nil, !busy, recordActivity() else { return }
        itemID = item
        historyTarget = VersionHistoryTarget(session: session, item: item)
    }

    func applyVersion(_ choice: VersionChoice, to target: VersionHistoryTarget) async throws -> Bool {
        guard let store, historyTarget?.id == target.id, session == target.session,
              itemID == target.item, canModifyEntries, recordActivity() else { return false }
        let started = epoch
        activity = .working
        defer { if epoch == started { activity = nil } }
        try await store.restoreVersion(choice.revision.id, of: target.item, currentHeads: choice.heads,
                                       keepingDeletion: choice.revision.isDeleted, session: target.session)
        let contents = try? await store.contents(target.session)
        guard epoch == started, !lockIfExpired(), finishEntryEdit(contents, session: target.session) else { return false }
        return historyTarget?.id == target.id
    }

    // A refresh failure after commit must never offer the same write again.
    func runEntryEdit(session: Session, write: @escaping @MainActor (VaultStore) async throws -> Void,
                      onSuccess: @escaping @MainActor () -> Void = {}) {
        guard self.session == session else { return }
        let origin = presentation?.id
        run { store in
            guard self.presentation?.id == origin, self.session == session else { return {} }
            try await write(store)
            let contents = try? await store.contents(session)
            return {
                if self.finishEntryEdit(contents, session: session), self.presentation?.id == origin { onSuccess() }
            }
        }
    }

    func finishEntryEdit(_ contents: VaultContents?, session: Session) -> Bool {
        guard self.session == session else { return false }
        guard let contents else {
            lockCurrent()
            notify(L("版本已保存。请重新解锁以读取最新条目。"), severity: .warning)
            return false
        }
        show(contents, session: session, afterEdit: true)
        return true
    }

    private func currentVersions(_ target: EntryActionTarget) -> [Revision]? {
        guard session == target.session, panel == nil, historyTarget == nil,
              var versions = allGroups.first(where: { $0.item == target.item })?.versions,
              Set(versions.map(\.id)) == target.heads,
              let index = versions.firstIndex(where: { $0.id == target.revision && $0.value != nil }) else { return nil }
        if index != 0 { versions.insert(versions.remove(at: index), at: 0) }
        return versions
    }

    func canRevealDetail(_ target: EntryActionTarget) -> Bool {
        itemID == target.item && currentVersions(target) != nil && !lockIfExpired()
    }

    func editEntry(_ target: EntryActionTarget) {
        guard canModifyEntries, let versions = currentVersions(target), recordActivity(),
              let first = versions.first, let entry = first.value else { return }
        let needsAuthorization = entry.kind == .hardware || (entry.kind == .seed && entry.walletAddresses == nil)
        guard needsAuthorization else {
            panel = .edit(target.item, versions)
            return
        }

        let selection = itemID
        func current() -> [Revision]? {
            !hasDamagedRevisions && itemID == selection ? currentVersions(target) : nil
        }
        run { store in
            guard current() != nil else { return {} }
            do { _ = try await store.revealProtected(first, session: target.session) }
            catch {
                guard current() != nil else { return {} }
                throw error
            }
            return {
                guard let versions = current() else { return }
                self.panel = .edit(target.item, versions)
            }
        }
    }

    func keepDeletion(_ revision: Revision, among versions: [Revision], session: Session) {
        guard canModifyEntries, self.session == session, revision.value == nil,
              versions.count > 1, !versions.isDeletedItem else { return }
        let parents = Set(versions.map(\.id))
        runEntryEdit(session: session) { store in
            try await store.restoreVersion(revision.id, of: revision.item, currentHeads: parents,
                                           keepingDeletion: true, session: session)
        }
    }

    func toggleFavorite(_ target: EntryActionTarget) {
        guard canModifyEntries, target.heads.count == 1, var entry = currentVersions(target)?.first?.value else { return }
        entry.isFavorite.toggle()
        let updated = entry
        runEntryEdit(session: target.session) { store in
            try await store.save(updated, item: target.item, parents: target.heads, session: target.session)
        }
    }

    #if os(macOS)
    func deleteEntry(_ target: EntryActionTarget) {
        guard canModifyEntries, target.heads.count == 1, currentVersions(target) != nil else { return }
        runEntryEdit(session: target.session) { store in
            try await store.save(nil, item: target.item, parents: target.heads, session: target.session)
        }
    }
    #endif

    // Input may arrive before a delayed timer after the app resumes.
    @discardableResult
    func recordActivity(at now: ContinuousClock.Instant = .now) -> Bool {
        guard !lockIfExpired(at: now) else { return false }
        if let session, !session.recordUserActivity() {
            lockCurrent()
            return false
        }
        lastActivity = now
        return true
    }

    private var pendingProviderImportTask: Task<Void, Never>?

    private func importPendingProviderEntries() {
        guard let store, pendingProviderImportTask == nil, !unlockedSessions.isEmpty else { return }
        let sessions = Array(unlockedSessions.values)
        pendingProviderImportTask = Task { [weak self] in
            guard let self else { return }
            defer { self.pendingProviderImportTask = nil }
            for active in sessions {
                guard self.store === store, self.unlockedSessions[active.box.id] == active,
                      (try? await store.hasPendingProviderEntries(active)) == true else { continue }
                if self.session == active {
                    guard let contents = try? await store.contents(active),
                          self.store === store, self.session == active else { continue }
                    self.show(contents, session: active, preservingToast: true)
                } else {
                    _ = await store.refreshCredentialIndex(active)
                }
                await self.synchronize(active, queueIfBusy: true)
            }
        }
    }

    func tick() {
        for value in backgroundSessions.values where value.isExpired { lockSession(value) }
        if !lockIfExpired(), session?.isExpired == true { lockCurrent() }
        if let store { Task { await store.expireIdleSessions() } }
        importPendingProviderEntries()
    }

    func lockIfExpired(at now: ContinuousClock.Instant = .now) -> Bool {
        guard session != nil || panel != nil || busy,
              lastActivity.duration(to: now) >= .seconds(autoLockMinutes * 60) else { return false }
        lockCurrent()
        return true
    }
    static func isDeleted(_ versions: [Revision]) -> Bool {
        !versions.isEmpty && versions.allSatisfy { $0.value == nil }
    }

    var deletedCount: Int { allGroups.count - groups.count }
    private(set) var groups: [(item: UUID, versions: [Revision])] = []
    private(set) var availableTags: [String] = []
    private(set) var allGroups: [(item: UUID, versions: [Revision])] = []

    private static func grouped(_ heads: [Revision]) -> [(item: UUID, versions: [Revision])] {
        Dictionary(grouping: heads, by: \.item)
            .map { (item: $0.key, versions: $0.value) }
            .sorted { lhs, rhs in
                let left = lhs.versions.first?.value, right = rhs.versions.first?.value
                #if os(macOS)
                let leftOrder = left?.libraryOrder ?? Int.max, rightOrder = right?.libraryOrder ?? Int.max
                if leftOrder != rightOrder { return leftOrder < rightOrder }
                #endif
                return (left?.title ?? "", lhs.item.uuidString) < (right?.title ?? "", rhs.item.uuidString)
            }
    }
}
