import SwiftUI
import AuthenticationServices
import Combine
import CryptoKit
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

extension ContinuousClock.Instant {
    func secondsRemaining(at now: Self) -> Int {
        let remaining = now.duration(to: self).components
        return max(0, Int(remaining.seconds) + (remaining.attoseconds > 0 ? 1 : 0))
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
    var shortE2EETitle: String { self == .googleDrive ? "Drive E2EE" : "CloudKit E2EE" }
    var e2eeTitle: String { self == .googleDrive ? "Google Drive E2EE" : "iCloud CloudKit E2EE" }
    var symbol: String { self == .googleDrive ? "externaldrive.badge.icloud" : "icloud" }
}

struct GoogleDriveBuildConfiguration {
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
        case .error(_, let kind): kind == .retryable
        case .paused, .passwordConflict, .remoteMissing, .unsupportedFormat: false
        }
    }

    var passwordReview: SyncPasswordConflict? {
        if case .passwordConflict(let conflict) = self { return conflict }
        return nil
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
        case .passwordConflict, .remoteMissing, .unsupportedFormat, .error: true
        default: false
        }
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

@MainActor final class VaultWorkspace: ObservableObject {
    @Published var boxes: [Box] = []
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
        didSet { if oldValue && !showingSharedVaults { sharedVaults.close() } }
    }
    #endif
    // A detail can be closed and reopened before SwiftUI processes a change.
    // Invalidate old actions synchronously, without retaining a copy of the entry.
    private(set) var detailID = UUID()
    @Published var session: Session? {
        didSet {
            guard session != oldValue else { return }
            detailID = UUID()
            if let presentation, presentation.session != session { panel = nil }
            historyTarget = nil
            if clipboardChange != nil { clearClipboard() }
            #if os(macOS)
            if let session, !cliBusy, case .unlock(_, let id) = cliPrompt, session.box == selected {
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
            runningSync = nil
            pendingEditSync = nil
            cloudSyncEnabled = nil
            vaultSyncBackend = nil
            vaultSyncSummary = nil
            vaultSyncSettingsError = nil
            syncState = .idle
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
            groups = allGroups.filter { $0.versions.count > 1 || $0.versions.first?.value != nil }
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
        didSet { if oldValue != itemID { detailID = UUID(); historyTarget = nil } }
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
    @Published private var runningSync: (id: UUID, backend: SyncBackendKind)?
    var cloudBusy: Bool { runningSync != nil }
    private var pendingEditSync: Session?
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
    @Published private(set) var iCloudAccountSummary: String?
    @Published private(set) var iCloudAccountError: String?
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

    var syncStatusText: String? {
        switch syncState {
        case .idle: nil
        case .syncing(let name): L("正在同步「%@」", name)
        case .synced(let name): L("已同步「%@」", name)
        case .paused: L("本箱已暂停同步")
        case .passwordConflict(let conflict): L(VaultSyncError.passwords(conflict))
        case .remoteMissing: L("云端副本已丢失，本箱同步已暂停。")
        case .unsupportedFormat(let issue): L(issue)
        case .error(let message, _): message
        }
    }

    var cloudConnectionStatus: String {
        switch activeSyncBackend {
        case .cloudKit:
            guard cloud != nil else { return cloudConfigurationInvalid ? L("容器配置无效") : L("尚未配置") }
        case .googleDrive:
            guard googleDrive != nil else { return L("尚未配置") }
            guard googleDriveSignedIn else { return L("需要登录 Google 账号") }
        }
        guard session != nil else { return L("保险箱已锁定") }
        if hasDamagedRevisions { return L("本机历史不完整") }
        if let syncStatusText { return syncStatusText }
        guard let cloudSyncEnabled else { return L("同步设置待确认") }
        return cloudSyncEnabled ? L("E2EE 已启用") : L("本箱未启用同步")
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
    var approvalBiometricStatus: () -> DeviceBiometricsStatus = { VaultStore.biometricStatus }
    @Published var sshBiometricProblem: String?

    func checkSSHBiometrics(_ request: SSHAgentRequest) {
        guard sshPresentedID == request.id, !approvingSSH else { return }
        let problem = request.requiresBiometrics ? approvalBiometricStatus().approvalProblem : nil
        if problem != sshBiometricProblem { sshBiometricProblem = problem }
    }

    private var sshSocketID: UUID?
    private var sshIdentities: [SSHAgentIdentity] = []
    var hasSkippedSSHKeys: Bool {
        guard sockets != nil, session != nil else { return false }
        let listed = Set(sshIdentities.map(\.item))
        return heads.contains { $0.value?.kind == .ssh && !listed.contains($0.item) }
    }

    @Published private(set) var sshIdentityFiles: [UUID: SSHIdentityFilePaths]?
    @Published private(set) var sshIdentityFilesError: String?
    @Published private var sshKnownHosts: String?
    var hasSSHKnownHosts: Bool { sshKnownHosts != nil }
    private var sshWaiters: [UUID: CheckedContinuation<Session, Error>] = [:]
    private var sshTimeouts: [UUID: Task<Void, Never>] = [:]
    @Published private(set) var sshPresentedID: UUID?
    private let inbox = ApprovalInboxPresenter()
    private(set) var approvalDeadlines: [UUID: ContinuousClock.Instant] = [:]
    var pendingApprovalCount: Int { sshRequests.count + (cliPrompt == nil ? 0 : 1) }

    func showApprovalInbox() {
        guard desktopCanPromptSSH, pendingApprovalCount > 0 else { return }
        if pendingApprovalCount == 1 {
            if let prompt = cliPrompt { focusCLI(prompt); return }
            if let request = sshRequests.first, sshSigningID == nil {
                presentSSHRequest(request)
                return
            }
        }
        inbox.show(model: self, expanded: true)
    }

    func hideApprovalInbox() { inbox.hide() }

    private func currentCLI(_ prompt: CLIPrompt, at now: ContinuousClock.Instant = .now) -> CLIPrompt? {
        guard let current = cliPrompt, current.id == prompt.id else { return nil }
        guard isPending(current.id, at: now) else {
            finishCLI(current.id, result: .failure(CLIError.timedOut))
            return nil
        }
        return current
    }

    func focusCLI(_ prompt: CLIPrompt, at now: ContinuousClock.Instant = .now) {
        guard desktopCanPromptSSH, let current = currentCLI(prompt, at: now) else { return }
        inbox.hide()
        cliPresenter.show(model: self, prompt: current)
    }

    private func isPending(_ id: UUID, at now: ContinuousClock.Instant = .now) -> Bool {
        guard let deadline = approvalDeadlines[id] else { return false }
        return now < deadline
    }

    private func startApprovalTimer(_ id: UUID, expire: @escaping @MainActor (VaultWorkspace) -> Void) -> Task<Void, Never> {
        let deadline = ContinuousClock.now.advanced(by: .seconds(45))
        approvalDeadlines[id] = deadline
        return Task { [weak self] in
            do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
            if let self { expire(self) }
        }
    }

    @Published private(set) var sshSigningID: UUID?
    private var sshApprovalTask: Task<Void, Never>?
    private var sshPanel: NSPanel?
    @Published var sshSetupSession: Session?
    var openSSHSetupWindow: (() -> Void)?
    @Published private(set) var cliPrompt: CLIPrompt?
    @Published private(set) var cliPromptError: String?
    @Published private(set) var cliBusy = false
    private var cliContinuation: CheckedContinuation<CLIPrompt.Answer, Error>?
    private var cliTimeout: Task<Void, Never>?
    private var cliUnlockTask: Task<Void, Never>?
    private let cliPresenter: CLIApprovalPresenter
    private var screenLocked = false
    private var sleeping = false
    private var desktopSessionActive = true
    private var desktopCanPromptSSH: Bool { !screenLocked && !sleeping && desktopSessionActive }
    private var desktopNotifications: [AnyCancellable] = []
    private var autoLockTimer: AnyCancellable?

    func startSockets(directory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("zv")) {
        guard sockets == nil, let session, let store else { return }
        do {
            let box = session.box, id = UUID()
            let identities = VaultStore.sshAgentIdentities(heads, boxName: box.name)
            sockets = try DeveloperSockets(directory: directory, trustedCLIHashes: BundledCLIIdentity.cdHashes,
                                           store: store, sshReply: { [weak self] packet, peer in
                guard let self else { throw VaultError.locked }
                return try await self.sshReply(packet, peer: peer, box: box, socketID: id)
            }, cli: cliHost(socketID: id, box: box))
            sshSocketID = id
            sshIdentities = identities
        } catch { self.error = L(error) }
    }

    func stopSockets() {
        sockets?.stop()
        sockets = nil
        sshSocketID = nil
        sshIdentities = []
        sshIdentityFiles = nil
        sshIdentityFilesError = nil
        sshKnownHosts = nil
        cancelSSHRequests()
    }

    func clearSSHKnownHosts() { sshKnownHosts = nil }

    func loadSSHKnownHosts(_ url: URL, for session: Session, agent: DeveloperSockets) throws {
        guard self.session == session, sockets === agent else { throw VaultError.locked }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        sshKnownHosts = try SSHRequestPurpose.readKnownHosts(from: url)
    }

    func setSSHIdentityFilesEnabled(_ enabled: Bool) {
        guard let sockets, let session else { return }
        sshIdentityFilesError = nil
        if enabled {
            publishSSHIdentityFiles(for: session.box)
        } else {
            do {
                try sockets.clearSSHIdentityFiles()
                sshIdentityFiles = nil
            } catch { sshIdentityFilesError = L("无法清除 OpenSSH 选钥文件。") }
        }
    }

    private func publishSSHIdentityFiles(for box: Box) {
        guard let sockets else { return }
        do {
            sshIdentityFiles = try sockets.publishSSHIdentityFiles(sshIdentities, for: box)
            sshIdentityFilesError = nil
        } catch {
            try? sockets.clearSSHIdentityFiles()
            sshIdentityFiles = nil
            sshIdentityFilesError = L("无法更新 OpenSSH 选钥文件。")
        }
    }

    private func sshSession(socketID: UUID, box: Box) -> Session? {
        guard sshSocketID == socketID, selected == box, session?.box == box, !lockIfExpired() else { return nil }
        return session
    }

    private func sshReply(_ packet: Data, peer: SSHAgentPeer, box: Box, socketID: UUID) async throws -> Data {
        guard sshSocketID == socketID, selected == box, let store, !lockIfExpired() else { throw VaultError.locked }
        let id = UUID()
        let signs = packet.first == 13
        let inForeground = signs &&
            peer.isForeground(applicationPID: NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0)
        let applicationName = signs ? peer.processAncestry.lazy.compactMap {
            NSRunningApplication(processIdentifier: $0)?.localizedName
        }.first : nil
        do {
            let reply = try await store.agentReply(packet, box: box, identities: sshIdentities, peer: peer.identifier,
                                              revealComments: session?.box == box, id: id,
                                              applicationName: applicationName, knownHosts: sshKnownHosts, selection: peer.selection) { [weak self] request in
                guard let self else { throw VaultError.locked }
                if peer.initiatedByVault, let session = await self.sshSession(socketID: socketID, box: box) {
                    return session
                }
                return try await self.waitForSSHApproval(request, socketID: socketID, foreground: inForeground)
            }
            if sshSigningID == id { closeSSHPanel() }
            return reply
        } catch {
            if sshSigningID == id {
                sshSigningID = nil
                let result = SSHSigningEvent.Result(error: error)
                showSSHStatus(failure: result.sshFailureMessage)
            }
            throw error
        }
    }

    private func waitForSSHApproval(_ request: SSHAgentRequest, socketID: UUID, foreground: Bool) async throws -> Session {
        guard sshSocketID == socketID, selected == request.box else { throw VaultError.locked }
        guard sshWaiters.count < 4 else { throw ApprovalError.queueFull }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                sshWaiters[request.id] = continuation
                sshTimeouts[request.id] = startApprovalTimer(request.id) {
                    $0.finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.timedOut))
                }
                sshRequests.append(request)
                if foreground, sshPresentedID == nil, cliPrompt == nil { presentSSHRequest(request) }
                if desktopCanPromptSSH, sshPresentedID != request.id {
                    inbox.show(model: self, expanded: false)
                }
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.finishSSHRequest(request.id, result: .failure(CancellationError())) }
        }
    }

    func presentSSHRequest(_ request: SSHAgentRequest) {
        guard desktopCanPromptSSH, sshPresentedID == nil || sshPresentedID == request.id, sshSigningID == nil,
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
        closeSSHPanel()
        sshPresentedID = request.id
        checkSSHBiometrics(request)
        sshApprovalError = nil
        let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 440, height: 344),
                             styleMask: [.titled], backing: .buffered, defer: false)
        window.title = L("SSH 签名请求")
        let controller = NSHostingController(rootView: SSHApprovalView(model: self, request: request))
        window.contentViewController = controller
        window.setContentSize(controller.view.fittingSize)
        window.isReleasedWhenClosed = false
        window.hidesOnDeactivate = false
        window.center()
        sshPanel = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func rejectSSHRequest(_ request: SSHAgentRequest, at now: ContinuousClock.Instant = .now) {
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
        guard recordActivity() else { return }
        checkSSHBiometrics(request)
        guard sshBiometricProblem == nil else { return }
        let started = epoch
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
                if let session = self.session, session.box == request.box {
                    approved = session
                } else {
                    if let password { approved = try await store.unlock(request.box, password: password) }
                    else { approved = try await store.unlockDevice(request.box, allowMacPassword: allowMacPassword) }
                    unlocked = approved
                    let contents = try await store.contents(approved)
                    try Task.checkCancellation()
                    guard self.epoch == started, self.selected == request.box, self.desktopCanPromptSSH,
                          self.sshWaiters[request.id] != nil else { throw VaultError.locked }
                    guard self.isPending(request.id) else { throw SSHAgentRequest.End.timedOut }
                    self.show(contents, session: approved)
                }
                self.lastActivity = ContinuousClock.now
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
        guard let continuation = sshWaiters.removeValue(forKey: id) else { return }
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
        continuation.resume(with: result)
    }

    private func closeSSHPanel() {
        sshSigningID = nil
        sshPanel?.orderOut(nil)
        sshPanel = nil
    }

    private func showSSHStatus(failure: String?) {
        guard let sshPanel else { return }
        let status = SSHSigningStatus(failure: failure) { [weak self] in self?.closeSSHPanel() }
        let controller = NSHostingController(rootView: status)
        sshPanel.contentViewController = controller
        sshPanel.setContentSize(controller.view.fittingSize)
    }

    private func cliHost(socketID: UUID, box: Box) -> CLIHost {
        CLIHost(session: { [weak self] in await self?.sshSession(socketID: socketID, box: box) },
                unlock: { [weak self] request in
            guard let self, VaultName.key(request.vault) == VaultName.key(box.name) else { throw VaultError.locked }
            guard case .session(let session) = try await self.presentCLI(.unlock(request, UUID()), socketID: socketID, box: box)
            else { throw VaultError.locked }
            return session
        }, approve: { [weak self] request in
            guard let self else { throw VaultError.locked }
            guard case .decision(let decision) = try await self.presentCLI(.approve(request), socketID: socketID, box: box)
            else { throw VaultError.locked }
            return decision
        })
    }

    private func presentCLI(_ prompt: CLIPrompt, socketID: UUID, box: Box) async throws -> CLIPrompt.Answer {
        guard sshSocketID == socketID, selected == box, desktopCanPromptSSH else { throw VaultError.locked }
        guard cliPrompt == nil else { throw ApprovalError.queueFull }
        let id = prompt.id
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                cliContinuation = continuation
                cliTimeout = startApprovalTimer(id) {
                    $0.finishCLI(id, result: .failure(CLIError.timedOut))
                }
                cliPrompt = prompt
                cliPromptError = nil
                // Never replace the key window while the user is reviewing an SSH request.
                if sshPresentedID != nil || sshSigningID != nil {
                    inbox.show(model: self, expanded: false)
                    return
                }
                cliPresenter.show(model: self, prompt: prompt)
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
        guard let current = currentCLI(prompt), !lockIfExpired() else { return }
        // Rejecting an unlock must also cancel the device authentication in progress.
        if case .unlock = current {
            finishCLI(prompt.id, result: .failure(ApprovalError.denied))
        } else {
            finishCLI(prompt.id, result: .success(.decision(decision)))
        }
    }

    func submitCLIUnlock(_ prompt: CLIPrompt, password: String?, allowMacPassword: Bool) {
        guard desktopCanPromptSSH, case .unlock = currentCLI(prompt), !busy,
              let store, let box = selected, recordActivity() else { return }
        let started = epoch, barrier = pendingLock
        cliPromptError = nil
        cliBusy = true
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
                guard self.epoch == started, self.selected == box, self.desktopCanPromptSSH,
                      self.cliPrompt?.id == prompt.id else { throw VaultError.locked }
                guard self.isPending(prompt.id) else { throw CLIError.timedOut }
                self.show(contents, session: session)
                self.lastActivity = ContinuousClock.now
                self.finishCLI(prompt.id, result: .success(.session(session)))
            } catch {
                if let unlocked { await store.endSession(unlocked) }
                guard self.cliPrompt?.id == prompt.id else { return }
                switch error {
                case CLIError.timedOut, LAError.userCancel, LAError.systemCancel, LAError.appCancel:
                    self.finishCLI(prompt.id, result: .failure(error))
                default:
                    self.cliBusy = false
                    self.cliUnlockTask = nil
                    self.cliPromptError = L(error)
                }
            }
        }
    }

    private func finishCLI(_ id: UUID, result: Result<CLIPrompt.Answer, Error>, cancelling: Bool = false) {
        guard cliPrompt?.id == id, let continuation = cliContinuation else { return }
        cliContinuation = nil
        cliTimeout?.cancel()
        cliTimeout = nil
        if case .failure = result { cliUnlockTask?.cancel() }
        cliUnlockTask = nil
        approvalDeadlines[id] = nil
        cliPrompt = nil
        if pendingApprovalCount == 0 { inbox.hide() }
        cliBusy = false
        cliPromptError = nil
        cliPresenter.hide()
        if !cancelling, desktopCanPromptSSH, !sshRequests.isEmpty, sshPresentedID == nil {
            inbox.show(model: self, expanded: false)
        }
        continuation.resume(with: result)
    }

    private func cancelSSHRequests() {
        if let cliPrompt { finishCLI(cliPrompt.id, result: .failure(CancellationError()), cancelling: true) }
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
                if !self.desktopCanPromptSSH {
                    self.lock()
                } else if !self.sshRequests.isEmpty {
                    self.inbox.show(model: self, expanded: false)
                }
            }
        }
        NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.tick() }
            .store(in: &desktopNotifications)
        NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)
            .sink { [weak self] _ in
                self?.clearClipboard()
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
    func start() async {
        guard !ready, !loadingDirectory else { return }
        loadingDirectory = true
        directoryError = nil
        defer { loadingDirectory = false }
        do {
            #if DEBUG && os(macOS)
            let proSample = CommandLine.arguments.contains("--pro-sample")
            let tagSample = Bundle.main.bundleIdentifier == "local.zerovault.tagsdemo" || CommandLine.arguments.contains("--tag-sample")
            if proSample || tagSample {
                let (sample, session, item) = try await (proSample ? VaultStore.proSample() : VaultStore.tagSample())
                usesSampleStore = true
                store = sample
                boxes = [session.box]
                selected = session.box
                show(try await sample.contents(session), session: session)
                itemID = item
                ready = true
                return
            }
            #endif
            let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
            let db = try VaultStore(directory: root.appendingPathComponent("ZeroVault/Vaults"), localizePrompt: { L($0) })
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
                    if let selected = self.selected, catalog.boxes.contains(selected) { return }
                    if self.selected != nil {
                        #if os(macOS)
                        self.stopSockets()
                        #endif
                        self.lock()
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
            stopSockets()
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
        #if os(macOS)
        sharedVaults.close()
        CloudKitSharingPanel.shared.accountDidChange()
        showingSharedVaults = session != nil && CloudKitSharingPanel.shared.pending != nil
        clearClipboard()
        #endif
        iCloudAccountSummary = nil
        iCloudAccountError = nil
        resetSyncStatus(afterAccountChange: .cloudKit)
        Task {
            await refreshICloudAccount()
            guard iCloudAccountSummary != nil, accountGeneration(for: .cloudKit) == generation,
                  let session, vaultSyncBackend == .cloudKit else { return }
            await synchronize(session, backend: .cloudKit, queueIfBusy: true)
        }
    }

    private func googleDriveAccountDidChange() {
        guard let googleDrive else { return }
        let generation = googleDrive.accountGeneration()
        guard googleDriveAccountGeneration != generation else { return }
        googleDriveAccountGeneration = generation
        googleDriveSignedIn = false
        googleDriveAccountSummary = nil
        resetSyncStatus(afterAccountChange: .googleDrive)
        Task {
            let signedIn = await googleDrive.isSignedIn()
            guard googleDrive.accountGeneration() == generation else { return }
            googleDriveSignedIn = signedIn
            guard signedIn else { return }
            await refreshGoogleDriveAccount()
            guard googleDrive.accountGeneration() == generation, googleDriveSignedIn,
                  let session, vaultSyncBackend == .googleDrive else { return }
            await synchronize(session, backend: .googleDrive, queueIfBusy: true)
        }
    }

    func refreshICloudAccount() async {
        guard let cloud else { return }
        let generation = accountGeneration(for: .cloudKit)
        do {
            let summary = try await cloud.accountSummary()
            guard !Task.isCancelled, accountGeneration(for: .cloudKit) == generation else { return }
            iCloudAccountSummary = summary
            iCloudAccountError = nil
        } catch {
            guard !Task.isCancelled, accountGeneration(for: .cloudKit) == generation else { return }
            iCloudAccountSummary = nil
            iCloudAccountError = L(error)
        }
    }

    func refreshGoogleDriveAccount() async {
        guard let googleDrive, googleDriveSignedIn else { return }
        let generation = googleDrive.accountGeneration()
        do {
            let summary = try await googleDrive.accountSummary()
            guard !Task.isCancelled, googleDrive.accountGeneration() == generation else { return }
            googleDriveAccountSummary = summary
        } catch VaultSyncError.authRequired {
            guard !Task.isCancelled, googleDrive.accountGeneration() == generation else { return }
            googleDriveSignedIn = false
            googleDriveAccountSummary = nil
        } catch {
            // A temporarily unavailable Drive connection can still be retried with the stored credentials.
        }
    }

    func signInGoogleDrive() async throws {
        guard let googleDrive else { throw VaultSyncError.configuration }
        guard !googleDriveAccountBusy else { return }
        googleDriveAccountBusy = true
        defer { googleDriveAccountBusy = false }
        try await googleDrive.signIn()
        googleDriveAccountDidChange()
    }

    func signOutGoogleDrive() async throws {
        guard let googleDrive, !googleDriveAccountBusy else { return }
        googleDriveAccountBusy = true
        defer { googleDriveAccountBusy = false }
        try await googleDrive.signOut()
        googleDriveAccountDidChange()
    }

    private func resetSyncStatus(afterAccountChange backend: SyncBackendKind) {
        guard (runningSync?.backend ?? activeSyncBackend) == backend else { return }
        runningSync = nil
        pendingEditSync = nil
        syncState = storedSyncStatus
        dismissedSyncAlert = nil
    }

    private func applySyncError(_ error: Error, for active: Session, backend: SyncBackendKind) {
        guard session == active else { return }
        syncState = .failure(error)
        if case VaultSyncError.authRequired = error, backend == .googleDrive {
            googleDriveSignedIn = false
            googleDriveAccountSummary = nil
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
            if self.session == session {
                self.lock()
                self.notify(L("主密码已更新，请重新解锁。"), severity: .success, autoDismissAfter: .seconds(6))
            }
            return {}
        }
    }

    #if os(macOS)
    static var mnemonicTouchIDUnavailable: String { L("查看助记词需要 Touch ID。请打开 Mac 上盖或使用已配对的 Touch ID 键盘，然后重试。") }
    #endif

    static func mnemonicBiometricsGuidance(for status: DeviceBiometricsStatus) -> String? {
        switch status {
        case .available: nil
        case .notEnrolled: L("请先在系统设置中录入 Touch ID 或 Face ID。")
        case .lockedOut: L("请先在系统中解除生物识别锁定，再重试。")
        case .unavailable:
            #if os(macOS)
            mnemonicTouchIDUnavailable
            #else
            L("当前设备无法使用 Touch ID 或 Face ID。")
            #endif
        }
    }

    func runMnemonicReveal(for origin: VaultPresentation? = nil,
                           biometricStatus: @escaping () -> DeviceBiometricsStatus = { VaultStore.biometricStatus },
                           _ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        #if os(macOS)
        run(for: origin) { core in
            guard biometricStatus() != .unavailable else {
                return { self.error = Self.mnemonicTouchIDUnavailable }
            }
            do { return try await operation(core) }
            catch {
                let code = (error as? LAError)?.code
                guard code == .biometryNotAvailable || (code == .systemCancel && biometricStatus() == .unavailable) else {
                    throw error
                }
                return { self.error = Self.mnemonicTouchIDUnavailable }
            }
        }
        #else
        run(for: origin, operation)
        #endif
    }

    func lock() {
        let previous = pendingLock
        let core = store
        pendingLock = Task { await previous?.value; await core?.lockAll() }
        clearSessionPresentation()
    }

    private func clearSessionPresentation() {
        cancelPresentationTask()
        cancelBackupImport()
        clearClipboard()
        #if os(macOS)
        sockets?.disconnectClients()
        cancelSSHRequests()
        sshSetupSession = nil
        sshIdentities = sshIdentities.map(\.publicOnly)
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
        pendingEditSync = nil
        document = nil
        exporting = false
        activity = nil
        error = nil
        dismissToast()
    }
    func select(_ box: Box) {
        guard selected != box else { return }
        #if os(macOS)
        stopSockets()
        #endif
        lock()
        selected = box
    }

    func createVault(for origin: VaultPresentation, name: String, password: String) {
        guard case .create = origin.panel else { return }
        let started = epoch
        run(for: origin) { store in
            let session = try await store.createAndUnlock(name: name, password: password)
            self.recordCommittedBox(session.box)
            guard self.epoch == started, self.presentation?.id == origin.id else {
                // Publication revoked the previous session even if the form was dismissed.
                if self.epoch == started, self.session == origin.session { self.lock() }
                await store.endSession(session)
                return {}
            }
            return {
                #if os(macOS)
                self.stopSockets()
                #endif
                // createAndUnlock already revoked the previous core session.
                self.clearSessionPresentation()
                self.selected = session.box
                self.session = session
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
            let box = try await store.restore(preview, alias: alias, newPassword: password)
            self.recordCommittedBox(box)
            let replaced = preview.route == .new || (preview.route == .merge(box) && preview.hasChanges)
            if replaced { self.refreshReplacedVault(box) }
            // A committed replacement invalidates the displayed contents even if the sheet closed.
            if self.presentation?.id != origin.id, replaced,
               self.session == origin.session, self.session?.box.conflictsInCatalog(with: box) == true {
                self.lock()
            }
            return {
                if case .merge = preview.route, !preview.hasChanges {
                    self.select(box)
                    self.panel = nil
                    self.notify(L("「%@」已是最新。", box.name), severity: .success, autoDismissAfter: .seconds(5))
                    return
                }
                if self.selected == box { self.lock() }
                else { self.select(box) }
                self.notify(preview.conflicts > 0
                    ? L("已恢复「%@」。解锁后可在条目列表查看冲突。", box.name)
                    : L("已恢复「%@」，解锁后可查看条目。", box.name),
                            severity: preview.conflicts > 0 ? .warning : .success,
                            autoDismissAfter: preview.conflicts > 0 ? nil : .seconds(5))
            }
        }
    }

    func show(_ contents: VaultContents, session: Session, afterEdit: Bool = false) {
        self.session = session
        let previousHeads = heads
        heads = contents.heads
        #if os(macOS)
        if sockets != nil {
            let ids = Set((heads + previousHeads).filter { $0.value?.kind == .ssh }.map(\.item))
            let current = heads.filter { ids.contains($0.item) }
            if current != previousHeads.filter({ ids.contains($0.item) }) || sshIdentities.isEmpty {
                sshIdentities = VaultStore.sshAgentIdentities(current, boxName: session.box.name)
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
        } else { dismissToast() }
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

    func syncAfterPersonalEdit(_ session: Session) {
        if case .synced = syncState { syncState = .idle }
        if activeSyncServiceReady {
            Task { await synchronize(session, queueIfBusy: true) }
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
                      biometricsAvailable: @escaping () -> Bool = { VaultStore.biometricsAvailable },
                      updateGate: @escaping (UnlockGate) -> Void) {
        guard let box = unlockTarget(origin), gate.checkedBoxID == box.id, !gate.needsMasterConfirmation else { return }
        run(activity: .unlocking) { core in
            guard self.unlockTarget(origin) == box else { return {} }
            let session: Session
            do {
                session = try await core.unlockDevice(box, allowMacPassword: gate.allowsMacPassword)
            } catch {
                var updated = gate
                let notice = updated.handle(error, biometricsAvailable: biometricsAvailable())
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
        if session?.box.conflictsInCatalog(with: box) == true { lock() }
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
        return CloudCopyTarget(session: session, accountGeneration: accountGeneration(for: .cloudKit), paused: paused)
    }

    func matchesCloudCopy(_ target: CloudCopyTarget) -> Bool {
        !hasDamagedRevisions && session == target.session && target.paused == vaultSyncSummary &&
            accountGeneration(for: .cloudKit) == target.accountGeneration
    }

    func removeCloudCopy(_ target: CloudCopyTarget, password: String) async throws {
        guard let cloud, !cloudBusy, matchesCloudCopy(target), recordActivity() else { throw VaultError.changed }
        runningSync = (target.id, .cloudKit)
        defer {
            if runningSync?.id == target.id {
                runningSync = nil
                pendingEditSync = nil
            }
        }
        try await cloud.removePersonalCopy(target.session, paused: target.paused, password: password)
        guard runningSync?.id == target.id, session == target.session else { throw VaultError.changed }
        syncState = .idle
        await refreshCloudDomain(target.session)
        guard runningSync?.id == target.id, vaultSyncSettingsError == nil else { throw VaultError.changed }
    }

    func synchronize(_ active: Session, backend: SyncBackendKind? = nil, enable: Bool = false,
                     choice: PasswordChoice = .automatic, queueIfBusy: Bool = false, manual: Bool = false) async {
        guard let store, session == active, !hasDamagedRevisions, manual || syncState.allowsAutomaticSync else { return }
        let target = backend ?? vaultSyncBackend ?? selectedSyncBackend
        let generation = accountGeneration(for: target)
        func isCurrent() -> Bool { session == active && accountGeneration(for: target) == generation }
        switch target {
        case .cloudKit: guard cloud != nil else { return }
        case .googleDrive: guard googleDrive != nil else { return }
        }
        if cloudBusy {
            if queueIfBusy { pendingEditSync = active }
            return
        }
        let requestID = UUID()
        runningSync = (requestID, target)
        defer {
            // A late completion must not release another session's operation or drain its edit queue.
            if runningSync?.id == requestID {
                runningSync = nil
                if let next = pendingEditSync {
                    pendingEditSync = nil
                    Task { await synchronize(next, queueIfBusy: true) }
                }
            }
        }
        do {
            if !enable, try await !store.syncEnabled(active.box) {
                if isCurrent() { await refreshCloudDomain(active) }
                return
            }
            guard isCurrent() else { return }
            syncState = .syncing(vaultName: active.box.name)
            dismissedSyncAlert = nil
            switch target {
            case .cloudKit:
                guard let cloud else { return }
                try await cloud.synchronize(active, enable: enable, passwordChoice: choice)
                guard isCurrent() else { return }
                if !UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") {
                    UserDefaults.standard.set(true, forKey: "CloudNotificationsEnabled")
                    registerCloudNotifications()
                }
            case .googleDrive:
                guard let googleDrive else { return }
                try await googleDrive.synchronize(active, enable: enable, passwordChoice: choice)
            }
            guard isCurrent() else { return }
            let contents = try await store.contents(active)
            guard isCurrent() else { return }
            show(contents, session: active)
            syncState = pendingEditSync == active ? .idle : .synced(vaultName: active.box.name)
            if enable, selectedSyncBackend != target { selectedSyncBackend = target }
        } catch {
            guard isCurrent() else { return }
            applySyncError(error, for: active, backend: target)
        }
        await refreshCloudDomain(active)
    }
    static let lockIntervals = [1, 5, 15, 30]
    var autoLockMinutes: Int {
        get {
            guard let selected else { return 5 }
            let value = UserDefaults.standard.integer(forKey: "LockMinutes." + selected.id.uuidString)
            return Self.lockIntervals.contains(value) ? value : 5
        }
        set {
            guard let selected, Self.lockIntervals.contains(newValue), recordActivity() else { return }
            objectWillChange.send()
            UserDefaults.standard.set(newValue, forKey: "LockMinutes." + selected.id.uuidString)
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
            lock()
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
        lastActivity = now
        return true
    }

    func tick() { _ = lockIfExpired() }

    func lockIfExpired(at now: ContinuousClock.Instant = .now) -> Bool {
        guard session != nil || panel != nil || busy,
              lastActivity.duration(to: now) >= .seconds(autoLockMinutes * 60) else { return false }
        lock()
        return true
    }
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
