import SwiftUI
import AuthenticationServices
import Combine
import CryptoKit
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

enum VaultPanel: Identifiable {
    case create, edit(UUID, [Revision]), backup, restore(Data, independent: Bool = false), password, biometrics
    var id: String {
        switch self {
        case .create: "create"
        case .edit(let item, _): item.uuidString
        case .backup: "backup"
        case .restore: "restore"
        case .password: "password"
        case .biometrics: "biometrics"
        }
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
final class BackupFileRead: @unchecked Sendable {
    private let coordinator: NSFileCoordinator
    private let cancellation = Progress(parent: nil)

    init(coordinator: NSFileCoordinator = NSFileCoordinator()) {
        self.coordinator = coordinator
    }

    func read(at url: URL) async throws -> Data {
        try await withTaskCancellationHandler {
            try await Task.detached(priority: .userInitiated) { try self.readCoordinated(at: url) }.value
        } onCancel: {
            self.cancellation.cancel()
            DispatchQueue.global(qos: .userInitiated).async { self.coordinator.cancel() }
        }
    }

    private func readCoordinated(at url: URL) throws -> Data {
        guard !cancellation.isCancelled else { throw CancellationError() }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var coordinationError: NSError?
        var result: Result<Data, Error>?
        coordinator.coordinate(readingItemAt: url, options: .withoutChanges, error: &coordinationError) { fileURL in
            result = Result {
                guard !cancellation.isCancelled else { throw CancellationError() }
                let values = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values.isRegularFile == true else { throw VaultError.invalid }
                if let size = values.fileSize, size > VaultStore.archiveLimit { throw VaultError.backupSizeLimit }
                let file = try FileHandle(forReadingFrom: fileURL)
                defer { try? file.close() }
                var bytes = Data()
                while true {
                    guard !cancellation.isCancelled else { throw CancellationError() }
                    let limit = min(256 * 1024, VaultStore.archiveLimit + 1 - bytes.count)
                    guard let chunk = try file.read(upToCount: limit), !chunk.isEmpty else { break }
                    guard bytes.count + chunk.count <= VaultStore.archiveLimit else { throw VaultError.backupSizeLimit }
                    bytes.append(chunk)
                }
                guard !bytes.isEmpty else { throw VaultError.invalid }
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
    case passwordConflict
    case remoteMissing
    case error(message: String)

    /// States that need user attention and may surface in the floating bar.
    var needsAttention: Bool {
        switch self {
        case .passwordConflict, .remoteMissing, .error: true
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

@MainActor final class VaultWorkspace: ObservableObject {
    @Published var boxes: [Box] = []
    @Published private(set) var unreadableVaultFiles: [String] = []
    @Published private(set) var directoryError: String?
    var directoryNeedsAttention: Bool { directoryError != nil || !unreadableVaultFiles.isEmpty }
    @Published private(set) var unreadableRevisions = 0
    @Published var selected: Box?
    #if os(macOS)
    let sharedVaults = SharedVaultWorkspace()
    var sharedCloud: (any SharedCloudAccess)?
    @Published var showingSharedVaults = false {
        didSet { if oldValue && !showingSharedVaults { sharedVaults.close() } }
    }
    #endif
    @Published var session: Session? {
        didSet {
            guard session != oldValue else { return }
            #if os(macOS)
            if oldValue != nil {
                sharedVaults.close()
                showingSharedVaults = false
                CloudKitSharingPanel.shared.endSession()
            }
            #endif
            walletIndexTask?.cancel()
            verifiedWalletAddresses = [:]
            invalidWalletRevisionIDs = []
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
            allGroups = Self.grouped(heads)
            groups = allGroups.filter { $0.versions.count > 1 || $0.versions.first?.value != nil }
            availableTags = Entry.uniqueTags(heads.flatMap { $0.value?.tags ?? [] })
                .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            updateWalletAddressIndex(previous: oldValue)
            orderedPasswordFindings = PasswordAudit.findings(heads)
            passwordFindings = Dictionary(uniqueKeysWithValues: orderedPasswordFindings.map { ($0.id, $0) })
        }
    }
    @Published private(set) var verifiedWalletAddresses: [UUID: WalletAddresses] = [:]
    @Published private(set) var invalidWalletRevisionIDs: Set<UUID> = []
    private var walletIndexTask: Task<Void, Never>?

    private func updateWalletAddressIndex(previous: [Revision]) {
        walletIndexTask?.cancel()
        walletIndexTask = nil
        guard let session, let store else { return }
        let wallets = heads.filter { $0.value?.kind == .seed && $0.value?.hasWalletRecoveryVerification == true }
        let oldWallets = Dictionary(previous.filter { $0.value?.kind == .seed }.map { ($0.id, $0) },
                                    uniquingKeysWith: { first, _ in first })
        let unchanged = Set(wallets.filter { oldWallets[$0.id] == $0 }.map(\.id))
        verifiedWalletAddresses = verifiedWalletAddresses.filter { unchanged.contains($0.key) }
        invalidWalletRevisionIDs = []
        let pending = wallets.filter { verifiedWalletAddresses[$0.id] == nil }
        guard !pending.isEmpty else { return }
        walletIndexTask = Task {
            for revision in pending {
                guard !Task.isCancelled else { return }
                let addresses = try? await store.receiveAddresses(for: revision, session: session)
                guard !Task.isCancelled, self.session == session else { return }
                if let addresses {
                    verifiedWalletAddresses[revision.id] = addresses
                } else {
                    invalidWalletRevisionIDs.insert(revision.id)
                }
            }
        }
    }

    private(set) var orderedPasswordFindings: [PasswordFinding] = []
    private(set) var passwordFindings: [UUID: PasswordFinding] = [:]
    @Published var deletedTitles: [UUID:String] = [:]
    @Published var itemID: UUID?
    @Published var panel: VaultPanel?
    @Published var error: String?
    enum Activity { case working, unlocking, readingDirectory }
    @Published var activity: Activity?
    var busy: Bool { activity != nil || readingBackup }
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
        case .passwordConflict: L(VaultSyncError.passwords)
        case .remoteMissing: L("云端副本已丢失，本箱同步已暂停。")
        case .error(let message): message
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
    var sshBiometricStatus: () -> DeviceBiometricsStatus = { VaultStore.biometricStatus }
    @Published var sshBiometricProblem: String?

    func checkSSHBiometrics(_ request: SSHAgentRequest) {
        guard sshPresentedID == request.id, !approvingSSH else { return }
        let problem = request.requiresBiometrics ? sshBiometricStatus().sshProblem : nil
        if problem != sshBiometricProblem { sshBiometricProblem = problem }
    }

    private var sshSocketID: UUID?
    private var sshIdentities: [SSHAgentIdentity] = []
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
        inbox.show(model: self, expanded: true)
    }

    func hideApprovalInbox() { inbox.hide() }

    func focusCLI(_ prompt: CLIPrompt) {
        guard desktopCanPromptSSH, cliPrompt?.id == prompt.id else { return }
        inbox.hide()
        NSApp.activate(ignoringOtherApps: true)
        cliPanel?.makeKeyAndOrderFront(nil)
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
    private var cliPanel: NSPanel?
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
            let identities = try VaultStore.sshAgentIdentities(heads, boxName: box.name)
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
        guard sshSocketID == socketID, selected == box, session?.box == box else { return nil }
        return session
    }

    private func sshReply(_ packet: Data, peer: SSHAgentPeer, box: Box, socketID: UUID) async throws -> Data {
        guard sshSocketID == socketID, selected == box, let store else { throw VaultError.locked }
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
                                              applicationName: applicationName, knownHosts: sshKnownHosts) { [weak self] request in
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
        guard sshWaiters.count < 4 else { throw SSHAgentRequest.End.refused }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                sshWaiters[request.id] = continuation
                sshTimeouts[request.id] = startApprovalTimer(request.id) {
                    $0.finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.timedOut))
                }
                sshRequests.append(request)
                if foreground, sshPresentedID == nil { presentSSHRequest(request) }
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

    func rejectSSHRequest(_ request: SSHAgentRequest) {
        finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.refused))
    }

    func submitSSHRequest(_ request: SSHAgentRequest, password: String?, allowMacPassword: Bool) {
        guard sshPresentedID == request.id, sshWaiters[request.id] != nil, desktopCanPromptSSH,
              !busy, !approvingSSH, let store else { return }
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
                    self.show(contents, session: approved)
                }
                self.lastActivity = Date()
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
                if let code = (error as? LAError)?.code, [.userCancel, .systemCancel, .appCancel].contains(code),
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
            if desktopCanPromptSSH, !sshRequests.isEmpty, !cancelling {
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
        guard sshSocketID == socketID, selected == box, desktopCanPromptSSH, cliPrompt == nil else { throw CLIError.refused }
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
                let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 460, height: 360),
                                     styleMask: [.titled], backing: .buffered, defer: false)
                window.title = prompt.isMCP ? L("MCP 请求") : L("zv 请求")
                window.contentViewController = NSHostingController(rootView: CLIPromptView(model: self, prompt: prompt))
                if let view = window.contentView { window.setContentSize(view.fittingSize) }
                window.isReleasedWhenClosed = false
                window.hidesOnDeactivate = false
                window.center()
                cliPanel = window
                if !NSApp.isActive { NSApp.requestUserAttention(.informationalRequest) }
                NSApp.activate(ignoringOtherApps: true)
                window.makeKeyAndOrderFront(nil)
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.finishCLI(id, result: .failure(CancellationError())) }
        }
    }

    func answerCLI(_ prompt: CLIPrompt, _ decision: CLIApprovalDecision) {
        finishCLI(prompt.id, result: .success(.decision(decision)))
    }

    func submitCLIUnlock(_ prompt: CLIPrompt, password: String?, allowMacPassword: Bool) {
        guard cliPrompt?.id == prompt.id, !busy, !cliBusy, let store, let box = selected else { return }
        let started = epoch, barrier = pendingLock
        cliPromptError = nil
        cliBusy = true
        cliUnlockTask = Task { [weak self] in
            guard let self else { return }
            var unlocked: Session?
            do {
                await barrier?.value
                try Task.checkCancellation()
                let session: Session
                if let password { session = try await store.unlock(box, password: password) }
                else { session = try await store.unlockDevice(box, allowMacPassword: allowMacPassword) }
                unlocked = session
                let contents = try await store.contents(session)
                try Task.checkCancellation()
                guard self.epoch == started, self.selected == box, self.desktopCanPromptSSH,
                      self.cliPrompt?.id == prompt.id else { throw VaultError.locked }
                self.show(contents, session: session)
                self.lastActivity = Date()
                self.finishCLI(prompt.id, result: .success(.session(session)))
            } catch {
                if let unlocked { await store.endSession(unlocked) }
                if let code = (error as? LAError)?.code, [.userCancel, .systemCancel, .appCancel].contains(code) {
                    self.finishCLI(prompt.id, result: .failure(CancellationError()))
                } else if self.cliPrompt?.id == prompt.id {
                    self.cliBusy = false
                    self.cliUnlockTask = nil
                    self.cliPromptError = L(error)
                }
            }
        }
    }

    private func finishCLI(_ id: UUID, result: Result<CLIPrompt.Answer, Error>) {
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
        cliPanel?.orderOut(nil)
        cliPanel = nil
        continuation.resume(with: result)
    }

    private func cancelSSHRequests() {
        if let cliPrompt { finishCLI(cliPrompt.id, result: .failure(CancellationError())) }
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
    var lastActivity = Date()
    private var pendingLock: Task<Void, Never>?
    @Published private var backupReader: Task<Void, Never>?
    var readingBackup: Bool { backupReader != nil }

    private var clipboardTask: Task<Void, Never>?
    private(set) var clipboardChange: Int?
    @Published var clipboardSeconds = 0
    #if os(macOS)
    private let clipboard: NSPasteboard

    init(clipboard: NSPasteboard = .general) {
        self.clipboard = clipboard
        autoLockTimer = Timer.publish(every: 5, on: .main, in: .common).autoconnect().sink { [weak self] _ in
            self?.tick()
        }
        let distributed = DistributedNotificationCenter.default()
        let workspace = NSWorkspace.shared.notificationCenter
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
            .sink { [weak self] _ in self?.stopSockets() }
            .store(in: &desktopNotifications)
    }
    #endif

    func copySecret(_ text: String, expiresAt: Date? = nil) {
        let now = Date()
        let expiration = min(expiresAt ?? .distantFuture, now.addingTimeInterval(30))
        let lifetime = expiration.timeIntervalSince(now)
        guard lifetime > 0 else { return }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(lifetime))
        let seconds = Int(lifetime.rounded(.up))
        clearClipboard()
        #if os(macOS)
        let board = clipboard
        board.prepareForNewContents(with: .currentHostOnly)
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        guard board.writeObjects([item]) else { return }
        #else
        let board = UIPasteboard.general
        board.setItems([[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true, .expirationDate: expiration])
        #endif
        clipboardChange = board.changeCount
        clipboardSeconds = seconds
        clipboardTask = Task { [weak self] in
            do {
                for remaining in (1..<seconds).reversed() {
                    try await clock.sleep(until: deadline.advanced(by: .seconds(-remaining)))
                    guard !Task.isCancelled else { return }
                    guard let self else { return }
                    guard board.changeCount == self.clipboardChange else {
                        self.clearClipboard()
                        return
                    }
                    self.clipboardSeconds = remaining
                }
                try await clock.sleep(until: deadline, tolerance: .zero)
                guard !Task.isCancelled else { return }
                self?.clearClipboard()
            } catch {
                return
            }
        }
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
            boxes.append(box)
            boxes.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        if selected == nil { selected = box }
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
        switch error {
        case VaultSyncError.passwords: syncState = .passwordConflict
        case VaultSyncError.remoteDataLost: syncState = .remoteMissing
        default: syncState = .error(message: L(error))
        }
        if case VaultSyncError.authRequired = error, backend == .googleDrive {
            googleDriveSignedIn = false
            googleDriveAccountSummary = nil
        }
    }

    // Apply UI changes only if the originating window session is still current.
    func run(activity: Activity = .working, _ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        guard let store, !busy else { return }
        #if os(macOS)
        guard !approvingSSH else { return }
        #endif
        let started = epoch
        let barrier = pendingLock
        lastActivity = Date()
        self.activity = activity
        error = nil
        Task {
            defer { if epoch == started { self.activity = nil } }
            await barrier?.value
            guard epoch == started else { return }
            do {
                let apply = try await operation(store)
                if epoch == started { apply() }
            } catch {
                if epoch == started { self.error = L(error) }
            }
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

    func runMnemonicReveal(biometricStatus: @escaping () -> DeviceBiometricsStatus = { VaultStore.biometricStatus },
                           _ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        #if os(macOS)
        run { core in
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
        run(operation)
        #endif
    }

    func lock() {
        let previous = pendingLock
        let core = store
        pendingLock = Task { await previous?.value; await core?.lockAll() }
        clearSessionPresentation()
    }

    private func clearSessionPresentation() {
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

    func createVault(name: String, password: String) {
        let origin = epoch
        run { store in
            let session = try await store.createAndUnlock(name: name, password: password)
            self.recordCommittedBox(session.box)
            guard self.epoch == origin else {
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

    func finishBackupExport(_ id: UUID?, result: Result<URL, Error>? = nil) {
        guard let id, document?.id == id else { return }
        document = nil
        exporting = false
        switch result {
        case .success(let url):
            notify(L("已保存 %@ · %@", url.lastPathComponent, Date().formatted(date: .abbreviated, time: .shortened)),
                   severity: .success, autoDismissAfter: .seconds(5))
        case .failure(let failure):
            if (failure as? CocoaError)?.code != .userCancelled { error = L(failure) }
        case nil: break
        }
    }

    func importBackup(at url: URL, independent: Bool, reader: BackupFileRead = BackupFileRead()) {
        guard store != nil, !busy else { return }
        #if os(macOS)
        guard !approvingSSH else { return }
        #endif
        let barrier = pendingLock
        lastActivity = Date()
        error = nil
        backupReader = Task {
            defer { if !Task.isCancelled { backupReader = nil } }
            await barrier?.value
            guard !Task.isCancelled else { return }
            do {
                let data = try await reader.read(at: url)
                guard !Task.isCancelled else { return }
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

    func restoreBackup(_ preview: RestorePreview, alias: String, password: String) {
        run { store in
            let box = try await store.restore(preview, alias: alias, newPassword: password)
            self.recordCommittedBox(box)
            return {
                if case .merge = preview.route, !preview.hasChanges {
                    self.select(box)
                    self.panel = nil
                    self.notify(L("「%@」已是最新。", box.name), severity: .success, autoDismissAfter: .seconds(5))
                    return
                }
                if self.selected == box {
                    #if os(macOS)
                    self.sshIdentities = []
                    if self.sshIdentityFiles != nil { self.publishSSHIdentityFiles(for: box) }
                    #endif
                    self.lock()
                } else { self.select(box) }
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
                sshIdentities = (try? VaultStore.sshAgentIdentities(current, boxName: session.box.name)) ?? []
                if sshIdentityFiles != nil { publishSSHIdentityFiles(for: session.box) }
            }
        }
        #endif
        deletedTitles = contents.deletedTitles
        unreadableRevisions = contents.unreadableRevisions
        if contents.credentialRefreshFailed {
            notify(L("系统填充索引更新失败，可继续使用本机保险箱。"), severity: .warning)
        } else { dismissToast() }
        if !usesSampleStore, let provider = try? ProviderStore.configured() {
            Task { try? await provider.updateSystemIdentities() }
        }
        if afterEdit { syncAfterPersonalEdit(session) }
    }

    func syncAfterPersonalEdit(_ session: Session) {
        if case .synced = syncState { syncState = .idle }
        if activeSyncServiceReady {
            Task { await synchronize(session, queueIfBusy: true) }
        }
    }
    func unlockDevice(_ box: Box, gate: UnlockGate,
                      biometricsAvailable: @escaping () -> Bool = { VaultStore.biometricsAvailable },
                      updateGate: @escaping (UnlockGate) -> Void) {
        run(activity: .unlocking) { core in
            let session: Session
            do {
                session = try await core.unlockDevice(box, allowMacPassword: gate.allowsMacPassword)
            } catch {
                var updated = gate
                let notice = updated.handle(error, biometricsAvailable: biometricsAvailable())
                return {
                    updateGate(updated)
                    self.error = notice
                }
            }
            return try await self.finishUnlock(session, in: core)
        }
    }
    func unlock(password: String) {
        guard let box = selected else { return }
        run(activity: .unlocking) { core in
            let session = try await core.unlock(box, password: password)
            return try await self.finishUnlock(session, in: core)
        }
    }

    private func finishUnlock(_ session: Session, in core: VaultStore) async throws -> @MainActor () -> Void {
        do {
            let contents = try await core.contents(session)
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
        return try await source.syncSummary(box)
    }

    func synchronize(_ active: Session, backend: SyncBackendKind? = nil, enable: Bool = false,
                     choice: PasswordChoice = .automatic, queueIfBusy: Bool = false) async {
        guard let store, session == active else { return }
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
            guard let selected, Self.lockIntervals.contains(newValue) else { return }
            objectWillChange.send()
            UserDefaults.standard.set(newValue, forKey: "LockMinutes." + selected.id.uuidString)
            lastActivity = Date()
        }
    }
    func toggleFavorite(_ revision: Revision) {
        guard let session, var entry = revision.value else { return }
        entry.isFavorite.toggle()
        let updated = entry
        run { store in
            try await store.save(updated, item: revision.item, parents: [revision.id], session: session)
            let contents = try await store.contents(session)
            return { self.show(contents, session: session, afterEdit: true) }
        }
    }
    // Input may arrive before a delayed timer after the app resumes.
    @discardableResult
    func recordActivity(at now: Date = Date()) -> Bool {
        guard !lockIfExpired(at: now) else { return false }
        lastActivity = now
        return true
    }

    func tick() { _ = lockIfExpired(at: Date()) }

    private func lockIfExpired(at now: Date) -> Bool {
        guard session != nil || panel != nil || busy,
              now.timeIntervalSince(lastActivity) >= Double(autoLockMinutes * 60) else { return false }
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
