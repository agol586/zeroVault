import SwiftUI
import Combine
import CryptoKit
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

enum VaultPanel: Identifiable {
    case create, edit(UUID, [Revision]), backup, restore(Data), password, biometrics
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

private extension UTType {
    static let vaultBackup = UTType(exportedAs: "local.zerovault.backup", conformingTo: .data)
}

struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.vaultBackup] }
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

@MainActor final class VaultWorkspace: ObservableObject {
    @Published var boxes: [Box] = []
    @Published var selected: Box?
    @Published var session: Session? {
        didSet {
            guard session != oldValue else { return }
            walletIndexTask?.cancel()
            verifiedWalletAddresses = [:]
            cloudSyncEnabled = nil
            cloudStatus = nil
        }
    }
    @Published var heads: [Revision] = [] {
        didSet {
            updateWalletAddressIndex(previous: oldValue)
            passwordWarnings = Dictionary(uniqueKeysWithValues: PasswordAudit.findings(heads).map { finding in
                let reasons = [finding.reused ? "重复使用" : nil, finding.short ? "长度不足" : nil,
                               finding.pattern != nil ? "可预测的排列" : nil].compactMap { $0 }
                return (finding.id, reasons.joined(separator: " · "))
            })
        }
    }
    @Published private(set) var verifiedWalletAddresses: [UUID: WalletAddresses] = [:]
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
        let pending = wallets.filter { verifiedWalletAddresses[$0.id] == nil }
        guard !pending.isEmpty else { return }
        walletIndexTask = Task {
            for revision in pending {
                guard !Task.isCancelled else { return }
                let addresses = try? await store.receiveAddresses(for: revision, session: session)
                guard !Task.isCancelled, self.session == session else { return }
                if let addresses { verifiedWalletAddresses[revision.id] = addresses }
            }
        }
    }

    private(set) var passwordWarnings: [UUID: String] = [:]
    @Published var deletedTitles: [UUID:String] = [:]
    @Published var itemID: UUID?
    @Published var panel: VaultPanel?
    @Published var error: String?
    @Published var busy = false
    @Published var cloudBusy = false
    private var pendingEditSync: Session?
    @Published var cloudStatus: String?
    @Published private(set) var cloudSyncEnabled: Bool?
    var cloudDomainEnabled: Bool { cloudSyncEnabled == true }

    var cloudConnectionStatus: String {
        guard cloud != nil else { return cloudConfigurationInvalid ? "容器配置无效" : "尚未配置" }
        guard session != nil else { return "保险箱已锁定" }
        if let cloudStatus { return cloudStatus }
        guard let cloudSyncEnabled else { return "同步设置待确认" }
        return cloudSyncEnabled ? "E2EE 已启用" : "本箱未启用同步"
    }
    private(set) var usesSampleStore = false
    var cloud: CloudVaultSync?
    private(set) var cloudConfigurationInvalid = false
    #if os(macOS)
    @Published private(set) var sockets: DeveloperSockets?
    @Published private(set) var sshRequests: [SSHAgentRequest] = []
    @Published private(set) var approvingSSH = false
    @Published private(set) var sshApprovalError: String?
    private var sshSocketID: UUID?
    private var sshIdentities: [SSHAgentIdentity] = []
    @Published private(set) var sshIdentityFiles: [UUID: SSHIdentityFilePaths]?
    @Published private(set) var sshIdentityFilesError: String?
    @Published private var sshKnownHosts: String?
    var hasSSHKnownHosts: Bool { sshKnownHosts != nil }
    private var sshWaiters: [UUID: CheckedContinuation<Session, Error>] = [:]
    private var sshTimeouts: [UUID: Task<Void, Never>] = [:]
    private var sshPresentedID: UUID?
    private var sshSigningID: UUID?
    private var sshApprovalTask: Task<Void, Never>?
    private var sshPanel: NSPanel?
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
            }, cliSession: { [weak self] in await self?.sshSession(socketID: id, box: box) })
            sshSocketID = id
            sshIdentities = identities
        } catch { self.error = error.localizedDescription }
    }

    fileprivate func stopSockets() {
        sockets?.stop()
        sockets = nil
        sshSocketID = nil
        sshIdentities = []
        sshIdentityFiles = nil
        sshIdentityFilesError = nil
        sshKnownHosts = nil
        cancelSSHRequests()
    }

    func setSSHKnownHosts(_ url: URL?) throws {
        guard let url else { sshKnownHosts = nil; return }
        guard sockets != nil else { throw VaultError.locked }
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
            } catch { sshIdentityFilesError = "无法清除 OpenSSH 选钥文件。" }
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
            sshIdentityFilesError = "无法更新 OpenSSH 选钥文件。"
        }
    }

    private func sshSession(socketID: UUID, box: Box) -> Session? {
        guard sshSocketID == socketID, selected == box, session?.box == box else { return nil }
        return session
    }

    private func sshReply(_ packet: Data, peer: SSHAgentPeer, box: Box, socketID: UUID) async throws -> Data {
        guard sshSocketID == socketID, selected == box, let store else { throw VaultError.locked }
        let id = UUID()
        defer { if sshSigningID == id { sshSigningID = nil } }
        let signs = packet.first == 13
        let inForeground = signs &&
            peer.isForeground(applicationPID: NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0)
        let applicationName = signs ? peer.processAncestry.lazy.compactMap {
            NSRunningApplication(processIdentifier: $0)?.localizedName
        }.first : nil
        return try await store.agentReply(packet, box: box, identities: sshIdentities, peer: peer.identifier,
                                          revealComments: session?.box == box, id: id,
                                          applicationName: applicationName, knownHosts: sshKnownHosts) { [weak self] request in
            guard let self else { throw VaultError.locked }
            if peer.initiatedByVault, let session = await self.sshSession(socketID: socketID, box: box) {
                return session
            }
            return try await self.waitForSSHApproval(request, socketID: socketID, foreground: inForeground)
        }
    }

    private func waitForSSHApproval(_ request: SSHAgentRequest, socketID: UUID, foreground: Bool) async throws -> Session {
        guard sshSocketID == socketID, selected == request.box else { throw VaultError.locked }
        guard sshWaiters.count < 4 else { throw SSHAgentRequest.End.refused }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                sshWaiters[request.id] = continuation
                sshRequests.append(request)
                sshTimeouts[request.id] = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(45)) } catch { return }
                    self?.finishSSHRequest(request.id, result: .failure(SSHAgentRequest.End.timedOut))
                }
                if foreground { presentSSHRequest(request) }
            }
        } onCancel: { [weak self] in
            Task { @MainActor in self?.finishSSHRequest(request.id, result: .failure(CancellationError())) }
        }
    }

    func presentSSHRequest(_ request: SSHAgentRequest) {
        guard desktopCanPromptSSH, sshPresentedID == nil, sshSigningID == nil,
              sshWaiters[request.id] != nil else { return }
        sshPresentedID = request.id
        sshApprovalError = nil
        let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 440, height: 344),
                             styleMask: [.titled], backing: .buffered, defer: false)
        window.title = "SSH 签名请求"
        window.contentViewController = NSHostingController(rootView: SSHApprovalView(model: self, request: request))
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

    func approveSSHRequest(_ request: SSHAgentRequest, password: String?, allowMacPassword: Bool) {
        guard sshPresentedID == request.id, sshWaiters[request.id] != nil, desktopCanPromptSSH,
              !busy, !approvingSSH, let store else { return }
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
                self.sshSigningID = request.id
                self.sshApprovalTask = nil
                self.finishSSHRequest(request.id, result: .success(approved))
            } catch {
                if let unlocked { await store.endSession(unlocked) }
                if let code = (error as? LAError)?.code, [.userCancel, .systemCancel, .appCancel].contains(code) {
                    self.finishSSHRequest(request.id, result: .failure(CancellationError()))
                } else if self.sshPresentedID == request.id {
                    self.approvingSSH = false
                    self.sshApprovalTask = nil
                    self.sshApprovalError = error.localizedDescription
                }
            }
        }
    }

    private func finishSSHRequest(_ id: UUID, result: Result<Session, Error>) {
        guard let continuation = sshWaiters.removeValue(forKey: id) else { return }
        sshTimeouts.removeValue(forKey: id)?.cancel()
        sshRequests.removeAll { $0.id == id }
        if sshPresentedID == id {
            sshApprovalTask?.cancel()
            sshApprovalTask = nil
            sshPresentedID = nil
            approvingSSH = false
            sshApprovalError = nil
            sshPanel?.orderOut(nil)
            sshPanel = nil
        }
        continuation.resume(with: result)
    }

    private func cancelSSHRequests() {
        sshSigningID = nil
        for request in sshRequests { finishSSHRequest(request.id, result: .failure(CancellationError())) }
    }
    #endif
    @Published private(set) var loadingDirectory = false
    @Published var ready = false
    @Published var document: BackupDocument?
    @Published var exporting = false
    @Published var message: String?
    @Published var epoch = UUID()
    var store: VaultStore?
    var lastActivity = Date()
    private var pendingLock: Task<Void, Never>?

    private var clipboardTask: Task<Void, Never>?
    private var clipboardChange: Int?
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
                if !self.desktopCanPromptSSH { self.lock() }
            }
        }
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
                    self?.clipboardSeconds = remaining
                }
                try await clock.sleep(until: deadline, tolerance: .zero)
                guard !Task.isCancelled else { return }
                self?.clearClipboard()
            } catch {
                return
            }
        }
    }
    fileprivate func clearClipboard() {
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
        error = nil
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
            let db = try VaultStore(directory: root.appendingPathComponent("ZeroVault/Vaults"))
            let container = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String
            try await loadDirectory(db, cloudContainerID: container)
        } catch { self.error = error.localizedDescription }
    }

    func loadDirectory(_ db: VaultStore, cloudContainerID: String?) async throws {
        boxes = try await db.list()
        selected = boxes.first
        store = db
        if let cloudContainerID, !cloudContainerID.isEmpty {
            do { cloud = try CloudVaultSync(containerID: cloudContainerID, store: db) }
            catch { cloudConfigurationInvalid = true }
        }
        ready = true
    }
    // Apply UI changes only if the originating window session is still current.
    func run(_ operation: @escaping (VaultStore) async throws -> (@MainActor () -> Void)) {
        guard let store, !busy else { return }
        #if os(macOS)
        guard !approvingSSH else { return }
        #endif
        let started = epoch
        let barrier = pendingLock
        lastActivity = Date()
        busy = true
        error = nil
        Task {
            defer { if epoch == started { busy = false } }
            await barrier?.value
            guard epoch == started else { return }
            do {
                let apply = try await operation(store)
                if epoch == started { apply() }
            } catch {
                if epoch == started { self.error = error.localizedDescription }
            }
        }
    }

    #if os(macOS)
    static let mnemonicTouchIDUnavailable = "查看助记词需要 Touch ID。请打开 Mac 上盖或使用已配对的 Touch ID 键盘，然后重试。"
    #endif

    static func mnemonicBiometricsGuidance(for status: DeviceBiometricsStatus) -> String? {
        switch status {
        case .available: nil
        case .notEnrolled: "请先在系统设置中录入 Touch ID 或 Face ID。"
        case .lockedOut: "请先在系统中解除生物识别锁定，再重试。"
        case .unavailable:
            #if os(macOS)
            mnemonicTouchIDUnavailable
            #else
            "当前设备无法使用 Touch ID 或 Face ID。"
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
        clearClipboard()
        let previous = pendingLock
        let core = store
        pendingLock = Task { await previous?.value; await core?.lockAll() }
        #if os(macOS)
        sockets?.disconnectClients()
        cancelSSHRequests()
        sshIdentities = sshIdentities.map(\.publicOnly)
        #endif
        epoch = UUID()
        panel = nil
        heads = []; deletedTitles = [:]
        itemID = nil
        session = nil
        pendingEditSync = nil
        document = nil
        exporting = false
        busy = false
        error = nil
        message = nil
    }
    func select(_ box: Box) {
        guard selected != box else { return }
        #if os(macOS)
        stopSockets()
        #endif
        lock()
        selected = box
    }
    func restoreBackup(_ preview: RestorePreview, alias: String, password: String) {
        run { store in
            let box = try await store.restore(preview, alias: alias, newPassword: password)
            let boxes = try await store.list()
            return {
                if case .merge = preview.route, !preview.hasChanges {
                    self.select(box)
                    self.panel = nil
                    self.message = "「" + box.name + "」已是最新。"
                    return
                }
                if self.selected == box {
                    #if os(macOS)
                    self.sshIdentities = []
                    if self.sshIdentityFiles != nil { self.publishSSHIdentityFiles(for: box) }
                    #endif
                    self.lock()
                } else { self.select(box) }
                self.boxes = boxes
                self.message = preview.conflicts > 0
                    ? "已恢复「" + box.name + "」。解锁后可在条目列表查看冲突。"
                    : "已恢复「" + box.name + "」，解锁后可查看条目。"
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
        var notices: [String] = []
        if contents.unreadableRevisions > 0 { notices.append("有修订未通过验证。可查看完整条目，原库已保留。") }
        if contents.credentialRefreshFailed { notices.append("系统填充索引更新失败，可继续使用本机保险箱。") }
        message = notices.isEmpty ? nil : notices.joined(separator: " ")
        if !usesSampleStore, let provider = try? ProviderStore.configured() {
            Task { try? await provider.updateSystemIdentities() }
        }
        if afterEdit, cloud != nil {
            Task { await synchronize(session, queueIfBusy: true) }
        }
    }
    func unlockDevice(_ box: Box, gate: UnlockGate,
                      biometricsAvailable: @escaping () -> Bool = { VaultStore.biometricsAvailable },
                      updateGate: @escaping (UnlockGate) -> Void) {
        run { core in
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
            let contents = try await core.contents(session)
            return { self.show(contents, session: session) }
        }
    }
    func unlock(password: String) {
        guard let box = selected else { return }
        run { core in
            let session = try await core.unlock(box, password: password)
            let contents = try await core.contents(session)
            return { self.show(contents, session: session) }
        }
    }
    func refreshCloudDomain(_ active: Session) async {
        guard let store, cloud != nil else { return }
        let enabled = try? await store.syncEnabled(active.box)
        if session == active { cloudSyncEnabled = enabled }
    }

    func synchronize(_ active: Session, enable: Bool = false, choice: PasswordChoice = .automatic, queueIfBusy: Bool = false) async {
        guard let store, let cloud, session == active else { return }
        if cloudBusy {
            if queueIfBusy { pendingEditSync = active }
            return
        }
        cloudBusy = true
        defer {
            cloudBusy = false
            if let next = pendingEditSync {
                pendingEditSync = nil
                Task { await synchronize(next, queueIfBusy: true) }
            }
        }
        do {
            if !enable, try await !store.syncEnabled(active.box) { return }
            guard session == active else { return }
            cloudStatus = "正在同步「" + active.box.name + "」"
            try await cloud.synchronize(active, enable: enable, passwordChoice: choice)
            if !UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") {
                UserDefaults.standard.set(true, forKey: "CloudNotificationsEnabled")
                registerCloudNotifications()
            }
            let contents = try await store.contents(active)
            guard session == active else { return }
            show(contents, session: active)
            cloudStatus = "已同步「" + active.box.name + "」"
        } catch {
            if session == active { cloudStatus = error.localizedDescription }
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
    func tick() {
        if (session != nil || panel != nil || busy), Date().timeIntervalSince(lastActivity) >= Double(autoLockMinutes * 60) { lock() }
    }
    var groups: [(item: UUID, versions: [Revision])] {
        allGroups.filter { $0.versions.count > 1 || $0.versions.first?.value != nil }
    }
    var availableTags: [String] {
        Entry.uniqueTags(heads.flatMap { $0.value?.tags ?? [] })
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
    var allGroups: [(item: UUID, versions: [Revision])] {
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

struct UnlockGate {
    enum Page: Equatable { case loading, shortcut, password }
    var checkedBoxID: UUID?
    var biometricsAvailable = false
    var allowsMacPassword = false
    var needsMasterConfirmation = false
    var usingPassword = false

    func shortcut(deviceEnabled: Bool, biometric: @autoclosure () -> (title: String, symbol: String)) -> (title: String, symbol: String)? {
        if allowsMacPassword { return (biometricsAvailable ? "Touch ID 或 Mac 登录密码" : "Mac 登录密码", "macbook") }
        return deviceEnabled && biometricsAvailable ? biometric() : nil
    }

    func page(for id: UUID, deviceEnabled: Bool) -> Page {
        guard checkedBoxID == id else { return .loading }
        return !usingPassword && !needsMasterConfirmation && (allowsMacPassword || deviceEnabled && biometricsAvailable)
            ? .shortcut : .password
    }

    mutating func activate(hasTypedPassword: Bool, biometricsAvailable: Bool) {
        if hasTypedPassword { usingPassword = true }
        self.biometricsAvailable = biometricsAvailable
    }

    mutating func handle(_ error: Error, biometricsAvailable: Bool) -> String? {
        if error as? VaultError == .masterConfirmationRequired { needsMasterConfirmation = true }
        else if !biometricsAvailable && !allowsMacPassword {
            self.biometricsAvailable = false
            usingPassword = true
        } else if (error as? LAError)?.code != .userCancel {
            usingPassword = true
            return error.localizedDescription
        }
        return nil
    }
}

private struct UnlockSelection: Equatable {
    let box: UUID?
    let epoch: UUID
    let session: Session?
}

struct MFAEditorContext {
    let item: UUID
    let title: String
    let domain: String
    let username: String
}

private enum SecurityTool: String, Identifiable {
    case command, generator, audit
    #if os(macOS)
    case localUnlock
    #endif
    var id: String { rawValue }
}

#if os(macOS)
enum LibraryCollection: Hashable {
    case kind(Entry.Kind), enclaveSSH, softwareSSH, developerSecrets

    var kind: Entry.Kind {
        switch self {
        case .kind(let kind): kind
        case .enclaveSSH, .softwareSSH: .ssh
        case .developerSecrets: .environment
        }
    }

    var title: String {
        switch self {
        case .kind(.seed): "钱包与助记词"
        case .kind(let kind): kind.label
        case .enclaveSSH: EntryTypeAppearance.enclaveSSH.title
        case .softwareSSH: "软件 SSH"
        case .developerSecrets: ".env 与 API 密钥"
        }
    }

    func contains(_ entry: Entry) -> Bool {
        switch self {
        case .kind(let kind): entry.kind == kind
        case .enclaveSSH: entry.kind == .ssh && entry.isDeviceBound
        case .softwareSSH: entry.kind == .ssh && !entry.isDeviceBound
        case .developerSecrets: entry.kind == .environment || entry.kind == .token
        }
    }
}
#endif

struct VaultWindow: View {
    private enum TagGroup: Hashable {
        case all, untagged, named(String)

        var identifier: String {
            switch self {
            case .all: "tagGroup.all"
            case .untagged: "tagGroup.untagged"
            case .named(let name): "tagGroup.name." + VaultName.key(name)
            }
        }

        func includes(_ entry: Entry) -> Bool {
            switch self {
            case .all: true
            case .untagged: entry.tags.isEmpty
            case .named(let name): entry.hasTag(name)
            }
        }
    }
    #if os(macOS)
    @ObservedObject var model: VaultWorkspace
    init(model: VaultWorkspace, appearanceStore: UserDefaults? = nil) {
        self.model = model
        _appearance = AppStorage(wrappedValue: "system", "workspaceAppearance", store: appearanceStore)
    }
    #else
    @StateObject private var model = VaultWorkspace()
    #endif
    @State private var credentialEnvelopeID: String?
    @State private var confirmingAutoFill = false
    @State private var autoFillAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State private var autoFillPassword = ""
    @State private var showingDeveloper = false
    @State private var securityTool: SecurityTool?
    @State private var nextToolAction: (() -> Void)?
    @State private var mfaEditor: MFAEditorContext?
    @State private var domainFilter: AssetDomainBadge.Domain?
    @State private var showingCloud = false
    @State private var biometricEnrollment: BiometricEnrollment?
    private var deviceEnabled: Bool { biometricEnrollment?.isAvailableOnThisDevice == true }
    @State private var allowsSSHPrivateKeyPassword = false
    @State private var unlockGate = UnlockGate()
    @State private var opening = false
    @State private var revealedLogin: UUID?
    @State private var query = ""
    @State private var searching = false
    @State private var favoritesOnly = false
    @State private var conflictsOnly = false
    @State private var deletedOnly = false
    @State private var showingVersions = false
    @State private var category: Entry.Kind?
    @State private var tagGroup = TagGroup.all
    @FocusState private var passwordFocused: Bool
    @State private var libraryColumn = NavigationSplitViewColumn.content
    @State private var lockedColumn = NavigationSplitViewColumn.detail
    @State private var password = ""
    @Environment(\.scenePhase) private var phase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(macOS)
    @State private var eventMonitor: Any?
    @State private var workspaceTool: SecurityTool?
    @State private var collection: LibraryCollection?
    @AppStorage("workspaceAppearance") private var appearance = "system"
    @State private var recentOnly = false
    @State private var recentItems: [UUID] = []
    @State private var confirmingAgentStop = false
    @State private var deletingEntry: Revision?
    @FocusState private var entrySearchFocused: Bool
    #endif
    #if !os(macOS)
    private let timer = Timer.publish(every: 5, on: .main, in: .common).autoconnect()
    #endif

    private var visibleGroups: [(item: UUID, versions: [Revision])] {
        let groups = model.allGroups.filter { group in
            let deleted = group.versions.count == 1 && group.versions.first?.value == nil
            if deletedOnly { return deleted && (query.isEmpty || model.deletedTitles[group.item]?.localizedCaseInsensitiveContains(query) == true) }
            guard !deleted, !conflictsOnly || group.versions.count > 1 else { return false }
            if group.versions.allSatisfy({ $0.value == nil }) {
                #if os(macOS)
                if collection != nil { return false }
                #endif
                return category == nil && tagGroup == .all && domainFilter == nil && !favoritesOnly && query.isEmpty
            }
            return group.versions.contains { revision in
                guard let entry = revision.value else { return false }
                #if os(macOS)
                if let collection, !collection.contains(entry) { return false }
                #endif
                return tagGroup.includes(entry) && (domainFilter == nil || domain(for: entry) == domainFilter) && (!favoritesOnly || entry.isFavorite) && (category == nil || category == entry.kind) &&
                    entry.matchesLibrarySearch(query, verifiedAddresses: model.verifiedWalletAddresses[revision.id])
            }
        }
        #if os(macOS)
        if recentOnly && !deletedOnly {
            let byID = Dictionary(uniqueKeysWithValues: groups.map { ($0.item, $0) })
            return recentItems.compactMap { byID[$0] }
        }
        #endif
        return groups
    }
    private func resetFilters() {
        query = ""; category = nil; favoritesOnly = false; conflictsOnly = false; deletedOnly = false; tagGroup = .all
        domainFilter = nil
        #if os(macOS)
        workspaceTool = nil
        recentOnly = false
        collection = nil
        #endif
    }

    private func domain(for entry: Entry) -> AssetDomainBadge.Domain {
        if entry.isDeviceBound { return .enclave }
        return model.cloudDomainEnabled ? .cloud : .local
    }

    private func openItem(_ id: UUID) {
        resetFilters()
        model.itemID = id
        libraryColumn = .detail
    }

    private func newEntry() {
        #if os(macOS)
        workspaceTool = nil
        #endif
        model.panel = .edit(UUID(), [])
    }

    private func findEntries() {
        #if os(macOS)
        workspaceTool = nil
        libraryColumn = .content
        entrySearchFocused = true
        #else
        searching = true
        #endif
    }

    private func openTool(_ tool: SecurityTool) {
        #if os(macOS)
        if tool == .audit || tool == .generator {
            workspaceTool = tool
            return
        }
        #endif
        securityTool = tool
    }

    private func domainButton(_ domain: AssetDomainBadge.Domain) -> some View {
        let count = model.groups.count { group in
            group.versions.contains { $0.value.map { self.domain(for: $0) == domain } == true }
        }
        let selected = domainFilter == domain
        let title = domain == .enclave ? "硬件隔区" : domain.rawValue
        return Button {
            resetFilters()
            if !selected { domainFilter = domain }
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: domain.symbol)
                    .foregroundStyle(selected ? Color.primary : domain.color)
                    .frame(width: 17).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(domain == .cloud ? "iCloud" : title)
                        .fontWeight(selected ? .semibold : .regular)
                        .lineLimit(2)
                    if domain == .cloud {
                        Text("CloudKit E2EE").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                .layoutPriority(1)
                Spacer(minLength: 0)
                if domain == .enclave { AssetDomainBadge(domain: .enclave, showsSymbol: false).fixedSize() }
                Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    .fixedSize()
                #if !os(macOS)
                sidebarSelectionMark(selected)
                #endif
            }
            #if os(macOS)
            .vaultSidebarRow(selected: selected)
            #else
            .vaultSidebarAction()
            #endif
        }
        #if os(macOS)
        .buttonStyle(.plain)
        #else
        .buttonStyle(.borderless)
        #endif
        .accessibilityLabel(domain == .enclave ? "硬件隔区，SEP Secure Enclave" : title)
        .accessibilityValue("\(count) 个条目")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var hasActiveFilters: Bool {
        #if os(macOS)
        if collection != nil || recentOnly { return true }
        #endif
        return !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            category != nil || tagGroup != .all || domainFilter != nil ||
            favoritesOnly || conflictsOnly || deletedOnly
    }

    #if os(macOS)
    @ViewBuilder private func entryContextMenu(group: (item: UUID, versions: [Revision])) -> some View {
        let revision = group.versions.first { $0.value != nil }
        if let revision, let entry = revision.value {
            let single = group.versions.count == 1
            switch entry.kind {
            case .login:
                if !entry.username.isEmpty {
                    Button { model.copySecret(entry.username) } label: {
                        Label("复制用户名", systemImage: "person")
                    }
                }
                if !entry.secret.isEmpty {
                    Button { model.copySecret(entry.secret) } label: {
                        Label("复制密码", systemImage: "doc.on.doc")
                    }
                }
                if let token = PasswordAudit.linkedTimeCode(for: revision, in: model.heads) {
                    Button {
                        let now = Date()
                        model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                    } label: {
                        Label("复制动态验证码", systemImage: "clock.arrow.circlepath")
                    }
                }
            case .totp:
                if let token = try? TimeCode(entry.secret) {
                    Button {
                        let now = Date()
                        model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                    } label: {
                        Label("复制当前验证码", systemImage: "clock.arrow.circlepath")
                    }
                }
            case .token:
                if !entry.secret.isEmpty {
                    Button { model.copySecret(entry.secret) } label: {
                        Label("复制 API Token", systemImage: "doc.on.doc")
                    }
                }
            case .ssh:
                if let key = try? SSHIdentity(entry.secret) {
                    let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                    Button { model.copySecret(publicKey) } label: {
                        Label("复制公钥", systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint) } label: {
                        Label("复制指纹", systemImage: "number")
                    }
                }
            case .sshPublic:
                if let key = try? SSHPublicIdentity(entry.secret) {
                    Button { model.copySecret(key.authorizedKey) } label: {
                        Label(key.isCertificate ? "复制证书" : "复制公钥", systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint) } label: {
                        Label("复制指纹", systemImage: "number")
                    }
                }
            case .hardware:
                if let serial = entry.hardware?.serial, !serial.isEmpty {
                    Button { model.copySecret(serial) } label: {
                        Label("复制序列号", systemImage: "number")
                    }
                }
            default:
                EmptyView()
            }
            Divider()
            if single {
                Button { model.toggleFavorite(revision) } label: {
                    Label(entry.isFavorite ? "取消收藏" : "收藏",
                          systemImage: entry.isFavorite ? "star.slash" : "star")
                }
                .disabled(model.busy)
                Button { edit(revision, among: group.versions) } label: {
                    Label("编辑条目…", systemImage: "pencil")
                }
                .disabled(model.busy)
            }
            Button {
                model.itemID = group.item
                showingVersions = true
            } label: {
                Label("版本历史…", systemImage: "clock.arrow.circlepath")
            }
            .disabled(model.busy)
            if single {
                Divider()
                Button(role: .destructive) { deletingEntry = revision } label: {
                    Label("删除条目…", systemImage: "trash")
                }
                .disabled(model.busy)
            }
        } else {
            Button {
                model.itemID = group.item
                showingVersions = true
            } label: {
                Label("查看历史并恢复…", systemImage: "clock.arrow.circlepath")
            }
            .disabled(model.busy)
        }
    }
    #endif

    @ViewBuilder private var activeFilterChips: some View {
        let hasChips = deletedOnly || favoritesOnly || conflictsOnly || domainFilter != nil ||
            category != nil || tagGroup != .all || {
                #if os(macOS)
                return recentOnly
                #else
                return false
                #endif
            }()
        if hasChips {
            VaultBadgeFlow {
                if deletedOnly {
                    VaultFilterChip(title: "已删除条目", symbol: "trash") { deletedOnly = false }
                }
                if !deletedOnly && favoritesOnly {
                    VaultFilterChip(title: "仅看收藏", symbol: "star.fill") { favoritesOnly = false }
                }
                #if os(macOS)
                if !deletedOnly && recentOnly {
                    VaultFilterChip(title: "最近使用", symbol: "clock") { recentOnly = false }
                }
                #endif
                if !deletedOnly && conflictsOnly {
                    VaultFilterChip(title: "版本冲突", symbol: "arrow.triangle.branch") { conflictsOnly = false }
                }
                if !deletedOnly, let domainFilter {
                    VaultFilterChip(
                        title: domainFilter == .enclave ? "硬件隔区" : domainFilter.rawValue,
                        symbol: domainFilter.symbol
                    ) { self.domainFilter = nil }
                }
                if !deletedOnly, let category {
                    VaultFilterChip(
                        title: category.label,
                        symbol: category.typeAppearance.symbol,
                        accessibilityRemoveLabel: "清除" + category.label + "筛选"
                    ) { self.category = nil }
                }
                if !deletedOnly, tagGroup != .all {
                    VaultFilterChip(
                        title: tagGroupTitle,
                        symbol: tagGroup == .untagged ? "tag.slash" : "tag",
                        accessibilityRemoveLabel: "清除标签筛选：" + tagGroupTitle
                    ) { tagGroup = .all }
                }
            }
            .padding(.top, 2)
        }
    }

    private func entryList(box: Box) -> some View {
        let groups = visibleGroups
        return List(selection: $model.itemID) {
            ForEach(groups, id: \.item) { group in
                let revision = group.versions.first { $0.value != nil }
                let value = revision?.value
                let type = value?.typeAppearance ?? .deleted
                let favorite = group.versions.contains { $0.value?.isFavorite == true }
                let badgeDomain = value.map { domain(for: $0) }
                NavigationLink(value: group.item) {
                    HStack(alignment: .top, spacing: 10) {
                        VaultGlyph(symbol: type.symbol, color: type.color, size: 32)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Text(value?.title ?? model.deletedTitles[group.item] ?? "删除记录")
                                    .font(.body.weight(.semibold)).lineLimit(2)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                if favorite {
                                    VaultStatusIcon(title: "已收藏", symbol: "star.fill").foregroundStyle(VaultPalette.brass)
                                }
                                if let badgeDomain {
                                    AssetDomainBadge(domain: badgeDomain, compact: true).fixedSize()
                                }
                            }
                            entryRowMetadata(type: type, revision: revision, versions: group.versions)
                        }
                    }.padding(.vertical, 7).contentShape(Rectangle())
                    #if os(macOS)
                    .padding(.horizontal, 8)
                    #endif
                }.accessibilityIdentifier("entryRow." + (value?.title ?? ""))
                #if os(macOS)
                .contextMenu { entryContextMenu(group: group) }
                .listRowSeparator(.hidden)
                .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                #endif
            }
        }
        #if os(macOS)
        .listStyle(.inset)
        .tint(VaultPalette.accent)
        .alternatingRowBackgrounds(.disabled)
        .scrollContentBackground(.hidden)
        .background(VaultPalette.library)
        #endif
        .overlay {
            if groups.isEmpty {
                if model.groups.isEmpty && !hasActiveFilters {
                    let hasDeleted = model.allGroups.contains { $0.versions.count == 1 && $0.versions.first?.value == nil }
                    ContentUnavailableView {
                        Label("保险箱还是空的", systemImage: "tray")
                    } description: {
                        Text("添加登录凭证、SSH 密钥、验证码或安全笔记，所有内容均在本机加密保存。")
                    } actions: {
                        Button(action: newEntry) {
                            Label("新建条目", systemImage: "plus")
                        }
                        .vaultAction(prominent: true)
                        .disabled(model.busy)
                        if hasDeleted {
                            Button("查看已删除条目") { resetFilters(); deletedOnly = true }
                                .vaultAction()
                        }
                    }
                } else {
                    ContentUnavailableView {
                        Label(deletedOnly ? "没有已删除条目" : "没有匹配的条目",
                              systemImage: deletedOnly ? "trash" : "magnifyingglass")
                    } description: {
                        if !query.isEmpty {
                            Text("没有找到包含「\(query)」的条目。")
                        } else if deletedOnly {
                            Text("删除的条目会保留在这里，方便随时从版本历史中恢复。")
                        } else {
                            Text("当前筛选条件下暂无条目。")
                        }
                    } actions: {
                        Button(deletedOnly ? "返回全部条目" : "清除筛选和搜索", action: resetFilters)
                            .vaultAction()
                    }
                }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                #if os(macOS)
                librarySearchBar
                #endif
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(listTitle)
                        #if os(macOS)
                        .font(.headline)
                        #else
                        .font(.title2.weight(.semibold))
                        #endif
                        .lineLimit(2).accessibilityAddTraits(.isHeader)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text("\(groups.count) 项").font(.caption.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                        .accessibilityLabel("共 " + String(groups.count) + " 个条目")
                    #if os(macOS)
                    entryFilterMenu
                    #endif
                }
                activeFilterChips
                let conflictCount = model.allGroups.count { $0.versions.count > 1 }
                if conflictCount > 0 && !conflictsOnly {
                    Button {
                        resetFilters()
                        conflictsOnly = true
                    } label: {
                        Label("查看冲突（" + String(conflictCount) + "）", systemImage: "arrow.triangle.branch")
                            .font(.caption.weight(.medium))
                    }.buttonStyle(.borderless)
                }
            }.padding(.horizontal, 14).padding(.vertical, 10)
                #if os(macOS)
                .background(VaultPalette.library)
                .overlay(alignment: .bottom) { Divider() }
                #else
                .background(.bar)
                #endif
        }
        .onChange(of: groups.map(\.item), initial: true) { _, visible in
            #if os(macOS)
            if model.itemID.flatMap({ visible.contains($0) ? $0 : nil }) == nil {
                model.itemID = visible.first
            }
            #else
            if let item = model.itemID, !visible.contains(item) { model.itemID = nil }
            #endif
        }
        #if !os(macOS)
        .navigationTitle(box.name)
        .searchable(text: $query, isPresented: $searching, prompt: "搜索标题、账号、域名或标签")
        .toolbar { entryFilterMenu }
        #endif
    }

    private var entryFilterMenu: some View {
        Menu {
                Picker("类型", selection: Binding(get: { category }, set: { kind in
                    category = kind
                    #if os(macOS)
                    collection = nil
                    #endif
                })) {
                    Text("全部类型").tag(nil as Entry.Kind?)
                    ForEach(Entry.Kind.allCases, id: \.self) { Text($0.label).tag(Optional($0)) }
                }.disabled(deletedOnly)
                Toggle("仅看收藏", isOn: $favoritesOnly).disabled(deletedOnly)
                Toggle("仅看冲突", isOn: $conflictsOnly).disabled(deletedOnly)
                Toggle("已删除条目", isOn: $deletedOnly)
                Button("清除筛选和搜索", action: resetFilters)
        } label: {
            Label("筛选条目", systemImage: category != nil || tagGroup != .all || domainFilter != nil || favoritesOnly || conflictsOnly || deletedOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                .labelStyle(.iconOnly)
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("筛选条目")
        #endif
    }

    #if os(macOS)
    private var librarySearchBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(entrySearchFocused ? Color.accentColor : .secondary)
                    .accessibilityHidden(true)
                TextField("搜索条目 (⌘F)", text: $query)
                    .textFieldStyle(.plain)
                    .accessibilityLabel("搜索标题、账号、域名、地址或标签")
                    .accessibilityIdentifier("library.search")
                    .focused($entrySearchFocused)
                    .onKeyPress(.escape) {
                        guard !query.isEmpty || entrySearchFocused else { return .ignored }
                        query = ""
                        entrySearchFocused = false
                        return .handled
                    }
                if !query.isEmpty {
                    VaultIconAction("清除搜索", systemImage: "xmark.circle.fill") { query = "" }
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 30)
            .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(entrySearchFocused ? Color.accentColor.opacity(0.85) : .clear, lineWidth: 1.5)
                    .allowsHitTesting(false)
            }
            Button(action: newEntry) {
                Label("新建条目", systemImage: "plus").labelStyle(.iconOnly)
                    .frame(width: 23, height: 23)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.roundedRectangle(radius: 8))
            .tint(VaultPalette.accent)
            .controlSize(.small)
            .help("新建条目 ⌘N")
            .accessibilityIdentifier("library.new")
            .disabled(model.busy)
        }
        .padding(.bottom, 4)
    }
    #endif

    private func librarySummary(_ entry: Entry) -> String {
        switch entry.kind {
        case .ssh: return entry.sshComment ?? ""
        case .hardware:
            guard let inventory = entry.hardware else { return "" }
            return inventory.serial.isEmpty ? inventory.services : "#" + inventory.serial
        case .seed:
            let count = entry.secret.split(whereSeparator: \.isWhitespace).count
            return "\(count) 词"
        case .environment:
            guard let variables = try? EnvironmentSet.parse(entry.secret) else { return "" }
            return "\(variables.count) 个变量"
        default:
            let title = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
            return [entry.username, entry.service ?? ""]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty && $0.caseInsensitiveCompare(title) != .orderedSame } ?? ""
        }
    }

    private func entryRowMetadata(type: EntryTypeAppearance, revision: Revision?, versions: [Revision]) -> some View {
        let conflicted = versions.count > 1
        return HStack(alignment: .firstTextBaseline, spacing: 5) {
            VaultEntryTypeCaption(type: type).lineLimit(1).layoutPriority(1)
            if conflicted {
                VaultBadge(title: "冲突", symbol: "arrow.triangle.branch")
                    .fixedSize().accessibilityLabel("版本冲突").help("版本冲突")
            } else if let revision, let entry = revision.value {
                if entry.isDeviceBound {
                    SigningDeviceLabel(entry: entry, compact: true).id(revision.id)
                }
                if let warning = model.passwordWarnings[revision.id] {
                    VaultStatusIcon(title: "密码告警：" + warning, symbol: "exclamationmark.triangle")
                }
            }
            #if !os(macOS)
            let tags = Entry.uniqueTags(versions.flatMap { $0.value?.tags ?? [] })
            if !tags.isEmpty {
                Label("\(tags.count)", systemImage: "tag")
                    .fixedSize().accessibilityLabel("\(tags.count) 个标签")
            }
            #endif
            if !conflicted, let entry = revision?.value {
                let summary = librarySummary(entry)
                if !summary.isEmpty {
                    Text("· " + summary).lineLimit(1)
                }
            }
        }.font(.caption).foregroundStyle(.secondary)
    }

    private func sidebarSelectionMark(_ selected: Bool) -> some View {
        Image(systemName: "checkmark").font(.caption.weight(.semibold)).foregroundStyle(.tint)
            .opacity(selected ? 1 : 0).accessibilityHidden(true)
    }

    private var listTitle: String {
        if deletedOnly { return "已删除条目" }
        if conflictsOnly { return favoritesOnly ? "收藏中的冲突" : "版本冲突" }
        if favoritesOnly { return "个人收藏" }
        if let domainFilter { return domainFilter == .enclave ? "硬件隔区" : domainFilter.rawValue }
        #if os(macOS)
        if recentOnly { return "最近使用" }
        if let collection { return collection.title }
        #endif
        if let category { return category.label }
        return tagGroup == .all ? "全部项目" : tagGroupTitle
    }
    private var tagGroupTitle: String {
        switch tagGroup {
        case .all: "全部标签"
        case .untagged: "无标签"
        case .named(let name): name
        }
    }
    private func tagGroupButton(_ title: String, _ group: TagGroup) -> some View {
        let selected = tagGroup.identifier == group.identifier && !deletedOnly
        return Button {
            resetFilters()
            tagGroup = group
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: group == .untagged ? "tag.slash" : "tag")
                    .foregroundStyle(selected ? Color.primary : .secondary)
                    .frame(width: 17).accessibilityHidden(true)
                Text(title)
                    .fontWeight(selected ? .semibold : .regular)
                    .lineLimit(2)
                Spacer(minLength: 0)
                #if !os(macOS)
                sidebarSelectionMark(selected)
                #endif
            }
            #if os(macOS)
            .vaultSidebarRow(selected: selected)
            #else
            .vaultSidebarAction()
            #endif
        }
        #if os(macOS)
        .buttonStyle(.plain)
        #else
        .buttonStyle(.borderless)
        #endif
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier(group.identifier)
    }

    #if os(macOS)
    private func sidebarFilter(_ title: String, symbol: String, color: Color, count: Int? = nil,
                               selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: symbol)
                    .symbolRenderingMode(.monochrome)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(selected ? Color.primary : color)
                    .frame(width: 17).accessibilityHidden(true)
                Text(title).fontWeight(selected ? .semibold : .regular).lineLimit(1)
                Spacer(minLength: 0)
                if let count {
                    Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            .vaultSidebarRow(selected: selected)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var workspaceSidebarSections: some View {
        let groups = model.groups
        let sections: [(String, [LibraryCollection])] = [
            ("身份", [.kind(.login), .kind(.passkey), .kind(.totp)]),
            ("开发", [.enclaveSSH, .softwareSSH, .developerSecrets]),
            ("数字资产", [.kind(.seed), .kind(.hardware)])
        ]
        return Group {
            sidebarGroup("常用") {
                sidebarFilter("全部", symbol: "square.stack", color: VaultPalette.steel, count: groups.count,
                              selected: workspaceTool == nil && collection == nil && tagGroup == .all && category == nil && domainFilter == nil
                                && !favoritesOnly && !recentOnly && !conflictsOnly && !deletedOnly) {
                    resetFilters()
                    libraryColumn = .content
                }.accessibilityIdentifier("library.all")
                sidebarFilter("收藏", symbol: "star.fill", color: VaultPalette.brass,
                              count: groups.count { $0.versions.contains { $0.value?.isFavorite == true } },
                              selected: workspaceTool == nil && favoritesOnly) {
                    resetFilters()
                    favoritesOnly = true
                    libraryColumn = .content
                }
                sidebarFilter("最近", symbol: "clock", color: .secondary,
                              count: groups.count { recentItems.contains($0.item) },
                              selected: workspaceTool == nil && recentOnly && !deletedOnly) {
                    resetFilters()
                    recentOnly = true
                    libraryColumn = .content
                }
            }
            ForEach(sections, id: \.0) { title, collections in
                sidebarGroup(title) {
                    ForEach(collections, id: \.self) { item in collectionButton(item) }
                }
            }
        }
    }

    private func collectionButton(_ item: LibraryCollection) -> some View {
        let count = model.groups.count { group in group.versions.contains { $0.value.map(item.contains) == true } }
        let type: EntryTypeAppearance = item == .enclaveSSH ? .enclaveSSH : item.kind.typeAppearance
        return sidebarFilter(item.title, symbol: type.symbol, color: type.color, count: count,
                             selected: workspaceTool == nil && collection == item) {
            resetFilters()
            collection = item
            libraryColumn = .content
        }
    }

    private var workspaceSidebarHeader: some View {
        HStack(spacing: 6) {
            VaultMark(size: 24)
            Text("ZeroVault").font(.headline).fixedSize()
            Spacer(minLength: 0)
            if model.session != nil {
                VaultIconAction("命令面板", systemImage: "command", color: VaultPalette.steel) { openTool(.command) }
                VaultIconAction("锁定", systemImage: "lock", color: VaultPalette.steel) { model.lock() }
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private func connectionLabel(_ title: String, status: String, symbol: String, color: Color) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).foregroundStyle(color).frame(width: 18).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.medium))
                Text(status).font(.caption).foregroundStyle(.secondary)
            }
            .lineLimit(1)
            Spacer(minLength: 0)
        }.contentShape(Rectangle()).help(status)
    }
    #endif

    private var sidebar: some View {
        #if os(macOS)
        desktopSidebar
            .navigationSplitViewColumnWidth(min: 194, ideal: 224, max: 290)
        #else
        List(selection: Binding(get: { model.selected?.id }, set: { id in
            if let box = model.boxes.first(where: { $0.id == id }) { model.select(box) }
        })) {
            Section("我的保险箱") {
                ForEach(model.boxes) { box in
                    NavigationLink(value: box.id) { sidebarBoxLabel(box) }
                }
            }
            if model.session != nil {
                Section("安全域") {
                    domainButton(.enclave)
                    domainButton(model.cloudDomainEnabled ? .cloud : .local)
                }
            }
            if model.session != nil && !model.heads.isEmpty {
                Section("标签") { sidebarTags }
            }
            Section("连接") {
                Button { showingCloud = true } label: { Label("iCloud 同步", systemImage: "icloud") }
            }.buttonStyle(.borderless).disabled(model.busy)
        }
        .listStyle(.sidebar)
        .navigationTitle("ZeroVault")
        .navigationSplitViewColumnWidth(min: 175, ideal: 208, max: 290)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Divider()
                if model.session != nil {
                    Text("安全工具与审计").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        .padding(.bottom, 2).accessibilityAddTraits(.isHeader)
                    Button { openTool(.generator) } label: {
                        Label("密码与密钥生成器", systemImage: "wand.and.stars").vaultSidebarAction()
                    }
                    Button { openTool(.audit) } label: {
                        Label("安全健康度", systemImage: "checkmark.shield").vaultSidebarAction()
                    }
                    Divider().padding(.vertical, 3)
                }
                sidebarSetupActions
            }
            .buttonStyle(.borderless).controlSize(.large)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16).padding(.bottom, 8)
            .background(.bar)
            .disabled(!model.ready || model.busy)
        }
        #endif
    }

    private func sidebarBoxLabel(_ box: Box) -> some View {
        let active = model.session?.box == box
        return HStack(spacing: 8) {
            VaultGlyph(symbol: active ? "lock.open" : "lock", color: active ? VaultPalette.steel : .secondary, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(box.name).font(.callout.weight(.medium)).lineLimit(1)
                Text(active ? "已解锁" : "已锁定").font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }

    @ViewBuilder private var sidebarTags: some View {
        tagGroupButton("全部标签", .all)
        ForEach(model.availableTags, id: \.self) { tagGroupButton($0, .named($0)) }
        tagGroupButton("无标签", .untagged)
    }

    @ViewBuilder private var sidebarSetupActions: some View {
        Button { model.panel = .create } label: {
            Label("新建保险箱", systemImage: "plus.circle").vaultSidebarAction()
        }
        Button { opening = true } label: {
            Label("从备份恢复", systemImage: "arrow.counterclockwise").vaultSidebarAction()
        }
    }

    #if os(macOS)
    private func sidebarGroup<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                .padding(.horizontal, 6).padding(.bottom, 2)
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }

    var sidebarBoxMenu: some View {
        Menu {
            ForEach(model.boxes) { box in
                Button { model.select(box) } label: {
                    if model.selected == box {
                        Label(box.name, systemImage: "checkmark")
                    } else {
                        Text(box.name)
                    }
                }
            }
        } label: {
            HStack(spacing: 8) {
                if let selected = model.selected {
                    sidebarBoxLabel(selected)
                } else {
                    Text("选择保险箱")
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 10).padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 11))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .help("切换保险箱")
        .accessibilityLabel("切换保险箱")
        .accessibilityValue(model.selected.map { $0.name + (model.session?.box == $0 ? "，已解锁" : "，已锁定") } ?? "未选择")
        .accessibilityIdentifier("sidebar.vaultSwitcher")
        .disabled(model.busy || model.panel != nil || model.exporting)
    }

    private var desktopSidebar: some View {
        VStack(spacing: 0) {
            workspaceSidebarHeader
            sidebarBoxMenu.padding(.horizontal, 12).padding(.bottom, 6)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 15) {
                    if model.session != nil {
                        workspaceSidebarSections
                        sidebarGroup("安全工具") {
                            sidebarFilter("凭据生成器", symbol: "wand.and.stars", color: VaultPalette.steel,
                                          selected: workspaceTool == .generator) { openTool(.generator) }
                            sidebarFilter("安全健康度", symbol: "checkmark.shield", color: VaultPalette.teal,
                                          selected: workspaceTool == .audit) { openTool(.audit) }
                        }
                        sidebarGroup("安全域") {
                            domainButton(.enclave)
                            domainButton(model.cloudDomainEnabled ? .cloud : .local)
                        }
                        let extraKinds: [Entry.Kind] = [.note, .sshPublic]
                        let present = extraKinds.filter { kind in model.heads.contains { $0.value?.kind == kind } }
                        if !present.isEmpty {
                            sidebarGroup("其他条目") {
                                ForEach(present, id: \.self) { collectionButton(.kind($0)) }
                            }
                        }
                        if !model.heads.isEmpty { sidebarGroup("标签") { sidebarTags } }
                    }
                }
                .padding(.horizontal, 10).padding(.vertical, 10)
            }
            .scrollBounceBehavior(.basedOnSize)
            .accessibilityIdentifier("library.sidebar")
            Divider()
            desktopSidebarFooter
        }
        .foregroundStyle(Color(nsColor: .labelColor))
        .background(VaultPalette.sidebar)
    }

    private var desktopSidebarFooter: some View {
        VStack(alignment: .leading, spacing: 5) {
            if model.session != nil || model.sockets != nil {
                HStack(spacing: 4) {
                    Button { showingDeveloper = true } label: {
                        connectionLabel("本机 SSH 与 CLI", status: model.sockets == nil ? "代理未启动" : "代理运行中",
                                        symbol: "terminal", color: VaultPalette.teal)
                    }
                    Toggle("本机 SSH 与 CLI 代理", isOn: Binding(
                        get: { model.sockets != nil },
                        set: { enabled in
                            if enabled { model.startSockets() } else { confirmingAgentStop = true }
                        }))
                        .labelsHidden().toggleStyle(.switch).controlSize(.small).tint(.green)
                        .help(model.sockets == nil ? "启动本机 SSH 与 CLI 代理" : "停止代理并锁定当前箱…")
                }
                .padding(8)
                .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
                if !model.sshRequests.isEmpty {
                    Menu {
                        ForEach(model.sshRequests) { request in
                            Button(request.process + " · " + request.requestID) { model.presentSSHRequest(request) }
                        }
                    } label: { Label("SSH 待确认（\(model.sshRequests.count)）", systemImage: "signature") }
                    .padding(.horizontal, 8)
                }
            }
            HStack(spacing: 4) {
                Button { showingCloud = true } label: {
                    connectionLabel("iCloud CloudKit",
                                    status: model.cloudConnectionStatus,
                                    symbol: "icloud", color: VaultPalette.steel)
                }
                if let session = model.session, model.cloudDomainEnabled {
                    if model.cloudBusy {
                        ProgressView().controlSize(.small).accessibilityLabel("正在同步")
                    } else {
                        VaultIconAction("立即同步", systemImage: "arrow.triangle.2.circlepath") {
                            Task { await model.synchronize(session) }
                        }
                    }
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10).padding(.vertical, 8)
        .disabled(!model.ready || model.busy)
        .confirmationDialog("停止本机代理并锁定当前保险箱？", isPresented: $confirmingAgentStop) {
            Button("停止并锁定") { model.stopSockets(); model.lock() }
            Button("取消", role: .cancel) {}
        }
    }
    #endif

    private var welcome: some View {
        VaultEntryGate(title: "欢迎使用 ZeroVault", subtitle: "创建第一个保险箱，或恢复已有的加密备份。") {
            Button { model.panel = .create } label: {
                Label("创建保险箱", systemImage: "plus").frame(maxWidth: .infinity)
            }.vaultAction(prominent: true)
            Button { opening = true } label: {
                Label("从备份恢复", systemImage: "arrow.counterclockwise").frame(maxWidth: .infinity)
            }.vaultAction()
            if model.cloud != nil {
                Button { showingCloud = true } label: {
                    Label("从 iCloud 下载保险箱", systemImage: "icloud.and.arrow.down").frame(maxWidth: .infinity)
                }.vaultAction()
            }
        }
    }

    fileprivate static let biometricLabel: (title: String, symbol: String) = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return ("Touch ID", "touchid")
        case .faceID: return ("Face ID", "faceid")
        default: return ("生物识别", "person.badge.key")
        }
    }()

    private func lockedVault(_ box: Box) -> some View {
        let shortcut = unlockGate.shortcut(deviceEnabled: deviceEnabled, biometric: Self.biometricLabel)
        let page = unlockGate.page(for: box.id, deviceEnabled: deviceEnabled)
        return VaultEntryGate(title: box.name, subtitle: "解锁保险箱以访问其中的条目。", statusSymbol: "lock.fill") {
            if page == .loading {
                ProgressView().accessibilityLabel("正在载入解锁方式")
            } else if page == .shortcut, let shortcut {
                Button {
                    model.unlockDevice(box, gate: unlockGate) { unlockGate = $0 }
                } label: {
                    Label("使用 " + shortcut.title + " 解锁", systemImage: shortcut.symbol).frame(maxWidth: .infinity)
                }.vaultAction(prominent: true)
                Button("使用主密码") {
                    model.error = nil
                    unlockGate.usingPassword = true
                }
            } else {
                if unlockGate.needsMasterConfirmation {
                    Text("本次需要确认保险箱主密码。").font(.callout).foregroundStyle(.secondary)
                } else if deviceEnabled && !unlockGate.biometricsAvailable && !unlockGate.allowsMacPassword {
                    Text("当前无法使用生物识别，请输入保险箱主密码。")
                        .font(.callout).foregroundStyle(.secondary)
                }
                SecureField("主密码", text: $password).textContentType(.password)
                    .textFieldStyle(.roundedBorder).focused($passwordFocused)
                    .onSubmit(unlock)
                    .task {
                        #if os(macOS)
                        passwordFocused = true
                        #else
                        if unlockGate.usingPassword { passwordFocused = true }
                        #endif
                    }
                Button(action: unlock) {
                    if model.busy {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("正在解锁…")
                        }.frame(maxWidth: .infinity)
                    } else {
                        Label("解锁保险箱", systemImage: "lock.open").frame(maxWidth: .infinity)
                    }
                }
                .vaultAction(prominent: true).disabled(password.isEmpty)
                if let shortcut, !unlockGate.needsMasterConfirmation { Button("使用 " + shortcut.title) { model.error = nil; unlockGate.usingPassword = false; password = "" } }
            }
            if model.busy && page == .shortcut {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在验证身份…").font(.callout).foregroundStyle(.secondary)
                }
            }
            if let error = model.error, model.panel == nil {
                Label(error, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.red)
            }
        }.disabled(model.busy).navigationTitle("解锁保险箱")
        .onChange(of: phase, initial: true) { _, phase in
            if phase == .active {
                unlockGate.activate(hasTypedPassword: !password.isEmpty, biometricsAvailable: VaultStore.biometricsAvailable)
            }
        }
    }

    @ViewBuilder private var navigation: some View {
        if !model.ready {
            VStack(spacing: 12) {
                if model.loadingDirectory { ProgressView("正在打开保险箱目录") }
                else { Button("重新载入保险箱目录") { Task { await model.start() } } }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.boxes.isEmpty {
            NavigationStack { welcome.navigationTitle("ZeroVault") }
        } else if let active = model.session {
            #if os(macOS)
            if let workspaceTool {
                NavigationSplitView {
                    sidebar
                } detail: {
                    if workspaceTool == .audit {
                        passwordReview(embedded: true)
                    } else {
                        VaultSecretGenerator(model: model, embedded: true)
                    }
                }.navigationSplitViewStyle(.balanced)
            } else {
                unlockedNavigation(active)
            }
            #else
            unlockedNavigation(active)
            #endif
        } else {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                if let box = model.selected { lockedVault(box).id(box.id) }
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder private func unlockedNavigation(_ active: Session) -> some View {
        if model.heads.isEmpty {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                VaultEntryGate(title: active.box.name, subtitle: "保险箱已解锁，可以保存第一个条目。", statusSymbol: "lock.open.fill") {
                    Button(action: newEntry) {
                        Label("创建第一个条目", systemImage: "plus").frame(maxWidth: .infinity)
                    }.vaultAction(prominent: true)
                    Button("从备份恢复…") { opening = true }
                }.navigationTitle(active.box.name)
            }
        } else {
            NavigationSplitView(preferredCompactColumn: $libraryColumn) {
                sidebar
            } content: {
                entryList(box: active.box)
                    .navigationSplitViewColumnWidth(min: 235, ideal: 300, max: 440)
            } detail: {
                entryDetail
                    #if os(macOS)
                    .navigationSplitViewColumnWidth(min: 270, ideal: 590)
                    #endif
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder private var entryDetail: some View {
        if let group = visibleGroups.first(where: { $0.item == model.itemID }) {
            let singleVersion = group.versions.count == 1
            VaultDetailSurface {
                if !singleVersion {
                    VaultDetailSection(title: "版本冲突") {
                        Label("选择要保留的版本，再保存合并结果。", systemImage: "arrow.triangle.branch")
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(group.versions) { revision in
                    let value = revision.value
                    VaultDetailSection {
                        #if os(macOS)
                        if !singleVersion { detailHeading(revision, singleVersion: false) }
                        #else
                        detailHeading(revision, singleVersion: singleVersion)
                        #endif
                        if let entry = value {
                            #if os(macOS)
                            if !entry.tags.isEmpty {
                                detailTags(entry)
                            }
                            if singleVersion, entry.kind == .ssh, let key = try? SSHIdentity(entry.secret) {
                                SSHSignatureBanner(key: key, title: entry.title, deviceEnabled: deviceEnabled, model: model)
                            }
                            #endif
                            if entry.isDeviceBound {
                                SigningDeviceLabel(entry: entry, localDeviceName: model.store?.signingDeviceName)
                                    .id(revision.id)
                            }
                            if entry.kind == .login {
                                #if os(macOS)
                                VStack(spacing: 0) { loginFields(entry, revision: revision) }
                                    .padding(.horizontal, 12).vaultInsetPanel()
                                #else
                                loginFields(entry, revision: revision)
                                #endif
                            } else if entry.kind == .note {
                                MarkdownNote(entry.secret)
                            } else {
                                AssetSummary(entry: entry, revision: revision, model: model,
                                             deviceEnabled: deviceEnabled, allowsSSHPrivateKeyPassword: allowsSSHPrivateKeyPassword, singleVersion: singleVersion)
                                    .id(revision.id)
                            }
                            if !singleVersion {
                                Button { edit(revision, among: group.versions) } label: {
                                    Label("选择此版本…", systemImage: "pencil")
                                }
                                .accessibilityIdentifier("entry.edit")
                                #if os(macOS)
                                .vaultAction()
                                #else
                                .buttonStyle(.borderless)
                                #endif
                            }
                        } else if !singleVersion {
                            Button("选择删除版本…") { showingVersions = true }
                        }
                    }
                }
                #if os(macOS)
                if singleVersion, group.versions.first?.value?.kind == .ssh, let session = model.session {
                    SSHSigningAudit(session: session, item: group.item, model: model).id(group.item)
                }
                #endif
                if !singleVersion {
                    VaultDetailSection {
                        Button { showingVersions = true } label: { Label("版本历史", systemImage: "clock.arrow.circlepath") }
                            .buttonStyle(.borderless)
                    }
                }
            }
            #if os(macOS)
            .safeAreaInset(edge: .top, spacing: 0) {
                if singleVersion, let revision = group.versions.first {
                    detailHeading(revision, singleVersion: true)
                        .padding(.horizontal, 24).padding(.vertical, 13)
                        .background(VaultPalette.detail)
                        .overlay(alignment: .bottom) { Divider() }
                }
            }
            #endif
        } else {
            ContentUnavailableView("选择一个条目", systemImage: "doc.text",
                                   description: Text("在条目列表中选择要查看的内容。"))
                #if os(macOS)
                .background(VaultPalette.detail)
                #endif
        }
    }

    @ViewBuilder private func loginFields(_ entry: Entry, revision: Revision) -> some View {
        if !entry.username.isEmpty {
            LabeledContent("用户名 / 邮箱") {
                HStack(spacing: 4) {
                    Text(entry.username).monospaced().textSelection(.enabled)
                    VaultCopyAction("复制用户名") { model.copySecret(entry.username) }
                }
            }
        }
        LabeledContent {
            let revealed = revealedLogin == revision.id
            HStack(spacing: 4) {
                Group {
                    if revealed {
                        Text(entry.secret).textSelection(.enabled).privacySensitive()
                    } else {
                        Text("••••••••••••••••")
                    }
                }
                .monospaced()
                .padding(.horizontal, 7).padding(.vertical, 3)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 5))
                .accessibilityLabel(revealed ? entry.secret : "已隐藏")
                VaultIconAction(revealed ? "隐藏密码" : "显示密码", systemImage: revealed ? "eye.slash" : "eye") {
                    withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                        revealedLogin = revealed ? nil : revision.id
                    }
                }
                VaultCopyAction("复制密码") { model.copySecret(entry.secret) }
            }
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                Text("登录密码")
                if let warning = model.passwordWarnings[revision.id] {
                    Label(warning, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                } else {
                    Text(String(entry.secret.count) + " 位 · 已通过本地密码检查").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        if let token = PasswordAudit.linkedTimeCode(for: revision, in: model.heads) {
            LoginTimeCodeCard(token: token) { code, expiration in
                model.copySecret(code, expiresAt: expiration)
            }
        }
        if let service = entry.service, !service.isEmpty {
            LabeledContent("关联域名（AutoFill）") {
                if let host = try? CredentialDomain.normalize(service), let url = URL(string: "https://" + host) {
                    Link(destination: url) { Label(host, systemImage: "arrow.up.right.square") }
                        .tint(VaultPalette.login)
                } else { Text(service) }
            }
        }
    }

    private func detailTags(_ entry: Entry) -> some View {
        VaultBadgeFlow {
            #if !os(macOS)
            AssetDomainBadge(domain: domain(for: entry))
            #endif
            ForEach(entry.tags, id: \.self) { tag in
                VaultTagBadge(name: tag, wrap: true)
                    .accessibilityIdentifier("entry.detail.tag." + tag)
            }
        }
    }

    private func detailHeading(_ revision: Revision, singleVersion: Bool) -> some View {
        let entry = revision.value
        let type = entry?.typeAppearance ?? .deleted
        #if os(macOS)
        let subtitle = revision.createdAt.map { type.title + " · 更新于 " + $0.formatted(date: .abbreviated, time: .shortened) } ?? type.title
        let badgeDomain = entry.map { domain(for: $0) }
        #else
        let subtitle = (model.selected?.name ?? "") + " · " + type.title
        let badgeDomain = nil as AssetDomainBadge.Domain?
        #endif
        let heading = VaultHeading(title: entry?.title ?? model.deletedTitles[revision.item] ?? "已删除条目",
                                   subtitle: subtitle,
                                   symbol: type.symbol, color: type.color,
                                   domain: badgeDomain)
        return VStack(alignment: .leading, spacing: 10) {
            if singleVersion { headingWithEntryActions(heading, revision: revision) }
            else { heading }
            #if !os(macOS)
            if let entry { detailTags(entry) }
            #endif
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 6)
    }

    private func headingWithEntryActions(_ heading: VaultHeading, revision: Revision) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 12) {
                heading.fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 0)
                entryHeadingActions(revision)
            }
            VStack(alignment: .leading, spacing: 6) {
                heading
                entryHeadingActions(revision).frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
    }

    private func entryHeadingActions(_ revision: Revision) -> some View {
        HStack(spacing: 4) {
            if let entry = revision.value {
                VaultIconAction("编辑条目", systemImage: "pencil") { edit(revision, among: [revision]) }
                    .accessibilityIdentifier("entry.edit")
                    #if os(macOS)
                    .disabled(model.busy)
                    #endif
                VaultIconAction(entry.isFavorite ? "取消收藏" : "收藏",
                                systemImage: entry.isFavorite ? "star.fill" : "star",
                                color: entry.isFavorite ? VaultPalette.brass : .secondary) {
                    model.toggleFavorite(revision)
                }
                .disabled(model.busy)
                #if os(macOS)
                VaultIconAction("删除条目…", systemImage: "trash") { deletingEntry = revision }
                    .disabled(model.busy)
                #endif
            }
            VaultIconAction("版本历史", systemImage: "clock.arrow.circlepath") { showingVersions = true }
        }
    }

    private func edit(_ revision: Revision, among versions: [Revision]) {
        let panel = VaultPanel.edit(revision.item, [revision] + versions.filter { $0.id != revision.id })
        let entry = revision.value
        let needsAuthorization = entry?.kind == .hardware || (entry?.kind == .seed && entry?.walletAddresses == nil)
        if needsAuthorization, let session = model.session {
            model.run { core in
                _ = try await core.revealProtected(revision, session: session)
                return { model.panel = panel }
            }
        } else { model.panel = panel }
    }

    #if os(macOS)
    private var windowActions: VaultWindowActions? {
        guard model.ready, !model.busy, model.panel == nil, !model.exporting, !opening,
              !showingVersions, !showingCloud, securityTool == nil, !showingDeveloper else { return nil }
        return VaultWindowActions(model: model, search: findEntries, restore: { opening = true },
                                  create: newEntry, command: { securityTool = .command })
    }
    #endif

    #if os(macOS)
    var preferredAppearance: ColorScheme? {
        appearance == "system" ? nil : (appearance == "dark" ? .dark : .light)
    }

    var appearanceMenu: some View {
        Menu {
            Picker("外观", selection: $appearance) {
                Text("跟随系统").tag("system")
                Text("浅色").tag("light")
                Text("深色").tag("dark")
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } label: { Label("切换外观", systemImage: "circle.lefthalf.filled").labelStyle(.iconOnly) }
        .help("切换外观")
    }
    #endif

    private func setAutoFill(_ session: Session, enabled: Bool, algorithm: DeviceEnvelopeAlgorithm? = nil, password: String? = nil) {
        model.run { core in
            let updated = try await core.setCredentials(session, enabled: enabled, algorithm: algorithm, password: password)
            return {
                credentialEnvelopeID = enabled ? algorithm?.rawValue : nil
                if !updated { model.message = "本箱设置已保存，系统填充建议将在下次解锁时重试更新。" }
            }
        }
    }

    var operationsMenu: some View {
        Menu {
            Button("新建保险箱…") { model.panel = .create }.keyboardShortcut("n", modifiers: [.command,.shift])
            Button("搜索当前保险箱", action: findEntries).keyboardShortcut("f").disabled(model.session == nil || model.heads.isEmpty)
            Divider()
            if let session = model.session {
                Picker("自动锁定「" + session.box.name + "」", selection: Binding(get: { model.autoLockMinutes }, set: { model.autoLockMinutes = $0 })) {
                    ForEach(VaultWorkspace.lockIntervals, id: \.self) { Text(String($0) + " 分钟").tag($0) }
                }
                Menu("本箱系统填充") {
                    ForEach(DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment), id: \.self) { algorithm in
                        Button((credentialEnvelopeID == algorithm.rawValue ? "重新登记 " : "使用 ") + algorithm.displayName) {
                            autoFillPassword = ""
                            autoFillAlgorithm = algorithm
                            confirmingAutoFill = true
                        }
                    }
                    if credentialEnvelopeID != nil { Button("停用") { setAutoFill(session, enabled: false) } }
                }.disabled((Bundle.main.object(forInfoDictionaryKey: "ZeroVaultAppGroup") as? String ?? "").isEmpty)
            }
            Button("安全健康度…") { openTool(.audit) }.disabled(model.session == nil)
            Button("iCloud 同步…") { showingCloud = true }
            if let session = model.session, VaultStore.biometricsAvailable {
                if biometricEnrollment != nil {
                    Button("重新设置本箱生物识别…") { model.panel = .biometrics }
                    Button("关闭本箱生物识别") {
                        model.run { core in
                            try await core.disableBiometrics(session)
                            return { biometricEnrollment = nil }
                        }
                    }
                } else {
                    Button("启用本箱生物识别…") { model.panel = .biometrics }
                }
            }
            Button("修改主密码…") { model.panel = .password }.disabled(model.session == nil)
            #if os(macOS)
            Divider()
            Button("本机解锁设置…") { openTool(.localUnlock) }.disabled(model.session == nil)
            Button("本机 SSH 与 CLI…") { showingDeveloper = true }.disabled(model.session == nil)
            #endif
            Section("备份与恢复") {
                Button { model.panel = .backup } label: { Label("导出当前箱备份…", systemImage: "square.and.arrow.up") }
                    .disabled(model.session == nil)
                Button { opening = true } label: { Label("从备份恢复…", systemImage: "arrow.counterclockwise") }
            }
        } label: { Label("保险箱操作", systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
            .help("保险箱操作").disabled(!model.ready || model.busy)
    }

    private var workspace: some View {
        ZStack { navigation }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                appearanceMenu
            }
        }
        #endif
        .toolbar {
            #if !os(macOS)
            if model.session != nil {
                Button(action: newEntry) { Label("新建条目", systemImage: "plus").labelStyle(.iconOnly) }
                    .help("新建条目").disabled(model.busy)
                Button { securityTool = .command } label: { Label("命令面板", systemImage: "command").labelStyle(.iconOnly) }
                    .help("命令面板").disabled(model.busy)
            }
            #endif
            operationsMenu
            #if !os(macOS)
            Button { model.lock() } label: { Label("锁定", systemImage: "lock").labelStyle(.iconOnly) }
                .help("锁定")
                .keyboardShortcut("l").disabled(model.session == nil && !model.busy)
            #endif
        }
        #if os(macOS)
        .overlay(alignment: .bottom) {
            Group {
                if model.busy {
                    workspaceFeedback {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small).accessibilityLabel("正在处理")
                            Text("正在处理…").foregroundStyle(.secondary)
                        }
                    }
                } else if model.clipboardSeconds > 0 {
                    workspaceFeedback {
                        HStack(spacing: 8) {
                            Label("已复制，\(model.clipboardSeconds) 秒后清除", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(VaultPalette.teal)
                                .monospacedDigit()
                            Divider().frame(height: 12)
                            Button("立即清除") { model.clearClipboard() }
                                .buttonStyle(.borderless)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                    }
                } else if let message = model.message ?? model.cloudStatus {
                    workspaceFeedback {
                        HStack(spacing: 8) {
                            Text(message)
                            if model.message != nil {
                                Button {
                                    withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                                        model.message = nil
                                    }
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel("关闭提示")
                            }
                        }
                    }
                }
            }
            .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
            .animation(VaultMotion.snappy(reduceMotion: reduceMotion),
                       value: model.busy || model.clipboardSeconds > 0 || model.message != nil || model.cloudStatus != nil)
        }
        #else
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if model.busy {
                workspaceFeedback { ProgressView().controlSize(.small).accessibilityLabel("正在处理") }
            } else if model.clipboardSeconds > 0 {
                workspaceFeedback {
                    HStack(spacing: 8) {
                        Label("已复制，\(model.clipboardSeconds) 秒后清除", systemImage: "doc.on.doc")
                        Button("立即清除") { model.clearClipboard() }.font(.caption.weight(.medium))
                    }
                }
            } else if let message = model.message ?? model.cloudStatus {
                workspaceFeedback { Text(message) }
            }
        }
        #endif
    }

    @ViewBuilder private func workspaceFeedback<Feedback: View>(@ViewBuilder _ feedback: () -> Feedback) -> some View {
        #if os(macOS)
        feedback().font(.callout)
            .padding(.horizontal, 14).padding(.vertical, 8)
            .modifier(VaultFloatingSurface(shape: Capsule()))
            .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
            .padding(.horizontal, 16).padding(.bottom, 14)
        #else
        feedback().font(.caption).padding(4)
        #endif
    }

    var body: some View {
        presentedWorkspace
            #if os(macOS)
            .preferredColorScheme(preferredAppearance)
            .confirmationDialog("移到已删除条目？", isPresented: Binding(
                get: { deletingEntry != nil },
                set: { if !$0 { deletingEntry = nil } }
            ), presenting: deletingEntry) { revision in
                Button("删除条目", role: .destructive) {
                    guard let session = model.session,
                          model.heads.filter({ $0.item == revision.item }) == [revision] else { return }
                    model.run { store in
                        try await store.save(nil, item: revision.item, parents: [revision.id], session: session)
                        let contents = try await store.contents(session)
                        return { model.show(contents, session: session, afterEdit: true) }
                    }
                }
            } message: { revision in
                Text("「\(revision.value?.title ?? "")」可以从已删除条目的版本历史中恢复。")
            }
            #endif
            .alert("操作未完成", isPresented: showingError) {
                Button("好") { model.error = nil }
            } message: { Text(model.error ?? "") }
    }

    private var showingError: Binding<Bool> {
        Binding {
            model.error != nil && model.panel == nil && (model.selected == nil || model.session != nil || !model.ready)
        } set: { if !$0 { model.error = nil } }
    }

    private var activeWorkspace: some View {
        workspace
        #if os(macOS)
        .focusedSceneValue(\.vaultActions, windowActions)
        #endif
        .task { await model.start() }
        .onReceive(NotificationCenter.default.publisher(for: .zeroVaultCloudChanged)) { notice in
            guard let active = model.session, notice.object as? String == "ZeroVault1-" + active.box.id.uuidString else { return }
            Task { await model.synchronize(active) }
        }
        .task(id: model.session) {
            confirmingAutoFill = false
            autoFillPassword = ""
            credentialEnvelopeID = nil
            guard let active = model.session else { return }
            let enrolled = try? await model.store?.credentialEnvelopeIdentifier(active)
            guard !Task.isCancelled else { return }
            credentialEnvelopeID = enrolled
            await model.refreshCloudDomain(active)
            guard model.cloud != nil else { return }
            while !Task.isCancelled {
                if !model.busy && model.panel == nil && !showingCloud { await model.synchronize(active) }
                do { try await Task.sleep(for: .seconds(60)) } catch { return }
            }
        }
        .task(id: UnlockSelection(box: model.selected?.id, epoch: model.epoch, session: model.session)) {
            unlockGate.checkedBoxID = nil
            allowsSSHPrivateKeyPassword = false
            biometricEnrollment = nil
            guard let box = model.selected else { return }
            let enrollment = try? await model.store?.biometricEnrollment(box)
            guard !Task.isCancelled, box.id == model.selected?.id else { return }
            #if os(macOS)
            let status = try? await model.store?.localUnlockStatus(box)
            guard !Task.isCancelled, box.id == model.selected?.id else { return }
            allowsSSHPrivateKeyPassword = status?.allowsSSHPrivateKeyPassword == true
            unlockGate.allowsMacPassword = status?.allowsMacPassword == true
            unlockGate.needsMasterConfirmation = status?.requiresMasterPassword ?? true
            #endif
            biometricEnrollment = enrollment
            unlockGate.checkedBoxID = box.id
        }
        .onChange(of: password) { _, _ in model.lastActivity = Date() }
        .onChange(of: model.epoch) { _, _ in libraryColumn = .content; lockedColumn = .detail; unlockGate.usingPassword = false; showingVersions = false; showingCloud = false; securityTool = nil; nextToolAction = nil; mfaEditor = nil; showingDeveloper = false; password = ""; resetFilters(); searching = false; revealedLogin = nil }
        .onChange(of: model.selected?.id) { _, _ in password = ""; resetFilters(); searching = false; revealedLogin = nil }
        .onChange(of: model.itemID, initial: true) { _, item in
            revealedLogin = nil
            #if os(macOS)
            if let item, model.session != nil, model.heads.contains(where: { $0.item == item && $0.value != nil }) {
                recentItems.removeAll { $0 == item }
                recentItems.insert(item, at: 0)
                if recentItems.count > 20 { recentItems.removeLast() }
            }
            #endif
        }
        .onChange(of: model.cloudDomainEnabled) { _, _ in
            if domainFilter == .local || domainFilter == .cloud { domainFilter = nil }
        }
        #if !os(macOS)
        .onReceive(timer) { _ in model.tick() }
        #endif
        .onChange(of: phase) { _, phase in
            if phase != .active { revealedLogin = nil }
            if phase == .background { model.lock() }
        }
        #if os(macOS)
        .onChange(of: model.epoch) { _, _ in
            recentItems.removeAll()
            deletingEntry = nil
            confirmingAgentStop = false
        }
        .onAppear {
            if eventMonitor == nil {
                eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .scrollWheel]) { event in
                    model.lastActivity = Date()
                    if event.type == .keyDown, event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command {
                        switch event.charactersIgnoringModifiers?.lowercased() {
                        case "l" where model.session != nil || model.busy:
                            model.lock()
                            return nil
                        case "k" where windowActions != nil && model.session != nil:
                            securityTool = .command
                            return nil
                        default: break
                        }
                    }
                    return event
                }
            }
        }
        .onDisappear { if let eventMonitor { NSEvent.removeMonitor(eventMonitor); self.eventMonitor = nil }; model.lock() }
        #else
        .simultaneousGesture(TapGesture().onEnded { model.lastActivity = Date() })
        #endif
        .accessibilityHidden(phase != .active)
        .overlay { if phase != .active { Rectangle().fill(.background).overlay { Label("ZeroVault", systemImage: "lock") } } }
    }

    private var presentingTools: some View {
        activeWorkspace
        .alert("登记本箱系统填充", isPresented: $confirmingAutoFill, presenting: model.session) { session in
            SecureField("当前保险箱主密码", text: $autoFillPassword)
            Button("取消", role: .cancel) { autoFillPassword = "" }
            Button("登记") {
                setAutoFill(session, enabled: true, algorithm: autoFillAlgorithm, password: autoFillPassword)
                autoFillPassword = ""
            }.disabled(autoFillPassword.isEmpty)
        } message: { session in
            Text("输入「" + session.box.name + "」的主密码以登记 " + autoFillAlgorithm.displayName + "。")
        }
        .sheet(isPresented: $showingVersions) {
            if let session = model.session, let item = model.itemID {
                VersionHistory(model: model, session: session, item: item) {
                    resetFilters(); model.itemID = item
                }.modifier(SheetPrivacy())
            }
        }
        .sheet(item: $securityTool, onDismiss: runNextToolAction, content: securityToolSheet)
        #if os(macOS)
        .sheet(isPresented: $showingDeveloper) { DeveloperSettings(model: model).modifier(SheetPrivacy()) }
        #endif
        .sheet(isPresented: $showingCloud) { CloudSettings(model: model).modifier(SheetPrivacy()) }
    }

    @ViewBuilder private func securityToolSheet(_ tool: SecurityTool) -> some View {
        switch tool {
        case .audit:
            passwordReview(embedded: false).modifier(SheetPrivacy())
        case .generator:
            VaultSecretGenerator(model: model).modifier(SheetPrivacy())
        #if os(macOS)
        case .localUnlock:
            if let session = model.session {
                MacUnlockSettings(model: model, session: session) { allowsSSHPrivateKeyPassword = $0 }.modifier(SheetPrivacy())
            }
        #endif
        case .command:
            VaultCommandPalette(commands: [
                .init(title: "新建条目", symbol: "plus", keywords: "new 钱包 wallet SSH", shortcut: "⌘N", tint: VaultPalette.accent) { nextToolAction = newEntry },
                .init(title: "密码与密钥生成器", symbol: "wand.and.stars", keywords: "generate password token", tint: VaultPalette.steel) {
                    nextToolAction = { openTool(.generator) }
                },
                .init(title: "安全健康度", symbol: "checkmark.shield", keywords: "audit mfa", tint: VaultPalette.teal) {
                    nextToolAction = { openTool(.audit) }
                },
                .init(title: "立即锁定保险箱", symbol: "lock", keywords: "lock", shortcut: "⌘L", tint: VaultPalette.brass) { model.lock() }
            ], entries: model.heads, verifiedWalletAddresses: model.verifiedWalletAddresses) { item in nextToolAction = { openItem(item) } }.modifier(SheetPrivacy())
        }
    }

    private func passwordReview(embedded: Bool) -> some View {
        PasswordReview(model: model, embedded: embedded, repairPassword: { revision in
            runAuditAction(embedded: embedded) {
                guard let group = model.groups.first(where: { $0.versions.contains(where: { $0.id == revision }) }),
                      let row = group.versions.first(where: { $0.id == revision }) else { return }
                openItem(group.item)
                if group.versions.count == 1 { edit(row, among: group.versions) }
            }
        }, addMFA: { entry in
            let context = MFAEditorContext(item: UUID(), title: entry.title, domain: entry.service ?? "", username: entry.username)
            runAuditAction(embedded: embedded) {
                #if os(macOS)
                workspaceTool = nil
                #endif
                mfaEditor = context
                model.panel = .edit(context.item, [])
            }
        })
    }

    private func runAuditAction(embedded: Bool, _ action: @escaping () -> Void) {
        if embedded { action() }
        else { nextToolAction = action }
    }

    private var presentedWorkspace: some View {
        presentingTools
        .sheet(item: $model.panel, onDismiss: {
            mfaEditor = nil
            if model.document != nil { model.exporting = true }
            Task { await model.store?.cancelRestore() }
        }) { panel in
            VaultForm(panel: panel, model: model, biometricEnrollment: $biometricEnrollment, suggestedTag: {
                if case .named(let name) = tagGroup { return name }
                return nil
            }(), mfaContext: mfaEditor, onCreate: { item in
                if !visibleGroups.contains(where: { $0.item == item }) { openItem(item) }
                else { libraryColumn = .detail }
            })
        }
        .fileImporter(isPresented: $opening, allowedContentTypes: [.vaultBackup, .data]) { result in
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                guard let data = try file.read(upToCount: VaultStore.archiveLimit + 1),
                      !data.isEmpty, data.count <= VaultStore.archiveLimit else { throw VaultError.invalid }
                model.panel = .restore(data)
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = error.localizedDescription } }
        }
        .fileExporter(isPresented: $model.exporting, document: model.document, contentType: .vaultBackup,
                      defaultFilename: model.document?.filename) { result in
            model.document = nil
            switch result {
            case .success(let url): model.message = "已保存 " + url.lastPathComponent + " · " + Date().formatted(date: .abbreviated, time: .shortened)
            case .failure(let e): if (e as NSError).code != NSUserCancelledError { model.error = e.localizedDescription }
            }
        }
    }

    private func runNextToolAction() {
        let action = nextToolAction
        nextToolAction = nil
        guard model.session != nil else { return }
        action?()
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        model.unlock(password: password)
        password = ""
    }
}

#if os(macOS)
@MainActor @Observable
final class MacUnlockForm {
    var allowsPassword = false
    var allowsSSHPrivateKeyPassword = false
    var loginAlgorithm: DeviceEnvelopeAlgorithm? = .p256
    var sshAlgorithm: DeviceEnvelopeAlgorithm? = .p256
    var interval = MasterConfirmationInterval.never
    var masterPassword = ""
    private(set) var loaded = false
    private(set) var failure: String?

    func load(model: VaultWorkspace, session: Session) async {
        do {
            guard let store = model.store else { throw VaultError.locked }
            let status = try await store.localUnlockStatus(session.box)
            allowsSSHPrivateKeyPassword = status.allowsSSHPrivateKeyPassword
            allowsPassword = status.allowsMacPassword
            loginAlgorithm = status.allowsMacPassword ? status.loginAlgorithm : .p256
            sshAlgorithm = status.allowsSSHPrivateKeyPassword ? status.sshAlgorithm : .p256
            interval = status.interval
            loaded = true
        } catch { failure = error.localizedDescription }
    }

    func canSave(busy: Bool) -> Bool { loaded && !masterPassword.isEmpty && !busy }

    func save(model: VaultWorkspace, session: Session, onSaved: @escaping @MainActor () -> Void) {
        guard canSave(busy: model.busy) else { return }
        let password = masterPassword
        let allowPrivateKey = allowsSSHPrivateKeyPassword
        let allow = allowsPassword
        let period = interval
        let login = loginAlgorithm, ssh = sshAlgorithm
        masterPassword = ""
        failure = nil
        model.run { core in
            do {
                try await core.configureLocalUnlock(session, password: password, allowMacPassword: allow, interval: period, allowSSHPrivateKeyPassword: allowPrivateKey, loginAlgorithm: login, sshAlgorithm: ssh)
                return onSaved
            } catch {
                return { self.failure = error.localizedDescription }
            }
        }
    }
}

private struct MacUnlockSettings: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let onSaved: (Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var form = MacUnlockForm()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("「" + session.box.name + "」的本机解锁").font(.title2.bold())
            Toggle("允许用 Mac 登录密码解锁", isOn: $form.allowsPassword)
            Text("知道这台 Mac 登录密码的人也能打开这个保险箱。此设置只适用于这台 Mac。")
                .font(.callout).foregroundStyle(.secondary)
            Toggle("允许用 Mac 登录密码查看或复制软件 SSH 私钥", isOn: $form.allowsSSHPrivateKeyPassword)
            if form.allowsPassword { algorithmPicker("解锁算法", selection: $form.loginAlgorithm) }
            if form.allowsSSHPrivateKeyPassword { algorithmPicker("私钥授权算法", selection: $form.sshAlgorithm) }
            Picker("再次要求保险箱主密码", selection: $form.interval) {
                Text("每 14 天").tag(MasterConfirmationInterval.twoWeeks)
                Text("每 30 天").tag(MasterConfirmationInterval.thirtyDays)
                Text("不定期要求").tag(MasterConfirmationInterval.never)
            }
            Text("周期从上次验证主密码开始计算，到期后的下一次解锁需要主密码。")
                .font(.callout).foregroundStyle(.secondary)
            SecureField("当前保险箱主密码", text: $form.masterPassword).onSubmit(save)
            if let failure = form.failure { Text(failure).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("保存", action: save).keyboardShortcut(.defaultAction)
                    .disabled(!form.canSave(busy: model.busy))
            }
        }
        .padding(24).frame(width: 440)
        .disabled(model.busy)
        .task { await form.load(model: model, session: session) }
    }

    private func algorithmPicker(_ title: String, selection: Binding<DeviceEnvelopeAlgorithm?>) -> some View {
        Picker(title, selection: selection) {
            if selection.wrappedValue?.canAttemptEnrollment != true {
                Text("保留当前算法（本机不可用）").tag(selection.wrappedValue)
            }
            ForEach(DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment), id: \.self) { algorithm in
                Text(algorithm.displayName).tag(Optional(algorithm))
            }
        }
    }

    private func save() { form.save(model: model, session: session) { onSaved(form.allowsSSHPrivateKeyPassword); dismiss() } }
}
#endif

private struct EnvelopeAlgorithmPicker: View {
    let title: String
    @Binding var selection: DeviceEnvelopeAlgorithm
    var body: some View {
        Picker(title, selection: $selection) {
            ForEach(DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment), id: \.self) { algorithm in
                Text(algorithm.displayName).tag(algorithm)
            }
        }
    }
}

struct SSHStoragePicker: View {
    @Binding var hardware: Bool

    var body: some View {
        Picker("密钥存储", selection: $hardware) {
            Text("软件密钥").tag(false)
            Text("SEP 硬件密钥").tag(true)
        }
        .accessibilityIdentifier("ssh.storage")
    }
}

struct WalletDraftState {
    private(set) var draft: WalletDraft?
    private(set) var revealID = UUID()
    var isAuthorized = false

    mutating func updateBiometrics(ready: Bool, wordCount: Int) throws {
        guard ready else {
            revokeAccess()
            return
        }
        if draft == nil { draft = try WalletDraft(wordCount: wordCount) }
    }

    mutating func authorize(_ id: UUID) {
        if revealID == id, draft != nil { isAuthorized = true }
    }

    mutating func reset() {
        draft = nil
        revokeAccess()
    }

    private mutating func revokeAccess() {
        revealID = UUID()
        isAuthorized = false
    }
}

struct VaultForm: View {
    private enum SSHKeySource { case generate, importKey }

    let panel: VaultPanel
    @ObservedObject var model: VaultWorkspace
    @Binding var biometricEnrollment: BiometricEnrollment?
    private var deviceEnabled: Bool { biometricEnrollment?.isAvailableOnThisDevice == true }
    let suggestedTag: String?
    let mfaContext: MFAEditorContext?
    let onCreate: (UUID) -> Void
    @State private var tagText = ""
    private var editedTags: [String] {
        Entry.uniqueTags(tagText.components(separatedBy: CharacterSet(charactersIn: ",，")))
    }

    @ViewBuilder private var existingTagChoices: some View {
        let availableTags = model.availableTags
        if !availableTags.isEmpty {
            let selectedKeys = Set(editedTags.map(VaultName.key))
            VStack(alignment: .leading, spacing: 6) {
                Text("已有标签").font(.caption).foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)
                VaultBadgeFlow {
                    ForEach(availableTags, id: \.self) { tag in
                        let selected = selectedKeys.contains(VaultName.key(tag))
                        Button { toggleTag(tag) } label: {
                            VaultBadge(title: tag, symbol: selected ? "checkmark" : "plus",
                                       foreground: selected ? VaultPalette.login : .primary,
                                       tint: selected ? VaultPalette.login : nil, wrap: true)
                                #if !os(macOS)
                                .frame(minWidth: 44, minHeight: 44)
                                #endif
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func toggleTag(_ tag: String) {
        var tags = editedTags
        let key = VaultName.key(tag)
        if let index = tags.firstIndex(where: { VaultName.key($0) == key }) {
            tags.remove(at: index)
        } else {
            tags.append(tag)
        }
        tagText = tags.joined(separator: "，")
    }

    private enum FormField: Hashable {
        case name, password, confirm, current, secret, pin, puk, recovery

        var isPasswordLike: Bool {
            self != .name
        }
    }

    @FocusState private var focusedField: FormField?
    @State private var nameGuard = VaultFormNameGuard()
    @State private var name = ""
    @State private var pass = ""
    @State private var confirm = ""
    @State private var current = ""
    @State private var username = ""
    @State private var text = ""
    @State private var hardware = HardwareInventory()
    @State private var service = ""
    @State private var certificate = ""
    @State private var sshComment: String?
    @State private var choosingSSHFile = false
    @State private var importingCertificate = false
    @State private var sshKeySource = SSHKeySource.generate
    @State private var sshAlgorithm = SSHAlgorithm.ed25519
    @State private var hardwareSSH = false
    @State private var signingPolicy = SSHSigningPolicy.biometrics
    @State private var biometricAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State private var generateWallet = true
    @State private var walletWordCount = 24
    @State private var walletDraftState = WalletDraftState()
    @State private var kind = Entry.Kind.note
    @State private var preview: RestorePreview?
    @State private var restoreAsCopy = false
    @State private var deleting = false
    @State private var useMasterForBackup = false
    @State private var discarding = false
    @State private var loaded = false
    private var duplicateName: Bool {
        model.boxes.contains { VaultName.key($0.name) == VaultName.key(name) }
    }
    private var usesSourceName: Bool {
        guard restoreAsCopy, let preview else { return false }
        return VaultName.key(name) == VaultName.key(preview.name)
    }
    private var existingKey: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.hasPrivateKey else { return nil }
        return entry
    }
    private var existingSeed: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.kind == .seed else { return nil }
        return entry
    }
    private var savedSecret: String { existingKey?.secret ?? existingSeed?.secret ?? text }
    private var generatesHardwareSSH: Bool { sshKeySource == .generate && hardwareSSH }

    private func clearSSHKeyDraft() {
        text = ""
        certificate = ""
        model.error = nil
    }

    @ViewBuilder private var newSSHKeyFields: some View {
        Picker("密钥来源", selection: Binding(get: { sshKeySource }, set: { source in
            guard source != sshKeySource else { return }
            clearSSHKeyDraft()
            sshKeySource = source
        })) {
            Text("生成").tag(SSHKeySource.generate)
            Text("导入").tag(SSHKeySource.importKey)
        }
        .pickerStyle(.segmented)
        .accessibilityIdentifier("ssh.source")

        switch sshKeySource {
        case .generate:
            SSHStoragePicker(hardware: Binding(get: { hardwareSSH }, set: { hardware in
                guard hardware != hardwareSSH else { return }
                clearSSHKeyDraft()
                hardwareSSH = hardware
            }))

            if generatesHardwareSSH {
                Label("保存时在 Secure Enclave 生成 P-256 密钥", systemImage: "cpu")
                #if os(macOS)
                Picker("每次签名授权", selection: $signingPolicy) {
                    Text("仅 Touch ID").tag(SSHSigningPolicy.biometrics)
                    Text("Touch ID 或 Mac 登录密码").tag(SSHSigningPolicy.deviceOwner)
                }
                #endif
                if !SecureEnclave.isAvailable {
                    Text("当前设备或运行环境无法使用 Secure Enclave，暂时无法创建硬件密钥。")
                } else if !signingPolicy.isAvailable {
                    #if os(macOS)
                    Text(signingPolicy == .biometrics ? "Touch ID 当前不可用。打开盖子，或选择「Touch ID 或 Mac 登录密码」。" : "macOS 当前无法验证设备所有者，暂时无法创建密钥。")
                    #else
                    Text("当前无法使用生物识别，暂时无法创建硬件密钥。")
                    #endif
                } else {
                    #if os(macOS)
                    Text("授权方式随新密钥固定。需要合盖使用时，选择允许 Mac 登录密码。")
                        .font(.caption).foregroundStyle(.secondary)
                    #else
                    Text("每次签名需要本机生物识别。")
                    #endif
                }
            } else {
                LabeledContent("生成算法") {
                    HStack(spacing: 12) {
                        Picker("生成算法", selection: $sshAlgorithm) {
                            ForEach(SSHAlgorithm.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                        .labelsHidden()
                        .disabled(!text.isEmpty)
                        if text.isEmpty {
                            Button("生成新密钥") {
                                do { text = try SSHIdentity.generate(sshAlgorithm) }
                                catch { model.error = error.localizedDescription }
                            }
                            .buttonStyle(.borderless)
                        } else {
                            Label("密钥已生成", systemImage: "checkmark.circle").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        case .importKey:
            let importButton = Button("从文件导入私钥…") { importingCertificate = false; choosingSSHFile = true }
                .buttonStyle(.borderless)
            #if os(macOS)
            VaultFormField("私钥", text: $text, prompt: "粘贴私钥", kind: .secret, fieldIdentifier: "ssh.import.privateKey", controlWidth: 340) {
                importButton.fixedSize()
            }
            .focused($focusedField, equals: .secret)
            #else
            VaultFormField("私钥", text: $text, prompt: "粘贴私钥", kind: .secret, fieldIdentifier: "ssh.import.privateKey")
                .focused($focusedField, equals: .secret)
            importButton
            #endif
        }
    }

    @ViewBuilder private var sshCertificateFields: some View {
        let label = "OpenSSH 用户证书（可选）"
        let importButton = Button("从文件导入配套证书…") { importingCertificate = true; choosingSSHFile = true }
            .disabled(savedSecret.isEmpty)
        #if os(macOS)
        if isNewEntry {
            VaultFormField(label, text: $certificate, prompt: "粘贴证书内容", controlWidth: 340) {
                importButton.buttonStyle(.borderless).fixedSize()
            }
        } else {
            VaultFormField(label, text: $certificate, prompt: "粘贴证书内容")
            importButton
        }
        #else
        VaultFormField(label, text: $certificate, prompt: "粘贴证书内容")
        importButton
        #endif
    }

    private var sshCommentField: Binding<String> {
        Binding {
            sshComment ?? (try? SSHIdentity(savedSecret))?.importedComment ?? ""
        } set: { sshComment = $0 }
    }

    private var walletBiometricsReady: Bool { !model.usesSampleStore && VaultStore.biometricsAvailable && deviceEnabled }

    private var biometricAlgorithmPicker: some View {
        EnvelopeAlgorithmPicker(title: "生物识别解锁算法", selection: $biometricAlgorithm).disabled(model.busy)
    }

    private func enableBiometrics(closePanel: Bool) {
        guard let session = model.session else { return }
        let password = current
        let algorithm = biometricAlgorithm
        model.run { store in
            try await store.enableBiometrics(session, password: password, algorithm: algorithm)
            let enrollment = try await store.biometricEnrollment(session.box)
            return {
                current = ""
                biometricEnrollment = enrollment
                if closePanel { model.panel = nil }
            }
        }
    }

    private func refreshWallet(ready: Bool, replacingDraft: Bool = false) {
        if replacingDraft { walletDraftState.reset() }
        let needsDraft = walletDraftState.draft == nil
        do {
            try walletDraftState.updateBiometrics(ready: ready, wordCount: walletWordCount)
            if needsDraft, walletDraftState.draft != nil { model.error = nil }
        } catch {
            model.error = error.localizedDescription
        }
    }

    private var walletEditor: some View {
        Group {
            if model.usesSampleStore {
                Label("示例保险箱不保存钱包或助记词。", systemImage: "lock")
                    .accessibilityIdentifier("wallet.sampleCreationUnavailable")
            } else if let existingSeed {
                Label(existingSeed.walletAddresses == nil ? "助记词已保存" : "钱包助记词已保存", systemImage: "lock")
                if existingSeed.walletAddresses == nil {
                    VaultFormField("替换助记词（可选）", text: $text, prompt: "输入新的助记词", kind: .secret)
                        .focused($focusedField, equals: .secret)
                }
            } else {
                Picker("方式", selection: $generateWallet) {
                    Text("生成离线钱包").tag(true)
                    Text("导入助记词").tag(false)
                }.pickerStyle(.segmented).disabled(model.busy)
                if generateWallet {
                    if let problem = VaultWorkspace.mnemonicBiometricsGuidance(for: VaultStore.biometricStatus) {
                        Label(problem, systemImage: "lock")
                            .accessibilityIdentifier("wallet.recoveryUnavailable")
                    } else if !deviceEnabled {
                        DisclosureGroup("先为本箱启用生物识别") {
                            biometricAlgorithmPicker
                            VaultFormField("当前主密码", text: $current, prompt: "输入当前主密码", kind: .password)
                                .focused($focusedField, equals: .current)
                            Button("启用生物识别…") { enableBiometrics(closePanel: false) }
                                .disabled(current.isEmpty || model.busy)
                        }.accessibilityIdentifier("wallet.recoverySetup")
                    } else {
                        Picker("助记词长度", selection: $walletWordCount) {
                            Text("12 词 · 128 bit").tag(12)
                            Text("24 词 · 256 bit").tag(24)
                        }.accessibilityIdentifier("wallet.words").disabled(model.busy)
                        Button {
                            refreshWallet(ready: walletBiometricsReady, replacingDraft: true)
                        } label: {
                            Label("重新生成", systemImage: "arrow.clockwise")
                        }.disabled(model.busy)
                        if let walletDraft = walletDraftState.draft {
                            if walletDraftState.isAuthorized {
                                HoldToRevealSecret(secret: walletDraft.phrase).id(walletDraftState.revealID)
                            } else if let session = model.session {
                                Button("验证后可按住查看助记词…") {
                                    let revealID = walletDraftState.revealID
                                    let draftTitle = name
                                    model.runMnemonicReveal { store in
                                        try await store.authorizeWalletDraft(session, title: draftTitle)
                                        return { walletDraftState.authorize(revealID) }
                                    }
                                }.disabled(model.busy)
                            }
                            WalletAddressRows(addresses: walletDraft.addresses)
                        }
                        Text("验证生物识别并保存后可复制主网收款地址。BIP-39 附加口令为空。")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    VaultFormField("助记词", text: $text, prompt: "输入助记词", kind: .secret)
                        .focused($focusedField, equals: .secret)
                }
            }
        }
        .onAppear {
            if existingSeed == nil && generateWallet { refreshWallet(ready: walletBiometricsReady) }
        }
        .onChange(of: walletWordCount) { _, _ in
            refreshWallet(ready: walletBiometricsReady, replacingDraft: true)
        }
        .onChange(of: walletBiometricsReady) { _, ready in
            if existingSeed == nil && generateWallet { refreshWallet(ready: ready) }
        }
        .onChange(of: generateWallet) { _, enabled in
            text = ""
            current = ""
            if enabled { refreshWallet(ready: walletBiometricsReady) } else { walletDraftState.reset() }
        }
        .onChange(of: phase) { _, value in
            if value != .active {
                walletDraftState.isAuthorized = false
            }
        }
        .task(id: walletDraftState.isAuthorized) {
            guard walletDraftState.isAuthorized else { return }
            do { try await Task.sleep(for: .seconds(20)); walletDraftState.isAuthorized = false } catch {}
        }
    }

    private var dirtyEditor: Bool {
        guard loaded, case .edit(_, let revisions) = panel else { return false }
        let base = revisions.first?.value
        let initialTags = base?.tags ?? (revisions.isEmpty ? [suggestedTag].compactMap { $0 } : [])
        return kind != (base?.kind ?? .note) || name != (base?.title ?? "") || savedSecret != (base?.secret ?? "") ||
            editedTags != initialTags ||
            username != (base?.username ?? "") || service != (base?.service ?? "") ||
            certificate != (base?.sshCertificate ?? "") || sshComment != base?.sshComment ||
            hardware != (base?.hardware ?? HardwareInventory()) ||
            (existingSeed != nil && !text.isEmpty)
    }
    @Environment(\.scenePhase) private var phase

    private var isNewEntry: Bool {
        if case .edit(_, let revisions) = panel { return revisions.isEmpty }
        return false
    }

    private var title: String {
        switch panel {
        case .create: "新建保险箱"
        case .edit(_, let versions): versions.isEmpty ? "新建条目" : "编辑条目"
        case .password: "修改主密码"
        case .biometrics: "启用本箱生物识别"
        case .backup: "导出加密备份"
        case .restore: preview == nil ? "打开加密备份" : "核对恢复目标"
        }
    }
    private var panelSymbol: String {
        switch panel {
        case .create: "lock.square.stack"
        case .edit: kind.typeAppearance.symbol
        case .backup: "archivebox"
        case .restore: "arrow.counterclockwise"
        case .password: "key"
        case .biometrics: "touchid"
        }
    }

    private var panelContext: String {
        switch panel {
        case .restore:
            if let preview { return "已验证备份 · " + preview.name }
            return "输入导出时设置的备份口令"
        case .create: return "本机保险箱"
        default: return model.selected?.name ?? ""
        }
    }
    private var needsNewPassword: Bool {
        switch panel {
        case .create, .password, .backup: return true
        case .restore: return preview?.route == .new || preview?.route == .independent
        case .edit, .biometrics: return false
        }
    }
    private var actionLabel: String {
        switch panel {
        case .restore:
            guard let preview else { return "验证备份" }
            if case .unlock = preview.route { return "解锁目标箱" }
            switch preview.route {
            case .new: return "恢复为「" + preview.name + "」"
            case .independent: return name.isEmpty ? "恢复副本" : "恢复为「" + name + "」"
            case .merge(let box): return preview.hasChanges ? "合并到「" + box.name + "」" : "完成"
            case .unlock: return "解锁目标箱"
            }
        case .backup: return "选择保存位置…"
        case .create: return "创建"
        case .edit(_, let revisions):
            if !revisions.isEmpty { return "保存更改" }
            if kind == .seed && generateWallet { return "验证并保存钱包" }
            return "保存到「" + (model.selected?.name ?? "") + "」"
        default: return "保存"
        }
    }
    private var valid: Bool {
        if model.busy { return false }
        if needsNewPassword && (!VaultPasswordPolicy.accepts(pass) || pass != confirm) { return false }
        switch panel {
        case .create: return !duplicateName && (try? VaultName.display(name)) != nil
        case .edit:
            let titled = !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if kind == .ssh, existingKey == nil {
                return titled && (generatesHardwareSSH ? signingPolicy.isAvailable : !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            if kind == .seed, model.usesSampleStore { return false }
            if kind == .seed, existingSeed == nil, generateWallet {
                return titled && walletBiometricsReady && walletDraftState.draft != nil
            }
            return titled
        case .password: return !current.isEmpty
        case .biometrics: return !current.isEmpty && biometricAlgorithm.canAttemptEnrollment
        case .backup: return (deviceEnabled && !useMasterForBackup) || !current.isEmpty
        case .restore:
            guard let preview else { return !pass.isEmpty }
            switch preview.route {
            case .unlock: return !pass.isEmpty
            case .independent: return !duplicateName && !usesSourceName && (try? VaultName.display(name)) != nil
            default: return true
            }
        }
    }

    private func multilineEntryField(_ title: LocalizedStringKey) -> some View {
        TextField(title, text: $text, prompt: Text(title), axis: .vertical)
            .labelsHidden()
            .multilineTextAlignment(.leading)
            .lineLimit(3...8)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VaultHeading(title: title, subtitle: panelContext, symbol: panelSymbol)
            Divider()
            Form {
                switch panel {
                case .create:
                    Section("保险箱信息") {
                        VaultFormField("保险箱名称", text: $name, prompt: "输入保险箱名称", fieldIdentifier: "vault.name")
                            .focused($focusedField, equals: .name)
                        Text(duplicateName ? "这个名称已被使用。" : "箱名创建后固定，用于备份和恢复。").font(.caption)
                    }
                case .biometrics:
                    if let enrolledAlgorithmID = biometricEnrollment?.algorithmIdentifier {
                        LabeledContent("本箱当前算法", value: DeviceEnvelopeAlgorithm(rawValue: enrolledAlgorithmID)?.displayName ?? enrolledAlgorithmID)
                    }
                    biometricAlgorithmPicker
                    VaultFormField("当前主密码", text: $current, prompt: "输入当前主密码", kind: .password)
                        .focused($focusedField, equals: .current)
                case .password:
                    VaultFormField("当前主密码", text: $current, prompt: "输入当前主密码", kind: .password)
                        .focused($focusedField, equals: .current)
                case .edit(_, let revisions):
                    Section("条目信息") {
                        Picker("类型", selection: Binding(get: { kind }, set: { choice in
                            if kind != choice {
                                text = ""; certificate = ""; sshComment = nil; hardware = HardwareInventory(); username = ""; service = ""
                                if kind == .seed { walletDraftState.reset(); current = "" }
                                if choice == .ssh {
                                    sshKeySource = .generate
                                    signingPolicy = .biometrics
                                    hardwareSSH = VaultStore.biometricsAvailable
                                }
                                kind = choice
                            }
                        })) {
                            ForEach(Entry.Kind.allCases.filter { $0 != .passkey || revisions.first?.value?.kind == .passkey }, id: \.self) { entryKind in
                                Label(entryKind == .seed && revisions.isEmpty ? "离线 BIP-39 钱包" : entryKind.label,
                                      systemImage: entryKind.typeAppearance.symbol)
                                    .labelStyle(.titleAndIcon)
                                    .tag(entryKind)
                            }
                        }
                        .disabled(!revisions.isEmpty || model.busy)
                        .accessibilityIdentifier("entry.kind")
                        VaultFormField("标题", text: $name, prompt: "输入标题", fieldIdentifier: "entry.title")
                            .focused($focusedField, equals: .name)
                        VaultFormField("标签", text: $tagText, prompt: "用逗号分隔多个标签", fieldIdentifier: "entry.tags")
                        existingTagChoices
                    }
                    Section(kind.label) {
                        switch kind {
                        case .note: multilineEntryField("正文")
                        case .login:
                            VaultFormField("服务域名（可选）", text: $service, prompt: "例如 github.com")
                            VaultFormField("用户名", text: $username, prompt: "输入用户名或邮箱", kind: .username)
                            LoginPasswordField(password: $text, copy: { model.copySecret($0) })
                            if model.clipboardSeconds > 0 {
                                Text("剪贴板将在 " + String(model.clipboardSeconds) + " 秒后清除").font(.caption)
                            }
                        case .hardware:
                            VaultFormField("序列号", text: $hardware.serial, prompt: "输入序列号")
                            VaultFormField("PIN", text: $hardware.pin, prompt: "输入 PIN", kind: .secret)
                                .focused($focusedField, equals: .pin)
                            VaultFormField("PUK", text: $hardware.puk, prompt: "输入 PUK", kind: .secret)
                                .focused($focusedField, equals: .puk)
                            VaultFormField("恢复码", text: $hardware.recovery, prompt: "输入恢复码", kind: .secret)
                                .focused($focusedField, equals: .recovery)
                            VaultFormField("已绑定服务", text: $hardware.services, prompt: "输入已绑定服务")
                        case .passkey: Text("通行密钥由系统注册。私钥字段受保护。")
                        case .totp:
                            VaultFormField("服务域名（可选）", text: $service, prompt: "例如 github.com")
                            VaultFormField("账号", text: $username, prompt: "输入账号")
                            VaultFormField("Base32 密钥或 otpauth 地址", text: $text, prompt: "输入 Base32 密钥或 otpauth://",
                                           kind: .secret, revealable: true, revealLabel: "密钥")
                                .focused($focusedField, equals: .secret)
                            if mfaContext != nil {
                                Text("在服务的安全设置中启用验证器，再输入服务提供的密钥。")
                                    .font(.caption).foregroundStyle(.secondary)
                                if let domain = mfaContext?.domain, !domain.isEmpty,
                                   let site = URL(string: "https://" + domain) {
                                    Link("打开 " + domain, destination: site)
                                }
                            }
                        case .environment: multilineEntryField("每行一个 NAME=value")
                        case .seed: walletEditor
                        case .token:
                            VaultFormField("API Token", text: $text, prompt: "输入 API Token",
                                           kind: .secret, revealable: true, revealLabel: "Token")
                                .focused($focusedField, equals: .secret)
                        case .sshPublic:
                            TextField("OpenSSH 公钥或用户证书", text: $text, prompt: Text("OpenSSH 公钥或用户证书"), axis: .vertical)
                                .labelsHidden()
                                .multilineTextAlignment(.leading)
                                .lineLimit(2...6)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Button("从文件导入…") { importingCertificate = false; choosingSSHFile = true }
                        case .ssh:
                            if let existingKey {
                                LabeledContent("私钥", value: "只读")
                                if let identity = try? SSHIdentity(existingKey.secret) {
                                    Text(identity.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                                }
                            } else {
                                newSSHKeyFields
                            }
                            VaultFormField("公钥注释（邮箱或名字）", text: sshCommentField, prompt: "例如 user@example.com",
                                           fieldIdentifier: "ssh.comment")
                            if existingKey != nil || !generatesHardwareSSH {
                                sshCertificateFields
                            }
                        }
                    }
                    if !revisions.isEmpty {
                        Button("删除条目…", role: .destructive) { deleting = true }
                    }
                case .backup:
                    Section("备份内容") {
                        LabeledContent("当前条目", value: String(model.groups.count))
                        LabeledContent("文件名", value: "箱名和导出时间（本地时间）")
                    }
                    Section("验证导出身份") {
                        if deviceEnabled { Toggle("使用当前主密码验证导出", isOn: $useMasterForBackup) }
                        if !deviceEnabled || useMasterForBackup {
                            VaultFormField("当前主密码", text: $current, prompt: "输入当前主密码", kind: .password)
                                .focused($focusedField, equals: .current)
                        } else {
                            Label("选择保存位置前将请求生物识别", systemImage: "touchid")
                        }
                    }
                case .restore:
                    if let preview {
                        Section("备份来源") {
                            LabeledContent("箱名", value: preview.name)
                            DisclosureGroup("保险箱 ID") { Text(preview.sourceID.uuidString).font(.caption.monospaced()).textSelection(.enabled) }
                            if let date = preview.exportedAt { LabeledContent("备份时间", value: date.formatted()) }
                        }
                        Section("本机目标") {
                            switch preview.route {
                            case .new: Text("按原名新建保险箱，并设置本机主密码。")
                            case .independent:
                                Text(restoreAsCopy ? "为备份中的条目和历史设置新的箱名与主密码。" : "本机保险箱与备份的身份或名称不匹配。请为独立副本命名并设置主密码。")
                                VaultFormField("副本名称", text: $name, prompt: "输入新的副本名称")
                                    .focused($focusedField, equals: .name)
                                if usesSourceName { Text(VaultError.copyName.localizedDescription).font(.caption) }
                                else if duplicateName { Text("这个名称已被使用。").font(.caption) }
                            case .unlock(let box):
                                VaultFormField("「" + box.name + "」的主密码", text: $pass, prompt: "输入主密码", kind: .password)
                                    .focused($focusedField, equals: .password)
                            case .merge(let box): LabeledContent("合并目标", value: box.name)
                            }
                            if preview.route != .independent {
                                Button("改为恢复独立副本…") {
                                    model.run { store in
                                        let plan = try await store.previewIndependentCopy(insteadOf: preview)
                                        return {
                                            self.preview = plan
                                            restoreAsCopy = true
                                            pass = ""; confirm = ""
                                            nameGuard.syncProgrammatic("")
                                            name = ""
                                        }
                                    }
                                }
                            }
                        }
                        if case .unlock = preview.route { EmptyView() }
                        else {
                            Section("恢复摘要") {
                                if case .merge = preview.route, !preview.hasChanges { Label("已是最新", systemImage: "checkmark.circle") }
                                if !preview.changes.isEmpty {
                                    DisclosureGroup("涉及的条目（" + String(preview.changes.count) + "）") {
                                        ScrollView {
                                            LazyVStack(alignment: .leading) {
                                                ForEach(preview.changes) { change in
                                                    LabeledContent(change.title, value: change.kind.label)
                                                }
                                            }
                                        }.frame(maxHeight: 150)
                                    }
                                }
                                LabeledContent("新增修订", value: String(preview.addedRevisions))
                                if preview.enrichedRevisions > 0 {
                                    LabeledContent("补全标签、收藏或时间的修订", value: String(preview.enrichedRevisions))
                                }
                                LabeledContent("已有修订", value: String(preview.existingRevisions))
                                LabeledContent("新增修订中的删除记录", value: String(preview.incomingDeletions))
                                LabeledContent("合并后待解决的冲突", value: String(preview.conflicts))
                            }
                        }
                    } else {
                        VaultFormField("备份口令", text: $pass, prompt: "输入备份口令", kind: .password)
                            .focused($focusedField, equals: .password)
                        Toggle("恢复为独立副本", isOn: $restoreAsCopy)
                        if restoreAsCopy { Text("验证备份口令后，另取箱名恢复。").font(.caption) }
                    }
                }
                if needsNewPassword {
                    Section {
                        VaultFormField(passwordLabel, text: $pass, prompt: "输入" + passwordLabel, kind: .newPassword)
                            .focused($focusedField, equals: .password)
                        VaultFormField("再次输入", text: $confirm, prompt: "再次输入以确认", kind: .newPassword)
                            .focused($focusedField, equals: .confirm)
                        if !confirm.isEmpty && confirm != pass { Text("两次输入的口令不同。").foregroundStyle(.red) }
                    } header: {
                        Text(passwordLabel)
                    } footer: {
                        Text(VaultPasswordPolicy.requirements)
                        if case .backup = panel { Text("请单独保管备份口令。换机恢复时需要使用它。") }
                    }
                }
            }
            .formStyle(.grouped)
            #if os(macOS)
            .scrollIndicators(isNewEntry ? .never : .automatic)
            #endif
            if let error = model.error {
                Text(error).foregroundStyle(.red)
                if case .restore = panel, preview != nil {
                    Button("重新核对目标") {
                        model.run { store in
                            let updated = try await store.preview()
                            return { preview = updated; pass = ""; confirm = ""; current = "" }
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button("取消") { if dirtyEditor { discarding = true } else { model.error = nil; model.panel = nil } }.keyboardShortcut(.cancelAction).disabled(model.busy)
                if model.busy { ProgressView().controlSize(.small) }
                Button(actionLabel, action: submit).vaultAction(prominent: true).keyboardShortcut(.defaultAction).disabled(!valid)
                    .accessibilityIdentifier("form.save")
            }
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: isNewEntry ? 620 : 440, idealWidth: isNewEntry ? 680 : 490,
               minHeight: isNewEntry ? 660 : 420, idealHeight: isNewEntry ? 700 : 530)
        #endif
        .fileImporter(isPresented: $choosingSSHFile, allowedContentTypes: [.data]) { result in
            guard case .edit = panel, model.session != nil, [.ssh, .sshPublic].contains(kind) else { return }
            if importingCertificate {
                guard kind == .ssh, existingKey != nil || !generatesHardwareSSH, !savedSecret.isEmpty else { return }
            } else if kind == .ssh {
                guard existingKey == nil, sshKeySource == .importKey else { return }
            }
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let limit = 256 * 1024
                guard let data = try file.read(upToCount: limit + 1), data.count <= limit,
                      let contents = String(data: data, encoding: .utf8) else { throw AssetError.key }
                if kind == .sshPublic {
                    text = try SSHPublicIdentity(contents).authorizedKey
                } else if importingCertificate {
                    guard try SSHIdentity(savedSecret).certificateBlob(contents) != nil else { throw AssetError.key }
                    certificate = contents.trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    let key = try SSHIdentity(contents)
                    _ = try key.certificateBlob(certificate)
                    text = contents
                }
                model.error = nil
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = error.localizedDescription } }
        }
        .interactiveDismissDisabled(model.busy || dirtyEditor)
        .onChange(of: focusedField) { _, field in
            nameGuard.focusChanged(isName: field == .name, isPassword: field?.isPasswordLike == true)
        }
        .onChange(of: name) { oldValue, newValue in
            guard loaded else { return }
            let resolved = nameGuard.reconcile(oldValue: oldValue, newValue: newValue, nameFocused: focusedField == .name)
            if resolved != newValue { name = resolved }
        }
        .onChange(of: [name, pass, confirm, current, username, text, tagText, sshComment ?? ""]) { _, _ in model.lastActivity = Date() }
        .onAppear {
            guard !loaded else { return }
            if let enrollment = biometricEnrollment, enrollment.isAvailableOnThisDevice,
               let algorithm = DeviceEnvelopeAlgorithm(rawValue: enrollment.algorithmIdentifier) {
                biometricAlgorithm = algorithm
            }
            if case .edit(_, let revisions) = panel {
                tagText = revisions.isEmpty ? (suggestedTag ?? "") : (revisions.first?.value?.tags.joined(separator: "，") ?? "")
            }
            if case .edit(_, let revisions) = panel, let value = revisions.first?.value {
                kind = value.kind; certificate = value.sshCertificate ?? ""; hardware = value.hardware ?? HardwareInventory(); service = value.service ?? ""; name = value.title; username = value.username; text = value.hasPrivateKey || value.kind == .seed ? "" : value.secret
                sshComment = value.sshComment
            }
            if let mfaContext, case .edit(let item, let revisions) = panel, revisions.isEmpty, item == mfaContext.item {
                kind = .totp
                name = mfaContext.title + " · MFA"
                service = mfaContext.domain
                username = mfaContext.username
            }
            nameGuard.syncProgrammatic(name)
            loaded = true
        }
        .confirmationDialog("放弃未保存的更改？", isPresented: $discarding) {
            Button("放弃更改", role: .destructive) { model.error = nil; model.panel = nil }
            Button("继续编辑", role: .cancel) {}
        }
        .confirmationDialog("从「" + (model.selected?.name ?? "") + "」删除「" + name + "」？", isPresented: $deleting) {
            Button("删除", role: .destructive) { save(nil) }
        }
        .modifier(SheetPrivacy())
    }
    private var passwordLabel: String {
        if case .backup = panel { return "备份口令" }
        return "新主密码"
    }
    private func save(_ entry: Entry?) {
        guard case let .edit(item, revisions) = panel, let session = model.session else { return }
        model.run { store in
            try await store.save(entry, item: item, parents: Set(revisions.map(\.id)), session: session)
            let contents = try await store.contents(session)
            return {
                model.show(contents, session: session, afterEdit: true)
                model.itemID = entry == nil ? nil : item
                model.panel = nil
                if revisions.isEmpty, entry != nil { onCreate(item) }
            }
        }
    }
    private func submit() {
        guard valid else { return }
        let password = pass
        switch panel {
        case .create:
            let label = name
            model.run { store in
                let session = try await store.createAndUnlock(name: label, password: password)
                let boxes = try await store.list()
                return {
                    #if os(macOS)
                    model.stopSockets()
                    #endif
                    model.clearClipboard()
                    model.selected = session.box
                    model.session = session
                    model.heads = []; model.deletedTitles = [:]
                    model.itemID = nil
                    model.message = nil
                    model.boxes = boxes
                    model.panel = nil
                }
            }
        case .edit(let item, let revisions):
            let comment = SSHIdentity.normalizedComment(sshComment)
            if kind == .ssh, sshComment != nil, comment == nil {
                model.error = AssetError.sshComment.localizedDescription
                return
            }
            if let existingSeed {
                var entry = existingSeed
                entry.title = name
                entry.tags = editedTags
                if existingSeed.walletAddresses == nil, !text.isEmpty {
                    do { entry.secret = try Mnemonic.validate(text).joined(separator: " ") }
                    catch { model.error = error.localizedDescription; return }
                }
                save(entry)
                return
            }
            if revisions.isEmpty, let session = model.session {
                let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
                let tags = editedTags
                if kind == .seed, generateWallet, let draft = walletDraftState.draft {
                    model.run { store in
                        try await store.saveWallet(draft, item: item, title: title, tags: tags, session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.itemID = item
                            model.panel = nil
                            onCreate(item)
                        }
                    }
                    return
                }
                if kind == .ssh, generatesHardwareSSH {
                    model.run { store in
                        let key = try await store.generateHardwareSSHKey(session, title: title, policy: signingPolicy)
                        var entry = Entry(kind: .ssh, title: title, secret: key)
                        entry.tags = tags
                        entry.sshComment = comment
                        try await store.save(entry, item: item, parents: [], session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.itemID = item
                            model.panel = nil
                            onCreate(item)
                        }
                    }
                    return
                }
            }
            do {
                switch kind {
                case .totp: _ = try TimeCode(text)
                case .sshPublic: _ = try SSHPublicIdentity(text)
                case .ssh: _ = try SSHIdentity(savedSecret).certificateBlob(certificate)
                case .seed: _ = try Mnemonic.validate(text)
                case .environment: _ = try EnvironmentSet.parse(text)
                default: break
                }
                var entry = Entry(kind: kind, title: name, username: [.login, .totp, .passkey].contains(kind) ? username : "", secret: kind == .hardware ? "" : savedSecret)
                entry.tags = editedTags
                if [.login,.totp,.passkey].contains(kind), !service.isEmpty { entry.service = try CredentialDomain.normalize(service) }
                if case .edit(_, let versions) = panel { entry.isFavorite = versions.first?.value?.isFavorite == true }
                if kind == .ssh {
                    entry.sshComment = comment
                    if !certificate.isEmpty { entry.sshCertificate = certificate }
                }
                if kind == .hardware { entry.hardware = hardware }
                save(entry)
            } catch { model.error = error.localizedDescription }
        case .biometrics:
            enableBiometrics(closePanel: true)
        case .password:
            guard let session = model.session else { return }
            let old = current
            model.run { store in
                try await store.changePassword(session, current: old, new: password)
                return { model.lock(); model.message = "主密码已更新，请重新解锁。" }
            }
        case .backup:
            guard let session = model.session else { return }
            let authorization: BackupAuthorization = (deviceEnabled && !useMasterForBackup) ? .biometrics : .masterPassword(current)
            model.run { store in
                let file = try await store.exportFile(session, password: password, authorization: authorization)
                return { model.panel = nil; model.document = BackupDocument(file) }
            }
        case .restore(let data):
            guard let preview else {
                let asCopy = restoreAsCopy
                model.run { store in
                    let plan = try await store.inspect(data, password: password, asCopy: asCopy)
                    return { self.preview = plan; restoreAsCopy = asCopy; pass = ""; confirm = "" }
                }
                return
            }
            if case .unlock = preview.route {
                model.run { store in
                    let plan = try await store.unlockForRestore(preview, password: password)
                    return { self.preview = plan; pass = "" }
                }
                return
            }
            model.restoreBackup(preview, alias: name, password: password)
        }
    }
}

private struct CloudSettings: View {
    private enum CloudField: Hashable { case name, password }

    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focusedField: CloudField?
    @State private var nameGuard = VaultFormNameGuard()
    @State private var enabled = false
    @State private var name = ""
    @State private var password = ""
    @State private var problem: String?
    @State private var working = false
    @State private var choosePassword = false
    @State private var transfer: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: "iCloud 同步", subtitle: model.selected?.name ?? "", symbol: "icloud")
            if let service = model.cloud, let store = model.store {
                Form {
                    if let session = model.session {
                        Section("当前保险箱 · " + session.box.name) {
                            Text(enabled ? "已绑定 iCloud 账号。保存条目后自动同步，解锁期间也会定期检查变更。" : "开启后，加密的修订将上传到当前 iCloud 私有数据库。")
                            Button(enabled ? "立即同步" : "为本箱开启同步") {
                                sync(session, store: store, enable: !enabled)
                            }
                            if enabled {
                                Button("暂停本箱同步") {
                                    Task {
                                        do {
                                            try await store.pauseSync(session.box)
                                            await model.refreshCloudDomain(session)
                                            guard model.session == session else { return }
                                            enabled = false
                                            model.cloudStatus = "本箱已暂停同步"
                                        }
                                        catch { problem = error.localizedDescription }
                                    }
                                }
                            }
                            if model.cloudStatus == VaultSyncError.passwords.localizedDescription {
                                Button("选择要保留的主密码…") { choosePassword = true }
                            }
                        }
                    }
                    Section("从 iCloud 添加保险箱") {
                        VaultFormField("原保险箱名称", text: $name, prompt: "输入原保险箱名称")
                            .focused($focusedField, equals: .name)
                        VaultFormField("主密码", text: $password, prompt: "输入主密码", kind: .password)
                            .focused($focusedField, equals: .password)
                        Button("验证并下载") {
                            working = true
                            problem = nil
                            let epoch = model.epoch
                            transfer = Task {
                                defer { working = false; password = "" }
                                do {
                                    let box = try await service.download(name: name, password: password)
                                    let boxes = try await store.list()
                                    guard model.epoch == epoch else { return }
                                    model.select(box); model.boxes = boxes
                                    dismiss()
                                } catch { problem = error.localizedDescription }
                            }
                        }.disabled(password.isEmpty || name.isEmpty)
                    }
                }.formStyle(.grouped).disabled(working || model.cloudBusy)
                if let status = problem ?? model.cloudStatus { Text(status).font(.callout) }
            } else {
                Text(model.cloudConfigurationInvalid ? "此构建的 iCloud 容器配置无效。离线保险箱与文件备份可正常使用。"
                     : "此构建未配置 iCloud 容器。离线保险箱与文件备份可正常使用。")
            }
            HStack {
                if working || model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.cancelAction).disabled(working)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 480, height: model.cloud == nil ? 230 : 490)
        #endif
        .onChange(of: focusedField) { _, field in
            nameGuard.focusChanged(isName: field == .name, isPassword: field == .password)
        }
        .onChange(of: name) { oldValue, newValue in
            let resolved = nameGuard.reconcile(oldValue: oldValue, newValue: newValue, nameFocused: focusedField == .name)
            if resolved != newValue { name = resolved }
        }
        .onDisappear { transfer?.cancel() }
        .interactiveDismissDisabled(working)
        .task { if let box = model.selected { enabled = (try? await model.store?.syncEnabled(box)) == true } }
        .confirmationDialog("两端改过主密码。此选择会更新另一端的主密码信封。", isPresented: $choosePassword) {
            if let session = model.session, let store = model.store {
                Button("保留本机主密码") { sync(session, store: store, choice: .local) }
                Button("采用云端主密码") { sync(session, store: store, choice: .cloud) }
            }
            Button("取消", role: .cancel) {}
        }
    }

    private func sync(_ session: Session, store: VaultStore, enable: Bool = false, choice: PasswordChoice = .automatic) {
        working = true
        problem = nil
        Task {
            await model.synchronize(session, enable: enable, choice: choice)
            enabled = (try? await store.syncEnabled(session.box)) == true
            working = false
        }
    }
}

private struct SigningDeviceLabel: View {
    let entry: Entry
    var localDeviceName: String? = nil
    var compact = false
    @State private var status: SigningDeviceStatus?

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let status {
                let symbol = status.isAvailableOnThisDevice ? "checkmark.circle" : "lock.slash"
                if compact {
                    VaultStatusIcon(title: status.availability, symbol: symbol, tooltip: status.caption)
                } else {
                    Label(status.caption, systemImage: symbol)
                    if !status.isAvailableOnThisDevice, let localDeviceName {
                        Text("当前设备：" + localDeviceName).font(.caption).foregroundStyle(.secondary)
                    }
                }
            } else if !compact {
                Text("正在检查设备绑定…").foregroundStyle(.secondary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
        .task {
            let checked = await entry.signingDeviceStatus()
            if !Task.isCancelled { status = checked }
        }
    }
}

extension SigningDeviceStatus {
    var availability: String { isAvailableOnThisDevice ? "本机可用" : "本机不可用" }

    var caption: String {
        if let boundDeviceName { return availability + " · 绑定设备：" + boundDeviceName }
        return isAvailableOnThisDevice ? availability : availability + " · 未记录绑定设备名称"
    }
}

private struct AssetSummary: View {
    let entry: Entry
    let revision: Revision
    @ObservedObject var model: VaultWorkspace
    let deviceEnabled: Bool
    let allowsSSHPrivateKeyPassword: Bool
    let singleVersion: Bool
    private var canAccessSSHPrivateKey: Bool { deviceEnabled || allowsSSHPrivateKeyPassword }
    @State private var revealed: Entry?
    @State private var privateKeyPreview: String?
    @State private var receivingAddresses: WalletAddresses?
    @State private var invalidAddresses = false
    private struct CopiedCodeState: Equatable {
        let identifier: String
        let token = UUID()
    }

    @State private var tokenRevealed = false
    @State private var copiedCodeField: CopiedCodeState?
    @State private var copiedTOTP: UUID?
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var revealTitle: String {
        if revealed != nil { return "结束查看" }
        guard entry.kind == .seed else { return "验证并查看…" }
        #if os(macOS)
        return "使用 Touch ID 查看助记词…"
        #else
        return VaultWindow.biometricLabel.title + " 解锁助记词"
        #endif
    }

    private var reveal: some View {
        Button(revealTitle) {
            if revealed != nil { revealed = nil; return }
            guard let session = model.session else { return }
            let operation: (VaultStore) async throws -> (@MainActor () -> Void) = { core in
                let value = try await core.revealProtected(revision, session: session)
                return { revealed = value }
            }
            if entry.kind == .seed { model.runMnemonicReveal(operation) }
            else { model.run(operation) }
        }
        .task(id: revealed != nil) {
            if revealed != nil { try? await Task.sleep(for: .seconds(20)); if !Task.isCancelled { revealed = nil } }
        }
        .onChange(of: phase) { _, phase in if phase != .active { revealed = nil } }
    }
    private func checkReceivingAddresses() async {
        receivingAddresses = nil
        invalidAddresses = false
        guard entry.hasWalletRecoveryVerification, let session = model.session, let store = model.store else { return }
        do {
            let checked = try await store.receiveAddresses(for: revision, session: session)
            guard !Task.isCancelled, model.session == session else { return }
            receivingAddresses = checked
        } catch {
            if !Task.isCancelled, model.session == session { invalidAddresses = true }
        }
    }

    private func codeField(_ label: String, value: String, identifier: String) -> some View {
        let isCopied = copiedCodeField?.identifier == identifier
        let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 8) {
                Text(label == "公钥" ? "OpenSSH Public Key（公钥）" : label).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Button {
                    model.copySecret(value)
                    withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                        copiedCodeField = CopiedCodeState(identifier: identifier)
                    }
                } label: {
                    Label(isCopied ? "已复制" : "复制" + label,
                          systemImage: isCopied ? "checkmark" : "doc.on.doc")
                        .font(.caption.weight(.medium))
                }
                .buttonStyle(.borderless)
                .foregroundStyle(isCopied ? copiedColor : Color.accentColor)
            }
            Text(value).font(.callout.monospaced()).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier(identifier)
                #if os(macOS)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
                .overlay { RoundedRectangle(cornerRadius: 10).stroke(.quaternary) }
                #endif
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
        .task(id: copiedCodeField) {
            guard let state = copiedCodeField, state.identifier == identifier else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                if copiedCodeField == state { copiedCodeField = nil }
            }
        }
    }

    @ViewBuilder private func sshFields(algorithm: String, fingerprint: String, publicLabel: String, publicKey: String) -> some View {
        #if os(macOS)
        VStack(spacing: 0) {
            LabeledContent("签名算法", value: algorithm == "ecdsa-sha2-nistp256" ? algorithm + " (NIST P-256)" : algorithm)
            if entry.kind == .ssh, entry.isDeviceBound {
                LabeledContent("私钥存储", value: "Apple Secure Enclave")
                LabeledContent("签名策略") {
                    VaultBadge(title: (try? SSHIdentity(entry.secret).enclaveSigningPolicy) == .deviceOwner ? "Touch ID 或 Mac 登录密码" : "每次签名均需生物识别", foreground: .green, tint: .green)
                }
            }
            LabeledContent("SHA256 指纹") {
                HStack(spacing: 4) {
                    Text(fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("ssh.fingerprint")
                    VaultCopyAction("复制指纹") { model.copySecret(fingerprint) }
                }
            }
        }
        .padding(.horizontal, 12).vaultInsetPanel()
        #else
        LabeledContent("密钥算法", value: algorithm)
        codeField("指纹", value: fingerprint, identifier: "ssh.fingerprint")
        #endif
        codeField(publicLabel, value: publicKey, identifier: "ssh.publicKey")
        #if os(macOS)
        if singleVersion, entry.kind == .ssh, let files = model.sshIdentityFiles?[revision.item] {
            codeField("IdentityFile 路径", value: files.publicKey.path, identifier: "ssh.identityFile")
            if let certificate = files.certificate {
                codeField("CertificateFile 路径", value: certificate.path, identifier: "ssh.certificateFile")
            }
        }
        #endif
    }

    private func accessSSHPrivateKey(copy: Bool) {
        guard canAccessSSHPrivateKey, singleVersion, let session = model.session else { return }
        #if os(macOS)
        if !allowsSSHPrivateKeyPassword && !VaultStore.biometricsAvailable {
            model.error = "当前无法使用 Touch ID。请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥，再重试。"
            return
        }
        #endif
        model.run { core in
            let material = try await core.revealSSHPrivateKey(revision, session: session)
            return {
                guard canAccessSSHPrivateKey, model.itemID == revision.item,
                      model.heads.filter({ $0.item == revision.item }) == [revision] else { return }
                if copy {
                    model.copySecret(material)
                } else {
                    privateKeyPreview = material
                }
            }
        }
    }

    private var softwareSSHPrivateKey: some View {
        VStack(alignment: .leading, spacing: 8) {
            #if os(macOS)
            Text("私钥").font(.callout.weight(.semibold))
            #endif
            if !singleVersion {
                Label("解决冲突后可查看或复制私钥", systemImage: "lock")
                    .foregroundStyle(.secondary)
            } else if canAccessSSHPrivateKey {
                HStack {
                    Button(privateKeyPreview == nil ? "验证并查看私钥…" : "结束查看") {
                        if privateKeyPreview == nil {
                            accessSSHPrivateKey(copy: false)
                        } else {
                            privateKeyPreview = nil
                        }
                    }
                    Button("验证并复制私钥…") { accessSSHPrivateKey(copy: true) }
                }
                .disabled(model.busy)

                #if os(macOS)
                if !allowsSSHPrivateKeyPassword {
                    Text("合盖查看请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                #endif
                if let privateKeyPreview {
                    HoldToRevealSecret(secret: privateKeyPreview, title: "按住查看私钥", hiddenLabel: "私钥已隐藏")
                }
            } else if VaultStore.biometricsAvailable {
                Button("启用生物识别以访问私钥…") { model.panel = .biometrics }
            } else {
                #if os(macOS)
                Text("请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥。")
                #else
                Label("查看和复制私钥需要支持生物识别的设备", systemImage: "lock").foregroundStyle(.secondary)
                #endif
            }
        }
        .task(id: privateKeyPreview != nil) {
            guard privateKeyPreview != nil else { return }
            do { try await Task.sleep(for: .seconds(20)) } catch { return }
            privateKeyPreview = nil
        }
        .onChange(of: [deviceEnabled, allowsSSHPrivateKeyPassword, singleVersion]) { _, _ in privateKeyPreview = nil }
        .onChange(of: phase) { _, phase in if phase != .active { privateKeyPreview = nil } }
        .onDisappear { privateKeyPreview = nil }
        #if os(macOS)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .vaultInsetPanel()
        #endif
    }

    private var mnemonicPanel: some View {
        let count = entry.secret.split(whereSeparator: \.isWhitespace).count
        let heading = VStack(alignment: .leading, spacing: 4) {
            Label("BIP-39 助记词冷存储 · " + String(count) + " 词", systemImage: "eye.slash.fill")
                .font(.headline).foregroundStyle(VaultPalette.steel)
            Text(model.usesSampleStore ? "示例助记词已遮蔽" : "通过生物识别后，按住查看，松开隐藏。")
                .font(.caption).foregroundStyle(.secondary)
        }
        return VStack(alignment: .leading, spacing: 14) {
            ViewThatFits(in: .horizontal) {
                HStack { heading.fixedSize(); Spacer(); mnemonicAccess.fixedSize() }
                VStack(alignment: .leading, spacing: 6) { heading; mnemonicAccess }
            }
            if let value = revealed, deviceEnabled, !model.usesSampleStore {
                HoldToRevealSecret(secret: value.secret, wordCount: count)
            } else {
                MnemonicGrid(count: count)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(14)
        .background(VaultPalette.steel.opacity(0.075), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(VaultPalette.steel.opacity(0.20)) }
    }

    @ViewBuilder private var mnemonicAccess: some View {
        if !model.usesSampleStore {
            if deviceEnabled {
                reveal.buttonStyle(.borderedProminent).tint(VaultPalette.accent)
            } else if let guidance = VaultWorkspace.mnemonicBiometricsGuidance(for: VaultStore.biometricStatus) {
                Label(guidance, systemImage: "lock").foregroundStyle(.secondary)
            } else {
                Button("启用生物识别…") { model.panel = .biometrics }
            }
        }
    }

    private func formattedTOTP(_ code: String) -> String {
        guard code.count >= 4 else { return code }
        let split = code.index(code.startIndex, offsetBy: code.count / 2)
        return String(code[..<split]) + " " + String(code[split...])
    }

    @ViewBuilder private var hardwareDetail: some View {
        let serial = entry.hardware?.serial ?? ""
        let services = entry.hardware?.services ?? ""
        VStack(alignment: .leading, spacing: 0) {
            LabeledContent("序列号") {
                HStack(spacing: 4) {
                    Text(serial.isEmpty ? "未填写" : serial)
                        .monospaced()
                        .foregroundStyle(serial.isEmpty ? .secondary : .primary)
                        .textSelection(.enabled)
                    if !serial.isEmpty {
                        VaultCopyAction("复制序列号") { model.copySecret(serial) }
                    }
                }
            }
            LabeledContent("已绑定服务") {
                Text(services.isEmpty ? "未填写" : services)
                    .foregroundStyle(services.isEmpty ? .secondary : .primary)
                    .textSelection(.enabled)
            }
            HStack {
                reveal
                Spacer(minLength: 0)
                if revealed != nil {
                    Text("20 秒后自动隐藏").font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 10)
            if let h = revealed?.hardware {
                Divider()
                LabeledContent("PIN") {
                    HStack(spacing: 4) {
                        Text(h.pin.isEmpty ? "未设置" : h.pin).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.pin.isEmpty { VaultCopyAction("复制 PIN") { model.copySecret(h.pin) } }
                    }
                }
                LabeledContent("PUK") {
                    HStack(spacing: 4) {
                        Text(h.puk.isEmpty ? "未设置" : h.puk).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.puk.isEmpty { VaultCopyAction("复制 PUK") { model.copySecret(h.puk) } }
                    }
                }
                LabeledContent("恢复码") {
                    HStack(spacing: 4) {
                        Text(h.recovery.isEmpty ? "未设置" : h.recovery).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.recovery.isEmpty { VaultCopyAction("复制恢复码") { model.copySecret(h.recovery) } }
                    }
                }
            }
        }
        #if os(macOS)
        .padding(.horizontal, 12)
        .vaultInsetPanel()
        #endif
    }

    @ViewBuilder private var tokenDetail: some View {
        VStack(spacing: 0) {
            LabeledContent("API Token") {
                HStack(spacing: 4) {
                    Group {
                        if tokenRevealed {
                            Text(entry.secret).textSelection(.enabled).privacySensitive()
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text("••••••••••••••••")
                        }
                    }
                    .monospaced()
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 5))
                    .accessibilityLabel(tokenRevealed ? entry.secret : "API Token 已隐藏")
                    VaultIconAction(tokenRevealed ? "隐藏 API Token" : "显示 API Token",
                                    systemImage: tokenRevealed ? "eye.slash" : "eye") {
                        withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                            tokenRevealed.toggle()
                        }
                    }
                    VaultCopyAction("复制 API Token") { model.copySecret(entry.secret) }
                }
            }
        }
        #if os(macOS)
        .padding(.horizontal, 12)
        .vaultInsetPanel()
        #endif
        .onChange(of: phase) { _, newPhase in if newPhase != .active { tokenRevealed = false } }
        .onChange(of: revision.id) { _, _ in tokenRevealed = false }
        .onDisappear { tokenRevealed = false }
    }

    @ViewBuilder private func totpDetail(_ token: TimeCode) -> some View {
        TimelineView(.timeCode) { tick in
            let (code, remaining) = token.current(at: tick.date)
            let urgent = remaining <= 5
            let accentColor: Color = contrast == .increased ? .primary : (urgent ? VaultPalette.token : VaultPalette.verification)
            let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
            VStack(alignment: .leading, spacing: 10) {
                if let service = entry.service, !service.isEmpty {
                    LabeledContent("关联服务", value: service)
                }
                if !entry.username.isEmpty {
                    LabeledContent("账号", value: entry.username)
                }
                HStack(alignment: .center, spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Button {
                            let now = Date()
                            model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                            withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                                copiedTOTP = UUID()
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Text(formattedTOTP(code))
                                    .font(.title.monospacedDigit().weight(.bold))
                                    .foregroundStyle(accentColor)
                                Image(systemName: copiedTOTP != nil ? "checkmark" : "doc.on.doc")
                                    .font(.callout.weight(.semibold))
                                    .foregroundStyle(copiedTOTP != nil ? copiedColor : .secondary)
                                    .accessibilityHidden(true)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("复制当前验证码").accessibilityValue(code)
                        .help("点击复制当前验证码")
                        HStack(spacing: 6) {
                            ZStack {
                                Circle().stroke(.quaternary, lineWidth: 2)
                                Circle().trim(from: 0, to: CGFloat(remaining) / CGFloat(max(token.period, 1)))
                                    .stroke(accentColor, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                                    .rotationEffect(.degrees(-90))
                            }.frame(width: 14, height: 14).accessibilityHidden(true)
                            Text(copiedTOTP != nil ? "已复制 · \(remaining) 秒后刷新" : "\(remaining) 秒后刷新")
                                .font(.caption).monospacedDigit()
                                .foregroundStyle(urgent ? accentColor : .secondary)
                        }
                    }
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("下一周期").font(.caption).foregroundStyle(.secondary)
                        Text(formattedTOTP(token.code(at: token.expiration(at: tick.date))))
                            .font(.body.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
                .privacySensitive()
            }
            #if os(macOS)
            .padding(.horizontal, 14).padding(.vertical, 8)
            .vaultInsetPanel()
            #endif
        }
        .task(id: copiedTOTP) {
            guard copiedTOTP != nil else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { copiedTOTP = nil }
        }
    }

    @ViewBuilder private var environmentDetail: some View {
        let keys = (try? EnvironmentSet.parse(entry.secret).keys.sorted()) ?? []
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("环境变量名（\(keys.count) 个）").font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                if !keys.isEmpty {
                    VaultCopyAction("复制变量名列表") {
                        model.copySecret(keys.joined(separator: "\n"))
                    }
                }
            }
            if keys.isEmpty {
                Text("暂无可解析的变量。").font(.callout).foregroundStyle(.secondary)
            } else {
                VaultBadgeFlow {
                    ForEach(keys, id: \.self) { key in
                        Text(key)
                            .font(.caption.monospaced().weight(.medium))
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .background(VaultPalette.environment.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))
                            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(VaultPalette.environment.opacity(0.28)) }
                            .textSelection(.enabled)
                    }
                }
            }
            Text("变量值默认遮蔽，可通过本机 CLI（zv run）按作用域安全注入进程。").font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        #if os(macOS)
        .padding(14)
        .vaultInsetPanel()
        #endif
    }

    var body: some View {
        switch entry.kind {
        case .hardware:
            hardwareDetail
        case .token:
            tokenDetail
        case .totp:
            if let token = try? TimeCode(entry.secret) {
                totpDetail(token)
            }
        case .sshPublic:
            if let key = try? SSHPublicIdentity(entry.secret) {
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint,
                          publicLabel: key.isCertificate ? "证书" : "公钥", publicKey: key.authorizedKey)
            }
        case .ssh:
            if let key = try? SSHIdentity(entry.secret) {
                let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint, publicLabel: "公钥", publicKey: publicKey)
                if key.isDeviceBound {
                    #if !os(macOS)
                    Label("Secure Enclave 持有私钥", systemImage: "cpu").foregroundStyle(.secondary)
                    #else
                    if !singleVersion {
                        Label("Secure Enclave 持有私钥", systemImage: "cpu").foregroundStyle(.secondary)
                    }
                    #endif
                } else {
                    softwareSSHPrivateKey
                }
            }
        case .environment:
            environmentDetail
        case .passkey:
            VStack(spacing: 0) {
                LabeledContent("服务", value: entry.service ?? "")
                LabeledContent("账号", value: entry.username)
            }
            #if os(macOS)
            .padding(.horizontal, 12)
            .vaultInsetPanel()
            #endif
        case .seed:
            if model.usesSampleStore || receivingAddresses != nil {
                HStack {
                    Label("离线派生多链收款地址", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                    Spacer()
                    if model.usesSampleStore {
                        Text("示例钱包无法收款").accessibilityIdentifier("wallet.sample")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("本机离线派生").font(.caption).foregroundStyle(.secondary)
                    }
                }
                VStack(spacing: 0) {
                    if let receivingAddresses {
                        WalletAddressRows(addresses: receivingAddresses, copy: { model.copySecret($0) })
                    } else if model.usesSampleStore {
                        ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
                            WalletAddressRow(chain: chain, address: chain.rawValue + "-DEMO-ADDRESS")
                        }
                    }
                }
                #if os(macOS)
                .padding(.horizontal, 12).vaultInsetPanel()
                #endif
            } else if invalidAddresses {
                Label("收款地址与助记词无法核对，请检查备份来源。", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if entry.walletAddresses != nil && !entry.hasWalletRecoveryVerification {
                if VaultStore.biometricsAvailable, deviceEnabled, let session = model.session {
                    Button("验证助记词访问后显示收款地址…") {
                        model.run { store in
                            try await store.verifyWalletRecovery(revision, session: session)
                            let contents = try await store.contents(session)
                            return { model.show(contents, session: session, afterEdit: true) }
                        }
                    }.disabled(model.busy)
                } else {
                    Text("验证助记词访问后才能使用收款地址。可通过加密备份在支持生物识别的设备上恢复并验证。")
                        .foregroundStyle(.secondary)
                }
            }
            mnemonicPanel.task(id: entry.hasWalletRecoveryVerification) {
                if !model.usesSampleStore { await checkReceivingAddresses() }
            }
        default: EmptyView()
        }
    }
}

#if os(macOS)
private struct SSHSignatureBanner: View {
    let key: SSHIdentity
    let title: String
    let deviceEnabled: Bool
    @ObservedObject var model: VaultWorkspace

    var body: some View {
        let signingHelp: String = switch key.enclaveSigningPolicy {
        case .biometrics: "此密钥只接受原设备的 Touch ID。合盖时可使用已配对的 Touch ID 键盘，或新建允许 Mac 登录密码的 SEP 密钥并登记新公钥。"
        case .deviceOwner: "每次签名由原设备确认，合盖时可使用 Mac 登录密码。"
        case nil: "通过 OpenSSH 验证这把密钥的本机签名。"
        }
        let explanation = VStack(alignment: .leading, spacing: 4) {
            Label(key.isDeviceBound ? "私钥由 Apple Secure Enclave 硬件隔离" : "SSH 签名验证",
                  systemImage: key.isDeviceBound ? "cpu" : "terminal")
                .font(.callout.weight(.semibold))
            Text(signingHelp)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        let signature = SSHSignatureAction(key: key, title: title, deviceEnabled: deviceEnabled, model: model)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                explanation.frame(minWidth: 180)
                Spacer(minLength: 0)
                signature.fixedSize(horizontal: true, vertical: false)
            }
            VStack(alignment: .leading, spacing: 9) {
                explanation
                signature
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .vaultInsetPanel(tint: key.isDeviceBound ? VaultPalette.brass : VaultPalette.steel)
    }
}

private struct SSHSignatureAction: View {
    let key: SSHIdentity
    let title: String
    let deviceEnabled: Bool
    @ObservedObject var model: VaultWorkspace

    private var setupRequired: Bool { !key.isDeviceBound && !deviceEnabled }

    var body: some View {
        Button {
            if key.enclaveSigningPolicy == .biometrics && !SSHSigningPolicy.biometrics.isAvailable {
                model.error = "这把 SEP 密钥需要原设备的 Touch ID。请打开盖子或使用已配对的 Touch ID 键盘后重试。"
                return
            }
            if setupRequired { model.panel = .biometrics; return }
            if model.sockets == nil { model.startSockets() }
            guard let sockets = model.sockets else { return }
            let publicKey = key.authorizedKey(comment: nil)
            model.run { _ in
                try await sockets.testSignature(publicKey: publicKey, userInitiated: true)
                return { model.message = "「" + title + "」已通过 OpenSSH 签名验证。" }
            }
        } label: {
            if setupRequired {
                Label("启用生物识别以签名…", systemImage: "touchid")
            } else {
                Label("模拟 git push / SSH 签名", systemImage: "terminal")
            }
        }
        .buttonStyle(.borderedProminent)
        .tint(VaultPalette.accent)
        .accessibilityIdentifier("ssh.sign")
        .disabled(model.busy || !key.isAvailableOnThisDevice || (setupRequired && !VaultStore.biometricsAvailable))
        .help(setupRequired ? "软件密钥签名需要先为此保险箱启用生物识别。" :
              key.isAvailableOnThisDevice ? "使用 ssh-add -T 进行本机签名验证" : "此硬件密钥需要在创建它的设备上使用")
    }
}

private struct SSHApprovalView: View {
    @ObservedObject var model: VaultWorkspace
    let request: SSHAgentRequest
    @State private var password = ""
    @State private var allowsMacPassword = false
    @State private var canUseDevice = false
    @FocusState private var passwordFocused: Bool

    private var unlocked: Bool { model.session?.box == request.box }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("允许本次 SSH 签名？", systemImage: "signature")
                .font(.headline).accessibilityAddTraits(.isHeader)
            LabeledContent("调用进程", value: request.process)
            if let application = request.applicationName {
                LabeledContent("发起应用", value: application).lineLimit(1)
            }
            switch request.purpose {
            case .login(let user, let knownHost):
                LabeledContent("用途", value: "SSH 登录 · " + user).lineLimit(1)
                if let knownHost { LabeledContent("known_hosts 主机", value: knownHost).lineLimit(1) }
            case .signature(let namespace):
                LabeledContent("用途", value: namespace == "git" ? "Git 签名" : "SSHSIG · " + namespace).lineLimit(1)
            case nil:
                EmptyView()
            }
            LabeledContent("保险箱", value: request.box.name)
            LabeledContent("公钥指纹") { Text(request.fingerprint).font(.system(.caption, design: .monospaced)) }
            LabeledContent("请求", value: request.requestID)
            if !unlocked {
                SecureField("保险箱主密码", text: $password)
                    .focused($passwordFocused)
                    .onSubmit { if !password.isEmpty { approve(password: password) } }
            }
            if let error = model.sshApprovalError { Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary) }
            HStack {
                Button("拒绝") { model.rejectSSHRequest(request) }.keyboardShortcut(.cancelAction)
                Spacer()
                if model.approvingSSH { ProgressView().controlSize(.small).accessibilityLabel("正在解锁") }
                if !unlocked && canUseDevice {
                    Button(allowsMacPassword ? "用 Mac 验证并允许" : "用 Touch ID 并允许") { approve(password: nil) }
                        .disabled(model.busy || model.approvingSSH)
                }
                Button(unlocked ? "允许本次" : "解锁并允许本次") { approve(password: unlocked ? nil : password) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy || model.approvingSSH || !unlocked && password.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 440)
        .task {
            passwordFocused = !unlocked
            guard !unlocked, let store = model.store,
                  let status = try? await store.localUnlockStatus(request.box), !status.requiresMasterPassword
            else { return }
            let enrollment = try? await store.biometricEnrollment(request.box)
            guard !Task.isCancelled else { return }
            allowsMacPassword = status.allowsMacPassword
            canUseDevice = allowsMacPassword || enrollment?.isAvailableOnThisDevice == true && VaultStore.biometricsAvailable
        }
    }

    private func approve(password: String?) {
        model.approveSSHRequest(request, password: password, allowMacPassword: allowsMacPassword)
        self.password = ""
    }
}

private struct SSHSigningAudit: View {
    let session: Session
    let item: UUID?
    @ObservedObject var model: VaultWorkspace
    @State private var events: [SSHSigningEvent] = []
    @State private var auditUnavailable = false

    var body: some View {
        VaultDetailSection {
            HStack {
                Label("SSH 签名历史", systemImage: "checklist").font(.headline)
                Spacer()
                Text("共 " + String(events.count) + " 条记录").font(.caption).foregroundStyle(.secondary)
            }
            if auditUnavailable {
                Label("暂时无法读取签名历史", systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
            } else if events.isEmpty {
                Label("暂无签名记录", systemImage: "clock")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12).vaultInsetPanel()
            } else {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(events) { event in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(resultLabel(event.result)).fontWeight(.medium)
                                Spacer()
                                Text(event.time.formatted(date: .abbreviated, time: .standard)).monospacedDigit()
                            }
                            Text(event.process + " · " + event.keyAlgorithm + (event.usedCertificate ? " · SSH 证书" : ""))
                            Text(policyLabel(event.enclavePolicy) + " · 请求 " + event.requestID)
                            Text(event.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                        }
                        .font(.caption)
                        if event.id != events.last?.id { Divider() }
                    }
                }
                .padding(12).vaultInsetPanel()
            }
        }
        .task(id: session) {
            while !Task.isCancelled {
                guard let store = model.store else { return }
                let latest = try? await store.sshAudit(session, item: item)
                guard !Task.isCancelled, model.session == session else { return }
                if auditUnavailable != (latest == nil) { auditUnavailable = latest == nil }
                if let latest, latest != events { events = latest }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    private func resultLabel(_ result: SSHSigningEvent.Result) -> String {
        switch result {
        case .signed: "签名成功"
        case .refused: "已拒绝"
        case .timedOut: "请求超时"
        case .cancelled: "授权已取消"
        case .authenticationFailed: "身份验证失败"
        case .enrollmentRequired: "本箱未启用生物识别"
        case .changed: "授权或条目已变更"
        case .failed: "签名失败"
        }
    }

    private func policyLabel(_ policy: SSHSigningPolicy?) -> String {
        switch policy {
        case nil: "软件密钥 · 生物识别"
        case .biometrics: "SEP · 生物识别"
        case .deviceOwner: "SEP · 生物识别或 Mac 登录密码"
        }
    }

}

private struct DeveloperSettings: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var showingAudit = false
    @State private var choosingKnownHosts = false
    @State private var knownHostsError: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: "本机 SSH 与 CLI", subtitle: model.selected?.name ?? "", symbol: "terminal", color: VaultPalette.steel)
            Divider()
            if let sockets = model.sockets {
                Text("SSH_AUTH_SOCK").font(.headline)
                Text(sockets.agentURL.path).monospaced().textSelection(.enabled)
                Text("zv 命令").font(.headline)
                Text(Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/zv").path).monospaced().textSelection(.enabled)
                Text("ZV_SOCKET").font(.headline)
                Text(sockets.cliURL.path).monospaced().textSelection(.enabled)
                Button(model.sshIdentityFiles == nil ? "生成 OpenSSH 选钥文件" : "清除 OpenSSH 选钥文件") {
                    model.setSSHIdentityFilesEnabled(model.sshIdentityFiles == nil)
                }.disabled(model.session == nil)
                if model.sshIdentityFiles != nil {
                    Text("在 SSH 私钥详情中复制公钥和证书路径。").font(.caption).foregroundStyle(.secondary)
                }
                if let error = model.sshIdentityFilesError {
                    Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
                }
                HStack {
                    Button(model.hasSSHKnownHosts ? "更换 known_hosts…" : "载入 known_hosts…") { choosingKnownHosts = true }
                    if model.hasSSHKnownHosts {
                        Button("清除") { try? model.setSSHKnownHosts(nil); knownHostsError = nil }
                    }
                }
                if let knownHostsError {
                    Label(knownHostsError, systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
                }
                Button("停止并锁定") { model.stopSockets(); model.lock(); dismiss() }
            } else {
                Text("仅当前箱可用。签名和变量注入需要已启用的设备生物识别，每次请求单独授权。")
                Button("启动本机代理") { model.startSockets() }
            }
            if model.session != nil {
                Button("查看 SSH 签名历史") { showingAudit = true }
            }
            if let error = model.error { Text(error).foregroundStyle(.red) }
            HStack { Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(24).frame(width: 480)
        .fileImporter(isPresented: $choosingKnownHosts, allowedContentTypes: [.data]) { result in
            do {
                try model.setSSHKnownHosts(result.get())
                knownHostsError = nil
            } catch { knownHostsError = "无法读取 known_hosts。" }
        }
        .sheet(isPresented: $showingAudit) {
            if let session = model.session {
                VStack(alignment: .trailing, spacing: 12) {
                    ScrollView { SSHSigningAudit(session: session, item: nil, model: model) }
                    Button("完成") { showingAudit = false }.keyboardShortcut(.cancelAction)
                }
                .padding(24)
                .frame(width: 480, height: 420)
                .modifier(SheetPrivacy())
            }
        }
        .onChange(of: model.session) { _, _ in showingAudit = false }
    }
}
#endif

private extension RestorePreview.Change.Kind {
    var label: String {
        switch self {
        case .added: "新增"
        case .updated: "更新"
        case .deleted: "删除"
        case .conflict: "冲突"
        }
    }
}

private extension DeviceEnvelopeAlgorithm {
    var displayName: String {
        switch self {
        case .p256: return "P-256"
        case .mlkem768: return "ML-KEM-768"
        }
    }
}
