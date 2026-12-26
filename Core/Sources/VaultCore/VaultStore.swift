import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import os

// A byte-for-byte replacement can have the same catalog UUID and master envelope.
struct VaultFileIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t
    let generation: UInt32

    init(_ url: URL) throws {
        var info = stat()
        guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw VaultError.io }
        device = info.st_dev
        inode = info.st_ino
        generation = info.st_gen
    }
}

public struct Session: Hashable, Sendable {
    fileprivate let file: VaultFileIdentity
    fileprivate let token: UUID
    public let box: Box
    private let clock: @Sendable () -> ContinuousClock.Instant
    private let deadline: OSAllocatedUnfairLock<ContinuousClock.Instant?>
    private let pendingGlobalLocks: OSAllocatedUnfairLock<Int>

    public static let lockIntervals = [1, 5, 15, 30]
    public static func autoLockMinutes(for box: Box) -> Int {
        let minutes = UserDefaults.standard.integer(forKey: "LockMinutes." + box.id.uuidString)
        return lockIntervals.contains(minutes) ? minutes : 5
    }

    fileprivate init(box: Box, file: VaultFileIdentity, clock: @escaping @Sendable () -> ContinuousClock.Instant,
                     pendingGlobalLocks: OSAllocatedUnfairLock<Int>) {
        self.pendingGlobalLocks = pendingGlobalLocks
        self.file = file
        self.token = UUID()
        self.box = box
        self.clock = clock
        deadline = .init(initialState: clock() + .seconds(Self.autoLockMinutes(for: box) * 60))
    }

    // Session identity never depends on a changing deadline.
    public static func == (lhs: Session, rhs: Session) -> Bool { lhs.token == rhs.token }
    public func hash(into hasher: inout Hasher) { hasher.combine(token) }

    public var isExpired: Bool {
        pendingGlobalLocks.withLock { $0 > 0 } || deadline.withLock { end in end.map { clock() >= $0 } ?? true }
    }

    public var remainingLockFraction: Double {
        guard !isExpired else { return 0 }
        let interval = Duration.seconds(Self.autoLockMinutes(for: box) * 60)
        return deadline.withLock { end in
            guard let end else { return 0 }
            return min(1, max(0, clock().duration(to: end) / interval))
        }
    }

    public var remainingMinutes: Int {
        guard !isExpired else { return 0 }
        return deadline.withLock { end in
            guard let end else { return 0 }
            let remaining = clock().duration(to: end)
            guard remaining > .zero else { return 0 }
            return Int((remaining.components.seconds + (remaining.components.attoseconds > 0 ? 60 : 59)) / 60)
        }
    }

    /// Only an explicit interaction in the owning UI can extend the lease.
    @discardableResult
    public func recordUserActivity() -> Bool {
        guard pendingGlobalLocks.withLock({ $0 == 0 }) else { return false }
        let seconds = Self.autoLockMinutes(for: box) * 60
        return deadline.withLock { end in
            let now = clock()
            guard let current = end, now < current else { return false }
            end = now + .seconds(seconds)
            return true
        }
    }

    public func invalidate() { deadline.withLock { $0 = nil } }
}
struct Header: Codable {
    let version: Int
    let id: UUID
    var master: Envelope
}
public enum BackupAuthorization: Sendable {
    case masterPassword(String)
    case biometrics
}
public actor VaultStore {
    var sharedWork = Set<UUID>()
    var sharedSessionGates: [UUID: SharedSessionGate] = [:]
    let sharedIdentityStore: SharedIdentityStore
    private let directory: URL
    let provider: ProviderStore?
    public nonisolated let signingDeviceName: String
    let directoryKey: SymmetricKey
    let deviceUnlock: DeviceUnlockOperations
    let localizeAuthentication: @Sendable (String) -> String
    let localizePrompt: @Sendable (String) -> String
    let now: @Sendable () -> Date
    private let pendingGlobalLocks = OSAllocatedUnfairLock(initialState: 0)
    private let sessionClock: @Sendable () -> ContinuousClock.Instant
    private var sessions: [UUID: (Session, SessionKey)] = [:]
    private var authentication: [UUID: LAContext] = [:]
    /// In-flight SSH signing contexts, so one request can be cancelled without touching other prompts.
    private var requestContexts: [UUID: (box: UUID, context: LAContext)] = [:]
    // A hint for idle socket monitors only. Packet and delivery checks always verify the vault.
    var revisionEpoch = UUID()
    var cliGrants: [Session: [CLISessionGrant]] = [:]
    var sshSelections: [Session: [UUID: SSHAgentScope]] = [:]
    var revisionAccessNotices: [Session: Set<String>] = [:]
    var mcpPairs: [UUID: MCPPairing] = [:]
    var singleSelections = Set<UUID>()
    var pendingPairings: [UUID: String] = [:]
    var pendingGrants: [Session: Set<UUID>] = [:]
    var removingCloudCopies = Set<UUID>()
    var agentsPaused = false
    private var pending: PendingRestore?
    private var restoreAuthorization: Session?
    public static let archiveLimit = 64 * 1024 * 1024

    public init(directory: URL, localizePrompt: @escaping @Sendable (String) -> String = { NSLocalizedString($0, comment: "") },
                localizeAuthentication: (@Sendable (String) -> String)? = nil) throws {
        let identifier = Bundle.main.bundleIdentifier ?? "ZeroVault"
        let key = try DirectoryKey.load(service: identifier + ".catalog.v1")
        try self.init(directory: directory, directoryKey: key, provider: ProviderStore.configured(),
                      localizePrompt: localizePrompt, localizeAuthentication: localizeAuthentication)
    }
    init(directory: URL, directoryKey: SymmetricKey, provider: ProviderStore? = nil,
         deviceUnlock: DeviceUnlockOperations = .init(), sharedIdentityStore: SharedIdentityStore = .keychain, now: @escaping @Sendable () -> Date = { Date() },
         sessionClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
         localizePrompt: @escaping @Sendable (String) -> String = { $0 },
         localizeAuthentication: (@Sendable (String) -> String)? = nil) throws {
        self.sessionClock = sessionClock
        self.sharedIdentityStore = sharedIdentityStore
        self.deviceUnlock = deviceUnlock
        self.localizePrompt = localizePrompt
        self.localizeAuthentication = localizeAuthentication ?? localizePrompt
        self.now = now
        self.provider = provider
        self.directory = directory
        self.directoryKey = directoryKey
        signingDeviceName = SigningDeviceStatus.localName(catalogKey: provider?.catalogKey ?? directoryKey)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
    }
    func authenticationReason(_ key: String, _ values: String...) -> String {
        String(format: localizeAuthentication(key), arguments: values)
    }
    func promptText(_ key: String, _ values: String...) -> String {
        String(format: localizePrompt(key), arguments: values)
    }
    func url(_ name: String) -> URL {
        let hash = HMAC<SHA256>.authenticationCode(for: Data(VaultName.key(name).utf8), using: directoryKey)
        let filename = hash.map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent(filename + ".sqlite")
    }
    public func list() throws -> [Box] {
        try catalog(strict: true).boxes
    }

    /// Browsing isolates unreadable files. Operations that need a complete identity inventory use list().
    public func catalog(strict: Bool = false) throws -> (boxes: [Box], unreadableFiles: [String]) {
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil,
                                                               options: [.skipsHiddenFiles])
        for (session, _) in sessions.values where !matchesCurrentFile(session) {
            discardSession(for: session.box)
        }
        var boxes: [Box] = [], unreadable: [String] = []
        for file in files where file.pathExtension == "sqlite" {
            do {
                boxes.append(try catalogBox(at: file))
            } catch {
                for (session, _) in sessions.values where url(session.box.name).lastPathComponent == file.lastPathComponent {
                    discardSession(for: session.box)
                }
                if strict { throw error }
                unreadable.append(file.lastPathComponent)
            }
        }
        // Distinct filenames can still refer to the same vault UUID. Never let
        // directory enumeration order decide which file owns a live session.
        let collisions = Dictionary(grouping: boxes, by: \.id).filter { $0.value.count > 1 }
        if !collisions.isEmpty {
            for group in collisions.values {
                discardSession(for: group[0])
                unreadable.append(contentsOf: group.map { url($0.name).lastPathComponent })
            }
            if strict { throw VaultError.invalid }
            boxes.removeAll { collisions[$0.id] != nil }
        }
        return (boxes.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }, unreadable.sorted())
    }

    func catalogBox(at file: URL) throws -> Box {
        let db = try Database(file)
        let domain = "catalog/1/" + file.lastPathComponent
        let clear: Data
        do {
            clear = try Cipher.open(db.read("name"), key: directoryKey, domain: domain)
        } catch VaultError.authentication {
            guard let previous = try db.localBlob("previous_catalog") else { throw VaultError.authentication }
            clear = try Cipher.open(previous, key: directoryKey, domain: domain)
        }
        let box = try JSONDecoder().decode(Box.self, from: clear)
        guard url(box.name).lastPathComponent == file.lastPathComponent else { throw VaultError.invalid }
        return box
    }

    func readHeader(_ db: Database, box: Box) throws -> Header {
        let header = try JSONDecoder().decode(Header.self, from: db.read("header"))
        guard header.version == 1 else { throw VaultError.version }
        guard header.id == box.id else { throw VaultError.invalid }
        return header
    }
    func masterDomain(_ id: UUID) -> String { "master/2/" + id.uuidString }
    func masterDomain(_ box: Box) -> String { masterDomain(box.id) }
    func masterKey(_ master: Envelope, for box: Box, password: String) throws -> SymmetricKey {
        var clear = try master.open(password: password, domain: masterDomain(box.id))
        defer { clear.resetBytes(in: 0..<clear.count) }
        guard clear.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: clear)
    }

    @discardableResult
    func publish(_ box: Box, password: String, key: SymmetricKey, revisions: [Revision], importedMaster: Envelope? = nil,
                 sync: SyncState? = nil, reusingIdentity: Bool = false, validateAccount: SyncAccountValidation = .unrestricted) throws -> VaultFileIdentity {
        let final = url(box.name)
        guard !FileManager.default.fileExists(atPath: final.path) else { throw VaultError.duplicate }
        if importedMaster == nil { try VaultPasswordPolicy.validate(password) }
        let temp = directory.appendingPathComponent("." + UUID().uuidString + ".tmp")
        defer { try? FileManager.default.removeItem(at: temp) }
        let db = try Database(temp, create: true)
        let master = try importedMaster ?? Envelope(key.withUnsafeBytes { Data($0) }, password: password, domain: masterDomain(box))
        try db.transaction {
            try db.put("header", JSONEncoder().encode(Header(version: 1, id: box.id, master: master)))
            try db.put("name", Cipher.seal(JSONEncoder().encode(box), key: directoryKey, domain: "catalog/1/" + final.lastPathComponent))
            try withRevisionBatch(in: db, box: box, key: key, creating: true) { write in
                for revision in revisions { try write(revision, nil) }
            }
            if let sync {
                try db.setCloudState(JSONEncoder().encode(sync))
            }
        }
        let file = try VaultFileIdentity(temp)
        // Link publishes only the committed file and fails atomically if the name was taken.
        try Task.checkCancellation()
        try validateAccount {
            if reusingIdentity {
                // The extension has its own database. Retire access before making the restored
                // file visible, even if publication subsequently fails. Pending rows survive.
                guard !FileManager.default.fileExists(atPath: final.path) else { throw VaultError.duplicate }
                try provider?.disable(box, verifying: key)
            }
            do { try FileManager.default.linkItem(at: temp, to: final) }
            catch {
                if FileManager.default.fileExists(atPath: final.path) { throw VaultError.duplicate }
                throw error
            }
        }
        // The previous file may have been detached while its session was still open.
        if reusingIdentity { discardSession(for: box) }
        for (session, _) in sessions.values where session.box.conflictsInCatalog(with: box) {
            discardSession(for: session.box)
        }
        return file
    }
    public enum LocalChangeError: LocalizedError {
        case autoFill, sharing, cloudRemoval, migration
        public var errorDescription: String? {
            switch self {
            case .autoFill: return "请先完成待导入的通行密钥登记，并在保险箱设置中停用本箱的自动填充。"
            case .sharing: return "本箱仍关联共享保险箱。请先处理共享关系，避免丢失管理权限。"
            case .migration: return "迁移期间无法改名或从本机移除保险箱。请先在保险箱同步中完成或撤销迁移。"
            case .cloudRemoval: return "云端副本删除结果尚未确认，请先在保险箱同步中核对。"
            }
        }
    }

    private func verifyLocalChange(_ session: Session, password: String) throws -> SyncState? {
        let box = session.box
        let vek = try key(session)
        guard try catalog().boxes.contains(box) else { throw VaultError.changed }
        let db = try Database(url(box.name))
        let (header, state) = try syncBinding(box, in: db)
        guard try masterKey(header.master, for: box, password: password) == vek else { throw VaultError.authentication }
        guard !removingCloudCopies.contains(box.id), state?.removalInProgress != true else { throw LocalChangeError.cloudRemoval }
        guard state?.migration == nil else { throw LocalChangeError.migration }
        guard try provider?.enrollment(for: box) == nil, try provider?.pending(box, vek: vek).isEmpty != false else {
            throw LocalChangeError.autoFill
        }
        try Task.checkCancellation()
        guard isCurrentSession(session) else { throw VaultError.locked }
        return state
    }

    public func renameLocalVault(_ session: Session, to name: String, password: String) throws -> Box {
        let old = session.box
        var box = try Box(id: old.id, name: VaultName.display(name))
        guard old.name != box.name else { throw VaultError.duplicate }
        let state = try verifyLocalChange(session, password: password)
        let pending = try pendingName(state, session: session)
        let version = max(old.nameRevision ?? 0, pending?.nameRevision ?? 0)
        guard version < UInt64.max else { throw VaultError.invalid }
        box.nameRevision = version + 1
        return try moveCatalog(session, to: box)
    }

    private func pendingName(_ state: SyncState?, session: Session) throws -> Box? {
        guard let encoded = state?.pendingName else { return nil }
        let remote = try CloudManifest.decode(encoded).verify(id: session.box.id, key: key(session))
        return session.box.precedesName(of: remote) ? remote : nil
    }

    // A blocked move stays pending. A later sync can retry without rolling back entries.
    public func applySyncedName(_ session: Session) throws -> Box? {
        let box = session.box
        let vek = try key(session)
        let state = try syncState(box)
        guard let remote = try pendingName(state, session: session) else { return nil }
        guard !removingCloudCopies.contains(box.id), state?.removalInProgress != true else { throw LocalChangeError.cloudRemoval }
        guard state?.migration == nil else { throw LocalChangeError.migration }
        guard try provider?.enrollment(for: box) == nil, try provider?.pending(box, vek: vek).isEmpty != false else {
            throw LocalChangeError.autoFill
        }
        return try moveCatalog(session, to: remote)
    }

    private func moveCatalog(_ session: Session, to box: Box) throws -> Box {
        let old = session.box
        guard try catalog().boxes.contains(old) else { throw VaultError.changed }
        let source = url(old.name), destination = url(box.name)
        if source != destination, FileManager.default.fileExists(atPath: destination.path) { throw VaultError.duplicate }
        func sealed(_ value: Box, at file: URL) throws -> Data {
            try Cipher.seal(JSONEncoder().encode(value), key: directoryKey, domain: "catalog/1/" + file.lastPathComponent)
        }
        // Commit both path-bound names before the exclusive move. A crash on either
        // side leaves exactly one visible database with a matching catalog record.
        do {
            let db = try Database(source)
            try db.transaction {
                guard isCurrentSession(session) else { throw VaultError.locked }
                try db.put("name", sealed(box, at: destination))
                if source != destination {
                    try db.setLocalBlob("previous_catalog", sealed(old, at: source))
                }
                try Task.checkCancellation()
            }
        }
        if source != destination {
            guard isCurrentSession(session) else { throw VaultError.locked }
            guard renamex_np(source.path, destination.path, UInt32(RENAME_EXCL)) == 0 else {
                throw errno == EEXIST ? VaultError.duplicate : VaultError.io
            }
        }
        lock(old)
        return box
    }

    public func removeLocalVault(_ session: Session, password: String, reviewed: LocalRemovalPreview) throws {
        _ = try verifyLocalChange(session, password: password)
        guard reviewed.canRemove, try localRemovalPreview(session) == reviewed else { throw VaultError.changed }
        guard try sharedRegistrations(session).allSatisfy({ $0.retirement == .retired }),
              try recoverableSharedOwnerIDs(session).isEmpty else {
            throw LocalChangeError.sharing
        }
        try Task.checkCancellation()
        guard isCurrentSession(session) else { throw VaultError.locked }
        #if os(macOS)
        try FileManager.default.trashItem(at: url(session.box.name), resultingItemURL: nil)
        #else
        guard unlink(url(session.box.name).path) == 0 else { throw VaultError.io }
        #endif
        lock(session.box)
    }

    public func create(name: String, password: String) throws -> Box {
        let box = try Box(id: UUID(), name: VaultName.display(name))
        try publish(box, password: password, key: SymmetricKey(size: .bits256), revisions: [])
        return box
    }
    public func createAndUnlock(name: String, password: String, replacing previous: Session? = nil) throws -> Session {
        let box = try Box(id: UUID(), name: VaultName.display(name))
        let vek = SymmetricKey(size: .bits256)
        let protectedKey = try SessionKey(vek)
        guard pendingGlobalLocks.withLock({ $0 == 0 }) else { throw VaultError.locked }
        let file = try publish(box, password: password, key: vek, revisions: [])
        if let previous { endSession(previous) }
        let session = Session(box: box, file: file, clock: sessionClock, pendingGlobalLocks: pendingGlobalLocks)
        sessions[box.id] = (session, protectedKey)
        return session
    }
    public func unlock(_ box: Box, password: String) throws -> Session {
        try Task.checkCancellation()
        let file = try VaultFileIdentity(url(box.name))
        let db = try Database(url(box.name))
        let header = try readHeader(db, box: box)
        let vek = try masterKey(header.master, for: box, password: password)
        try Task.checkCancellation()
        #if os(macOS)
        // Local shortcut metadata must never prevent recovery with the verified master password.
        try? recordMasterConfirmation(box, master: header.master, in: db)
        #endif
        return try startSession(box, key: vek, file: file)
    }
    private func startSession(_ box: Box, key: SymmetricKey, file: VaultFileIdentity) throws -> Session {
        // Recheck after authentication, including when the caller held a stale Box.
        guard try catalog().boxes.contains(box), try VaultFileIdentity(url(box.name)) == file else { throw VaultError.invalid }
        try Task.checkCancellation()
        guard pendingGlobalLocks.withLock({ $0 == 0 }) else { throw VaultError.locked }
        let protectedKey = try SessionKey(key)
        discardSession(for: box)
        let session = Session(box: box, file: file, clock: sessionClock, pendingGlobalLocks: pendingGlobalLocks)
        sessions[box.id] = (session, protectedKey)
        return session
    }
    public func endSession(_ session: Session) {
        guard sessions[session.box.id]?.0 == session else { return }
        lock(session.box)
    }

    private func matchesCurrentFile(_ session: Session) -> Bool {
        (try? VaultFileIdentity(url(session.box.name))) == session.file
    }

    private func activeSession(for box: Box) -> (Session, SessionKey)? {
        guard let pair = sessions[box.id], pair.0.box == box else { return nil }
        guard !pair.0.isExpired, matchesCurrentFile(pair.0) else {
            discardSession(for: box)
            return nil
        }
        return pair
    }

    public func expireIdleSessions() {
        for (session, _) in sessions.values where session.isExpired {
            discardSession(for: session.box)
        }
    }

    public func isCurrentSession(_ session: Session) -> Bool {
        activeSession(for: session.box)?.0 == session
    }

    func key(_ s: Session) throws -> SymmetricKey {
        guard let (current, key) = activeSession(for: s.box), current == s else { throw VaultError.locked }
        return key.temporaryKey()
    }
    func context(for box: Box, reason: String) -> LAContext {
        authentication[box.id]?.invalidate()
        let context = LAContext()
        context.localizedReason = reason
        authentication[box.id] = context
        return context
    }
    func invalidateAuthorization(for box: Box) {
        authentication.removeValue(forKey: box.id)?.invalidate()
    }

    func isCurrentContext(_ context: LAContext, for box: Box) -> Bool {
        authentication[box.id] === context
    }
    public nonisolated static var biometricsAvailable: Bool { DeviceEnvelope.available }
    public nonisolated static var biometricStatus: DeviceBiometricsStatus { DeviceEnvelope.biometricStatus }
    public nonisolated static var localAuthenticationStatus: DeviceBiometricsStatus { DeviceEnvelope.localAuthenticationStatus }
    public nonisolated static var localAuthenticationAvailable: Bool { localAuthenticationStatus == .available }
    public func hasDeviceEnvelope(_ box: Box) -> Bool { (try? readDeviceEnvelope(box)) != nil }
    public func biometricEnrollment(_ box: Box) throws -> BiometricEnrollment? {
        try readDeviceEnvelope(box).map { device in
            BiometricEnrollment(algorithmIdentifier: device.algorithmIdentifier,
                                isAvailableOnThisDevice: deviceUnlock.supportsEnvelope(device, .biometricUnlock),
                                allowsDevicePassword: device.allowsDevicePassword == true)
        }
    }

    struct SSHSigningContext: Sendable {
        let requestID: UUID
        let deadline: ContinuousClock.Instant?
    }

    func approveSensitiveUse(_ session: Session, reason: String, promptForBiometrics: Bool = false,
                             ssh: SSHSigningContext? = nil) async throws {
        let vek = try key(session)
        guard let device = try readDeviceEnvelope(session.box) else { throw VaultError.deviceRequired }
        try await authorize(device, expected: vek, session: session, purpose: .biometricUnlock, reason: reason,
                            policy: promptForBiometrics ? DeviceEnvelope.localAuthenticationPolicy : nil,
                            ssh: ssh)
        guard try readDeviceEnvelope(session.box) == device else { throw VaultError.changed }
    }

    func approveSSHPrivateKeyAccess(_ session: Session, reason: String) async throws {
        #if os(macOS)
        if let device = try sshPrivateKeyEnvelope(session.box) {
            let proof = try Self.sshAccessProof(for: session.box, key: key(session))
            try await authorize(device, expected: proof, session: session, purpose: .sshPrivateKey, reason: reason, policy: .deviceOwnerAuthentication)
            guard try sshPrivateKeyEnvelope(session.box) == device else { throw VaultError.changed }
            return
        }
        #endif
        try await approveSensitiveUse(session, reason: reason, promptForBiometrics: true)
    }

    private func unwrapDeviceEnvelope(_ device: DeviceEnvelope, box: Box, context: LAContext,
                                      purpose: DeviceEnvelopePurpose, policy: LAPolicy?) async throws -> SymmetricKey {
        do {
            return try await deviceUnlock.unwrap(device, box, context, purpose)
        } catch {
            #if os(macOS)
            if policy == .deviceOwnerAuthentication && device.allowsDevicePassword != true &&
                !(error is CancellationError) && !(error is VaultError) {
                throw VaultError.deviceReenrollmentRequired
            }
            #endif
            throw error
        }
    }

    private func authorize(_ device: DeviceEnvelope, expected: SymmetricKey, session: Session,
                           purpose: DeviceEnvelopePurpose, reason: String, policy: LAPolicy?,
                           ssh: SSHSigningContext? = nil) async throws {
        try await withSensitiveContext(session, reason: reason, ssh: ssh) { context in
            if let policy { try await self.deviceUnlock.authenticate(context, policy: policy, reason: reason) }
            let unwrapped = try await self.unwrapDeviceEnvelope(device, box: session.box, context: context, purpose: purpose, policy: policy)
            guard unwrapped == expected else { throw VaultError.authentication }
        }
    }

    private final class TimeoutFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var fired = false
        var isSet: Bool { lock.withLock { fired } }
        func mark() { lock.withLock { fired = true } }
    }

    func withSensitiveContext<T: Sendable>(_ session: Session, reason: String,
                                           ssh: SSHSigningContext? = nil,
                                           operation: @escaping @Sendable (LAContext) async throws -> T) async throws -> T {
        _ = try key(session)
        let deadline = ssh?.deadline ?? ContinuousClock.now.advanced(by: .seconds(45))
        let remaining = deadline - ContinuousClock.now
        if ssh?.deadline != nil, remaining <= .zero { throw SSHAgentRequest.End.timedOut }
        // Check and register in one actor turn. SSH must never evict an existing prompt.
        if ssh != nil, hasAuthentication(for: session.box) { throw VaultError.locked }
        let context = context(for: session.box, reason: reason)
        if let requestID = ssh?.requestID { requestContexts[requestID] = (session.box.id, context) }
        defer {
            if let requestID = ssh?.requestID, requestContexts[requestID]?.context === context {
                requestContexts[requestID] = nil
            }
            finishContext(context, for: session.box)
        }
        let components = remaining.components
        let milliseconds = max(0, Int(components.seconds) * 1000 + Int((components.attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000))
        let timedOut = TimeoutFlag()
        let timeout = DispatchSource.makeTimerSource()
        timeout.schedule(deadline: .now() + .milliseconds(milliseconds))
        timeout.setEventHandler { timedOut.mark(); context.invalidate() }
        timeout.resume()
        defer { timeout.cancel() }
        let value: T
        do {
            value = try await withTaskCancellationHandler {
                try await Task.detached { try await operation(context) }.value
            } onCancel: { context.invalidate() }
        } catch {
            if ssh?.deadline != nil, timedOut.isSet || ContinuousClock.now >= deadline {
                throw SSHAgentRequest.End.timedOut
            }
            throw error
        }
        try Task.checkCancellation()
        guard !timedOut.isSet, ContinuousClock.now < deadline else {
            throw ssh?.deadline != nil ? SSHAgentRequest.End.timedOut : VaultError.locked
        }
        guard isCurrentContext(context, for: session.box) else { throw VaultError.locked }
        _ = try key(session)
        return value
    }

    /// Cancels exactly one in-flight SSH request's system prompt. Other prompts are untouched.
    public func invalidateSSHContext(id: UUID, for box: Box) {
        guard let entry = requestContexts[id], entry.box == box.id else { return }
        entry.context.invalidate()
    }

    func hasAuthentication(for box: Box) -> Bool { authentication[box.id] != nil }
    public func disableBiometrics(_ s: Session) throws {
        _ = try key(s)
        invalidateAuthorization(for: s.box)
        try saveDeviceEnvelope(nil, for: s.box)
    }
    func finishContext(_ context: LAContext, for box: Box) {
        context.invalidate()
        if isCurrentContext(context, for: box) { authentication[box.id] = nil }
    }
    public func biometricUnlock(_ box: Box) async throws -> Session {
        try await unlockDevice(box, allowMacPassword: false)
    }

    public func unlockDevice(_ box: Box, allowMacPassword: Bool) async throws -> Session {
        try Task.checkCancellation()
        let file = try VaultFileIdentity(url(box.name))
        let policy: LAPolicy
        #if os(macOS)
        policy = allowMacPassword ? .deviceOwnerAuthentication : DeviceEnvelope.localAuthenticationPolicy
        #else
        policy = .deviceOwnerAuthenticationWithBiometrics
        #endif
        guard let device = try currentUnlockEnvelope(box, allowMacPassword: allowMacPassword) else { throw VaultError.deviceRequired }
        let reason = authenticationReason("验证身份以解锁「%@」", box.name)
        let context = context(for: box, reason: reason)
        defer { finishContext(context, for: box) }
        let vek = try await withTaskCancellationHandler {
            try await deviceUnlock.authenticate(context, policy: policy, reason: reason)
            try Task.checkCancellation()
            guard isCurrentContext(context, for: box) else { throw VaultError.locked }
            return try await unwrapDeviceEnvelope(device, box: box, context: context,
                                                  purpose: allowMacPassword ? .macUnlock : .biometricUnlock, policy: policy)
        } onCancel: { context.invalidate() }
        try Task.checkCancellation()
        guard isCurrentContext(context, for: box) else { throw VaultError.locked }
        guard try currentUnlockEnvelope(box, allowMacPassword: allowMacPassword) == device else { throw VaultError.changed }
        return try startSession(box, key: vek, file: file)
    }
    /// Replacing a session must cancel the same work as locking, without cancelling a restore preview.
    private func discardSession(for box: Box) {
        invalidateAuthorization(for: box)
        sharedSessionGates.removeValue(forKey: box.id)?.invalidate()
        guard let (old, _) = sessions.removeValue(forKey: box.id) else { return }
        old.invalidate()
        cliGrants[old] = nil
        sshSelections[old] = nil
        revisionAccessNotices[old] = nil
        pendingGrants[old] = nil
        endAgentSessions(for: old.box)
    }

    public func lock(_ box: Box) {
        discardSession(for: box)
        if pending?.box.id == box.id { cancelRestore() }
    }
    // Block every session on the notifying thread, before actor cleanup can run.
    public nonisolated func beginLockAll() -> Task<Void, Never> {
        pendingGlobalLocks.withLock { $0 += 1 }
        return Task {
            await lockAll()
            pendingGlobalLocks.withLock { $0 -= 1 }
        }
    }

    public func lockAll() {
        for context in authentication.values { context.invalidate() }
        authentication.removeAll()
        for gate in sharedSessionGates.values { gate.invalidate() }
        sharedSessionGates.removeAll()
        for (session, _) in sessions.values { session.invalidate() }
        sessions.removeAll()
        cliGrants.removeAll()
        sshSelections.removeAll()
        revisionAccessNotices.removeAll()
        pendingGrants.removeAll()
        endAgentSessions()
        cancelRestore()
    }
    public func changePassword(_ s: Session, current: String, new: String) throws {
        try Task.checkCancellation()
        let vek = try key(s)
        try VaultPasswordPolicy.validate(new)
        let db = try Database(url(s.box.name))
        try db.transaction {
            var h = try readHeader(db, box: s.box)
            let domain = masterDomain(s.box)
            guard try masterKey(h.master, for: s.box, password: current) == vek else { throw VaultError.authentication }
            h.master = try Envelope(vek.withUnsafeBytes { Data($0) }, password: new, domain: domain)
            try Task.checkCancellation()
            try db.put("header", JSONEncoder().encode(h))
        }
    }
    public func export(_ s: Session, password: String, authorization: BackupAuthorization) async throws -> Data {
        try await exportFile(s, password: password, authorization: authorization).data
    }

    public func exportFile(_ s: Session, password: String, authorization: BackupAuthorization) async throws -> (data: Data, filename: String) {
        try VaultPasswordPolicy.validate(password)
        switch authorization {
        case .masterPassword(let current):
            let sessionKey = try key(s)
            let header = try readHeader(Database(url(s.box.name)), box: s.box)
            guard try masterKey(header.master, for: s.box, password: current) == sessionKey else { throw VaultError.authentication }
        case .biometrics:
            try await approveSensitiveUse(s, reason: promptText("导出「%@」的完整加密备份", s.box.name))
        }
        try Task.checkCancellation()
        let vek = try key(s)
        let db = try Database(url(s.box.name))
        let revisions = try db.transaction {
            // Hold the vault snapshot while reading the extension journal. Host import commits
            // to this database before clearing a pending row, so neither side can miss it.
            var graph = try history(db, s.box, vek)
            let pending = try provider?.pending(s.box, vek: vek) ?? []
            try graph.validateMergeVisibility(pending)
            for revision in pending { try graph.insert(revision) }
            return graph
        }
        let exportedAt = now()
        let data = try BackupArchive.seal(box: s.box, key: vek, history: revisions, exportedAt: exportedAt, password: password)
        try Task.checkCancellation()
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = .current
        formatter.dateFormat = "yyyyMMdd_HHmmss"
        let suffix = "-" + formatter.string(from: exportedAt) + ".zvbackup"
        var name = s.box.name
        while name.utf8.count + suffix.utf8.count > 255 { name.removeLast() }
        return (data, name + suffix)
    }

    public func inspect(_ data: Data, password: String, asCopy: Bool = false) throws -> RestorePreview {
        try Task.checkCancellation()
        cancelRestore()
        pending = try BackupArchive.open(data, password: password, asCopy: asCopy)
        do { return try preview() }
        catch { cancelRestore(); throw error }
    }
    public func unlockForRestore(_ approved: RestorePreview, password: String) throws -> RestorePreview {
        guard case .unlock(let box) = approved.route, try preview() == approved else { throw VaultError.changed }
        restoreAuthorization = try unlock(box, password: password)
        do { return try preview() }
        catch { releaseRestoreSession(); throw error }
    }
    private func releaseRestoreSession() {
        if let token = restoreAuthorization, sessions[token.box.id]?.0 == token {
            discardSession(for: token.box)
        }
        restoreAuthorization = nil
    }
    public func cancelRestore(_ preview: RestorePreview) {
        guard pending?.id == preview.archive else { return }
        cancelRestore()
    }
    private func cancelRestore() {
        releaseRestoreSession()
        pending = nil
    }
    public func previewIndependentCopy(insteadOf approved: RestorePreview) throws -> RestorePreview {
        try Task.checkCancellation()
        guard let current = pending, current.id == approved.archive else { throw VaultError.changed }
        let copy = current.independentCopy()
        let preview = try copy.plan(.independent).preview
        releaseRestoreSession()
        pending = copy
        return preview
    }
    public func recheckRestore(_ approved: RestorePreview) throws -> RestorePreview {
        guard pending?.id == approved.archive else { throw VaultError.changed }
        return try preview()
    }
    private func restoreRoute(for archive: PendingRestore) throws -> RestorePreview.Route {
        guard let sourceKey = archive.sourceKey else { return .independent }
        let boxes = try list()
        guard let target = boxes.first(where: { $0.id == archive.box.id }) else {
            return boxes.contains(where: { $0.conflictsInCatalog(with: archive.box) }) ? .independent : .new
        }
        guard let (_, protectedKey) = activeSession(for: target) else { return .unlock(target) }
        let vek = protectedKey.temporaryKey()
        guard vek == sourceKey.temporaryKey() else { return .independent }
        return .merge(target)
    }

    func preview() throws -> RestorePreview {
        guard let archive = pending else { throw VaultError.changed }
        let route = try restoreRoute(for: archive)
        if case .merge(let target) = route {
            guard let (session, protectedKey) = activeSession(for: target) else { throw VaultError.locked }
            let local = try history(Database(url(target.name)), target, protectedKey.temporaryKey())
            return try archive.plan(route, local: local, session: session.token).preview
        }
        return try archive.plan(route).preview
    }

    public func restore(_ approved: RestorePreview, alias: String = "", newPassword: String = "") throws -> Box {
        try restoreWithAccessNotice(approved, alias: alias, newPassword: newPassword).box
    }

    public func restoreWithAccessNotice(_ approved: RestorePreview, alias: String = "",
                                        newPassword: String = "") throws -> (box: Box, revokedTitles: [String]) {
        try Task.checkCancellation()
        guard let archive = pending, archive.id == approved.archive,
              try restoreRoute(for: archive) == approved.route else { throw VaultError.changed }
        let box: Box
        var revokedTitles: [String] = []
        switch approved.route {
        case .unlock: throw VaultError.locked
        case .new, .independent:
            let plan = try archive.plan(approved.route)
            guard plan.preview == approved else { throw VaultError.changed }
            let independent = approved.route == .independent
            if archive.sourceKey == nil && VaultName.key(alias) == VaultName.key(archive.box.name) { throw VaultError.copyName }
            box = independent ? try Box(id: UUID(), name: VaultName.display(alias)) : archive.box
            let vek: SymmetricKey
            if independent { vek = SymmetricKey(size: .bits256) }
            else if let key = archive.sourceKey { vek = key.temporaryKey() }
            else { throw VaultError.changed }
            try publish(box, password: newPassword, key: vek, revisions: plan.revisions, reusingIdentity: !independent)
        case let .merge(target):
            guard let (session, protectedKey) = activeSession(for: target) else { throw VaultError.locked }
            let vek = protectedKey.temporaryKey()
            let db = try Database(url(target.name))
            var accessHeads: (before: [Revision], after: [Revision])?
            try db.transaction {
                let local = try history(db, target, vek)
                let plan = try archive.plan(.merge(target), local: local, session: session.token)
                guard plan.preview == approved else { throw VaultError.changed }
                let changed = try withRevisionBatch(in: db, box: target, key: vek) { write in
                    try plan.applyMerge { try write($0, nil) }
                }
                if !changed.isEmpty {
                    let merged = try history(db, target, vek)
                    if try db.cloudState() != nil { try updateSyncSummary(merged, in: db) }
                    if hasRevisionAccess(session) { accessHeads = (local.visibleHeads(), merged.visibleHeads()) }
                }
                // Invalidation and the vault commit must finish together once started.
                try Task.checkCancellation()
                try provider?.invalidate(target, items: changed, committed: Set(local.byID.keys))
            }
            if let accessHeads {
                revokedTitles = revokeChangedAccess(session, before: accessHeads.before, after: accessHeads.after).sorted()
            }
            box = target
        }
        cancelRestore()
        return (box, revokedTitles)
    }
}
