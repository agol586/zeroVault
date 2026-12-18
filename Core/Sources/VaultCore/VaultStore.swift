import CryptoKit
import Foundation
import LocalAuthentication

public struct Session: Hashable, Sendable {
    fileprivate let token: UUID
    public let box: Box
}
public struct VaultContents: Sendable {
    public let heads: [Revision]
    public let credentialRefreshFailed: Bool
    public let deletedTitles: [UUID:String]
    public let unreadableRevisions: Int
}
public struct RestorePreview: Equatable, Sendable {
    public enum Route: Equatable, Sendable { case new, independent, unlock(Box), merge(Box) }
    public let name: String
    public struct Change: Identifiable, Equatable, Sendable {
        public enum Kind: String, Sendable { case added, updated, deleted, conflict }
        public let id: UUID
        public let title: String
        public let kind: Kind
    }
    public let sourceID: UUID
    public let exportedAt: Date?
    public let changes: [Change]
    public let route: Route
    fileprivate let enrichedIDs: Set<UUID>
    public var enrichedRevisions: Int { enrichedIDs.count }
    public var hasChanges: Bool { addedRevisions != 0 || !enrichedIDs.isEmpty }
    public let addedRevisions: Int
    public let existingRevisions: Int
    public let incomingDeletions: Int
    public let conflicts: Int
    fileprivate let archive: UUID
    fileprivate let localRevisionIDs: Set<UUID>
    fileprivate let session: UUID?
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
private struct Archive: Codable {
    let exportedAt: Date?
    let version: Int
    let box: Box
    let vek: Data
    let revisions: [Revision]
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
    let localizePrompt: @Sendable (String) -> String
    let now: @Sendable () -> Date
    private var sessions: [UUID: (Session, SessionKey)] = [:]
    private var authentication: [UUID: LAContext] = [:]
    var cliGrants: [Session: [CLISessionGrant]] = [:]
    var mcpPairs: [UUID: MCPPairing] = [:]
    var pendingPairings: [UUID: String] = [:]
    var agentTransfers: [UUID: [UUID: AgentTransfer]] = [:]
    var pendingGrants: [Session: Set<UUID>] = [:]
    var removingCloudCopies = Set<UUID>()
    var agentsPaused = false
    var httpCalls: [UUID: [Date]] = [:]
    private var pending: (id: UUID, archive: Archive, history: History, asCopy: Bool)?
    private var restoreAuthorization: Session?
    public static let archiveLimit = 64 * 1024 * 1024

    public init(directory: URL, localizePrompt: @escaping @Sendable (String) -> String = { NSLocalizedString($0, comment: "") }) throws {
        let identifier = Bundle.main.bundleIdentifier ?? "ZeroVault"
        let key = try DirectoryKey.load(service: identifier + ".catalog.v1")
        try self.init(directory: directory, directoryKey: key, provider: ProviderStore.configured(), localizePrompt: localizePrompt)
    }
    init(directory: URL, directoryKey: SymmetricKey, provider: ProviderStore? = nil,
         deviceUnlock: DeviceUnlockOperations = .init(), sharedIdentityStore: SharedIdentityStore = .keychain, now: @escaping @Sendable () -> Date = { Date() },
         localizePrompt: @escaping @Sendable (String) -> String = { $0 }) throws {
        self.sharedIdentityStore = sharedIdentityStore
        self.deviceUnlock = deviceUnlock
        self.localizePrompt = localizePrompt
        self.now = now
        self.provider = provider
        self.directory = directory
        self.directoryKey = directoryKey
        signingDeviceName = SigningDeviceStatus.localName(catalogKey: provider?.catalogKey ?? directoryKey)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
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
        var boxes: [Box] = [], unreadable: [String] = []
        for file in files where file.pathExtension == "sqlite" {
            do {
                let db = try Database(file)
                let clear = try Cipher.open(db.read("name"), key: directoryKey, domain: "catalog/1/" + file.lastPathComponent)
                let box = try JSONDecoder().decode(Box.self, from: clear)
                guard url(box.name).lastPathComponent == file.lastPathComponent else { throw VaultError.invalid }
                boxes.append(box)
            } catch {
                if strict { throw error }
                unreadable.append(file.lastPathComponent)
            }
        }
        return (boxes.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }, unreadable.sorted())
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

    private func revisionDomain(_ id: String, box: Box) -> String {
        "revision/1/" + box.id.uuidString + "/" + id
    }
    private func sealRevision(_ revision: Revision, box: Box, key: SymmetricKey) throws -> Data {
        try Cipher.seal(JSONEncoder().encode(revision), key: key, domain: revisionDomain(revision.id.uuidString, box: box))
    }
    func encodeRevision(_ r: Revision, in db: Database, box: Box, key: SymmetricKey) throws {
        try db.put(r.id.uuidString, sealRevision(r, box: box, key: key))
    }
    func history(_ db: Database, _ box: Box, _ key: SymmetricKey) throws -> History {
        var history = History()
        try db.revisions { id, data in
            try history.insert(decodeRevision(id, data, box: box, key: key))
        }
        try history.validate()
        return history
    }
    private func decodeRevision(_ id: String, clear: Data) throws -> Revision {
        let revision = try JSONDecoder().decode(Revision.self, from: clear)
        guard revision.id.uuidString == id else { throw VaultError.invalid }
        return revision
    }
    func decodeRevision(_ id: String, _ data: Data, box: Box, key: SymmetricKey) throws -> Revision {
        try decodeRevision(id, clear: Cipher.open(data, key: key, domain: revisionDomain(id, box: box)))
    }
    func cloudCompatibleRevision(_ id: String, _ data: Data, box: Box, key: SymmetricKey) throws -> Data {
        struct WireRevision: Decodable {
            struct Value: Decodable { let kind: Entry.Kind }
            let value: Value?
        }
        let clear = try Cipher.open(data, key: key, domain: revisionDomain(id, box: box))
        let revision = try decodeRevision(id, clear: clear)
        guard revision.value?.isDeviceBound == true,
              try JSONDecoder().decode(WireRevision.self, from: clear).value?.kind != .hardware else { return data }
        return try sealRevision(revision, box: box, key: key)
    }
    func publish(_ box: Box, password: String, key: SymmetricKey, revisions: [Revision], importedMaster: Envelope? = nil,
                 sync: SyncState? = nil, validateAccount: SyncAccountValidation = .unrestricted) throws {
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
            for r in revisions { try encodeRevision(r, in: db, box: box, key: key) }
            if let sync {
                _ = try db.cloudState()
                try db.setCloudState(JSONEncoder().encode(sync))
            }
        }
        // Link publishes only the committed file and fails atomically if the name was taken.
        try Task.checkCancellation()
        try validateAccount {
            do { try FileManager.default.linkItem(at: temp, to: final) }
            catch {
                if FileManager.default.fileExists(atPath: final.path) { throw VaultError.duplicate }
                throw error
            }
        }
    }
    public func create(name: String, password: String) throws -> Box {
        let box = try Box(id: UUID(), name: VaultName.display(name))
        try publish(box, password: password, key: SymmetricKey(size: .bits256), revisions: [])
        return box
    }
    public func createAndUnlock(name: String, password: String) throws -> Session {
        let box = try Box(id: UUID(), name: VaultName.display(name))
        let vek = SymmetricKey(size: .bits256)
        let protectedKey = try SessionKey(vek)
        try publish(box, password: password, key: vek, revisions: [])
        lockAll()
        let session = Session(token: UUID(), box: box)
        sessions[box.id] = (session, protectedKey)
        return session
    }
    public func unlock(_ box: Box, password: String) throws -> Session {
        let db = try Database(url(box.name))
        let header = try readHeader(db, box: box)
        let vek = try masterKey(header.master, for: box, password: password)
        #if os(macOS)
        // Local shortcut metadata must never prevent recovery with the verified master password.
        try? recordMasterConfirmation(box, master: header.master, in: db)
        #endif
        return try startSession(box, key: vek)
    }
    private func startSession(_ box: Box, key: SymmetricKey) throws -> Session {
        let protectedKey = try SessionKey(key)
        invalidateAuthorization(for: box)
        sharedSessionGates.removeValue(forKey: box.id)?.invalidate()
        let session = Session(token: UUID(), box: box)
        sessions[box.id] = (session, protectedKey)
        return session
    }
    public func endSession(_ session: Session) {
        guard sessions[session.box.id]?.0 == session else { return }
        lock(session.box)
    }

    func key(_ s: Session) throws -> SymmetricKey {
        guard let (current, key) = sessions[s.box.id], current == s else { throw VaultError.locked }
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
    public func hasDeviceEnvelope(_ box: Box) -> Bool { (try? readDeviceEnvelope(box)) != nil }
    public func biometricEnrollment(_ box: Box) throws -> BiometricEnrollment? {
        try readDeviceEnvelope(box).map { device in
            BiometricEnrollment(algorithmIdentifier: device.algorithmIdentifier,
                                isAvailableOnThisDevice: deviceUnlock.supportsEnvelope(device, .biometricUnlock))
        }
    }

    func approveSensitiveUse(_ session: Session, reason: String, promptForBiometrics: Bool = false) async throws {
        let vek = try key(session)
        guard let device = try readDeviceEnvelope(session.box) else { throw VaultError.deviceRequired }
        try await authorize(device, expected: vek, session: session, purpose: .biometricUnlock, reason: reason,
                            policy: promptForBiometrics ? .deviceOwnerAuthenticationWithBiometrics : nil)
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

    private func authorize(_ device: DeviceEnvelope, expected: SymmetricKey, session: Session,
                           purpose: DeviceEnvelopePurpose, reason: String, policy: LAPolicy?) async throws {
        try await withSensitiveContext(session, reason: reason) { [deviceUnlock] context in
            if let policy { try await deviceUnlock.authenticate(context, policy: policy, reason: reason) }
            guard try await deviceUnlock.unwrap(device, session.box, context, purpose) == expected else { throw VaultError.authentication }
        }
    }

    func withSensitiveContext<T: Sendable>(_ session: Session, reason: String,
                                           operation: @escaping @Sendable (LAContext) async throws -> T) async throws -> T {
        _ = try key(session)
        let context = context(for: session.box, reason: reason)
        defer { finishContext(context, for: session.box) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(45))
        let timeout = DispatchSource.makeTimerSource()
        timeout.schedule(deadline: .now() + .seconds(45))
        timeout.setEventHandler { context.invalidate() }
        timeout.resume()
        defer { timeout.cancel() }
        let value = try await withTaskCancellationHandler {
            try await Task.detached { try await operation(context) }.value
        } onCancel: { context.invalidate() }
        try Task.checkCancellation()
        guard ContinuousClock.now < deadline, isCurrentContext(context, for: session.box) else { throw VaultError.locked }
        _ = try key(session)
        return value
    }
    public func disableBiometrics(_ s: Session) throws {
        _ = try key(s)
        invalidateAuthorization(for: s.box)
        try saveDeviceEnvelope(nil, for: s.box)
        DeviceEnvelope.removeLegacy(s.box)
    }
    func finishContext(_ context: LAContext, for box: Box) {
        context.invalidate()
        if isCurrentContext(context, for: box) { authentication[box.id] = nil }
    }
    public func biometricUnlock(_ box: Box) async throws -> Session {
        try await unlockDevice(box, allowMacPassword: false)
    }

    public func unlockDevice(_ box: Box, allowMacPassword: Bool) async throws -> Session {
        let policy: LAPolicy
        #if os(macOS)
        policy = allowMacPassword ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
        #else
        policy = .deviceOwnerAuthenticationWithBiometrics
        #endif
        guard let device = try currentUnlockEnvelope(box, allowMacPassword: allowMacPassword) else { throw VaultError.deviceRequired }
        let reason = promptText("验证身份以解锁「%@」", box.name)
        let context = context(for: box, reason: reason)
        defer { finishContext(context, for: box) }
        let vek = try await withTaskCancellationHandler {
            try await deviceUnlock.authenticate(context, policy: policy, reason: reason)
            guard isCurrentContext(context, for: box) else { throw VaultError.locked }
            return try await deviceUnlock.unwrap(device, box, context, policy == .deviceOwnerAuthentication ? .macUnlock : .biometricUnlock)
        } onCancel: { context.invalidate() }
        try Task.checkCancellation()
        guard isCurrentContext(context, for: box) else { throw VaultError.locked }
        guard try currentUnlockEnvelope(box, allowMacPassword: allowMacPassword) == device else { throw VaultError.changed }
        return try startSession(box, key: vek)
    }
    public func lock(_ box: Box) {
        invalidateAuthorization(for: box)
        sharedSessionGates.removeValue(forKey: box.id)?.invalidate()
        sessions[box.id] = nil
        cliGrants = cliGrants.filter { $0.key.box != box }
        endAgentSessions(for: box)
        cancelRestore()
    }
    public func lockAll() {
        for context in authentication.values { context.invalidate() }
        authentication.removeAll()
        for gate in sharedSessionGates.values { gate.invalidate() }
        sharedSessionGates.removeAll()
        sessions.removeAll()
        cliGrants.removeAll()
        endAgentSessions()
        cancelRestore()
    }
    public func heads(_ s: Session) throws -> [Revision] {
        let vek = try key(s)
        return try history(Database(url(s.box.name)), s.box, vek).visibleHeads()
    }
    @discardableResult
    private func readAuthenticatedRevisions(_ db: Database, box: Box, key: SymmetricKey,
                                            visit: (Revision) throws -> Void) throws -> Int {
        var unreadable = 0
        try db.revisions { id, data in
            let revision: Revision
            do { revision = try decodeRevision(id, data, box: box, key: key) }
            catch { unreadable += 1; return }
            try visit(revision)
        }
        return unreadable
    }
    public func contents(_ s: Session) throws -> VaultContents {
        let vek = try key(s)
        var refreshFailed = false
        do { try refreshPublishedCredentials(s) } catch { refreshFailed = true }
        let db = try Database(url(s.box.name))
        var items: [UUID: History] = [:]
        var damaged = try readAuthenticatedRevisions(db, box: s.box, key: vek) { revision in
            try items[revision.item, default: History()].insert(revision)
        }
        var heads: [Revision] = []
        var deletedTitles: [UUID:String] = [:]
        for history in items.values {
            do {
                try history.validate()
                guard history.sharedAdministrationItems.isEmpty else { continue }
                let tips = history.heads()
                heads += tips
                if tips.count == 1, let tip = tips.first, tip.value == nil {
                    deletedTitles[tip.item] = history.deletedTitles()[tip.id]
                }
            }
            catch { damaged += history.byID.count }
        }
        return VaultContents(heads: heads, credentialRefreshFailed: refreshFailed, deletedTitles: deletedTitles, unreadableRevisions: damaged)
    }
    public func versions(of item: UUID, session: Session) throws -> [RevisionSummary] {
        let vek = try key(session)
        var graph = History()
        try readAuthenticatedRevisions(Database(url(session.box.name)), box: session.box, key: vek) { revision in
            if revision.item == item { try graph.insert(revision) }
        }
        try graph.validate()
        guard graph.sharedAdministrationItems.isEmpty else { throw VaultError.invalid }
        let deletedTitles = graph.deletedTitles()
        let tips = Set(graph.heads().map(\.id))
        // Walk from tips toward roots. A shared parent appears only after all its children.
        var childCount: [UUID:Int] = [:]
        for revision in graph.byID.values {
            for parent in revision.parents { childCount[parent, default: 0] += 1 }
        }
        var layer = Array(tips)
        var summaries: [RevisionSummary] = []
        while !layer.isEmpty {
            var next: [UUID] = []
            for id in layer.sorted(by: { $0.uuidString < $1.uuidString }) {
                guard let revision = graph.byID[id] else { throw VaultError.invalid }
                summaries.append(RevisionSummary(id: id, title: revision.value?.title ?? deletedTitles[id] ?? "已删除条目",
                                                 createdAt: revision.createdAt, parents: revision.parents,
                                                 isDeleted: revision.value == nil, isHead: tips.contains(id)))
                for parent in revision.parents {
                    childCount[parent, default: 0] -= 1
                    if childCount[parent] == 0 { next.append(parent) }
                }
            }
            layer = next
        }
        return summaries
    }

    public func restoreVersion(_ version: UUID, of item: UUID, currentHeads: Set<UUID>, session: Session) throws {
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        let revision = try decodeRevision(version.uuidString, db.read(version.uuidString), box: session.box, key: vek)
        guard revision.item == item, let entry = revision.value, !currentHeads.isEmpty else { throw VaultError.invalid }
        try save(entry, item: item, parents: currentHeads, session: session)
    }

    public func save(_ value: Entry?, item: UUID, parents: Set<UUID>, session s: Session) throws {
        let vek = try key(s)
        let db = try Database(url(s.box.name))
        try db.transaction {
            var graph = try history(db, s.box, vek)
            guard !SharedAdminKey.isReserved(value), !graph.sharedAdministrationItems.contains(item) else { throw VaultError.invalid }
            let heads = graph.heads().filter { $0.item == item }
            guard Set(heads.map(\.id)) == parents else { throw VaultError.changed }
            guard value != nil || !parents.isEmpty else { throw VaultError.invalid }
            let r = Revision(id: UUID(), item: item, parents: parents, value: value, createdAt: Date())
            try graph.validatePrivateKeyEdits([r])
            try provider?.invalidate(s.box, items: [item], committed: Set(graph.byID.keys))
            try encodeRevision(r, in: db, box: s.box, key: vek)
            _ = try graph.insert(r)
            try updateSyncSummary(graph, in: db)
        }
    }
    public func changePassword(_ s: Session, current: String, new: String) throws {
        let vek = try key(s)
        try VaultPasswordPolicy.validate(new)
        let db = try Database(url(s.box.name))
        try db.transaction {
            var h = try readHeader(db, box: s.box)
            let domain = masterDomain(s.box)
            guard try masterKey(h.master, for: s.box, password: current) == vek else { throw VaultError.authentication }
            h.master = try Envelope(vek.withUnsafeBytes { Data($0) }, password: new, domain: domain)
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
            try graph.validatePrivateKeyEdits(pending)
            for revision in pending { try graph.insert(revision) }
            return graph
        }
        let exportedAt = now()
        let archive = Archive(exportedAt: exportedAt, version: 1, box: s.box, vek: vek.withUnsafeBytes { Data($0) }, revisions: Array(revisions.byID.values))
        let envelope = try Envelope(JSONEncoder().encode(archive), password: password, domain: "zvbackup/1")
        let data = try JSONEncoder().encode(envelope)
        guard data.count <= Self.archiveLimit else { throw VaultError.backupSizeLimit }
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
        cancelRestore()
        guard data.count <= Self.archiveLimit else { throw VaultError.backupSizeLimit }
        let envelope = try JSONDecoder().decode(Envelope.self, from: data)
        let clear = try envelope.open(password: password, domain: "zvbackup/1")
        let archive = try JSONDecoder().decode(Archive.self, from: clear)
        guard archive.version == 1 else { throw VaultError.version }
        guard archive.vek.count == 32, try VaultName.display(archive.box.name) == archive.box.name else { throw VaultError.invalid }
        var history = History()
        for r in archive.revisions { try history.insert(r) }
        try history.validate()
        pending = (UUID(), archive, history, asCopy)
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
            sharedSessionGates.removeValue(forKey: token.box.id)?.invalidate()
            sessions[token.box.id] = nil
        }
        restoreAuthorization = nil
    }
    public func cancelRestore() {
        releaseRestoreSession()
        pending = nil
    }
    public func previewIndependentCopy(insteadOf approved: RestorePreview) throws -> RestorePreview {
        guard let current = pending, current.id == approved.archive else { throw VaultError.changed }
        releaseRestoreSession()
        pending = (UUID(), current.archive, current.history, true)
        return try preview()
    }
    public func preview() throws -> RestorePreview {
        guard let pending else { throw VaultError.changed }
        if pending.asCopy { return try plan(.independent) }
        let archive = pending.archive
        let boxes = try list()
        guard let target = boxes.first(where: { VaultName.key($0.name) == VaultName.key(archive.box.name) })
        else { return try plan(boxes.contains(where: { $0.id == archive.box.id }) ? .independent : .new) }
        guard target.id == archive.box.id else { return try plan(.independent) }
        guard let (session, protectedKey) = sessions[target.id] else { return try plan(.unlock(target)) }
        let vek = protectedKey.temporaryKey()
        guard vek == SymmetricKey(data: archive.vek) else { return try plan(.independent) }
        return try plan(.merge(target), local: history(Database(url(target.name)), target, vek), session: session)
    }
    private func plan(_ route: RestorePreview.Route, local: History = History(), session: Session? = nil) throws -> RestorePreview {
        guard let (id, archive, incoming, _) = pending else { throw VaultError.changed }
        var merged = local
        var enrichedIDs = Set<UUID>()
        for r in incoming.byID.values {
            if try merged.insert(r), local.byID[r.id] != nil { enrichedIDs.insert(r.id) }
        }
        let heads = Dictionary(grouping: merged.heads(), by: \.item)
        let imported = incoming.byID.values.filter { local.byID[$0.id] == nil }
        try local.validatePrivateKeyEdits(imported)
        let changes: [RestorePreview.Change]
        if case .unlock = route {
            changes = []
        } else {
            let localItems = Set(local.byID.values.map(\.item))
            let deletedTitles = merged.deletedTitles()
            let changedItems = Set(imported.map(\.item)).union(enrichedIDs.compactMap { merged.byID[$0]?.item })
            changes = changedItems.compactMap { item in
                guard let tips = heads[item], let tip = tips.first else { return nil }
                let kind: RestorePreview.Change.Kind
                if tips.count > 1 { kind = .conflict }
                else if tip.value == nil { kind = .deleted }
                else { kind = localItems.contains(item) ? .updated : .added }
                let title = tips.lazy.compactMap { $0.value?.title }.first
                    ?? tips.lazy.compactMap { deletedTitles[$0.id] }.first ?? "已删除条目"
                return RestorePreview.Change(id: item, title: title, kind: kind)
            }.sorted { ($0.title, $0.id.uuidString) < ($1.title, $1.id.uuidString) }
        }
        return RestorePreview(name: archive.box.name, sourceID: archive.box.id, exportedAt: archive.exportedAt, changes: changes, route: route, enrichedIDs: enrichedIDs, addedRevisions: imported.count,
                              existingRevisions: incoming.byID.count - imported.count,
                              incomingDeletions: imported.filter { $0.value == nil }.count,
                              conflicts: heads.values.filter { $0.count > 1 }.count,
                              archive: id, localRevisionIDs: Set(local.byID.keys), session: session?.token)
    }
    public func restore(_ approved: RestorePreview, alias: String = "", newPassword: String = "") throws -> Box {
        guard let (_, archive, incoming, asCopy) = pending, try preview() == approved else { throw VaultError.changed }
        let box: Box
        switch approved.route {
        case .unlock: throw VaultError.locked
        case .new, .independent:
            let independent = approved.route == .independent
            if asCopy && VaultName.key(alias) == VaultName.key(archive.box.name) { throw VaultError.copyName }
            box = independent ? try Box(id: UUID(), name: VaultName.display(alias)) : archive.box
            let vek = independent ? SymmetricKey(size: .bits256) : SymmetricKey(data: archive.vek)
            try publish(box, password: newPassword, key: vek, revisions: Array(incoming.byID.values))
        case let .merge(target):
            guard let (session, protectedKey) = sessions[target.id] else { throw VaultError.locked }
            let vek = protectedKey.temporaryKey()
            let db = try Database(url(target.name))
            try db.transaction {
                let local = try history(db, target, vek)
                guard try plan(.merge(target), local: local, session: session) == approved else { throw VaultError.changed }
                try provider?.invalidate(target, items: Set(incoming.byID.values.filter { local.byID[$0.id] == nil }.map(\.item)), committed: Set(local.byID.keys))
                for r in incoming.byID.values where local.byID[r.id] == nil || approved.enrichedIDs.contains(r.id) {
                    try encodeRevision(r, in: db, box: target, key: vek)
                }
                if try db.cloudState() != nil { try updateSyncSummary(history(db, target, vek), in: db) }
            }
            box = target
        }
        cancelRestore()
        return box
    }
}
