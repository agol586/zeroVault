import Foundation
import CryptoKit

public enum SyncFormatIssue: LocalizedError, Equatable, Sendable {
    case localVault, remoteManifest, remoteRevision

    public var errorDescription: String? {
        switch self {
        case .localVault: "当前版本无法读取本机保险箱的部分数据。"
        case .remoteManifest: "当前版本无法读取云端保险箱的同步清单。"
        case .remoteRevision: "当前版本无法读取云端的部分条目历史。"
        }
    }
}

public enum VaultSyncError: LocalizedError, Equatable {
    case scopeRequired, configuration, account, signedOut, restricted, accountUnavailable, disabled, missing, remoteDataLost, interrupted, record, sizeLimit, unsupported, authRequired, storageFull, migration
    case passwords(SyncPasswordConflict)
    case retryAfter(TimeInterval)
    case migrationStopped, migrationRollbackUnsafe
    public var kind: SyncErrorKind {
        switch self {
        case .account, .signedOut, .restricted, .authRequired, .scopeRequired: .auth
        case .accountUnavailable, .interrupted, .retryAfter: .retryable
        case .passwords: .conflict
        case .sizeLimit, .storageFull: .quota
        case .configuration, .disabled, .missing, .remoteDataLost, .record, .unsupported, .migration,
             .migrationStopped, .migrationRollbackUnsafe: .permanent
        }
    }
    public var errorDescription: String? {
        switch self {
        case .configuration: "同步服务尚未正确配置。"
        case .account: "同步账号与本箱绑定的账号不一致。请切回原账号。"
        case .signedOut: "请在系统设置中登录 iCloud，再重试同步。"
        case .restricted: "此设备的 iCloud 访问受到限制，请检查系统设置。"
        case .accountUnavailable: "暂时无法确认 iCloud 账号状态，请稍后重试。"
        case .disabled: "此保险箱已暂停同步。"
        case .missing: "未找到匹配的云端保险箱，请核对箱名和主密码。"
        case .remoteDataLost: "云端副本缺少已同步的记录。同步已暂停，本机数据已保留。请从加密备份恢复为独立副本，再为新箱启用同步。"
        case .passwords(let conflict) where !conflict.canUseCloud:
            "云端有多个主密码版本。可保留本机主密码，或在使用目标主密码的设备上解决冲突。"
        case .passwords: "两端的主密码信封不同。请选择保留本机或云端主密码，再次同步。"
        case .interrupted, .retryAfter: "同步中断，已保留本机记录。可重新同步。"
        case .record: "云端记录无效或已被外部删除。已保留本机数据。"
        case .sizeLimit: "云端记录或本轮同步的数据超出大小上限。已保留本机数据和同步进度。"
        case .unsupported: "当前同步后端暂不支持此操作。"
        case .scopeRequired: "共享保险箱需要额外的 Google Drive 授权。请在创建或加入共享箱时授权。"
        case .authRequired: "Google 账号授权已失效，请重新登录后再同步。"
        case .storageFull: "云端存储空间不足。已保留本机数据和同步进度。"
        case .migration: "此保险箱无法迁移同步后端。请先解决冲突并保持解锁。"
        case .migrationStopped: "原云端已停写。本机改动已保留，请在同步设置中继续。"
        case .migrationRollbackUnsafe: "目标云可能已接收新改动，不能安全撤销。请继续迁移。"
        }
    }
}

/// A choice only applies to the password changes reviewed in this unlock and binding.
public struct SyncPasswordConflict: Equatable, Sendable {
    let session: Session
    let generation: UUID
    let local: Data
    let alternatives: Set<Data>
    fileprivate var cloudDigest: Data? { alternatives.count == 1 ? alternatives.first : nil }
    public var canUseCloud: Bool { cloudDigest != nil }
}

public enum PasswordChoice: Sendable {
    case automatic, local(SyncPasswordConflict), cloud(SyncPasswordConflict)
}

public struct VaultSyncSummary: Equatable, Sendable {
    let generation: UUID
    let bindingEpoch: UUID
    public var canRemoveCloudCopy: Bool { !remoteMissing && migration == nil }
    public let backend: SyncBackendKind
    public let enabled: Bool
    public let itemCount: Int?
    public let lastModifiedAt: Date?
    public let lastSyncedAt: Date?
    public let hasPendingChanges: Bool
    public let remoteMissing: Bool
    public let removalPending: Bool
    public let hasDeferredRevisions: Bool
    public let migration: VaultMigrationSummary?
    public let accountLabel: String

    public func bindingMatches(_ other: Self?) -> Bool {
        guard let other else { return false }
        return bindingEpoch == other.bindingEpoch && backend == other.backend && enabled == other.enabled &&
            remoteMissing == other.remoteMissing && removalPending == other.removalPending &&
            migration == other.migration
    }
}

public struct CloudCopyInventory: Equatable, Sendable {
    let objects: [String: String]
    let hasControlObjects: Bool
    public var count: Int { objects.count }
    public var canDelete: Bool { !hasControlObjects }

    func changed(since snapshot: [String: String]) -> Bool {
        hasControlObjects || objects.contains { snapshot[$0.key] != $0.value }
    }
}

public enum CloudCopyRecovery: Equatable, Sendable {
    case removed, remaining, changed
}

public struct LocalRemovalPreview: Equatable, Sendable {
    public enum Risk: Sendable { case noConfirmedCopy, missing, deleting, migrating, unconfirmedChanges, synced }
    public var canRemove: Bool { risk != .deleting && risk != .migrating }
    public let risk: Risk
    public let unconfirmed: Int
    public let syncEnabled: Bool
    public let hasUnconfirmedChanges: Bool
    let session: Session
    fileprivate let state: SyncState?
    fileprivate let revisions: Set<UUID>
    fileprivate let manifestVersion: Data
}

struct SyncState: Codable, Equatable {
    let account: String
    var backend: SyncBackendKind = .cloudKit
    var migration: MigrationProgress?
    var acceptedMigration: MigrationRecord?
    // The local filename can differ from the authenticated name used in cloud manifests.
    var sealedRemoteName: Data?
    var enabled = true
    var checkpoint: Data?
    var confirmed = Set<UUID>()
    // Immutable Drive manifests must survive even if the incremental cursor expires.
    var confirmedManifests = Set<Data>()
    var pendingName: Data?
    var masterDigest: Data?
    // Source baseline for the first destination round, without claiming a confirmed destination manifest.
    var migrationMasterBaseline: Data?
    var confirmedMetadata: Data?
    var generation = UUID()
    var bindingEpoch = UUID()
    var itemCount: Int?
    var lastModifiedAt: Date?
    var lastSyncedAt: Date?
    var hasPendingChanges = true
    var remoteMissing = false
    var enabledBeforeRemoval: Bool?
    var removalPending = false
    var removalSnapshot: [String: String]?
    var hasDeferredRevisions = false
    var removalInProgress: Bool { removalPending || removalSnapshot != nil }

    var binding: MigrationBinding { MigrationBinding(backend: backend, account: account) }
    var acceptsCloudPush: Bool { enabled && migration == nil && !remoteMissing && backend == .cloudKit }

    func matchesProgress(_ expected: Self) -> Bool {
        var state = self
        state.itemCount = expected.itemCount
        state.lastModifiedAt = expected.lastModifiedAt
        state.lastSyncedAt = expected.lastSyncedAt
        state.hasPendingChanges = expected.hasPendingChanges
        return state == expected
    }

    mutating func updateSummary(_ history: History) {
        let hidden = history.sharedAdministrationItems.union(history.unavailableItems)
        itemCount = Set(history.heads().filter { $0.value != nil && !hidden.contains($0.item) }.map(\.item)).count
        lastModifiedAt = history.byID.values.lazy.filter { !hidden.contains($0.item) }.compactMap(\.createdAt).max()
        hasPendingChanges = history.byID.keys.contains { !confirmed.contains($0) }
    }
}

/// Version 1 is the single mutable record. Version 2 adds authenticated parent hashes so manifests can be immutable objects.
struct CloudManifest: Codable {
    struct Identity: Codable {
        let box: Box
        let digest: Data
    }
    static let maxBytes = 16 * 1024
    static let maxParents = 16
    let version: Int
    let master: Envelope
    let identity: Data
    let parents: [Data]?

    static func digest(_ master: Envelope) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try Data(SHA256.hash(data: encoder.encode(master)))
    }

    static func metadataVersion(_ box: Box, master: Envelope) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try Data(SHA256.hash(data: encoder.encode(Identity(box: box, digest: digest(master)))))
    }
    private static func domain(version: Int, id: UUID, parents: [Data]?) -> String {
        guard version == 2 else { return "cloud-manifest/1/" + id.uuidString }
        return "cloud-manifest/2/" + id.uuidString + "/" + (parents ?? []).map(\.hexString).joined(separator: ",")
    }
    /// Pass `parents` (possibly empty) to create an immutable version 2 manifest; omit it for the version 1 record.
    init(box: Box, master: Envelope, key: SymmetricKey, parents: [Data]? = nil) throws {
        let parents = parents.map { Array(Set($0)).sorted { $0.lexicographicallyPrecedes($1) } }
        guard parents.map({ $0.count <= Self.maxParents && $0.allSatisfy { $0.count == 32 } }) ?? true else { throw VaultError.invalid }
        version = parents == nil ? 1 : 2
        self.master = master
        self.parents = parents
        let metadata = try Identity(box: box, digest: Self.digest(master))
        identity = try Cipher.seal(JSONEncoder().encode(metadata), key: key, domain: Self.domain(version: version, id: box.id, parents: parents))
    }
    private static let supportedVersions = 1...2

    // Authenticated metadata alone cannot guarantee that this client can open the new master.
    func validateFormat() throws {
        guard Self.supportedVersions.contains(version) else { throw VaultError.version }
        try master.validateFormat()
        guard let wrapped = try? AES.GCM.SealedBox(combined: master.sealed),
              wrapped.ciphertext.count == 32 else { throw VaultError.invalid }
        guard version == 2 || parents == nil else { throw VaultError.invalid }
        if version == 2 {
            guard let parents, parents.count <= Self.maxParents, parents.allSatisfy({ $0.count == 32 }),
                  parents == Array(Set(parents)).sorted(by: { $0.lexicographicallyPrecedes($1) }) else { throw VaultError.invalid }
        }
    }

    func verify(id: UUID, key: SymmetricKey) throws -> Box {
        try validateFormat()
        let data = try Cipher.open(identity, key: key, domain: Self.domain(version: version, id: id, parents: parents))
        let proof = try JSONDecoder().decode(Identity.self, from: data)
        guard proof.box.id == id, proof.digest == (try Self.digest(master)),
              try VaultName.display(proof.box.name) == proof.box.name else { throw VaultError.invalid }
        return proof.box
    }
    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(self)
    }
    /// Content address used as the `manifests/<hash>.json` object name.
    func hash() throws -> Data { try Data(SHA256.hash(data: encoded())) }
    static func decode(_ bytes: Data) throws -> CloudManifest {
        guard bytes.count <= maxBytes else { throw VaultSyncError.sizeLimit }
        struct Probe: Decodable { let version: Int }
        // Unknown (higher) versions are refused outright instead of being skipped or half-parsed.
        guard let probe = try? JSONDecoder().decode(Probe.self, from: bytes) else { throw VaultSyncError.record }
        guard supportedVersions.contains(probe.version) else { throw VaultError.version }
        let manifest = try JSONDecoder().decode(CloudManifest.self, from: bytes)
        try manifest.validateFormat()
        return manifest
    }

    static func decode(_ bytes: Data, hash expected: Data) throws -> CloudManifest {
        let manifest = try decode(bytes)
        guard try manifest.hash() == expected else { throw VaultSyncError.record }
        return manifest
    }
}

/// Directed graph of immutable manifests. A single head converges; several heads are concurrent master-password changes.
struct ManifestGraph {
    private(set) var nodes: [Data: CloudManifest] = [:]

    mutating func insert(_ manifest: CloudManifest) throws {
        try manifest.validateFormat()
        nodes[try manifest.hash()] = manifest
    }
    /// Heads ordered by hash. Every referenced parent must be present before the graph is usable.
    func heads() throws -> [CloudManifest] {
        var referenced = Set<Data>()
        for node in nodes.values {
            for parent in node.parents ?? [] {
                guard nodes[parent] != nil else { throw VaultSyncError.record }
                referenced.insert(parent)
            }
        }
        return nodes.filter { !referenced.contains($0.key) }.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map(\.value)
    }
}

struct ManifestResolution {
    let action: MasterAction
    /// The manifest whose master envelope the vault commits.
    let selected: CloudManifest
    /// New immutable manifest to publish (it merges every head); nil when nothing needs writing.
    let publish: CloudManifest?
}

struct SyncOffer {
    let box: Box
    let state: SyncState
    let manifest: CloudManifest
    let pending: [UUID: Data]
    /// `pending` keys with parents before children.
    let order: [UUID]
    let inbox: SyncDelta?
    var authorizeWrite: @Sendable () async throws -> Void = {}
}

struct SyncDelta: Codable {
    var records: [UUID: Data] = [:]
    var acknowledged = Set<UUID>()
    var manifestChanged: Bool?
    var checkpoint: Data?
}

enum MasterAction { case keep, upload, download }

extension VaultStore {
    private func inboxDomain(_ box: Box, _ state: SyncState) -> String {
        "cloud-inbox/1/" + box.id.uuidString + "/" + state.generation.uuidString + "/" + state.account
    }
    func pendingCloudUpdates(account: String) throws -> Set<UUID> {
        let catalog = try catalog()
        return Set(catalog.boxes.compactMap { box -> UUID? in
            do {
                let db = try Database(url(box.name))
                return try db.readSnapshot {
                    guard try db.hasCloudInbox(), let state = try syncBinding(box, in: db).state,
                          state.acceptsCloudPush, state.account == account else { return nil }
                    return box.id
                }
            } catch { return nil } // One unreadable vault must not hide other pending updates.
        })
    }

    func stageIncoming(_ delta: SyncDelta, box: Box, state: SyncState, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            guard try syncBinding(box, in: db).state?.matchesProgress(state) == true, state.acceptsCloudPush else { throw VaultSyncError.disabled }
            guard delta.acknowledged.isEmpty, delta.checkpoint != nil else { throw VaultSyncError.record }
            _ = try CloudRevisionBuffer(records: delta.records)
            let payload = try JSONEncoder().encode(delta)
            try db.put("cloud-inbox", Cipher.seal(payload, key: directoryKey, domain: inboxDomain(box, state)))
        }
    }

    // A name locates a file, but only its header identifies the vault for this request.
    func syncBinding(_ box: Box, in db: Database) throws -> (header: Header, state: SyncState?) {
        let header = try readHeader(db, box: box)
        let state = try db.cloudState().map { try JSONDecoder().decode(SyncState.self, from: $0) }
        return (header, state)
    }

    func syncState(_ box: Box) throws -> SyncState? {
        try syncBinding(box, in: Database(url(box.name))).state
    }
    public func syncEnabled(_ box: Box) throws -> Bool { try syncState(box)?.enabled == true }
    public func syncBackend(_ box: Box) throws -> SyncBackendKind? { try syncState(box)?.backend }
    public func syncSummary(_ box: Box) throws -> VaultSyncSummary? {
        try syncState(box).map { state in
            VaultSyncSummary(generation: state.generation, bindingEpoch: state.bindingEpoch,
                             backend: state.backend, enabled: state.enabled,
                             itemCount: state.itemCount, lastModifiedAt: state.lastModifiedAt,
                             lastSyncedAt: state.lastSyncedAt, hasPendingChanges: state.hasPendingChanges,
                             remoteMissing: state.remoteMissing,
                             removalPending: state.removalPending,
                             hasDeferredRevisions: state.hasDeferredRevisions,
                             migration: state.migration.map {
                                 VaultMigrationSummary(source: $0.move.source.backend, target: $0.move.target.backend,
                                                       isFollowing: $0.phase == .following,
                                                       canCancel: $0.phase != .following && $0.phase != .activating,
                                                       isCancelling: $0.phase == .cancelling)
                             },
                             accountLabel: String(state.account.prefix(8)))
        }
    }

    public typealias LocalRemovalPreview = VaultCore.LocalRemovalPreview

    public func localRemovalPreview(_ session: Session) throws -> LocalRemovalPreview {
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        return try db.readSnapshot {
            let (header, state) = try syncBinding(session.box, in: db)
            let revisions = Set(try history(db, session.box, vek).byID.keys)
            let confirmed = state?.confirmed ?? []
            let unconfirmed = revisions.count { !confirmed.contains($0) }
            let expectedBox = try state.map { try remoteBox(for: session.box, state: $0, key: vek) } ?? session.box
            let version = try CloudManifest.metadataVersion(expectedBox, master: header.master)
            let hasUnconfirmed = state.map {
                $0.confirmedMetadata != version || unconfirmed > 0
            } ?? true
            let risk: LocalRemovalPreview.Risk
            if state?.removalInProgress == true { risk = .deleting }
            else if state?.migration != nil { risk = .migrating }
            else if state?.remoteMissing == true { risk = .missing }
            else if state?.lastSyncedAt == nil { risk = .noConfirmedCopy }
            else if hasUnconfirmed { risk = .unconfirmedChanges }
            else { risk = .synced }
            return LocalRemovalPreview(risk: risk, unconfirmed: unconfirmed, syncEnabled: state?.enabled == true,
                                       hasUnconfirmedChanges: hasUnconfirmed, session: session,
                                       state: state, revisions: revisions, manifestVersion: version)
        }
    }

    public func detachMissingCloudCopy(_ session: Session) throws {
        let box = session.box
        guard !removingCloudCopies.contains(box.id) else { throw VaultError.changed }
        _ = try key(session)
        let db = try Database(url(box.name))
        try db.transaction {
            guard try syncBinding(box, in: db).state?.remoteMissing == true else { throw VaultError.changed }
            try db.clearCloudState()
        }
    }

    func cloudCopyAccount(_ session: Session, reviewed: VaultSyncSummary) throws -> String {
        _ = try key(session)
        guard reviewed.canRemoveCloudCopy, let state = try syncState(session.box), state.migration == nil,
              state.bindingEpoch == reviewed.bindingEpoch, state.enabled == reviewed.enabled, !state.remoteMissing,
              state.removalPending == reviewed.removalPending,
              state.backend == reviewed.backend else { throw VaultError.changed }
        return state.account
    }

    func deleteCloudCopy(_ session: Session, reviewed: VaultSyncSummary, password: String,
                         expected: CloudCopyInventory, account: String, validateAccount: SyncAccountValidation,
                         inspect: @Sendable () async throws -> CloudCopyInventory,
                         delete: @Sendable ([String: String]) async throws -> Void) async throws -> CloudCopyRecovery {
        let box = session.box
        let db = try Database(url(box.name))
        let (header, binding) = try syncBinding(box, in: db)
        guard try cloudCopyAccount(session, reviewed: reviewed) == account, var state = binding else {
            throw VaultSyncError.account
        }
        let vek = try key(session)
        guard try masterKey(header.master, for: box, password: password) == vek else { throw VaultError.authentication }
        _ = try history(db, box, vek)
        guard removingCloudCopies.insert(box.id).inserted else { throw VaultError.changed }
        defer { removingCloudCopies.remove(box.id) }
        let current = try await inspect()
        guard !current.hasControlObjects, current == expected,
              !state.removalPending || current.objects.allSatisfy({ state.removalSnapshot?[$0.key] == $0.value }) else {
            throw VaultError.changed
        }
        try db.transaction(account: cloudRemovalCommitGate(session, validateAccount)) {
            try Task.checkCancellation()
            _ = try key(session)
            let (latest, actual) = try syncBinding(box, in: db)
            guard actual?.matchesProgress(state) == true,
                  try CloudManifest.digest(latest.master) == CloudManifest.digest(header.master) else { throw VaultError.changed }
            _ = try history(db, box, vek)
            if !state.removalPending { state.enabledBeforeRemoval = state.enabled }
            state.enabled = false
            state.removalPending = true
            state.removalSnapshot = state.removalSnapshot ?? current.objects
            state.generation = UUID()
            state.bindingEpoch = UUID()
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(state))
        }
        try Task.checkCancellation()
        try validateAccount()
        if !current.objects.isEmpty { try await delete(current.objects) }
        return try await reconcileCloudCopy(session, state: state, validateAccount: validateAccount, inspect: inspect)
    }

    func recoverCloudCopy(_ session: Session, reviewed: VaultSyncSummary, account: String,
                          validateAccount: SyncAccountValidation,
                          inspect: @Sendable () async throws -> CloudCopyInventory) async throws -> CloudCopyRecovery {
        guard try cloudCopyAccount(session, reviewed: reviewed) == account else { throw VaultSyncError.account }
        guard let state = try syncState(session.box), state.removalPending,
              removingCloudCopies.insert(session.box.id).inserted else { throw VaultError.changed }
        defer { removingCloudCopies.remove(session.box.id) }
        return try await reconcileCloudCopy(session, state: state, validateAccount: validateAccount, inspect: inspect)
    }

    func cancelCloudCopyRemoval(_ session: Session, reviewed: VaultSyncSummary, account: String,
                                validateAccount: SyncAccountValidation, stopChangedRemoval: Bool = false,
                                inspect: @Sendable () async throws -> CloudCopyInventory) async throws {
        guard try cloudCopyAccount(session, reviewed: reviewed) == account else { throw VaultSyncError.account }
        guard let state = try syncState(session.box), state.removalPending,
              let enabled = state.enabledBeforeRemoval,
              let snapshot = state.removalSnapshot,
              removingCloudCopies.insert(session.box.id).inserted else { throw VaultError.changed }
        defer { removingCloudCopies.remove(session.box.id) }
        let current = try await inspect()
        try validateAccount()
        try Task.checkCancellation()
        let vek = try key(session)
        guard stopChangedRemoval ? current.changed(since: snapshot) :
                (!snapshot.isEmpty && !current.hasControlObjects && current.objects == snapshot) else { throw VaultError.changed }
        let db = try Database(url(session.box.name))
        try db.transaction(account: cloudRemovalCommitGate(session, validateAccount)) {
            guard var actual = try syncBinding(session.box, in: db).state,
                  actual.matchesProgress(state) else { throw VaultError.changed }
            _ = try history(db, session.box, vek)
            if stopChangedRemoval {
                // Keep confirmed IDs and master digests for loss detection on the next full pull.
                actual.checkpoint = nil
                actual.lastSyncedAt = nil
                actual.confirmedMetadata = nil
                actual.hasPendingChanges = true
            }
            actual.enabled = enabled
            actual.enabledBeforeRemoval = nil
            actual.removalPending = false
            actual.removalSnapshot = nil
            actual.generation = UUID()
            actual.bindingEpoch = UUID()
            try db.setCloudState(JSONEncoder().encode(actual))
        }
    }

    private func reconcileCloudCopy(_ session: Session, state: SyncState, validateAccount: SyncAccountValidation,
                                    inspect: @Sendable () async throws -> CloudCopyInventory) async throws -> CloudCopyRecovery {
        let current = try await inspect()
        try validateAccount()
        try Task.checkCancellation()
        _ = try key(session)
        guard let snapshot = state.removalSnapshot else { throw VaultError.changed }
        if current.changed(since: snapshot) { return .changed }
        if !current.objects.isEmpty { return .remaining }
        let db = try Database(url(session.box.name))
        try db.transaction(account: cloudRemovalCommitGate(session, validateAccount)) {
            guard try syncBinding(session.box, in: db).state?.matchesProgress(state) == true else { throw VaultError.changed }
            _ = try history(db, session.box, key(session))
            try db.clearCloudState()
        }
        return .removed
    }

    private func cloudRemovalCommitGate(_ session: Session, _ validateAccount: SyncAccountValidation) -> SyncAccountValidation {
        SyncAccountValidation { publish in
            try validateAccount {
                try Task.checkCancellation()
                guard !session.isExpired else { throw VaultError.locked }
                try publish()
            }
        }
    }

    func updateSyncSummary(_ graph: History, in db: Database) throws {
        guard let data = try db.cloudState() else { return }
        var state = try JSONDecoder().decode(SyncState.self, from: data)
        state.updateSummary(graph)
        try db.setCloudState(JSONEncoder().encode(state))
    }

    func recordRemoteLoss(_ box: Box, state: SyncState, validateAccount: SyncAccountValidation) throws {
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            try validateAccount()
            guard var current = try syncBinding(box, in: db).state else { throw VaultSyncError.disabled }
            guard current.matchesProgress(state), current.enabled, current.migration == nil else { throw VaultSyncError.disabled }
            current.enabled = false
            current.remoteMissing = true
            current.generation = UUID()
            current.bindingEpoch = UUID()
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(current))
        }
    }

    public func pauseSync(_ box: Box) throws {
        guard !removingCloudCopies.contains(box.id) else { throw VaultError.changed }
        let db = try Database(url(box.name))
        try db.transaction {
            guard var state = try syncBinding(box, in: db).state else { return }
            guard state.migration == nil else { throw VaultSyncError.migrationStopped }
            try db.remove("cloud-inbox")
            state.enabled = false
            state.generation = UUID()
            state.bindingEpoch = UUID()
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }
    func enableSync(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted) throws {
        guard !removingCloudCopies.contains(session.box.id) else { throw VaultError.changed }
        try validateAccount()
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validateAccount) {
            let old = try syncBinding(session.box, in: db).state
            guard old == nil || (old?.account == account && old?.backend == backend) else { throw VaultSyncError.account }
            var state = old ?? SyncState(account: account, backend: backend)
            guard !state.removalInProgress else { throw VaultSyncError.interrupted }
            guard !state.remoteMissing else { throw VaultSyncError.remoteDataLost }
            guard state.migration == nil else { throw VaultSyncError.migrationStopped }
            if !state.enabled {
                state.generation = UUID()
                state.bindingEpoch = UUID()
            }
            state.enabled = true
            if old?.enabled != true || state.itemCount == nil { state.updateSummary(try history(db, session.box, vek)) }
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    func changeMigration(_ session: Session, expected: SyncState, progress: MigrationProgress?,
                         binding: MigrationBinding, accepting record: MigrationRecord? = nil,
                         validate: SyncAccountValidation) throws {
        guard !removingCloudCopies.contains(session.box.id), !expected.removalInProgress,
              !expected.remoteMissing else { throw VaultSyncError.migration }
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validate) {
            guard var state = try syncBinding(session.box, in: db).state,
                  state.matchesProgress(expected), !session.isExpired else { throw VaultError.changed }
            if let record { try record.verify(vault: session.box.id, binding: binding, key: vek) }
            let sealedRemoteName = state.sealedRemoteName
            if state.binding != binding {
                let baseline = state.masterDigest ?? state.migrationMasterBaseline
                state = SyncState(account: binding.account, backend: binding.backend)
                state.migrationMasterBaseline = baseline
                state.sealedRemoteName = sealedRemoteName
            }
            state.migration = progress
            if let record { state.acceptedMigration = record }
            state.enabled = true
            state.generation = UUID()
            state.bindingEpoch = UUID()
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    private func cloudNameDomain(_ id: UUID) -> String { "cloud-name/1/" + id.uuidString }

    private func sealRemoteName(_ box: Box) throws -> Data {
        try Cipher.seal(JSONEncoder().encode(box), key: directoryKey, domain: cloudNameDomain(box.id))
    }

    private func remoteBox(for local: Box, state: SyncState, key: SymmetricKey) throws -> Box {
        if state.migration != nil, let pending = state.pendingName {
            return try CloudManifest.decode(pending).verify(id: local.id, key: key)
        }
        guard let sealed = state.sealedRemoteName else { return local }
        let bytes = try Cipher.open(sealed, key: directoryKey, domain: cloudNameDomain(local.id))
        let remote = try JSONDecoder().decode(Box.self, from: bytes)
        guard remote.id == local.id, try VaultName.display(remote.name) == remote.name else { throw VaultError.invalid }
        return remote
    }
    func offer(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit) throws -> SyncOffer {
        let vek = try key(session)
        let box = session.box
        let db = try Database(url(box.name))
        let (header, binding) = try syncBinding(box, in: db)
        guard let state = binding else { throw VaultSyncError.disabled }
        guard state.account == account, state.backend == backend else { throw VaultSyncError.account }
        guard !state.remoteMissing else { throw VaultSyncError.remoteDataLost }
        guard state.enabled else { throw VaultSyncError.disabled }
        var pending: [UUID: Data] = [:]
        let order = try validatedHistory(db, box, vek) { id, data in
            try Task.checkCancellation()
            if !state.confirmed.contains(id) { pending[id] = data }
        }.order.filter { pending[$0] != nil }
        var inbox: SyncDelta?
        if let data = try db.optional("cloud-inbox") {
            inbox = try? JSONDecoder().decode(SyncDelta.self, from: Cipher.open(data, key: directoryKey, domain: inboxDomain(box, state)))
        }
        let manifest = try CloudManifest(box: remoteBox(for: box, state: state, key: vek), master: header.master, key: vek)
        return SyncOffer(box: box, state: state, manifest: manifest, pending: pending, order: order, inbox: inbox)
    }
    func decide(_ remote: CloudManifest?, offer: SyncOffer, session: Session, choice: PasswordChoice) throws -> MasterAction {
        try resolve(remote.map { [$0] } ?? [], offer: offer, session: session, choice: choice, immutable: false).action
    }
    func resolve(_ heads: [CloudManifest], offer: SyncOffer, session: Session, choice: PasswordChoice, immutable: Bool) throws -> ManifestResolution {
        let vek = try key(session)
        guard offer.box == session.box else { throw VaultError.changed }
        let remoteBox = try remoteBox(for: session.box, state: offer.state, key: vek)
        guard !heads.isEmpty else {
            guard offer.state.masterDigest == nil else { throw VaultSyncError.remoteDataLost }
            guard case .automatic = choice else { throw VaultError.changed }
            return ManifestResolution(action: .upload, selected: offer.manifest,
                                      publish: immutable ? try CloudManifest(box: remoteBox, master: offer.manifest.master, key: vek, parents: []) : nil)
        }
        var digests: [(digest: Data, manifest: CloudManifest)] = []
        let names = try heads.map { try $0.verify(id: remoteBox.id, key: vek) }
        let winner = try resolvedName([remoteBox] + names)
        for head in heads {
            digests.append((try CloudManifest.digest(head.master), head))
        }
        let parents = try heads.map { try $0.hash() }
        // Resolve the password separately so a concurrent password rotation survives a rename.
        func select(_ manifest: CloudManifest, action: MasterAction) throws -> ManifestResolution {
            let write = action == .upload || names.contains(where: { $0 != winner }) || (immutable && heads.count > 1)
            guard write else { return ManifestResolution(action: action, selected: manifest, publish: nil) }
            let next = try CloudManifest(box: winner, master: manifest.master, key: vek, parents: immutable ? parents : nil)
            return ManifestResolution(action: immutable ? action : .upload, selected: next, publish: immutable ? next : nil)
        }
        let local = try CloudManifest.digest(offer.manifest.master)
        let staged = offer.state.migration?.phase == .transferring ? offer.state.migration?.move.stagedMaster : nil
        let state = offer.state.masterDigest ?? staged ?? offer.state.migrationMasterBaseline
        let distinct = Set(digests.map(\.digest))
        func download(_ digest: Data) throws -> ManifestResolution {
            guard let chosen = digests.first(where: { $0.digest == digest })?.manifest else { throw VaultSyncError.record }
            return try select(chosen, action: .download)
        }
        func upload() throws -> ManifestResolution {
            try select(offer.manifest, action: .upload)
        }
        // Ignore branches that still carry the last committed password or the local one.
        let alternatives = distinct.filter { $0 != state && $0 != local }
        if !alternatives.isEmpty && (local != state || alternatives.count > 1) {
            let conflict = SyncPasswordConflict(session: session, generation: offer.state.generation,
                                                local: local, alternatives: alternatives)
            switch choice {
            case .local(let reviewed) where reviewed == conflict:
                return try upload()
            case .cloud(let reviewed) where reviewed == conflict:
                if let selected = conflict.cloudDigest { return try download(selected) }
            default: break
            }
            throw VaultSyncError.passwords(conflict)
        }

        // A confirmation for a conflict that disappeared must not trigger a different write.
        guard case .automatic = choice else { throw VaultError.changed }
        if distinct == [local] {
            return try select(digests[0].manifest, action: .keep)
        }
        if let only = alternatives.first { return try download(only) }
        return try upload()
    }
    @discardableResult
    func verifyMigrationSnapshot(_ snapshot: MigrationSnapshot, session: Session, role: MigrationSnapshotRole,
                                 required: Set<UUID>, masters: Set<Data>? = nil) throws -> Box {
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        let expectedBox = try syncBinding(session.box, in: db).state.map {
            try remoteBox(for: session.box, state: $0, key: vek)
        } ?? session.box
        var winner = expectedBox
        guard required.isSubset(of: snapshot.delta.records.keys),
              !snapshot.heads.isEmpty || (role == .staging && snapshot.delta.records.isEmpty) else { throw VaultSyncError.remoteDataLost }
        for manifest in snapshot.heads {
            let remote = try manifest.verify(id: session.box.id, key: vek)
            switch role {
            case .source:
                winner = try resolvedName([winner, remote])
            case .staging:
                guard try resolvedName([expectedBox, remote]) == expectedBox else { throw VaultSyncError.migrationRollbackUnsafe }
            case .destination:
                guard remote == expectedBox else { throw VaultSyncError.record }
            }
            if let masters, try !masters.contains(CloudManifest.digest(manifest.master)) {
                throw VaultSyncError.migrationRollbackUnsafe
            }
        }
        if role != .source {
            var graph = try history(db, session.box, vek)
            for (id, bytes) in snapshot.delta.records {
                let revision = try decodeRevision(id.uuidString, bytes, box: session.box, key: vek)
                guard graph.byID[id] != nil, try !graph.insert(revision) else { throw VaultSyncError.migrationRollbackUnsafe }
            }
        }
        return winner
    }

    func commit(_ delta: SyncDelta, manifest: CloudManifest, offer: SyncOffer, session: Session,
                validateAccount: SyncAccountValidation = .unrestricted, sourceName: Box? = nil) throws {
        try validateAccount()
        let key = try key(session)
        // The AutoFill index commits separately. Reject malformed acknowledgements before touching it.
        guard delta.acknowledged.isSubset(of: Set(offer.pending.keys)) else { throw VaultError.invalid }
        _ = try CloudRevisionBuffer(records: delta.records)
        let box = session.box
        let expected = try remoteBox(for: box, state: offer.state, key: key)
        let resolved = try manifest.verify(id: box.id, key: key)
        guard offer.box == box, resolved == expected || (resolved.nameRevision != nil && expected.precedesName(of: resolved)) else {
            throw VaultError.authentication
        }
        let db = try Database(url(box.name))
        // Session expiry and cancellation may happen on another thread during a large merge.
        let commitGate = SyncAccountValidation { publish in
            try validateAccount {
                try Task.checkCancellation()
                guard !session.isExpired else { throw VaultError.locked }
                try publish()
            }
        }
        var accessHeads: (before: [Revision], after: [Revision])?
        try db.transaction(account: commitGate) {
            let (h, binding) = try syncBinding(box, in: db)
            guard var state = binding, state.matchesProgress(offer.state) else { throw VaultError.changed }
            guard try CloudManifest.digest(h.master) == CloudManifest.digest(offer.manifest.master) else { throw VaultError.changed }
            let local = try history(db, box, key)
            var graph = local
            let committed = Set(local.byID.keys)
            var changedItems = Set<UUID>()
            var incoming: [(Revision, Data)] = []
            for (id, encrypted) in delta.records {
                try Task.checkCancellation()
                guard !session.isExpired else { throw VaultError.locked }
                do { incoming.append((try decodeRevision(id.uuidString, encrypted, box: box, key: key), encrypted)) }
                catch VaultError.version { throw SyncFormatIssue.remoteRevision }
            }
            let deferred = local.deferredItems(in: incoming.map(\.0))
            if sourceName != nil, !deferred.isEmpty { throw SyncFormatIssue.remoteRevision }
            try withRevisionBatch(in: db, box: box, key: key) { write in
                for (revision, encrypted) in incoming where !deferred.contains(revision.item) {
                    try Task.checkCancellation()
                    guard !session.isExpired else { throw VaultError.locked }
                    if try graph.insert(revision) {
                        changedItems.insert(revision.item)
                        try write(revision, encrypted)
                    }
                }
            }
            try graph.validate()
            try Task.checkCancellation()
            guard isCurrentSession(session) else { throw VaultError.locked }
            try provider?.invalidate(box, items: changedItems, committed: committed)
            if let sourceName {
                // Carry a late source rename across rounds without advancing destination acknowledgements.
                if state.migration?.phase == .transferring, sourceName != expected {
                    if state.sealedRemoteName != nil {
                        state.sealedRemoteName = try sealRemoteName(sourceName)
                    } else {
                        state.pendingName = try CloudManifest(box: sourceName, master: h.master, key: key).encoded()
                    }
                }
            } else {
                try db.put("header", JSONEncoder().encode(Header(version: 1, id: box.id, master: manifest.master)))
                if state.backend == .googleDrive { state.confirmedManifests = [try manifest.hash()] }
                if state.sealedRemoteName != nil {
                    if resolved != expected { state.sealedRemoteName = try sealRemoteName(resolved) }
                } else {
                    state.pendingName = resolved == box ? nil : try manifest.encoded()
                }
                state.migrationMasterBaseline = nil
                state.masterDigest = try CloudManifest.digest(manifest.master)
                state.confirmedMetadata = try CloudManifest.metadataVersion(resolved, master: manifest.master)
                try db.remove("cloud-inbox")
                state.confirmed.formUnion(incoming.lazy.filter { !deferred.contains($0.0.item) }.map { $0.0.id })
                state.confirmed.formUnion(delta.acknowledged)
                // Replay from the last accepted cursor until the deferred item can be read.
                if deferred.isEmpty { state.checkpoint = delta.checkpoint }
                state.hasDeferredRevisions = !deferred.isEmpty
                state.lastSyncedAt = Date()
            }
            state.generation = UUID()
            state.updateSummary(graph)
            try db.setCloudState(JSONEncoder().encode(state))
            if !changedItems.isEmpty, hasRevisionAccess(session) { accessHeads = (local.visibleHeads(), graph.visibleHeads()) }
        }
        // Publish revocation only after the authenticated graph and cursor commit.
        // In-flight runners check their grant on every channel poll.
        if let accessHeads {
            let titles = revokeChangedAccess(session, before: accessHeads.before, after: accessHeads.after)
            if !titles.isEmpty { revisionAccessNotices[session, default: []].formUnion(titles) }
        }
    }

    private func resolvedName(_ names: [Box]) throws -> Box {
        guard let winner = names.max(by: { $0.precedesName(of: $1) }) else { throw VaultSyncError.record }
        guard winner.nameRevision != nil || names.allSatisfy({ $0.name == winner.name }) else { throw VaultError.invalid }
        return winner
    }

    private func importedIdentity(id: UUID, key: SymmetricKey, manifest: CloudManifest, heads: [CloudManifest]) throws -> Box {
        let selected = try manifest.verify(id: id, key: key)
        let others = try heads.map { try $0.verify(id: id, key: key) }
        return try resolvedName([selected] + others)
    }

    func openCloudBox(id: UUID, name: String? = nil, password: String, manifest: CloudManifest,
                      heads: [CloudManifest] = []) throws -> Box {
        try Task.checkCancellation()
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try importedIdentity(id: id, key: key, manifest: manifest, heads: heads)
        if let name, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            guard VaultName.key(box.name) == VaultName.key(try VaultName.display(name)) else { throw VaultError.authentication }
        }
        return box
    }
    private func cloudKey(id: UUID, password: String, manifest: CloudManifest) throws -> SymmetricKey {
        try manifest.validateFormat()
        var bytes = try manifest.master.open(password: password, domain: masterDomain(id))
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard bytes.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: bytes)
    }
    func importCloudBox(id: UUID, name: String, localName: String? = nil, password: String, manifest: CloudManifest, heads: [CloudManifest] = [],
                        delta: SyncDelta, account: String,
                        backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted,
                        migrations: [MigrationRecord] = []) throws -> Box {
        try Task.checkCancellation()
        try validateAccount()
        _ = try CloudRevisionBuffer(records: delta.records)
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try importedIdentity(id: id, key: key, manifest: manifest, heads: heads)
        guard VaultName.key(box.name) == VaultName.key(name) else { throw VaultError.authentication }
        let destination = try localName.map { try Box(id: box.id, name: VaultName.display($0), nameRevision: box.nameRevision) } ?? box
        guard try !list().contains(where: { $0.conflictsInCatalog(with: destination) }) else { throw VaultError.duplicate }
        var graph = History()
        for (id, encrypted) in delta.records {
            try graph.insert(decodeRevision(id.uuidString, encrypted, box: box, key: key))
        }
        try graph.validate()
        var state = SyncState(account: account, backend: backend)
        if destination.name != box.name {
            state.sealedRemoteName = try sealRemoteName(box)
        }
        // Successfully opening one branch is not agreement on a common password.
        let selected = try CloudManifest.digest(manifest.master)
        state.masterDigest = selected
        if backend == .googleDrive {
            var confirmed: Set<Data> = [try manifest.hash()]
            for head in heads {
                guard confirmed.insert(try head.hash()).inserted else { continue }
                if try CloudManifest.digest(head.master) != selected { state.masterDigest = nil }
            }
            state.confirmedManifests = confirmed
        }
        state.confirmed = Set(delta.records.keys)
        if state.masterDigest != nil {
            state.confirmedMetadata = try CloudManifest.metadataVersion(box, master: manifest.master)
        }
        if let migration = try MigrationRecord.head(in: migrations, vault: id, binding: state.binding, key: key) {
            state.acceptedMigration = migration
            if migration.binding == migration.move.source, migration.phase != .cancelled {
                state.migration = MigrationProgress(move: migration.move, phase: .following, sourceConfirmed: state.confirmed)
            } else if migration.binding == migration.move.target, migration.phase != .activated {
                throw VaultSyncError.migrationStopped
            }
        }
        state.checkpoint = delta.checkpoint
        state.lastSyncedAt = Date()
        state.updateSummary(graph)
        try validateAccount()
        try publish(destination, password: password, key: key, revisions: Array(graph.byID.values), importedMaster: manifest.master,
                    sync: state, reusingIdentity: true, validateAccount: validateAccount)
        return destination
    }
}
