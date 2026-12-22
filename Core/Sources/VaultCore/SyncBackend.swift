import CloudKit
import Foundation

public enum SyncBackendKind: String, Codable, Sendable {
    case cloudKit
    case googleDrive
}

/// Backend-neutral failure classes consumed by the sync status layer.
public enum SyncErrorKind: String, Sendable {
    case retryable, offline, auth, conflict, quota, permanent

    public init(error: Error) {
        switch error {
        case let error as VaultSyncError: self = error.kind
        case let error as CKError:
            switch error.code {
            case .networkUnavailable: self = .offline
            case .networkFailure, .serviceUnavailable, .zoneBusy, .requestRateLimited:
                self = .retryable
            case .notAuthenticated, .permissionFailure: self = .auth
            case .quotaExceeded, .limitExceeded: self = .quota
            case .serverRecordChanged: self = .conflict
            default: self = .permanent
            }
        case let error as URLError:
            switch error.code {
            case .userAuthenticationRequired: self = .auth
            case .notConnectedToInternet: self = .offline
            case .networkConnectionLost, .timedOut, .cannotConnectToHost, .dnsLookupFailed: self = .retryable
            default: self = .permanent
            }
        case VaultError.changed: self = .retryable
        default: self = .permanent
        }
    }
}

public enum VaultDiscoveryCredential: Sendable {
    case masterPassword(String)
    case sharedInvite(ownerFingerprint: Data)
}

public struct SyncBatchLimit: Equatable, Sendable {
    public let recordBytes: Int
    public let batchBytes: Int
    public let count: Int
    public static let standard = SyncBatchLimit(recordBytes: 16 * 1024 * 1024, batchBytes: 64 * 1024 * 1024, count: 16_384)
}

public struct SyncBackendCapabilities: Equatable, Sendable {
    public let pushNotifications: Bool
    public let incrementalCursor: Bool
    /// Manifests are stored as `manifests/<hash>.json` objects instead of one overwritten record.
    public let immutableManifests: Bool
    /// Large objects under `ext/` are available (shared-vault member directory).
    public let externalObjects: Bool
    public let limit: SyncBatchLimit
    /// Shared vaults can be discovered and exchanged through `SharedObjectStore`.
    public var sharedVaults = false
}

/// Stable identity of the remote account space. `id` is persisted in `SyncState.account`; credentials never are.
public struct SyncNamespace: Equatable, Sendable {
    public let kind: SyncBackendKind
    public let id: String
}

/// Remote object layout: `manifests/<hash>.json`, `e/<epoch>/r/<revision>` and `ext/<object>`.
public enum SyncObjectPath: Equatable, Sendable {
    case manifest(hash: Data)
    case revision(epoch: UInt32, id: UUID)
    case external(id: String)

    public var path: String {
        switch self {
        case .manifest(let hash): "manifests/" + hash.hexString + ".json"
        case .revision(let epoch, let id): "e/\(epoch)/r/" + id.uuidString
        case .external(let id): "ext/" + id
        }
    }

    public init?(path: String) {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        switch parts.count {
        case 2 where parts[0] == "manifests" && parts[1].hasSuffix(".json"):
            guard let hash = Data(hexString: String(parts[1].dropLast(5))), hash.count == 32 else { return nil }
            self = .manifest(hash: hash)
        case 4 where parts[0] == "e" && parts[2] == "r":
            guard let epoch = UInt32(parts[1]), String(epoch) == parts[1], let id = UUID(uuidString: parts[3]),
                  id.uuidString == parts[3] else { return nil }
            self = .revision(epoch: epoch, id: id)
        case 2 where parts[0] == "ext":
            let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
            guard !parts[1].isEmpty, parts[1].count <= 64, parts[1].allSatisfy(allowed.contains) else { return nil }
            self = .external(id: parts[1])
        default: return nil
        }
    }
}

public struct CloudVaultCatalog: Equatable, Sendable {
    public let readableIDs: [UUID]
    public let unsupportedIDs: [UUID]
}

// Keep unknown versions visible without using a partial set of heads for a vault.
// Transport, account and integrity errors still fail the whole read.
struct RemoteManifests {
    private(set) var readable: [UUID: [CloudManifest]] = [:]
    private(set) var unsupported = Set<UUID>()

    mutating func load(_ id: UUID, read: () async throws -> [CloudManifest]) async throws {
        try Task.checkCancellation()
        guard readable[id] == nil, !unsupported.contains(id) else { throw VaultSyncError.record }
        do {
            let heads = try await read()
            if !heads.isEmpty { readable[id] = heads }
        } catch VaultError.version {
            unsupported.insert(id)
        }
    }

    var catalog: CloudVaultCatalog {
        CloudVaultCatalog(readableIDs: readable.keys.sorted { $0.uuidString < $1.uuidString },
                          unsupportedIDs: unsupported.sorted { $0.uuidString < $1.uuidString })
    }
}

public struct CloudVaultDiscovery: Equatable, Sendable {
    public struct Match: Identifiable, Equatable, Sendable {
        public let box: Box
        public let alreadyLocal: Bool
        public let nameConflict: Bool
        public var id: UUID { box.id }
    }
    public let catalog: CloudVaultCatalog
    public let matches: [Match]
}

struct SyncExchangeResult {
    let delta: SyncDelta
    let manifest: CloudManifest
    /// The batch limit stopped the upload; run another pass.
    var more = false
}

/// Keeps a synchronous publication step inside the same gate as account invalidation.
struct SyncAccountValidation: Sendable {
    static let unrestricted = Self { try $0() }
    private let gate: @Sendable (() throws -> Void) throws -> Void

    init(_ gate: @escaping @Sendable (() throws -> Void) throws -> Void) {
        self.gate = gate
    }

    func callAsFunction(_ publish: () throws -> Void = {}) throws {
        try gate(publish)
    }
}

/// One backend serves one vault namespace. Orchestration, key handling and the single-transaction commit stay in `VaultStore`.
protocol SyncBackend: Sendable {
    var kind: SyncBackendKind { get }
    var capabilities: SyncBackendCapabilities { get }

    func accountValidator() -> SyncAccountValidation
    func probeNamespace() async throws -> SyncNamespace
    func remoteManifests() async throws -> RemoteManifests
    func fetchVault(id: UUID) async throws -> SyncDelta
    func migrationRecords(vault: UUID, account: String) async throws -> [MigrationRecord]
    func publishMigration(_ record: MigrationRecord, validate: @Sendable () async throws -> Void) async throws
    func migrationSnapshot(vault: UUID) async throws -> MigrationSnapshot
    /// Fetches ciphertext only, for staging while the vault is locked. Nothing is committed.
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta
    /// One round: resolve the manifest, check remote history, then perform any required uploads.
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult
    /// Runs after a successful commit, e.g. to register push subscriptions.
    func didCommit(box: Box, state: SyncState) async throws

    /// Shared vaults other accounts made available to this account.
    func sharedVaults() async throws -> [SharedVaultRef]
    /// Creates the remote location (CloudKit shared zone or Drive folder) that will hold a shared vault.
    func createSharedVault(id: UUID) async throws -> SharedVaultRef
    func sharedStore(_ ref: SharedVaultRef) async throws -> SharedObjectStore
}

extension SyncBackend {
    func accountValidator() -> SyncAccountValidation { .unrestricted }
    func remoteManifests() async throws -> RemoteManifests { throw VaultSyncError.unsupported }
    func fetchVault(id: UUID) async throws -> SyncDelta { throw VaultSyncError.unsupported }
    func migrationRecords(vault: UUID, account: String) async throws -> [MigrationRecord] { [] }
    func publishMigration(_ record: MigrationRecord, validate: @Sendable () async throws -> Void) async throws { throw VaultSyncError.unsupported }
    func migrationSnapshot(vault: UUID) async throws -> MigrationSnapshot { throw VaultSyncError.unsupported }
    func sharedVaults() async throws -> [SharedVaultRef] { throw VaultSyncError.unsupported }
    func createSharedVault(id: UUID) async throws -> SharedVaultRef { throw VaultSyncError.unsupported }
    func sharedStore(_ ref: SharedVaultRef) async throws -> SharedObjectStore { throw VaultSyncError.unsupported }
    func didCommit(box: Box, state: SyncState) async throws {}
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
    init?(hexString: String) {
        guard hexString.count.isMultiple(of: 2), hexString.allSatisfy({ $0.isHexDigit && ($0.isNumber || $0.isLowercase) }) else { return nil }
        var bytes = Data()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self = bytes
    }
}

/// Backend-neutral sync passes over a `SyncBackend`.
actor SyncCoordinator {
    private let backend: SyncBackend
    private let store: VaultStore
    private var migrationOperations = Set<UUID>()
    init(backend: SyncBackend, store: VaultStore) {
        self.backend = backend
        self.store = store
    }

    private func namespace(expecting id: String? = nil) async throws -> String {
        try Task.checkCancellation()
        let namespace = try await backend.probeNamespace()
        guard namespace.kind == backend.kind, id == nil || namespace.id == id else { throw VaultSyncError.account }
        return namespace.id
    }

    func receivePush(boxID: UUID) async throws -> Bool {
        let validateAccount = backend.accountValidator()
        guard backend.kind == .cloudKit, backend.capabilities.pushNotifications,
              let box = try await store.catalog().boxes.first(where: { $0.id == boxID }),
              let state = try await store.syncState(box), state.acceptsCloudPush else { return false }
        _ = try await namespace(expecting: state.account)
        try validateAccount()
        let store = store
        // A locked round can write only the inbox. Recheck remote loss on authenticated sync.
        let delta = try await backend.stageBackground(box: box, state: state) {
            guard try await store.syncState(box)?.matchesProgress(state) == true else { throw VaultSyncError.disabled }
            try validateAccount()
        }
        try validateAccount()
        _ = try await namespace(expecting: state.account)
        guard !delta.records.isEmpty || delta.manifestChanged == true else { return false }
        try await store.stageIncoming(delta, box: box, state: state, validateAccount: validateAccount)
        return true
    }

    func synchronize(_ session: Session, enable: Bool, passwordChoice: PasswordChoice,
                     validateAccount: SyncAccountValidation? = nil) async throws {
        do {
            try await runSync(session, enable: enable, passwordChoice: passwordChoice,
                              validateAccount: validateAccount ?? backend.accountValidator())
        }
        catch VaultError.version { throw SyncFormatIssue.localVault }
    }

    func requireWritable(_ session: Session, account: String) async throws {
        let binding = MigrationBinding(backend: backend.kind, account: account)
        if let record = try await migrationHead(session, binding: binding),
           !Self.permitsWrites(record) { throw VaultSyncError.migrationStopped }
    }

    private func runSync(_ session: Session, enable: Bool, passwordChoice: PasswordChoice,
                         validateAccount: SyncAccountValidation? = nil,
                         transferring: MigrationMove? = nil,
                         recheckSource: @escaping @Sendable () async throws -> Void = {}) async throws {
        let validateAccount = validateAccount ?? backend.accountValidator()
        try validateAccount()
        let identity = try await namespace()
        let binding = MigrationBinding(backend: backend.kind, account: identity)
        try await checkWriteAccess(session, binding: binding, transferring: transferring, observe: true)
        if enable { try await store.enableSync(session, account: identity, backend: binding.backend, validateAccount: validateAccount) }
        let store = store
        let immutable = backend.capabilities.immutableManifests
        var more = true
        var nextChoice = passwordChoice
        while more {
            let choice = nextChoice
            nextChoice = .automatic
            var prepared = try await store.offer(session, account: identity, backend: backend.kind)
            let expected = prepared.state
            prepared.authorizeWrite = {
                try await recheckSource()
                try await self.checkWriteAccess(session, binding: binding, transferring: transferring, observe: false)
                try await store.validateSync(session, state: expected)
                try validateAccount()
            }
            let offer = prepared
            try validateAccount()
            let result: SyncExchangeResult
            do {
                result = try await backend.exchange(offer: offer, batchLimit: backend.capabilities.limit, validate: {
                    try await store.validateSync(session, state: offer.state)
                    try validateAccount()
                }, resolve: { heads in
                    try validateAccount()
                    return try await store.resolve(heads, offer: offer, session: session, choice: choice, immutable: immutable)
                })
            } catch VaultSyncError.migrationStopped {
                try await checkWriteAccess(session, binding: binding, transferring: transferring, observe: true)
                throw VaultSyncError.migrationStopped
            } catch VaultError.version {
                throw SyncFormatIssue.remoteManifest
            } catch VaultSyncError.remoteDataLost {
                _ = try await namespace(expecting: identity)
                try await store.validateSync(session, state: offer.state)
                if offer.state.migration == nil {
                    try await store.recordRemoteLoss(session.box, state: offer.state, validateAccount: validateAccount)
                }
                throw VaultSyncError.remoteDataLost
            }
            try await checkWriteAccess(session, binding: binding, transferring: transferring, observe: true)
            try validateAccount()
            _ = try await namespace(expecting: identity)
            try await store.commit(result.delta, manifest: result.manifest, offer: offer, session: session, validateAccount: validateAccount)
            try validateAccount()
            try await backend.didCommit(box: session.box, state: offer.state)
            more = result.more
        }
    }

    private static func permitsWrites(_ record: MigrationRecord) -> Bool {
        record.binding == record.move.source ? record.phase == .cancelled : record.phase == .activated
    }

    private func migrationHead(_ session: Session, binding: MigrationBinding, targetFence: MigrationRecord? = nil) async throws -> MigrationRecord? {
        let records = try await backend.migrationRecords(vault: session.box.id, account: binding.account)
        let key = try await store.key(session)
        let accepted = try await store.syncState(session.box)?.acceptedMigration
        return try MigrationRecord.head(in: records, vault: session.box.id, binding: binding, key: key, accepted: accepted, targetFence: targetFence)
    }

    private func checkWriteAccess(_ session: Session, binding: MigrationBinding,
                                  transferring: MigrationMove?, observe: Bool) async throws {
        let record = try await migrationHead(session, binding: binding)
        let state = try await store.syncState(session.box)
        if let transferring {
            guard state?.migration?.move == transferring, state?.migration?.phase == .transferring,
                  binding == transferring.target, record?.move == transferring, record?.phase == .frozen
            else { throw VaultSyncError.migrationStopped }
            return
        }
        if let record, !Self.permitsWrites(record) {
            if observe, let state, state.binding == binding, binding == record.move.source,
               !state.remoteMissing, !state.removalPending,
               state.migration == nil || state.migration?.phase == .following {
                let progress = MigrationProgress(move: record.move, phase: .following, sourceConfirmed: state.confirmed)
                if state.migration != progress || state.acceptedMigration != record {
                    try await store.changeMigration(session, expected: state, progress: progress, binding: binding,
                                                    accepting: record, validate: backend.accountValidator())
                }
            }
            throw VaultSyncError.migrationStopped
        }
        if let state, let progress = state.migration {
            guard observe, progress.phase == .following, let record,
                  record.cancelsOrSupersedes(progress.move)
            else { throw VaultSyncError.migrationStopped }
            try await store.changeMigration(session, expected: state, progress: nil, binding: binding,
                                            accepting: record, validate: backend.accountValidator())
        } else if observe, let state, state.binding == binding, let record, state.acceptedMigration != record,
                  !state.remoteMissing, !state.removalPending {
            try await store.changeMigration(session, expected: state, progress: nil, binding: binding,
                                            accepting: record, validate: backend.accountValidator())
        }
    }

    private func publish(_ phase: MigrationRecord.Phase, move: MigrationMove, binding: MigrationBinding,
                         session: Session, targetFence: MigrationRecord? = nil) async throws -> MigrationRecord {
        let head = try await migrationHead(session, binding: binding, targetFence: targetFence)
        if let head, head.describes(move, at: phase) { return head }
        if phase == .frozen {
            let cancelledStaging = head?.phase == .cancelled && head?.move.source == move.source && binding == move.target
            guard (head?.move.generation ?? 0) < move.generation,
                  cancelledStaging || (head.map(Self.permitsWrites) ?? true) else { throw VaultSyncError.migration }
        } else {
            guard head?.move == move, head?.phase == .frozen else { throw VaultSyncError.migration }
        }
        let key = try await store.key(session)
        let record = try MigrationRecord(move: move, binding: binding, phase: phase, key: key)
        let validate = backend.accountValidator()
        try await backend.publishMigration(record) {
            _ = try await self.namespace(expecting: binding.account)
            guard try await self.migrationHead(session, binding: binding, targetFence: targetFence) == head else { throw VaultError.changed }
            try validate()
        }
        guard let published = try await migrationHead(session, binding: binding, targetFence: targetFence), published.describes(move, at: phase)
        else { throw VaultSyncError.interrupted }
        return published
    }

    private func mergeSource(_ session: Session, progress: MigrationProgress, into binding: MigrationBinding) async throws {
        let snapshot = try await backend.migrationSnapshot(vault: session.box.id)
        _ = try await namespace(expecting: progress.move.source.account)
        let name = try await store.verifyMigrationSnapshot(snapshot, session: session, role: .source,
            required: progress.sourceConfirmed, masters: progress.phase == .transferring ? [progress.move.sourceMaster] : nil)
        let offer = try await store.offer(session, account: binding.account, backend: binding.backend)
        try await store.commit(snapshot.delta, manifest: offer.manifest, offer: offer, session: session,
                               validateAccount: backend.accountValidator(), sourceName: name)
    }

    private func requireFrozen(_ session: Session, move: MigrationMove) async throws {
        guard let frozen = try await migrationHead(session, binding: move.source), frozen.move == move,
              frozen.phase == .frozen else { throw VaultSyncError.migrationStopped }
    }

    func migrate(_ session: Session, to target: SyncCoordinator) async throws {
        let id = session.box.id
        guard migrationOperations.insert(id).inserted else { throw VaultError.changed }
        defer { migrationOperations.remove(id) }
        let source = MigrationBinding(backend: backend.kind, account: try await namespace())
        let destination = MigrationBinding(backend: target.backend.kind, account: try await target.namespace())
        guard var state = try await store.syncState(session.box), source.backend != destination.backend,
              !state.remoteMissing, !state.removalPending else { throw VaultSyncError.migration }
        let validate = backend.accountValidator()
        let validateTarget = target.backend.accountValidator()
        // A competing Drive freeze can win after we persisted our local intent.
        var targetFence: MigrationRecord?
        if state.migration?.phase == .preparing, state.binding == source, source.backend == .googleDrive {
            targetFence = try await target.migrationHead(session, binding: destination)
        }
        if let pending = state.migration, pending.phase == .preparing, state.binding == source,
           let winner = try await migrationHead(session, binding: source, targetFence: targetFence), winner.move.source == source,
           winner.move != pending.move, winner.move.generation >= pending.move.generation {
            let follow = MigrationProgress(move: winner.move, phase: .following, sourceConfirmed: state.confirmed)
            try await store.changeMigration(session, expected: state, progress: follow, binding: source,
                                            accepting: winner, validate: validate)
            guard let refreshed = try await store.syncState(session.box) else { throw VaultError.changed }
            state = refreshed
        }
        if state.migration == nil {
            guard state.binding == source else {
                if state.binding == destination, state.acceptedMigration?.move.source == source { return }
                throw VaultSyncError.migration
            }
            // Pull all source changes before creating a durable migration intent.
            try await runSync(session, enable: !state.enabled, passwordChoice: .automatic)
            guard let current = try await store.syncState(session.box), current.binding == source,
                  current.pendingName == nil, let digest = current.masterDigest, !current.hasDeferredRevisions else { throw VaultSyncError.migration }
            let sourceHead = try await migrationHead(session, binding: source)
            let destinationHead = try await target.migrationHead(session, binding: destination)
            let snapshot = try await target.backend.migrationSnapshot(vault: id)
            var stagedMaster: Data?
            if let destinationHead, destinationHead.phase == .cancelled, destinationHead.move.source == source {
                let previous = destinationHead.move
                let allowed = Set([digest, previous.sourceMaster, previous.stagedMaster].compactMap { $0 })
                try await store.verifyMigrationSnapshot(snapshot, session: session, role: .staging,
                                                        required: [], masters: allowed)
                let staged = try Set(snapshot.heads.map { try CloudManifest.digest($0.master) })
                guard staged.count <= 1 else { throw VaultSyncError.migrationRollbackUnsafe }
                stagedMaster = staged.first
            } else if !snapshot.heads.isEmpty || !snapshot.delta.records.isEmpty || destinationHead != nil {
                throw VaultSyncError.migrationRollbackUnsafe
            }
            let generation = max(sourceHead?.move.generation ?? 0, destinationHead?.move.generation ?? 0).addingReportingOverflow(1)
            guard !generation.overflow else { throw VaultSyncError.migration }
            let move = MigrationMove(vault: id, id: UUID(), generation: generation.partialValue, source: source,
                                     target: destination, sourceMaster: digest, stagedMaster: stagedMaster)
            let progress = MigrationProgress(move: move, phase: .preparing, sourceConfirmed: current.confirmed)
            try await store.changeMigration(session, expected: current, progress: progress, binding: source, validate: validate)
            guard let refreshed = try await store.syncState(session.box) else { throw VaultError.changed }
            state = refreshed
        }
        guard var progress = state.migration, progress.move.source == source, progress.move.target == destination else {
            throw VaultSyncError.account
        }
        let move = progress.move
        if progress.phase == .following {
            guard let old = try await migrationHead(session, binding: source) else { throw VaultSyncError.record }
            if old.cancelsOrSupersedes(move) {
                try await store.changeMigration(session, expected: state, progress: nil, binding: source,
                                                accepting: old, validate: validate)
                return
            }
            guard old.phase == .activated, old.move.source == source, old.move.target == destination,
                  old.move.generation >= move.generation,
                  let next = try await target.migrationHead(session, binding: destination),
                  next.move == old.move, next.phase == .activated else { throw VaultSyncError.migrationStopped }
            try await mergeSource(session, progress: progress, into: source)
            guard let refreshed = try await store.syncState(session.box) else { throw VaultError.changed }
            try await store.changeMigration(session, expected: refreshed, progress: nil, binding: destination,
                                            accepting: next, validate: validateTarget)
            try await target.synchronize(session, enable: false, passwordChoice: .automatic)
            return
        }
        if progress.phase == .preparing {
            if targetFence?.describes(move, at: .frozen) == true {
                guard try await migrationHead(session, binding: source, targetFence: targetFence)?.describes(move, at: .frozen) == true
                else { throw VaultSyncError.migrationStopped }
            } else {
                _ = try await publish(.frozen, move: move, binding: source, session: session)
            }
            let targetRecord = try await target.publish(.frozen, move: move, binding: destination, session: session)
            progress.phase = .transferring
            try await store.changeMigration(session, expected: state, progress: progress, binding: destination,
                                            accepting: targetRecord, validate: validateTarget)
        }
        if progress.phase == .transferring {
            let recheck: @Sendable () async throws -> Void = { try await self.requireFrozen(session, move: move) }
            try await recheck()
            try await mergeSource(session, progress: progress, into: destination)
            try await target.runSync(session, enable: false, passwordChoice: .automatic, transferring: move, recheckSource: recheck)
            // Reconcile saves already in flight at the time the source fence was published.
            try await mergeSource(session, progress: progress, into: destination)
            try await target.runSync(session, enable: false, passwordChoice: .automatic, transferring: move, recheckSource: recheck)
            guard let current = try await store.syncState(session.box),
                  let digest = current.masterDigest, current.migration == progress, !current.hasDeferredRevisions
            else { throw VaultSyncError.migration }
            let snapshot = try await target.backend.migrationSnapshot(vault: id)
            _ = try await target.namespace(expecting: destination.account)
            try await store.verifyMigrationSnapshot(snapshot, session: session, role: .destination,
                                                    required: current.confirmed, masters: [digest])
            progress.phase = .activating
            try await store.changeMigration(session, expected: current, progress: progress, binding: destination, validate: validateTarget)
        }
        guard progress.phase == .activating else { throw VaultSyncError.migrationStopped }
        let sourceHead = try await migrationHead(session, binding: source)
        guard sourceHead?.move == move, sourceHead?.phase != .cancelled else { throw VaultSyncError.migrationStopped }
        let active = try await target.publish(.activated, move: move, binding: destination, session: session)
        _ = try await publish(.activated, move: move, binding: source, session: session)
        guard let current = try await store.syncState(session.box), current.migration == progress else { throw VaultError.changed }
        try await store.changeMigration(session, expected: current, progress: nil, binding: destination,
                                        accepting: active, validate: validateTarget)
    }

    func cancelMigration(_ session: Session, to target: SyncCoordinator) async throws {
        let id = session.box.id
        guard migrationOperations.insert(id).inserted else { throw VaultError.changed }
        defer { migrationOperations.remove(id) }
        guard var state = try await store.syncState(session.box), var progress = state.migration,
              progress.phase != .following, progress.phase != .activating else { throw VaultSyncError.migrationRollbackUnsafe }
        let move = progress.move
        guard backend.kind == move.source.backend, target.backend.kind == move.target.backend else { throw VaultSyncError.account }
        _ = try await namespace(expecting: move.source.account)
        _ = try await target.namespace(expecting: move.target.account)
        let validate = backend.accountValidator()
        if let targetHead = try await target.migrationHead(session, binding: move.target) {
            let earlierCancellation = targetHead.phase == .cancelled && targetHead.move.source == move.source &&
                (progress.phase == .preparing || progress.phase == .cancelling)
            guard targetHead.move == move && targetHead.phase != .activated || earlierCancellation
            else { throw VaultSyncError.migrationRollbackUnsafe }
            let snapshot = try await target.backend.migrationSnapshot(vault: id)
            let offer = try await store.offer(session, account: state.account, backend: state.binding.backend)
            let liveMaster = try CloudManifest.digest(offer.manifest.master)
            let allowed = Set([move.sourceMaster, liveMaster, move.stagedMaster].compactMap { $0 })
            try await store.verifyMigrationSnapshot(snapshot, session: session, role: .staging,
                                                    required: [], masters: allowed)
        } else {
            let snapshot = try await target.backend.migrationSnapshot(vault: id)
            guard snapshot.heads.isEmpty, snapshot.delta.records.isEmpty else { throw VaultSyncError.migrationRollbackUnsafe }
        }
        if progress.phase != .cancelling {
            progress.phase = .cancelling
            try await store.changeMigration(session, expected: state, progress: progress, binding: state.binding, validate: validate)
            guard let refreshed = try await store.syncState(session.box) else { throw VaultError.changed }
            state = refreshed
        }
        // Keep the target's decision authoritative even if the local binding never switched.
        var targetFence: MigrationRecord?
        if try await target.migrationHead(session, binding: move.target)?.move == move {
            targetFence = try await target.publish(.cancelled, move: move, binding: move.target, session: session)
        }
        var sourceRecord: MigrationRecord?
        if try await migrationHead(session, binding: move.source, targetFence: targetFence)?.move == move {
            try await mergeSource(session, progress: progress, into: state.binding)
            sourceRecord = try await publish(.cancelled, move: move, binding: move.source, session: session,
                                             targetFence: targetFence)
        }
        guard let current = try await store.syncState(session.box), current.migration == progress else { throw VaultError.changed }
        try await store.changeMigration(session, expected: current, progress: nil, binding: move.source,
                                        accepting: sourceRecord, validate: validate)
        try await synchronize(session, enable: false, passwordChoice: .automatic)
    }

    func sharedVaults() async throws -> [SharedVaultRef] {
        try Task.checkCancellation()
        return try await backend.sharedVaults()
    }

    func createSharedVault(id: UUID) async throws -> SharedVaultRef { try await backend.createSharedVault(id: id) }

    func sharedChannel(_ ref: SharedVaultRef, epochFloor: UInt32 = 0) async throws -> SharedVaultChannel {
        SharedVaultChannel(store: try await backend.sharedStore(ref), vault: ref.id, limit: backend.capabilities.limit,
                           epochFloor: epochFloor, writable: ref.writable, location: ref.location)
    }

    func remoteVaultCatalog() async throws -> CloudVaultCatalog {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let remote = try await backend.remoteManifests()
        _ = try await namespace(expecting: identity)
        try validateAccount()
        return remote.catalog
    }

    func discoverVaults(password: String) async throws -> CloudVaultDiscovery {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let remote = try await backend.remoteManifests()
        let local = try await store.list()
        let localIDs = Set(local.map(\.id))
        let localNames = Set(local.map { VaultName.key($0.name) })
        var matches: [CloudVaultDiscovery.Match] = []
        for (id, heads) in remote.readable {
            guard let box = try await match(id: id, heads: heads, password: password)?.box else { continue }
            let exists = localIDs.contains(box.id)
            matches.append(.init(box: box, alreadyLocal: exists, nameConflict: !exists && localNames.contains(VaultName.key(box.name))))
        }
        matches.sort { $0.box.name.localizedStandardCompare($1.box.name) == .orderedAscending }
        _ = try await namespace(expecting: identity)
        try validateAccount()
        return CloudVaultDiscovery(catalog: remote.catalog, matches: matches)
    }

    private struct Match {
        let box: Box
        let selected: CloudManifest
        let heads: [CloudManifest]
    }

    private func match(id: UUID, heads: [CloudManifest], name: String? = nil, password: String) async throws -> Match? {
        for head in heads {
            try Task.checkCancellation()
            do {
                let box = try await store.openCloudBox(id: id, name: name, password: password, manifest: head, heads: heads)
                return Match(box: box, selected: head, heads: heads)
            } catch VaultError.authentication { continue }
        }
        return nil
    }

    func download(vaultID: UUID, password: String, localName: String? = nil) async throws -> Box {
        try await download(password: password, localName: localName) { remote in
            guard !remote.unsupported.contains(vaultID) else { throw SyncFormatIssue.remoteManifest }
            guard let heads = remote.readable[vaultID] else { throw VaultSyncError.missing }
            guard let found = try await match(id: vaultID, heads: heads, password: password) else { throw VaultError.authentication }
            return found
        }
    }

    func download(name: String, credential: VaultDiscoveryCredential) async throws -> Box {
        guard case .masterPassword(let password) = credential else { throw VaultSyncError.unsupported }
        let name = try VaultName.display(name)
        return try await download(password: password) { remote in
            // A name alone cannot disambiguate an unreadable vault.
            guard remote.unsupported.isEmpty else { throw SyncFormatIssue.remoteManifest }
            var found: Match?
            for (id, heads) in remote.readable {
                guard let candidate = try await match(id: id, heads: heads, name: name, password: password) else { continue }
                guard found == nil else { throw VaultError.duplicate }
                found = candidate
            }
            guard let found else { throw VaultSyncError.missing }
            return found
        }
    }

    private func download(password: String, localName: String? = nil,
                          select: (RemoteManifests) async throws -> Match) async throws -> Box {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let found = try await select(backend.remoteManifests())
        try validateAccount()
        let delta = try await backend.fetchVault(id: found.box.id)
        let migration = try await backend.migrationRecords(vault: found.box.id, account: identity)
        _ = try await namespace(expecting: identity)
        return try await store.importCloudBox(id: found.box.id, name: found.box.name, localName: localName, password: password,
                                              manifest: found.selected, heads: found.heads, delta: delta,
                                              account: identity, backend: backend.kind, validateAccount: validateAccount, migrations: migration)
    }
}
