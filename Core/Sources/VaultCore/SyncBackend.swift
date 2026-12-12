import Foundation

public enum SyncBackendKind: String, Codable, Sendable {
    case cloudKit
    case googleDrive
}

/// Backend-neutral failure classes consumed by the sync status layer.
public enum SyncErrorKind: String, Sendable {
    case retryable, auth, conflict, quota, permanent

    public init(error: Error) {
        switch error {
        case let error as VaultSyncError: self = error.kind
        case let error as URLError:
            switch error.code {
            case .userAuthenticationRequired: self = .auth
            case .notConnectedToInternet, .networkConnectionLost, .timedOut, .cannotConnectToHost, .dnsLookupFailed: self = .retryable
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

public struct CloudVaultDiscovery: Equatable, Sendable {
    public struct Match: Identifiable, Equatable, Sendable {
        public let box: Box
        public let alreadyLocal: Bool
        public let nameConflict: Bool
        public var id: UUID { box.id }
    }
    public let totalRemoteCount: Int
    public let matches: [Match]
}

struct DiscoveredVault {
    let id: UUID
    let manifest: CloudManifest
    let delta: SyncDelta
}

struct SyncExchangeResult {
    let delta: SyncDelta
    let manifest: CloudManifest
    /// The batch limit stopped the upload; run another pass.
    var more = false
}

/// Confirms a discovered manifest belongs to the requested vault; throws `VaultError.authentication` for a mismatch.
typealias VaultManifestOpener = @Sendable (UUID, CloudManifest) async throws -> Void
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
    func discover(name: String, credential: VaultDiscoveryCredential, open: VaultManifestOpener) async throws -> DiscoveredVault
    func remoteManifests() async throws -> [(id: UUID, manifests: [CloudManifest])]
    func fetchVault(id: UUID, manifest: CloudManifest) async throws -> DiscoveredVault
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
    func remoteManifests() async throws -> [(id: UUID, manifests: [CloudManifest])] { throw VaultSyncError.unsupported }
    func fetchVault(id: UUID, manifest: CloudManifest) async throws -> DiscoveredVault { throw VaultSyncError.unsupported }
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

    func receivePush(box: Box) async throws -> Bool {
        let validateAccount = backend.accountValidator()
        guard let state = try await store.syncState(box), state.enabled else { return false }
        _ = try await namespace(expecting: state.account)
        try validateAccount()
        let store = store
        let delta: SyncDelta
        do {
            delta = try await backend.stageBackground(box: box, state: state) {
                guard try await store.syncState(box)?.matchesProgress(state) == true else { throw VaultSyncError.disabled }
                try validateAccount()
            }
        } catch VaultSyncError.remoteDataLost {
            _ = try await namespace(expecting: state.account)
            try await store.recordRemoteLoss(box, state: state, validateAccount: validateAccount)
            throw VaultSyncError.remoteDataLost
        }
        try validateAccount()
        _ = try await namespace(expecting: state.account)
        try await store.stageIncoming(delta, box: box, state: state, validateAccount: validateAccount)
        return !delta.records.isEmpty
    }

    func synchronize(_ session: Session, enable: Bool, passwordChoice: PasswordChoice) async throws {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        if enable { try await store.enableSync(session, account: identity, backend: backend.kind, validateAccount: validateAccount) }
        let store = store
        let immutable = backend.capabilities.immutableManifests
        var more = true
        while more {
            let offer = try await store.offer(session, account: identity, backend: backend.kind)
            try validateAccount()
            let result: SyncExchangeResult
            do {
                result = try await backend.exchange(offer: offer, batchLimit: backend.capabilities.limit, validate: {
                    try await store.validateSync(session, state: offer.state)
                    try validateAccount()
                }, resolve: { heads in
                    try validateAccount()
                    return try await store.resolve(heads, offer: offer, session: session, choice: passwordChoice, immutable: immutable)
                })
            } catch VaultSyncError.remoteDataLost {
                _ = try await namespace(expecting: identity)
                try await store.recordRemoteLoss(session.box, state: offer.state, validateAccount: validateAccount)
                throw VaultSyncError.remoteDataLost
            }
            try validateAccount()
            _ = try await namespace(expecting: identity)
            try await store.commit(result.delta, manifest: result.manifest, offer: offer, session: session, validateAccount: validateAccount)
            try validateAccount()
            try await backend.didCommit(box: session.box, state: offer.state)
            more = result.more
        }
    }

    /// Moves a vault from this coordinator's backend to `target`. Safe to call again after an interruption.
    func migrate(_ session: Session, to target: SyncCoordinator) async throws {
        let targetKind = target.backend.kind
        if try await store.syncState(session.box)?.backend ?? .cloudKit != targetKind {
            // A conflicting master password aborts here, before anything is rebound.
            try await synchronize(session, enable: false, passwordChoice: .automatic)
            let validateAccount = target.backend.accountValidator()
            let destination = try await target.namespace()
            try await store.switchBackend(session, to: targetKind, account: destination, validateAccount: validateAccount)
        }
        try await target.synchronize(session, enable: false, passwordChoice: .automatic)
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

    func remoteVaultIDs() async throws -> [UUID] {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let remote = try await backend.remoteManifests()
        _ = try await namespace(expecting: identity)
        try validateAccount()
        return remote.map(\.id).sorted { $0.uuidString < $1.uuidString }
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
        for (id, heads) in remote {
            for head in heads {
                do {
                    let box = try await store.openCloudBox(id: id, password: password, manifest: head)
                    let exists = localIDs.contains(box.id)
                    matches.append(.init(box: box, alreadyLocal: exists, nameConflict: !exists && localNames.contains(VaultName.key(box.name))))
                    break
                } catch VaultError.authentication { continue }
            }
        }
        matches.sort { $0.box.name.localizedStandardCompare($1.box.name) == .orderedAscending }
        _ = try await namespace(expecting: identity)
        try validateAccount()
        return CloudVaultDiscovery(totalRemoteCount: remote.count, matches: matches)
    }

    func download(vaultID: UUID, password: String) async throws -> Box {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let remote = try await backend.remoteManifests()
        guard let target = remote.first(where: { $0.id == vaultID }) else { throw VaultSyncError.missing }
        var opened: (Box, CloudManifest)?
        for head in target.manifests {
            do {
                let box = try await store.openCloudBox(id: vaultID, password: password, manifest: head)
                opened = (box, head)
                break
            } catch VaultError.authentication { continue }
        }
        guard let (box, manifest) = opened else { throw VaultError.authentication }
        try validateAccount()
        let found = try await backend.fetchVault(id: vaultID, manifest: manifest)
        _ = try await namespace(expecting: identity)
        return try await store.importCloudBox(id: found.id, name: box.name, password: password, manifest: found.manifest, delta: found.delta, account: identity, backend: backend.kind, validateAccount: validateAccount)
    }

    func download(name: String, credential: VaultDiscoveryCredential) async throws -> Box {
        let validateAccount = backend.accountValidator()
        let identity = try await namespace()
        try validateAccount()
        let store = store
        let found = try await backend.discover(name: name, credential: credential) { id, manifest in
            guard case .masterPassword(let password) = credential else { throw VaultSyncError.unsupported }
            _ = try await store.openCloudBox(id: id, name: name, password: password, manifest: manifest)
        }
        _ = try await namespace(expecting: identity)
        guard case .masterPassword(let password) = credential else { throw VaultSyncError.unsupported }
        return try await store.importCloudBox(id: found.id, name: name, password: password, manifest: found.manifest, delta: found.delta, account: identity, backend: backend.kind, validateAccount: validateAccount)
    }
}
