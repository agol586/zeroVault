import Foundation
import CryptoKit

/// A shared vault location another account (or this one) made available. `location` is backend-specific and opaque.
public struct SharedVaultRef: Equatable, Sendable {
    public let id: UUID
    public let location: String
    public let writable: Bool

    public init(id: UUID, location: String, writable: Bool) {
        self.id = id
        self.location = location
        self.writable = writable
    }
}

struct SharedObjectEntry: Equatable, Sendable {
    let path: SyncObjectPath
    let size: Int
    /// Backend handle for `SharedObjectStore.read`.
    let handle: String
}

/// Object-level access to one shared vault location. Implementations only move bytes; `SharedVaultChannel` enforces the contract.
protocol SharedObjectStore: Sendable {
    /// Objects changed since `checkpoint`, or every object when it is nil or no longer valid.
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool)
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry?
    /// Check the originating session after any asynchronous preparation, just before sending the write.
    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) async throws
}

struct SyncRevisionRef: Hashable, Sendable {
    let epoch: UInt32
    let id: UUID
}

struct SharedPull {
    var manifests: [CloudManifest] = []
    /// Keyed by epoch and id, so a rotation never replaces an older epoch's revision.
    var revisions: [SyncRevisionRef: Data] = [:]
    var external: [String: Data] = [:]
    var checkpoint = Data()
    var isFullSnapshot = false
    var fullInventory: [SharedObjectEntry]?
}

/// Shared-vault transport contract on top of any `SharedObjectStore`: immutable objects, bounded sizes,
/// cross-epoch revision paths, `ext/` objects and refusal of unknown manifest versions.
struct SharedVaultChannel: Sendable {
    let store: SharedObjectStore
    let vault: UUID
    let limit: SyncBatchLimit
    /// Revisions below this epoch are never written (the vault was rotated past it).
    let epochFloor: UInt32
    let writable: Bool
    let location: String?

    init(store: SharedObjectStore, vault: UUID, limit: SyncBatchLimit, epochFloor: UInt32, writable: Bool,
         location: String? = nil) {
        self.store = store
        self.vault = vault
        let hard = SyncBatchLimit.standard
        self.limit = SyncBatchLimit(recordBytes: min(limit.recordBytes, hard.recordBytes),
                                    batchBytes: min(limit.batchBytes, hard.batchBytes),
                                    count: min(limit.count, hard.count))
        self.epochFloor = epochFloor
        self.writable = writable
        self.location = location
    }

    private func maxBytes(_ path: SyncObjectPath) -> Int {
        if case .manifest = path { return CloudManifest.maxBytes }
        return limit.recordBytes
    }

    /// Writes one immutable object. A same-name object must be byte-identical; nothing is ever overwritten.
    func publish(_ path: SyncObjectPath, _ data: Data) async throws {
        try validatePublication(path, data)
        if try await confirms(path, data) { return }
        try await store.create(path, data: data, validating: .unrestricted)
    }

    fileprivate func validatePublication(_ path: SyncObjectPath, _ data: Data) throws {
        guard writable else { throw VaultSyncError.restricted }
        guard SyncObjectPath(path: path.path) == path, !data.isEmpty else { throw VaultSyncError.record }
        guard data.count <= maxBytes(path) else { throw VaultSyncError.sizeLimit }
        switch path {
        case .manifest(let hash): _ = try CloudManifest.decode(data, hash: hash)
        case .revision(let epoch, _): guard epoch >= epochFloor else { throw VaultSyncError.record }
        case .external: break
        }
    }

    private func confirms(_ path: SyncObjectPath, _ data: Data) async throws -> Bool {
        guard let existing = try await store.find(path) else { return false }
        guard existing.path == path, existing.size == data.count,
              try await store.read(existing, limit: data.count) == data else { throw VaultSyncError.record }
        return true
    }

    /// Returns true if already listed. Otherwise checks there is capacity for a new immutable object.
    fileprivate func checkCapacity(_ path: SyncObjectPath, size: Int, forRemoval: Bool,
                                   fullInventory: [SharedObjectEntry]? = nil,
                                   validateAccount: SyncAccountValidation) async throws -> Bool {
        // As the only writer, the Owner can use a fresh full inventory for the cumulative limit.
        try validateAccount()
        let inventory: [SharedObjectEntry]
        if let fullInventory {
            inventory = fullInventory
        } else {
            let listing = try await store.list(since: nil)
            guard listing.isFullSnapshot else { throw VaultSyncError.record }
            inventory = listing.entries
        }
        try Task.checkCancellation()
        try validateAccount()
        if inventory.contains(where: { $0.path == path }) { return true }
        let capBytes = forRemoval ? limit.batchBytes : limit.batchBytes / 2
        let capCount = forRemoval ? limit.count : limit.count / 2
        guard inventory.count < capCount, size <= capBytes else { throw VaultSyncError.sizeLimit }
        var remaining = capBytes - size
        for item in inventory {
            guard item.size > 0, item.size <= maxBytes(item.path) else { throw VaultSyncError.record }
            guard item.size <= remaining else { throw VaultSyncError.sizeLimit }
            remaining -= item.size
        }
        return false
    }

    fileprivate func publishConfirmed(_ path: SyncObjectPath, _ data: Data, forRemoval: Bool,
                                      fullInventory: [SharedObjectEntry]?,
                                      validateAccount: SyncAccountValidation) async throws {
        try validatePublication(path, data)
        try Task.checkCancellation()
        try validateAccount()
        if try await confirms(path, data) { return }
        if try await checkCapacity(path, size: data.count, forRemoval: forRemoval, fullInventory: fullInventory,
                                   validateAccount: validateAccount) {
            guard try await confirms(path, data) else { throw VaultSyncError.record }
            return
        }
        try Task.checkCancellation()
        try validateAccount()
        try await store.create(path, data: data, validating: validateAccount)
        try Task.checkCancellation()
        try validateAccount()
        guard try await confirms(path, data) else { throw VaultSyncError.interrupted }
    }

    func external(_ id: String) async throws -> Data? {
        guard let entry = try await store.find(.external(id: id)) else { return nil }
        return try await read(entry)
    }

    private func read(_ entry: SharedObjectEntry) async throws -> Data {
        guard entry.size > 0 else { throw VaultSyncError.record }
        guard entry.size <= maxBytes(entry.path) else { throw VaultSyncError.sizeLimit }
        let data = try await store.read(entry, limit: maxBytes(entry.path))
        guard data.count == entry.size else { throw VaultSyncError.record }
        return data
    }

    func pull(since checkpoint: Data?) async throws -> SharedPull {
        let listing = try await store.list(since: checkpoint)
        guard listing.entries.count <= limit.count else { throw VaultSyncError.sizeLimit }
        var remaining = limit.batchBytes
        var result = SharedPull(checkpoint: listing.checkpoint, isFullSnapshot: listing.isFullSnapshot,
                                fullInventory: listing.isFullSnapshot ? listing.entries : nil)
        for entry in listing.entries {
            guard entry.size > 0 else { throw VaultSyncError.record }
            guard entry.size <= remaining else { throw VaultSyncError.sizeLimit }
            remaining -= entry.size
            let data = try await read(entry)
            switch entry.path {
            case .manifest(let hash): result.manifests.append(try CloudManifest.decode(data, hash: hash))
            case .revision(let epoch, let id):
                let ref = SyncRevisionRef(epoch: epoch, id: id)
                guard result.revisions[ref] == nil || result.revisions[ref] == data else { throw VaultSyncError.record }
                result.revisions[ref] = data
            case .external(let id):
                guard result.external[id] == nil || result.external[id] == data else { throw VaultSyncError.record }
                result.external[id] = data
            }
        }
        return result
    }
}

/// One durable in-flight object for a single Owner and cloud binding. The caller serializes its Owner operations.
struct SharedPublicationJournal: Sendable {
    enum Purpose: String, Codable, Sendable { case ordinary, removal }

    struct Pending: Codable, Equatable, Sendable {
        let path: String
        let ciphertext: Data
        let purpose: Purpose
    }

    private static let row = "pending"
    private let databaseURL: URL
    private let key: SymmetricKey
    private let vault: UUID
    private let location: String
    private let domain: String

    /// The database is dedicated to this shared vault's local publication and progress state.
    init(databaseURL: URL, key: SymmetricKey, vault: UUID, location: String, account: String) {
        self.databaseURL = databaseURL
        self.key = key
        self.vault = vault
        self.location = location
        domain = "shared-publication/1/\(vault.uuidString)/\(account.utf8.count):\(account)\(location)"
    }

    func stage(_ path: SyncObjectPath, ciphertext: Data, purpose: Purpose = .ordinary,
               using channel: SharedVaultChannel, validateAccount: SyncAccountValidation) async throws {
        guard channel.vault == vault, channel.location == location else { throw VaultSyncError.account }
        try Task.checkCancellation()
        try validateAccount()
        try channel.validatePublication(path, ciphertext)
        switch path {
        case .revision where purpose == .ordinary: break
        case .external(let id) where id.hasPrefix("dir-"):
            guard let seq = UInt64(id.dropFirst(4)), seq > 0, SharedDirectory.objectID(seq: seq) == id else {
                throw VaultSyncError.record
            }
        default: throw VaultSyncError.record
        }
        let pending = Pending(path: path.path, ciphertext: ciphertext, purpose: purpose)
        let db = try Database(databaseURL, create: true)
        if let existing = try load(db) {
            guard existing == pending else { throw VaultSyncError.interrupted }
            return
        }
        // Refuse a fresh over-budget write before it can occupy the slot needed for a removal.
        if try await channel.store.find(path) == nil {
            _ = try await channel.checkCapacity(path, size: ciphertext.count, forRemoval: purpose == .removal,
                                                validateAccount: validateAccount)
        }
        try db.transaction(account: validateAccount) {
            try Task.checkCancellation()
            try validateAccount()
            try stageLocal(pending, in: db)
        }
    }

    /// The local commit runs only after exact cloud readback and clears the journal in the same transaction.
    func flush(using channel: SharedVaultChannel, fullInventory: [SharedObjectEntry]? = nil,
               validateAccount: SyncAccountValidation,
               commit: (Database, Pending) throws -> Void) async throws -> Bool {
        guard channel.vault == vault, channel.location == location else { throw VaultSyncError.account }
        try Task.checkCancellation()
        try validateAccount()
        guard let pending = try load(Database(databaseURL, create: true)) else { return false }
        guard let path = SyncObjectPath(path: pending.path) else { throw VaultSyncError.record }
        try await channel.publishConfirmed(path, pending.ciphertext, forRemoval: pending.purpose == .removal,
                                           fullInventory: fullInventory, validateAccount: validateAccount)
        let db = try Database(databaseURL, create: true)
        return try db.transaction(account: validateAccount) {
            try Task.checkCancellation()
            try validateAccount()
            guard let current = try load(db) else { return false }
            guard current == pending else { throw VaultSyncError.interrupted }
            try commit(db, pending)
            try db.remove(Self.row)
            try Task.checkCancellation()
            return true
        }
    }

    /// Local preparation happens before the first network request. The product single-writer ledger
    /// checks its confirmed history budget in the same transaction.
    func stageLocal(_ pending: Pending, in db: Database) throws {
        if let existing = try load(db) {
            guard existing == pending else { throw VaultSyncError.interrupted }
            return
        }
        try db.put(Self.row, Cipher.seal(JSONEncoder().encode(pending), key: key, domain: domain))
    }

    func load(_ db: Database) throws -> Pending? {
        guard let sealed = try db.optional(Self.row) else { return nil }
        return try JSONDecoder().decode(Pending.self, from: Cipher.open(sealed, key: key, domain: domain))
    }
}
