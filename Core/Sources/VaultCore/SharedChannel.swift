import Foundation

/// A shared vault location another account (or this one) made available. `location` is backend-specific and opaque.
public struct SharedVaultRef: Equatable, Sendable {
    public let id: UUID
    public let location: String
    public let writable: Bool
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
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data)
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry?
    func create(_ path: SyncObjectPath, data: Data) async throws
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

    private func maxBytes(_ path: SyncObjectPath) -> Int {
        if case .manifest = path { return CloudManifest.maxBytes }
        return limit.recordBytes
    }

    /// Writes one immutable object. A same-name object must be byte-identical; nothing is ever overwritten.
    func publish(_ path: SyncObjectPath, _ data: Data) async throws {
        guard writable else { throw VaultSyncError.restricted }
        guard !data.isEmpty else { throw VaultSyncError.record }
        guard data.count <= maxBytes(path) else { throw VaultSyncError.sizeLimit }
        switch path {
        case .manifest(let hash): _ = try CloudManifest.decode(data, hash: hash)
        case .revision(let epoch, _): guard epoch >= epochFloor else { throw VaultSyncError.record }
        case .external: break
        }
        if let existing = try await store.find(path) {
            guard try await store.read(existing, limit: data.count) == data else { throw VaultSyncError.record }
            return
        }
        try await store.create(path, data: data)
    }

    func external(_ id: String) async throws -> Data? {
        guard let entry = try await store.find(.external(id: id)) else { return nil }
        return try await read(entry)
    }

    private func read(_ entry: SharedObjectEntry) async throws -> Data {
        guard entry.size <= maxBytes(entry.path) else { throw VaultSyncError.sizeLimit }
        let data = try await store.read(entry, limit: maxBytes(entry.path))
        guard !data.isEmpty else { throw VaultSyncError.record }
        return data
    }

    func pull(since checkpoint: Data?) async throws -> SharedPull {
        let listing = try await store.list(since: checkpoint)
        guard listing.entries.count <= limit.count else { throw VaultSyncError.sizeLimit }
        var total = 0
        var result = SharedPull(checkpoint: listing.checkpoint)
        for entry in listing.entries {
            total += entry.size
            guard total <= limit.batchBytes else { throw VaultSyncError.sizeLimit }
            let data = try await read(entry)
            switch entry.path {
            case .manifest(let hash): result.manifests.append(try CloudManifest.decode(data, hash: hash))
            case .revision(let epoch, let id):
                let ref = SyncRevisionRef(epoch: epoch, id: id)
                guard result.revisions[ref] == nil || result.revisions[ref] == data else { throw VaultSyncError.record }
                result.revisions[ref] = data
            case .external(let id): result.external[id] = data
            }
        }
        return result
    }
}
