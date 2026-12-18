import Foundation
import CryptoKit

/// Durable Viewer progress for one account, location, vault and device identity.
struct SharedViewerCache: Sendable {
    struct Cursor: Equatable, Sendable {
        fileprivate let generation: UUID?
        let checkpoint: Data?
    }

    enum Access: Equatable, Sendable {
        case pendingApproval, removed, available([Revision])
    }

    private struct State: Codable {
        var generation: UUID?
        var checkpoint: Data?
        var trust: SharedTrust
        var approved = false
        var objects: [String: Data] = [:]
        // Survives an explicit cache clear until the next verified download restores the ciphertext.
        var clearedRevisionHashes: [String: Data]?
    }

    private static let row = "shared-viewer"
    private let url: URL
    private let key: SymmetricKey
    private let location: String
    private let invite: SharedInvite
    private let identity: SharedDevicePublicKeys
    private let domain: String
    private let registered: Bool

    init(databaseURL: URL, key: SymmetricKey, account: String, location: String,
         invite: SharedInvite, identity: SharedDevicePublicKeys, registered: Bool = false) {
        self.registered = registered
        url = databaseURL
        self.key = key
        self.location = location
        self.invite = invite
        self.identity = identity
        domain = "shared-viewer/1/\(invite.vaultID)/\(identity.fingerprint)/\(account.utf8.count):\(account)\(location)"
    }

    func initialize(in db: Database, trust: SharedTrust) throws {
        guard try db.optional(Self.row) == nil else { throw VaultError.changed }
        guard trust.invite == invite, trust.seq == 1 else { throw SharedVaultError.directoryChain }
        var state = State(trust: trust)
        try save(&state, in: db)
    }

    func cursor() throws -> Cursor {
        cursor(for: try load(Database(url, create: !registered)))
    }

    func clearCache() throws {
        let db = try Database(url, create: !registered)
        try db.transaction {
            var state = try load(db)
            var hashes = state.clearedRevisionHashes ?? [:]
            for (path, data) in state.objects where !path.hasPrefix("ext/") {
                hashes[path] = Data(SHA256.hash(data: data))
            }
            state.clearedRevisionHashes = hashes
            state.objects.removeAll()
            state.checkpoint = nil
            try save(&state, in: db)
        }
    }

    func refresh(using channel: SharedVaultChannel, device: SharedDeviceIdentity,
                 validateAccount: SyncAccountValidation) async throws -> Access {
        guard channel.vault == invite.vaultID, channel.location == location, device.publicKeys == identity
        else { throw VaultSyncError.account }
        try Task.checkCancellation()
        try validateAccount()
        let previous = try cursor()
        let pull = try await channel.pull(since: previous.checkpoint)
        return try apply(pull, since: previous, device: device, validateAccount: validateAccount)
    }

    /// Commits an authenticated pull as one unit. Failed or outdated pulls leave the previous cursor intact.
    func apply(_ pull: SharedPull, since expected: Cursor, device: SharedDeviceIdentity,
               validateAccount: SyncAccountValidation) throws -> Access {
        guard device.publicKeys == identity else { throw VaultSyncError.account }
        try Task.checkCancellation()
        try validateAccount()
        let db = try Database(url, create: !registered)
        return try db.transaction(account: validateAccount) {
            var state = try load(db)
            guard expected == cursor(for: state) else { throw VaultSyncError.interrupted }
            guard pull.manifests.isEmpty else { throw VaultSyncError.record }
            var objects = expected.checkpoint == nil || pull.isFullSnapshot ? [:] : state.objects
            for (id, data) in pull.external {
                try merge(data, at: SyncObjectPath.external(id: id).path, into: &objects)
            }
            for (ref, data) in pull.revisions {
                try merge(data, at: SyncObjectPath.revision(epoch: ref.epoch, id: ref.id).path, into: &objects)
            }
            let limit = SyncBatchLimit.standard
            guard objects.count <= limit.count, objects.values.reduce(0, { $0 + $1.count }) <= limit.batchBytes
            else { throw VaultSyncError.sizeLimit }

            let directoryObjects = objects.filter { $0.key.hasPrefix("ext/") }
            let decoded = try directoryObjects.mapValues(SharedDirectory.decode)
            let directories = Array(decoded.values)
            var trust = SharedTrust(invite: invite)
            guard let snapshot = try trust.accept(directories) else {
                throw state.trust.seq == 0 ? SharedVaultError.directoryChain : .directoryRollback
            }
            for directory in snapshot.all {
                let path = SyncObjectPath.external(id: SharedDirectory.objectID(seq: directory.seq)).path
                guard decoded[path] == directory.directory else { throw VaultSyncError.record }
            }
            guard trust.seq >= state.trust.seq else { throw SharedVaultError.directoryRollback }
            if state.trust.seq > 0 {
                guard snapshot.all.contains(where: { $0.seq == state.trust.seq && $0.hash == state.trust.head })
                else { throw SharedVaultError.directoryFork }
            }
            if pull.isFullSnapshot && expected.checkpoint != nil {
                guard state.objects.allSatisfy({ objects[$0.key] == $0.value }) else {
                    throw VaultSyncError.record
                }
            }
            state.trust = trust

            let access: Access
            if snapshot.verified.member(identity.deviceID) != nil {
                guard matchesIdentity(snapshot.verified) else { throw SharedVaultError.roleDenied }
                if let hashes = state.clearedRevisionHashes {
                    for (path, hash) in hashes {
                        guard let data = objects[path], Data(SHA256.hash(data: data)) == hash else {
                            throw VaultSyncError.record
                        }
                    }
                }
                var viewer = SharedVaultMember(invite: invite, device: device)
                try viewer.accept(directories)
                var history = History()
                for (path, data) in objects where !path.hasPrefix("ext/") {
                    try Task.checkCancellation()
                    guard case .revision(let epoch, let id) = SyncObjectPath(path: path) else {
                        throw VaultSyncError.record
                    }
                    try history.insert(viewer.open(data, epoch: epoch, id: id))
                }
                try history.validate()
                state.approved = true
                state.clearedRevisionHashes = nil
                state.objects = objects
                state.checkpoint = pull.checkpoint
                // Verify the complete graph, then expose only the note bodies supported by the product.
                access = .available(history.visibleHeads().filter { $0.value?.kind == .sharedNote })
            } else {
                state.approved = state.approved || snapshot.all.contains(where: matchesIdentity)
                state.objects.merge(directoryObjects) { _, new in new }
                access = state.approved ? .removed : .pendingApproval
            }
            try save(&state, in: db)
            try Task.checkCancellation()
            return access
        }
    }

    private func matchesIdentity(_ directory: VerifiedDirectory) -> Bool {
        guard let member = directory.member(identity.deviceID) else { return false }
        return member.role == .viewer && member.encryption == identity.encryption && member.signing == identity.signing
    }

    private func cursor(for state: State) -> Cursor {
        Cursor(generation: state.generation, checkpoint: state.checkpoint)
    }

    private func load(_ db: Database) throws -> State {
        guard let sealed = try db.optional(Self.row) else {
            guard !registered else { throw VaultError.invalid }
            return State(trust: SharedTrust(invite: invite))
        }
        let state = try JSONDecoder().decode(State.self, from: Cipher.open(sealed, key: key, domain: domain))
        guard state.trust.invite == invite else { throw VaultSyncError.account }
        return state
    }

    private func save(_ state: inout State, in db: Database) throws {
        state.generation = UUID()
        let encoded = try JSONEncoder().encode(state)
        try db.put(Self.row, Cipher.seal(encoded, key: key, domain: domain))
    }

    private func merge(_ data: Data, at path: String, into objects: inout [String: Data]) throws {
        guard !data.isEmpty else { throw VaultSyncError.record }
        guard data.count <= SyncBatchLimit.standard.recordBytes else { throw VaultSyncError.sizeLimit }
        guard objects[path] == nil || objects[path] == data else { throw VaultSyncError.record }
        objects[path] = data
    }
}
