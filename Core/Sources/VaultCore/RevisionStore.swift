import CryptoKit
import Foundation

public struct VaultContents: Sendable {
    public let heads: [Revision]
    public enum CredentialRefresh: Sendable { case current, suspended, failed }
    public let credentialRefresh: CredentialRefresh
    public let deletedTitles: [UUID:String]
    public let unreadableRevisions: Int
    public let unavailableRevisions: Int
    public let unverifiedInventory: Bool
}

private struct RevisionDamage {
    var count = 0
    var items = Set<UUID>()
    var unknownOwner = false
    var unverifiedInventory = false

    func affects(_ item: UUID) -> Bool { unknownOwner || items.contains(item) }
}

extension VaultStore {
    // MARK: Authenticated storage

    private func revisionDomain(_ id: String, box: Box) -> String {
        "revision/1/" + box.id.uuidString + "/" + id
    }
    private func sealRevision(_ revision: Revision, box: Box, key: SymmetricKey) throws -> Data {
        var clear = try revision.unavailablePayload ?? JSONEncoder().encode(revision)
        defer { clear.resetBytes(in: clear.indices) }
        return try Cipher.seal(clear, key: key, domain: revisionDomain(revision.id.uuidString, box: box))
    }

    /// One authenticated snapshot covers all revisions, including tombstones and offline writes.
    private func inventoryDomain(_ box: Box) -> String { "revision-inventory/1/" + box.id.uuidString }

    private func inventory(_ db: Database, box: Box, key: SymmetricKey) throws -> [UUID: UUID] {
        guard let sealed = try db.localBlob("revision_inventory") else { throw VaultError.invalid }
        var clear = try Cipher.open(sealed, key: key, domain: inventoryDomain(box))
        defer { clear.resetBytes(in: clear.indices) }
        return try JSONDecoder().decode([UUID: UUID].self, from: clear)
    }

    /// Only publish creates a new inventory. All other writes extend the authenticated snapshot.
    func withRevisionBatch<T>(in db: Database, box: Box, key: SymmetricKey, creating: Bool = false,
                              _ action: (_ write: (Revision, Data?) throws -> Void) throws -> T) throws -> T {
        try db.requireTransaction()
        var owners = creating ? [:] : try inventory(db, box: box, key: key)
        let initialCount = owners.count
        let result = try action { revision, original in
            try Task.checkCancellation()
            guard owners.updateValue(revision.item, forKey: revision.id) == nil else { throw VaultError.invalid }
            try db.put(revision.id.uuidString, original ?? sealRevision(revision, box: box, key: key))
        }
        if creating || owners.count != initialCount {
            try Task.checkCancellation()
            var clear = try JSONEncoder().encode(owners)
            defer { clear.resetBytes(in: clear.indices) }
            try db.setLocalBlob("revision_inventory", Cipher.seal(clear, key: key, domain: inventoryDomain(box)))
            // A rollback costs at most one redundant recheck after this actor turn.
            revisionEpoch = UUID()
        }
        return result
    }

    func encodeRevision(_ revision: Revision, in db: Database, box: Box, key: SymmetricKey) throws {
        try withRevisionBatch(in: db, box: box, key: key) { try $0(revision, nil) }
    }

    func history(_ db: Database, _ box: Box, _ key: SymmetricKey) throws -> History {
        try validatedHistory(db, box, key).graph
    }

    /// Keep the original ciphertext for upload without rereading the database after validation.
    func validatedHistory(_ db: Database, _ box: Box, _ key: SymmetricKey,
                          collect: (UUID, Data) throws -> Void = { _, _ in }) throws -> (graph: History, order: [UUID]) {
        var graph = History()
        _ = try readAuthenticatedRevisions(db, box: box, key: key, allowPartial: false) { revision, data in
            try graph.insert(revision)
            try collect(revision.id, data)
        }
        return try (graph, graph.validatedOrder())
    }

    func decodeRevision(_ id: String, _ data: Data, box: Box, key: SymmetricKey) throws -> Revision {
        guard !data.isEmpty else { throw VaultError.invalid }
        var clear = try Cipher.open(data, key: key, domain: revisionDomain(id, box: box))
        defer { clear.resetBytes(in: clear.indices) }
        let revision = try Revision.authenticated(clear)
        guard revision.id.uuidString == id else { throw VaultError.invalid }
        return revision
    }

    // MARK: Read and recover

    public func heads(_ s: Session) throws -> [Revision] {
        let vek = try key(s)
        return try history(Database(url(s.box.name)), s.box, vek).visibleHeads()
    }
    /// Verified rows can be browsed in isolation only when their complete membership is known.
    private func readAuthenticatedRevisions(_ db: Database, box: Box, key: SymmetricKey, allowPartial: Bool,
                                            visit: (Revision, Data) throws -> Void) throws -> RevisionDamage {
        try db.readSnapshot {
            var damage = RevisionDamage()
            var owners: [UUID: UUID]
            do { owners = try inventory(db, box: box, key: key) }
            catch {
                guard allowPartial else { throw error }
                return RevisionDamage(count: 1, unknownOwner: true, unverifiedInventory: true)
            }
            // Sync metadata can veto an incomplete snapshot, never authorize a revision.
            if let bytes = try db.cloudState(), let state = try? JSONDecoder().decode(SyncState.self, from: bytes),
               !state.confirmed.isSubset(of: owners.keys) {
                guard allowPartial else { throw VaultError.invalid }
                return RevisionDamage(count: owners.count + state.confirmed.subtracting(owners.keys).count,
                                      unknownOwner: true)
            }
            try db.revisions { id, data in
                let owner = UUID(uuidString: id).flatMap { owners.removeValue(forKey: $0) }
                let revision: Revision
                do {
                    revision = try decodeRevision(id, data, box: box, key: key)
                    guard revision.item == owner else { throw VaultError.invalid }
                } catch {
                    guard allowPartial else { throw error }
                    damage.count += 1
                    if let owner { damage.items.insert(owner) } else { damage.unknownOwner = true }
                    return
                }
                try visit(revision, data)
            }
            if !owners.isEmpty {
                guard allowPartial else { throw VaultError.invalid }
                damage.count += owners.count
                damage.items.formUnion(owners.values)
            }
            return damage
        }
    }

    // A background vault refreshes its projections without handing plaintext entries to the window.
    public func refreshCredentialIndex(_ s: Session) -> VaultContents.CredentialRefresh {
        do {
            try refreshPublishedCredentials(s)
            return .current
        } catch {
            return (try? provider?.isSuspended(s.box)) == true ? .suspended : .failed
        }
    }

    public func contents(_ s: Session) throws -> VaultContents {
        let vek = try key(s)
        let refresh = refreshCredentialIndex(s)
        let db = try Database(url(s.box.name))
        var items: [UUID: [Revision]] = [:]
        var unavailable = 0
        let damage = try readAuthenticatedRevisions(db, box: s.box, key: vek, allowPartial: true) { revision, _ in
            items[revision.item, default: []].append(revision)
        }
        var heads: [Revision] = []
        var deletedTitles: [UUID:String] = [:]
        var damaged = damage.count
        for (item, revisions) in items {
            guard !damage.affects(item) else {
                damaged += revisions.count
                continue
            }
            do {
                var history = History()
                for revision in revisions { try history.insert(revision) }
                try history.validate()
                if !history.unavailableItems.isEmpty {
                    unavailable += history.byID.values.filter(\.isUnavailable).count
                    continue
                }
                guard history.sharedAdministrationItems.isEmpty else { continue }
                let tips = history.heads()
                heads += tips
                if tips.allSatisfy({ $0.value == nil }) {
                    let titles = history.deletedTitles()
                    deletedTitles[item] = tips.lazy.compactMap { titles[$0.id] }.first
                }
            }
            catch { damaged += revisions.count }
        }
        return VaultContents(heads: heads, credentialRefresh: refresh, deletedTitles: deletedTitles,
                             unreadableRevisions: damaged + unavailable, unavailableRevisions: unavailable,
                             unverifiedInventory: damage.unverifiedInventory)
    }
    public func versions(of item: UUID, session: Session) throws -> [RevisionSummary] {
        let vek = try key(session)
        var graph = History()
        let damage = try readAuthenticatedRevisions(Database(url(session.box.name)), box: session.box, key: vek, allowPartial: true) { revision, _ in
            if revision.item == item { try graph.insert(revision) }
        }
        guard !damage.affects(item) else { throw VaultError.invalid }
        try graph.validate()
        guard graph.unavailableItems.isEmpty else { throw VaultError.version }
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
                                                 isDeleted: revision.value == nil, isHead: tips.contains(id),
                                                 environmentRestrictions: revision.value?.environmentRestrictions))
                for parent in revision.parents {
                    childCount[parent, default: 0] -= 1
                    if childCount[parent] == 0 { next.append(parent) }
                }
            }
            layer = next
        }
        return summaries
    }

    // MARK: Write

    public func restoreVersion(_ version: UUID, of item: UUID, currentHeads: Set<UUID>,
                               keepingDeletion: Bool = false, session: Session) throws {
        try commitRevision(item: item, parents: currentHeads, session: session) { graph in
            guard let selected = graph.byID[version], selected.item == item, !currentHeads.isEmpty else {
                throw VaultError.invalid
            }
            if keepingDeletion {
                guard selected.value == nil, currentHeads.count > 1, currentHeads.contains(version) else {
                    throw VaultError.invalid
                }
                return nil
            }
            guard let entry = selected.value else { throw VaultError.invalid }
            return entry
        }
    }

    public func save(_ value: Entry?, item: UUID, parents: Set<UUID>, session: Session) throws {
        try commitRevision(item: item, parents: parents, session: session) { _ in value }
    }

    // Resolve the user's selection and validate the current heads in the same transaction.
    private func commitRevision(item: UUID, parents: Set<UUID>, session s: Session,
                                resolve: (History) throws -> Entry?) throws {
        let vek = try key(s)
        let db = try Database(url(s.box.name))
        try db.transaction {
            var graph = try history(db, s.box, vek)
            guard !graph.unavailableItems.contains(item) else { throw VaultError.version }
            let value = try resolve(graph)
            guard !SharedAdminKey.isReserved(value), !graph.sharedAdministrationItems.contains(item) else { throw VaultError.invalid }
            let heads = graph.heads().filter { $0.item == item }
            guard Set(heads.map(\.id)) == parents else { throw VaultError.changed }
            guard value != nil || !parents.isEmpty else { throw VaultError.invalid }
            let r = Revision(id: UUID(), item: item, parents: parents, value: value, createdAt: Date())
            try graph.insert(r)
            try encodeRevision(r, in: db, box: s.box, key: vek)
            try updateSyncSummary(graph, in: db)
            // The provider has a separate database. Invalidate only after staging all vault writes.
            try provider?.invalidate(s.box, items: [item], committed: Set(graph.byID.keys).subtracting([r.id]))
        }
    }
}
