import CryptoKit
import Foundation

// Only the wire format holds the unwrapped key as Data. Do not retain it in a preview.
private struct Archive: Codable {
    let exportedAt: Date?
    let version: Int
    let box: Box
    var vek: Data
    let revisions: [Revision]
    let unavailable: [Data]?
}

enum BackupArchive {
    private static let domain = "zvbackup/1"

    static func seal(box: Box, key: SymmetricKey, history: History, exportedAt: Date, password: String) throws -> Data {
        // A reader that only understands editable revisions must reject the whole backup.
        let unavailable = history.byID.values.compactMap(\.unavailablePayload)
        var archive = Archive(exportedAt: exportedAt, version: unavailable.isEmpty ? 1 : 2, box: box,
                              vek: key.withUnsafeBytes { Data($0) },
                              revisions: history.byID.values.filter { !$0.isUnavailable },
                              unavailable: unavailable.isEmpty ? nil : unavailable)
        defer { archive.vek.resetBytes(in: archive.vek.indices) }
        var clear = try JSONEncoder().encode(archive)
        defer { clear.resetBytes(in: clear.indices) }
        let envelope = try Envelope(clear, password: password, domain: domain)
        let data = try JSONEncoder().encode(envelope)
        guard data.count <= VaultStore.archiveLimit else { throw VaultError.backupSizeLimit }
        return data
    }

    static func open(_ data: Data, password: String, asCopy: Bool) throws -> PendingRestore {
        guard data.count <= VaultStore.archiveLimit else { throw VaultError.backupSizeLimit }
        let envelope = try JSONDecoder().decode(Envelope.self, from: data)
        var clear = try envelope.open(password: password, domain: domain)
        defer { clear.resetBytes(in: clear.indices) }
        var archive = try JSONDecoder().decode(Archive.self, from: clear)
        defer { archive.vek.resetBytes(in: archive.vek.indices) }
        switch archive.version {
        case 1 where archive.unavailable == nil, 2 where archive.unavailable?.isEmpty == false: break
        default: throw VaultError.version
        }
        guard archive.vek.count == 32, try VaultName.display(archive.box.name) == archive.box.name else { throw VaultError.invalid }
        var history = History()
        for revision in archive.revisions {
            try Task.checkCancellation()
            try history.insert(revision)
        }
        for bytes in archive.unavailable ?? [] {
            try Task.checkCancellation()
            let revision = try Revision.authenticated(bytes)
            guard revision.isUnavailable else { throw VaultError.invalid }
            try history.insert(revision)
        }
        try history.validate()
        return try PendingRestore(box: archive.box, exportedAt: archive.exportedAt, history: history,
                                  sourceKey: asCopy ? nil : SessionKey(SymmetricKey(data: archive.vek)))
    }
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
    public var hasChanges: Bool { addedRevisions != 0 }
    public let addedRevisions: Int
    public let existingRevisions: Int
    public let incomingDeletions: Int
    public let unavailableRevisions: Int
    public let conflicts: Int
    let archive: UUID
    fileprivate let localRevisionIDs: Set<UUID>
    fileprivate let session: UUID?
}

struct PendingRestore {
    let id = UUID()
    let box: Box
    let exportedAt: Date?
    let history: History
    // Explicitly restoring a copy never needs the original VEK.
    let sourceKey: SessionKey?

    func independentCopy() -> PendingRestore {
        PendingRestore(box: box, exportedAt: exportedAt, history: history, sourceKey: nil)
    }

    func plan(_ route: RestorePreview.Route, local: History = History(), session: UUID? = nil) throws -> RestorePlan {
        var merged = local
        var imported: [Revision] = []
        for revision in history.byID.values {
            try Task.checkCancellation()
            if try merged.insert(revision) { imported.append(revision) }
        }
        let heads = Dictionary(grouping: merged.heads(), by: \.item)
        try local.validateMergeVisibility(imported)
        let changes: [RestorePreview.Change]
        if case .unlock = route {
            changes = []
        } else {
            let localItems = Set(local.byID.values.map(\.item))
            let deletedTitles = merged.deletedTitles()
            let changedItems = Set(imported.map(\.item))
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
        try Task.checkCancellation()
        let preview = RestorePreview(name: box.name, sourceID: box.id, exportedAt: exportedAt,
                                     changes: changes, route: route, addedRevisions: imported.count,
                                     existingRevisions: history.byID.count - imported.count,
                                     incomingDeletions: imported.filter { $0.value == nil && !$0.isUnavailable }.count,
                                     unavailableRevisions: imported.filter(\.isUnavailable).count,
                                     conflicts: heads.values.filter { $0.count > 1 }.count,
                                     archive: id, localRevisionIDs: Set(local.byID.keys), session: session)
        return RestorePlan(preview: preview, revisions: imported)
    }
}

/// Keep decrypted revisions inside the store. Only the preview crosses the UI boundary.
struct RestorePlan {
    let preview: RestorePreview
    let revisions: [Revision]

    func applyMerge(_ write: (Revision) throws -> Void) throws -> Set<UUID> {
        var changed = Set<UUID>()
        for revision in revisions {
            try Task.checkCancellation()
            try write(revision)
            changed.insert(revision.item)
        }
        try Task.checkCancellation()
        return changed
    }
}
