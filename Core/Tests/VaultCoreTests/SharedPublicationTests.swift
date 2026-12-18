import CryptoKit
import XCTest
import os
@testable import VaultCore

actor PublicationObjects: SharedObjectStore {
    private var objects: [String: Data]
    private var loseResponse: Bool
    private(set) var writes = 0
    private(set) var listings = 0
    private var preparingWrite: AsyncStream<Void>.Continuation?
    private var resumeWrite: CheckedContinuation<Void, Never>?

    func pauseNextCreate() -> AsyncStream<Void> {
        let (stream, continuation) = AsyncStream<Void>.makeStream()
        preparingWrite = continuation
        return stream
    }

    func releaseCreate() {
        resumeWrite?.resume()
        resumeWrite = nil
    }

    init(objects: [String: Data] = [:], loseResponse: Bool = false) {
        self.objects = objects
        self.loseResponse = loseResponse
    }

    func loseNextResponse() { loseResponse = true }

    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        listings += 1
        let entries = try objects.map { name, data in
            SharedObjectEntry(path: try XCTUnwrap(SyncObjectPath(path: name)), size: data.count, handle: name)
        }
        return (entries, Data(), true)
    }

    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data {
        let data = try XCTUnwrap(objects[entry.handle])
        guard data.count <= limit else { throw VaultSyncError.sizeLimit }
        return data
    }

    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? {
        objects[path.path].map { SharedObjectEntry(path: path, size: $0.count, handle: path.path) }
    }

    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) async throws {
        if let signal = preparingWrite {
            preparingWrite = nil
            await withCheckedContinuation { continuation in
                resumeWrite = continuation
                signal.yield(())
                signal.finish()
            }
        }
        try session()
        guard objects[path.path] == nil else { throw VaultSyncError.record }
        objects[path.path] = data
        writes += 1
        if loseResponse {
            loseResponse = false
            throw VaultSyncError.interrupted
        }
    }
}

final class SharedPublicationTests: XCTestCase {
    private let vault = UUID()
    private let key = SymmetricKey(size: .bits256)
    private let location = "synthetic-zone"
    private let account = "synthetic-account"
    private let checkAccount = SyncAccountValidation.unrestricted

    private func withDatabase(_ run: (URL) async throws -> Void) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await run(directory.appendingPathComponent("publication.sqlite"))
    }

    private func journal(_ file: URL) -> SharedPublicationJournal {
        SharedPublicationJournal(databaseURL: file, key: key, vault: vault, location: location, account: account)
    }

    private func channel(_ store: SharedObjectStore, limit: SyncBatchLimit = .standard,
                         location: String? = nil) -> SharedVaultChannel {
        SharedVaultChannel(store: store, vault: vault, limit: limit, epochFloor: 0, writable: true,
                           location: location ?? self.location)
    }

    private func directory(_ seq: UInt64) -> SyncObjectPath {
        .external(id: SharedDirectory.objectID(seq: seq))
    }

    func testReadbackAfterLostResponseAndLocalRollback() async throws {
        try await withDatabase { file in
            let store = PublicationObjects(loseResponse: true)
            let shared = channel(store)
            let path = directory(1)
            let ciphertext = Data([1, 2, 3])
            try await journal(file).stage(path, ciphertext: ciphertext, using: shared, validateAccount: checkAccount)
            do {
                _ = try await journal(file).flush(using: shared, validateAccount: checkAccount) { _, _ in
                    XCTFail("A lost response did not confirm publication")
                }
                XCTFail("Expected transport interruption")
            } catch VaultSyncError.interrupted {}
            do {
                _ = try await journal(file).flush(using: shared, validateAccount: checkAccount) { db, pending in
                    XCTAssertEqual(pending.path, path.path)
                    XCTAssertEqual(pending.ciphertext, ciphertext)
                    try db.put("progress", ciphertext)
                    throw VaultSyncError.interrupted
                }
                XCTFail("Expected local interruption")
            } catch VaultSyncError.interrupted {}
            XCTAssertNil(try Database(file).optional("progress"))

            let accountCurrent = OSAllocatedUnfairLock(initialState: true)
            do {
                _ = try await journal(file).flush(using: shared, validateAccount: SyncAccountValidation { publish in
                    try accountCurrent.withLockUnchecked { current in
                        guard current else { throw VaultSyncError.account }
                        try publish()
                    }
                }) { db, pending in
                    try db.put("progress", pending.ciphertext)
                    accountCurrent.withLock { $0 = false }
                }
                XCTFail("Expected the old account transaction to roll back")
            } catch VaultSyncError.account {}
            XCTAssertNil(try Database(file).optional("progress"))

            let committed = try await journal(file).flush(using: shared, validateAccount: checkAccount) { db, pending in
                try db.put("progress", pending.ciphertext)
            }
            let drained = try await journal(file).flush(using: shared, validateAccount: checkAccount) { _, _ in
                XCTFail("A completed publication cannot be committed twice")
            }
            let writes = await store.writes
            XCTAssertTrue(committed)
            XCTAssertFalse(drained)
            XCTAssertEqual(try Database(file).read("progress"), ciphertext)
            XCTAssertEqual(writes, 1)
        }
    }

    func testDifferentRemoteBytesKeepTheOriginalPendingAndRejectOtherLocation() async throws {
        try await withDatabase { file in
            let path = directory(1)
            let store = PublicationObjects(objects: [path.path: Data([1])])
            let shared = channel(store)
            try await journal(file).stage(path, ciphertext: Data([2]), using: shared, validateAccount: checkAccount)
            do {
                let other = channel(store, location: "another-zone")
                _ = try await journal(file).flush(using: other, validateAccount: checkAccount) { _, _ in
                    XCTFail("An unbound location cannot confirm publication")
                }
                XCTFail("Expected binding failure")
            } catch VaultSyncError.account {}
            do {
                _ = try await journal(file).flush(using: shared, validateAccount: checkAccount) { _, _ in
                    XCTFail("Different bytes cannot confirm publication")
                }
                XCTFail("Expected immutable conflict")
            } catch VaultSyncError.record {}
            do {
                try await journal(file).stage(path, ciphertext: Data([1]), using: shared, validateAccount: checkAccount)
                XCTFail("A different payload cannot replace the pending publication")
            } catch VaultSyncError.interrupted {}
            let writes = await store.writes
            XCTAssertEqual(writes, 0)
        }
    }

    func testByteAndObjectLimitsReserveRoomForRemoval() async throws {
        let ordinary = SyncObjectPath.revision(epoch: 0, id: UUID())
        for limit in [SyncBatchLimit(recordBytes: 8, batchBytes: 12, count: 8),
                      SyncBatchLimit(recordBytes: 8, batchBytes: 32, count: 2)] {
            try await withDatabase { file in
                let store = PublicationObjects(objects: [directory(1).path: Data(repeating: 1, count: 6)])
                let shared = channel(store, limit: limit)
                let publication = journal(file)
                do {
                    try await publication.stage(ordinary, ciphertext: Data([2]), using: shared,
                                                validateAccount: checkAccount)
                    XCTFail("Expected ordinary publication to stop at half the hard limit")
                } catch VaultSyncError.sizeLimit {}

                try await publication.stage(directory(2), ciphertext: Data(repeating: 3, count: 6), purpose: .removal,
                                            using: shared, validateAccount: checkAccount)
                let committed = try await publication.flush(using: shared, validateAccount: checkAccount) { _, _ in }
                XCTAssertTrue(committed)
                let pull = try await shared.pull(since: nil)
                XCTAssertEqual(pull.external.count, 2)
                do {
                    try await publication.stage(directory(3), ciphertext: Data([4]), purpose: .removal,
                                                using: shared, validateAccount: checkAccount)
                    XCTFail("Expected removal publication to stop at the hard limit")
                } catch VaultSyncError.sizeLimit {}
                let writes = await store.writes
                XCTAssertEqual(writes, 1)
            }
        }
    }

    func testOwnerUsesVerifiedInventoryOnceAndPreservesCapacityForRemoval() async throws {
        let ciphertext = Data([2])
        for limit in [2, 4] {
            try await withDatabase { file in
                let store = PublicationObjects(objects: [directory(1).path: Data([1])])
                let channel = channel(store, limit: SyncBatchLimit(recordBytes: 8, batchBytes: 16, count: limit))
                let publication = journal(file)
                let pending = SharedPublicationJournal.Pending(path: directory(2).path, ciphertext: ciphertext, purpose: .ordinary)
                let db = try Database(file, create: true)
                try publication.stageLocal(pending, in: db)
                let pull = try await channel.pull(since: nil)
                do {
                    _ = try await publication.flush(using: channel, fullInventory: pull.fullInventory, validateAccount: checkAccount) { _, _ in }
                    XCTAssertEqual(limit, 4)
                } catch VaultSyncError.sizeLimit {
                    XCTAssertEqual(limit, 2)
                    XCTAssertEqual(try publication.load(db), pending)
                }
                let listings = await store.listings
                let writes = await store.writes
                XCTAssertEqual(listings, 1)
                XCTAssertEqual(writes, limit == 4 ? 1 : 0)
            }
        }
    }

    func testVerifiedFullJoinAndRemovalAtOrdinaryBudget() async throws {
        try await withDatabase { file in
            let admin = SharedAdminKey(vaultID: vault)
            let first = SharedDeviceIdentity()
            let remaining = SharedDeviceIdentity()
            var (owner, genesis) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
            let approved = try owner.add(first.publicKeys)
            let another = try owner.add(remaining.publicKeys)
            let note = try owner.copyNote(Entry(kind: .sharedNote, title: "Synthetic", secret: "Body"))
            let sealed = try owner.seal(note)
            let store = PublicationObjects(objects: [
                directory(1).path: try genesis.encoded(),
                directory(2).path: try approved.encoded(),
                directory(3).path: try another.encoded(),
                SyncObjectPath.revision(epoch: sealed.epoch, id: note.id).path: sealed.data
            ])
            let limit = SyncBatchLimit(recordBytes: 16_384, batchBytes: 65_536, count: 8)
            let shared = channel(store, limit: limit)
            let readOnly = SharedVaultChannel(store: store, vault: vault, limit: limit, epochFloor: 0,
                                             writable: false, location: location)
            let viewerCache = SharedViewerCache(databaseURL: file.deletingLastPathComponent().appendingPathComponent("viewer.sqlite"),
                                               key: key, account: account, location: location, invite: admin.invite,
                                               identity: remaining.publicKeys)
            let joined = try await viewerCache.refresh(using: readOnly, device: remaining, validateAccount: checkAccount)
            XCTAssertEqual(joined, .available([note]))

            let journal = journal(file)
            var candidate = owner
            let rotation = try candidate.remove([first.deviceID])
            try await journal.stage(directory(candidate.seq), ciphertext: rotation.directory.encoded(), purpose: .removal,
                                    using: shared, validateAccount: checkAccount)
            XCTAssertEqual(owner.epoch, sealed.epoch)
            let confirmed = try await journal.flush(using: shared, validateAccount: checkAccount) { _, _ in }
            XCTAssertTrue(confirmed)
            owner = candidate
            XCTAssertEqual(owner.epoch, sealed.epoch + 1)
            let refreshed = try await viewerCache.refresh(using: readOnly, device: remaining, validateAccount: checkAccount)
            XCTAssertEqual(refreshed, .available([note]))
        }
    }
}
