import CryptoKit
import XCTest
@testable import VaultCore

final class SharedViewerCacheTests: XCTestCase {
    private struct Fixture {
        let url: URL
        let key = SymmetricKey(size: .bits256)
        let admin = SharedAdminKey(vaultID: UUID())
        let viewer = SharedDeviceIdentity()

        init() throws {
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            url = folder.appendingPathComponent("shared.sqlite")
        }

        func cache(account: String = "synthetic-account") -> SharedViewerCache {
            SharedViewerCache(databaseURL: url, key: key, account: account, location: "synthetic-location",
                              invite: admin.invite, identity: viewer.publicKeys)
        }
    }

    func testSameEpochApprovalsSurviveRestartAndRemovalSurvivesCacheClear() throws {
        let fixture = try Fixture()
        defer { try? FileManager.default.removeItem(at: fixture.url.deletingLastPathComponent()) }
        var (owner, genesis) = try SharedVaultOwner.create(admin: fixture.admin, device: SharedDeviceIdentity())
        let cache = fixture.cache()
        let empty = try cache.cursor()
        let pending = try pull([genesis], checkpoint: 1)
        XCTAssertEqual(try cache.apply(pending, since: empty, device: fixture.viewer, validateAccount: .unrestricted), .pendingApproval)
        XCTAssertNil(try cache.cursor().checkpoint)

        let approved = try owner.add(fixture.viewer.publicKeys)
        let revision = try owner.copyNote(Entry(kind: .sharedNote, title: "Synthetic", secret: "Body"))
        var initial = try pull([genesis, approved], checkpoint: 2)
        let sealed = try owner.seal(revision)
        initial.revisions[SyncRevisionRef(epoch: sealed.epoch, id: revision.id)] = sealed.data
        XCTAssertEqual(try cache.apply(initial, since: cache.cursor(), device: fixture.viewer, validateAccount: .unrestricted),
                       .available([revision]))

        let another = SharedDeviceIdentity()
        let secondApproval = try owner.add(another.publicKeys)
        let restarted = fixture.cache()
        XCTAssertEqual(try restarted.cursor().checkpoint, Data([2]))
        XCTAssertEqual(try restarted.apply(pull([secondApproval], checkpoint: 3), since: restarted.cursor(),
                                           device: fixture.viewer, validateAccount: .unrestricted), .available([revision]))

        let prior = try restarted.cursor()
        var reset = initial
        reset.isFullSnapshot = true
        XCTAssertThrowsError(try restarted.apply(reset, since: prior, device: fixture.viewer, validateAccount: .unrestricted)) {
            XCTAssertEqual($0 as? SharedVaultError, .directoryRollback)
        }
        reset = try pull([genesis, approved, secondApproval], checkpoint: 4)
        reset.isFullSnapshot = true
        XCTAssertThrowsError(try restarted.apply(reset, since: prior, device: fixture.viewer, validateAccount: .unrestricted)) {
            XCTAssertEqual($0 as? VaultSyncError, .record)
        }
        XCTAssertEqual(try restarted.cursor(), prior)

        let removed = try owner.remove([fixture.viewer.deviceID])
        let removal = try pull([removed.directory], checkpoint: 4)
        XCTAssertEqual(try restarted.apply(removal, since: restarted.cursor(), device: fixture.viewer, validateAccount: .unrestricted),
                       .removed)
        XCTAssertEqual(try restarted.cursor().checkpoint, Data([3]))
        try restarted.clearCache()
        let cleared = try fixture.cache().cursor()
        XCTAssertNil(cleared.checkpoint)
        XCTAssertThrowsError(try restarted.apply(initial, since: cleared, device: fixture.viewer, validateAccount: .unrestricted)) {
            XCTAssertEqual($0 as? SharedVaultError, .directoryRollback)
        }
        let all = try pull([genesis, approved, secondApproval, removed.directory], checkpoint: 5)
        XCTAssertEqual(try restarted.apply(all, since: cleared, device: fixture.viewer, validateAccount: .unrestricted), .removed)
    }

    func testOfflineApprovalThenRemovalIsRecognizedBeforeFirstReadAndReapproval() throws {
        let fixture = try Fixture()
        defer { try? FileManager.default.removeItem(at: fixture.url.deletingLastPathComponent()) }
        var (owner, genesis) = try SharedVaultOwner.create(admin: fixture.admin, device: SharedDeviceIdentity())
        let cache = fixture.cache()
        XCTAssertEqual(try cache.apply(pull([genesis], checkpoint: 1), since: cache.cursor(), device: fixture.viewer,
                                       validateAccount: .unrestricted), .pendingApproval)
        let approved = try owner.add(fixture.viewer.publicKeys)
        let removed = try owner.remove([fixture.viewer.deviceID]).directory
        let history = [genesis, approved, removed]
        let revision = try owner.copyNote(Entry(kind: .sharedNote, title: "Synthetic after removal", secret: "Body"))
        let sealed = try owner.seal(revision)
        var offlineChanges = try pull(history, checkpoint: 2)
        offlineChanges.revisions[SyncRevisionRef(epoch: sealed.epoch, id: revision.id)] = sealed.data
        XCTAssertEqual(try cache.apply(offlineChanges, since: cache.cursor(), device: fixture.viewer,
                                       validateAccount: .unrestricted), .removed)
        try cache.clearCache()
        let restarted = fixture.cache()
        let reapproved = try owner.add(fixture.viewer.publicKeys)
        var refreshed = try pull(history + [reapproved], checkpoint: 3)
        refreshed.revisions = offlineChanges.revisions
        XCTAssertEqual(try restarted.apply(refreshed, since: restarted.cursor(), device: fixture.viewer,
                                           validateAccount: .unrestricted), .available([revision]))
    }

    func testCacheClearStillRequiresEveryPreviouslyVerifiedRevision() throws {
        let fixture = try Fixture()
        defer { try? FileManager.default.removeItem(at: fixture.url.deletingLastPathComponent()) }
        var (owner, genesis) = try SharedVaultOwner.create(admin: fixture.admin, device: SharedDeviceIdentity())
        let approved = try owner.add(fixture.viewer.publicKeys)
        let revision = try owner.copyNote(Entry(kind: .sharedNote, title: "Synthetic", secret: "Body"))
        let sealed = try owner.seal(revision)
        let ref = SyncRevisionRef(epoch: sealed.epoch, id: revision.id)
        let omitted = try pull([genesis, approved], checkpoint: 1)
        var complete = omitted
        complete.revisions[ref] = sealed.data
        let cache = fixture.cache()
        XCTAssertEqual(try cache.apply(complete, since: cache.cursor(), device: fixture.viewer,
                                       validateAccount: .unrestricted), .available([revision]))
        try cache.clearCache()
        let restarted = fixture.cache()
        try restarted.clearCache()
        let cleared = try restarted.cursor()
        var replaced = complete
        replaced.revisions[ref] = try owner.seal(revision).data
        for incomplete in [omitted, replaced] {
            XCTAssertThrowsError(try restarted.apply(incomplete, since: cleared, device: fixture.viewer,
                                                     validateAccount: .unrestricted)) {
                XCTAssertEqual($0 as? VaultSyncError, .record)
            }
            XCTAssertEqual(try restarted.cursor(), cleared)
        }
        XCTAssertEqual(try restarted.apply(complete, since: cleared, device: fixture.viewer,
                                           validateAccount: .unrestricted), .available([revision]))
    }

    func testInvalidHistoryAndLatePullDoNotAdvanceProgress() throws {
        let fixture = try Fixture()
        defer { try? FileManager.default.removeItem(at: fixture.url.deletingLastPathComponent()) }
        var (owner, genesis) = try SharedVaultOwner.create(admin: fixture.admin, device: SharedDeviceIdentity())
        let approved = try owner.add(fixture.viewer.publicKeys)
        let cache = fixture.cache()
        let before = try cache.cursor()
        let initial = try pull([genesis, approved], checkpoint: 1)
        var broken = initial
        let missingParent = Revision(id: UUID(), item: UUID(), parents: [UUID()],
                                     value: Entry(kind: .sharedNote, title: "Synthetic", secret: "Body"))
        let sealed = try owner.seal(missingParent)
        broken.revisions[SyncRevisionRef(epoch: sealed.epoch, id: missingParent.id)] = sealed.data
        XCTAssertThrowsError(try cache.apply(broken, since: before, device: fixture.viewer, validateAccount: .unrestricted))
        XCTAssertEqual(try cache.cursor(), before)
        try cache.clearCache()
        XCTAssertThrowsError(try cache.apply(initial, since: before, device: fixture.viewer, validateAccount: .unrestricted)) {
            XCTAssertEqual($0 as? VaultSyncError, .interrupted)
        }
        let cleared = try cache.cursor()
        XCTAssertEqual(try cache.apply(initial, since: cleared, device: fixture.viewer, validateAccount: .unrestricted), .available([]))
        XCTAssertThrowsError(try fixture.cache(account: "another-account").cursor())
    }

    private func pull(_ directories: [SharedDirectory], checkpoint: UInt8) throws -> SharedPull {
        var result = SharedPull(checkpoint: Data([checkpoint]))
        for directory in directories {
            let payload = try JSONDecoder().decode(SharedDirectoryPayload.self, from: directory.payload)
            result.external[SharedDirectory.objectID(seq: payload.seq)] = try directory.encoded()
        }
        return result
    }
}
