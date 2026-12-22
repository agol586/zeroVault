import os
import XCTest
import CryptoKit
import CloudKit
@testable import VaultCore

final class CloudSyncTests: XCTestCase {
    func testCloudReceiveBudgetIncludesInboxAndDeduplicatesRecords() throws {
        let staged = UUID(), new = UUID()
        let first = Data(repeating: 1, count: 4)
        var buffer = try CloudRevisionBuffer(records: [staged: first], recordLimit: 5, batchLimit: 8)
        try buffer.insert(staged) { limit in
            XCTAssertEqual(limit, first.count)
            return first
        }
        XCTAssertThrowsError(try buffer.insert(new) { limit in
            XCTAssertEqual(limit, 4)
            return Data(repeating: 2, count: 5)
        }) { error in
            guard case VaultSyncError.sizeLimit = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertNil(buffer.records[new])
        try buffer.insert(new) { limit in Data(repeating: 2, count: limit) }
        XCTAssertEqual(buffer.records.count, 2)
        XCTAssertThrowsError(try buffer.insert(UUID()) { _ in
            XCTFail("Reader should not run after the budget is exhausted")
            return Data([0])
        })
    }

    func testCloudAssetIsBoundedByRemainingCapacity() throws {
        let asset = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let fixture = Data(repeating: 3, count: 6)
        try fixture.write(to: asset)
        defer { try? FileManager.default.removeItem(at: asset) }
        XCTAssertEqual(try CloudRevisionBuffer.readAsset(asset, limit: 6), fixture)
        XCTAssertThrowsError(try CloudRevisionBuffer.readAsset(asset, limit: 5)) { error in
            guard case VaultSyncError.sizeLimit = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }

    func testAccountAvailabilityDistinguishesSignInFromAccountBinding() throws {
        try CloudVaultSync.requireAvailableAccount(.available)
        let cases: [(CKAccountStatus, VaultSyncError)] = [
            (.noAccount, .signedOut), (.restricted, .restricted),
            (.couldNotDetermine, .accountUnavailable), (.temporarilyUnavailable, .accountUnavailable)
        ]
        for (status, expected) in cases {
            XCTAssertThrowsError(try CloudVaultSync.requireAvailableAccount(status)) {
                XCTAssertEqual($0 as? VaultSyncError, expected)
            }
        }
    }

    private func device() throws -> VaultStore {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
    }

    func testInstallConcurrentEditDeleteAndPasswordFork() async throws {
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "研究", password: "Synthetic fixture pw passphrase")
        let item = UUID()
        let original = Entry(kind: .secret, title: "test fixture", secret: "secret fixture")
        try await a.save(original, item: item, parents: [], session: sa)
        try await a.enableSync(sa, account: "accountA")
        let initial = try await a.offer(sa, account: "accountA")
        let manifestBytes = try JSONEncoder().encode(initial.manifest)
        for bytes in [manifestBytes] + Array(initial.pending.values) {
            for plaintext in ["研究", "test fixture", "secret fixture"] { XCTAssertNil(bytes.range(of: Data(plaintext.utf8))) }
        }
        do {
            _ = try await b.openCloudBox(id: sa.box.id, name: "研究", password: "wrong", manifest: initial.manifest)
            XCTFail("Wrong password accepted")
        } catch VaultError.authentication {}
        let cloud = SyncDelta(records: initial.pending, checkpoint: Data([1]))
        let box = try await b.importCloudBox(id: sa.box.id, name: "研究", password: "Synthetic fixture pw passphrase", manifest: initial.manifest, delta: cloud, account: "accountA")
        let sb = try await b.unlock(box, password: "Synthetic fixture pw passphrase")
        try await a.commit(SyncDelta(acknowledged: Set(initial.pending.keys), checkpoint: Data([1])),
                           manifest: initial.manifest, offer: initial, session: sa)
        let root = try XCTUnwrap(initial.pending.keys.first)
        try await a.save(nil, item: item, parents: [root], session: sa)
        try await b.save(original, item: item, parents: [root], session: sb)
        let outgoingA = try await a.offer(sa, account: "accountA")
        let outgoingB = try await b.offer(sb, account: "accountA")
        XCTAssertEqual(outgoingA.pending.count, 1)
        let fromB = SyncDelta(records: outgoingB.pending, acknowledged: Set(outgoingA.pending.keys), checkpoint: Data([2]))
        try await a.commit(fromB, manifest: initial.manifest, offer: outgoingA, session: sa)
        let heads = try await a.heads(sa)
        XCTAssertEqual(heads.count, 2)
        XCTAssertTrue(heads.contains { $0.value == nil })
        XCTAssertFalse(heads.isDeletedItem)
        let replay = try await a.offer(sa, account: "accountA")
        XCTAssertTrue(replay.pending.isEmpty)
        try await a.commit(SyncDelta(records: outgoingB.pending), manifest: initial.manifest, offer: replay, session: sa)
        try await a.changePassword(sa, current: "Synthetic fixture pw passphrase", new: "Synthetic fixture a passphrase")
        try await b.changePassword(sb, current: "Synthetic fixture pw passphrase", new: "Synthetic fixture b passphrase")
        let changedA = try await a.offer(sa, account: "accountA")
        let changedB = try await b.offer(sb, account: "accountA")
        do {
            _ = try await a.decide(changedB.manifest, offer: changedA, session: sa, choice: .automatic)
            XCTFail("Concurrent password change was overwritten")
        } catch VaultSyncError.passwords {}
        try await a.commit(SyncDelta(), manifest: changedB.manifest, offer: changedA, session: sa)
        await a.lockAll()
        _ = try await a.unlock(sa.box, password: "Synthetic fixture b passphrase")
    }

    func testConcurrentDeletionsStayOneDeletedItemAndRestoreBothBranches() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: "Synthetic fixture passphrase")
        let item = UUID(), value = Entry(kind: .secret, title: "Mock deletion", secret: "mock")
        try await store.save(value, item: item, parents: [], session: session)
        let initialHeads = try await store.heads(session)
        let root = try XCTUnwrap(initialHeads.first)
        try await store.save(nil, item: item, parents: [root.id], session: session)
        let db = try Database(await store.url(session.box.name))
        let other = Revision(id: UUID(), item: item, parents: [root.id], value: nil)
        try await store.appendMockRevision(other, in: db, box: session.box, key: store.key(session))
        let contents = try await store.contents(session)
        XCTAssertEqual(contents.heads.count, 2)
        XCTAssertTrue(contents.heads.isDeletedItem)
        XCTAssertEqual(contents.deletedTitles, [item: value.title])
        let parents = Set(contents.heads.map(\.id))
        try await store.restoreVersion(root.id, of: item, currentHeads: parents, session: session)
        let restored = try await store.heads(session)
        XCTAssertEqual(restored.map(\.value), [value])
        XCTAssertEqual(restored.first?.parents, parents)
    }

    func testEditDuringUploadRemainsPendingForTheFollowingSync() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成同步箱", password: "Synthetic fixture fixture passphrase")
        try await store.enableSync(session, account: "fixture-account")
        let item = UUID()
        var entry = Entry(kind: .secret, title: "合成条目", secret: "first")
        try await store.save(entry, item: item, parents: [], session: session)
        let sending = try await store.offer(session, account: "fixture-account")
        let first = try XCTUnwrap(sending.pending.keys.first)
        entry.secret = "second"
        try await store.save(entry, item: item, parents: [first], session: session)
        try await store.commit(SyncDelta(acknowledged: [first], checkpoint: Data([1])),
                               manifest: sending.manifest, offer: sending, session: session)
        let next = try await store.offer(session, account: "fixture-account")
        let heads = try await store.heads(session)
        XCTAssertEqual(heads.first?.value, entry)
        XCTAssertEqual(Set(next.pending.keys), Set(heads.map(\.id)))
        XCTAssertEqual(next.state.confirmed, [first])
    }

    func testSyncReplayRequiresIdenticalMetadataAndCredentialBytes() async throws {
        let store = try device()
        let s = try await store.createAndUnlock(name: "Replay", password: "Synthetic fixture fixture passphrase")
        var entry = Entry(kind: .secret, title: "fixture", secret: "mock caf\u{e9}")
        entry.isFavorite = true
        try await store.save(entry, item: UUID(), parents: [], session: s)
        try await store.enableSync(s, account: "fixture")
        let outgoing = try await store.offer(s, account: "fixture")
        let roots = try await store.heads(s)
        let original = try XCTUnwrap(roots.first)
        let key = try await store.key(s)
        func incoming(_ value: Entry, date: Date? = nil) throws -> SyncDelta {
            let revision = Revision(id: original.id, item: original.item, parents: [], value: value, createdAt: date)
            let encrypted = try Cipher.seal(JSONEncoder().encode(revision), key: key,
                                            domain: "revision/1/" + s.box.id.uuidString + "/" + revision.id.uuidString)
            return SyncDelta(records: [revision.id: encrypted], checkpoint: Data([1]))
        }
        try await store.commit(incoming(entry, date: original.createdAt), manifest: outgoing.manifest, offer: outgoing, session: s)
        let saved = try await store.heads(s)
        XCTAssertEqual(saved, roots)
        let next = try await store.offer(s, account: "fixture")
        XCTAssertEqual(next.state.checkpoint, Data([1]))
        do {
            try await store.commit(incoming(entry), manifest: next.manifest, offer: next, session: s)
            XCTFail("Accepted a missing timestamp")
        } catch VaultError.invalid {}
        entry.isFavorite = false
        do {
            try await store.commit(incoming(entry), manifest: next.manifest, offer: next, session: s)
            XCTFail("Accepted stripped metadata")
        } catch VaultError.invalid {}
        entry.isFavorite = true
        for changed in ["mock cafe\u{301}", "different mock content"] {
            entry.secret = changed
            do {
                try await store.commit(incoming(entry, date: original.createdAt), manifest: next.manifest, offer: next, session: s)
                XCTFail("Accepted changed bytes under the same revision ID")
            } catch VaultError.invalid {}
        }
        let retained = try await store.heads(s)
        XCTAssertEqual(retained.first?.value?.secret.utf8.map { $0 }, Array("mock caf\u{e9}".utf8))
        let after = try await store.offer(s, account: "fixture")
        XCTAssertEqual(after.state, next.state)
    }

    func testLockedInboxNeverAdvancesTrustedCursor() async throws {
        let a = try device()
        let s = try await a.createAndUnlock(name: "Push", password: "Synthetic fixture fixture passphrase")
        try await a.enableSync(s, account: "fixture")
        let offer = try await a.offer(s, account: "fixture")
        await a.lockAll()
        let bad = SyncDelta(records: [UUID(): Data([0])], checkpoint: Data([1]))
        try await a.stageIncoming(bad, box: s.box, state: offer.state)
        let active = try await a.unlock(s.box, password: "Synthetic fixture fixture passphrase")
        let staged = try await a.offer(active, account: "fixture")
        XCTAssertEqual(staged.state, offer.state)
        let inbox = try XCTUnwrap(staged.inbox)
        XCTAssertEqual(inbox.records, bad.records)
        do { try await a.commit(inbox, manifest: offer.manifest, offer: staged, session: active); XCTFail() }
        catch VaultError.authentication {}
        let state = try await a.syncState(s.box)
        XCTAssertEqual(state, offer.state)
        try await a.pauseSync(s.box)
        do { try await a.stageIncoming(bad, box: s.box, state: offer.state); XCTFail() } catch VaultSyncError.disabled {}
        try await a.enableSync(active, account: "fixture")
        let resumed = try await a.offer(active, account: "fixture")
        XCTAssertNil(resumed.inbox)
    }

    func testTamperAccountSwitchPauseAndStaleBatch() async throws {
        let a = try device(), s = try await a.createAndUnlock(name: "Test", password: "Synthetic fixture pw passphrase")
        try await a.enableSync(s, account: "one")
        do { _ = try await a.offer(s, account: "two"); XCTFail() } catch VaultSyncError.account {}
        let offer = try await a.offer(s, account: "one")
        let bad = SyncDelta(records: [UUID(): Data([0])], checkpoint: Data([1]))
        do { try await a.commit(bad, manifest: offer.manifest, offer: offer, session: s); XCTFail() } catch VaultError.authentication {}
        let after = try await a.offer(s, account: "one")
        XCTAssertEqual(after.state, offer.state)
        try await a.pauseSync(s.box)
        do { try await a.commit(SyncDelta(), manifest: offer.manifest, offer: offer, session: s); XCTFail() } catch VaultError.changed {}
        do { try await a.enableSync(s, account: "two"); XCTFail() } catch VaultSyncError.account {}
        try await a.enableSync(s, account: "one")
        do { try await a.commit(SyncDelta(), manifest: offer.manifest, offer: offer, session: s); XCTFail() } catch VaultError.changed {}
        await a.lockAll()
        do { _ = try await a.offer(s, account: "one"); XCTFail() } catch VaultError.locked {}
    }
}

extension CloudSyncTests {
    func testLockAtCommitRollsBackCursorAndPreservesOtherSession() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: directory, directoryKey: key)
        let password = "mock sync lock passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let b = try await store.createAndUnlock(name: "Mock B", password: password)
        try await store.enableSync(b, account: "mock")
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: UUID(), parents: [], session: b)
        let offer = try await store.offer(b, account: "mock")
        let delta = SyncDelta(acknowledged: Set(offer.pending.keys), checkpoint: Data([7]))
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let gate = SyncAccountValidation { publish in
            if calls.withLock({ $0 += 1; return $0 }) == 2 { b.invalidate() }
            try publish()
        }
        do {
            try await store.commit(delta, manifest: offer.manifest, offer: offer, session: b, validateAccount: gate)
            XCTFail("A locked session committed its cursor")
        } catch VaultError.locked {}
        _ = try await store.heads(a)
        let restarted = try VaultStore(directory: directory, directoryKey: key)
        let fresh = try await restarted.unlock(b.box, password: password)
        let retry = try await restarted.offer(fresh, account: "mock")
        XCTAssertEqual(retry.pending, offer.pending)
        XCTAssertEqual(retry.state, offer.state)
        try await restarted.commit(delta, manifest: retry.manifest, offer: retry, session: fresh)
        await restarted.lock(b.box)
        let persisted = try await store.syncState(b.box)
        XCTAssertEqual(persisted?.checkpoint, delta.checkpoint)
        XCTAssertEqual(persisted?.confirmed, delta.acknowledged)
    }
}
