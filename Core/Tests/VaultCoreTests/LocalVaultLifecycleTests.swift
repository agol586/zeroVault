import CryptoKit
import XCTest
@testable import VaultCore

final class LocalVaultLifecycleTests: XCTestCase {
    private let password = "Mock vault management password"
    private let backupPassword = "Mock archive management password"
    private let directoryKey = SymmetricKey(size: .bits256)

    private func directory() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root
    }

    func testRemovalPreviewRechecksHistoryAndDistinguishesMissingCloudData() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: directoryKey)
        let session = try await store.createAndUnlock(name: "Mock last copy", password: password)
        let first = try await store.localRemovalPreview(session)
        XCTAssertEqual(first.risk, .noConfirmedCopy)
        let other = try await store.createAndUnlock(name: "Mock other copy", password: password)
        do {
            try await store.removeLocalVault(other, password: password, reviewed: first)
            XCTFail("Used another empty vault's preview")
        } catch VaultError.changed {}
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: offer.manifest, offer: offer, session: session)
        let synced = try await store.localRemovalPreview(session)
        XCTAssertEqual(synced.risk, .synced)
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: UUID(), parents: [], session: session)
        let edited = try await store.localRemovalPreview(session)
        XCTAssertEqual(edited.risk, .unconfirmedChanges)
        XCTAssertEqual(edited.unconfirmed, 1)
        do {
            try await store.removeLocalVault(session, password: password, reviewed: synced)
            XCTFail("Deleted after the preview became stale")
        } catch VaultError.changed {}
        let next = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(acknowledged: Set(next.pending.keys), checkpoint: Data([2])),
                               manifest: next.manifest, offer: next, session: session)
        let current = try await store.offer(session, account: "mock")
        try await store.recordRemoteLoss(session.box, state: current.state, validateAccount: .unrestricted)
        let missing = try await store.localRemovalPreview(session)
        XCTAssertEqual(missing.risk, .missing)
        XCTAssertEqual(missing.unconfirmed, 0)
    }

    func testRenameReopenSyncAndRestoreByIdentity() async throws {
        let root = try directory()
        let store = try VaultStore(directory: root, directoryKey: directoryKey)
        let first = try await store.createAndUnlock(name: "Mock original", password: password)
        let id = UUID()
        try await store.save(Entry(kind: .secret, title: "Mock note", secret: "mock"), item: id, parents: [], session: first)
        let heads = try await store.heads(first)
        try await store.enableSync(first, account: "mock")
        let offer = try await store.offer(first, account: "mock")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: offer.manifest, offer: offer, session: first)
        let backup = try await store.export(first, password: backupPassword, authorization: .masterPassword(password))
        let renamed = try await store.renameLocalVault(first, to: "  Mock renamed  ", password: password)
        XCTAssertTrue(first.isExpired)
        XCTAssertEqual(renamed.id, first.box.id)
        XCTAssertEqual(renamed.name, "Mock renamed")
        let reopened = try VaultStore(directory: root, directoryKey: directoryKey)
        let catalog = try await reopened.list()
        XCTAssertEqual(catalog, [renamed])
        let session = try await reopened.unlock(renamed, password: password)
        let current = try await reopened.heads(session)
        XCTAssertEqual(current, heads)
        let next = try await reopened.offer(session, account: "mock")
        let resultName = try await reopened.resolve([offer.manifest], offer: next, session: session, choice: .automatic, immutable: true)
        try await reopened.commit(SyncDelta(checkpoint: Data([2])), manifest: try XCTUnwrap(resultName.publish), offer: next, session: session)
        let preview = try await reopened.inspect(backup, password: backupPassword)
        XCTAssertEqual(preview.route, .merge(renamed))
        _ = try await reopened.restore(preview)
        let second = try await reopened.renameLocalVault(session, to: "MOCK RENAMED", password: password)
        let locked = try await reopened.unlock(second, password: password)
        let last = try await reopened.renameLocalVault(locked, to: "Mock final", password: password)
        let result = try await reopened.list()
        XCTAssertEqual(result, [last])
        XCTAssertEqual(last.nameRevision, 3)
    }

    func testTwoDevicesMergeConcurrentRenameAndPasswordRotation() async throws {
        let a = try VaultStore(directory: directory(), directoryKey: directoryKey)
        let b = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let original = try await a.createAndUnlock(name: "Mock original", password: password)
        try await a.enableSync(original, account: "mock")
        let initial = try await a.offer(original, account: "mock")
        let delta = SyncDelta(checkpoint: Data([1]))
        try await a.commit(delta, manifest: initial.manifest, offer: initial, session: original)
        let imported = try await b.importCloudBox(id: original.box.id, name: original.box.name, password: password,
                                                manifest: initial.manifest, delta: delta, account: "mock")
        let peer = try await b.unlock(imported, password: password)
        let changed = try await a.renameLocalVault(original, to: "Mock team", password: password)
        let active = try await a.unlock(changed, password: password)
        let local = try await a.offer(active, account: "mock")
        let rotated = "Mock updated vault password"
        try await b.changePassword(peer, current: password, new: rotated)
        let remote = try await b.offer(peer, account: "mock")
        let merged = try await a.resolve([remote.manifest], offer: local, session: active, choice: .automatic, immutable: false)
        XCTAssertEqual(merged.action, .upload)
        try await a.commit(delta, manifest: merged.selected, offer: local, session: active)
        let accepted = try await b.resolve([merged.selected], offer: remote, session: peer, choice: .automatic, immutable: false)
        try await b.commit(delta, manifest: accepted.selected, offer: remote, session: peer)
        let moved = try await b.applySyncedName(peer)
        XCTAssertEqual(moved, changed)
        XCTAssertTrue(peer.isExpired)
        _ = try await b.unlock(changed, password: rotated)
        _ = try await a.unlock(changed, password: rotated)
    }

    func testInterruptionBeforeFileMovePreservesOriginalNameAndContents() async throws {
        let root = try directory()
        let store = try VaultStore(directory: root, directoryKey: directoryKey)
        let original = try await store.createAndUnlock(name: "Mock before", password: password)
        let entry = Entry(kind: .secret, title: "Mock note", secret: "mock")
        try await store.save(entry, item: UUID(), parents: [], session: original)
        let source = await store.url(original.box.name)
        let renamed = try await store.renameLocalVault(original, to: "Mock after", password: password)
        // Recreate the on-disk state between the SQLite commit and the atomic move.
        let destination = await store.url(renamed.name)
        try FileManager.default.moveItem(at: destination, to: source)
        let reopened = try VaultStore(directory: root, directoryKey: directoryKey)
        let catalog = try await reopened.list()
        XCTAssertEqual(catalog, [original.box])
        let session = try await reopened.unlock(original.box, password: password)
        let heads = try await reopened.heads(session)
        XCTAssertEqual(heads.first?.value, entry)
        let retry = try await reopened.renameLocalVault(session, to: renamed.name, password: password)
        XCTAssertEqual(retry, renamed)
    }

    func testFailedChangesPreserveBothVaultsAndDeletedItemsReturnWithBackup() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: directoryKey)
        let first = try await store.createAndUnlock(name: "Mock first", password: password)
        let second = try await store.createAndUnlock(name: "Mock next", password: password)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Mock trash", secret: "mock"), item: item, parents: [], session: first)
        let live = try await store.heads(first)
        try await store.save(nil, item: item, parents: Set(live.map(\.id)), session: first)
        do {
            _ = try await store.renameLocalVault(first, to: "mock NEXT", password: password)
            XCTFail("Overwrote existing vault")
        } catch VaultError.duplicate {}
        let reviewed = try await store.localRemovalPreview(first)
        do {
            try await store.removeLocalVault(first, password: "wrong mock password", reviewed: reviewed)
            XCTFail("Removed without current password")
        } catch VaultError.authentication {}
        let before = try await store.list()
        XCTAssertEqual(before, [first.box, second.box])
        let archive = try await store.export(first, password: backupPassword, authorization: .masterPassword(password))
        try await store.removeLocalVault(first, password: password, reviewed: reviewed)
        XCTAssertTrue(first.isExpired)
        XCTAssertFalse(second.isExpired)
        let after = try await store.list()
        XCTAssertEqual(after, [second.box])
        let preview = try await store.inspect(archive, password: backupPassword)
        XCTAssertEqual(preview.route, .new)
        let restored = try await store.restore(preview, newPassword: password)
        let session = try await store.unlock(restored, password: password)
        do {
            try await store.removeLocalVault(first, password: password, reviewed: reviewed)
            XCTFail("Stale session removed the restored file")
        } catch VaultError.locked {}
        let contents = try await store.contents(session)
        XCTAssertEqual(contents.deletedTitles[item], "Mock trash")
        try await store.restoreVersion(try XCTUnwrap(live.first).id, of: item, currentHeads: Set(contents.heads.map(\.id)), session: session)
        let recovered = try await store.heads(session)
        XCTAssertEqual(recovered.first?.value, live.first?.value)
    }

    func testAutoFillRegistrationBlocksLocalChangesWithoutLosingAccess() async throws {
        let root = try directory()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: directoryKey,
                                         supportsEnvelope: { _ in true })
        let store = try VaultStore(directory: root.appendingPathComponent("vaults"), directoryKey: directoryKey, provider: provider)
        let session = try await store.createAndUnlock(name: "Mock original", password: password)
        let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await store.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
        do {
            try await store.removeLocalVault(session, password: password, reviewed: store.localRemovalPreview(session))
            XCTFail("Deleted a vault with active AutoFill")
        } catch VaultStore.LocalChangeError.autoFill {}
        do {
            _ = try await store.renameLocalVault(session, to: "Mock renamed", password: password)
            XCTFail("Detached AutoFill")
        } catch VaultStore.LocalChangeError.autoFill {}
        XCTAssertFalse(session.isExpired)
        XCTAssertNotNil(try provider.enrollment(for: session.box))
        let catalog = try await store.list()
        XCTAssertEqual(catalog, [session.box])
    }
}
