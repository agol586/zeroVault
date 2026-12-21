import XCTest
import CloudKit
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class BackgroundSyncTests: XCTestCase {
    func testBackgroundSyncCoalescesAndPreservesOtherEditor() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let password = "mock background vault passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let b = try await store.createAndUnlock(name: "Mock B", password: password)
        try await store.enableSync(b, account: "mock")
        let model = makeWorkspace()
        model.store = store
        model.ready = true
        model.boxes = [a.box, b.box]
        model.session = b
        model.selected = b.box
        model.enableMultiVaultTesting(defaults: defaults)
        model.select(a.box)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        model.session = a
        let item = UUID()
        model.itemID = item
        model.panel = .edit(item, [])
        let editor = try XCTUnwrap(model.presentation)
        var calls = 0
        var inflight = 0
        let exchange: VaultWorkspace.SyncExchange = { active, backend, enable, _ in
            XCTAssertEqual(active, b)
            XCTAssertEqual(backend, .cloudKit)
            XCTAssertFalse(enable)
            calls += 1
            inflight += 1
            defer { inflight -= 1 }
            XCTAssertEqual(inflight, 1)
            if calls == 1 {
                try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: item, parents: [], session: b)
                try await Task.sleep(for: .milliseconds(250))
            }
        }
        let attempts = (0..<5).map { _ in
            Task { await model.receiveCloudChange(zone: "ZeroVault1-" + b.box.id.uuidString, perform: exchange) }
        }
        for task in attempts { await task.value }
        XCTAssertEqual(calls, 2)
        XCTAssertFalse(model.cloudBusy)
        XCTAssertEqual(model.session, a)
        XCTAssertEqual(model.itemID, item)
        XCTAssertEqual(model.presentation?.id, editor.id)
        XCTAssertEqual(model.syncState, .idle)
        XCTAssertTrue(model.heads.isEmpty)
        await model.synchronize(b, perform: { _, _, _, _ in throw VaultError.authentication })
        XCTAssertTrue(b.isExpired)
        XCTAssertEqual(model.unlockedSessions, [a.box.id: a])
        XCTAssertEqual(model.presentation?.id, editor.id)
        _ = try await store.heads(a)
        try await store.enableSync(a, account: "mock")
        await model.synchronize(a, manual: true, perform: { _, _, _, _ in throw CKError(.requestRateLimited) })
        await model.synchronize(a, perform: { _, _, _, _ in XCTFail("Retried while throttled") })
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: item, parents: [], session: a)
        XCTAssertEqual(model.presentation?.id, editor.id)
    }
}

extension BackgroundSyncTests {
    func testAccountChangeInvalidatesQueuedCloudWorkButKeepsLocalAndDriveSessions() async throws {
        let suite = UUID().uuidString
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let password = "Mock account rotation password"
        let a = try await store.createAndUnlock(name: "A", password: password)
        let b = try await store.createAndUnlock(name: "B", password: password)
        let drive = try await store.createAndUnlock(name: "Drive", password: password)
        let local = try await store.createAndUnlock(name: "Local", password: password)
        try await store.enableSync(a, account: "mock")
        try await store.enableSync(b, account: "mock")
        try await store.enableSync(drive, account: "drive", backend: .googleDrive)
        let model = makeWorkspace()
        model.store = store
        model.ready = true
        model.boxes = [a.box, b.box, drive.box, local.box]
        model.selected = a.box
        model.session = a
        model.enableMultiVaultTesting(defaults: defaults)
        model.select(b.box)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        model.session = b
        await model.refreshCloudDomain(b)
        XCTAssertTrue(model.retainBackgroundSession(local))
        XCTAssertTrue(model.retainBackgroundSession(drive))
        let initial = model.unlockedSessions
        let began = expectation(description: "mock exchange started")
        var resume: CheckedContinuation<Void, Never>?
        let first = Task {
            await model.synchronize(a, perform: { _, _, _, _ in
                await withCheckedContinuation { resume = $0; began.fulfill() }
            })
        }
        await fulfillment(of: [began], timeout: 5)
        let queued = Task {
            await model.synchronize(b, perform: { _, _, _, _ in XCTFail("Old queue followed replacement account") })
        }
        let deadline = ContinuousClock.now + .seconds(5)
        while !model.cloudBusy && ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertTrue(model.cloudBusy)
        NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
        model.iCloudAccountDidChange()
        resume?.resume()
        await first.value
        await queued.value
        XCTAssertEqual(model.unlockedSessions, initial)
        XCTAssertTrue(model.pendingICloudUpdates.isEmpty)
        XCTAssertEqual(model.session, b)
        var rounds = 0
        await model.synchronize(drive, perform: { _, backend, _, _ in
            XCTAssertEqual(backend, .googleDrive)
            rounds += 1
        })
        XCTAssertEqual(rounds, 1)
        try await store.pauseSync(a.box)
        await model.synchronize(a, perform: { _, _, _, _ in XCTFail("Paused box ran") })
        await model.synchronize(b, perform: { _, _, _, _ in rounds += 1 })
        XCTAssertEqual(rounds, 2)
        for session in initial.values { _ = try await store.heads(session) }
    }
}

extension BackgroundSyncTests {
    func testBackgroundSSHDeletionAndOfflineNoticeBelongToSyncedVault() async throws {
        let suite = UUID().uuidString
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(suite)
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        let model = makeWorkspace()
        defer {
            model.stopSockets()
            model.lock()
            preferences.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "Mock sync passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "Mock sync passphrase")
        let item = UUID()
        for s in [a, b] {
            let key = try Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519))
            try await store.save(key, item: item, parents: [], session: s)
        }
        try await store.enableSync(a, account: "mock")
        model.ready = true
        model.store = store
        model.boxes = [a.box, b.box]
        model.enableMultiVaultTesting(defaults: preferences)
        model.selected = a.box
        model.show(try await store.contents(a), session: a)
        model.startSockets(directory: root.appendingPathComponent("s"))
        model.setSSHIdentityFilesEnabled(true)
        let file = try XCTUnwrap(model.sshIdentityFiles?[item]?.publicKey)
        let old = try XCTUnwrap(model.heads.first)
        model.select(b.box)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        model.show(try await store.contents(b), session: b)
        model.setSSHIdentityFilesEnabled(true)
        let other = try XCTUnwrap(model.sshIdentityFiles?[item]?.publicKey)
        await model.synchronize(a, perform: { session, _, _, _ in
            let offer = try await store.offer(session, account: "mock")
            let deletion = Revision(id: UUID(), item: item, parents: [old.id], value: nil)
            let bytes = try Cipher.seal(JSONEncoder().encode(deletion), key: await store.key(session),
                domain: "revision/1/" + session.box.id.uuidString + "/" + deletion.id.uuidString)
            try await store.commit(SyncDelta(records: [deletion.id: bytes], checkpoint: Data([1])),
                                   manifest: offer.manifest, offer: offer, session: session)
        })
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: other.path))
        XCTAssertEqual(model.session, b)
        XCTAssertNil(model.lastSyncNotice)
        model.select(a.box)
        let deadline = ContinuousClock.now + .seconds(5)
        while model.session != a && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(model.session, a)
        await model.synchronize(a, perform: { _, _, _, _ in throw URLError(.notConnectedToInternet) })
        let date = try XCTUnwrap(model.vaultSyncSummary?.lastSyncedAt)
        let notice = try XCTUnwrap(model.lastSyncNotice)
        XCTAssertTrue(notice.contains(L10n.timestamp(date)))
        XCTAssertTrue(notice.contains(L("其他设备上的撤销可能尚未生效。")))
        model.lock()
        XCTAssertNil(model.lastSyncNotice)
    }
}
