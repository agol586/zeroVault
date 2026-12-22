import XCTest
import CloudKit
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class BackgroundSyncTests: XCTestCase {
    func testFailedMigrationReportsCommittedSSHRevocation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let model = makeWorkspace()
        defer { model.lock(); try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock migration passphrase")
        let item = UUID()
        let key = try Entry(kind: .ssh, title: "Mock deploy", secret: SSHIdentity.generate(.ed25519))
        try await store.save(key, item: item, parents: [], session: session)
        try await store.enableSync(session, account: "mock")
        model.store = store
        model.ready = true
        model.boxes = [session.box]
        model.selected = session.box
        model.show(try await store.contents(session), session: session)
        let old = try XCTUnwrap(model.heads.first)
        let scope = SSHAgentScope(selectionID: UUID(), session: session, pair: nil, item: item, revision: old.id,
                                  blobs: [], keyRevisions: [old.id])
        try await store.beginSSHSelection(scope)
        await model.runMigration(session, store: store) {
            let offer = try await store.offer(session, account: "mock")
            let deletion = Revision(id: UUID(), item: item, parents: [old.id], value: nil)
            let bytes = try Cipher.seal(JSONEncoder().encode(deletion), key: await store.key(session),
                domain: "revision/1/" + session.box.id.uuidString + "/" + deletion.id.uuidString)
            try await store.commit(SyncDelta(records: [deletion.id: bytes], checkpoint: Data([1])),
                                   manifest: offer.manifest, offer: offer, session: session)
            throw VaultSyncError.interrupted
        }
        let active = await store.isActiveSSHScope(scope)
        XCTAssertFalse(active)
        XCTAssertEqual(model.toast?.text, L("「%@」中的条目已更新，需在此设备重新审批：%@", session.box.name, key.title))
    }

    func testInlineDriveLoginCannotResumeAfterPauseSwitchLockOrAccountChange() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let password = "Mock inline login password"
        let box = try await store.create(name: "Mock inline", password: password)
        let other = try await store.create(name: "Mock other", password: password)
        for invalidation in ["pause", "switch", "lock", "account", "none"] {
            let session = try await store.unlock(box, password: password)
            let model = makeWorkspace()
            model.store = store
            model.ready = true
            model.boxes = [box, other]
            model.selected = box
            model.session = session
            let account = model.accountGeneration(for: .googleDrive)
            let (entered, signal) = AsyncStream<UUID>.makeStream()
            var resume: CheckedContinuation<UUID, Never>?
            var exchanges = 0
            let task = try XCTUnwrap(model.startSyncSetup(session, backend: .googleDrive, signIn: { expected in
                await withCheckedContinuation {
                    resume = $0
                    signal.yield(expected)
                    signal.finish()
                }
            }, perform: { origin, service, enable, _ in
                XCTAssertEqual(origin, session)
                XCTAssertEqual(origin.box.id, box.id)
                XCTAssertEqual(service, .googleDrive)
                XCTAssertTrue(enable)
                exchanges += 1
                try await store.enableSync(origin, account: "mock", backend: .googleDrive)
            }))
            var iterator = entered.makeAsyncIterator()
            let requestedAccount = await iterator.next()
            XCTAssertEqual(requestedAccount, account)
            switch invalidation {
            case "pause": try await model.pausePersonalSync(session)
            case "switch": model.select(other)
            case "lock": model.lockCurrent()
            default: break
            }
            try XCTUnwrap(resume).resume(returning: invalidation == "account" ? UUID() : account)
            await task.value
            XCTAssertFalse(model.settingUpSync)
            XCTAssertEqual(exchanges, invalidation == "none" ? 1 : 0, invalidation)
            let summary = try await store.syncSummary(box)
            XCTAssertEqual(summary?.enabled, invalidation == "none" ? true : nil, invalidation)
            await store.endSession(session)
        }
    }

    func testEditsDebounceAndTransientFailureDoesNotRaiseAlert() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock edit scheduling", password: "mock scheduling passphrase")
        try await store.enableSync(session, account: "mock")
        let model = makeWorkspace()
        model.store = store
        model.session = session
        model.selected = session.box
        let dispatched = expectation(description: "debounced mock sync starts")
        let retried = expectation(description: "mock sync retries after backoff")
        var rounds = 0
        let exchange: VaultWorkspace.SyncExchange = { _, _, _, _ in
            rounds += 1
            if rounds == 1 {
                dispatched.fulfill()
                throw URLError(.notConnectedToInternet)
            }
            retried.fulfill()
        }
        for _ in 0..<4 { model.syncAfterPersonalEdit(session, perform: exchange) }
        XCTAssertEqual(rounds, 0)
        await fulfillment(of: [dispatched], timeout: 5)
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(rounds, 1)
        XCTAssertTrue(model.syncState.isRetrying)
        XCTAssertFalse(model.syncState.needsAttention)
        await model.synchronize(session, perform: { _, _, _, _ in XCTFail("Ran during backend backoff") })
        await fulfillment(of: [retried], timeout: 7)
        XCTAssertEqual(rounds, 2)
    }

    func testManualSyncBypassesLongBackoff() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock retry", password: "mock scheduling passphrase")
        try await store.enableSync(session, account: "mock")
        let model = makeWorkspace()
        model.store = store
        model.session = session
        model.selected = session.box
        let failed = await model.synchronize(session, manual: true, perform: { _, _, _, _ in
            throw VaultSyncError.retryAfter(.greatestFiniteMagnitude)
        })
        XCTAssertFalse(failed)
        await model.synchronize(session, perform: { _, _, _, _ in XCTFail("Automatic backoff bypassed") })
        var ran = false
        let manual = await model.synchronize(session, manual: true, perform: { _, _, _, _ in ran = true })
        XCTAssertTrue(manual)
        XCTAssertTrue(ran)
        model.lock()
    }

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
    func testPauseRemovesQueuedSyncBeforeOtherVaultReleasesWriter() async throws {
        let suite = UUID().uuidString
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let password = "Mock queued sync password"
        let a = try await store.createAndUnlock(name: "Mock writer", password: password)
        let b = try await store.createAndUnlock(name: "Mock queued", password: password)
        try await store.enableSync(a, account: "mock")
        try await store.enableSync(b, account: "mock")
        let model = makeWorkspace()
        model.store = store
        model.ready = true
        model.boxes = [a.box, b.box]
        model.selected = a.box
        model.session = a
        model.enableMultiVaultTesting(defaults: defaults)
        model.select(b.box)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        model.session = b
        let (entered, signal) = AsyncStream<Void>.makeStream()
        var release: CheckedContinuation<Void, Never>?
        let writer = Task {
            await model.synchronize(a, perform: { _, _, _, _ in
                await withCheckedContinuation {
                    release = $0
                    signal.yield(())
                    signal.finish()
                }
            })
        }
        defer { release?.resume() }
        var iterator = entered.makeAsyncIterator()
        _ = await iterator.next()
        let queued = Task {
            await model.synchronize(b, queueIfBusy: true, perform: { _, _, _, _ in
                XCTFail("Paused vault ran queued sync")
            })
        }
        let deadline = ContinuousClock.now + .seconds(5)
        while !model.cloudBusy && ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertTrue(model.cloudBusy)
        try await model.pausePersonalSync(b)
        XCTAssertFalse(model.cloudBusy)
        XCTAssertEqual(model.vaultSyncPresentation, .paused)
        release?.resume()
        release = nil
        _ = await writer.value
        _ = await queued.value
        let summary = try await store.syncSummary(b.box)
        XCTAssertEqual(summary?.enabled, false)
    }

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
        _ = await first.value
        _ = await queued.value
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
        let scope = SSHAgentScope(selectionID: UUID(), session: a, pair: nil, item: item, revision: old.id,
                                  blobs: [], keyRevisions: [old.id])
        try await store.beginSSHSelection(scope)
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
        let sshActive = await store.isActiveSSHScope(scope)
        XCTAssertFalse(sshActive)
        XCTAssertEqual(model.toast?.text, L("「%@」中的条目已更新，需在此设备重新审批：%@", a.box.name,
                                          try XCTUnwrap(old.value?.title)))
        XCTAssertEqual(model.vaultSyncPresentation, .off)
        model.select(a.box)
        let deadline = ContinuousClock.now + .seconds(5)
        while model.session != a && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(model.session, a)
        await model.synchronize(a, perform: { _, _, _, _ in throw URLError(.notConnectedToInternet) })
        XCTAssertNotNil(model.vaultSyncSummary?.lastSyncedAt)
        XCTAssertEqual(model.vaultSyncPresentation, .pending)
        XCTAssertEqual(model.syncReason(for: a.box, summary: model.vaultSyncSummary), L("离线"))
        model.lock()
        XCTAssertNil(model.syncReason(for: a.box, summary: model.vaultSyncSummary))
    }

    func testDriveAuthRequiredClearsSignInDuringCrossBackendMigration() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let model = makeWorkspace()
        defer {
            model.lock()
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock Drive", password: "Mock sync passphrase")
        model.ready = true
        model.store = store
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        model.updateDriveAccount(signedIn: true, summary: "mock@example.com")

        // Drive can require authentication on either side of a migration.
        await model.runMigration(session, store: store) {
            throw VaultSyncError.authRequired
        }
        XCTAssertFalse(model.googleDriveSignedIn)
        XCTAssertNil(model.googleDriveAccountSummary)
    }
}
