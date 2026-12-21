import AppKit
import Combine
import CryptoKit
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MultiVaultRollbackTests: XCTestCase {
    func testRollbackLocksBeforeDisablingAndPreservesBothVaultsThroughCatchUp() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: root.lastPathComponent))
        let model = makeWorkspace()
        defer {
            model.stopSockets()
            model.lock()
            defaults.removePersistentDomain(forName: root.lastPathComponent)
            try? FileManager.default.removeItem(at: root)
        }
        let directory = root.appendingPathComponent("store")
        let key = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: directory, directoryKey: key)
        let password = "mock rollback passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let b = try await store.createAndUnlock(name: "Mock B", password: password)
        let item = UUID()
        var states = [UUID: SyncState]()
        for session in [a, b] {
            let entry = Entry(kind: .secret, title: "mock", secret: session.box.name)
            try await store.save(entry, item: item, parents: [], session: session)
            let heads = try await store.heads(session)
            try await store.save(entry, item: item, parents: Set(heads.map(\.id)), session: session)
            try await store.enableSync(session, account: "mock")
            let offer = try await store.offer(session, account: "mock")
            try await store.commit(SyncDelta(acknowledged: Set(offer.pending.keys), checkpoint: Data([1])),
                                   manifest: offer.manifest, offer: offer, session: session)
            states[session.box.id] = try await store.syncState(session.box)
        }

        defaults.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        model.enableMultiVaultTesting(defaults: defaults)
        model.store = store
        model.ready = true
        model.boxes = [a.box, b.box]
        model.selected = a.box
        model.show(try await store.contents(a), session: a)
        XCTAssertTrue(model.retainBackgroundSession(b))
        #if DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
        let menu = VaultWindow(model: model).hostedGeneralSettings()
        XCTAssertNotNil(menu.item(withTitle: L("停用多箱测试…")))
        #endif
        model.startSockets(directory: root.appendingPathComponent("agent"))
        let host = try XCTUnwrap(model.sockets?.cli)
        let request = RunRequest(vault: b.box.name, cwd: "/private/tmp/mock", op: "lease", source: "mcp",
                                 lease: UUID().uuidString, project: MCPProject(directoryID: "mock", services: [], keys: ["mock-key"]))
        let client = Task { try await store.pairMCP(request, pid: 42, host: host) }
        defer { client.cancel() }
        let deadline = ContinuousClock.now + .seconds(5)
        while model.cliPrompt == nil && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        let prompt = try XCTUnwrap(model.cliPrompt)
        model.requestSingleMode()
        let stale = try XCTUnwrap(model.switchConfirmation)
        let observation = model.$keepsVaultsUnlocked.dropFirst().sink { enabled in
            XCTAssertFalse(enabled)
            XCTAssertTrue(a.isExpired && b.isExpired)
            XCTAssertTrue(model.unlockedSessions.isEmpty)
            XCTAssertTrue(model.approvalIDs.isEmpty)
        }
        await model.disableMultiVaultTesting()
        observation.cancel()
        model.resolveSwitch(stale, keep: true)
        model.answerCLI(prompt, .pairStatus)
        do { _ = try await client.value; XCTFail("Late pairing survived rollback") } catch is CancellationError {}
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertFalse(model.multiVaultTesting)
        XCTAssertFalse(model.keepsVaultsUnlocked)
        XCTAssertFalse(defaults.bool(forKey: "MultiVault.Sample.KeepUnlocked"))
        defaults.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        let restarted = makeWorkspace()
        restarted.enableMultiVaultTesting(defaults: defaults)
        XCTAssertFalse(restarted.multiVaultTesting)
        XCTAssertFalse(restarted.keepsVaultsUnlocked)
        #if DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
        let restoredMenu = VaultWindow(model: restarted).hostedGeneralSettings()
        XCTAssertNil(restoredMenu.item(withTitle: L("停用多箱测试…")))
        #endif
        XCTAssertNotNil(model.sockets)
        model.stopSockets()

        // Reopen the same files. A failed pull must leave the trusted cursor intact.
        let reopened = try VaultStore(directory: directory, directoryKey: key)
        restarted.store = reopened
        restarted.boxes = [a.box, b.box]
        restarted.selected = a.box
        restarted.ready = true
        for box in [a.box, b.box] {
            let expected = try XCTUnwrap(states[box.id])
            let state = try await reopened.syncState(box)
            XCTAssertEqual(state, expected)
            let active = try await reopened.unlock(box, password: password)
            let versions = try await reopened.versions(of: item, session: active)
            XCTAssertEqual(versions.count, 2)
            let original = try await reopened.heads(active)
            XCTAssertEqual(original.first?.value?.secret, box.name)
            let status = try await reopened.mcpStatus(active)
            XCTAssertTrue(status.connections.isEmpty)
            let remote = Revision(id: UUID(), item: UUID(), parents: [],
                                  value: Entry(kind: .secret, title: "remote", secret: "mock pull"))
            let offer = try await reopened.offer(active, account: "mock")
            let corrupt = SyncDelta(records: [remote.id: Data([0])], checkpoint: Data([2]))
            do {
                try await reopened.commit(corrupt, manifest: offer.manifest, offer: offer, session: active)
                XCTFail("Corrupt pull accepted")
            } catch VaultError.authentication {}
            let unchanged = try await reopened.syncState(box)
            XCTAssertEqual(unchanged, expected)
            try await reopened.save(Entry(kind: .secret, title: "offline", secret: "mock local"),
                                    item: UUID(), parents: [], session: active)
            let retry = try await reopened.offer(active, account: "mock")
            XCTAssertEqual(retry.state.checkpoint, Data([1]))
            XCTAssertEqual(retry.pending.count, 1)
            let encrypted = try Cipher.seal(JSONEncoder().encode(remote), key: await reopened.key(active),
                domain: "revision/1/" + box.id.uuidString + "/" + remote.id.uuidString)
            let delta = SyncDelta(records: [remote.id: encrypted], acknowledged: Set(retry.pending.keys), checkpoint: Data([2]))
            try await reopened.commit(delta, manifest: retry.manifest, offer: retry, session: active)
            let after = try await reopened.offer(active, account: "mock")
            XCTAssertEqual(after.state.checkpoint, Data([2]))
            XCTAssertTrue(after.pending.isEmpty)
            let entries = try await reopened.heads(active)
            XCTAssertEqual(Set(entries.compactMap { $0.value?.secret }), [box.name, "mock local", "mock pull"])
            restarted.show(try await reopened.contents(active), session: active)
            let target = box == a.box ? b.box : a.box
            restarted.select(target)
            XCTAssertNil(restarted.switchConfirmation)
            XCTAssertEqual(restarted.selected, target)
            XCTAssertTrue(active.isExpired)
            XCTAssertTrue(restarted.unlockedSessions.isEmpty)
        }
    }
}
