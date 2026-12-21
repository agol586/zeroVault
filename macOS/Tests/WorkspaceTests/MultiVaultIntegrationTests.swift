import CloudKit
import CryptoKit
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MultiVaultIntegrationTests: XCTestCase {
    func testLockedLaunchParallelProjectsAccountRecoveryAndRestart() async throws {
        let suite = UUID().uuidString
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(suite)
        let data = root.appendingPathComponent("store")
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defaults.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        defaults.set(true, forKey: VaultWorkspace.agentStartupKey)
        let model = makeWorkspace()
        let restart = makeWorkspace()
        defer {
            for workspace in [model, restart] { workspace.stopSockets(); workspace.lock() }
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }

        let catalog = SymmetricKey(size: .bits256)
        let password = "mock integration passphrase"
        let item = UUID()
        let seed = try VaultStore(directory: data, directoryKey: catalog)
        var keys = [UUID: SymmetricKey]()
        var boxes = [Box]()
        for name in ["Mock A", "Mock B"] {
            let s = try await seed.createAndUnlock(name: name, password: password)
            boxes.append(s.box)
            keys[s.box.id] = try await seed.key(s)
            try await seed.save(Entry(kind: .environment, title: "dev", secret: "TOKEN=mock-" + s.box.id.uuidString),
                                item: item, parents: [], session: s)
            try await seed.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: s.box.id, protectedKey: Data(),
                peer: Data(), wrapped: Data()), for: s.box)
            try await seed.enableSync(s, account: "mock-original")
        }
        await seed.lockAll()
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true }, unwrap: { [keys] _, box, _, _ in
            guard let key = keys[box.id] else { throw VaultError.authentication }
            return key
        }, supportsEnvelope: { _, _ in true })

        func launch(_ workspace: VaultWorkspace) async throws -> VaultStore {
            let store = try VaultStore(directory: data, directoryKey: catalog, deviceUnlock: device)
            workspace.enableMultiVaultTesting(defaults: defaults)
            workspace.store = store
            workspace.ready = true
            workspace.boxes = try await store.list()
            workspace.selected = boxes[0]
            workspace.startConfiguredAgent(defaults: defaults, directory: root.appendingPathComponent("s"))
            XCTAssertNotNil(workspace.sockets)
            XCTAssertTrue(workspace.unlockedSessions.isEmpty)
            XCTAssertTrue(workspace.approvalIDs.isEmpty)
            return store
        }

        let store = try await launch(model)
        let host = try XCTUnwrap(model.sockets?.cli)
        func request(_ box: Box) -> RunRequest {
            let label = box.id.uuidString.lowercased()
            let project = MCPProject(directoryID: label, services: [], keys: [], credentials: ["dev": ["TOKEN"]])
            return RunRequest(vault: box.name, cwd: "/private/tmp/" + label, op: "lease",
                              source: "mcp", lease: UUID().uuidString, project: project)
        }
        func pending(_ box: Box, unlock: Bool = false) async throws -> CLIPrompt {
            let deadline = ContinuousClock.now + .seconds(8)
            while ContinuousClock.now < deadline {
                if let prompt = model.cliPrompts.first(where: { $0.targetBox == box }) {
                    if case .unlock = prompt {
                        if unlock { return prompt }
                    } else if !unlock { return prompt }
                }
                try await Task.sleep(for: .milliseconds(10))
            }
            throw CLIError.timedOut
        }
        let projects = boxes.map(request)
        let clients = projects.map { lease in Task { try await store.pairMCP(lease, pid: 42, host: host) } }
        defer { clients.forEach { $0.cancel() } }
        let first = try await pending(boxes[0], unlock: true)
        let second = try await pending(boxes[1], unlock: true)
        XCTAssertEqual(model.pendingApprovalCount, 2)
        model.submitCLIUnlock(second, password: password, allowMacPassword: false)
        let b = try await pending(boxes[1])
        model.submitCLIUnlock(first, password: password, allowMacPassword: false)
        let a = try await pending(boxes[0])
        model.answerCLI(a, .pairStatus)
        model.answerCLI(b, .pairStatus)
        let pairs = try await [clients[0].value, clients[1].value]
        XCTAssertEqual(pairs.map { $0.session.box }, boxes)
        XCTAssertEqual(model.session, pairs[0].session)

        let commands = pairs.map { pair in
            var command = RunRequest(vault: pair.session.box.name, argv: ["/usr/bin/git", "--version"],
                                     cwd: pair.info.directory, op: "execute", source: "mcp",
                                     lease: pair.lease.uuidString, project: pair.info.project)
            command.execution = MCPExecution(sets: ["dev"], environment: [], identity: String(repeating: "a", count: 64))
            let request = command
            return Task { try await store.prepareMCPCommand(request, pair: pair, host: host) }
        }
        defer { commands.forEach { $0.cancel() } }
        let left = try await pending(boxes[0])
        let right = try await pending(boxes[1])
        model.answerCLI(right, .session)
        model.answerCLI(left, .session)
        let permits = try await [commands[0].value, commands[1].value]
        for i in boxes.indices {
            XCTAssertEqual(permits[i].input?.values, ["TOKEN": "mock-" + boxes[i].id.uuidString])
        }

        let changed = pairs[1].session
        let initial = try await store.offer(changed, account: "mock-original")
        let heads = try await store.heads(changed)
        let revision = Revision(id: UUID(), item: item, parents: Set(heads.map(\.id)),
                                value: Entry(kind: .environment, title: "dev", secret: "TOKEN=mock-new"))
        let bytes = try Cipher.seal(JSONEncoder().encode(revision), key: await store.key(changed),
                                    domain: "revision/1/" + changed.box.id.uuidString + "/" + revision.id.uuidString)
        let delta = SyncDelta(records: [revision.id: bytes], acknowledged: Set(initial.pending.keys), checkpoint: Data([19]))
        let stale = CloudVaultSync.accountValidator()
        NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
        model.iCloudAccountDidChange()
        do {
            try await store.commit(delta, manifest: initial.manifest, offer: initial, session: changed, validateAccount: stale)
            XCTFail("Stale account committed")
        } catch VaultSyncError.account {}
        do {
            _ = try await store.offer(changed, account: "mock-replacement")
            XCTFail("Another account adopted the original vault")
        } catch VaultSyncError.account {}
        let unchanged = try await store.syncState(changed.box)
        XCTAssertEqual(unchanged, initial.state)
        NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
        model.iCloudAccountDidChange()
        await model.synchronize(changed, perform: { session, _, _, _ in
            let offer = try await store.offer(session, account: "mock-original")
            try await store.commit(delta, manifest: offer.manifest, offer: offer, session: session,
                                   validateAccount: CloudVaultSync.accountValidator())
        })
        let success = MCPCommandResult(exitCode: 0, outputWithheld: true, error: nil)
        do {
            try await store.finishMCPCommand(permits[1], result: success)
            XCTFail("Late result survived replacement")
        } catch CLIError.refused {}
        try await store.finishMCPCommand(permits[0], result: success)
        for i in boxes.indices {
            let grants = try await store.activeGrants(pairs[i].session)
            XCTAssertEqual(grants.count, i == 0 ? 1 : 0)
        }
        model.lock()
        model.stopSockets()
        await store.lockAll()
        let reopened = try await launch(restart)
        for i in boxes.indices {
            let s = try await reopened.unlock(boxes[i], password: password)
            let values = try await reopened.heads(s)
            XCTAssertEqual(values.map(\.item), [item])
            XCTAssertEqual(values.first?.value?.secret, i == 0 ? "TOKEN=mock-" + boxes[i].id.uuidString : "TOKEN=mock-new")
            let offer = try await reopened.offer(s, account: "mock-original")
            XCTAssertEqual(offer.state.checkpoint, i == 0 ? nil : delta.checkpoint)
            let status = try await reopened.mcpStatus(s)
            let grants = try await reopened.activeGrants(s)
            XCTAssertTrue(status.connections.isEmpty && grants.isEmpty)
            let audit = try await reopened.cliAudit(s)
            XCTAssertTrue(audit.allSatisfy { $0.box == boxes[i].id && $0.cwd == projects[i].cwd })
            XCTAssertEqual(audit.first { $0.id == permits[i].attempt.id }?.result, i == 0 ? .released : .unfinished)
            let encoded = String(decoding: try JSONEncoder().encode(audit), as: UTF8.self)
            XCTAssertFalse(encoded.contains("mock-new") || encoded.contains("mock-" + s.box.id.uuidString))
        }
        await reopened.lockAll()
    }
}
