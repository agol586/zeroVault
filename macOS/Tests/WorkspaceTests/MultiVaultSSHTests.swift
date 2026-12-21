import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MultiVaultSSHTests: XCTestCase {
    func testOrdinaryAgentIsolatesConcurrentClientsAndLockedDuplicates() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let suite = UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            preferences.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let vault = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let password = "Mock multi vault agent password"
        let a = try await vault.createAndUnlock(name: "Mock A", password: password)
        let b = try await vault.createAndUnlock(name: "Mock B", password: password)
        let item = UUID()
        let first = try Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519))
        let second = try Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519))
        let firstKey = try SSHIdentity(first.secret).authorizedKey
        let secondKey = try SSHIdentity(second.secret).authorizedKey
        try await vault.save(first, item: item, parents: [], session: a)
        try await vault.save(second, item: item, parents: [], session: b)
        let model = makeWorkspace()
        model.ready = true
        model.store = vault
        model.boxes = [a.box, b.box]
        model.selected = a.box
        model.enableMultiVaultTesting(defaults: preferences)
        model.show(try await vault.contents(a), session: a)
        model.startSockets(directory: root.appendingPathComponent("s"))
        let sockets = try XCTUnwrap(model.sockets)
        defer { model.stopSockets() }
        model.setSSHIdentityFilesEnabled(true)
        let file = try XCTUnwrap(model.sshIdentityFiles?[item]?.publicKey)
        model.select(b.box)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        model.show(try await vault.contents(b), session: b)
        model.setSSHIdentityFilesEnabled(true)
        let other = try XCTUnwrap(model.sshIdentityFiles?[item]?.publicKey)
        XCTAssertNotEqual(file, other)
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path))
        func list() async throws -> String {
            try await Task.detached {
                let process = Process(), pipe = Pipe()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
                process.arguments = ["-L"]
                process.environment = ["SSH_AUTH_SOCK": sockets.agentURL.path]
                process.standardOutput = pipe
                try process.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                return String(decoding: data, as: UTF8.self)
            }.value
        }
        let both = try await list()
        XCTAssertTrue(both.contains(firstKey) && both.contains(secondKey))
        XCTAssertFalse(both.contains("deploy") || both.contains("Mock"))
        let clients = [firstKey, secondKey].map { key in Task { try await sockets.testSignature(publicKey: key) } }
        defer { clients.forEach { $0.cancel() } }
        let deadline = ContinuousClock.now + .seconds(5)
        while model.sshRequests.count < 2 && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(15)) }
        XCTAssertEqual(Set(model.sshRequests.map(\.box)), [a.box, b.box])
        model.lockSession(a)
        XCTAssertEqual(model.sshRequests.map(\.box), [b.box])
        model.rejectSSHRequest(try XCTUnwrap(model.sshRequests.first))
        for client in clients {
            do { try await client.value; XCTFail("Unexpected approval") } catch AssetError.signatureTest {}
        }
        let single = try await list()
        XCTAssertTrue(single.contains(secondKey) && !single.contains(firstKey))
        try await vault.save(first, item: UUID(), parents: [], session: b)
        model.show(try await vault.contents(b), session: b)
        let duplicate = try await list()
        XCTAssertFalse(duplicate.contains(firstKey))
        do { try await sockets.testSignature(publicKey: firstKey); XCTFail("Ambiguous key") } catch AssetError.signatureTest {}
        XCTAssertTrue(model.sshRequests.isEmpty)
        model.setOrdinarySSH(false, for: b)
        let disabled = try await list()
        XCTAssertFalse(disabled.contains(secondKey))
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: other.path))
        model.setOrdinarySSH(true, for: b)
        model.lock()
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        let locked = try await list()
        XCTAssertFalse(locked.contains(firstKey) || locked.contains(secondKey))
    }
}
