#if os(macOS)
import CryptoKit
import XCTest
@testable import VaultCore

final class CompositeSSHInteropTests: XCTestCase {
    func testOpenSSHImportExportLoginAndIndependentAgentSignatureVerification() async throws {
        guard let bin = ProcessInfo.processInfo.environment["ZV_OPENSSH_DIR"] else {
            throw XCTSkip("Set ZV_OPENSSH_DIR to the OpenSSH 10.6p1 build")
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let keygen = URL(fileURLWithPath: bin).appendingPathComponent("ssh-keygen")
        func run(_ exe: URL, _ args: [String], input: Data = Data(), success: Bool = true, socket: URL? = nil) throws {
            let process = Process(), output = Pipe(), stdin = Pipe()
            process.executableURL = exe
            process.arguments = args
            if let socket { process.environment = ProcessInfo.processInfo.environment.merging(["SSH_AUTH_SOCK": socket.path]) { _, new in new } }
            process.standardInput = stdin
            process.standardOutput = output
            process.standardError = output
            try process.run()
            try stdin.fileHandleForWriting.write(contentsOf: input)
            try stdin.fileHandleForWriting.close()
            let log = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus == 0, success, String(decoding: log, as: UTF8.self))
        }

        let generated = try SSHIdentity.generate(.mldsa44Ed25519)
        let path = root.appendingPathComponent("reference")
        try run(keygen, ["-q", "-t", "mldsa44-ed25519", "-N", "", "-f", path.path])
        let imported = try String(contentsOf: path, encoding: .utf8)
        let reference = try SSHPublicIdentity(String(contentsOf: path.appendingPathExtension("pub"), encoding: .utf8))
        XCTAssertEqual(try SSHIdentity(imported).publicBlob, reference.blob)

        // Alter each component independently in the private record. The advertised public key stays intact.
        let raw = try XCTUnwrap(Data(base64Encoded: imported.split(whereSeparator: \.isNewline).dropFirst().dropLast().joined()))
        var reader = SSHReader(data: raw, offset: 15)
        for _ in 0..<3 { _ = try reader.field() }
        _ = try reader.word()
        _ = try reader.field()
        _ = try reader.word()
        _ = try reader.take(8)
        _ = try reader.string()
        _ = try reader.field()
        XCTAssertEqual(try reader.word(), 64)
        for component in [0, 32] {
            var broken = raw
            broken[reader.offset + component] ^= 1
            XCTAssertThrowsError(try SSHIdentity("-----BEGIN OPENSSH PRIVATE KEY-----\n" + broken.base64EncodedString() + "\n-----END OPENSSH PRIVATE KEY-----"))
        }

        let ops = DeviceUnlockOperations(evaluate: { _, _, _ in true }, wrap: { box, key, _, _, algorithm in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(),
                           wrapped: key.withUnsafeBytes { Data($0) }, algorithm: algorithm)
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) })
        let vault = try OfflineStore(directory: root.appendingPathComponent("boxes"), directoryKey: .init(size: .bits256), deviceUnlock: ops)
        let password = "Synthetic composite interop fixture"
        let session = try await vault.createAndUnlock(name: "Fixture", password: password)
        try await vault.enableBiometrics(session, password: password)
        let message = Data("Synthetic SSHSIG message".utf8)
        let namespace = SSHWire.text("zv-interop"), reserved = SSHWire.field(Data()), hash = SSHWire.text("sha512")
        let signed = Data("SSHSIG".utf8) + namespace + reserved + hash + SSHWire.field(Data(SHA512.hash(data: message)))
        let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("scripts/test-ssh-transport.sh")
        let query = Process(), output = Pipe()
        query.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        query.arguments = ["-Q", "key"]
        query.standardOutput = output
        try query.run()
        let algorithms = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        query.waitUntilExit()
        XCTAssertEqual(query.terminationStatus, 0)
        let systemCanSign = algorithms.split(whereSeparator: \.isNewline).contains("ssh-mldsa44-ed25519")
        if ProcessInfo.processInfo.environment["ZV_REQUIRE_SYSTEM_COMPOSITE_AGENT"] == "1" {
            XCTAssertTrue(systemCanSign, "The Apple-signed SSH client must support the standard composite identity")
        }
        let socketDir = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let sockets = try DeveloperSockets(directory: socketDir, store: vault, session: session)
        defer { sockets.stop(); try? FileManager.default.removeItem(at: socketDir) }
        for source in [generated, imported] {
            let identity = try SSHIdentity(source)
            try await vault.save(Entry(kind: .ssh, title: "Test", secret: source), item: UUID(), parents: [], session: session)
            let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(signed) + SSHWire.word(0)
            var reply = try await SSHReader(data: vault.agentReply(packet, session: session, peer: "synthetic.ssh"))
            XCTAssertEqual(try reply.take(1), Data([14]))
            var signature = try SSHReader(data: reply.field())
            XCTAssertEqual(try signature.string(), identity.algorithm)
            let payload = try signature.field()
            for tampered in [nil, 0, 2420] as [Int?] {
                var bytes = payload
                if let tampered { bytes[tampered] ^= 1 }
                let header = Data("SSHSIG".utf8) + SSHWire.word(1) + SSHWire.field(identity.publicBlob)
                let frame = header + namespace + reserved + hash + SSHWire.field(SSHWire.text(identity.algorithm) + SSHWire.field(bytes))
                let armor = "-----BEGIN SSH SIGNATURE-----\n" + frame.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) + "\n-----END SSH SIGNATURE-----\n"
                let file = root.appendingPathComponent("fixture.sig")
                try armor.write(to: file, atomically: true, encoding: .utf8)
                try run(keygen, ["-Y", "check-novalidate", "-n", "zv-interop", "-s", file.path], input: message, success: tampered == nil)
            }
            let exported = try identity.exportPrivateKey(source: source, comment: "fixture")
            try run(script, ["--fixture-stdin"], input: Data(exported.utf8))
            if systemCanSign {
                try run(script, ["--agent-stdin"], input: Data(identity.authorizedKey.utf8), socket: sockets.agentURL)
            }
        }
    }
}
#endif
