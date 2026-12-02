import XCTest
import CryptoKit
@testable import VaultCore

final class DeveloperTests: XCTestCase {
    func testTOTPAndEnvironment() throws {
        let token = try TimeCode("otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")
        XCTAssertEqual(token.code(at: Date(timeIntervalSince1970: 59)), "94287082")
        XCTAssertEqual(token.code(at: Date(timeIntervalSince1970: 1111111109)), "07081804")
        XCTAssertThrowsError(try TimeCode("otpauth://hotp/test?secret=MY"))
        XCTAssertThrowsError(try TimeCode("MZ======"))
        XCTAssertEqual(try EnvironmentSet.parse("# demo\nA=a=b\n_B=\n"), ["A":"a=b","_B":""])
        for invalid in ["", "A=1\nA=2", "0NAME=x", "OK=x\0y"] {
            XCTAssertThrowsError(try EnvironmentSet.parse(invalid))
        }
    }

    func testMnemonicChecksumAndPasswordAudit() throws {
        for (first, last) in [("abandon", "about"), ("的", "在")] {
            let words = Array(repeating: first, count: 11) + [last]
            XCTAssertEqual(try Mnemonic.validate(words.joined(separator: " ")), words)
            XCTAssertThrowsError(try Mnemonic.validate(Array(repeating: first, count: 12).joined(separator: " ")))
        }
        func login(_ value: String, item: UUID) -> Revision {
            Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .login, title: "fixture", secret: value))
        }
        let item = UUID()
        let a = login("long-fixture-password", item: item)
        XCTAssertTrue(PasswordAudit.findings([a, login("long-fixture-password", item: item)]).isEmpty)
        let results = PasswordAudit.findings([a, login("long-fixture-password", item: UUID()), login("short", item: UUID())])
        XCTAssertEqual(results.filter(\.reused).count, 2)
        XCTAssertEqual(results.filter(\.short).count, 1)
    }

    func testSSHSignaturesAndPublicKeyFraming() throws {
        let message = Data("synthetic ssh message".utf8)
        for algorithm in SSHAlgorithm.allCases {
            let key = try SSHIdentity(SSHIdentity.generate(algorithm))
            var pub = SSHReader(data: key.publicBlob)
            XCTAssertEqual(try pub.string(), key.algorithm)
            let flags: UInt32 = algorithm == .rsa ? 4 : 0
            var frame = try SSHReader(data: key.signature(for: message, flags: flags))
            XCTAssertEqual(try frame.string(), algorithm == .rsa ? "rsa-sha2-512" : key.algorithm)
            let signature = try frame.field()
            XCTAssertEqual(frame.offset, frame.data.count)
            switch algorithm {
            case .ed25519:
                let ed = try Curve25519.Signing.PublicKey(rawRepresentation: pub.field())
                XCTAssertTrue(ed.isValidSignature(signature, for: message))
                XCTAssertFalse(ed.isValidSignature(signature, for: message + Data([0])))
            case .ecdsa:
                XCTAssertEqual(try pub.string(), "nistp256")
                let ec = try P256.Signing.PublicKey(x963Representation: pub.field())
                var pair = SSHReader(data: signature)
                var padded = Data()
                for _ in 0..<2 {
                    let part = try pair.field().drop { $0 == 0 }
                    XCTAssertLessThanOrEqual(part.count, 32)
                    padded += Data(repeating: 0, count: 32 - part.count) + part
                }
                XCTAssertTrue(try ec.isValidSignature(.init(rawRepresentation: padded), for: message))
            case .rsa:
                XCTAssertEqual(signature.count, 384)
                XCTAssertThrowsError(try key.signature(for: message, flags: 0))
            }
            XCTAssertThrowsError(try key.signature(for: message, flags: 64))
            XCTAssertThrowsError(try key.certificateBlob(key.authorizedKey))
        }
    }

    #if os(macOS)
    func testSystemSSHAddListsOnlySessionKeysAndLockRevokesAccess() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try OfflineStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成箱", password: "synthetic")
        let key = try SSHIdentity.generate(.ed25519)
        try await store.save(Entry(kind: .ssh, title: "fixture", secret: key), item: UUID(), parents: [], session: session)
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), helper: root.appendingPathComponent("missing"), store: store, session: session)
        defer { sockets.stop() }
        func list() throws -> (Int32, String) {
            let p = Process(), output = Pipe()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            p.arguments = ["-L"]; p.environment = ["SSH_AUTH_SOCK": sockets.agentURL.path]
            p.standardOutput = output; p.standardError = output
            try p.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return (p.terminationStatus, String(decoding: data, as: UTF8.self))
        }
        let (status, output) = try list()
        XCTAssertEqual(status, 0, output)
        XCTAssertTrue(try output.hasPrefix(SSHIdentity(key).authorizedKey))
        await store.lockAll()
        XCTAssertNotEqual(try list().0, 0)
        sockets.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: sockets.agentURL.path))
    }
    #endif
}
