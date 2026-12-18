import XCTest
import CryptoKit
import Darwin
@testable import VaultCore

final class DeveloperTests: XCTestCase {
    func testMFAMatchesAnExactSavedAccount() throws {
        func row(kind: Entry.Kind, user: String, host: String, secret: String) -> Revision {
            var entry = Entry(kind: kind, title: user, username: user, secret: secret)
            entry.service = host
            return Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        }
        let login = row(kind: .login, user: "alex", host: "example.test", secret: "synthetic")
        let other = row(kind: .login, user: "blair", host: "example.test", secret: "synthetic")
        let factor = row(kind: .totp, user: "alex", host: "example.test", secret: "JBSWY3DPEHPK3PXP")
        let bad = row(kind: .totp, user: "blair", host: "example.test", secret: "!")
        XCTAssertEqual(PasswordAudit.loginsWithoutSavedMFA([login, other, factor, bad]), [other])
        let heads = [login, other, factor, bad]
        XCTAssertEqual(PasswordAudit.timeCode(for: login, in: heads)?.revisionID, factor.id)
        XCTAssertEqual(PasswordAudit.timeCode(for: factor, in: heads)?.revisionID, factor.id)
        XCTAssertNil(PasswordAudit.timeCode(for: bad, in: heads))
        let replaced = Revision(id: factor.id, item: factor.item, parents: [], value: bad.value)
        XCTAssertNil(PasswordAudit.timeCode(for: replaced, in: heads))
        XCTAssertNil(PasswordAudit.timeCode(for: other, in: heads))
        let composed = row(kind: .login, user: "caf\u{e9}", host: "example.test", secret: "mock")
        let decomposed = row(kind: .totp, user: "cafe\u{301}", host: "example.test", secret: "JBSWY3DPEHPK3PXP")
        XCTAssertNil(PasswordAudit.timeCode(for: composed, in: [composed, decomposed]))
        XCTAssertEqual(PasswordAudit.loginsWithoutSavedMFA([composed, decomposed]), [composed])
        let duplicate = Revision(id: UUID(), item: UUID(), parents: [], value: factor.value)
        XCTAssertNil(PasswordAudit.timeCode(for: login, in: heads + [duplicate]))
        let conflict = Revision(id: UUID(), item: factor.item, parents: [], value: factor.value)
        XCTAssertNil(PasswordAudit.timeCode(for: login, in: heads + [conflict]))
        XCTAssertNil(PasswordAudit.timeCode(for: factor, in: heads + [conflict]))
    }

    func testMFASetupRequiresTheSameAccountAsTheAudit() throws {
        var login = Entry(kind: .login, title: "Fixture", username: "  alex  ", secret: "fixture")
        XCTAssertNil(PasswordAudit.mfaAccount(for: login))
        login.service = "https://example.test"
        XCTAssertNil(PasswordAudit.mfaAccount(for: login))
        login.service = "ExAmple.TEST"
        let account = try XCTUnwrap(PasswordAudit.mfaAccount(for: login))
        XCTAssertEqual(account.domain, "example.test")
        XCTAssertEqual(account.username, "alex")
        login.username = "  "
        XCTAssertNil(PasswordAudit.mfaAccount(for: login))
    }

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

    func testTOTPRejectsAmbiguousInputsAndMatchesSHA2Vectors() throws {
        for seed in ["ſAAAAAAA", "ßAAAAAA", "otpauth://user@totp/mock?secret=MY",
                     "otpauth://totp:443/mock?secret=MY", "otpauth://totp/mock?secret=MY#ignored"] {
            XCTAssertThrowsError(try TimeCode(seed))
        }
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA===="
        let sha512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA="
        for (algorithm, secret, expected) in [("SHA256", sha256, "46119246"), ("SHA512", sha512, "90693936")] {
            let token = try TimeCode("otpauth://totp/mock?digits=8&algorithm=\(algorithm)&secret=\(secret)")
            XCTAssertEqual(token.code(at: Date(timeIntervalSince1970: 59)), expected)
        }
    }

    func testCurrentCodeUsesConfiguredPeriodAcrossRollover() throws {
        let token = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=45")
        let before = token.current(at: Date(timeIntervalSince1970: 89.9))
        let after = token.current(at: Date(timeIntervalSince1970: 90))
        XCTAssertEqual(before.code, "94287082")
        XCTAssertEqual(before.remaining, 1)
        XCTAssertEqual(after.code, "37359152")
        XCTAssertEqual(after.remaining, 45)
    }

    func testOfflineBreachRangeValidatesTheSelectedFile() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let password = "mock-login-fixture"
        let digest = Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
        let file = folder.appendingPathComponent(String(digest.prefix(5)) + ".txt")
        do { _ = try await PasswordAudit.offlineBreachCount(password: password, directory: folder); XCTFail("Missing range") }
        catch PasswordAudit.RangeError.missing {}
        for line in [digest + ":71", String(digest.dropFirst(5)) + ":71\r\n"] {
            try Data(line.utf8).write(to: file)
            let count = try await PasswordAudit.offlineBreachCount(password: password, directory: folder)
            XCTAssertEqual(count, 71)
        }
        try Data((String(repeating: "0", count: 35) + ":2").utf8).write(to: file)
        let missing = try await PasswordAudit.offlineBreachCount(password: password, directory: folder)
        XCTAssertEqual(missing, 0)
        let unrelated = String(repeating: "A", count: 35)
        let duplicate = unrelated + ":2\r\n" + digest.prefix(5) + unrelated.lowercased() + ":9"
        for invalid in ["", "malformed", digest + ":-1", digest + ":3\n" + digest + ":3",
                        duplicate, digest + ":71\n" + duplicate,
                        digest + ":1\r\n" + String(repeating: ":", count: 1_000_000),
                        digest + ":" + String(repeating: "0", count: 1_000_000)] {
            try Data(invalid.utf8).write(to: file)
            do { _ = try await PasswordAudit.offlineBreachCount(password: password, directory: folder); XCTFail("Malformed range accepted") }
            catch PasswordAudit.RangeError.invalid {}
        }
        let target = folder.appendingPathComponent("valid.txt")
        try Data((digest + ":71").utf8).write(to: target)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        do { _ = try await PasswordAudit.offlineBreachCount(password: password, directory: folder); XCTFail("Followed a symlink") }
        catch PasswordAudit.RangeError.invalid {}

        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(mkfifo(file.path, 0o600), 0)
        let finished = expectation(description: "Reject the FIFO with no writer")
        let read = Task {
            defer { finished.fulfill() }
            do { _ = try await PasswordAudit.offlineBreachCount(password: password, directory: folder); XCTFail("Accepted a FIFO") }
            catch PasswordAudit.RangeError.invalid {}
        }
        await fulfillment(of: [finished], timeout: 2)
        // Release a blocked reader after a timeout so a regression cannot hang the suite.
        let writer = Darwin.open(file.path, O_WRONLY | O_NONBLOCK)
        if writer >= 0 { Darwin.close(writer) }
        try await read.value
    }

    func testOfflineBreachRangeRejectsInterruptedOrReplacedFilesAndRetries() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let original = Data("mock-original".utf8)
        let updated = Data("mock-replaced".utf8)
        XCTAssertEqual(original.count, updated.count)
        try original.write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }

        func expectFailure(_ read: (FileHandle, Int) throws -> Data?) {
            XCTAssertThrowsError(try PasswordAudit.readRange(file, read: read)) { error in
                XCTAssertEqual(error as? PasswordAudit.RangeError, .unavailable)
                XCTAssertFalse(error.localizedDescription.contains(file.lastPathComponent))
            }
        }
        expectFailure { _, _ in nil }
        expectFailure { _, _ in throw CocoaError(.fileReadNoPermission, userInfo: [NSFilePathErrorKey: file.path]) }
        expectFailure { input, size in
            let bytes = try input.read(upToCount: size)
            try updated.write(to: file, options: .atomic)
            return bytes
        }
        XCTAssertEqual(try PasswordAudit.readRange(file), updated)
        expectFailure { input, size in
            let bytes = try input.read(upToCount: size)
            try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1)], ofItemAtPath: file.path)
            return bytes
        }
        XCTAssertEqual(try PasswordAudit.readRange(file) { input, _ in try input.read(upToCount: 2) }, updated)
    }

    private func mockCertificate(for publicKey: Curve25519.Signing.PublicKey) throws -> (String, Data) {
        let type = "ssh-ed25519-cert-v01@openssh.com"
        var bytes = SSHWire.text(type) + SSHWire.field(Data([1])) + SSHWire.field(publicKey.rawRepresentation)
        bytes += Data(repeating: 0, count: 8) + SSHWire.word(1)
        bytes += SSHWire.text("fixture") + SSHWire.field(Data()) + Data(repeating: 0, count: 16)
        for _ in 0..<3 { bytes += SSHWire.field(Data()) }
        let ca = Curve25519.Signing.PrivateKey()
        bytes += SSHWire.field(SSHWire.text("ssh-ed25519") + SSHWire.field(ca.publicKey.rawRepresentation))
        let signature = try ca.signature(for: bytes)
        bytes += SSHWire.field(SSHWire.text("ssh-ed25519") + SSHWire.field(signature))
        return (type, bytes)
    }

    func testSSHApprovalTitleAndCertificatePrivacy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock approval passphrase")
        let key = Curve25519.Signing.PrivateKey()
        let (type, bytes) = try mockCertificate(for: key.publicKey)
        var entry = Entry(kind: .ssh, title: " Mock work ", secret: "ed25519:" + key.rawRepresentation.base64EncodedString())
        entry.sshCertificate = type + " " + bytes.base64EncodedString()
        func identities() -> [SSHAgentIdentity] {
            VaultStore.sshAgentIdentities([Revision(id: UUID(), item: UUID(), parents: [], value: entry)])
        }
        func check(_ identity: SSHAgentIdentity, reveal: Bool, title: String?) async throws {
            let packet = Data([13]) + SSHWire.field(identity.blob) + SSHWire.text("mock") + SSHWire.word(0)
            do {
                _ = try await store.agentReply(packet, box: session.box, identities: [identity],
                    peer: "com.apple.ssh-keygen", revealComments: reveal) { request in
                    XCTAssertEqual(request.keyTitle, title)
                    XCTAssertEqual(request.usedCertificate, identity.blob == bytes)
                    XCTAssertEqual(request.process, "ssh-keygen")
                    throw SSHAgentRequest.End.refused
                }
                XCTFail("Refused mock approval signed")
            } catch SSHAgentRequest.End.refused {}
        }
        let keys = identities()
        XCTAssertEqual(keys.count, 2)
        for identity in keys {
            try await check(identity, reveal: true, title: "Mock work")
            try await check(identity, reveal: false, title: nil)
        }
        for title in ["Mock\nwork", "Mock\u{202E}work"] {
            entry.title = title
            try await check(XCTUnwrap(identities().first), reveal: true, title: nil)
        }
        await store.lock(session.box)
        for identity in keys.map(\.publicOnly) {
            XCTAssertEqual(identity.title, "")
            XCTAssertEqual(identity.comment, "")
            try await check(identity, reveal: false, title: nil)
        }
    }

    func testMCPSSHExecutablePolicy() {
        let project = MCPProject(directoryID: "mock", services: [], keys: ["deploy"])
        let allowed = ["/usr/bin/ssh", "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git",
                       "/opt/homebrew/Cellar/git/2.47.0/bin/git", "/usr/local/Cellar/git/2.47.0/bin/git"]
        let denied = ["/tmp/git", "/opt/homebrew/bin/ssh", "/usr/bin/ssh-keygen", "/usr/local/Cellar/git/2/bin/ssh"]
            + ["", ".", "..", "2/sub", "2\n", "2\u{202E}"].map { "/opt/homebrew/Cellar/git/\($0)/bin/git" }
        for path in allowed + denied {
            let request = RunRequest(vault: "Mock", argv: [path, "mock"], cwd: "/mock", op: "ssh",
                                     source: "mcp", sshKey: "deploy", project: project)
            XCTAssertEqual(AgentPolicy.isAllowedSSHExecutable(path), allowed.contains(path), path)
            XCTAssertEqual(AgentPolicy.accepts(request), allowed.contains(path), path)
        }
    }

    func testPublicKeyCertificateBindingAndPKCS8() throws {
        let scalar = Curve25519.Signing.PrivateKey()
        let seed = scalar.rawRepresentation
        let pkcs8 = Data([0x30,0x2e,2,1,0,0x30,5,6,3,0x2b,0x65,0x70,4,0x22,4,0x20]) + seed
        let ed = try SSHIdentity("-----BEGIN PRIVATE KEY-----\n" + pkcs8.base64EncodedString() + "\n-----END PRIVATE KEY-----")
        let expected = try SSHIdentity("ed25519:" + seed.base64EncodedString())
        XCTAssertEqual(ed.fingerprint, expected.fingerprint)
        let pub = try SSHPublicIdentity(ed.authorizedKey + " fixture comment")
        XCTAssertEqual(pub.fingerprint, ed.fingerprint)
        let (type, bytes) = try mockCertificate(for: scalar.publicKey)
        let cert = type + " " + bytes.base64EncodedString()
        XCTAssertEqual(try SSHPublicIdentity(cert).fingerprint, ed.fingerprint)
        XCTAssertEqual(try ed.certificateBlob(cert), bytes)
        let other = try SSHIdentity(SSHIdentity.generate(.ed25519))
        XCTAssertThrowsError(try other.certificateBlob(cert))
        XCTAssertThrowsError(try SSHPublicIdentity(ed.authorizedKey + "\n" + other.authorizedKey))
        XCTAssertThrowsError(try SSHPublicIdentity("ssh-rsa " + ed.publicBlob.base64EncodedString()))

        #if os(macOS)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let files = SSHPublicKeyFiles(root: directory)
        let box = Box(id: UUID(), name: "Fixture vault")
        let item = UUID()
        var entry = Entry(kind: .ssh, title: "Private title", secret: "ed25519:" + seed.base64EncodedString())
        entry.sshComment = "Private comment"
        entry.sshCertificate = cert + " Certificate comment"
        func projection() -> [SSHAgentIdentity] {
            VaultStore.sshAgentIdentities([Revision(id: UUID(), item: item, parents: [], value: entry)])
        }
        let published = try XCTUnwrap(files.publish(projection(), for: box)[item])
        let certificateFile = try XCTUnwrap(published.certificate)
        XCTAssertEqual(try String(contentsOf: published.publicKey, encoding: .utf8), ed.authorizedKey + "\n")
        XCTAssertEqual(try String(contentsOf: certificateFile, encoding: .utf8), cert + "\n")
        entry.sshCertificate = nil
        let updated = try XCTUnwrap(files.publish(projection(), for: box)[item])
        XCTAssertEqual(updated.publicKey, published.publicKey)
        XCTAssertNil(updated.certificate)
        XCTAssertFalse(FileManager.default.fileExists(atPath: certificateFile.path))
        XCTAssertTrue(try files.publish(projection() + projection(), for: box).isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: published.publicKey.path))
        try files.clear()
        let unrelated = directory.appendingPathComponent("ssh-identities")
        try FileManager.default.createDirectory(at: unrelated, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let sentinel = unrelated.appendingPathComponent("user-file")
        try Data([1]).write(to: sentinel)
        XCTAssertThrowsError(try files.publish(projection(), for: box))
        XCTAssertThrowsError(try files.clear())
        XCTAssertEqual(try Data(contentsOf: sentinel), Data([1]))
        #endif
    }

    func testSSHApprovalOnlyRecognizesCompleteContextForTheRequestedKey() throws {
        let key = try SSHIdentity(SSHIdentity.generate(.ed25519)).publicBlob
        let hostKey = try SSHIdentity(SSHIdentity.generate(.ed25519)).publicBlob
        let hostLine = "fixture.example ssh-ed25519 " + hostKey.base64EncodedString()
        let login = SSHWire.field(Data([1])) + Data([50]) + SSHWire.text("fixture") + SSHWire.text("ssh-connection")
        let fields = Data([1]) + SSHWire.text("ssh-ed25519") + SSHWire.field(key)
        let ordinary = login + SSHWire.text("publickey") + fields
        let hostBound = login + SSHWire.text("publickey-hostbound-v00@openssh.com") + fields + SSHWire.field(hostKey)
        XCTAssertEqual(SSHRequestPurpose.parse(ordinary, signingKey: key), .login(user: "fixture", knownHost: nil))
        XCTAssertEqual(SSHRequestPurpose.parse(hostBound, signingKey: key) { SSHRequestPurpose.hostName(for: $0, in: hostLine) },
                       .login(user: "fixture", knownHost: "fixture.example"))
        XCTAssertNil(SSHRequestPurpose.parse(ordinary, signingKey: hostKey))
        XCTAssertNil(SSHRequestPurpose.parse(ordinary + Data([0]), signingKey: key))
        XCTAssertNil(SSHRequestPurpose.hostName(for: hostKey, in: hostLine + "\n" + hostLine.replacingOccurrences(of: "fixture.example", with: "alias.example")))
        XCTAssertNil(SSHRequestPurpose.hostName(for: key, in: hostLine))

        let preamble = Data("SSHSIG".utf8)
        let digest = SSHWire.field(Data(repeating: 1, count: 32))
        let tail = SSHWire.field(Data()) + SSHWire.text("sha256") + digest
        XCTAssertEqual(SSHRequestPurpose.parse(preamble + SSHWire.text("git") + tail, signingKey: key), .signature(namespace: "git"))
        XCTAssertNil(SSHRequestPurpose.parse(preamble + SSHWire.text(" git ") + tail, signingKey: key))
        XCTAssertNil(SSHRequestPurpose.parse(preamble + SSHWire.text("git\u{202e}") + tail, signingKey: key))
        XCTAssertNil(SSHRequestPurpose.parse(preamble + SSHWire.text("git") + tail.dropLast(), signingKey: key))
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

    func testEmptyLoginPasswordsAreMissingRatherThanReused() {
        let logins = ["one", "two"].map { title in
            Revision(id: UUID(), item: UUID(), parents: [], value: Entry(kind: .login, title: title, secret: ""))
        }
        let findings = PasswordAudit.findings(logins)
        XCTAssertEqual(findings.count, 2)
        XCTAssertTrue(findings.allSatisfy { $0.missing && !$0.reused && !$0.short && $0.pattern == nil })
    }

    func testAuditFlagsWholePasswordPatterns() throws {
        func finding(_ password: String, kind: Entry.Kind = .login) -> PasswordFinding? {
            let entry = Entry(kind: kind, title: "fixture", secret: password)
            let row = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
            return PasswordAudit.findings([row]).first
        }
        for password in ["abababababab", "testtesttest", String(repeating: "词", count: 12)] {
            let result = try XCTUnwrap(finding(password))
            XCTAssertEqual(result.pattern, .repetition)
            XCTAssertFalse(result.short)
            XCTAssertFalse(result.reused)
        }
        for password in ["ABCDEFGHIJKL", "zyxwvutsrqpo", "123456789012", "210987654321"] {
            XCTAssertEqual(finding(password)?.pattern, .sequence)
        }
        XCTAssertNil(finding("abcdefghijkL"))
        XCTAssertNil(finding("testtesttest-with-a-suffix"))
        XCTAssertNil(finding("abababababab", kind: .secret))
        XCTAssertEqual(finding("111111")?.short, true)
        XCTAssertEqual(finding("111111")?.pattern, .repetition)
    }

    func testLoginPasswordGeneratorRespectsBothWebsiteFormats() {
        let lettersAndNumbers = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let symbols = "!#$%&()*+,-.:=?@_"
        for includingSymbols in [true, false] {
            let allowed = lettersAndNumbers + (includingSymbols ? symbols : "")
            for _ in 0..<32 {
                let password = LoginPasswordGenerator.generate(includingSymbols: includingSymbols)
                XCTAssertEqual(password.utf8.count, 24)
                XCTAssertTrue(password.allSatisfy(allowed.contains))
                XCTAssertTrue(password.contains(where: { $0.isUppercase }))
                XCTAssertTrue(password.contains(where: { $0.isLowercase }))
                XCTAssertTrue(password.contains(where: { $0.isNumber }))
                XCTAssertEqual(password.contains(where: symbols.contains), includingSymbols)
            }
        }
    }

    func testGeneratorLengthEntropyAndAlternativeFormats() throws {
        for length in [12, 64] {
            XCTAssertEqual(LoginPasswordGenerator.generate(includingSymbols: false, length: length).count, length)
        }
        // Three positions require one uppercase, one lowercase and one digit in any order.
        XCTAssertEqual(LoginPasswordGenerator.entropy(includingSymbols: false, length: 3),
                       log2(6.0 * 26 * 26 * 10), accuracy: 1e-10)
        for count in [3, 12] {
            let phrase = try SecretGenerator.passphrase(wordCount: count).split(separator: "-")
            XCTAssertEqual(phrase.count, count)
            XCTAssertTrue(phrase.allSatisfy { Mnemonic.englishWords.contains(String($0)) })
        }
        for count in [16, 64] {
            let key = try SecretGenerator.apiKey(byteCount: count)
            XCTAssertTrue(key.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-_".contains($0)) })
            let raw = key.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let padding = String(repeating: "=", count: (4 - raw.count % 4) % 4)
            XCTAssertEqual(Data(base64Encoded: raw + padding)?.count, count)
        }
        XCTAssertThrowsError(try SecretGenerator.passphrase(wordCount: 2))
        XCTAssertThrowsError(try SecretGenerator.apiKey(byteCount: 65))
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
            case .mldsa44Ed25519:
                XCTAssertEqual(try pub.field().count, 1344)
                XCTAssertEqual(signature.count, 2484)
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

    func testSSHSigningPromptDistinguishesKeyAndRequest() throws {
        let first = try SSHIdentity(SSHIdentity.generate(.ed25519))
        let second = try SSHIdentity(SSHIdentity.generate(.ed25519))
        func prompt(_ identity: SSHIdentity, requestID: String) -> String {
            VaultStore.sshSigningReason(peer: "com.apple.ssh", box: "Fixture", title: "SSH",
                                          fingerprint: identity.fingerprint, requestID: requestID)
        }
        let reason = prompt(first, requestID: "request1")
        XCTAssertTrue(reason.hasPrefix("允许 ssh 用「Fixture / SSH」签名一次？"))
        XCTAssertNotEqual(reason, prompt(second, requestID: "request1"))
        XCTAssertNotEqual(reason, prompt(first, requestID: "request2"))
    }

    func testSoftwareSSHPrivateKeyExportPreservesKeyIdentity() throws {
        let comment = "Fixture Name <fixture@example.test>"
        for algorithm in SSHAlgorithm.allCases {
            let source = try SSHIdentity.generate(algorithm)
            let original = try SSHIdentity(source)
            var exported = try original.exportPrivateKey(source: source, comment: comment)
            let restored = try SSHIdentity(exported)
            XCTAssertEqual(restored.publicBlob, original.publicBlob)
            XCTAssertTrue(exported.hasSuffix("\n"))
            if algorithm == .ed25519 || algorithm == .mldsa44Ed25519 {
                XCTAssertTrue(exported.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
                XCTAssertEqual(restored.importedComment, comment)
                let importedSource = exported.replacingOccurrences(of: "\n", with: "\r\n")
                let imported = try SSHIdentity(importedSource)
                let normalized = try imported.exportPrivateKey(source: importedSource, comment: nil)
                XCTAssertTrue(normalized == exported)
                exported = normalized
            }
            #if os(macOS)
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            defer { try? FileManager.default.removeItem(at: directory) }
            let keygen: URL
            if algorithm == .mldsa44Ed25519 {
                guard let bin = ProcessInfo.processInfo.environment["ZV_OPENSSH_DIR"] else { continue }
                keygen = URL(fileURLWithPath: bin).appendingPathComponent("ssh-keygen")
            } else {
                keygen = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            }
            let fifo = directory.appendingPathComponent("fixture")
            XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
            let reader = Process(), output = Pipe()
            reader.executableURL = keygen
            reader.arguments = ["-y", "-f", fifo.path]
            reader.standardOutput = output
            try reader.run()
            let writer = try FileHandle(forWritingTo: fifo)
            try writer.write(contentsOf: Data(exported.utf8))
            try writer.close()
            let publicLine = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            reader.waitUntilExit()
            XCTAssertEqual(reader.terminationStatus, 0)
            let publicIdentity = try SSHPublicIdentity(publicLine)
            XCTAssertEqual(publicIdentity.keyBlob, original.publicBlob)
            #endif
        }
    }

    func testOpenSSHCommentsRoundTripWithoutChangingKeyIdentity() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let publicKey = privateKey.publicKey.rawRepresentation
        let algorithm = SSHWire.text("ssh-ed25519")
        let blob = algorithm + SSHWire.field(publicKey)
        let comment = "Fixture Name <fixture@example.test>"
        var inner = SSHWire.word(1) + SSHWire.word(1) + algorithm + SSHWire.field(publicKey)
        inner += SSHWire.field(privateKey.rawRepresentation + publicKey) + SSHWire.text(comment)
        let padding = (8 - inner.count % 8) % 8
        inner += Data((0..<padding).map { UInt8($0 + 1) })
        var binary = Data("openssh-key-v1\0".utf8) + SSHWire.text("none") + SSHWire.text("none")
        binary += SSHWire.field(Data()) + SSHWire.word(1) + SSHWire.field(blob) + SSHWire.field(inner)
        let source = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + binary.base64EncodedString() + "\n-----END OPENSSH PRIVATE KEY-----"
        let imported = try SSHIdentity(source)
        XCTAssertEqual(imported.importedComment, comment)
        XCTAssertTrue(imported.authorizedKey.hasSuffix(" " + comment))

        var entry = Entry(kind: .ssh, title: "Synthetic SSH", secret: source)
        entry.sshComment = "rebuilt@example.test"
        let restored = try JSONDecoder().decode(Entry.self, from: JSONEncoder().encode(entry))
        let edited = try SSHPublicIdentity(imported.authorizedKey(comment: restored.sshComment))
        XCTAssertEqual(edited.comment, entry.sshComment)
        XCTAssertTrue(edited.authorizedKey.hasSuffix(" rebuilt@example.test"))
        XCTAssertEqual(edited.keyBlob, blob)
        XCTAssertEqual(edited.fingerprint, imported.fingerprint)
        XCTAssertNil(try SSHPublicIdentity(imported.authorizedKey(comment: "")).comment)
        XCTAssertNil(SSHIdentity.normalizedComment("test\nssh-ed25519 injection"))

        var oldEntry = entry
        oldEntry.sshComment = nil
        let revisionID = UUID(), item = UUID()
        let oldRevision = Revision(id: revisionID, item: item, parents: [], value: oldEntry)
        let newRevision = Revision(id: revisionID, item: item, parents: [], value: restored)
        var history = History()
        XCTAssertTrue(try history.insert(newRevision))
        XCTAssertThrowsError(try history.insert(oldRevision))
        XCTAssertEqual(history.byID[revisionID]?.value?.sshComment, entry.sshComment)
    }

    #if os(macOS)
    func testRSAImportFromOpenSSLPKCS8() throws {
        let original = try SSHIdentity.generate(.rsa)
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = ["pkcs8", "-topk8", "-nocrypt"]
        process.standardInput = input; process.standardOutput = output
        try process.run()
        try input.fileHandleForWriting.write(contentsOf: Data(original.utf8))
        try input.fileHandleForWriting.close()
        let converted = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        let imported = try SSHIdentity(String(decoding: converted, as: UTF8.self))
        XCTAssertEqual(try SSHIdentity(original).publicBlob, imported.publicBlob)
    }

    func testClosingScopedEndpointDisconnectsOnlyItsAcceptedClients() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Fixture", password: "Synthetic scoped agent passphrase")
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: store, session: session)
        defer { sockets.stop() }
        func pair() throws -> [Int32] {
            var fds = [Int32](repeating: -1, count: 2)
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw VaultError.io }
            return fds
        }
        let owner = try pair()
        defer { owner.forEach { close($0) } }
        let entry = Entry(kind: .ssh, title: "mock", secret: try SSHIdentity.generate(.ed25519))
        try await store.save(entry, item: UUID(), parents: [], session: session)
        let request = RunRequest(vault: session.box.name, op: "ssh", sshKey: entry.title)
        let grant = try await store.prepareSSHScope(request, host: sockets.cli)
        let (endpoint, listener) = try sockets.scopedSocket(grant: grant, owner: owner[0])
        let first = try pair(), second = try pair(), other = try pair()
        defer {
            for fds in [first, second, other] { sockets.closeClient(fds[0]); close(fds[1]) }
        }
        XCTAssertTrue(sockets.trackClient(first[0], at: endpoint))
        XCTAssertTrue(sockets.trackClient(second[0], at: endpoint))
        XCTAssertTrue(sockets.trackClient(other[0], at: sockets.agentURL))
        sockets.removeScopedSocket(endpoint, listener)
        XCTAssertFalse(sockets.trackClient(owner[0], at: endpoint))
        var byte: UInt8 = 1
        XCTAssertEqual(recv(first[1], &byte, 1, MSG_DONTWAIT), 0)
        XCTAssertEqual(recv(second[1], &byte, 1, MSG_DONTWAIT), 0)
        XCTAssertEqual(send(other[0], &byte, 1, 0), 1)
        XCTAssertEqual(recv(other[1], &byte, 1, MSG_DONTWAIT), 1)
    }

    func testSystemSSHKeygenSignsAndVerifiesThroughBothAgents() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let mock = DeviceUnlockOperations(evaluate: { _, _, _ in true }, wrap: { box, key, _, _, algorithm in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(),
                           wrapped: key.withUnsafeBytes { Data($0) }, algorithm: algorithm)
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) })
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256),
                                   deviceUnlock: mock)
        let password = "Mock SSH signing passphrase"
        let session = try await store.createAndUnlock(name: "Mock", password: password)
        try await store.enableBiometrics(session, password: password)
        let entry = try Entry(kind: .ssh, title: "mock", secret: SSHIdentity.generate(.ed25519))
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: store, session: session)
        defer { sockets.stop() }
        var owner = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &owner) == 0 else { throw VaultError.io }
        defer { owner.forEach { close($0) } }
        let request = RunRequest(vault: session.box.name, op: "ssh", sshKey: entry.title)
        let grant = try await store.prepareSSHScope(request, host: sockets.cli)
        let (limited, listener) = try sockets.scopedSocket(grant: grant, owner: owner[0])
        defer { sockets.removeScopedSocket(limited, listener) }

        let key = root.appendingPathComponent("mock.pub"), signers = root.appendingPathComponent("signers")
        let publicKey = try SSHIdentity(entry.secret).authorizedKey
        try Data((publicKey + "\n").utf8).write(to: key)
        try Data(("mock " + publicKey + "\n").utf8).write(to: signers)
        for socket in [sockets.agentURL, limited] {
            let message = root.appendingPathComponent(socket.lastPathComponent + ".message")
            try Data("mock Git payload".utf8).write(to: message)
            func keygen(_ args: [String]) throws {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
                process.arguments = ["-q", "-Y"] + args
                process.environment = ["SSH_AUTH_SOCK": socket.path]
                let input = try FileHandle(forReadingFrom: message)
                defer { try? input.close() }
                process.standardInput = input
                try process.run()
                process.waitUntilExit()
                XCTAssertEqual(process.terminationStatus, 0)
            }
            try keygen(["sign", "-n", "git", "-f", key.path, message.path])
            try keygen(["verify", "-n", "git", "-f", signers.path, "-I", "mock", "-s", message.path + ".sig"])
        }
        let events = try await store.sshAudit(session, item: item)
        XCTAssertEqual(events.map(\.process), ["com.apple.ssh-keygen", "com.apple.ssh-keygen"])
        XCTAssertEqual(events.map(\.result), [.signed, .signed])
        XCTAssertEqual(events.map(\.purpose), [.git, .git])
        XCTAssertEqual(events.compactMap(\.trace?.sshSelectionID), [grant.selectionID])
    }

    func testSystemSSHAddListsOnlySessionKeysAndLockRevokesAccess() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成箱", password: "Synthetic fixture synthetic passphrase")
        let key = try SSHIdentity.generate(.ecdsa)
        var entry = Entry(kind: .ssh, title: "fixture", secret: key)
        entry.sshComment = "Fixture Name <fixture@example.test>"
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        let heads = try await store.heads(session)
        let revision = try XCTUnwrap(heads.first { $0.item == item })
        do {
            _ = try await store.revealSSHPrivateKey(revision, session: session)
            XCTFail("Exported a private key without device authorization")
        } catch VaultError.deviceRequired {}

        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: store, session: session)
        defer { sockets.stop() }
        func list(at socket: URL? = nil) throws -> (Int32, String) {
            let p = Process(), output = Pipe()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            p.arguments = ["-L"]; p.environment = ["SSH_AUTH_SOCK": (socket ?? sockets.agentURL).path]
            p.standardOutput = output; p.standardError = output
            try p.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return (p.terminationStatus, String(decoding: data, as: UTF8.self))
        }
        let (status, output) = try list()
        XCTAssertEqual(status, 0, output)
        XCTAssertEqual(output, try SSHIdentity(key).authorizedKey(comment: entry.sshComment) + "\n")
        // Exercise the signed system client's policy on both listeners.
        var owner = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &owner) == 0 else { throw VaultError.io }
        defer { owner.forEach { close($0) } }
        let request = RunRequest(vault: session.box.name, op: "ssh", sshKey: entry.title)
        let grant = try await store.prepareSSHScope(request, host: sockets.cli)
        let (limited, listener) = try sockets.scopedSocket(grant: grant, owner: owner[0])
        XCTAssertNotEqual(try list(at: limited).0, 0)
        sockets.removeScopedSocket(limited, listener)
        XCTAssertFalse(FileManager.default.fileExists(atPath: limited.path))
        let composite = try Entry(kind: .ssh, title: "Composite fixture", secret: SSHIdentity.generate(.mldsa44Ed25519))
        try await store.save(composite, item: UUID(), parents: [], session: session)
        let mixed = try list()
        XCTAssertEqual(mixed.0, 0)
        XCTAssertTrue(mixed.1.contains(output), "A composite identity must not hide another key from the system client")
        // This fixture has no device authorization. A real OpenSSH test must fail.
        do {
            try await sockets.testSignature(publicKey: SSHIdentity(key).authorizedKey)
            XCTFail("Accepted an unauthorized signing request")
        } catch AssetError.signatureTest {}
        let events = try await store.sshAudit(session, item: item)
        XCTAssertEqual(events.map(\.result), [.enrollmentRequired])
        XCTAssertEqual(events.first?.fingerprint, try SSHIdentity(key).fingerprint)
        XCTAssertNil(events.first?.enclavePolicy)
        await store.lockAll()
        do {
            _ = try await store.revealSSHPrivateKey(revision, session: session)
            XCTFail("Exported a private key after locking the vault")
        } catch VaultError.locked {}
        XCTAssertNotEqual(try list().0, 0)
        sockets.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: sockets.agentURL.path))
    }
    #endif
}
