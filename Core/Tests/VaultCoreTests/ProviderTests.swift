import XCTest
import CryptoKit
import LocalAuthentication
@testable import VaultCore

final class ProviderTests: XCTestCase {
    private let unavailableAlgorithm = -65_537

    func testPasskeyAlgorithmSelectionAndCBORLength() throws {
        let offered = [Int.min, PasskeyAlgorithm.es256.rawValue]
        let algorithm = try XCTUnwrap(PasskeyAlgorithm.preferred(from: offered, hardwareBound: false))
        XCTAssertEqual(algorithm, .es256)
        XCTAssertNil(PasskeyAlgorithm.preferred(from: [Int.min], hardwareBound: false))
        let passkey = try VaultPasskey(rp: "fixture.example", userHandle: Data([1]), algorithm: algorithm)
        XCTAssertEqual(try VaultPasskey(entry: passkey.entry(user: "fixture")).algorithm, algorithm)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(passkey)) as? [String: Any])
        XCTAssertEqual(fields.removeValue(forKey: "algorithm") as? Int, algorithm.rawValue)
        let untagged = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(try JSONDecoder().decode(VaultPasskey.self, from: untagged), passkey)

        let short = Data(repeating: 0x7f, count: 255)
        let long = short + Data([0x7f])
        XCTAssertEqual(PasskeyCBOR.byteString(short), Data([0x58, 0xff]) + short)
        XCTAssertEqual(PasskeyCBOR.byteString(long), Data([0x59, 0x01, 0x00]) + long)
    }

    func testMLDSA65PasskeyNegotiationAndRestoredAssertion() throws {
        guard #available(macOS 26, iOS 26, *) else { throw XCTSkip("CryptoKit ML-DSA requires OS 26") }
        for (offered, expected) in [([-49], PasskeyAlgorithm.mldsa65), ([-49, -7], .mldsa65), ([-7, -49], .es256)] {
            XCTAssertEqual(PasskeyAlgorithm.preferred(from: offered, hardwareBound: false), expected)
        }
        let passkey = try VaultPasskey(rp: "fixture.example", userHandle: Data([1]), algorithm: .mldsa65)
        let attestation = try passkey.attestation()
        // Parse the public bytes from the registered COSE_Key independently of the stored seed.
        let publicKey = try MLDSA65.PublicKey(rawRepresentation: attestation.suffix(1952))
        XCTAssertEqual(attestation.dropLast(1952).suffix(10), Data([0xa3, 1, 7, 3, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0]))
        let restored = try VaultPasskey(entry: passkey.entry(user: "fixture"))
        let challenge = try Cipher.random(32)
        let result = try restored.assertion(rp: passkey.rp, clientDataHash: challenge)
        XCTAssertEqual(result.signature.count, 3309)
        XCTAssertTrue(publicKey.isValidSignature(result.signature, for: result.authData + challenge))
        XCTAssertFalse(publicKey.isValidSignature(result.signature, for: result.authData + Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try restored.assertion(rp: "wrong.example", clientDataHash: challenge))
        #if os(macOS)
        if let node = ProcessInfo.processInfo.environment["ZV_NODE"] {
            let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("scripts/test-passkey.mjs")
            let process = Process(), input = Pipe()
            process.executableURL = URL(fileURLWithPath: node)
            process.arguments = [script.path, "--verify"]
            process.standardInput = input
            try process.run()
            let vector = ["pub": publicKey.rawRepresentation, "auth": result.authData, "challengeHash": challenge, "signature": result.signature]
            try input.fileHandleForWriting.write(contentsOf: JSONEncoder().encode(vector))
            try input.fileHandleForWriting.close()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
        }
        #endif
    }

    func testPasskeyRegistrationAndAssertion() throws {
        let handle = Data([1,2]), rp = "fixture.example"
        let key = try VaultPasskey(rp: rp, userHandle: handle)
        let hash = Data(repeating: 7, count: 32)
        let result = try key.assertion(rp: rp, clientDataHash: hash)
        let publicKey = try P256.Signing.PrivateKey(rawRepresentation: XCTUnwrap(key.privateScalar)).publicKey
        let signature = try P256.Signing.ECDSASignature(derRepresentation: result.signature)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: result.authData + hash))
        XCTAssertFalse(publicKey.isValidSignature(signature, for: result.authData + Data(repeating: 0, count: 32)))
        XCTAssertEqual(result.authData, Data(SHA256.hash(data: Data(rp.utf8))) + Data([13,0,0,0,0]))
        let attestation = try key.attestation()
        let start = try XCTUnwrap(attestation.range(of: Data(SHA256.hash(data: Data(rp.utf8))))?.lowerBound)
        XCTAssertEqual(attestation[start+32], 0x4d)
        XCTAssertEqual(attestation[start+53..<start+55], Data([0,32]))
        XCTAssertEqual(attestation[start+55..<start+87], key.credentialID)
        let point = publicKey.x963Representation
        XCTAssertTrue(attestation.suffix(32).elementsEqual(point.suffix(32)))
        XCTAssertNotNil(attestation.range(of: point[1..<33]))
        XCTAssertThrowsError(try key.assertion(rp: "other.example", clientDataHash: hash))
        XCTAssertThrowsError(try key.assertion(rp: rp, clientDataHash: Data()))
        XCTAssertThrowsError(try VaultPasskey(rp: rp, userHandle: Data()))
    }

    func testUnsupportedPasskeysSurviveSyncBackupAndAutoFillRefresh() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let catalog = SymmetricKey(size: .bits256)
        let source = try VaultStore(directory: root.appendingPathComponent("source"), directoryKey: catalog)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        let target = try VaultStore(directory: root.appendingPathComponent("target"), directoryKey: catalog, provider: provider)
        let password = "Synthetic fixture local vault passphrase"
        let sourceSession = try await source.createAndUnlock(name: "Fixture", password: password)
        let account = "synthetic-account"
        try await source.enableSync(sourceSession, account: account)

        let software = try unsupportedPasskey("software.example", hardwareBound: false)
        let bound = try unsupportedPasskey("hardware.example", hardwareBound: true)
        let known = try VaultPasskey(rp: "known.example", userHandle: Data([1])).entry(user: "known fixture")
        var login = Entry(kind: .login, title: "Known login", username: "fixture", secret: "synthetic site password")
        login.service = "login.example"
        for value in [software, bound, known, login] {
            try await source.save(value, item: UUID(), parents: [], session: sourceSession)
        }

        let outbound = try await source.offer(sourceSession, account: account)
        let box = try await target.importCloudBox(id: sourceSession.box.id, name: sourceSession.box.name, password: password,
                                                  manifest: outbound.manifest, delta: SyncDelta(records: outbound.pending), account: account)
        let session = try await target.unlock(box, password: password)
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await target.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
        let index = try Database(provider.file)
        let published = try index.read(box.id.uuidString)
        let contents = try await target.contents(session)
        XCTAssertFalse(contents.credentialRefreshFailed)
        XCTAssertEqual(try index.read(box.id.uuidString), published, "An unchanged projection must retain its generation and ciphertext")
        XCTAssertEqual(Set(try provider.identities().map(\.domain)), ["known.example", "login.example"])
        let values = contents.heads.compactMap(\.value)
        XCTAssertTrue(values.contains(software))
        let boundRevision = try XCTUnwrap(contents.heads.first { $0.value == bound })
        let boundEntry = try XCTUnwrap(boundRevision.value)
        XCTAssertTrue(boundEntry.isDeviceBound)
        let passkey = try VaultPasskey(entry: boundEntry)
        XCTAssertEqual(passkey.algorithmIdentifier, unavailableAlgorithm)
        XCTAssertNil(passkey.algorithm)
        XCTAssertThrowsError(try passkey.assertion(rp: passkey.rp, clientDataHash: Data(repeating: 1, count: 32))) { error in
            XCTAssertEqual(error as? VaultError, .unsupportedAlgorithm)
        }

        var renamed = boundEntry
        renamed.title = "Renamed hardware fixture"
        try await target.save(renamed, item: boundRevision.item, parents: [boundRevision.id], session: session)
        let returnOffer = try await target.offer(session, account: account)
        try await source.commit(SyncDelta(records: returnOffer.pending), manifest: returnOffer.manifest,
                                offer: outbound, session: sourceSession)
        let sourceHeads = try await source.heads(sourceSession)
        XCTAssertTrue(sourceHeads.compactMap(\.value).contains(renamed))

        let archive = try await target.export(session, password: password, authorization: .masterPassword(password))
        let recovery = try VaultStore(directory: root.appendingPathComponent("restored"), directoryKey: catalog)
        let preview = try await recovery.inspect(archive, password: password)
        let restored = try await recovery.restore(preview, newPassword: password)
        let restoredSession = try await recovery.unlock(restored, password: password)
        let restoredHeads = try await recovery.heads(restoredSession)
        XCTAssertTrue(restoredHeads.compactMap(\.value).contains(renamed))
        XCTAssertTrue(restoredHeads.compactMap(\.value).contains(software))
    }

    private func unsupportedPasskey(_ rp: String, hardwareBound: Bool) throws -> Entry {
        var fields: [String: Any] = [
            "algorithm": unavailableAlgorithm, "rp": rp,
            "credentialID": Data(repeating: hardwareBound ? 8 : 9, count: 32).base64EncodedString(),
            "userHandle": Data([1]).base64EncodedString()
        ]
        if hardwareBound {
            fields["enclave"] = ["sealed": Data([2]).base64EncodedString(), "publicPoint": Data([3]).base64EncodedString()]
        } else {
            fields["privateScalar"] = Data([4, 5]).base64EncodedString()
        }
        let payload = try JSONSerialization.data(withJSONObject: fields, options: .sortedKeys)
        var entry = Entry(kind: .passkey, title: rp, username: "synthetic account", secret: payload.base64EncodedString())
        entry.service = rp
        return entry
    }

    func testUnavailableProviderEnvelopeDoesNotBlockAnotherBoxAndCanBeReplaced() async throws {
        for identifier in ["fixture-unavailable", DeviceEnvelopeAlgorithm.mlkem768.rawValue] {
            try await verifyProviderReenrollment(unavailableIdentifier: identifier)
        }
    }

    private func verifyProviderReenrollment(unavailableIdentifier: String) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let catalog = SymmetricKey(size: .bits256)
        let index = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: catalog, supportsEnvelope: { $0.algorithm == .p256 })
        let projection = SymmetricKey(size: .bits256)
        let operations = DeviceUnlockOperations(wrap: { box, key, _, purpose, algorithm in
            XCTAssertEqual(key, projection)
            XCTAssertEqual(purpose, .autoFill)
            XCTAssertEqual(algorithm, .p256)
            return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data(), wrapped: Data())
        }, unwrap: { _, _, _, _ in projection })
        let vault = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog,
                                     provider: index, deviceUnlock: operations)
        let password = "Synthetic fixture local vault passphrase"
        let first = try await vault.createAndUnlock(name: "First", password: password)
        let device = DeviceEnvelope(version: 1, boxID: first.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await vault.refreshPublishedCredentials(first, fresh: ProviderEnrollment(key: projection, device: device))
        let pending = try index.register(box: first.box, rp: "pending.example", user: "fixture", handle: Data([1]), excluding: []) { _ in projection }
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(device)) as? [String: Any])
        fields["algorithm"] = unavailableIdentifier
        let unavailable = try JSONDecoder().decode(DeviceEnvelope.self, from: JSONSerialization.data(withJSONObject: fields))
        let vek = try await vault.key(first)
        try index.enable(first.box, vek: vek, heads: [], imported: [],
                         fresh: ProviderEnrollment(key: projection, device: unavailable, replacing: device))

        let second = try await vault.createAndUnlock(name: "Second", password: password)
        var login = Entry(kind: .login, title: "Known login", username: "fixture", secret: "synthetic site password")
        login.service = "login.example"
        try await vault.save(login, item: UUID(), parents: [], session: second)
        let secondDevice = DeviceEnvelope(version: 1, boxID: second.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await vault.refreshPublishedCredentials(second, fresh: ProviderEnrollment(key: .init(size: .bits256), device: secondDevice))
        XCTAssertEqual(try index.boxes(), [second.box])
        XCTAssertEqual(try index.identities().map(\.domain), ["login.example"])

        let reopened = try await vault.unlock(first.box, password: password)
        let wasEnabled = try await vault.credentialsEnabled(reopened)
        XCTAssertFalse(wasEnabled)
        for wrong in [nil, "Wrong synthetic master"] as [String?] {
            do {
                _ = try await vault.setCredentials(reopened, enabled: true, password: wrong)
                XCTFail("Re-enrollment requires the current master password")
            } catch VaultError.authentication {}
            XCTAssertEqual(try index.enrollment(for: first.box), unavailable)
            XCTAssertEqual(try index.pending(first.box, vek: vek).count, 1)
        }
        _ = try await vault.setCredentials(reopened, enabled: true, password: password)
        XCTAssertEqual(Set(try index.boxes()), [first.box, second.box])
        let identities = try index.identities()
        XCTAssertEqual(Set(identities.map(\.domain)), ["pending.example", "login.example"])
        XCTAssertEqual(identities.first { $0.domain == "pending.example" }?.credentialID, pending.credentialID)
        let heads = try await vault.heads(reopened)
        XCTAssertEqual(heads.count, 1)
        XCTAssertTrue(try index.pending(first.box, vek: vek).isEmpty)
    }

    func testMLKEMRewrapWithPendingMLDSARegistrationAndRevocationDuringAssertion() async throws {
        guard #available(macOS 26, iOS 26, *) else { throw XCTSkip("CryptoKit PQ requires OS 26") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let catalog = SymmetricKey(size: .bits256), projection = SymmetricKey(size: .bits256)
        let file = root.appendingPathComponent("index")
        let host = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        let device = try SoftwareMLKEMDevice(key: .generate())
        let ops = DeviceUnlockOperations(wrap: { box, key, context, purpose, algorithm in
            XCTAssertEqual(key, projection)
            return try DeviceEnvelope.make(box: box, keyMaterial: key, context: context, purpose: purpose, algorithm: algorithm, using: device)
        }, unwrap: { envelope, box, context, purpose in
            try envelope.unwrap(for: box, context: context, purpose: purpose, using: device)
        })
        let vault = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog, provider: host, deviceUnlock: ops)
        let password = "Synthetic ML-KEM registration fixture"
        let session = try await vault.createAndUnlock(name: "Fixture", password: password)
        let box = session.box
        let old = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await vault.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: old))
        let registration = try host.register(box: box, rp: "fixture.example", user: "fixture", handle: Data([1]),
                                             excluding: [], algorithm: .mldsa65) { _ in projection }
        _ = try await vault.setCredentials(session, enabled: true, algorithm: .mlkem768, password: password)
        await vault.lock(box)
        let ext = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { $0.algorithm == .mlkem768 })
        let row = try XCTUnwrap(ext.identities().first)
        XCTAssertEqual(row.credentialID, registration.credentialID)
        let challenge = try Cipher.random(32)
        func unlock(_ envelope: DeviceEnvelope) throws -> SymmetricKey {
            XCTAssertEqual(envelope.algorithm, .mlkem768)
            return try envelope.unwrap(for: box, context: LAContext(), purpose: .autoFill, using: device)
        }
        let proof = try ext.assertion(row, unlock: unlock) { try $0.assertion(rp: row.domain, clientDataHash: challenge) }
        let publicKey = try MLDSA65.PublicKey(rawRepresentation: registration.attestation().suffix(1952))
        XCTAssertTrue(publicKey.isValidSignature(proof.signature, for: proof.authData + challenge))
        XCTAssertThrowsError(try ext.assertion(row, unlock: unlock) { key in
            let result = try key.assertion(rp: row.domain, clientDataHash: challenge)
            try host.disable(box)
            return result
        }) { XCTAssertEqual($0 as? VaultError, .changed) }
    }

    func testPasswordRotationDuringAutoFillReenrollmentPreservesOriginalGrant() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let catalog = SymmetricKey(size: .bits256)
        let password = "Synthetic original vault password"
        let boxes = root.appendingPathComponent("boxes")
        let writer = try VaultStore(directory: boxes, directoryKey: catalog)
        let writerSession = try await writer.createAndUnlock(name: "Fixture", password: password)
        let box = writerSession.box
        let projection = SymmetricKey(size: .bits256)
        let host = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: catalog)
        let old = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data(), wrapped: Data())
        let ops = DeviceUnlockOperations(wrap: { box, _, _, _, algorithm in
            try await writer.changePassword(writerSession, current: password, new: "Synthetic rotated vault password")
            return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([2]), peer: Data(), wrapped: Data(), algorithm: algorithm)
        }, unwrap: { _, _, _, _ in projection })
        let vault = try VaultStore(directory: boxes, directoryKey: catalog, provider: host, deviceUnlock: ops)
        let session = try await vault.unlock(box, password: password)
        try await vault.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: old))
        do {
            _ = try await vault.setCredentials(session, enabled: true, algorithm: .p256, password: password)
            XCTFail("A superseded master password authorized a new grant")
        } catch VaultError.changed {}
        XCTAssertEqual(try host.enrollment(for: box), old)
    }

    func testAssertionChecksOnlyItsOwnRevisionAndGrant() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let box = Box(id: UUID(), name: "Fixture")
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let vek = SymmetricKey(size: .bits256), projection = SymmetricKey(size: .bits256)
        let old = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data(), wrapped: Data())
        let key = try VaultPasskey(rp: "fixture.example", userHandle: Data([1]))
        let selected = try Revision(id: UUID(), item: UUID(), parents: [], value: key.entry(user: "user"))
        let challenge = try Cipher.random(32)
        func publish(_ heads: [Revision], fresh: ProviderEnrollment? = nil) throws {
            try provider.enable(box, vek: vek, heads: heads, imported: Set(heads.map(\.id)), fresh: fresh)
        }
        try publish([selected], fresh: ProviderEnrollment(key: projection, device: old))
        let row = try XCTUnwrap(provider.identities().first)
        var login = Entry(kind: .login, title: "Other", username: "user", secret: "synthetic")
        login.service = "other.example"
        let other = Revision(id: UUID(), item: UUID(), parents: [], value: login)
        let proof = try provider.assertion(row, unlock: { _ in
            try publish([selected, other])
            return projection
        }) { current in
            let result = try current.assertion(rp: row.domain, clientDataHash: challenge)
            try publish([selected])
            return result
        }
        let publicKey = try P256.Signing.PrivateKey(rawRepresentation: XCTUnwrap(key.privateScalar)).publicKey
        XCTAssertTrue(try publicKey.isValidSignature(.init(derRepresentation: proof.signature), for: proof.authData + challenge))

        let updated = try Revision(id: UUID(), item: selected.item, parents: [selected.id], value: key.entry(user: "renamed"))
        XCTAssertThrowsError(try provider.assertion(row, unlock: { _ in projection }) { current in
            let result = try current.assertion(rp: row.domain, clientDataHash: challenge)
            try publish([updated])
            return result
        }) { XCTAssertEqual($0 as? VaultError, .changed) }
        let currentRow = try XCTUnwrap(provider.identities().first)
        let newGrant = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([2]), peer: Data(), wrapped: Data())
        XCTAssertThrowsError(try provider.assertion(currentRow, unlock: { _ in projection }) { current in
            let result = try current.assertion(rp: row.domain, clientDataHash: challenge)
            try publish([updated], fresh: ProviderEnrollment(key: projection, device: newGrant, replacing: old))
            return result
        }) { XCTAssertEqual($0 as? VaultError, .changed) }
    }

    func testBackupIncludesRegistrationBeforeHostRefresh() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let index = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256))
        let vault = try VaultStore(directory: root.appendingPathComponent("source"), directoryKey: .init(size: .bits256), provider: index)
        let password = "Synthetic source vault passphrase"
        let backupPassword = "Synthetic archive passphrase"
        let session = try await vault.createAndUnlock(name: "Source", password: password)
        let projection = SymmetricKey(size: .bits256)
        let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await vault.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: device))
        let registered = try index.register(box: session.box, rp: "fixture.example", user: "fixture",
                                            handle: Data([1]), excluding: []) { _ in projection }
        let target = try VaultStore(directory: root.appendingPathComponent("restored"), directoryKey: .init(size: .bits256))
        let backup = try await vault.export(session, password: backupPassword, authorization: .masterPassword(password))
        let preview = try await target.inspect(backup, password: backupPassword)
        let box = try await target.restore(preview, newPassword: password)
        let restored = try await target.unlock(box, password: password)
        let heads = try await target.heads(restored)
        XCTAssertEqual(heads.count, 1)
        let restoredKey = try VaultPasskey(entry: XCTUnwrap(heads.first?.value))
        XCTAssertTrue(restoredKey == registered)

        let contents = try await vault.contents(session)
        XCTAssertEqual(contents.heads.map(\.id), heads.map(\.id))
        let retry = try await vault.export(session, password: backupPassword, authorization: .masterPassword(password))
        let merge = try await target.inspect(retry, password: backupPassword)
        XCTAssertEqual(merge.addedRevisions, 0)
        XCTAssertEqual(merge.existingRevisions, 1)

        // An unreadable extension journal must not silently produce a partial archive.
        try Database(index.file).put(session.box.id.uuidString, Data([0xff]))
        do {
            _ = try await vault.export(session, password: backupPassword, authorization: .masterPassword(password))
            XCTFail("Export succeeded with an unreadable credential journal")
        } catch VaultError.authentication {}
    }

    func testRevokingAutoFillWithDamagedHistoryPreservesPendingRegistration() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index"), catalog = SymmetricKey(size: .bits256)
        let provider = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let vault = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog, provider: provider)
        let password = "Synthetic registration recovery passphrase"
        let session = try await vault.createAndUnlock(name: "Recovery", password: password)
        try await vault.save(Entry(kind: .note, title: "Note", secret: "fixture"), item: UUID(), parents: [], session: session)
        let heads = try await vault.heads(session)
        let note = try XCTUnwrap(heads.first)
        let projection = SymmetricKey(size: .bits256)
        let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await vault.refreshPublishedCredentials(session, fresh: .init(key: projection, device: device))
        let passkey = try provider.register(box: session.box, rp: "fixture.example", user: "fixture", handle: Data([1]),
                                            excluding: []) { _ in projection }
        let identity = try XCTUnwrap(provider.identities().first)
        let db = try await Database(vault.url(session.box.name))
        let saved = try db.read(note.id.uuidString)
        try db.put(note.id.uuidString, Data([0xff]))
        _ = try await vault.setCredentials(session, enabled: false)
        let reopened = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        XCTAssertNil(try reopened.enrollment(for: session.box))
        XCTAssertTrue(try reopened.boxes().isEmpty)
        XCTAssertTrue(try reopened.identities().isEmpty)
        XCTAssertThrowsError(try reopened.assertion(identity, unlock: { _ in
            XCTFail("Revoked credentials must not request device access")
            return projection
        }, sign: { _ in throw VaultError.invalid })) { XCTAssertEqual($0 as? VaultError, .changed) }
        XCTAssertThrowsError(try reopened.register(box: session.box, rp: "fixture.example", user: "new", handle: Data([2]),
                                                  excluding: []) { _ in projection })
        let vek = try await vault.key(session)
        XCTAssertEqual(try reopened.pending(session.box, vek: vek).map(\.id), [identity.revision])
        try db.put(note.id.uuidString, saved)
        for _ in 0..<2 {
            let contents = try await vault.contents(session)
            XCTAssertFalse(contents.credentialRefreshFailed)
            let imported = try XCTUnwrap(contents.heads.first { $0.id == identity.revision })
            XCTAssertEqual(try VaultPasskey(entry: XCTUnwrap(imported.value)).credentialID, passkey.credentialID)
            XCTAssertEqual(contents.heads.count, 2)
        }
        XCTAssertTrue(try reopened.pending(session.box, vek: vek).isEmpty)
        XCTAssertTrue(try reopened.boxes().isEmpty)
    }

    func testPasskeyNegotiationWithES256OnlyHardware() throws {
        guard #available(macOS 26, iOS 26, *) else { throw XCTSkip("ML-DSA requires OS 26") }
        let signer = MLDSA65PasskeySigning(supportsHardwareRegistration: { false })
        XCTAssertTrue(signer.isAvailableForRegistration(hardwareBound: false))
        XCTAssertFalse(signer.isAvailableForRegistration(hardwareBound: true))
        func available(_ algorithm: PasskeyAlgorithm) -> Bool {
            algorithm == .es256 || signer.isAvailableForRegistration(hardwareBound: true)
        }
        XCTAssertEqual(PasskeyAlgorithm.preferred(from: [-49, -7], available: available), .es256)
        XCTAssertNil(PasskeyAlgorithm.preferred(from: [-49], available: available))
    }

    func testCredentialJournalRestartRevocationAndExclusions() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index"), catalog = SymmetricKey(size: .bits256)
        let index = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        let vault = try VaultStore(directory: root.appendingPathComponent("boxes"), directoryKey: .init(size: .bits256), provider: index)
        let projection = SymmetricKey(size: .bits256)
        func publish(_ session: Session) async throws {
            let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await vault.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: device))
        }
        let a = try await vault.createAndUnlock(name: "First", password: "Synthetic fixture fixture passphrase")
        try await publish(a)
        let rp = "fixture.example", user = "secret-fixture-account", handle = Data([1])
        let before = try Data(contentsOf: file)
        XCTAssertThrowsError(try index.register(box: a.box, rp: rp, user: user, handle: handle, excluding: [],
                                                response: { _ -> Data in throw VaultError.invalid },
                                                unlock: { _ in projection })) {
            XCTAssertEqual($0 as? VaultError, .invalid)
        }
        XCTAssertEqual(try Data(contentsOf: file), before)
        let key = try index.register(box: a.box, rp: rp, user: user, handle: handle, excluding: []) { _ in projection }
        let b = try await vault.createAndUnlock(name: "Second", password: "Synthetic fixture fixture passphrase")
        try await publish(b)
        XCTAssertThrowsError(try index.register(box: b.box, rp: rp, user: user, handle: handle, excluding: [key.credentialID]) { _ in projection })
        let reopened = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        XCTAssertEqual(try reopened.identities().map(\.user), [user])
        let raw = try Data(contentsOf: file)
        for marker in [Data(rp.utf8),Data(user.utf8),try XCTUnwrap(key.privateScalar)] { XCTAssertNil(raw.range(of: marker)) }
        let active = try await vault.unlock(a.box, password: "Synthetic fixture fixture passphrase")
        for _ in 0..<2 {
            let contents = try await vault.contents(active)
            XCTAssertFalse(contents.credentialRefreshFailed)
            XCTAssertEqual(contents.heads.count, 1)
            XCTAssertEqual(try VaultPasskey(entry: XCTUnwrap(contents.heads.first?.value)), key)
        }
        let ids = try index.identities()
        let row = try XCTUnwrap(ids.first)
        try await vault.save(nil, item: row.item, parents: [row.revision], session: active)
        XCTAssertTrue(try reopened.identities().isEmpty)
        try reopened.disable(a.box)
        XCTAssertThrowsError(try index.register(box: b.box, rp: rp, user: user, handle: handle, excluding: []) { _ in
            try reopened.disable(b.box)
            return projection
        }) { XCTAssertEqual($0 as? VaultError, .changed) }
        XCTAssertFalse(try reopened.boxes().contains(b.box))
        try Database(file).put(b.box.id.uuidString, Data([0xff]))
        let readable = try await vault.contents(active)
        XCTAssertTrue(readable.credentialRefreshFailed)
        XCTAssertEqual(readable.heads.count, 1)
    }
}
