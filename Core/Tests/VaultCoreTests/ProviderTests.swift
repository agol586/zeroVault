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
        XCTAssertThrowsError(try JSONDecoder().decode(VaultPasskey.self, from: untagged))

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
        XCTAssertEqual(result.authData, Data(SHA256.hash(data: Data(rp.utf8))) + Data([0x1d,0,0,0,0]))
        let attestation = try key.attestation()
        let start = try XCTUnwrap(attestation.range(of: Data(SHA256.hash(data: Data(rp.utf8))))?.lowerBound)
        XCTAssertEqual(attestation[start+32], 0x5d)
        XCTAssertEqual(attestation[start+53..<start+55], Data([0,32]))
        XCTAssertEqual(attestation[start+55..<start+87], key.credentialID)
        let point = publicKey.x963Representation
        XCTAssertTrue(attestation.suffix(32).elementsEqual(point.suffix(32)))
        XCTAssertNotNil(attestation.range(of: point[1..<33]))
        XCTAssertThrowsError(try key.assertion(rp: "other.example", clientDataHash: hash))
        XCTAssertThrowsError(try key.assertion(rp: rp, clientDataHash: Data()))
        XCTAssertThrowsError(try VaultPasskey(rp: rp, userHandle: Data()))
    }

    func testCredentialBackupKeepsMultilineSecretAndPublishesOnlyLoginDomain() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let source = try VaultStore(directory: root.appendingPathComponent("source"), directoryKey: .init(size: .bits256))
        let target = try VaultStore(directory: root.appendingPathComponent("target"), directoryKey: .init(size: .bits256), provider: provider)
        let password = "Mock vault master passphrase"
        let backup = "Mock archive passphrase"
        let original = try await source.createAndUnlock(name: "Mock", password: password)
        let address = "https://Mock.example:8443/project"
        var secret = Entry(kind: .secret, title: "Mock text", secret: "  mock\n第二行\r\nmock\t \n")
        var login = Entry(kind: .login, title: "Mock login", username: "mock", secret: "mock password")
        try secret.setCredentialDetails(uri: address, note: "mock\nnote")
        try login.setCredentialDetails(uri: address, note: "mock login note")
        XCTAssertNil(secret.service)
        XCTAssertEqual(login.service, "mock.example")
        XCTAssertEqual(login.autoFillPayload.service, "mock.example")
        XCTAssertNil(login.autoFillPayload.uri)
        XCTAssertNil(login.autoFillPayload.note)
        for entry in [secret, login] {
            try await source.save(entry, item: UUID(), parents: [], session: original)
        }
        let archive = try await source.export(original, password: backup, authorization: .masterPassword(password))
        let plan = try await target.inspect(archive, password: backup)
        let box = try await target.restore(plan, newPassword: password)
        let active = try await target.unlock(box, password: password)
        let restored = try await target.heads(active).compactMap(\.value)
        XCTAssertEqual(restored.count, 2)
        XCTAssertTrue(restored.contains(login))
        let text = try XCTUnwrap(restored.first { $0.kind == .secret })
        XCTAssertEqual(text, secret)
        XCTAssertEqual(Data(text.secret.utf8), Data(secret.secret.utf8))
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await target.refreshPublishedCredentials(active, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
        let ids = try provider.identities()
        XCTAssertEqual(ids.map(\.kind), [.login])
        XCTAssertEqual(ids.map(\.domain), ["mock.example"])
    }

    func testCredentialAddressValidationAndRemoval() throws {
        var login = Entry(kind: .login, title: "Mock", secret: "mock")
        try login.setCredentialDetails(uri: " Mock.example ", note: "mock")
        for invalid in ["not a domain", "https://user:mock@mock.example", "https://", "app://mock"] {
            XCTAssertThrowsError(try login.setCredentialDetails(uri: invalid, note: "changed"))
            XCTAssertEqual(login.service, "mock.example")
            XCTAssertEqual(login.note, "mock")
        }
        try login.setCredentialDetails(uri: "", note: "")
        XCTAssertNil(login.uri)
        XCTAssertNil(login.service)
        XCTAssertNil(login.note)
        var secret = Entry(kind: .secret, title: "Mock", secret: "mock")
        try secret.setCredentialDetails(uri: "app://mock/key", note: "")
        XCTAssertEqual(secret.uri, "app://mock/key")
        XCTAssertNil(secret.service)
    }

    func testFailedEditAndMergeKeepPublishedCredentialUntilRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let source = try VaultStore(directory: root.appendingPathComponent("source"), directoryKey: .init(size: .bits256))
        let target = try VaultStore(directory: root.appendingPathComponent("target"), directoryKey: .init(size: .bits256), provider: provider)
        let password = "Mock vault master passphrase"
        let backup = "Mock archive passphrase"
        let original = try await source.createAndUnlock(name: "Mock", password: password)
        let item = UUID()
        var login = Entry(kind: .login, title: "Mock", username: "mock", secret: "mock")
        login.service = "mock.example"
        try await source.save(login, item: item, parents: [], session: original)
        let first = try await source.export(original, password: backup, authorization: .masterPassword(password))
        let plan = try await target.inspect(first, password: backup)
        let box = try await target.restore(plan, newPassword: password)
        let active = try await target.unlock(box, password: password)
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await target.refreshPublishedCredentials(active, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
        let identity = try XCTUnwrap(provider.identities().first)
        login.secret = "mock updated"
        try await source.save(login, item: item, parents: [identity.revision], session: original)
        let next = try await source.export(original, password: backup, authorization: .masterPassword(password))
        let merge = try await target.inspect(next, password: backup)
        let db = try Database(await target.url(box.name))
        let before = try Data(contentsOf: provider.file)
        try await target.enableSync(active, account: "mock")
        let state = try XCTUnwrap(db.cloudState())
        try db.setCloudState(Data([0xff]))
        do {
            try await target.save(login, item: item, parents: [identity.revision], session: active)
            XCTFail("Failed summary write must roll back the edit")
        } catch is DecodingError {}
        do {
            _ = try await target.restore(merge)
            XCTFail("Failed summary write must roll back the merge")
        } catch is DecodingError {}
        XCTAssertEqual(try Data(contentsOf: provider.file), before)
        XCTAssertEqual(try provider.identities(), [identity])
        let heads = try await target.heads(active)
        XCTAssertEqual(heads.map(\.id), [identity.revision])
        try db.setCloudState(state)
        _ = try await target.restore(merge)
        XCTAssertTrue(try provider.identities().isEmpty)
        let updated = try await target.heads(active)
        XCTAssertEqual(updated.compactMap(\.value), [login])
    }

    func testRejectedSyncPreservesPublishedLoginUntilValidRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index")
        let catalog = SymmetricKey(size: .bits256)
        let provider = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog, provider: provider)
        let session = try await store.createAndUnlock(name: "Mock", password: "mock personal vault password")
        let box = session.box
        var login = Entry(kind: .login, title: "Mock", username: "alice", secret: "mock-password")
        login.service = "mock.example"
        try await store.save(login, item: UUID(), parents: [], session: session)
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await store.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
        let reader = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let identity = try XCTUnwrap(reader.identities().first)
        let prior = try Database(file).read(box.id.uuidString)
        let deletion = Revision(id: UUID(), item: identity.item, parents: [identity.revision], value: nil)
        let key = try await store.key(session)
        let encrypted = try Cipher.seal(JSONEncoder().encode(deletion), key: key,
                                        domain: "revision/1/" + box.id.uuidString + "/" + deletion.id.uuidString)
        let records = [deletion.id: encrypted]
        do {
            let invalid = SyncDelta(records: records, acknowledged: [deletion.id])
            try await store.commit(invalid, manifest: offer.manifest, offer: offer, session: session)
            XCTFail("Accepted acknowledgement for a revision we never offered")
        } catch VaultError.invalid {}
        XCTAssertEqual(try Database(file).read(box.id.uuidString), prior)
        XCTAssertEqual(try reader.identities(), [identity])
        let valid = SyncDelta(records: records, acknowledged: Set(offer.pending.keys))
        try await store.commit(valid, manifest: offer.manifest, offer: offer, session: session)
        XCTAssertTrue(try reader.identities().isEmpty)
        XCTAssertThrowsError(try reader.value(identity, context: LAContext()))

        login.secret = "mock-edited-password"
        let edit = Revision(id: UUID(), item: identity.item, parents: [identity.revision], value: login)
        let editBytes = try Cipher.seal(JSONEncoder().encode(edit), key: key,
                                       domain: "revision/1/" + box.id.uuidString + "/" + edit.id.uuidString)
        let next = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(records: [edit.id: editBytes]), manifest: next.manifest, offer: next, session: session)
        let conflict = try await store.contents(session)
        XCTAssertEqual(Set(conflict.heads.map(\.id)), [deletion.id, edit.id])
        XCTAssertTrue(try reader.identities().isEmpty)
        try await store.restoreVersion(edit.id, of: identity.item, currentHeads: [deletion.id, edit.id], session: session)
        let resolved = try await store.contents(session)
        let published = try XCTUnwrap(reader.identities().first)
        XCTAssertEqual(published.revision, resolved.heads.first?.id)
        XCTAssertNotEqual(published.revision, identity.revision)
    }

    func testUnverifiedHistorySuspendsOnlyItsProviderAndRecoversPendingRegistration() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index")
        let catalog = SymmetricKey(size: .bits256)
        let provider = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let reader = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog, provider: provider)
        let projection = SymmetricKey(size: .bits256)
        func enroll(_ name: String) async throws -> Session {
            let active = try await store.createAndUnlock(name: name, password: "mock personal vault password")
            var login = Entry(kind: .login, title: "Mock", username: "mock", secret: "mock")
            login.service = "mock.example"
            try await store.save(login, item: UUID(), parents: [], session: active)
            let device = DeviceEnvelope(version: 1, boxID: active.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await store.refreshPublishedCredentials(active, fresh: ProviderEnrollment(key: projection, device: device))
            return active
        }
        let other = try await enroll("Other")
        let session = try await enroll("Mock")
        let box = session.box
        // The host lease and the independent system provider have separate lifetimes.
        let beforeLock = try reader.identities().map(\.revision)
        XCTAssertEqual(Set(try reader.identities().map(\.box)), [box, other.box])
        await store.endSession(other)
        XCTAssertTrue(other.isExpired)
        _ = try await store.contents(session)
        XCTAssertEqual(Set(try reader.identities().map(\.revision)), Set(beforeLock))
        let login = try XCTUnwrap(reader.identities().first { $0.box == box })
        _ = try reader.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]), excluding: []) { _ in projection }
        let pending = try XCTUnwrap(reader.identities().first { $0.kind == .passkey })
        let db = try Database(await store.url(box.name))
        let saved = try db.read(login.revision.uuidString)
        try db.remove(login.revision.uuidString)
        let index = try Database(file)
        try index.execute("""
            CREATE TRIGGER block_pause BEFORE INSERT ON objects
            BEGIN SELECT RAISE(ABORT, 'mock index failure'); END;
            """)
        let failed = try await store.contents(session)
        XCTAssertEqual(failed.credentialRefresh, .failed)
        XCTAssertTrue(try reader.identities().contains(login))
        try index.execute("DROP TRIGGER block_pause")
        let partial = try await store.contents(session)
        XCTAssertEqual(partial.credentialRefresh, .suspended)
        XCTAssertEqual(try reader.boxes(), [other.box])
        XCTAssertEqual(try reader.identities().map(\.box), [other.box])
        XCTAssertThrowsError(try reader.value(login, context: LAContext())) {
            XCTAssertEqual($0 as? VaultError, .changed)
        }
        XCTAssertThrowsError(try reader.register(box: other.box, rp: "mock.example", user: "mock", handle: Data([3]),
                                                 excluding: [Data([4])]) { _ in projection }) {
            XCTAssertEqual($0 as? VaultError, .changed)
        }
        XCTAssertThrowsError(try reader.assertion(pending, unlock: { _ in
            XCTFail("A suspended credential must not prompt")
            return projection
        }, sign: { _ in throw VaultError.invalid })) { XCTAssertEqual($0 as? VaultError, .changed) }
        XCTAssertThrowsError(try reader.register(box: box, rp: "mock.example", user: "mock", handle: Data([2]), excluding: []) { _ in
            XCTFail("A suspended vault cannot accept new registrations")
            throw VaultError.changed
        })
        let vek = try await store.key(session)
        XCTAssertEqual(try provider.pending(box, vek: vek).map(\.id), [pending.revision])
        try db.put(login.revision.uuidString, saved)
        let restored = try await store.contents(session)
        XCTAssertEqual(restored.credentialRefresh, .current)
        XCTAssertEqual(Set(restored.heads.map(\.id)), [login.revision, pending.revision])
        XCTAssertTrue(try provider.pending(box, vek: vek).isEmpty)
        XCTAssertEqual(try reader.identities().count, 3)

        // Reconciliation without pending entries must also republish after repair.
        try db.remove(login.revision.uuidString)
        _ = try await store.contents(session)
        XCTAssertEqual(try reader.boxes(), [other.box])
        try db.put(login.revision.uuidString, saved)
        _ = try await store.contents(session)
        XCTAssertEqual(try reader.identities().count, 3)
        try db.remove(login.revision.uuidString)
        _ = try await store.contents(session)
        try provider.disable(box)
        try db.put(login.revision.uuidString, saved)
        _ = try await store.contents(session)
        XCTAssertEqual(try reader.boxes(), [other.box])
    }

    func testSuspendingProviderDuringSigningDiscardsTheResult() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let box = Box(id: UUID(), name: "Mock")
        let projection = SymmetricKey(size: .bits256)
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try provider.enable(box, vek: .init(size: .bits256), heads: [], imported: [],
                            fresh: .init(key: projection, device: device))
        _ = try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]), excluding: []) { _ in projection }
        let pending = try XCTUnwrap(provider.identities().first)
        var signed = false
        XCTAssertThrowsError(try provider.assertion(pending, unlock: { _ in projection }, sign: { _ in
            signed = true
            try provider.suspend(box)
            return (Data([1]), Data([2]))
        })) { XCTAssertEqual($0 as? VaultError, .changed) }
        XCTAssertTrue(signed)
        XCTAssertTrue(try provider.identities().isEmpty)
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
        XCTAssertEqual(contents.credentialRefresh, .current)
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

    func testUnreadableBoxIsIsolatedDuringDiscoveryButBlocksExclusionChecks() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let db = try Database(provider.file)
        let box = Box(id: UUID(), name: "Healthy")
        let damaged = Box(id: UUID(), name: "Damaged")
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        let projection = SymmetricKey(size: .bits256)
        try provider.enable(box, vek: .init(size: .bits256), heads: [], imported: [],
                            fresh: ProviderEnrollment(key: projection, device: device))
        let id = damaged.id.uuidString
        let invalid = try Cipher.seal(Data("{}".utf8), key: provider.catalogKey, domain: "provider-box/1/" + id)
        for bytes in [Data([1]), invalid] {
            try db.put(id, bytes)
            XCTAssertTrue(try provider.isConfigured(box))
            XCTAssertThrowsError(try provider.isConfigured(damaged))
            XCTAssertEqual(try provider.boxes(), [box])
            let key = try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]),
                                            excluding: []) { _ in projection }
            let rows = try provider.identities()
            XCTAssertTrue(rows.contains { $0.credentialID == key.credentialID })
            XCTAssertThrowsError(try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]),
                                                        excluding: [Data([2])]) { _ in projection })
            XCTAssertEqual(try provider.identities(), rows)
            XCTAssertEqual(try db.optional(id), bytes)
        }
    }

    func testPasskeyIndexMustIdentifyTheSealedCredentialBeforeSigning() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let box = Box(id: UUID(), name: "Mock")
        let key = SymmetricKey(size: .bits256)
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        let vek = SymmetricKey(size: .bits256)
        try provider.enable(box, vek: vek, heads: [], imported: [],
                            fresh: ProviderEnrollment(key: key, device: device))
        _ = try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]), excluding: []) { _ in key }
        let db = try Database(provider.file)
        let id = box.id.uuidString
        let domain = "provider-box/1/" + id
        let clear = try Cipher.open(XCTUnwrap(db.optional(id)), key: provider.catalogKey, domain: domain)
        var catalog = try XCTUnwrap(JSONSerialization.jsonObject(with: clear) as? [String: Any])
        var rows = try XCTUnwrap(catalog["entries"] as? [[String: Any]])
        let original = try XCTUnwrap(rows[0]["identity"] as? [String: Any])
        for field in ["passkeyAlgorithmIdentifier", "credentialID", "userHandle", "user", "domain", "kind"] {
            var fields = original
            fields[field] = field == "passkeyAlgorithmIdentifier" ? nil : Data(repeating: 7, count: 32).base64EncodedString()
            if field == "kind" { fields[field] = Entry.Kind.login.rawValue }
            rows[0]["identity"] = fields
            catalog["entries"] = rows
            let bytes = try Cipher.seal(JSONSerialization.data(withJSONObject: catalog), key: provider.catalogKey, domain: domain)
            try db.put(id, bytes)
            let candidate = try JSONDecoder().decode(ProviderIdentity.self, from: JSONSerialization.data(withJSONObject: fields))
            XCTAssertThrowsError(try provider.pending(box, vek: vek)) { XCTAssertEqual($0 as? VaultError, .authentication) }
            if field == "kind" { continue }
            let missing = field == "passkeyAlgorithmIdentifier"
            XCTAssertEqual(try provider.identities().isEmpty, missing)
            XCTAssertThrowsError(try provider.assertion(candidate, unlock: { _ in
                XCTAssertFalse(missing, "Missing algorithm must not prompt")
                return key
            }) { _ in
                XCTFail("Inconsistent metadata must not reach the signer")
                throw VaultError.invalid
            }) { XCTAssertEqual($0 as? VaultError, missing ? .unsupportedAlgorithm : .authentication) }
            XCTAssertEqual(try db.optional(id), bytes)
        }
    }

    func testLateSystemSuggestionUpdateReconcilesConcurrentRevocation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let file = root.appendingPathComponent("index"), catalog = SymmetricKey(size: .bits256)
        let host = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let picker = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let box = Box(id: UUID(), name: "mock")
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        var entry = Entry(kind: .login, title: "mock", username: "mock", secret: "mock")
        entry.service = "mock.example"
        let revision = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        try host.enable(box, vek: .init(size: .bits256), heads: [revision], imported: [],
                        fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))

        actor Suggestions {
            var writes: [[UUID]] = []
            func replace(_ snapshot: [ProviderIdentity]) {
                writes.append(snapshot.map(\.revision))
            }
        }
        let system = Suggestions()
        try await picker.publishIdentities { snapshot in
            if !snapshot.isEmpty {
                try host.disable(box)
                // The settings window closes after the revocation is committed.
                try await Task {
                    withUnsafeCurrentTask { $0?.cancel() }
                    try await host.publishIdentities { updated in
                        try Task.checkCancellation()
                        await system.replace(updated)
                    }
                }.value
            }
            await system.replace(snapshot)
        }
        let writes = await system.writes
        XCTAssertEqual(writes, [[], [revision.id], []])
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
        XCTAssertThrowsError(try provider.value(row, context: LAContext())) {
            XCTAssertEqual($0 as? VaultError, .invalid, "Passkeys must only be used through assertions")
        }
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
        XCTAssertThrowsError(try provider.assertion(row, unlock: { _ in
            XCTFail("A stale candidate must not prompt for device authentication")
            return projection
        }) { _ in throw VaultError.invalid }) { XCTAssertEqual($0 as? VaultError, .changed) }
        let currentRow = try XCTUnwrap(provider.identities().first)
        let newGrant = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([2]), peer: Data(), wrapped: Data())
        XCTAssertThrowsError(try provider.assertion(currentRow, unlock: { _ in projection }) { current in
            let result = try current.assertion(rp: row.domain, clientDataHash: challenge)
            try publish([updated], fresh: ProviderEnrollment(key: projection, device: newGrant, replacing: old))
            return result
        }) { XCTAssertEqual($0 as? VaultError, .changed) }
    }

    func testRebuildingVaultRetiresLocalAccessAndPreservesPendingPasskey() async throws {
        for fromCloud in [false, true] {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: root) }
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                             supportsEnvelope: { _ in true })
            let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: .init(size: .bits256), provider: provider)
            let password = "mock personal vault passphrase"
            let source = try await store.createAndUnlock(name: "Mock", password: password)
            let box = source.box
            var login = Entry(kind: .login, title: "Mock", username: "mock", secret: "mock")
            login.service = "mock.example"
            try await store.save(login, item: UUID(), parents: [], session: source)
            let key = SymmetricKey(size: .bits256)
            let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await store.refreshPublishedCredentials(source, fresh: .init(key: key, device: device))
            let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
            try await store.enableSync(source, account: "mock")
            let offer = try await store.offer(source, account: "mock")
            _ = try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]), excluding: []) { _ in key }
            let pending = try XCTUnwrap(provider.identities().first { $0.kind == .passkey })
            let original = try Data(contentsOf: provider.file)
            let preview = try await store.inspect(backup, password: password, asCopy: true)
            let copy = try await store.restore(preview, alias: "Copy", newPassword: password)
            XCTAssertNotEqual(copy.id, box.id)
            XCTAssertNil(try provider.enrollment(for: copy))
            XCTAssertEqual(try Data(contentsOf: provider.file), original)

            let file = await store.url(box.name)
            try FileManager.default.moveItem(at: file, to: root.appendingPathComponent("detached"))
            let rebuilt: Box
            if fromCloud {
                rebuilt = try await store.importCloudBox(id: box.id, name: box.name, password: password,
                    manifest: offer.manifest, delta: .init(records: offer.pending), account: "mock")
            } else {
                let plan = try await store.inspect(backup, password: password)
                XCTAssertEqual(plan.route, .new)
                rebuilt = try await store.restore(plan, newPassword: password)
            }
            XCTAssertEqual(rebuilt, box)
            do { _ = try await store.heads(source); XCTFail("Old session opened the rebuilt vault") }
            catch VaultError.locked {}
            XCTAssertNil(try provider.enrollment(for: box))
            XCTAssertTrue(try provider.identities().isEmpty)
            XCTAssertThrowsError(try provider.assertion(pending, unlock: { _ in
                XCTFail("Old AutoFill grant prompted"); return key
            }, sign: { _ in throw VaultError.invalid })) { XCTAssertEqual($0 as? VaultError, .changed) }
            let fresh = try await store.unlock(rebuilt, password: password)
            let contents = try await store.contents(fresh)
            XCTAssertEqual(contents.heads.count, 2)
            XCTAssertTrue(contents.heads.contains { $0.id == pending.revision })
            XCTAssertTrue(try provider.identities().isEmpty)
            let vek = try await store.key(fresh)
            XCTAssertTrue(try provider.pending(box, vek: vek).isEmpty)
        }
    }

    func testRestoreWithDifferentVaultKeyCannotRemoveProviderJournal() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: .init(size: .bits256), provider: provider)
        let box = Box(id: UUID(), name: "Mock")
        let password = "mock personal vault passphrase"
        let originalKey = SymmetricKey(size: .bits256)
        let projection = SymmetricKey(size: .bits256)
        let device = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try provider.enable(box, vek: originalKey, heads: [], imported: [], fresh: .init(key: projection, device: device))
        _ = try provider.register(box: box, rp: "mock.example", user: "mock", handle: Data([1]), excluding: []) { _ in projection }
        let before = try Data(contentsOf: provider.file)
        let backup = try BackupArchive.seal(box: box, key: .init(size: .bits256), history: History(),
                                            exportedAt: Date(), password: password)
        let preview = try await store.inspect(backup, password: password)
        do {
            _ = try await store.restore(preview, newPassword: password)
            XCTFail("Reused a vault ID already bound to another key")
        } catch VaultError.authentication {}
        let boxes = try await store.list()
        XCTAssertTrue(boxes.isEmpty)
        let copy = try await store.previewIndependentCopy(insteadOf: preview)
        let restored = try await store.restore(copy, alias: "Separate", newPassword: password)
        XCTAssertNotEqual(restored.id, box.id)
        XCTAssertEqual(try Data(contentsOf: provider.file), before)
        XCTAssertEqual(try provider.enrollment(for: box), device)
        XCTAssertEqual(try provider.pending(box, vek: originalKey).count, 1)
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
        try await vault.enableSync(session, account: "mock-account")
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
        let summary = try await vault.syncSummary(session.box)
        XCTAssertEqual(summary?.itemCount, 1)
        let registrationTime = try XCTUnwrap(heads.first?.createdAt)
        XCTAssertEqual(summary?.lastModifiedAt, registrationTime)
        XCTAssertEqual(contents.heads.first?.createdAt, registrationTime)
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
        try await vault.save(Entry(kind: .secret, title: "Note", secret: "fixture"), item: UUID(), parents: [], session: session)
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
            XCTAssertEqual(contents.credentialRefresh, .current)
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
        let canceled = Task {
            try index.register(box: a.box, rp: rp, user: user, handle: handle, excluding: [],
                               response: { passkey in
                                   let response = try passkey.attestation()
                                   withUnsafeCurrentTask { $0?.cancel() }
                                   return response
                               }, unlock: { _ in projection })
        }
        do {
            _ = try await canceled.value
            XCTFail("Canceled registration must not be published")
        } catch is CancellationError {}
        XCTAssertEqual(try Data(contentsOf: file), before)
        XCTAssertTrue(try index.identities().isEmpty)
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
            XCTAssertEqual(contents.credentialRefresh, .current)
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
        XCTAssertEqual(readable.credentialRefresh, .current)
        XCTAssertEqual(readable.heads.count, 1)
        try Database(file).put(a.box.id.uuidString, Data([0xff]))
        let damaged = try await vault.contents(active)
        XCTAssertEqual(damaged.credentialRefresh, .failed)
        XCTAssertEqual(damaged.heads, readable.heads)
        XCTAssertEqual(try Database(file).optional(a.box.id.uuidString), Data([0xff]))
    }
}

extension ProviderTests {
    func testSyncRetiresChangedSuggestionBeforeFailedRebuildAndRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index")
        let catalog = SymmetricKey(size: .bits256)
        let provider = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { _ in true })
        let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog, provider: provider)
        let item = UUID()
        func enroll(_ name: String) async throws -> Session {
            let s = try await store.createAndUnlock(name: name, password: "mock sync passphrase")
            var login = Entry(kind: .login, title: "Mock", username: "mock", secret: "mock-old")
            login.service = "mock.example"
            try await store.save(login, item: item, parents: [], session: s)
            let device = DeviceEnvelope(version: 1, boxID: s.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await store.refreshPublishedCredentials(s, fresh: ProviderEnrollment(key: .init(size: .bits256), device: device))
            return s
        }
        let a = try await enroll("Mock A")
        let b = try await enroll("Mock B")
        let old = try XCTUnwrap(provider.identities().first { $0.box == a.box })
        let other = try XCTUnwrap(provider.identities().first { $0.box == b.box })
        try await store.enableSync(a, account: "mock")
        let offer = try await store.offer(a, account: "mock")
        var login = Entry(kind: .login, title: "Mock", username: "mock", secret: "mock-new")
        login.service = "mock.example"
        let next = Revision(id: UUID(), item: item, parents: [old.revision], value: login)
        let encrypted = try Cipher.seal(JSONEncoder().encode(next), key: await store.key(a),
            domain: "revision/1/" + a.box.id.uuidString + "/" + next.id.uuidString)
        try await store.commit(SyncDelta(records: [next.id: encrypted], checkpoint: Data([1])),
                               manifest: offer.manifest, offer: offer, session: a)
        XCTAssertEqual(try provider.identities(), [other])
        let index = try Database(file)
        try index.execute("CREATE TRIGGER block_refresh BEFORE INSERT ON objects BEGIN SELECT RAISE(ABORT, 'mock'); END;")
        let failed = await store.refreshCredentialIndex(a)
        XCTAssertEqual(failed, .failed)
        XCTAssertEqual(try provider.identities(), [other])
        try index.execute("DROP TRIGGER block_refresh")
        let refreshed = await store.refreshCredentialIndex(a)
        XCTAssertEqual(refreshed, .current)
        XCTAssertEqual(Set(try provider.identities().map(\.revision)), [next.id, other.revision])
        XCTAssertThrowsError(try provider.value(old, context: LAContext())) {
            XCTAssertEqual($0 as? VaultError, .changed)
        }
    }
}
