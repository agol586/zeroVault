import XCTest
import CryptoKit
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
        let source = try OfflineStore(directory: root.appendingPathComponent("source"), directoryKey: catalog)
        let provider = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        let target = try OfflineStore(directory: root.appendingPathComponent("target"), directoryKey: catalog, provider: provider)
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
        let recovery = try OfflineStore(directory: root.appendingPathComponent("restored"), directoryKey: catalog)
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
        let index = try ProviderStore(file: root.appendingPathComponent("index"), catalogKey: catalog, supportsEnvelope: { $0.algorithm?.supports(.autoFill) == true })
        let projection = SymmetricKey(size: .bits256)
        let operations = DeviceUnlockOperations(wrap: { box, key, _, purpose, algorithm in
            XCTAssertEqual(key, projection)
            XCTAssertEqual(purpose, .autoFill)
            XCTAssertEqual(algorithm, .p256)
            return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data(), wrapped: Data())
        })
        let vault = try OfflineStore(directory: root.appendingPathComponent("vault"), directoryKey: catalog,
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
        _ = try await vault.setCredentials(reopened, enabled: true)
        XCTAssertEqual(Set(try index.boxes()), [first.box, second.box])
        let identities = try index.identities()
        XCTAssertEqual(Set(identities.map(\.domain)), ["pending.example", "login.example"])
        XCTAssertEqual(identities.first { $0.domain == "pending.example" }?.credentialID, pending.credentialID)
        let heads = try await vault.heads(reopened)
        XCTAssertEqual(heads.count, 1)
        XCTAssertTrue(try index.pending(first.box, vek: vek).isEmpty)
    }

    func testCredentialJournalRestartRevocationAndExclusions() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index"), catalog = SymmetricKey(size: .bits256)
        let index = try ProviderStore(file: file, catalogKey: catalog, supportsEnvelope: { $0.algorithm != nil })
        let vault = try OfflineStore(directory: root.appendingPathComponent("boxes"), directoryKey: .init(size: .bits256), provider: index)
        let projection = SymmetricKey(size: .bits256)
        func publish(_ session: Session) async throws {
            let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await vault.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: device))
        }
        let a = try await vault.createAndUnlock(name: "First", password: "Synthetic fixture fixture passphrase")
        try await publish(a)
        let rp = "fixture.example", user = "secret-fixture-account", handle = Data([1])
        let key = try index.register(box: a.box, rp: rp, user: user, handle: handle, excluding: []) { _ in projection }
        let b = try await vault.createAndUnlock(name: "Second", password: "Synthetic fixture fixture passphrase")
        try await publish(b)
        XCTAssertThrowsError(try index.register(box: b.box, rp: rp, user: user, handle: handle, excluding: [key.credentialID]) { _ in projection })
        XCTAssertThrowsError(try index.disable(a.box))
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
        try Database(file).put(b.box.id.uuidString, Data([0xff]))
        let readable = try await vault.contents(active)
        XCTAssertTrue(readable.credentialRefreshFailed)
        XCTAssertEqual(readable.heads.count, 1)
    }
}
