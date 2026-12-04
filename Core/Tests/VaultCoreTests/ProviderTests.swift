import XCTest
import CryptoKit
@testable import VaultCore

final class ProviderTests: XCTestCase {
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

    func testCredentialJournalRestartRevocationAndExclusions() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("index"), catalog = SymmetricKey(size: .bits256)
        let index = try ProviderStore(file: file, catalogKey: catalog)
        let vault = try OfflineStore(directory: root.appendingPathComponent("boxes"), directoryKey: .init(size: .bits256), provider: index)
        let projection = SymmetricKey(size: .bits256)
        func publish(_ session: Session) async throws {
            let device = DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
            try await vault.refreshPublishedCredentials(session, fresh: (projection, device))
        }
        let a = try await vault.createAndUnlock(name: "First", password: "Synthetic fixture fixture passphrase")
        try await publish(a)
        let rp = "fixture.example", user = "secret-fixture-account", handle = Data([1])
        let key = try index.register(box: a.box, rp: rp, user: user, handle: handle, excluding: []) { _ in projection }
        let b = try await vault.createAndUnlock(name: "Second", password: "Synthetic fixture fixture passphrase")
        try await publish(b)
        XCTAssertThrowsError(try index.register(box: b.box, rp: rp, user: user, handle: handle, excluding: [key.credentialID]) { _ in projection })
        XCTAssertThrowsError(try index.disable(a.box))
        let reopened = try ProviderStore(file: file, catalogKey: catalog)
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
