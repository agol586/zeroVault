#if os(macOS)
import CryptoKit
import LocalAuthentication
import Security
import XCTest
@testable import VaultCore

final class HardwareSSHTests: XCTestCase {
    func testP384PublicKeyRequiresTheMatchingCurveAndRefusesUnauthenticatedSigning() throws {
        let point = P384.Signing.PrivateKey().publicKey.x963Representation
        let reference = EnclaveSigningKey(sealed: Data([1, 2, 3]), publicPoint: point, deviceName: "Test Mac", policy: .biometrics)
        let secret = try encoded(reference)
        let identity = try SSHIdentity(secret)
        XCTAssertEqual(identity.algorithm, "ecdsa-sha2-nistp384")
        XCTAssertEqual(try SSHPublicIdentity(identity.authorizedKey).keyBlob, identity.publicBlob)
        XCTAssertTrue(identity.isDeviceBound)
        XCTAssertFalse(identity.isAvailableOnThisDevice)
        XCTAssertThrowsError(try identity.exportPrivateKey(source: secret, comment: nil))
        XCTAssertThrowsError(try identity.signature(for: Data([0]), flags: 0))

        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        XCTAssertThrowsError(try SSHIdentity.enclaveSignature(secret: secret, message: Data([1]), flags: 0, context: context)) { error in
            XCTAssertEqual(error as? VaultError, .deviceRequired)
        }
        XCTAssertThrowsError(try SecureEnclave.Backport.P384.Signing.PrivateKey(dataRepresentation: Data())) { error in
            XCTAssertEqual(error as? VaultError, .deviceRequired)
        }

        let wrongCurve = SSHWire.text(identity.algorithm) + SSHWire.text("nistp256") + SSHWire.field(point)
        XCTAssertThrowsError(try SSHPublicIdentity(identity.algorithm + " " + wrongCurve.base64EncodedString()))
        let wrongPoint = SSHWire.text(identity.algorithm) + SSHWire.text("nistp384")
            + SSHWire.field(P256.Signing.PrivateKey().publicKey.x963Representation)
        XCTAssertThrowsError(try SSHPublicIdentity(identity.algorithm + " " + wrongPoint.base64EncodedString()))
    }

    func testLegacyP384SchemaRemainsDecodableAlongsideUnifiedEnclaveSchema() throws {
        let point = P384.Signing.PrivateKey().publicKey.x963Representation
        let legacyOwner: [String: String] = [
            "sealed": Data([1, 2, 3]).base64EncodedString(),
            "publicPoint": point.base64EncodedString(),
            "deviceName": "Legacy Mac · A1B2",
            "policy": "deviceOwner"
        ]
        let ownerSecret = SSHEnclaveP384Spec.storagePrefix
            + (try JSONSerialization.data(withJSONObject: legacyOwner)).base64EncodedString()
        let ownerIdentity = try SSHIdentity(ownerSecret)
        XCTAssertEqual(ownerIdentity.algorithm, "ecdsa-sha2-nistp384")
        XCTAssertEqual(ownerIdentity.boundDeviceName, "Legacy Mac · A1B2")
        XCTAssertEqual(ownerIdentity.enclaveSigningPolicy, .deviceOwner)

        let legacyBiometrics: [String: String] = [
            "sealed": Data([4, 5, 6]).base64EncodedString(),
            "publicPoint": point.base64EncodedString(),
            "deviceName": "Legacy Mac · C3D4",
            "policy": "biometrics"
        ]
        let bioSecret = SSHEnclaveP384Spec.storagePrefix
            + (try JSONSerialization.data(withJSONObject: legacyBiometrics)).base64EncodedString()
        let bioIdentity = try SSHIdentity(bioSecret)
        XCTAssertEqual(bioIdentity.boundDeviceName, "Legacy Mac · C3D4")
        XCTAssertEqual(bioIdentity.enclaveSigningPolicy, .biometrics)
        XCTAssertEqual(bioIdentity.publicBlob, ownerIdentity.publicBlob)
    }

    func testP384UserCertificateParsingAndMatching() throws {
        let point = P384.Signing.PrivateKey().publicKey.x963Representation
        let reference = EnclaveSigningKey(sealed: Data([1, 2, 3]), publicPoint: point, deviceName: "Test Mac", policy: .biometrics)
        let identity = try SSHIdentity(encoded(reference))
        let certType = "ecdsa-sha2-nistp384-cert-v01@openssh.com"

        func makeCert(curve: String, keyPoint: Data) -> String {
            let caKey = SSHWire.text("ssh-ed25519") + SSHWire.field(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
            let sig = SSHWire.text("ssh-ed25519") + SSHWire.field(Data(repeating: 0xAB, count: 64))
            var blob = SSHWire.text(certType)
            blob += SSHWire.field(Data(repeating: 0x11, count: 32)) // nonce
            blob += SSHWire.text(curve) + SSHWire.field(keyPoint)
            blob += Data(repeating: 0, count: 8) // serial
            blob += SSHWire.word(1) // user cert
            blob += SSHWire.text("test-p384-cert") // key id
            blob += SSHWire.field(SSHWire.text("alice")) // valid principals
            blob += Data(repeating: 0, count: 16) // validity window
            blob += SSHWire.field(Data()) + SSHWire.field(Data()) + SSHWire.field(Data()) // options, extensions, reserved
            blob += SSHWire.field(caKey) + SSHWire.field(sig)
            return certType + " " + blob.base64EncodedString()
        }

        let validCert = makeCert(curve: "nistp384", keyPoint: point)
        let parsed = try SSHPublicIdentity(validCert)
        XCTAssertTrue(parsed.isCertificate)
        XCTAssertEqual(parsed.algorithm, certType)
        XCTAssertEqual(parsed.keyBlob, identity.publicBlob)
        XCTAssertEqual(parsed.fingerprint, identity.fingerprint)
        XCTAssertEqual(try identity.certificateBlob(validCert), parsed.blob)

        let otherPoint = P384.Signing.PrivateKey().publicKey.x963Representation
        let otherCert = makeCert(curve: "nistp384", keyPoint: otherPoint)
        XCTAssertThrowsError(try identity.certificateBlob(otherCert))

        let wrongCurveCert = makeCert(curve: "nistp256", keyPoint: point)
        XCTAssertThrowsError(try SSHPublicIdentity(wrongCurveCert))
    }

    func testOpenSSHVerifiesP384AgentSignature() async throws {
        let options = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 384] as CFDictionary
        let key = try XCTUnwrap(SecKeyCreateRandomKey(options, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let publicPoint = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil) as Data?)
        let reference = EnclaveSigningKey(sealed: Data([1, 2, 3]), publicPoint: publicPoint, deviceName: "Test Mac", policy: .deviceOwner)
        try await verifyAgentSignature(reference: reference, testKey: key)
    }

    func testOpenSSHVerifiesRealSecureEnclaveP384AgentSignature() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["ZV_TEST_REAL_SEP_SSH"] == "1",
                          "Set ZV_TEST_REAL_SEP_SSH=1 on a Mac with Secure Enclave access")
        XCTAssertTrue(HardwareSSHAlgorithm.p384.isAvailable)
        let access = try XCTUnwrap(SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                   .privateKeyUsage, nil))
        let key = try SecureEnclave.Backport.P384.Signing.PrivateKey(accessControl: access)
        XCTAssertNil(SecKeyCopyExternalRepresentation(key.secKey, nil))
        let reference = EnclaveSigningKey(sealed: key.dataRepresentation,
                                          publicPoint: key.publicKey.x963Representation,
                                          deviceName: "Test Mac", policy: .deviceOwner)
        XCTAssertTrue(reference.isAvailableOnThisDevice(using: EnclaveP384Primitive.self))
        try await verifyAgentSignature(reference: reference)
    }

    func testRealP384EntrySavesAndReopensWithOriginalAuthorization() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["ZV_TEST_REAL_SEP_SSH"] == "1",
                          "Set ZV_TEST_REAL_SEP_SSH=1 on a Mac with Secure Enclave access")
        XCTAssertTrue(SSHSigningPolicy.deviceOwner.isAvailable)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let directoryKey = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: root, directoryKey: directoryKey)
        let password = "A synthetic P-384 persistence phrase"
        let session = try await store.createAndUnlock(name: "Fixture", password: password)
        let item = UUID()
        let generated = try await store.generateHardwareSSHKey(session, title: "Test P-384", algorithm: .p384, policy: .deviceOwner)
        try await store.save(Entry(kind: .ssh, title: "Test P-384", secret: generated), item: item, parents: [], session: session)
        let saved = try await store.heads(session)
        let secret = try XCTUnwrap(saved.first { $0.item == item }?.value?.secret)
        let original = try SSHIdentity(secret)
        await store.lock(session.box)

        let reopened = try VaultStore(directory: root, directoryKey: directoryKey)
        let restored = try await reopened.unlock(session.box, password: password)
        let revisions = try await reopened.heads(restored)
        let current = try SSHIdentity(XCTUnwrap(revisions.first { $0.item == item }?.value?.secret))
        XCTAssertEqual(current.publicBlob, original.publicBlob)
        XCTAssertEqual(current.enclaveSigningPolicy, .deviceOwner)
        let agentIdentity = try XCTUnwrap(VaultStore.sshAgentIdentities(revisions).first { $0.item == item })
        XCTAssertTrue(agentIdentity.available)
        XCTAssertEqual(agentIdentity.blob, original.publicBlob)
        XCTAssertEqual(agentIdentity.policy, .deviceOwner)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        XCTAssertThrowsError(try SSHIdentity.enclaveSignature(secret: secret, message: Data([1]), flags: 0, context: context))
    }

    private func encoded(_ reference: EnclaveSigningKey) throws -> String {
        SSHEnclaveP384Spec.storagePrefix + (try JSONEncoder().encode(reference)).base64EncodedString()
    }

    private func verifyAgentSignature(reference: EnclaveSigningKey, testKey: SecKey? = nil) async throws {
        let secret = try encoded(reference)
        let identity = try SSHIdentity(secret)
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var operations = DeviceUnlockOperations(evaluate: { _, policy, _ in
            XCTAssertEqual(policy, .deviceOwnerAuthentication)
            return true
        })
        if let testKey {
            operations.signSSH = { stored, message, flags, _ in
                XCTAssertEqual(stored, secret)
                XCTAssertEqual(flags, 0)
                let signature = try SecureEnclave.Backport.P384.Signing.PrivateKey.signature(for: message, using: testKey)
                return SSHEnclaveP384Spec.sshSignature(from: signature).encoded
            }
        }
        let store = try VaultStore(directory: root.appendingPathComponent("vault"), directoryKey: .init(size: .bits256),
                                   deviceUnlock: operations)
        let session = try await store.createAndUnlock(name: "Fixture", password: "A synthetic P-384 signing phrase")
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Test P-384", secret: secret), item: item, parents: [], session: session)
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: store, session: session)
        defer { sockets.stop() }
        try await sockets.testSignature(publicKey: identity.authorizedKey)
        let events = try await store.sshAudit(session, item: item)
        XCTAssertEqual(events.map(\.result), [.signed])
        XCTAssertEqual(events.first?.keyAlgorithm, "ecdsa-sha2-nistp384")
        XCTAssertEqual(events.first?.enclavePolicy, .deviceOwner)
    }
}
#endif
