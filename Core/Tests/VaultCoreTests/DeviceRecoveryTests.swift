import CryptoKit
import LocalAuthentication
import XCTest
@testable import VaultCore

// Each fixture owns different keys, even when the two devices support identical algorithms.
// Restore, archive encryption, revision encoding, sync transactions and the SSH Agent are real.
private struct RecoveryDevice {
    let catalogKey = SymmetricKey(size: .bits256)
    let wrappingKey = SymmetricKey(size: .bits256)
    let signer = P256.Signing.PrivateKey()
    let passkeySigner = P256.Signing.PrivateKey()
    let unlockReference = Data(UUID().uuidString.utf8)
    let signingReference = Data(UUID().uuidString.utf8)

    let deviceName = "Synthetic Mac · " + UUID().uuidString
    var publicFields: [String: String] {
        ["sealed": signingReference.base64EncodedString(), "publicPoint": signer.publicKey.x963Representation.base64EncodedString(),
         "boundDeviceName": deviceName]
    }

    var operations: DeviceUnlockOperations {
        DeviceUnlockOperations(evaluate: { _, policy, _ in
            XCTAssertTrue(policy == DeviceEnvelope.localAuthenticationPolicy || policy == .deviceOwnerAuthenticationWithBiometrics)
            return true
        }, wrap: { box, material, _, purpose, algorithm in
            let binding = DeviceEnvelopeBinding(boxID: box.id, algorithm: algorithm, purpose: purpose)
            let wrapped = try material.withUnsafeBytes { try Cipher.seal(Data($0), key: wrappingKey, domain: binding.authenticationDomain) }
            return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: unlockReference, peer: Data(), wrapped: wrapped, algorithm: algorithm)
        }, unwrap: { envelope, box, _, purpose in
            guard envelope.protectedKey == unlockReference, let algorithm = envelope.algorithm else { throw VaultError.deviceRequired }
            let binding = DeviceEnvelopeBinding(boxID: box.id, algorithm: algorithm, purpose: purpose)
            return try SymmetricKey(data: Cipher.open(envelope.wrapped, key: wrappingKey, domain: binding.authenticationDomain))
        }, supportsEnvelope: { envelope, purpose in
            envelope.protectedKey == unlockReference && envelope.algorithm != nil
        }, signSSH: { secret, message, flags, _ in
            let prefix = "sep-p256:"
            guard flags == 0, secret.hasPrefix(prefix), let data = Data(base64Encoded: String(secret.dropFirst(prefix.count))) else {
                throw VaultError.deviceRequired
            }
            let reference = try JSONDecoder().decode(EnclaveSigningKey.self, from: data)
            guard reference.sealed == signingReference, reference.publicPoint == signer.publicKey.x963Representation else {
                throw VaultError.deviceRequired
            }
            return try SSHSignature.ecdsa(signer.signature(for: message).rawRepresentation, wireName: SSHECDSAKey.wireName).encoded
        })
    }

    // Model the device-bound operation with a device-specific wrapping key.
    var passkeySigning: ES256PasskeySigning { ES256PasskeySigning(signInEnclave: signPasskey) }

    private func signPasskey(_ reference: EnclaveSigningKey, message: Data, context: LAContext) throws -> P256.Signing.ECDSASignature {
        let sealed = try AES.GCM.SealedBox(combined: reference.sealed)
        let scalar = try AES.GCM.open(sealed, using: wrappingKey, authenticating: reference.publicPoint)
        return try P256.Signing.PrivateKey(rawRepresentation: scalar).signature(for: message)
    }

    @available(macOS 26, iOS 26, *)
    var mldsaSigning: MLDSA65PasskeySigning {
        MLDSA65PasskeySigning(openEnclave: { reference, _ in
            let sealed = try AES.GCM.SealedBox(combined: reference.sealed)
            let seed = try AES.GCM.open(sealed, using: wrappingKey, authenticating: reference.publicPoint)
            let key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
            guard key.publicKey.rawRepresentation == reference.publicPoint else { throw VaultError.authentication }
            return { try key.signature(for: $0) }
        })
    }

    func credentials() throws -> (ssh: Entry, passkey: Entry) {
        let ssh = try Entry(kind: .ssh, title: "Synthetic SEP SSH",
                            secret: "sep-p256:" + JSONEncoder().encode(publicFields).base64EncodedString())
        let point = passkeySigner.publicKey.x963Representation
        let sealed = try XCTUnwrap(AES.GCM.seal(passkeySigner.rawRepresentation, using: wrappingKey, authenticating: point).combined)
        let passkeyFields: [String: Any] = [
            "rp": "fixture.example", "credentialID": Data(repeating: 1, count: 32).base64EncodedString(),
            "userHandle": Data([1]).base64EncodedString(), "algorithm": -7,
            "enclave": ["sealed": sealed.base64EncodedString(), "publicPoint": point.base64EncodedString(), "boundDeviceName": deviceName]
        ]
        let payload = try JSONSerialization.data(withJSONObject: passkeyFields)
        let passkey = try JSONDecoder().decode(VaultPasskey.self, from: payload).entry(user: "fixture")
        return (ssh, passkey)
    }
}

final class DeviceRecoveryTests: XCTestCase {
    private let master = "Synthetic source master passphrase"
    private let backupPassword = "Synthetic archive-only passphrase"
    private let newMaster = "Synthetic restored master passphrase"

    private func temporaryURL() -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func store(on device: RecoveryDevice, provider: ProviderStore? = nil) throws -> VaultStore {
        try VaultStore(directory: temporaryURL(), directoryKey: device.catalogKey, provider: provider, deviceUnlock: device.operations)
    }

    private func signingRequest(for entry: Entry, message: Data) throws -> Data {
        let identity = try SSHIdentity(entry.secret)
        return Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(message) + SSHWire.word(0)
    }

    private func assertForeignCredentials(_ expected: (ssh: Entry, passkey: Entry), from owner: RecoveryDevice, on recipient: RecoveryDevice,
                                          in store: VaultStore, session: Session,
                                          file: StaticString = #filePath, line: UInt = #line) async throws {
        let entries = try await store.heads(session).compactMap(\.value)
        let ssh = try XCTUnwrap(entries.first { $0 == expected.ssh }, file: file, line: line)
        let passkeyEntry = try XCTUnwrap(entries.first { $0 == expected.passkey }, file: file, line: line)
        for entry in [ssh, passkeyEntry] {
            let status = await entry.signingDeviceStatus()
            XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: owner.deviceName, isAvailableOnThisDevice: false), file: file, line: line)
        }

        let challenge = try Cipher.random(32)
        let request = try signingRequest(for: ssh, message: challenge)
        do {
            _ = try await store.agentReply(request, session: session, peer: "synthetic.ssh")
            XCTFail("Foreign SSH key signed a challenge", file: file, line: line)
        } catch VaultError.deviceRequired {}

        let passkey = try VaultPasskey(entry: passkeyEntry)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        let original = try VaultPasskey(entry: expected.passkey)
        let proof = try original.assertion(rp: original.rp, clientDataHash: challenge, context: context, using: owner.passkeySigning)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: proof.signature)
        XCTAssertTrue(owner.passkeySigner.publicKey.isValidSignature(signature, for: proof.authData + challenge), file: file, line: line)
        XCTAssertEqual(passkey.credentialID, original.credentialID, file: file, line: line)
        do {
            _ = try passkey.assertion(rp: passkey.rp, clientDataHash: challenge, context: context, using: recipient.passkeySigning)
            XCTFail("Foreign device signed with the transferred passkey", file: file, line: line)
        } catch CryptoKitError.authenticationFailure {
            // The recipient's key cannot authenticate the same sealed scalar the owner just used.
        }
    }

    func testHostAndProviderShareADeviceLabelAndMatchingTextCannotGrantSigningAccess() async throws {
        let device = RecoveryDevice()
        let provider = try ProviderStore(file: temporaryURL(), catalogKey: SymmetricKey(size: .bits256))
        let host = try store(on: device, provider: provider)
        XCTAssertEqual(host.signingDeviceName, SigningDeviceStatus.localName(catalogKey: provider.catalogKey))
        XCTAssertNotEqual(host.signingDeviceName, SigningDeviceStatus.localName(catalogKey: device.catalogKey))
        var fields = device.publicFields
        fields["boundDeviceName"] = host.signingDeviceName
        let secret = try SSHIdentity.enclavePrefix + JSONEncoder().encode(fields).base64EncodedString()
        let entry = Entry(kind: .ssh, title: "Synthetic key with matching label", secret: secret)
        let status = await entry.signingDeviceStatus()
        XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: host.signingDeviceName, isAvailableOnThisDevice: false))
    }

    private func exportBackup(of entries: [Entry], on device: RecoveryDevice) async throws -> Data {
        let source = try store(on: device)
        let session = try await source.createAndUnlock(name: "Synthetic box", password: master)
        for entry in entries {
            try await source.save(entry, item: UUID(), parents: [], session: session)
        }
        try await source.enableBiometrics(session, password: master)
        return try await source.export(session, password: backupPassword, authorization: .biometrics)
    }

    private func restoreBackup(_ archive: Data, in target: VaultStore) async throws -> Session {
        let plan = try await target.inspect(archive, password: backupPassword)
        XCTAssertEqual(plan.route, .new)
        let box = try await target.restore(plan, newPassword: newMaster)
        return try await target.unlock(box, password: newMaster)
    }

    func testForeignRestoreKeepsBoundRecordsAfterLocalReenrollment() async throws {
        let owner = RecoveryDevice()
        let credentials = try owner.credentials()
        let archive = try await exportBackup(of: [credentials.ssh, credentials.passkey], on: owner)
        let other = RecoveryDevice()
        let target = try store(on: other)
        let restored = try await restoreBackup(archive, in: target)
        let inherited = try await target.readDeviceEnvelope(restored.box)
        XCTAssertNil(inherited)
        try await target.enableBiometrics(restored, password: newMaster)
        await target.lock(restored.box)
        let local = try await target.biometricUnlock(restored.box)
        try await assertForeignCredentials(credentials, from: owner, on: other, in: target, session: local)
    }

    func testSoftwareMLDSAPasskeySignsAfterForeignBackupRestore() async throws {
        guard #available(macOS 26, iOS 26, *) else { throw XCTSkip("CryptoKit ML-DSA requires OS 26") }
        let original = try VaultPasskey(rp: "portable.example", userHandle: Data([3]), algorithm: .mldsa65)
        let registered = try MLDSA65.PublicKey(rawRepresentation: original.attestation().suffix(1952))
        let owner = RecoveryDevice(), recipient = RecoveryDevice()
        let key = try MLDSA65.PrivateKey()
        let point = key.publicKey.rawRepresentation
        let sealed = try XCTUnwrap(AES.GCM.seal(key.seedRepresentation, using: owner.wrappingKey, authenticating: point).combined)
        let reference = EnclaveSigningKey(sealed: sealed, publicPoint: point, deviceName: owner.deviceName)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
        fields.removeValue(forKey: "privateScalar")
        fields["credentialID"] = try Cipher.random(32).base64EncodedString()
        fields["enclave"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(reference))
        let foreign = try JSONDecoder().decode(VaultPasskey.self, from: JSONSerialization.data(withJSONObject: fields))
        let boundPublicKey = try MLDSA65.PublicKey(rawRepresentation: foreign.attestation().suffix(1952))
        let challenge = try Cipher.random(32)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        XCTAssertTrue(owner.mldsaSigning.isAvailableOnThisDevice(.enclave(reference)))
        let sourceProof = try foreign.assertion(rp: foreign.rp, clientDataHash: challenge, context: context, using: owner.mldsaSigning)
        XCTAssertTrue(boundPublicKey.isValidSignature(sourceProof.signature, for: sourceProof.authData + challenge))
        let archive = try await exportBackup(of: [original.entry(user: "fixture"), foreign.entry(user: "bound")], on: owner)
        let provider = try ProviderStore(file: temporaryURL(), catalogKey: recipient.catalogKey, supportsEnvelope: { _ in true })
        let target = try store(on: recipient, provider: provider)
        let session = try await restoreBackup(archive, in: target)
        let heads = try await target.heads(session)
        let entries = heads.compactMap(\.value)
        let hardware = try XCTUnwrap(entries.first { $0.isDeviceBound })
        let status = await hardware.signingDeviceStatus()
        XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: owner.deviceName, isAvailableOnThisDevice: false))
        let unavailable = try VaultPasskey(entry: hardware)
        XCTAssertEqual(unavailable, foreign)
        XCTAssertFalse(recipient.mldsaSigning.isAvailableOnThisDevice(.enclave(reference)))
        XCTAssertThrowsError(try unavailable.assertion(rp: foreign.rp, clientDataHash: challenge, context: context, using: recipient.mldsaSigning)) {
            guard case CryptoKitError.authenticationFailure = $0 else { return XCTFail("Unexpected signing error: \($0)") }
        }
        _ = try await target.setCredentials(session, enabled: true, password: newMaster)
        XCTAssertEqual(try provider.identities().compactMap(\.credentialID), [original.credentialID])
        let restored = try VaultPasskey(entry: XCTUnwrap(entries.first { !$0.isDeviceBound }))
        XCTAssertEqual(restored.credentialID, original.credentialID)
        let proof = try restored.assertion(rp: original.rp, clientDataHash: challenge)
        XCTAssertTrue(registered.isValidSignature(proof.signature, for: proof.authData + challenge))
    }

    func testSameDeviceRestoreVerifiesSSHSignatureWithOriginalPublicKey() async throws {
        let owner = RecoveryDevice()
        let publicKey = owner.signer.publicKey
        let ssh = try owner.credentials().ssh
        let archive = try await exportBackup(of: [ssh], on: owner)
        let target = try store(on: owner)
        let restored = try await restoreBackup(archive, in: target)
        let challenge = try Cipher.random(32)
        let request = try signingRequest(for: ssh, message: challenge)
        let reply = try await target.agentReply(request, session: restored, peer: "synthetic.ssh")
        var frame = SSHReader(data: reply)
        XCTAssertEqual(try frame.take(1), Data([14]))
        var signature = try SSHReader(data: frame.field())
        XCTAssertEqual(try signature.string(), "ecdsa-sha2-nistp256")
        var pair = try SSHReader(data: signature.field())
        var raw = Data()
        for _ in 0..<2 {
            let part = try pair.field().drop { $0 == 0 }
            guard part.count <= 32 else { throw VaultError.invalid }
            raw += Data(repeating: 0, count: 32 - part.count) + part
        }
        XCTAssertTrue(try publicKey.isValidSignature(.init(rawRepresentation: raw), for: challenge))
    }

    func testRealSEPResignsRestoredPasskeyOnOriginalDevice() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["ZV_TEST_REAL_SEP"] == "1",
                          "Interactive test: set ZV_TEST_REAL_SEP=1 on the enrolled device")
        try await assertRealSEPRestore(algorithm: .es256)
        if #available(macOS 26, iOS 26, *) { try await assertRealSEPRestore(algorithm: .mldsa65) }
    }

    private func assertRealSEPRestore(algorithm: PasskeyAlgorithm) async throws {
        let context = LAContext()
        context.localizedReason = "验证 ZeroVault 合成通行密钥的备份恢复"
        defer { context.invalidate() }
        let passkey = try VaultPasskey(rp: "recovery.example", userHandle: Data([1]), algorithm: algorithm, hardware: (context, "Synthetic original device"))
        let entry = try passkey.entry(user: "synthetic")
        struct Credential: Decodable { let enclave: EnclaveSigningKey }
        let publicPoint = try JSONDecoder().decode(Credential.self, from: JSONEncoder().encode(passkey)).enclave.publicPoint
        let catalog = SymmetricKey(size: .bits256)
        let source = try VaultStore(directory: temporaryURL(), directoryKey: catalog)
        let origin = try await source.createAndUnlock(name: "Real SEP fixture", password: master)
        try await source.save(entry, item: UUID(), parents: [], session: origin)
        let archive = try await source.export(origin, password: backupPassword, authorization: .masterPassword(master))
        await source.lock(origin.box)
        let target = try VaultStore(directory: temporaryURL(), directoryKey: catalog)
        let session = try await restoreBackup(archive, in: target)
        let heads = try await target.heads(session)
        let recovered = try VaultPasskey(entry: XCTUnwrap(heads.first?.value))
        XCTAssertEqual(recovered.credentialID, passkey.credentialID)
        let status = await heads.first?.value?.signingDeviceStatus()
        XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: "Synthetic original device", isAvailableOnThisDevice: true))
        let authorization = LAContext()
        defer { authorization.invalidate() }
        authorization.localizedReason = "验证恢复后的合成通行密钥签名"
        let challenge = try Cipher.random(32)
        let assertion = try recovered.assertion(rp: passkey.rp, clientDataHash: challenge, context: authorization)
        switch algorithm {
        case .es256:
            let key = try P256.Signing.PublicKey(x963Representation: publicPoint)
            XCTAssertTrue(try key.isValidSignature(.init(derRepresentation: assertion.signature), for: assertion.authData + challenge))
        case .mldsa65:
            guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
            let key = try MLDSA65.PublicKey(rawRepresentation: publicPoint)
            XCTAssertTrue(key.isValidSignature(assertion.signature, for: assertion.authData + challenge))
        }
    }

    func testForeignSyncKeepsBoundRecordsAndOffersOnlyUsableCredentials() async throws {
        let owner = RecoveryDevice(), other = RecoveryDevice()
        let source = try store(on: owner)
        let provider = try ProviderStore(file: temporaryURL(), catalogKey: other.catalogKey, supportsEnvelope: { $0.algorithm == .p256 })
        let target = try store(on: other, provider: provider)
        let active = try await source.createAndUnlock(name: "Synthetic sync", password: master)
        let box = active.box
        let credentials = try owner.credentials()
        let softwareSSH = try Entry(kind: .ssh, title: "Portable SSH", secret: SSHIdentity.generate(.ed25519))
        let portable = try VaultPasskey(rp: "portable.example", userHandle: Data([2])).entry(user: "fixture")
        for entry in [credentials.ssh, credentials.passkey, softwareSSH, portable] {
            try await source.save(entry, item: UUID(), parents: [], session: active)
        }
        try await source.enableBiometrics(active, password: master)
        try await source.enableSync(active, account: "fixture")
        let initial = try await source.offer(active, account: "fixture")
        let imported = try await target.importCloudBox(id: box.id, name: box.name, password: master, manifest: initial.manifest,
                                                      delta: SyncDelta(records: initial.pending), account: "fixture")
        XCTAssertEqual(imported, box)
        let db = try Database(await target.url(box.name))
        XCTAssertNil(try db.deviceAuthorization())
        try await source.commit(SyncDelta(acknowledged: Set(initial.pending.keys)), manifest: initial.manifest,
                                offer: initial, session: active)
        let local = try await target.unlock(box, password: master)
        try await target.enableBiometrics(local, password: master)
        try await assertForeignCredentials(credentials, from: owner, on: other, in: target, session: local)
        let list = try await target.agentReply(Data([11]), session: local, peer: "synthetic.ssh")
        var reader = SSHReader(data: list)
        XCTAssertEqual(try reader.take(1), Data([12]))
        XCTAssertEqual(try reader.word(), 1)
        XCTAssertEqual(try reader.field(), try SSHIdentity(softwareSSH.secret).publicBlob)
        let projection = SymmetricKey(size: .bits256)
        let device = try await other.operations.wrap(box, projection, LAContext(), .autoFill, .p256)
        try await target.refreshPublishedCredentials(local, fresh: ProviderEnrollment(key: projection, device: device))
        XCTAssertEqual(try provider.identities().map(\.domain), ["portable.example"])

        let rows = try await target.heads(local)
        let sshRow = try XCTUnwrap(rows.first { $0.value == credentials.ssh })
        var renamed = credentials.ssh
        renamed.title = "Renamed on the other device"
        try await target.save(renamed, item: sshRow.item, parents: [sshRow.id], session: local)
        let fromTarget = try await target.offer(local, account: "fixture")
        let atSource = try await source.offer(active, account: "fixture")
        try await source.commit(SyncDelta(records: fromTarget.pending), manifest: fromTarget.manifest, offer: atSource, session: active)
        let returned = try await source.heads(active)
        XCTAssertTrue(returned.compactMap(\.value).contains(renamed))
    }
}
