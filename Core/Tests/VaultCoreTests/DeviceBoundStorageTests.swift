import CryptoKit
import XCTest
import LocalAuthentication
@testable import VaultCore

final class DeviceBoundStorageTests: XCTestCase {
    #if os(macOS)
    func testSEPSigningUsesThePolicyRecordedAtGenerationForEveryRequest() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        for allowsPassword in [false, true] {
            let operations = DeviceUnlockOperations(evaluate: { _, policy, reason in
                XCTAssertEqual(reason, "mock-system 为「ssh-add」执行一次 SSH 签名。\n保险箱：Fixture\n密钥：Test SEP")
                XCTAssertEqual(policy, allowsPassword ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics)
                throw LAError(.userCancel)
            })
            let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256), deviceUnlock: operations,
                                       localizeAuthentication: { "mock-system " + $0 })
            let session = try await store.createAndUnlock(name: "Fixture", password: "A synthetic SEP signing phrase")
            let point = P256.Signing.PrivateKey().publicKey.x963Representation
            var fields: [String: Any] = ["sealed": Data([1]).base64EncodedString(), "publicPoint": point.base64EncodedString()]
            if allowsPassword { fields["allowsDevicePassword"] = true }
            let secret = "sep-p256:" + (try JSONSerialization.data(withJSONObject: fields)).base64EncodedString()
            let item = UUID()
            try await store.save(Entry(kind: .ssh, title: "Test SEP", secret: secret), item: item, parents: [], session: session)
            let identity = try SSHIdentity(secret)
            let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
            // Retries can have identical signed bytes but are separate decisions.
            let identities = try VaultStore.sshAgentIdentities(await store.heads(session), boxName: session.box.name)
            for prefix in ["11111111", "22222222"] {
                let id = try XCTUnwrap(UUID(uuidString: prefix + "-0000-4000-8000-000000000000"))
                do {
                    _ = try await store.agentReply(packet, box: session.box, identities: identities,
                        peer: "com.apple.ssh-add", revealComments: true, id: id) { request in
                        XCTAssertTrue(request.requestReference.hasPrefix(prefix))
                        return session
                    }
                    XCTFail("Cancelled consent must not sign")
                } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
            }
            let events = try await store.sshAudit(session, item: item)
            XCTAssertEqual(events.map(\.result), [.cancelled, .cancelled])
            XCTAssertEqual(Set(events.map(\.requestID)).count, 1)
            XCTAssertEqual(Set(events.map(\.requestReference)).count, 2)
            let event = try XCTUnwrap(events.first)
            XCTAssertEqual(event.enclavePolicy, allowsPassword ? .deviceOwner : .biometrics)
            XCTAssertEqual(event.keyAlgorithm, identity.algorithm)
            XCTAssertEqual(event.requestID, String(Data(SHA256.hash(data: packet)).base64EncodedString().prefix(12)))
            XCTAssertFalse(event.usedCertificate)
        }
    }

    func testOpenSSHResumesOriginalRequestThroughLockedAgent() async throws {
        let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fixture = P256.Signing.PrivateKey()
        let fields: [String: Any] = ["sealed": Data([1]).base64EncodedString(),
                                     "publicPoint": fixture.publicKey.x963Representation.base64EncodedString(),
                                     "allowsDevicePassword": true]
        let secret = "sep-p256:" + (try JSONSerialization.data(withJSONObject: fields)).base64EncodedString()
        let operations = DeviceUnlockOperations(evaluate: { _, policy, reason in
            XCTAssertEqual(policy, .deviceOwnerAuthentication)
            XCTAssertEqual(reason, "为「ssh-add」执行一次 SSH 签名。\n保险箱：Fixture\n密钥：Test SEP")
            return true
        }, signSSH: { reference, message, flags, _ in
            XCTAssertEqual(reference, secret)
            return try SSHIdentity(fixture.pemRepresentation).signature(for: message, flags: flags)
        })
        XCTAssertEqual(SSHSigningPolicy.deviceOwner.access, .userPresence)
        XCTAssertEqual(SSHSigningPolicy.biometrics.access, .biometryCurrentSet)
        let store = try VaultStore(directory: directory.appendingPathComponent("vault"), directoryKey: .init(size: .bits256),
                                     deviceUnlock: operations)
        let password = "A synthetic owner signing phrase"
        let session = try await store.createAndUnlock(name: "Fixture", password: password)
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Test SEP", secret: secret), item: item, parents: [], session: session)
        let identities = try await VaultStore.sshAgentIdentities(store.heads(session), includeComments: false)
        await store.lock(session.box)
        let sockets = try DeveloperSockets(directory: directory.appendingPathComponent("s"), store: store,
                                           sshReply: { packet, peer in
            if packet.first == 13 { XCTAssertTrue(peer.initiatedByVault) }
            return try await store.agentReply(packet, box: session.box, identities: identities, peer: peer.identifier,
                                       revealComments: false) { request in
                XCTAssertEqual(request.box, session.box)
                XCTAssertFalse(request.requiresBiometricSetup)
                return try await store.unlock(request.box, password: password)
            }
        }, cliSession: { nil })
        defer { sockets.stop() }
        try await sockets.testSignature(publicKey: SSHIdentity(secret).authorizedKey, userInitiated: true)
        let reopened = try await store.unlock(session.box, password: password)
        let events = try await store.sshAudit(reopened, item: item)
        XCTAssertEqual(events.map(\.process), ["com.apple.ssh-add"])
        XCTAssertEqual(events.map(\.result), [.signed])
        XCTAssertEqual(events.first?.fingerprint, try SSHIdentity(secret).fingerprint)
    }
    #endif

    func testMixedVaultPreservesTypedEntriesAcrossSyncRetryAndBackupRestore() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock vault master passphrase")
        let key = try await store.key(session)
        let point = P256.Signing.PrivateKey().publicKey.x963Representation
        let enclave = ["publicPoint": point, "sealed": Data([1, 2, 3])]
        let secret = "sep-p256:" + (try JSONEncoder().encode(enclave)).base64EncodedString()
        var p256 = Entry(kind: .ssh, title: "P-256 SSH", secret: secret)
        p256.sshComment = "mock"
        p256.isFavorite = true
        p256.tags = ["mock"]
        var inventory = HardwareInventory()
        inventory.serial = "SEP"
        inventory.recovery = "zerovault-sep-v1:user recovery text"
        var hardware = Entry(kind: .hardware, title: "Mock hardware", secret: "")
        hardware.hardware = inventory

        var hardwarePasskey = Entry(kind: .passkey, title: "SEP passkey", username: "fixture", secret: "")
        hardwarePasskey.service = "fixture.test"
        var passkeyPayload: [String: Any] = [
            "rp": "fixture.test",
            "credentialID": Data(repeating: 1, count: 32).base64EncodedString(),
            "userHandle": Data([7]).base64EncodedString(),
            "enclave": enclave.mapValues { $0.base64EncodedString() }
        ]
        hardwarePasskey.secret = try JSONSerialization.data(withJSONObject: passkeyPayload).base64EncodedString()
        XCTAssertThrowsError(try JSONEncoder().encode(hardwarePasskey))
        passkeyPayload["algorithm"] = PasskeyAlgorithm.es256.rawValue
        hardwarePasskey.secret = try JSONSerialization.data(withJSONObject: passkeyPayload).base64EncodedString()
        XCTAssertTrue(hardwarePasskey.isDeviceBound)

        let p384Reference = EnclaveSigningKey(sealed: Data([1, 2, 3]), publicPoint: P384.Signing.PrivateKey().publicKey.x963Representation,
                                              deviceName: "Test Mac", policy: .biometrics)
        let p384 = try Entry(kind: .ssh, title: "P-384 SSH", secret: SSHEnclaveP384Spec.storagePrefix
                             + JSONEncoder().encode(p384Reference).base64EncodedString())
        let softwareSSH = try Entry(kind: .ssh, title: "Software SSH", secret: SSHIdentity.generate(.ed25519))
        let softwarePasskey = try VaultPasskey(rp: "fixture.test", userHandle: Data([8])).entry(user: "mock")
        let entries = [p256, p384, softwareSSH, hardwarePasskey, softwarePasskey, hardware]
        for entry in entries {
            try await store.save(entry, item: UUID(), parents: [], session: session)
        }
        let heads = try await store.heads(session)
        XCTAssertEqual(heads.count, entries.count)
        for entry in entries { XCTAssertTrue(heads.contains { $0.value == entry }) }
        let original = try XCTUnwrap(heads.first { $0.value == p256 })
        XCTAssertThrowsError(try SSHIdentity(secret).exportPrivateKey(source: secret, comment: nil))
        do {
            _ = try await store.revealSSHPrivateKey(original, session: session)
            XCTFail("Exported a Secure Enclave key reference as a private key")
        } catch VaultError.invalid {}

        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        let retry = try await store.offer(session, account: "mock")
        XCTAssertEqual(offer.pending, retry.pending)
        XCTAssertEqual(offer.pending.count, entries.count)
        let db = try Database(await store.url(session.box.name))
        for revision in heads {
            let id = revision.id.uuidString
            let sealed = try XCTUnwrap(offer.pending[revision.id])
            XCTAssertEqual(try db.optional(id), sealed)
            let decoded = try await store.decodeRevision(id, sealed, box: session.box, key: key)
            XCTAssertEqual(decoded, revision)
        }

        let backupPassword = "Mock backup passphrase"
        let backup = try await store.export(session, password: backupPassword, authorization: .masterPassword("Mock vault master passphrase"))
        let target = try VaultStore(directory: directory.appendingPathComponent("restored"), directoryKey: .init(size: .bits256))
        let preview = try await target.inspect(backup, password: backupPassword)
        let box = try await target.restore(preview, newPassword: "Mock restored master passphrase")
        let active = try await target.unlock(box, password: "Mock restored master passphrase")
        let restored = try await target.heads(active)
        XCTAssertEqual(restored.count, heads.count)
        for revision in heads { XCTAssertTrue(restored.contains(revision)) }
        let bound = restored.compactMap(\.value).filter(\.isDeviceBound)
        XCTAssertEqual(bound.count, 3)
        for entry in bound {
            let status = await entry.signingDeviceStatus()
            XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: entry == p384 ? p384Reference.boundDeviceName : nil,
                                                        isAvailableOnThisDevice: false))
        }
        var renamed = p256
        renamed.title = "Renamed"
        try await target.save(renamed, item: original.item, parents: [original.id], session: active)
        let updated = try await target.heads(active)
        XCTAssertEqual(updated.first { $0.item == original.item }?.value, renamed)
    }

    func testOpaqueDeviceArchiveCannotBeOpenedAsEditableRecoveryText() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock vault master passphrase")
        let note = Entry(kind: .secret, title: "Readable", secret: "mock")
        try await store.save(note, item: UUID(), parents: [], session: session)
        let db = try Database(await store.url(session.box.name))
        let (id, sealed) = try await store.mockOpaqueDeviceRevision(session)
        try await store.appendMockCiphertext(id, sealed, session: session)
        let contents = try await store.contents(session)
        XCTAssertEqual(contents.unreadableRevisions, 1)
        XCTAssertEqual(contents.heads.compactMap(\.value), [note])
        let heads = try await store.heads(session)
        XCTAssertEqual(heads.compactMap(\.value), [note])
        let password = "Mock vault master passphrase"
        let backup = try await store.export(session, password: password, authorization: .masterPassword(password))
        let preview = try await store.inspect(backup, password: password, asCopy: true)
        XCTAssertEqual(preview.addedRevisions, 2)
        XCTAssertEqual(preview.incomingDeletions, 0)
        XCTAssertEqual(preview.unavailableRevisions, 1)
        let box = try await store.restore(preview, alias: "Copy", newPassword: password)
        let copy = try await store.unlock(box, password: password)
        let restored = try await store.contents(copy)
        XCTAssertEqual(restored.unreadableRevisions, 1)
        XCTAssertEqual(restored.heads.compactMap(\.value), [note])
        XCTAssertEqual(try db.read(id), sealed)
    }
}

extension VaultStore {
    func appendMockRevision(_ revision: Revision, in db: Database, box: Box, key: SymmetricKey) throws {
        try db.transaction {
            try withRevisionBatch(in: db, box: box, key: key, creating: db.optional("header") == nil) { write in
                try write(revision, nil)
            }
        }
    }

    func appendMockCiphertext(_ id: String, _ data: Data, session: Session) throws {
        let vek = try key(session)
        let revision = try decodeRevision(id, data, box: session.box, key: vek)
        let db = try Database(url(session.box.name))
        try db.transaction {
            try withRevisionBatch(in: db, box: session.box, key: vek) { write in
                try write(revision, data)
            }
        }
    }

    func mockOpaqueDeviceRevision(_ session: Session, item: UUID = UUID(), parents: [UUID] = []) throws -> (String, Data) {
        var inventory = HardwareInventory()
        inventory.serial = "SEP"
        inventory.services = "在新版 ZeroVault 中管理此 Secure Enclave 档案"
        inventory.recovery = "zerovault-sep-v2:mock"
        let fields: [String: Any] = ["kind": "hardware", "title": "Mock", "username": "", "secret": "",
                                     "hardware": try JSONSerialization.jsonObject(with: JSONEncoder().encode(inventory))]
        let id = UUID().uuidString
        let revision: [String: Any] = ["id": id, "item": item.uuidString, "parents": parents.map(\.uuidString), "value": fields]
        let key = try key(session)
        let sealed = try Cipher.seal(JSONSerialization.data(withJSONObject: revision), key: key,
                                     domain: "revision/1/" + session.box.id.uuidString + "/" + id)
        return (id, sealed)
    }
}
