import CryptoKit
import XCTest
import LocalAuthentication
@testable import VaultCore

final class DeviceBoundCompatibilityTests: XCTestCase {
    // The old reader used the same field names and treated hardware inventory as non-signing data.
    private struct LegacyEntry: Codable {
        var kind: Entry.Kind
        var title: String
        var username = ""
        var service: String?
        var labels: [String]?
        var favorite: Bool?
        var hardware: HardwareInventory?
        var sshCertificate: String?
        var secret: String
    }

    private struct LegacyRevision: Codable {
        let id: UUID
        let item: UUID
        let parents: Set<UUID>
        var value: LegacyEntry?
        let createdAt: Date?
    }

    private struct LegacyArchive: Decodable {
        let revisions: [LegacyRevision]
    }

    private struct LegacyPasskey: Decodable {
        let privateScalar: Data
    }

    #if os(macOS)
    func testSEPSigningUsesThePolicyRecordedAtGenerationForEveryRequest() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        for allowsPassword in [false, true] {
            let operations = DeviceUnlockOperations(evaluate: { _, policy, _ in
                XCTAssertEqual(policy, allowsPassword ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics)
                throw LAError(.userCancel)
            })
            let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256), deviceUnlock: operations)
            let session = try await store.createAndUnlock(name: "Fixture", password: "A synthetic SEP signing phrase")
            let point = P256.Signing.PrivateKey().publicKey.x963Representation
            var fields: [String: Any] = ["sealed": Data([1]).base64EncodedString(), "publicPoint": point.base64EncodedString()]
            if allowsPassword { fields["allowsDevicePassword"] = true }
            let secret = "sep-p256:" + (try JSONSerialization.data(withJSONObject: fields)).base64EncodedString()
            let item = UUID()
            try await store.save(Entry(kind: .ssh, title: "Test SEP", secret: secret), item: item, parents: [], session: session)
            let identity = try SSHIdentity(secret)
            let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
            do {
                _ = try await store.agentReply(packet, session: session, peer: "com.apple.ssh-add")
                XCTFail("Cancelled consent must not sign")
            } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
            let events = try await store.sshAudit(session, item: item)
            XCTAssertEqual(events.map(\.result), [.cancelled])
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
            XCTAssertTrue(reason.contains("请求"))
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

    func testMixedVaultKeepsLegacySSHAndAutofillUsable() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Compatibility", password: "Synthetic fixture fixture passphrase")
        let key = try await store.key(session)
        let point = P256.Signing.PrivateKey().publicKey.x963Representation
        let enclave = ["publicPoint": point, "sealed": Data([1, 2, 3])]
        let secret = "sep-p256:" + (try JSONEncoder().encode(enclave)).base64EncodedString()
        let earlySSH = LegacyRevision(id: UUID(), item: UUID(), parents: [],
                                      value: LegacyEntry(kind: .ssh, title: "Early SEP SSH", secret: secret), createdAt: nil)
        let domain = "revision/1/" + session.box.id.uuidString + "/" + earlySSH.id.uuidString
        let earlyCiphertext = try Cipher.seal(JSONEncoder().encode(earlySSH), key: key, domain: domain)
        let db = try await Database(store.url(session.box.name))
        try db.put(earlySSH.id.uuidString, earlyCiphertext)

        var hardwarePasskey = Entry(kind: .passkey, title: "SEP passkey", username: "fixture", secret: "")
        hardwarePasskey.service = "fixture.test"
        let passkeyPayload: [String: Any] = [
            "rp": "fixture.test",
            "credentialID": Data(repeating: 1, count: 32).base64EncodedString(),
            "userHandle": Data([7]).base64EncodedString(),
            "enclave": enclave.mapValues { $0.base64EncodedString() }
        ]
        hardwarePasskey.secret = try JSONSerialization.data(withJSONObject: passkeyPayload).base64EncodedString()
        XCTAssertTrue(hardwarePasskey.isDeviceBound)

        let p384Reference = EnclaveSigningKey(sealed: Data([1, 2, 3]), publicPoint: P384.Signing.PrivateKey().publicKey.x963Representation,
                                              deviceName: "Test Mac", policy: .biometrics)
        let p384 = try Entry(kind: .ssh, title: "P-384 SSH", secret: SSHEnclaveP384Spec.storagePrefix
                             + JSONEncoder().encode(p384Reference).base64EncodedString())
        let softwareSSH = try Entry(kind: .ssh, title: "Software SSH", secret: SSHIdentity.generate(.ed25519))
        let softwarePasskey = try VaultPasskey(rp: "fixture.test", userHandle: Data([8])).entry(user: "legacy-user")
        for entry in [p384, softwareSSH, hardwarePasskey, softwarePasskey] {
            try await store.save(entry, item: UUID(), parents: [], session: session)
        }
        try await store.enableSync(session, account: "fixture")
        let offer = try await store.offer(session, account: "fixture")
        let oldRows = try offer.pending.map { id, sealed in
            let domain = "revision/1/" + session.box.id.uuidString + "/" + id.uuidString
            let data = try Cipher.open(sealed, key: key, domain: domain)
            return try JSONDecoder().decode(LegacyRevision.self, from: data)
        }
        let secondOffer = try await store.offer(session, account: "fixture")
        for (id, encrypted) in offer.pending where id != earlySSH.id {
            XCTAssertEqual(secondOffer.pending[id], encrypted)
        }
        let legacyEntries = oldRows.compactMap(\.value)
        XCTAssertEqual(legacyEntries.filter { $0.kind == .hardware }.count, 3)
        // The previous SEP reader only unwraps v1 records. It keeps this inventory opaque.
        let legacyP384 = try XCTUnwrap(legacyEntries.first { $0.title == p384.title })
        XCTAssertEqual(legacyP384.kind, .hardware)
        XCTAssertTrue(legacyP384.hardware?.recovery.hasPrefix("zerovault-sep-v2:") == true)
        XCTAssertEqual(try legacyEntries.filter { $0.kind == .ssh }.map { try SSHIdentity($0.secret).publicBlob },
                       [try SSHIdentity(softwareSSH.secret).publicBlob])
        let oldPasskeys = try legacyEntries.filter { $0.kind == .passkey }.map { row in
            let data = try XCTUnwrap(Data(base64Encoded: row.secret))
            return try JSONDecoder().decode(LegacyPasskey.self, from: data)
        }
        XCTAssertEqual(oldPasskeys.count, 1)
        XCTAssertEqual(oldPasskeys.first?.privateScalar.count, 32)

        let backup = try await store.export(session, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture fixture passphrase"))
        let archive = try JSONDecoder().decode(Envelope.self, from: backup).open(password: "Synthetic fixture backup passphrase", domain: "zvbackup/1")
        let legacyArchive = try JSONDecoder().decode(LegacyArchive.self, from: archive)
        for cloudRow in oldRows where cloudRow.value?.kind == .hardware {
            XCTAssertEqual(legacyArchive.revisions.first { $0.id == cloudRow.id }?.value?.hardware, cloudRow.value?.hardware)
        }
        let restored = try legacyArchive.revisions.map { row in
            try JSONDecoder().decode(Revision.self, from: JSONEncoder().encode(row))
        }
        XCTAssertEqual(restored.first { $0.id == earlySSH.id }?.value?.secret, secret)
        XCTAssertEqual(restored.first { $0.value?.title == hardwarePasskey.title }?.value, hardwarePasskey)
        XCTAssertEqual(restored.first { $0.value?.title == p384.title }?.value, p384)

        for entry in restored.compactMap(\.value).filter(\.isDeviceBound) {
            let status = await entry.signingDeviceStatus()
            XCTAssertEqual(status, SigningDeviceStatus(boundDeviceName: entry == p384 ? p384Reference.boundDeviceName : nil,
                                                        isAvailableOnThisDevice: false))
        }

        let oldRow = try XCTUnwrap(oldRows.first { $0.id == earlySSH.id })
        var oldValue = try XCTUnwrap(oldRow.value)
        oldValue.title = "Renamed in old reader"
        let oldEdit = LegacyRevision(id: UUID(), item: oldRow.item, parents: [oldRow.id], value: oldValue, createdAt: Date())
        let titleEdit = try JSONDecoder().decode(Revision.self, from: JSONEncoder().encode(oldEdit))
        let original = try XCTUnwrap(restored.first { $0.id == earlySSH.id })
        let sepIdentity = try SSHIdentity(secret)
        XCTAssertThrowsError(try sepIdentity.exportPrivateKey(source: secret, comment: nil))
        do {
            _ = try await store.revealSSHPrivateKey(original, session: session)
            XCTFail("Exported a Secure Enclave key reference as a private key")
        } catch VaultError.invalid {}

        var history = History()
        try history.insert(original)
        XCTAssertNoThrow(try history.validatePrivateKeyEdits([titleEdit]))
        XCTAssertEqual(titleEdit.value?.secret, original.value?.secret)
    }
}
