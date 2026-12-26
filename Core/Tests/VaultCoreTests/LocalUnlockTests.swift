#if os(macOS)
import CryptoKit
import LocalAuthentication
import XCTest
import os
@testable import VaultCore

final class MasterConfirmationTests: XCTestCase {
    let confirmed = Date(timeIntervalSince1970: 1_700_000_000)
    let salt = Data([1])

    func testIntervalBoundaries() {
        for interval in [MasterConfirmationInterval.twoWeeks, .thirtyDays] {
            let policy = MacUnlockPolicy(interval: interval, confirmedAt: confirmed, masterSalt: salt)
            let limit = TimeInterval(interval.rawValue * 86_400)
            XCTAssertFalse(policy.requiresPassword(masterSalt: salt, now: confirmed.addingTimeInterval(limit - 1), enrollment: nil))
            XCTAssertTrue(policy.requiresPassword(masterSalt: salt, now: confirmed.addingTimeInterval(limit), enrollment: nil))
        }
    }

    func testNeverStillRequiresConfirmationAfterClockRollbackOrNewMasterEnvelope() {
        let policy = MacUnlockPolicy(interval: .never, confirmedAt: confirmed, masterSalt: salt)
        XCTAssertFalse(policy.requiresPassword(masterSalt: salt, now: confirmed.addingTimeInterval(400 * 86_400), enrollment: nil))
        XCTAssertTrue(policy.requiresPassword(masterSalt: salt, now: confirmed.addingTimeInterval(-1), enrollment: nil))
        XCTAssertTrue(policy.requiresPassword(masterSalt: Data([2]), now: confirmed, enrollment: nil))
    }

    func testEnrollmentChangeAndUnavailableSensor() {
        let envelope = DeviceEnvelope(version: 1, boxID: UUID(), protectedKey: Data(), peer: Data(), wrapped: Data())
        let enrolled = Data([7])
        let policy = MacUnlockPolicy(loginEnvelope: envelope, interval: .never, confirmedAt: confirmed,
                                     masterSalt: salt, biometryState: enrolled)
        XCTAssertFalse(policy.requiresPassword(masterSalt: salt, now: confirmed, enrollment: nil))
        XCTAssertFalse(policy.requiresPassword(masterSalt: salt, now: confirmed, enrollment: enrolled))
        XCTAssertTrue(policy.requiresPassword(masterSalt: salt, now: confirmed, enrollment: Data([8])))
    }
}

private actor AuthenticationPrompt {
    var policies: [LAPolicy] = []
    var reasons: [String] = []
    private(set) var successfulContext: ObjectIdentifier?
    private var nextAction: (@Sendable () async throws -> Void)?

    func next(_ action: @escaping @Sendable () async throws -> Void) { nextAction = action }

    func evaluate(_ policy: LAPolicy, reason: String, context: ObjectIdentifier) async throws -> Bool {
        policies.append(policy)
        reasons.append(reason)
        successfulContext = nil
        let action = nextAction
        nextAction = nil
        try await action?()
        successfulContext = context
        return true
    }
}

final class LocalUnlockIntegrationTests: XCTestCase {
    private let password = "Synthetic local unlock fixture password"
    private let directoryKey = SymmetricKey(size: .bits256)
    private let wrappingKey = SymmetricKey(size: .bits256)
    private let clock = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_700_000_000))
    private let prompt = AuthenticationPrompt()

    private func directory() -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func store(at url: URL, access expectedAccess: SecAccessControlCreateFlags = .userPresence,
                       supportedAlgorithms: Set<DeviceEnvelopeAlgorithm> = [.p256],
                       localizePrompt: @escaping @Sendable (String) -> String = { $0 },
                       beforeWrap: @escaping @Sendable () async throws -> Void = {},
                       beforeUnwrap: @escaping @Sendable (LAContext) async throws -> Void = { _ in }) throws -> VaultStore {
        let operations = DeviceUnlockOperations(
            evaluate: { [prompt] context, policy, reason in
                try await prompt.evaluate(policy, reason: reason, context: ObjectIdentifier(context))
            },
            wrap: { [wrappingKey] box, key, _, purpose, algorithm in
                guard supportedAlgorithms.contains(algorithm) else { throw VaultError.unsupportedAlgorithm }
                XCTAssertEqual(purpose.access, expectedAccess)
                try await beforeWrap()
                let wrapped = try key.withUnsafeBytes { try Cipher.seal(Data($0), key: wrappingKey, domain: box.id.uuidString) }
                return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: wrapped, algorithm: algorithm)
            },
            unwrap: { [wrappingKey] envelope, box, context, _ in
                guard let algorithm = envelope.algorithm, supportedAlgorithms.contains(algorithm) else { throw VaultError.unsupportedAlgorithm }
                XCTAssertEqual(envelope.boxID, box.id)
                try await beforeUnwrap(context)
                return try SymmetricKey(data: Cipher.open(envelope.wrapped, key: wrappingKey, domain: box.id.uuidString))
            },
            supportsEnvelope: { envelope, purpose in
                envelope.algorithm.map { supportedAlgorithms.contains($0) } == true
            },
            enrollmentState: { nil }
        )
        return try VaultStore(directory: url, directoryKey: directoryKey, deviceUnlock: operations,
                                now: { [clock] in clock.withLock { $0 } }, localizePrompt: localizePrompt)
    }

    private func fixture(_ store: VaultStore, name: String = "Fixture") async throws -> Session {
        try await store.createAndUnlock(name: name, password: password)
    }

    private func expect(_ error: VaultError, file: StaticString = #filePath, line: UInt = #line,
                        _ operation: () async throws -> Void) async {
        do { try await operation(); XCTFail("Expected \(error)", file: file, line: line) }
        catch let received as VaultError { XCTAssertEqual(received, error, file: file, line: line) }
        catch { XCTFail("Unexpected error: \(error)", file: file, line: line) }
    }

    func testMissingAlgorithmBlocksDeviceUnlockButPreservesMasterAccessAndRecord() async throws {
        let target = try store(at: directory())
        let session = try await fixture(target)
        let box = session.box
        let db = try Database(await target.url(box.name))
        let envelope: [String: Any] = [
            "version": 1, "boxID": box.id.uuidString, "protectedKey": "", "peer": "", "wrapped": ""
        ]
        let clear = try JSONSerialization.data(withJSONObject: ["envelope": envelope])
        let sealed = try Cipher.seal(clear, key: directoryKey, domain: "local-device-envelope/1/" + box.id.uuidString)
        try db.setDeviceAuthorization(sealed)
        await target.lock(box)
        await expect(.version) { _ = try await target.biometricUnlock(box) }
        let reopened = try await target.unlock(box, password: password)
        await expect(.version) { try await target.disableBiometrics(reopened) }
        XCTAssertEqual(try db.deviceAuthorization(), sealed)
        let attempts = await prompt.policies
        XCTAssertTrue(attempts.isEmpty)
    }

    func testReenrollmentReplacesOnlyTheSelectedUnsupportedEnvelope() async throws {
        let url = directory()
        let target = try store(at: url)
        let session = try await fixture(target)
        let box = session.box
        let envelope: [String: Any] = [
            "version": 1, "boxID": box.id.uuidString, "algorithm": "fixture-unavailable",
            "protectedKey": "", "peer": "", "wrapped": ""
        ]
        let db = try Database(await target.url(box.name))
        let header = try await target.readHeader(db, box: box)
        let masterSalt = header.master.salt.base64EncodedString()
        let settings: [String: Any] = [
            "envelope": envelope,
            "macUnlock": ["loginEnvelope": envelope, "interval": 0, "confirmedAt": 0, "masterSalt": masterSalt]
        ]
        let domain = "local-device-envelope/1/" + box.id.uuidString
        try db.setDeviceAuthorization(Cipher.seal(JSONSerialization.data(withJSONObject: settings), key: directoryKey, domain: domain))

        await target.lock(box)
        let reopened = try await target.unlock(box, password: password)
        let unavailable = try await target.readDeviceEnvelope(box)
        XCTAssertNotNil(unavailable)
        XCTAssertNil(unavailable?.algorithm)
        await prompt.next { throw LAError(.userCancel) }
        do {
            try await target.configureLocalUnlock(reopened, password: password, allowMacPassword: true, interval: .never, loginAlgorithm: .p256)
            XCTFail("Cancelled consent must not replace the envelope")
        } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
        let cancelled = try await target.currentUnlockEnvelope(box, allowMacPassword: true)
        XCTAssertEqual(cancelled, unavailable)
        try await target.configureLocalUnlock(reopened, password: password, allowMacPassword: true, interval: .never, loginAlgorithm: .p256)
        let shortcut = try await target.currentUnlockEnvelope(box, allowMacPassword: true)
        let untouched = try await target.readDeviceEnvelope(box)
        XCTAssertEqual(shortcut?.algorithm, .p256)
        XCTAssertEqual(untouched, unavailable)
        await target.lock(box)
        _ = try await target.unlockDevice(box, allowMacPassword: true)
        await target.lock(box)

        let biometricStore = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let biometricSession = try await biometricStore.unlock(box, password: password)
        try await biometricStore.enableBiometrics(biometricSession, password: password)
        let biometricEnvelope = try await biometricStore.readDeviceEnvelope(box)
        let retainedShortcut = try await biometricStore.currentUnlockEnvelope(box, allowMacPassword: true)
        XCTAssertEqual(biometricEnvelope?.algorithm, .p256)
        XCTAssertEqual(retainedShortcut, shortcut)
    }

    func testFailedMLKEMReplacementRetainsP256AndRevocationWinsDuringSelfCheck() async throws {
        let url = directory()
        let original = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let session = try await fixture(original)
        try await original.enableBiometrics(session, password: password)
        let previous = try await original.readDeviceEnvelope(session.box)

        // Simulate a device that reopens the new persisted reference with the wrong key material.
        let faulty = DeviceUnlockOperations(evaluate: { _, _, _ in true }, wrap: { box, _, _, _, algorithm in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data(), algorithm: algorithm)
        }, unwrap: { _, _, _, _ in SymmetricKey(size: .bits256) })
        let failing = try VaultStore(directory: url, directoryKey: directoryKey, deviceUnlock: faulty)
        let active = try await failing.unlock(session.box, password: password)
        await expect(.authentication) { try await failing.enableBiometrics(active, password: password, algorithm: .mlkem768) }
        let retained = try await original.readDeviceEnvelope(session.box)
        XCTAssertEqual(retained, previous)
        _ = try await original.biometricUnlock(session.box)

        let replacing = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access, supportedAlgorithms: [.mlkem768],
                                  beforeUnwrap: { [password] _ in
            let authorized = try await original.unlock(session.box, password: password)
            try await original.disableBiometrics(authorized)
        })
        let fresh = try await replacing.unlock(session.box, password: password)
        await expect(.changed) { try await replacing.enableBiometrics(fresh, password: password, algorithm: .mlkem768) }
        let revoked = try await original.readDeviceEnvelope(session.box)
        XCTAssertNil(revoked)
    }

    func testLockAndFailedWriteDuringUpgradeKeepThePreviousEnrollment() async throws {
        let url = directory()
        let settings = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access, supportedAlgorithms: [.p256, .mlkem768])
        let first = try await fixture(settings)
        let box = first.box
        try await settings.enableBiometrics(first, password: password)
        let original = try await settings.readDeviceEnvelope(box)
        await prompt.next { await settings.lock(box) }
        await expect(.locked) { try await settings.enableBiometrics(first, password: password, algorithm: .mlkem768) }

        let fresh = try await settings.biometricUnlock(box)
        let db = try Database(await settings.url(box.name))
        try db.execute("CREATE TRIGGER fail_enrollment BEFORE INSERT ON device_authorization BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        await expect(.io) { try await settings.enableBiometrics(fresh, password: password, algorithm: .mlkem768) }
        let retained = try await settings.readDeviceEnvelope(box)
        XCTAssertEqual(retained, original)
        try db.execute("DROP TRIGGER fail_enrollment")
        try await settings.enableBiometrics(fresh, password: password, algorithm: .mlkem768)
        let upgraded = try await settings.biometricEnrollment(box)
        XCTAssertEqual(upgraded?.algorithmIdentifier, DeviceEnvelopeAlgorithm.mlkem768.rawValue)
    }

    func testMLKEMAndP256DevicesKeepLocalAuthorizationAcrossSyncAndRecovery() async throws {
        guard #available(macOS 26, *) else { throw XCTSkip("CryptoKit ML-KEM requires macOS 26") }
        let url = directory()
        let software = try SoftwareMLKEMDevice(key: .generate())
        let ops = DeviceUnlockOperations(evaluate: { _, policy, _ in
            XCTAssertEqual(policy, DeviceEnvelope.localAuthenticationPolicy)
            return true
        }, wrap: { box, key, context, purpose, algorithm in
            try DeviceEnvelope.make(box: box, keyMaterial: key, context: context, purpose: purpose, algorithm: algorithm, using: software)
        }, unwrap: { envelope, box, context, purpose in
            try envelope.unwrap(for: box, context: context, purpose: purpose, using: software)
        })
        let sourceDirectoryKey = SymmetricKey(size: .bits256)
        let a = try VaultStore(directory: url, directoryKey: sourceDirectoryKey, deviceUnlock: ops)
        let first = try await a.createAndUnlock(name: "Synthetic ML-KEM box", password: password)
        let box = first.box
        try await a.enableBiometrics(first, password: password, algorithm: .mlkem768)
        await a.lock(box)
        let reopened = try VaultStore(directory: url, directoryKey: sourceDirectoryKey, deviceUnlock: ops)
        let source = try await reopened.biometricUnlock(box)
        let id = UUID()
        let login = Entry(kind: .login, title: "Synthetic login", secret: "Synthetic passphrase")
        try await reopened.save(login, item: id, parents: [], session: source)
        try await reopened.enableSync(source, account: "fixture")
        let outbound = try await reopened.offer(source, account: "fixture")
        let b = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let imported = try await b.importCloudBox(id: box.id, name: box.name, password: password, manifest: outbound.manifest,
                                                  delta: SyncDelta(records: outbound.pending), account: "fixture")
        let db = try Database(await b.url(imported.name))
        XCTAssertNil(try db.deviceAuthorization())
        let target = try await b.unlock(imported, password: password)
        // Also cover a local enrollment left behind when this device loses algorithm support.
        let original = try await reopened.readDeviceEnvelope(box)
        try await b.saveDeviceEnvelope(original, for: imported)
        let unavailable = try await b.biometricEnrollment(imported)
        XCTAssertEqual(unavailable?.algorithmIdentifier, DeviceEnvelopeAlgorithm.mlkem768.rawValue)
        XCTAssertEqual(unavailable?.isAvailableOnThisDevice, false)
        await expect(.unsupportedAlgorithm) { _ = try await b.biometricUnlock(imported) }
        try await b.enableBiometrics(target, password: password, algorithm: .p256)
        await b.lock(imported)
        let local = try await b.biometricUnlock(imported)
        let heads = try await b.heads(local)
        let parent = try XCTUnwrap(heads.first?.id)
        var edited = login
        edited.title = "Renamed on the P-256 device"
        try await b.save(edited, item: id, parents: [parent], session: local)
        let changes = try await b.offer(local, account: "fixture")
        let delta = SyncDelta(records: changes.pending)
        var interrupted = delta
        interrupted.acknowledged = [UUID()] // Rejected inside the transaction, after revision writes.
        await expect(.invalid) {
            try await reopened.commit(interrupted, manifest: changes.manifest, offer: outbound, session: source)
        }
        let unchanged = try await reopened.heads(source)
        XCTAssertEqual(unchanged.compactMap(\.value), [login])
        try await reopened.commit(delta, manifest: changes.manifest, offer: outbound, session: source)
        let replay = try await reopened.offer(source, account: "fixture")
        try await reopened.commit(delta, manifest: changes.manifest, offer: replay, session: source)
        let returned = try await reopened.heads(source)
        XCTAssertEqual(returned.compactMap(\.value), [edited])
        let sourceDevice = try await reopened.readDeviceEnvelope(box)
        let targetDevice = try await b.readDeviceEnvelope(imported)
        XCTAssertEqual(sourceDevice, original)
        XCTAssertEqual(sourceDevice?.algorithm, .mlkem768)
        XCTAssertEqual(targetDevice?.algorithm, .p256)

        let backup = try await b.export(local, password: password, authorization: .masterPassword(password))
        let preview = try await reopened.inspect(backup, password: password)
        let copy = try await reopened.previewIndependentCopy(insteadOf: preview)
        let restored = try await reopened.restore(copy, alias: "Synthetic copy", newPassword: password)
        XCTAssertNotEqual(restored.id, box.id)
        let restoredDB = try Database(await reopened.url(restored.name))
        XCTAssertNil(try restoredDB.deviceAuthorization())
        let recovered = try await reopened.unlock(restored, password: password)
        try await reopened.enableBiometrics(recovered, password: password, algorithm: .mlkem768)
        await reopened.lock(restored)
        let reenrolled = try await reopened.biometricUnlock(restored)
        let recoveredHeads = try await reopened.heads(reenrolled)
        XCTAssertEqual(recoveredHeads.compactMap(\.value), [edited])
        let recoveredKey = try await reopened.key(reenrolled)
        let sourceKey = try await reopened.key(source)
        XCTAssertNotEqual(recoveredKey, sourceKey)
    }

    func testOldBackupMergeKeepsCurrentEnrollmentAndNeverRevivesRevokedBiometrics() async throws {
        let target = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access, supportedAlgorithms: [.p256, .mlkem768])
        let first = try await fixture(target)
        let box = first.box
        let archivePassword = "Synthetic independent archive password"
        try await target.enableBiometrics(first, password: password)

        // A second replica supplies actual missing revisions for both merges.
        let baseline = try await target.export(first, password: archivePassword, authorization: .biometrics)
        let replica = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let preview = try await replica.inspect(baseline, password: archivePassword)
        let replicaBox = try await replica.restore(preview, newPassword: password)
        let remote = try await replica.unlock(replicaBox, password: password)
        try await replica.enableBiometrics(remote, password: password)
        func snapshot(adding title: String) async throws -> Data {
            try await replica.save(Entry(kind: .secret, title: title, secret: "Synthetic"), item: UUID(), parents: [], session: remote)
            return try await replica.export(remote, password: archivePassword, authorization: .biometrics)
        }
        let older = try await snapshot(adding: "First")
        let newer = try await snapshot(adding: "Second")

        func mergeIntoLockedTarget(_ archive: Data) async throws {
            await target.lock(box)
            let locked = try await target.inspect(archive, password: archivePassword)
            XCTAssertEqual(locked.route, .unlock(box))
            let merge = try await target.unlockForRestore(locked, password: password)
            XCTAssertEqual(merge.route, .merge(box))
            XCTAssertEqual(merge.addedRevisions, 1)
            _ = try await target.restore(merge)
        }

        try await target.enableBiometrics(first, password: password, algorithm: .mlkem768)
        let replacement = try await target.readDeviceEnvelope(box)
        try await mergeIntoLockedTarget(older)
        let afterMerge = try await target.readDeviceEnvelope(box)
        XCTAssertEqual(afterMerge, replacement)
        let active = try await target.biometricUnlock(box)
        try await target.disableBiometrics(active)
        // Merge the target's own pre-revocation backup as well as a remote backup with new revisions.
        let localBackup = try await target.inspect(baseline, password: archivePassword)
        XCTAssertEqual(localBackup.route, .merge(box))
        _ = try await target.restore(localBackup)
        let afterOwnBackup = try await target.readDeviceEnvelope(box)
        XCTAssertNil(afterOwnBackup)
        try await mergeIntoLockedTarget(newer)
        let afterRevocation = try await target.readDeviceEnvelope(box)
        XCTAssertNil(afterRevocation)
        await expect(.deviceRequired) { _ = try await target.biometricUnlock(box) }
        let recovered = try await target.unlock(box, password: password)
        let rows = try await target.heads(recovered)
        XCTAssertEqual(Set(rows.compactMap { $0.value?.title }), ["First", "Second"])
    }

    func testMnemonicRevealRequiresBiometricsBeforeUnwrapping() async throws {
        let unwraps = OSAllocatedUnfairLock(initialState: 0)
        let target = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access, beforeUnwrap: { [prompt] context in
            let approvedContext = await prompt.successfulContext
            XCTAssertEqual(ObjectIdentifier(context), approvedContext)
            unwraps.withLock { $0 += 1 }
        })
        let session = try await fixture(target)
        try await target.enableBiometrics(session, password: password)
        let draft = try WalletDraft(wordCount: 12)
        let entry = draft.verifiedEntry(title: "Synthetic wallet", tags: [])
        try await target.save(entry, item: UUID(), parents: [], session: session)
        let heads = try await target.heads(session)
        let revision = try XCTUnwrap(heads.first)

        await prompt.next { throw LAError(.biometryNotAvailable) }
        do {
            _ = try await target.revealProtected(revision, session: session)
            XCTFail("Revealed saved mnemonic without successful biometrics")
        } catch let error as LAError { XCTAssertEqual(error.code, .biometryNotAvailable) }

        await prompt.next { throw LAError(.biometryNotAvailable) }
        do {
            try await target.authorizeWalletDraft(session)
            XCTFail("Authorized mnemonic draft without successful biometrics")
        } catch let error as LAError { XCTAssertEqual(error.code, .biometryNotAvailable) }

        let revealed = try await target.revealProtected(revision, session: session)
        XCTAssertEqual(revealed, entry)
        try await target.authorizeWalletDraft(session)
        try await target.authorizeWalletDraft(session, title: " Synthetic wallet ")
        let policies = await prompt.policies
        XCTAssertEqual(policies, Array(repeating: DeviceEnvelope.localAuthenticationPolicy, count: 6))
        let reasons = await prompt.reasons
        XCTAssertEqual(Array(reasons.suffix(2)), ["查看「Fixture / 钱包草稿」的助记词", "查看「Fixture / Synthetic wallet」的助记词"])
        XCTAssertEqual(unwraps.withLock { $0 }, 4)
    }

    func testFreshVaultRequiresExplicitOptInAndMacUnlockCannotAuthorizeSensitiveUse() async throws {
        let url = directory()
        let original = try store(at: url)
        let session = try await fixture(original)
        let box = session.box
        let path = await original.url(box.name)
        let db = try Database(path)
        let before = try Data(contentsOf: path)
        XCTAssertNil(try db.deviceAuthorization())
        let enrollment = try await original.biometricEnrollment(box)
        XCTAssertNil(enrollment)
        await expect(.deviceRequired) { _ = try await original.biometricUnlock(box) }
        XCTAssertEqual(try Data(contentsOf: path), before)
        let status = try await original.localUnlockStatus(box)
        XCTAssertFalse(status.allowsMacPassword)
        XCTAssertEqual(status.interval, .never)
        await expect(.deviceRequired) { _ = try await original.unlockDevice(box, allowMacPassword: true) }
        await expect(.authentication) {
            try await original.configureLocalUnlock(session, password: "wrong", allowMacPassword: true, interval: .twoWeeks)
        }
        let attempts = await prompt.policies
        XCTAssertTrue(attempts.isEmpty)
        let value = Entry(kind: .secret, title: "Test", secret: "Synthetic note")
        try await original.save(value, item: UUID(), parents: [], session: session)
        try await original.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .twoWeeks)
        await original.lockAll()
        let reopened = try store(at: url)
        let unlocked = try await reopened.unlockDevice(box, allowMacPassword: true)
        let contents = try await reopened.contents(unlocked)
        XCTAssertEqual(contents.heads.first?.value?.secret, value.secret)
        await expect(.deviceRequired) { try await reopened.approveSensitiveUse(unlocked, reason: "Synthetic test") }
        await expect(.deviceRequired) { _ = try await reopened.biometricUnlock(box) }
        try await reopened.configureLocalUnlock(unlocked, password: password, allowMacPassword: false, interval: .never)
        await reopened.lockAll()
        await expect(.deviceRequired) { _ = try await reopened.unlockDevice(box, allowMacPassword: true) }
        let policies = await prompt.policies
        XCTAssertEqual(policies, [.deviceOwnerAuthentication, .deviceOwnerAuthentication])
    }

    func testShortcutDoesNotExtendPeriodAndExpiryDuringAuthenticationRejectsSession() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        let box = session.box
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .twoWeeks)
        await store.lockAll()
        clock.withLock { $0.addTimeInterval(14 * 86_400 - 1) }
        _ = try await store.unlockDevice(box, allowMacPassword: true)
        await store.lockAll()
        await prompt.next { [clock] in clock.withLock { $0.addTimeInterval(1) } }
        await expect(.masterConfirmationRequired) { _ = try await store.unlockDevice(box, allowMacPassword: true) }
        await expect(.authentication) { _ = try await store.unlock(box, password: "incorrect") }
        await expect(.masterConfirmationRequired) { _ = try await store.biometricUnlock(box) }
        let promptsAtExpiry = await prompt.policies.count
        XCTAssertEqual(promptsAtExpiry, 3)
        _ = try await store.unlock(box, password: password)
        await store.lockAll()
        _ = try await store.unlockDevice(box, allowMacPassword: true)
    }

    func testCancelledUnlockAndLockDuringAuthenticationAllowFreshRetry() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        let box = session.box
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        await store.lockAll()
        await prompt.next { throw LAError(.userCancel) }
        do {
            _ = try await store.unlockDevice(box, allowMacPassword: true)
            XCTFail("Cancelled authentication opened the vault")
        } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
        await prompt.next { await store.lock(box) }
        await expect(.locked) { _ = try await store.unlockDevice(box, allowMacPassword: true) }
        let fresh = try await store.unlockDevice(box, allowMacPassword: true)
        _ = try await store.contents(fresh)
    }

    func testDeviceUnlockUsesLocalizedPromptAndPreservesLiteralVaultName() async throws {
        let store = try store(at: directory(), localizePrompt: { key in
            key == "验证身份以解锁「%@」" ? "Unlock %@" : key
        })
        let session = try await fixture(store, name: "Example %@")
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        await store.lockAll()
        _ = try await store.unlockDevice(session.box, allowMacPassword: true)
        let reasons = await prompt.reasons
        XCTAssertEqual(reasons.last, "Unlock Example %@")
    }

    func testExistingBiometricEnvelopeSurvivesMacPasswordSetupCancellationAndOptOut() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        let box = session.box
        let key = try await store.key(session)
        let wrapped = try key.withUnsafeBytes { try Cipher.seal(Data($0), key: wrappingKey, domain: box.id.uuidString) }
        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: wrapped)
        try await store.saveDeviceEnvelope(envelope, for: box)
        await prompt.next { throw LAError(.userCancel) }
        do {
            try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .twoWeeks)
            XCTFail("Cancelled enrollment changed settings")
        } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
        let unchanged = try await store.localUnlockStatus(box)
        XCTAssertFalse(unchanged.allowsMacPassword)
        XCTAssertEqual(unchanged.interval, .never)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .twoWeeks)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: false, interval: .twoWeeks)
        await store.lockAll()
        let biometricSession = try await store.biometricUnlock(box)
        let reopenedKey = try await store.key(biometricSession)
        XCTAssertTrue(reopenedKey == key)
        let policies = await prompt.policies
        XCTAssertEqual(policies, [.deviceOwnerAuthentication, .deviceOwnerAuthentication, DeviceEnvelope.localAuthenticationPolicy])
    }

    func testBackupDoesNotTransferMacUnlockAndDamagedSettingsAllowMasterRecovery() async throws {
        let source = try store(at: directory())
        let session = try await fixture(source)
        let box = session.box
        try await source.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .thirtyDays,
                                              allowSSHPrivateKeyPassword: true)
        let backup = try await source.export(session, password: password, authorization: .masterPassword(password))
        let target = try store(at: directory())
        let preview = try await target.inspect(backup, password: password)
        let restored = try await target.restore(preview, newPassword: password)
        let restoredStatus = try await target.localUnlockStatus(restored)
        XCTAssertFalse(restoredStatus.allowsMacPassword)
        XCTAssertFalse(restoredStatus.allowsSSHPrivateKeyPassword)
        XCTAssertEqual(restoredStatus.interval, .never)
        await expect(.deviceRequired) { _ = try await target.unlockDevice(restored, allowMacPassword: true) }

        let database = try Database(await source.url(box.name))
        try database.setDeviceAuthorization(Data([0]))
        await source.lockAll()
        await expect(.authentication) { _ = try await source.unlockDevice(box, allowMacPassword: true) }
        let recovered = try await source.unlock(box, password: password)
        _ = try await source.contents(recovered)
    }

    func testResetRequiresCurrentDamageSessionAndMasterPassword() async throws {
        let store = try store(at: directory())
        let first = try await fixture(store)
        let box = first.box
        try await store.save(Entry(kind: .secret, title: "Recovery fixture", secret: "Synthetic note"),
                             item: UUID(), parents: [], session: first)
        let before = try await store.contents(first).heads
        let database = try Database(await store.url(box.name))
        try await store.disableBiometrics(first)
        let healthy = try XCTUnwrap(database.deviceAuthorization())
        let noDamage = try await store.localAuthorizationReset(first)
        XCTAssertNil(noDamage)
        let damaged = Data([0, 1])
        try database.setDeviceAuthorization(damaged)
        let candidate = try await store.localAuthorizationReset(first)
        let preview = try XCTUnwrap(candidate)
        await store.lock(box)
        await expect(.locked) { try await store.resetLocalAuthorization(preview, session: first, password: password) }
        let active = try await store.unlock(box, password: password)
        await expect(.authentication) { try await store.resetLocalAuthorization(preview, session: active, password: "wrong") }
        XCTAssertEqual(try database.deviceAuthorization(), damaged)

        for replacement in [Data([2]), healthy] {
            try database.setDeviceAuthorization(replacement)
            await expect(.changed) { try await store.resetLocalAuthorization(preview, session: active, password: password) }
            XCTAssertEqual(try database.deviceAuthorization(), replacement)
        }

        try database.setDeviceAuthorization(damaged)
        try await store.resetLocalAuthorization(preview, session: active, password: password)
        let emptyRecord = try XCTUnwrap(database.deviceAuthorization())
        await expect(.changed) { try await store.resetLocalAuthorization(preview, session: active, password: password) }
        XCTAssertEqual(try database.deviceAuthorization(), emptyRecord)
        let after = try await store.contents(active).heads
        XCTAssertEqual(after, before)
        let status = try await store.localUnlockStatus(box)
        XCTAssertFalse(status.allowsMacPassword)
        XCTAssertFalse(status.allowsSSHPrivateKeyPassword)
        await expect(.deviceRequired) { _ = try await store.biometricUnlock(box) }
        try await store.configureLocalUnlock(active, password: password, allowMacPassword: true, interval: .twoWeeks)
        _ = try await store.unlockDevice(box, allowMacPassword: true)
    }

    func testDisablingMacUnlockDuringAnOutstandingRequestRevokesThatRequest() async throws {
        let url = directory()
        let settings = try store(at: url)
        let session = try await fixture(settings)
        try await settings.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        let requester = try store(at: url)
        await prompt.next { [password] in
            try await settings.configureLocalUnlock(session, password: password, allowMacPassword: false, interval: .never)
        }
        await expect(.changed) { _ = try await requester.unlockDevice(session.box, allowMacPassword: true) }
        await expect(.deviceRequired) { _ = try await requester.unlockDevice(session.box, allowMacPassword: true) }
    }

    func testPendingEnrollmentPreservesNewerSettingsFromAnotherWindow() async throws {
        let url = directory()
        let settings = try store(at: url)
        let session = try await fixture(settings)
        let other = try store(at: url)
        let otherSession = try await other.unlock(session.box, password: password)
        await prompt.next { [password] in
            try await other.configureLocalUnlock(otherSession, password: password, allowMacPassword: false, interval: .twoWeeks)
        }
        await expect(.changed) {
            try await settings.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        }
        let status = try await settings.localUnlockStatus(session.box)
        XCTAssertFalse(status.allowsMacPassword)
        XCTAssertEqual(status.interval, .twoWeeks)
    }

    func testBiometricEnrollmentRequiresTheMasterPasswordThatIsStillCurrent() async throws {
        let url = directory()
        let other = try store(at: url)
        let session = try await fixture(other)
        let replacement = "A replacement synthetic vault password"
        let settings = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access, beforeWrap: { [password] in
            try await other.changePassword(session, current: password, new: replacement)
        })
        let enrolling = try await settings.unlock(session.box, password: password)
        await expect(.changed) { try await settings.enableBiometrics(enrolling, password: password) }
        let device = try await settings.readDeviceEnvelope(session.box)
        XCTAssertNil(device)
        _ = try await settings.unlock(session.box, password: replacement)
    }

    func testCancellingBiometricSetupLeavesEnrollmentAvailableForRetry() async throws {
        let url = directory()
        let settings = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access, beforeWrap: {
            withUnsafeCurrentTask { $0?.cancel() }
        })
        let session = try await fixture(settings)
        let setup = Task { try await settings.enableBiometrics(session, password: password) }
        do {
            try await setup.value
            XCTFail("Cancelled enrollment must not commit")
        } catch is CancellationError {}
        let previous = try await settings.readDeviceEnvelope(session.box)
        XCTAssertNil(previous)
        let reopened = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let fresh = try await reopened.unlock(session.box, password: password)
        try await reopened.enableBiometrics(fresh, password: password)
        await reopened.lockAll()
        _ = try await reopened.biometricUnlock(session.box)
    }

    func testBiometricBackupChecksForRevocationBeforeReturningArchive() async throws {
        let url = directory()
        let settings = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let session = try await fixture(settings)
        try await settings.enableBiometrics(session, password: password)
        let exporting = try store(at: url, beforeUnwrap: { _ in
            try await settings.disableBiometrics(session)
        })
        let active = try await exporting.unlock(session.box, password: password)
        await expect(.changed) { _ = try await exporting.export(active, password: password, authorization: .biometrics) }
        await expect(.deviceRequired) { _ = try await exporting.export(active, password: password, authorization: .biometrics) }
        let backup = try await exporting.export(active, password: password, authorization: .masterPassword(password))
        XCTAssertFalse(backup.isEmpty)
    }

    func testDuplicateSSHBlobDoesNotChangeOwnerOnLockOrBroadenScope() async throws {
        let vault = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let a = try await fixture(vault, name: "Mock A")
        let b = try await fixture(vault, name: "Mock B")
        let item = UUID()
        let entry = try Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519))
        for session in [a, b] { try await vault.save(entry, item: item, parents: [], session: session) }
        let heads = try await vault.heads(a)
        let revision = try XCTUnwrap(heads.first)
        let packet = try Data([13]) + SSHWire.field(SSHIdentity(entry.secret).publicBlob) + SSHWire.text("mock") + SSHWire.word(0)
        let active = [a.box.id: a, b.box.id: b]
        let both = try await vault.sshDirectory(active, known: [:], disabled: [], selection: nil)
        XCTAssertEqual(both.enumeration(), Data([12, 0, 0, 0, 0]))
        XCTAssertThrowsError(try both.resolve(packet))
        let scope = SSHSelectionReference(id: UUID(), connectionID: nil, bridgePID: nil,
                                          box: a.box.id, item: item, revision: revision.id)
        let limited = try await vault.sshDirectory(active, known: [:], disabled: [a.box.id], selection: scope)
        let (target, identity) = try limited.resolve(packet)
        XCTAssertEqual(target, a.box)
        XCTAssertEqual(identity.title, "deploy")
        XCTAssertEqual(identity.publicOnly.title, "")
        XCTAssertEqual(identity.comment, "")
        XCTAssertNil(limited.enumeration().range(of: Data("deploy".utf8)))
        await vault.lock(b.box)
        let known = both.entries.mapValues { $0.map(\.publicOnly) }
        let locked = try await vault.sshDirectory([a.box.id: a], known: known, disabled: [], selection: nil)
        XCTAssertThrowsError(try locked.resolve(packet))
        let unique = try await vault.sshDirectory([a.box.id: a], known: known, disabled: [b.box.id], selection: nil)
        XCTAssertEqual(try unique.resolve(packet).0, a.box)
        try await vault.save(entry, item: UUID(), parents: [], session: a)
        let repeated = try await vault.sshDirectory([a.box.id: a], known: known, disabled: [], selection: nil)
        XCTAssertThrowsError(try repeated.resolve(packet))
    }

    func testTwoVaultGitLoginAndSigning() async throws {
        guard let bin = ProcessInfo.processInfo.environment["ZV_OPENSSH_DIR"] else {
            throw XCTSkip("Set ZV_OPENSSH_DIR to the OpenSSH 10.6p1 build")
        }
        let vault = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let a = try await fixture(vault, name: "Mock A")
        let b = try await fixture(vault, name: "Mock B")
        let sessions = [a.box.id: a, b.box.id: b]
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: vault, sshReply: { packet, peer in
            let routes = try await vault.sshDirectory(sessions, known: [:], disabled: [], selection: nil)
            if packet == Data([11]) { return routes.enumeration() }
            let (box, key) = try routes.resolve(packet)
            return try await vault.agentReply(packet, box: box, identities: [key], peer: peer.identifier, revealComments: true) {
                try XCTUnwrap(sessions[$0.box.id])
            }
        }, cliSession: { nil })
        defer { sockets.stop() }
        let item = UUID()
        var paths = [UUID: URL]()
        for session in [a, b] {
            try await vault.enableBiometrics(session, password: password)
            let entry = try Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519))
            try await vault.save(entry, item: item, parents: [], session: session)
            let identities = try await VaultStore.sshAgentIdentities(vault.heads(session))
            XCTAssertEqual(identities.first?.comment, "")
            paths[session.box.id] = try XCTUnwrap(sockets.publishSSHIdentityFiles(identities, for: session.box)[item]?.publicKey)
        }
        let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("scripts/test-ssh-git.sh")
        for session in [a, b] {
            let project = root.appendingPathComponent(session.box.id.uuidString)
            try FileManager.default.createDirectory(at: project, withIntermediateDirectories: false)
            try FileManager.default.copyItem(at: XCTUnwrap(paths[session.box.id]), to: project.appendingPathComponent("mock.pub"))
            let run = Process()
            run.executableURL = URL(fileURLWithPath: "/bin/sh")
            run.currentDirectoryURL = project
            run.environment = ["ZV_OPENSSH_DIR": bin, "SSH_AUTH_SOCK": sockets.agentURL.path, "PATH": "/usr/bin:/bin", "HOME": project.path]
            run.arguments = [script.path]
            try run.run()
            run.waitUntilExit()
            XCTAssertEqual(run.terminationStatus, 0)
            let events = try await vault.sshAudit(session)
            XCTAssertEqual(events.map(\.purpose), [.login, .login, .git])
            XCTAssertTrue(events.allSatisfy { $0.item == item && $0.result == .signed })
            try sockets.clearSSHIdentityFiles(for: session.box)
        }
    }

    func testGitAndLoginWithScopedAgent() async throws {
        // Apple's sshd requires a privileged audit session even in stdio mode.
        guard let bin = ProcessInfo.processInfo.environment["ZV_OPENSSH_DIR"] else {
            throw XCTSkip("Set ZV_OPENSSH_DIR to the OpenSSH 10.6p1 build")
        }
        let vault = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let session = try await fixture(vault)
        try await vault.enableBiometrics(session, password: password)
        let item = UUID()
        let entry = try Entry(kind: .ssh, title: "mock", secret: SSHIdentity.generate(.ed25519))
        let identity = try SSHIdentity(entry.secret)
        try await vault.save(entry, item: item, parents: [], session: session)
        let other = try Entry(kind: .ssh, title: "other", secret: SSHIdentity.generate(.ed25519))
        try await vault.save(other, item: UUID(), parents: [], session: session)

        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let sockets = try DeveloperSockets(directory: root.appendingPathComponent("s"), store: vault, session: session)
        defer { sockets.stop() }
        try await sockets.testSignature(publicKey: identity.authorizedKey, userInitiated: true)

        var owner = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &owner) == 0 else { throw VaultError.io }
        defer { owner.forEach { close($0) } }
        let request = RunRequest(vault: session.box.name, op: "ssh", sshKey: entry.title)
        let grant = try await vault.prepareSSHScope(request, host: sockets.cli)
        let (limited, listener) = try sockets.scopedSocket(grant: grant, owner: owner[0])
        defer { sockets.removeScopedSocket(limited, listener) }

        try Data((identity.authorizedKey + "\n").utf8).write(to: root.appendingPathComponent("mock.pub"))
        let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("scripts/test-ssh-git.sh")
        let run = Process()
        run.executableURL = URL(fileURLWithPath: "/bin/sh")
        run.currentDirectoryURL = root
        run.environment = ["ZV_OPENSSH_DIR": bin, "SSH_AUTH_SOCK": limited.path, "PATH": "/usr/bin:/bin", "HOME": root.path]
        run.arguments = [script.path]
        try run.run()
        run.waitUntilExit()
        XCTAssertEqual(run.terminationStatus, 0)
        let events = try await vault.sshAudit(session)
        XCTAssertEqual(events.map(\.process), ["com.apple.ssh", "com.apple.ssh", "com.apple.ssh-keygen", "com.apple.ssh-add"])
        XCTAssertEqual(events.prefix(3).map(\.purpose), [.login, .login, .git])
        XCTAssertEqual(events.compactMap(\.trace?.sshSelectionID), Array(repeating: grant.selectionID, count: 3))
        XCTAssertTrue(events.allSatisfy { $0.item == item && $0.fingerprint == identity.fingerprint && $0.result == .signed })
    }

    func testCompositeAgentRefusesCancelledChangedAndLockedRequests() async throws {
        let vault = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let session = try await fixture(vault)
        let item = UUID()
        let entry = try Entry(kind: .ssh, title: "Composite fixture", secret: SSHIdentity.generate(.mldsa44Ed25519))
        try await vault.save(entry, item: item, parents: [], session: session)
        let second = try Entry(kind: .ssh, title: "Independent fixture", secret: SSHIdentity.generate(.ed25519))
        try await vault.save(second, item: UUID(), parents: [], session: session)
        try await vault.enableBiometrics(session, password: password)
        let packet = try Data([13]) + SSHWire.field(SSHIdentity(entry.secret).publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        let heads = try await vault.heads(session)
        let rev = try XCTUnwrap(heads.first { $0.item == item })
        await prompt.next { throw LAError(.userCancel) }
        do {
            _ = try await vault.agentReply(packet, session: session, peer: "synthetic.ssh")
            XCTFail("Cancelled consent returned a signature")
        } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
        await prompt.next {
            var renamed = entry
            renamed.title = "Renamed during consent"
            try await vault.save(renamed, item: item, parents: [rev.id], session: session)
        }
        await expect(.changed) { _ = try await vault.agentReply(packet, session: session, peer: "synthetic.ssh") }
        let events = try await vault.sshAudit(session, item: item)
        XCTAssertEqual(events.map(\.result), [.changed, .cancelled])
        var listed = try await SSHReader(data: vault.agentReply(Data([11]), session: session, peer: "synthetic.ssh"))
        XCTAssertEqual(try listed.take(1), Data([12]))
        XCTAssertEqual(try listed.word(), 2)
        await prompt.next { await vault.lock(session.box) }
        await expect(.locked) { _ = try await vault.agentReply(packet, session: session, peer: "synthetic.ssh") }
        await expect(.locked) { _ = try await vault.sshAudit(session, item: item) }
        let reopened = try await vault.unlock(session.box, password: password)
        let retained = try await vault.sshAudit(reopened, item: item)
        XCTAssertEqual(retained.map(\.result), [.cancelled, .changed, .cancelled])
    }

    func testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes() async throws {
        let root = directory()
        let vault = try store(at: root, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let initial = try await fixture(vault)
        let item = UUID()
        let peer = "synthetic.ssh.approval"
        let secret = try SSHIdentity.generate(.ed25519)
        let identity = try SSHIdentity(secret)
        try await vault.save(Entry(kind: .ssh, title: "SSH fixture", secret: secret), item: item, parents: [], session: initial)
        try await vault.enableBiometrics(initial, password: password)
        let identities = try await VaultStore.sshAgentIdentities(vault.heads(initial), includeComments: false)
        func packet(_ message: Data) -> Data {
            Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(message) + SSHWire.word(0)
        }
        func signatureRequest(_ namespace: String) -> Data {
            let header = Data("SSHSIG".utf8) + SSHWire.text(namespace) + SSHWire.field(Data())
            return packet(header + SSHWire.text("sha256") + SSHWire.field(Data(repeating: 1, count: 32)))
        }
        let hostKey = try SSHIdentity(SSHIdentity.generate(.ed25519)).publicBlob
        let hosts = "mock-host.example ssh-ed25519 " + hostKey.base64EncodedString()
        let login = SSHWire.field(Data([1])) + Data([50]) + SSHWire.text("mock-user") + SSHWire.text("ssh-connection")
        let fields = SSHWire.text("publickey-hostbound-v00@openssh.com") + Data([1]) + SSHWire.text("ssh-ed25519")
        let loginRequest = packet(login + fields + SSHWire.field(identity.publicBlob) + SSHWire.field(hostKey))
        await vault.lock(initial.box)

        let list = try await vault.agentReply(Data([11]), box: initial.box, identities: identities, peer: peer,
                                              revealComments: false) { _ in
            XCTFail("Enumerating public keys must not ask for approval")
            throw SSHAgentRequest.End.refused
        }
        var keys = SSHReader(data: list)
        XCTAssertEqual(try keys.take(1), Data([12]))
        XCTAssertEqual(try keys.word(), 1)
        XCTAssertEqual(try keys.field(), identity.publicBlob)
        XCTAssertEqual(try keys.string(), "")

        for result in [SSHAgentRequest.End.refused, .timedOut] {
            let request = result == .refused ? loginRequest : signatureRequest("mock-namespace")
            do {
                _ = try await vault.agentReply(request, box: initial.box, identities: identities, peer: peer,
                                               revealComments: false, knownHosts: hosts) { prompt in
                    if result == .refused {
                        XCTAssertEqual(prompt.purpose, .login(user: "mock-user", knownHost: "mock-host.example"))
                    }
                    throw result
                }
                XCTFail("An unapproved request must not sign")
            } catch let error as SSHAgentRequest.End { XCTAssertEqual(error, result) }
        }
        await expect(.locked) { _ = try await vault.sshAudit(initial, item: item) }

        let signature = try await vault.agentReply(signatureRequest("git"), box: initial.box, identities: identities, peer: peer,
                                                   revealComments: false) { [password] request in
            XCTAssertEqual(request.box, initial.box)
            XCTAssertEqual(request.process, peer)
            XCTAssertEqual(request.fingerprint, identity.fingerprint)
            return try await vault.unlock(request.box, password: password)
        }
        var reply = SSHReader(data: signature)
        XCTAssertEqual(try reply.take(1), Data([14]))
        XCTAssertFalse(try reply.field().isEmpty)

        await vault.lockAll()
        let reopened = try store(at: root)
        let active = try await reopened.unlock(initial.box, password: password)
        let events = try await reopened.sshAudit(active, item: item)
        XCTAssertEqual(events.map(\.result), [.signed, .timedOut, .refused])
        XCTAssertEqual(events.map { $0.trace?.decision }, [.approved, nil, .denied])
        XCTAssertEqual(events.map(\.purpose), [.git, .sshsig, .login])
        let decodedHistory = try JSONEncoder().encode(events)
        for value in ["mock-user", "mock-host.example", "mock-namespace"] {
            XCTAssertNil(decodedHistory.range(of: Data(value.utf8)))
        }
        let boxHistory = try await reopened.sshAudit(active)
        XCTAssertEqual(boxHistory, events)
        XCTAssertTrue(events.allSatisfy { $0.process == peer && $0.fingerprint == identity.fingerprint })
        let db = try Database(await reopened.url(initial.box.name))
        var sealed = try XCTUnwrap(db.auditData(.ssh))
        XCTAssertNil(sealed.range(of: Data(peer.utf8)))
        XCTAssertNil(sealed.range(of: Data(identity.fingerprint.utf8)))
        sealed[sealed.startIndex] ^= 1
        try db.setLocalBlob("ssh_audit", sealed)
        await expect(.authentication) { _ = try await reopened.sshAudit(active, item: item) }
        XCTAssertEqual(try db.auditData(.ssh), sealed)
        let revisions = try await reopened.heads(active)
        XCTAssertEqual(revisions.map(\.item), [item])
    }

    func testSSHHistoryRetainsLatestCompletedRequestsOnceEach() async throws {
        let vault = try store(at: directory())
        let session = try await fixture(vault)
        let secret = try SSHIdentity.generate(.ed25519)
        let key = try SSHIdentity(secret)
        try await vault.save(Entry(kind: .ssh, title: "Mock SSH", secret: secret), item: UUID(), parents: [], session: session)
        let identities = try await VaultStore.sshAgentIdentities(vault.heads(session))
        let packet = Data([13]) + SSHWire.field(key.publicBlob) + SSHWire.text("mock") + SSHWire.word(0)
        for index in 0...VaultStore.sshAuditLimit {
            do {
                _ = try await vault.agentReply(packet, box: session.box, identities: identities,
                    peer: "mock-\(index)", revealComments: false) { _ in throw SSHAgentRequest.End.refused }
                XCTFail("Rejected request signed")
            } catch SSHAgentRequest.End.refused {}
        }
        let retained = try await vault.sshAudit(session)
        XCTAssertEqual(retained.map(\.process), (1...VaultStore.sshAuditLimit).reversed().map { "mock-\($0)" })
        XCTAssertTrue(retained.allSatisfy { $0.result == .refused })
    }

    func testEmptySSHAuditBlobIsRejectedAndPreserved() async throws {
        let vault = try store(at: directory())
        let session = try await fixture(vault)
        let secret = try SSHIdentity.generate(.ed25519)
        let entry = Entry(kind: .ssh, title: "SSH fixture", secret: secret)
        let item = UUID()
        try await vault.save(entry, item: item, parents: [], session: session)
        let path = await vault.url(session.box.name)
        let db = try Database(path)
        try db.setLocalBlob("ssh_audit", Data())
        let original = try Data(contentsOf: path)

        await expect(.authentication) { _ = try await vault.sshAudit(session) }
        let identity = try SSHIdentity(secret)
        let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        await expect(.authentication) {
            _ = try await vault.agentReply(packet, session: session, peer: "synthetic.ssh")
        }
        XCTAssertEqual(try Data(contentsOf: path), original)
        guard case .damaged = try await vault.sshSigningHistory(session) else {
            return XCTFail("An empty existing row must be repairable")
        }
    }

    func testDamagedSSHAuditIsArchivedAtomicallyAndSigningResumesWithFreshHistory() async throws {
        let url = directory()
        let vault = try store(at: url, access: DeviceEnvelopePurpose.biometricUnlock.access)
        let first = try await fixture(vault)
        let box = first.box
        let secret = try SSHIdentity.generate(.ed25519)
        let item = UUID()
        try await vault.save(Entry(kind: .ssh, title: "Audit fixture", secret: secret), item: item, parents: [], session: first)
        try await vault.enableBiometrics(first, password: password)
        let identity = try SSHIdentity(secret)
        let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        let path = await vault.url(box.name)
        let db = try Database(path)
        let damaged = Data([0xAB, 0xCD])
        try db.setLocalBlob("ssh_audit", damaged)
        guard case let .damaged(preview) = try await vault.sshSigningHistory(first) else { return XCTFail("Expected damage") }
        await vault.lock(box)
        await expect(.locked) { try await vault.recoverAuditHistory(preview, session: first, password: password) }
        let active = try await vault.unlock(box, password: password)
        await expect(.authentication) { try await vault.recoverAuditHistory(preview, session: active, password: "wrong") }
        XCTAssertEqual(try db.auditData(.ssh), damaged)
        try db.setLocalBlob("ssh_audit", Data([1]))
        await expect(.changed) { try await vault.recoverAuditHistory(preview, session: active, password: password) }
        XCTAssertFalse(try db.hasArchivedAudit(.ssh))

        let domain = "ssh-audit/1/" + box.id.uuidString
        let logKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: directoryKey, info: Data(domain.utf8), outputByteCount: 32)
        let newer = try Cipher.seal(Data(#"{"version":2,"events":[]}"#.utf8), key: logKey, domain: domain)
        try db.setLocalBlob("ssh_audit", newer)
        await expect(.version) { _ = try await vault.sshSigningHistory(active) }
        await expect(.changed) { try await vault.recoverAuditHistory(preview, session: active, password: password) }
        XCTAssertEqual(try db.auditData(.ssh), newer)

        try db.setLocalBlob("ssh_audit", damaged)
        func sql(_ statement: String) throws -> String {
            let process = Process(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/sqlite3")
            process.arguments = [path.path, statement]
            process.standardOutput = output
            try process.run()
            let bytes = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
            return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        _ = try sql("CREATE TRIGGER fail_audit BEFORE INSERT ON ssh_audit BEGIN SELECT RAISE(ABORT,'fixture'); END;")
        await expect(.io) { try await vault.recoverAuditHistory(preview, session: active, password: password) }
        XCTAssertEqual(try db.auditData(.ssh), damaged)
        XCTAssertFalse(try db.hasArchivedAudit(.ssh))
        _ = try sql("DROP TRIGGER fail_audit")
        try await vault.recoverAuditHistory(preview, session: active, password: password)
        await expect(.changed) { try await vault.recoverAuditHistory(preview, session: active, password: password) }
        XCTAssertEqual(try sql("SELECT hex(data) FROM ssh_audit_archive"), "ABCD")
        _ = try await vault.agentReply(packet, session: active, peer: "synthetic.ssh")
        let reopened = try store(at: url)
        let session = try await reopened.unlock(box, password: password)
        let history = try await reopened.sshSigningHistory(session, item: item)
        guard case let .available(events, archived) = history else { return XCTFail("Expected readable history") }
        XCTAssertTrue(archived)
        XCTAssertEqual(events.map(\.result), [.signed])
    }

    func testRevokingSSHViewPreservesUnavailableMacLoginEnvelope() async throws {
        let url = directory()
        let source = try store(at: url, supportedAlgorithms: [.p256, .mlkem768])
        let session = try await fixture(source)
        let box = session.box
        try await source.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never,
                                              allowSSHPrivateKeyPassword: true, loginAlgorithm: .mlkem768, sshAlgorithm: .p256)
        let original = try await source.currentUnlockEnvelope(box, allowMacPassword: true)
        XCTAssertEqual(original?.algorithm, .mlkem768)
        await source.lock(box)
        let limited = try store(at: url, supportedAlgorithms: [.p256])
        let active = try await limited.unlock(box, password: password)
        try await limited.configureLocalUnlock(active, password: password, allowMacPassword: true, interval: .twoWeeks,
                                               allowSSHPrivateKeyPassword: false, loginAlgorithm: .mlkem768)
        let preserved = try await limited.currentUnlockEnvelope(box, allowMacPassword: true)
        let revoked = try await limited.sshPrivateKeyEnvelope(box)
        XCTAssertEqual(preserved, original)
        XCTAssertNil(revoked)
    }

    func testMacLoginAlgorithmSurvivesReopenAndRequiresFreshMasterConfirmation() async throws {
        let url = directory()
        let settings = try store(at: url, supportedAlgorithms: [.p256, .mlkem768])
        let session = try await fixture(settings)
        try await settings.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never,
                                               allowSSHPrivateKeyPassword: true, loginAlgorithm: .mlkem768, sshAlgorithm: .p256)
        await settings.lock(session.box)
        let reopened = try store(at: url, supportedAlgorithms: [.p256, .mlkem768])
        let status = try await reopened.localUnlockStatus(session.box)
        XCTAssertEqual(status.loginAlgorithm, .mlkem768)
        XCTAssertEqual(status.sshAlgorithm, .p256)
        let active = try await reopened.unlockDevice(session.box, allowMacPassword: true)
        try await reopened.configureLocalUnlock(active, password: password, allowMacPassword: true, interval: .twoWeeks,
                                               loginAlgorithm: .mlkem768)
        await reopened.lock(active.box)
        clock.withLock { $0 = $0.addingTimeInterval(14 * 86_400) }
        await expect(.masterConfirmationRequired) { _ = try await reopened.unlockDevice(active.box, allowMacPassword: true) }
    }

    func testPrivateKeyAccessWithoutTouchIDRequiresFreshConsentAndLeavesAgentUnchanged() async throws {
        let url = directory()
        let store = try store(at: url, supportedAlgorithms: [.mlkem768])
        let session = try await fixture(store)
        let source = try SSHIdentity.generate(.ed25519)
        let identity = try SSHIdentity(source)
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Test software key", secret: source),
                             item: item, parents: [], session: session)
        let rows = try await store.heads(session)
        let revision = try XCTUnwrap(rows.first)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: false,
                                             interval: .never, allowSSHPrivateKeyPassword: true, sshAlgorithm: .mlkem768)
        let proof = try await store.sshPrivateKeyEnvelope(session.box)
        let wrapped = try XCTUnwrap(proof).wrapped
        let material = try Cipher.open(wrapped, key: wrappingKey, domain: session.box.id.uuidString)
        let root = try await store.key(session)
        XCTAssertFalse(SymmetricKey(data: material) == root, "SSH-only authorization must never wrap the vault key")
        let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        await expect(.deviceRequired) { _ = try await store.agentReply(packet, session: session, peer: "com.apple.ssh-add") }
        await prompt.next { throw LAError(.userCancel) }
        do {
            _ = try await store.revealSSHPrivateKey(revision, session: session)
            XCTFail("Cancelled consent must not reveal a software key")
        } catch let error as LAError { XCTAssertEqual(error.code, .userCancel) }
        let exported = try await store.revealSSHPrivateKey(revision, session: session)
        XCTAssertEqual(try SSHIdentity(exported).publicBlob, identity.publicBlob)
        let policies = await prompt.policies
        XCTAssertEqual(policies, Array(repeating: .deviceOwnerAuthentication, count: 3))
        await expect(.deviceRequired) { _ = try await store.export(session, password: password, authorization: .biometrics) }
        await expect(.deviceRequired) { _ = try await store.unlockDevice(session.box, allowMacPassword: true) }
    }

    func testRevokingPrivateKeyPermissionDuringConsentKeepsLoginOnly() async throws {
        let url = directory()
        let settings = try store(at: url)
        let session = try await fixture(settings)
        let requester = try store(at: url)
        let active = try await requester.unlock(session.box, password: password)
        let entry = try Entry(kind: .ssh, title: "Fixture", secret: SSHIdentity.generate(.ed25519))
        try await settings.save(entry, item: UUID(), parents: [], session: session)
        let rows = try await requester.heads(active)
        let revision = try XCTUnwrap(rows.first)
        try await settings.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never,
                                                allowSSHPrivateKeyPassword: true)
        await prompt.next { [password] in
            try await settings.configureLocalUnlock(session, password: password, allowMacPassword: true,
                                                    interval: .never, allowSSHPrivateKeyPassword: false)
        }
        await expect(.changed) { _ = try await requester.revealSSHPrivateKey(revision, session: active) }
        await expect(.deviceRequired) { _ = try await requester.revealSSHPrivateKey(revision, session: active) }
        let status = try await settings.localUnlockStatus(session.box)
        XCTAssertTrue(status.allowsMacPassword)
        XCTAssertFalse(status.allowsSSHPrivateKeyPassword)
    }

    func testLegacySSHEnvelopeIsRetiredWithoutChangingLoginOrVaultContents() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        let box = session.box
        let entry = Entry(kind: .secret, title: "Migration fixture", secret: "Synthetic note")
        try await store.save(entry, item: UUID(), parents: [], session: session)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .twoWeeks)

        let db = try Database(await store.url(box.name))
        let domain = "local-device-envelope/1/" + box.id.uuidString
        func readRecord() throws -> [String: Any] {
            let clear = try Cipher.open(XCTUnwrap(db.deviceAuthorization()), key: directoryKey, domain: domain)
            return try XCTUnwrap(JSONSerialization.jsonObject(with: clear) as? [String: Any])
        }
        var record = try readRecord()
        var policy = try XCTUnwrap(record["macUnlock"] as? [String: Any])
        // Even a valid login envelope cannot serve as the proof expected for SSH access.
        policy["sshProofEnvelope"] = try XCTUnwrap(policy["loginEnvelope"])
        record["macUnlock"] = policy
        try db.setDeviceAuthorization(Cipher.seal(JSONSerialization.data(withJSONObject: record), key: directoryKey, domain: domain))
        await expect(.authentication) { try await store.approveSSHPrivateKeyAccess(session, reason: "Synthetic access") }
        policy["sshProofEnvelope"] = nil
        policy["sshPrivateKeyEnvelope"] = try XCTUnwrap(policy["loginEnvelope"])
        record["macUnlock"] = policy
        try db.setDeviceAuthorization(Cipher.seal(JSONSerialization.data(withJSONObject: record), key: directoryKey, domain: domain))

        await store.lockAll()
        let status = try await store.localUnlockStatus(box)
        XCTAssertFalse(status.allowsSSHPrivateKeyPassword)
        XCTAssertTrue(status.allowsMacPassword)
        XCTAssertEqual(status.interval, .twoWeeks)
        let login = try await store.unlockDevice(box, allowMacPassword: true)
        let heads = try await store.heads(login)
        XCTAssertEqual(heads.compactMap(\.value), [entry])
        await expect(.deviceRequired) { try await store.approveSSHPrivateKeyAccess(login, reason: "Synthetic access") }
        let fresh = try await store.unlock(box, password: password)
        let rewritten = try XCTUnwrap(readRecord()["macUnlock"] as? [String: Any])
        XCTAssertNil(rewritten["sshPrivateKeyEnvelope"])
        try await store.configureLocalUnlock(fresh, password: password, allowMacPassword: true, interval: .twoWeeks,
                                             allowSSHPrivateKeyPassword: true)
        try await store.approveSSHPrivateKeyAccess(fresh, reason: "Synthetic access")
    }

    func testPasswordUnlockSupersedesPendingDeviceUnlock() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        await store.lockAll()
        let passwordSession = OSAllocatedUnfairLock<Session?>(initialState: nil)
        await prompt.next { [password] in
            let fresh = try await store.unlock(session.box, password: password)
            passwordSession.withLock { $0 = fresh }
        }
        await expect(.locked) { _ = try await store.unlockDevice(session.box, allowMacPassword: true) }
        let current = try XCTUnwrap(passwordSession.withLock { $0 })
        _ = try await store.contents(current)
    }

    func testPolicyIsPerVaultAndChangingMasterPasswordRequiresNewConfirmation() async throws {
        let store = try store(at: directory())
        let session = try await fixture(store)
        try await store.configureLocalUnlock(session, password: password, allowMacPassword: true, interval: .never)
        let changed = "Synthetic replacement unlock fixture passphrase"
        try await store.changePassword(session, current: password, new: changed)
        let other = try await fixture(store, name: "Second")
        let unrelated = try await store.localUnlockStatus(other.box)
        XCTAssertFalse(unrelated.allowsMacPassword)
        await expect(.masterConfirmationRequired) { _ = try await store.unlockDevice(session.box, allowMacPassword: true) }
        await expect(.authentication) { _ = try await store.unlock(session.box, password: password) }
        _ = try await store.unlock(session.box, password: changed)
        await store.lockAll()
        _ = try await store.unlockDevice(session.box, allowMacPassword: true)
    }
}

extension LocalUnlockIntegrationTests {
    func testAgentIsolatesInvalidKeysAndRefusesDuplicateDuringAuthentication() async throws {
        let vault = try store(at: directory(), access: DeviceEnvelopePurpose.biometricUnlock.access)
        let session = try await fixture(vault)
        let item = UUID()
        let entry = Entry(kind: .ssh, title: "mock", secret: try SSHIdentity.generate(.ed25519))
        try await vault.save(entry, item: item, parents: [], session: session)
        var invalidCertificate = Entry(kind: .ssh, title: "mock-cert", secret: try SSHIdentity.generate(.ed25519))
        invalidCertificate.sshCertificate = "mock-invalid"
        for invalid in [invalidCertificate, Entry(kind: .ssh, title: "mock-broken", secret: "mock-invalid")] {
            try await vault.save(invalid, item: UUID(), parents: [], session: session)
        }
        try await vault.enableBiometrics(session, password: password)
        let blob = try SSHIdentity(entry.secret).publicBlob
        let packet = Data([13]) + SSHWire.field(blob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        var listed = try await SSHReader(data: vault.agentReply(Data([11]), session: session, peer: "mock.ssh"))
        XCTAssertEqual(try listed.take(1), Data([12]))
        XCTAssertEqual(try listed.word(), 1)
        XCTAssertEqual(try listed.field(), blob)
        let reply = try await vault.agentReply(packet, session: session, peer: "mock.ssh")
        XCTAssertEqual(reply.first, 14)
        let duplicate = UUID()
        await prompt.next {
            try await vault.save(entry, item: duplicate, parents: [], session: session)
        }
        await expect(.changed) { _ = try await vault.agentReply(packet, session: session, peer: "mock.ssh") }
        let hidden = try await vault.agentReply(Data([11]), session: session, peer: "mock.ssh")
        XCTAssertEqual(hidden, Data([12]) + SSHWire.word(0))
        let audit = try await vault.sshAudit(session, item: item)
        XCTAssertEqual(audit.map(\.result), [.changed, .signed])
        let head = try await vault.heads(session).first { $0.item == duplicate }
        try await vault.save(nil, item: duplicate, parents: [XCTUnwrap(head).id], session: session)
        let retry = try await vault.agentReply(packet, session: session, peer: "mock.ssh")
        XCTAssertEqual(retry.first, 14)
    }
}
extension LocalUnlockIntegrationTests {
    func testParallelBoxesLateDeviceUnlockCannotReplaceNewSession() async throws {
        let vault = try store(at: directory())
        let a = try await fixture(vault, name: "Mock A")
        try await vault.configureLocalUnlock(a, password: password, allowMacPassword: true, interval: .never)
        let box = try await vault.create(name: "Mock B", password: password)
        let b = try await vault.unlock(box, password: password)
        let replacement = OSAllocatedUnfairLock<Session?>(initialState: nil)
        await prompt.next { [password] in
            let fresh = try await vault.unlock(a.box, password: password)
            replacement.withLock { $0 = fresh }
        }
        await expect(.locked) { _ = try await vault.unlockDevice(a.box, allowMacPassword: true) }
        await vault.endSession(a)
        let fresh = try XCTUnwrap(replacement.withLock { $0 })
        _ = try await vault.heads(fresh)
        _ = try await vault.heads(b)
    }
}
extension LocalUnlockIntegrationTests {
    func testSessionTimeoutPerBoxDoesNotRenewOnBackgroundAccess() async throws {
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let vault = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256),
                                   sessionClock: { clock.withLock { $0 } })
        let boxA = try await vault.create(name: "Mock A", password: password)
        let boxB = try await vault.create(name: "Mock B", password: password)
        let preference = "LockMinutes." + boxB.id.uuidString
        defer { UserDefaults.standard.removeObject(forKey: preference) }
        for (setting, minutes) in [(nil, 5), (1, 1), (5, 5), (15, 15), (30, 30), (2, 5)] as [(Int?, Int)] {
            UserDefaults.standard.set(setting, forKey: preference)
            let a = try await vault.unlock(boxA, password: password)
            let b = try await vault.unlock(boxB, password: password)
            for _ in 0..<minutes {
                clock.withLock { $0 += .seconds(59) }
                XCTAssertTrue(a.recordUserActivity())
                _ = try await vault.heads(b)
                _ = try await vault.mcpStatus(b)
                let active = await vault.isCurrentSession(b)
                XCTAssertTrue(active)
                clock.withLock { $0 += .seconds(1) }
            }
            XCTAssertFalse(b.recordUserActivity())
            await expect(.locked) { _ = try await vault.mcpStatus(b) }
            _ = try await vault.heads(a)
            clock.withLock { $0 += .seconds(299) }
            await vault.expireIdleSessions()
            await expect(.locked) { _ = try await vault.heads(a) }
        }
    }

    func testSessionTimeoutRejectsSensitiveResultBeforeTimerFires() async throws {
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let vault = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256),
                                   sessionClock: { clock.withLock { $0 } })
        let a = try await fixture(vault, name: "Mock A")
        await expect(.locked) {
            _ = try await vault.withSensitiveContext(a, reason: "mock") { _ in
                clock.withLock { $0 += .seconds(300) }
                return "mock"
            }
        }
        XCTAssertTrue(a.isExpired)
    }

    func testFullLockCancelsAuthenticationBeforeSessionExists() async throws {
        let vault = try store(at: directory())
        let a = try await fixture(vault, name: "Mock A")
        try await vault.configureLocalUnlock(a, password: password, allowMacPassword: true, interval: .never)
        await vault.lockAll()
        await prompt.next { await vault.lockAll() }
        await expect(.locked) { _ = try await vault.unlockDevice(a.box, allowMacPassword: true) }
        let fresh = try await vault.unlockDevice(a.box, allowMacPassword: true)
        _ = try await vault.heads(fresh)
    }
}
#endif
