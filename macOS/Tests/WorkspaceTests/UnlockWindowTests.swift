import CryptoKit
import LocalAuthentication
import SwiftUI
import XCTest
import os
@testable import VaultCore
@testable import ZeroVaultWorkspace

final class GoogleDriveBuildConfigurationTests: XCTestCase {
    func testRequiresMatchingClientIDAndRegisteredCallback() throws {
        let clientID = "1234-synthetic.apps.googleusercontent.com"
        let scheme = "com.googleusercontent.apps.1234-synthetic"
        let info: [String: Any] = ["ZeroVaultGoogleDriveClientID": clientID,
                                   "CFBundleURLTypes": [["CFBundleURLSchemes": [scheme]]]]

        let configuration = try XCTUnwrap(GoogleDriveBuildConfiguration(info: info))
        XCTAssertEqual(configuration.clientID, clientID)
        XCTAssertEqual(configuration.redirectURI, "com.googleusercontent.apps.1234-synthetic:/oauth2redirect")
        XCTAssertNil(GoogleDriveBuildConfiguration(info: [:]))
        XCTAssertNil(GoogleDriveBuildConfiguration(info: ["ZeroVaultGoogleDriveClientID": clientID]))
        XCTAssertNil(GoogleDriveBuildConfiguration(info: ["ZeroVaultGoogleDriveClientID": clientID,
                                                            "CFBundleURLTypes": [["CFBundleURLSchemes": ["com.example.other"]]]]))
    }
}

final class UnlockPageTests: XCTestCase {
    let box = UUID()
    let biometric = (title: "Touch ID", symbol: "touchid")

    func testWaitsForSettingsForSelectedBoxAndSwitchesToPassword() {
        var gate = UnlockGate()
        XCTAssertEqual(gate.page(for: box, deviceEnabled: false), .loading)
        gate.checkedBoxID = box
        XCTAssertEqual(gate.page(for: box, deviceEnabled: false), .password)
        gate.activate(hasTypedPassword: false, biometricsAvailable: true)
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .shortcut)
        XCTAssertEqual(gate.shortcut(deviceEnabled: true, biometric: biometric)?.title, "Touch ID")
        XCTAssertEqual(gate.page(for: UUID(), deviceEnabled: true), .loading)
        gate.usingPassword = true
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        gate.usingPassword = false
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .shortcut)
    }

    func testClosedLidWithAndWithoutMacPasswordAndTypedInputOnActivation() throws {
        var gate = UnlockGate(checkedBoxID: box, biometricsAvailable: true)
        XCTAssertNil(gate.handle(LAError(.systemCancel), biometricsAvailable: false))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        XCTAssertNil(gate.shortcut(deviceEnabled: true, biometric: biometric))
        gate.allowsMacPassword = true
        gate.usingPassword = false
        XCTAssertEqual(gate.page(for: box, deviceEnabled: false), .shortcut)
        XCTAssertEqual(gate.shortcut(deviceEnabled: false, biometric: biometric)?.title, "Mac 登录密码")
        gate.activate(hasTypedPassword: true, biometricsAvailable: true)
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        XCTAssertEqual(gate.shortcut(deviceEnabled: true, biometric: biometric)?.title, "Touch ID 或 Mac 登录密码")
    }

    func testCancelKeepsRetryOtherErrorsShowReasonAndExpiryRequiresPassword() throws {
        var gate = UnlockGate(checkedBoxID: box, biometricsAvailable: true, allowsMacPassword: true)
        XCTAssertNil(gate.handle(LAError(.userCancel), biometricsAvailable: false))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .shortcut)
        XCTAssertEqual(gate.handle(VaultError.changed, biometricsAvailable: true), VaultError.changed.localizedDescription)
        XCTAssertEqual(gate.handle(VaultError.unsupportedAlgorithm, biometricsAvailable: true), VaultError.unsupportedAlgorithm.localizedDescription)
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        gate.usingPassword = false
        XCTAssertNil(gate.handle(VaultError.masterConfirmationRequired, biometricsAvailable: true))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
    }
}

@MainActor
final class WorkspaceIntegrationTests: XCTestCase {
    func testStaleToastTimerDoesNotClearNewerToast() async throws {
        let model = VaultWorkspace()
        model.notify("old", severity: .success, autoDismissAfter: .milliseconds(50))
        model.notify("new", severity: .warning)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(model.toast?.text, "new")
        model.syncState = .error(message: "sync failed")
        model.dismissToast()
        XCTAssertNil(model.toast)
        XCTAssertEqual(model.syncState, .error(message: "sync failed"))
    }

    private let password = "Synthetic workspace regression phrase"

    private func fixture(deviceUnlock: DeviceUnlockOperations = .init()) async throws -> (VaultWorkspace, VaultStore, Session) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        let store = try VaultStore(directory: url, directoryKey: .init(size: .bits256), deviceUnlock: deviceUnlock)
        let session = try await store.createAndUnlock(name: "Workspace fixture", password: password)
        try await store.saveDeviceEnvelope(nil, for: session.box)
        let model = VaultWorkspace()
        model.store = store
        model.ready = true
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        return (model, store, session)
    }

    func testDamagedCatalogFileDoesNotPreventOpeningAnotherVault() async throws {
        let (model, store, session) = try await fixture()
        let damaged = try await store.create(name: "Damaged fixture", password: password)
        let file = await store.url(damaged.name)
        let invalid = Data([0xff])
        try Database(file).put("name", invalid)
        await store.lockAll()
        try await model.loadDirectory(store, cloudContainerID: nil)
        XCTAssertTrue(model.ready)
        XCTAssertEqual(model.boxes, [session.box])
        XCTAssertEqual(model.selected, session.box)
        XCTAssertTrue(model.error?.contains(file.lastPathComponent) == true)
        let opened = try await store.unlock(session.box, password: password)
        XCTAssertEqual(opened.box, session.box)
        XCTAssertEqual(try Database(file).read("name"), invalid)
        do {
            _ = try await store.list()
            XCTFail("A complete inventory is required for identity collision checks")
        } catch VaultError.authentication {}
    }

    func testFinishingCloudImportAddsVaultWithoutChangingTheUnlockedSession() async throws {
        let (model, store, session) = try await fixture()
        let originalEpoch = model.epoch
        let downloaded = try await store.create(name: "Imported cloud fixture", password: password)

        _ = try await model.finishCloudImport(downloaded, from: store)

        XCTAssertTrue(model.boxes.contains(downloaded))
        XCTAssertEqual(model.selected, session.box)
        XCTAssertEqual(model.session, session)
        XCTAssertEqual(model.epoch, originalEpoch)
    }

    #if DEBUG
    func testGeneratingDebugSamplesPublishesDefaultVaultWithoutSwitchingVaults() async throws {
        let (model, _, personal) = try await fixture()
        model.generateDebugSamples()
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.selected, personal.box)
        XCTAssertEqual(model.session, personal)
        XCTAssertTrue(model.heads.isEmpty)
        let sample = try XCTUnwrap(model.boxes.first { $0.name == "DefaultVault" })
        model.select(sample)
        model.unlock(password: VaultStore.debugSamplePassword)
        try await waitForOperation(model)
        let firstCount = model.heads.count
        XCTAssertGreaterThan(firstCount, 0)
        model.generateDebugSamples()
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.heads.count, 2 * firstCount)
    }
    #endif

    private func waitForOperation(_ model: VaultWorkspace) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while model.busy && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertFalse(model.busy, "The workspace must release its busy state so the user can retry")
    }

    func testInvalidCloudContainerLeavesLocalVaultAvailable() async throws {
        let (_, store, session) = try await fixture()
        let model = VaultWorkspace()

        try await model.loadDirectory(store, cloudContainerID: "iCloud.$(UNRESOLVED_CONTAINER)")

        XCTAssertTrue(model.ready)
        XCTAssertEqual(model.boxes, [session.box])
        XCTAssertEqual(model.selected, session.box)
        XCTAssertNil(model.cloud)
        XCTAssertTrue(model.cloudConfigurationInvalid)
        model.unlock(password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        XCTAssertNil(model.error)
    }

    func testPasswordFieldMountsAfterLockedVaultSettingsLoad() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        model.lock()
        let root = NSHostingController(rootView: VaultWindow(model: model).environment(\.scenePhase, .active))
        let window = NSWindow(contentViewController: root)
        window.setContentSize(NSSize(width: 1050, height: 640))
        defer { window.contentViewController = nil }
        func firstSecureField(_ view: NSView) -> NSSecureTextField? {
            if let field = view as? NSSecureTextField { return field }
            for subview in view.subviews {
                if let match = firstSecureField(subview) { return match }
            }
            return nil
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while firstSecureField(root.view) == nil, ContinuousClock.now < deadline {
            root.view.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(model.selected, session.box)
        XCTAssertNil(model.session)
        let passwordField = try XCTUnwrap(firstSecureField(root.view), "A locked vault without a shortcut must mount its password field")
        XCTAssertEqual(
            passwordField.contentType,
            VaultTextContentType.plainText,
            "Locked vault master password field must opt out of macOS system Password AutoFill"
        )
        let toolbar = try XCTUnwrap(window.toolbar)
        XCTAssertEqual(toolbar.items.filter { $0.label == "保险箱操作" }.count, 1)
        let appearance = try XCTUnwrap(toolbar.items.first { $0.label == "切换外观" })
        XCTAssertTrue(appearance.isEnabled)
        XCTAssertFalse(window.isVisible)
    }

    func testMasterPasswordErrorThenRetryShowsActualContents() async throws {
        let (model, store, session) = try await fixture()
        try await store.save(Entry(kind: .note, title: "Test", secret: "Synthetic"), item: UUID(), parents: [], session: session)
        model.lock()
        model.unlock(password: "incorrect")
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertNotNil(model.error)
        model.unlock(password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        XCTAssertEqual(model.heads.first?.value?.title, "Test")
        XCTAssertNil(model.error)
    }

    func testFailedShortcutShowsMasterPasswordAndPermitsUnlock() async throws {
        let operations = DeviceUnlockOperations(evaluate: { _, _, _ in true }, unwrap: { _, _, _, _ in
            throw VaultError.authentication
        })
        let (model, store, session) = try await fixture(deviceUnlock: operations)
        let box = session.box
        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await store.saveDeviceEnvelope(envelope, for: box)
        model.lock()
        var gate = UnlockGate(checkedBoxID: box.id, biometricsAvailable: true)
        XCTAssertEqual(gate.page(for: box.id, deviceEnabled: true), .shortcut)
        model.unlockDevice(box, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.error, VaultError.authentication.localizedDescription)
        XCTAssertEqual(gate.page(for: box.id, deviceEnabled: true), .password)

        model.unlock(password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, box)
        XCTAssertNil(model.error)
    }

    func testCancelledTouchIDThenSuccessfulRetryLoadsSelectedVault() async throws {
        let attempts = OSAllocatedUnfairLock(initialState: 0)
        let testKey = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
        let operations = DeviceUnlockOperations(evaluate: { _, policy, _ in
            XCTAssertEqual(policy, .deviceOwnerAuthenticationWithBiometrics)
            let first = attempts.withLock { count in count += 1; return count == 1 }
            if first { throw LAError(.userCancel) }
            return true
        }, unwrap: { _, _, _, _ in testKey.withLock { $0 } }, enrollmentState: { nil })
        let (model, store, session) = try await fixture(deviceUnlock: operations)
        let key = try await store.key(session)
        testKey.withLock { $0 = key }
        let box = session.box
        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await store.saveDeviceEnvelope(envelope, for: box)
        let entry = Entry(kind: .note, title: "Retry fixture", secret: "Synthetic text")
        try await store.save(entry, item: UUID(), parents: [], session: session)
        model.lock()
        var gate = UnlockGate(checkedBoxID: box.id, biometricsAvailable: true)
        model.unlockDevice(box, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertNil(model.error)
        XCTAssertEqual(gate.page(for: box.id, deviceEnabled: true), .shortcut)
        model.unlockDevice(box, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertEqual(attempts.withLock { $0 }, 2)
        XCTAssertEqual(model.session?.box, box)
        XCTAssertEqual(model.heads.compactMap(\.value), [entry])
        XCTAssertNil(model.error)
    }

    func testMnemonicRevealShowsTouchIDGuidanceAndAllowsRetry() async throws {
        let (model, _, _) = try await fixture()
        var status = DeviceBiometricsStatus.unavailable
        let guidance = "查看助记词需要 Touch ID。请打开 Mac 上盖或使用已配对的 Touch ID 键盘，然后重试。"
        XCTAssertEqual(VaultWorkspace.mnemonicBiometricsGuidance(for: .unavailable), guidance)
        XCTAssertNil(VaultWorkspace.mnemonicBiometricsGuidance(for: .available))

        model.runMnemonicReveal(biometricStatus: { status }) { _ in
            XCTFail("Must not start authentication without Touch ID")
            return {}
        }
        try await waitForOperation(model)
        XCTAssertEqual(model.error, guidance)

        status = .available
        model.runMnemonicReveal(biometricStatus: { status }) { _ in
            status = .unavailable
            throw LAError(.systemCancel)
        }
        try await waitForOperation(model)
        XCTAssertEqual(model.error, guidance)

        status = .available
        model.runMnemonicReveal(biometricStatus: { status }) { _ in
            throw LAError(.biometryNotAvailable)
        }
        try await waitForOperation(model)
        XCTAssertEqual(model.error, guidance)

        var revealed = false
        model.runMnemonicReveal(biometricStatus: { status }) { _ in { revealed = true } }
        try await waitForOperation(model)
        XCTAssertTrue(revealed)
        XCTAssertNil(model.error)
    }

    func testFavoritePersistsAndLockClearsThePreviousVaultStatus() async throws {
        let (model, store, session) = try await fixture()
        var login = Entry(kind: .login, title: "Test account", secret: "test")
        login.tags = ["Engineering"]
        let item = UUID()
        try await store.save(login, item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        XCTAssertEqual(model.availableTags, ["Engineering"])
        let first = try XCTUnwrap(model.heads.first)
        XCTAssertNotNil(model.passwordWarnings[first.id])
        model.toggleFavorite(first)
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.first?.value?.isFavorite, true)
        model.syncState = .error(message: "Prior session")
        model.lock()
        XCTAssertTrue(model.availableTags.isEmpty)
        XCTAssertTrue(model.passwordWarnings.isEmpty)
        XCTAssertEqual(model.syncState, .idle)
        XCTAssertFalse(model.cloudDomainEnabled)
        model.unlock(password: password)
        try await waitForOperation(model)
        let restored = try XCTUnwrap(model.heads.first)
        XCTAssertTrue(restored.value?.isFavorite == true)
        model.toggleFavorite(restored)
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.first?.value?.isFavorite, false)
    }

    func testWorkspaceAutoLocksAnExpiredSessionWithoutAWindow() async throws {
        let (model, store, initial) = try await fixture()
        model.lock()
        model.unlock(password: password)
        try await waitForOperation(model)
        let session = try XCTUnwrap(model.session)
        XCTAssertEqual(session.box, initial.box)

        // The SSH approval panel also installs its session through show(_:session:).
        model.lastActivity = Date().addingTimeInterval(-Double(model.autoLockMinutes * 60))
        let deadline = ContinuousClock.now.advanced(by: .seconds(7))
        while model.session != nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNil(model.session, "An expired session must lock even when there is no workspace window")
        guard model.session == nil else { return }
        while (try? await store.heads(session)) != nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        do {
            _ = try await store.heads(session)
            XCTFail("Automatic locking must revoke the core session")
        } catch VaultError.locked {}
    }

    func testRestoringIntoAnotherVaultStopsThePreviousAgent() async throws {
        let (model, store, source) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets, model.error ?? "")
        defer { sockets.stop() }

        let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
        let preview = try await store.inspect(backup, password: password, asCopy: true)
        model.restoreBackup(preview, alias: "Restored fixture", password: password)
        try await waitForOperation(model)

        XCTAssertNil(model.error)
        XCTAssertEqual(model.selected?.name, "Restored fixture")
        XCTAssertNotEqual(model.selected?.id, source.box.id)
        XCTAssertNil(model.session)
        XCTAssertNil(model.sockets)
        XCTAssertFalse(FileManager.default.fileExists(atPath: sockets.agentURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: sockets.cliURL.path))
    }

    func testSingleInstanceGuardBlocksSecondInstanceAndReleasesOnExit() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let lockURL = root.appendingPathComponent("instance.lock")

        let first = SingleInstanceGuard(lockURL: lockURL)
        XCTAssertEqual(first.acquire(ownerPID: 42424, fallbackExistingPID: { nil }), .acquired)

        let second = SingleInstanceGuard(lockURL: lockURL)
        XCTAssertEqual(second.acquire(ownerPID: 53535, fallbackExistingPID: { nil }), .existing(42424))

        first.release()
        XCTAssertEqual(second.acquire(ownerPID: 53535, fallbackExistingPID: { nil }), .acquired)
        second.release()

        // When the lock path cannot be opened, fall back to peer discovery rather than failing open blindly.
        let blockedParent = root.appendingPathComponent("not-a-directory")
        try Data().write(to: blockedParent)
        let unwritable = SingleInstanceGuard(lockURL: blockedParent.appendingPathComponent("instance.lock"))
        XCTAssertEqual(unwritable.acquire(ownerPID: 53535, fallbackExistingPID: { 42424 }), .existing(42424))
        XCTAssertEqual(unwritable.acquire(ownerPID: 53535, fallbackExistingPID: { nil }), .acquired)
    }

    func testLockedWorkspaceQueuesBackgroundSSHRequestAndAuditsRejection() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let secret = try SSHIdentity.generate(.ecdsa)
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "SSH fixture", secret: secret), item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets, model.error ?? "")
        defer { sockets.stop() }

        XCTAssertNil(model.sshIdentityFiles)
        model.setSSHIdentityFilesEnabled(true)
        let files = try XCTUnwrap(model.sshIdentityFiles?[item], model.sshIdentityFilesError ?? "")
        let publicKey = try SSHIdentity(secret).authorizedKey
        XCTAssertEqual(try String(contentsOf: files.publicKey, encoding: .utf8), publicKey + "\n")

        model.lock()
        XCTAssertTrue(model.sockets === sockets)
        XCTAssertTrue(FileManager.default.fileExists(atPath: files.publicKey.path))
        let client = Task { try await sockets.testSignature(publicKey: publicKey) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while model.sshRequests.isEmpty && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        let request = try XCTUnwrap(model.sshRequests.first)
        XCTAssertEqual(request.box, session.box)
        XCTAssertNil(model.session)
        model.rejectSSHRequest(request)
        do {
            try await client.value
            XCTFail("The original SSH client must receive failure")
        } catch AssetError.signatureTest {}
        XCTAssertTrue(model.sshRequests.isEmpty)

        model.unlock(password: password)
        try await waitForOperation(model)
        let active = try XCTUnwrap(model.session)
        let events = try await store.sshAudit(active, item: item)
        XCTAssertEqual(events.map(\.result), [.refused])
        XCTAssertEqual(model.sshIdentityFiles?[item]?.publicKey, files.publicKey)

        let head = try XCTUnwrap(model.heads.first(where: { $0.item == item }))
        try await store.save(nil, item: item, parents: [head.id], session: active)
        model.show(try await store.contents(active), session: active)
        XCTAssertNil(model.sshIdentityFiles?[item])
        XCTAssertFalse(FileManager.default.fileExists(atPath: files.publicKey.path))

        let other = try await store.createAndUnlock(name: "Other fixture", password: password)
        model.select(other.box)
        XCTAssertNil(model.sshIdentityFiles)
        XCTAssertFalse(FileManager.default.fileExists(atPath: files.publicKey.deletingLastPathComponent().path))
    }

    func testPrivateKeySettingCanBeSavedWithoutEnablingVaultPasswordUnlock() async throws {
        let device = DeviceUnlockOperations(evaluate: { _, policy, _ in
            XCTAssertEqual(policy, .deviceOwnerAuthentication)
            return true
        }, wrap: { box, key, _, purpose, algorithm in
            XCTAssertEqual(purpose, .sshPrivateKey)
            XCTAssertEqual(algorithm, .p256)
            return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: key.withUnsafeBytes { Data($0) })
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) }, enrollmentState: { nil })
        let (model, _, session) = try await fixture(deviceUnlock: device)
        let form = MacUnlockForm()
        await form.load(model: model, session: session)
        XCTAssertFalse(form.allowsSSHPrivateKeyPassword)
        form.allowsSSHPrivateKeyPassword = true
        form.masterPassword = password
        var saved = false
        form.save(model: model, session: session) { saved = true }
        try await waitForOperation(model)
        XCTAssertTrue(saved)
        let restored = MacUnlockForm()
        await restored.load(model: model, session: session)
        XCTAssertTrue(restored.allowsSSHPrivateKeyPassword)
        XCTAssertFalse(restored.allowsPassword)
    }

    func testSettingsRequireConfirmationAndRecoverFromFailure() async throws {
        let (model, store, session) = try await fixture()
        let form = MacUnlockForm()
        form.masterPassword = "incorrect"
        XCTAssertFalse(form.canSave(busy: false))
        await form.load(model: model, session: session)
        XCTAssertTrue(form.canSave(busy: false))
        XCTAssertFalse(form.canSave(busy: true))
        form.interval = .thirtyDays
        var saved = false
        form.save(model: model, session: session) { saved = true }
        XCTAssertEqual(form.masterPassword, "")
        try await waitForOperation(model)
        XCTAssertFalse(saved)
        XCTAssertNotNil(form.failure)
        let unchanged = try await store.localUnlockStatus(session.box)
        XCTAssertEqual(unchanged.interval, .never)
        form.masterPassword = password
        form.save(model: model, session: session) { saved = true }
        try await waitForOperation(model)
        XCTAssertTrue(saved)
        XCTAssertNil(form.failure)
        let reopened = MacUnlockForm()
        await reopened.load(model: model, session: session)
        XCTAssertEqual(reopened.interval, .thirtyDays)
        XCTAssertFalse(reopened.allowsPassword)
    }
}
