import CryptoKit
import LocalAuthentication
import SwiftUI
import XCTest
import os
@testable import VaultCore
@testable import ZeroVaultWorkspace

private final class PausedFileCoordinator: NSFileCoordinator {
    let started = XCTestExpectation(description: "Reader requested coordinated access")
    let hasAccess = XCTestExpectation(description: "File provider has granted read access")
    let finished = XCTestExpectation(description: "Cancelled accessor exited")
    let resume = DispatchSemaphore(value: 0)

    override func coordinate(readingItemAt url: URL, options: ReadingOptions,
                             error outError: NSErrorPointer, byAccessor reader: (URL) -> Void) {
        started.fulfill()
        super.coordinate(readingItemAt: url, options: options, error: outError) { file in
            hasAccess.fulfill()
            XCTAssertEqual(resume.wait(timeout: .now() + 10), .success)
            reader(file)
        }
        finished.fulfill()
    }
}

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
        XCTAssertEqual(gate.shortcut(deviceEnabled: false, biometric: biometric)?.title, L("Mac 登录密码"))
        gate.activate(hasTypedPassword: true, biometricsAvailable: true)
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        XCTAssertEqual(gate.shortcut(deviceEnabled: true, biometric: biometric)?.title, L("Touch ID 或 Mac 登录密码"))
    }

    func testCancelKeepsRetryOtherErrorsShowReasonAndExpiryRequiresPassword() throws {
        var gate = UnlockGate(checkedBoxID: box, biometricsAvailable: true, allowsMacPassword: true)
        XCTAssertNil(gate.handle(LAError(.userCancel), biometricsAvailable: false))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .shortcut)
        XCTAssertEqual(gate.handle(VaultError.changed, biometricsAvailable: true), L(VaultError.changed))
        XCTAssertEqual(gate.handle(VaultError.unsupportedAlgorithm, biometricsAvailable: true), L(VaultError.unsupportedAlgorithm))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
        gate.usingPassword = false
        XCTAssertNil(gate.handle(VaultError.masterConfirmationRequired, biometricsAvailable: true))
        XCTAssertEqual(gate.page(for: box, deviceEnabled: true), .password)
    }
}

@MainActor
final class WorkspaceIntegrationTests: XCTestCase {
    func testStaleToastTimerDoesNotClearNewerToast() async throws {
        let model = makeWorkspace()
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
        let model = makeWorkspace()
        model.store = store
        model.ready = true
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        return (model, store, session)
    }

    func testPaletteChoiceExpiresOnDeletionLockAndSessionReplacement() async throws {
        let (model, store, session) = try await fixture()
        let item = UUID()
        let original = Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .secret, title: "Mock", secret: "mock"))
        let choice = VaultCommandPalette.Choice(action: .entry(item), session: session)
        let create = VaultCommandPalette.Choice(action: .create, session: session)
        model.heads = [original]
        XCTAssertTrue(choice.isCurrent(in: model))
        model.heads = [Revision(id: UUID(), item: item, parents: [original.id], value: nil)]
        XCTAssertFalse(choice.isCurrent(in: model))
        XCTAssertTrue(create.isCurrent(in: model))
        await store.lockAll()
        model.session = nil
        XCTAssertFalse(create.isCurrent(in: model))
        let fresh = try await store.unlock(session.box, password: password)
        model.session = fresh
        model.heads = [original]
        XCTAssertFalse(choice.isCurrent(in: model))
        XCTAssertFalse(create.isCurrent(in: model))
        XCTAssertTrue(VaultCommandPalette.Choice(action: .entry(item), session: fresh).isCurrent(in: model))
        model.lock()
    }

    func testBreachSelectionExpiresWhenLoginChangesOrVaultLocks() async throws {
        let (model, _, session) = try await fixture()
        let item = UUID()
        func login(_ password: String) -> Revision {
            Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .login, title: "Fixture", secret: password))
        }
        let original = login("fixture-original")
        model.heads = [original]
        let target = BreachCheckTarget(session: session, revisionID: original.id)
        XCTAssertNotNil(target.login(in: model))
        model.heads = [original, login("mock conflict")]
        XCTAssertTrue(model.passwordReview.breachCandidates.isEmpty)
        XCTAssertNil(target.login(in: model))
        model.heads = [login("fixture-replacement")]
        XCTAssertNil(target.login(in: model))
        let empty = login("")
        model.heads = [empty]
        XCTAssertNil(BreachCheckTarget(session: session, revisionID: empty.id).login(in: model))
        model.heads = [original]
        model.lock()
        XCTAssertNil(target.login(in: model))
    }

    func testWalletReadFailureIsRetryableWithoutReportingAnAddressMismatch() async throws {
        let (model, store, session) = try await fixture()
        let draft = try WalletDraft(wordCount: 12)
        try await store.save(draft.verifiedEntry(title: "Mock", tags: []), item: UUID(), parents: [], session: session)
        let rows = try await store.heads(session)
        let id = try XCTUnwrap(rows.first?.id)
        let db = try Database(await store.url(session.box.name))
        let unreadable = UUID().uuidString
        try db.put(unreadable, Data([0xff]))
        model.heads = rows
        for _ in 0..<200 where !model.walletIndexFailed { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(model.walletIndexFailed)
        XCTAssertTrue(model.invalidWalletRevisionIDs.isEmpty)
        XCTAssertNil(model.verifiedWalletAddresses[id])
        try db.remove(unreadable)
        model.reloadEntries()
        for _ in 0..<200 where model.verifiedWalletAddresses[id] == nil { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(model.walletIndexFailed)
        XCTAssertEqual(model.verifiedWalletAddresses[id], draft.addresses)
        model.lock()
    }

    func testWalletIndexRejectsChangedAddressesAndClearsOnLock() async throws {
        let (model, store, session) = try await fixture()
        let draft = try WalletDraft(wordCount: 12)
        var entry = draft.verifiedEntry(title: "Fixture", tags: [])
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        model.heads = try await store.heads(session)
        let id = try XCTUnwrap(model.heads.first?.id)
        for _ in 0..<200 where model.verifiedWalletAddresses[id] == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(model.verifiedWalletAddresses[id], draft.addresses)
        model.heads.append(Revision(id: UUID(), item: item, parents: [], value: entry))
        XCTAssertNil(model.verifiedWalletAddresses[id])
        entry.walletAddresses = WalletAddresses(eth: "wrong", sol: "wrong", btc: "wrong")
        model.heads = [Revision(id: id, item: item, parents: [], value: entry)]
        XCTAssertNil(model.verifiedWalletAddresses[id])
        for _ in 0..<200 where !model.invalidWalletRevisionIDs.contains(id) {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(model.invalidWalletRevisionIDs.contains(id))
        model.lock()
        XCTAssertTrue(model.invalidWalletRevisionIDs.isEmpty)
        XCTAssertTrue(model.verifiedWalletAddresses.isEmpty)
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
        XCTAssertNil(model.error)
        XCTAssertEqual(model.unreadableVaultFiles, [file.lastPathComponent])
        let opened = try await store.unlock(session.box, password: password)
        XCTAssertEqual(opened.box, session.box)
        XCTAssertEqual(try Database(file).read("name"), invalid)
        do {
            _ = try await store.list()
            XCTFail("A complete inventory is required for identity collision checks")
        } catch VaultError.authentication {}
    }

    func testRescanKeepsOtherSessionWhenSelectedFileWasReplaced() async throws {
        let (model, store, selected) = try await fixture()
        let other = try await store.createAndUnlock(name: "Mock other", password: password)
        let file = await store.url(selected.box.name)
        try Data(contentsOf: file).write(to: file, options: .atomic)
        model.rescanDirectory()
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.selected, selected.box)
        XCTAssertTrue(selected.isExpired)
        _ = try await store.heads(other)
    }

    func testRescanKeepsHealthySessionAndRecoversAnEntirelyUnreadableCatalog() async throws {
        let (model, store, session) = try await fixture()
        let file = await store.url(session.box.name)
        let name = try Database(file).read("name")
        model.rescanDirectory()
        XCTAssertEqual(model.activity, .readingDirectory)
        try await waitForOperation(model)
        XCTAssertEqual(model.session, session)
        try Database(file).put("name", Data([0xff]))
        model.rescanDirectory()
        try await waitForOperation(model)
        XCTAssertTrue(model.boxes.isEmpty)
        XCTAssertNil(model.selected)
        XCTAssertNil(model.session)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.unreadableVaultFiles, [file.lastPathComponent])
        XCTAssertEqual(try Database(file).read("name"), Data([0xff]))

        try Database(file).put("name", name)
        model.rescanDirectory()
        try await waitForOperation(model)
        XCTAssertEqual(model.selected, session.box)
        XCTAssertTrue(model.unreadableVaultFiles.isEmpty)
        XCTAssertNil(model.session)
        do {
            _ = try await store.heads(session)
            XCTFail("Removing the active vault from the readable catalog must revoke the session")
        } catch VaultError.locked {}
    }

    func testUnavailableDirectoryKeepsLastInventoryUntilRetrySucceeds() async throws {
        let (model, store, session) = try await fixture()
        let directory = await store.url(session.box.name).deletingLastPathComponent()
        let moved = directory.appendingPathExtension("temporarily-unavailable")
        try FileManager.default.moveItem(at: directory, to: moved)
        defer {
            if FileManager.default.fileExists(atPath: moved.path) {
                try? FileManager.default.moveItem(at: moved, to: directory)
            }
        }
        model.rescanDirectory()
        try await waitForOperation(model)
        XCTAssertNotNil(model.directoryError)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.boxes, [session.box])
        XCTAssertEqual(model.session, session)
        try FileManager.default.moveItem(at: moved, to: directory)
        model.rescanDirectory()
        try await waitForOperation(model)
        XCTAssertFalse(model.directoryNeedsAttention)
        XCTAssertEqual(model.session, session)
    }

    func testReopenedCreationFormDoesNotPublishQueuedVaultAndCanRetry() async throws {
        let (model, store, original) = try await fixture()
        defer { model.lock() }
        model.panel = .create
        let old = try XCTUnwrap(model.presentation)
        let name = "New mock vault"
        model.createVault(for: old, name: name, password: password)
        model.panel = .create
        let fresh = try XCTUnwrap(model.presentation)
        try await waitForOperation(model)
        XCTAssertEqual(model.session, original)
        XCTAssertEqual(model.presentation?.id, fresh.id)
        let boxes = try await store.list()
        XCTAssertEqual(boxes, [original.box])
        model.createVault(for: fresh, name: name, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box.name, name)
        XCTAssertNil(model.presentation)
        XCTAssertNil(model.error)
    }

    func testSwitchingVaultCancelsPendingDeviceUnlockAndAcceptsNewPassword() async throws {
        let started = expectation(description: "Mock device prompt opened")
        let cancelled = expectation(description: "Switching vaults cancelled the prompt")
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in
            started.fulfill()
            do { try await Task.sleep(for: .seconds(10)) }
            catch is CancellationError { cancelled.fulfill(); return true }
            return false
        }, unwrap: { _, _, _, _ in
            XCTFail("Cancelled approval must not unwrap a key")
            throw VaultError.locked
        }, supportsEnvelope: { _, _ in true }, enrollmentState: { nil })
        let (model, store, original) = try await fixture(deviceUnlock: device)
        defer { model.lock() }
        let box = original.box
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: box)
        let other = try await store.create(name: "Next mock vault", password: password)
        model.boxes.append(other)
        model.lock()
        let gate = UnlockGate(checkedBoxID: box.id, biometricsAvailable: true)
        model.unlockDevice(model.unlockSelection, gate: gate) { _ in XCTFail("Old shortcut updated the new screen") }
        await fulfillment(of: [started], timeout: 3)
        model.select(other)
        model.unlock(model.unlockSelection, password: password)
        await fulfillment(of: [cancelled], timeout: 3)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, other)
        XCTAssertNil(model.error)
    }

    func testStaleUnlockActionsCannotFollowSelectionOrReplaceAnOpenSession() async throws {
        let (model, store, original) = try await fixture()
        defer { model.lock() }
        let other = try await store.create(name: "Second mock vault", password: password)
        model.boxes.append(other)
        model.lock()
        let old = model.unlockSelection
        let gate = UnlockGate(checkedBoxID: original.box.id, biometricsAvailable: true)
        model.select(other)
        model.unlock(old, password: password)
        model.unlockDevice(old, gate: gate) { _ in XCTFail("Stale shortcut") }
        model.unlockDevice(model.unlockSelection, gate: gate) { _ in XCTFail("Wrong vault") }
        XCTAssertFalse(model.busy)
        model.select(original.box)
        model.unlock(old, password: password)
        model.unlockDevice(old, gate: gate) { _ in XCTFail("Stale lock screen") }
        XCTAssertFalse(model.busy)
        XCTAssertNil(model.session)
        XCTAssertNil(model.error)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let opened = try XCTUnwrap(model.session)
        XCTAssertEqual(opened.box, original.box)
        model.unlock(model.unlockSelection, password: password)
        XCTAssertFalse(model.busy)
        XCTAssertEqual(model.session, opened)
    }

    func testCreationFailurePreservesSessionAndSuccessClearsPreviousWorkspace() async throws {
        let (model, store, original) = try await fixture()
        let item = UUID()
        let entry = Entry(kind: .secret, title: "Synthetic original", secret: "Synthetic note")
        try await store.save(entry, item: item, parents: [], session: original)
        model.show(try await store.contents(original), session: original)
        model.itemID = item
        model.document = BackupDocument((Data([1, 2, 3]), "synthetic.zvault"))
        let epoch = model.epoch
        model.panel = .create
        let form = try XCTUnwrap(model.presentation)
        model.createVault(for: form, name: original.box.name, password: password)
        try await waitForOperation(model)
        XCTAssertNotNil(model.error)
        XCTAssertEqual(model.epoch, epoch)
        XCTAssertEqual(model.session, original)
        XCTAssertEqual(model.groups.map(\.item), [item])
        let preserved = try await store.heads(original)
        XCTAssertEqual(preserved.first?.item, item)

        model.exporting = true
        model.createVault(for: form, name: "Another fixture", password: password)
        try await waitForOperation(model)
        let opened = try XCTUnwrap(model.session)
        XCTAssertEqual(model.selected, opened.box)
        XCTAssertEqual(model.boxes, [opened.box, original.box])
        XCTAssertNotEqual(model.epoch, epoch)
        XCTAssertNil(model.error)
        XCTAssertNil(model.itemID)
        XCTAssertFalse(model.exporting)
        XCTAssertNil(model.document)
        XCTAssertTrue(model.groups.isEmpty)
        let newHeads = try await store.heads(opened)
        XCTAssertTrue(newHeads.isEmpty)
        do {
            _ = try await store.heads(original)
            XCTFail("The old session must be revoked")
        } catch VaultError.locked {}
    }

    func testUnreadableRevisionsSurviveDismissalAndReloadAfterFileRecovery() async throws {
        let (model, store, session) = try await fixture()
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Synthetic note", secret: "Sample"), item: item, parents: [], session: session)
        try await store.enableSync(session, account: "mock")
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        let target = try XCTUnwrap(model.cloudCopyTarget)
        let revisions = try await store.heads(session)
        let id = try XCTUnwrap(revisions.first).id.uuidString
        let file = await store.url(session.box.name)
        let ciphertext = try Database(file).read(id)
        try Database(file).put(id, Data([0xff]))
        model.reloadEntries()
        try await waitForOperation(model)
        model.dismissToast()
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertEqual(model.unreadableRevisions, 1)
        XCTAssertFalse(model.canModifyEntries)
        XCTAssertNil(model.cloudCopyTarget)
        XCTAssertFalse(model.matchesCloudCopy(target))
        XCTAssertEqual(try Database(file).read(id), Data([0xff]))
        try Database(file).put(id, ciphertext)
        model.reloadEntries()
        try await waitForOperation(model)
        XCTAssertEqual(model.unreadableRevisions, 0)
        XCTAssertTrue(model.canModifyEntries)
        XCTAssertNotNil(model.cloudCopyTarget)
        XCTAssertEqual(model.groups.map(\.item), [item])
        XCTAssertEqual(model.session, session)
    }

    func testSystemSuggestionRetryAndLateFailureAfterEnrollment() async throws {
        let (model, _, _) = try await fixture()
        defer { model.lock() }
        await model.refreshSystemIdentities { _ in throw VaultError.io }?.value
        XCTAssertNotNil(model.autoFillIssue)
        await model.refreshSystemIdentities { _ in }?.value
        XCTAssertNil(model.autoFillIssue)
        let stale = model.refreshSystemIdentities { _ in throw VaultError.io }
        model.recordAutoFillChange(published: true)
        await stale?.value
        XCTAssertNil(model.autoFillIssue)
        model.recordAutoFillChange(published: false)
        XCTAssertNotNil(model.autoFillIssue)
        model.lock()
        XCTAssertNil(model.autoFillIssue)
    }

    func testNewVaultAfterUnverifiedInventoryCanAddAndDeleteItems() async throws {
        let (model, store, source) = try await fixture()
        defer { model.lock() }
        let file = await store.url(source.box.name)
        try Database(file).execute("DROP TABLE revision_inventory")
        let original = try Data(contentsOf: file)
        model.reloadEntries()
        try await waitForOperation(model)
        XCTAssertTrue(model.unverifiedInventory)
        XCTAssertFalse(model.canModifyEntries)
        model.panel = .create
        model.createVault(for: try XCTUnwrap(model.presentation), name: "New mock vault", password: password)
        try await waitForOperation(model)
        let session = try XCTUnwrap(model.session)
        XCTAssertNotEqual(source, session)
        XCTAssertTrue(model.canModifyEntries)
        XCTAssertFalse(model.unverifiedInventory)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: item, parents: [], session: session)
        let heads = try await store.heads(session)
        let revision = try XCTUnwrap(heads.first)
        XCTAssertEqual(revision.item, item)
        try await store.save(nil, item: item, parents: [revision.id], session: session)
        let deleted = try await store.heads(session)
        XCTAssertEqual(deleted.count, 1)
        XCTAssertNil(deleted.first?.value)
        XCTAssertEqual(try Data(contentsOf: file), original)
    }

    func testUnverifiedInventoryKeepsSourceReadOnlyAndAllowsIndependentRecovery() async throws {
        let (model, store, source) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let entry = Entry(kind: .secret, title: "Mock", secret: "mock")
        try await store.save(entry, item: item, parents: [], session: source)
        let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
        let file = await store.url(source.box.name)
        try Database(file).execute("DROP TABLE revision_inventory")
        let original = try Data(contentsOf: file)
        model.reloadEntries()
        try await waitForOperation(model)
        XCTAssertFalse(model.canModifyEntries)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertTrue(model.hasDamagedRevisions)
        XCTAssertTrue(model.unverifiedInventory)

        let preview = try await store.inspect(backup, password: password, asCopy: true)
        model.panel = .restore(backup, independent: true)
        model.restorePreview = preview
        model.restoreBackup(for: try XCTUnwrap(model.presentation), alias: "Mock recovered", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        let restored = try XCTUnwrap(model.selected)
        XCTAssertNotEqual(restored.id, source.box.id)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertTrue(model.canModifyEntries)
        XCTAssertFalse(model.unverifiedInventory)
        XCTAssertEqual(model.heads.compactMap(\.value), [entry])
        XCTAssertEqual(try Data(contentsOf: file), original)
    }

    func testRestoreAsCopyWithNoReadableVaultPreservesTheOriginalFile() async throws {
        let (_, store, source) = try await fixture()
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Recovery fixture", secret: "Synthetic note"),
                             item: item, parents: [], session: source)
        let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
        await store.lockAll()
        let file = await store.url(source.box.name)
        try Database(file).put("name", Data([255]))
        let original = try Data(contentsOf: file)
        let model = makeWorkspace()
        try await model.loadDirectory(store, cloudContainerID: nil)
        XCTAssertTrue(model.boxes.isEmpty)
        let preview = try await store.inspect(backup, password: password, asCopy: true)
        XCTAssertEqual(preview.route, .independent)
        model.panel = .restore(backup, independent: true)
        model.restorePreview = preview
        model.restoreBackup(for: try XCTUnwrap(model.presentation), alias: "Recovered fixture", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        let restored = try XCTUnwrap(model.selected)
        XCTAssertNotEqual(restored.id, source.box.id)
        XCTAssertNil(model.session)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.groups.map(\.item), [item])
        XCTAssertEqual(model.unreadableVaultFiles, [file.lastPathComponent])
        XCTAssertEqual(try Data(contentsOf: file), original)
    }

    func testCloudImportDistinguishesSameNameAndPrefixInBothLanguages() async throws {
        let first = try XCTUnwrap(UUID(uuidString: "12345678-0000-4000-8000-000000000001"))
        let second = try XCTUnwrap(UUID(uuidString: "12345678-0000-4000-8000-000000000002"))
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            var labels = Set<String>()
            for id in [first, second] {
                let box = Box(id: id, name: "Mock Vault")
                let match = CloudVaultDiscovery.Match(box: box, alreadyLocal: false, nameConflict: true)
                let row = CloudImportRow(match: match, localNames: [VaultName.key(box.name)], sameRemoteName: true, openLocal: { _ in }) { _, _ in }
                XCTAssertFalse(row.importLabel.contains(id.uuidString))
                XCTAssertTrue(row.importLabel.contains(box.name))
                labels.insert(row.importLabel)
                let host = NSHostingController(rootView: row.frame(width: 300, alignment: .leading))
                let window = NSWindow(contentViewController: host)
                defer { window.orderOut(nil); window.contentViewController = nil }
                window.alphaValue = 0
                window.orderFront(nil)
                window.layoutIfNeeded()
                host.view.layoutSubtreeIfNeeded()
                XCTAssertLessThanOrEqual(host.view.fittingSize.width, 300)
            }
            XCTAssertEqual(labels.count, 2)
        }
        XCTAssertThrowsError(try CloudImportRow.validateName("  MOCK VAULT ", localNames: ["mock vault"]))
        XCTAssertEqual(try CloudImportRow.validateName(" Mock Vault (Cloud) ", localNames: ["mock vault"]), "Mock Vault (Cloud)")
    }

    func testCloudCopyRemovalCanStartEnabledAndBindsReviewToSession() async throws {
        let (model, store, session) = try await fixture()
        XCTAssertNil(model.cloudCopyTarget)
        try await store.enableSync(session, account: "mock")
        await model.refreshCloudDomain(session)
        let target = try XCTUnwrap(model.cloudCopyTarget)
        XCTAssertTrue(model.matchesCloudCopy(target))
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            mountApprovalSheet(CloudCopyRemovalSheet(model: model, target: target) {
                XCTFail("Opening the sheet must not remove a copy")
            }, passwordField: true)
        }
        L10n.setOverride(nil)
        let unchanged = try await store.syncEnabled(session.box)
        XCTAssertTrue(unchanged, "opening or closing the preflight must not pause sync")
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        XCTAssertFalse(model.matchesCloudCopy(target))
        let fresh = try XCTUnwrap(model.cloudCopyTarget)
        model.lock()
        XCTAssertFalse(model.matchesCloudCopy(fresh))
        XCTAssertNil(model.cloudCopyTarget)
    }

    func testPausedDriveRecheckRequiresSuccessfulSync() async throws {
        let (model, store, session) = try await fixture()
        try await store.enableSync(session, account: "mock", backend: .googleDrive)
        await model.refreshCloudDomain(session)
        model.updateSyncConnectivity(false)
        XCTAssertEqual(model.syncReason(for: session.box, summary: model.vaultSyncSummary), L("离线"))
        try await model.pausePersonalSync(session)
        let paused = try XCTUnwrap(model.cloudCopyTarget)
        var attempted = false
        let failed = await model.synchronizeForRemoval(paused) { _, backend, enable, _ in
            attempted = true
            XCTAssertEqual(backend, .googleDrive)
            XCTAssertTrue(enable)
            throw VaultSyncError.interrupted
        }
        XCTAssertTrue(attempted)
        XCTAssertFalse(failed)
        let success = await model.synchronizeForRemoval(paused) { active, backend, enable, _ in
            XCTAssertTrue(enable)
            try await store.enableSync(active, account: "mock", backend: backend)
        }
        XCTAssertTrue(success)
        XCTAssertFalse(model.matchesCloudCopy(paused))
        let stale = await model.synchronizeForRemoval(paused) { _, _, _, _ in XCTFail("Used stale review") }
        XCTAssertFalse(stale)
        model.lock()
    }

    func testSyncFormatRecoveryStaysVisibleUntilRetryOrLock() async throws {
        let (model, store, session) = try await fixture()
        try await store.enableSync(session, account: "mock")
        defer { L10n.setOverride(nil) }
        let issues: [(SyncFormatIssue, String, String)] = [
            (.localVault, "此设备上的部分保险箱数据", "vault data on this device"),
            (.remoteManifest, "云端保险箱的同步信息", "sync information for this cloud vault"),
            (.remoteRevision, "云端的部分条目历史", "history of some items in the cloud")
        ]
        for (issue, chinese, english) in issues {
            model.syncState = .failure(issue)
            await model.refreshCloudDomain(session)
            XCTAssertTrue(model.syncState.needsAttention)
            XCTAssertEqual(model.syncState.formatIssue, issue)
            L10n.setOverride(.zhHans)
            XCTAssertTrue(try XCTUnwrap(model.syncStatusText).contains(chinese))
            L10n.setOverride(.en)
            XCTAssertTrue(try XCTUnwrap(model.syncStatusText).contains(english))
            mountApprovalSheet(CloudSyncSheet(model: model, page: .vault, exportBackup: {}, restoreCopy: {}),
                               serviceSize: CGSize(width: 700, height: 620))
        }
        XCTAssertNil(VaultSyncState.failure(VaultSyncError.interrupted).formatIssue)
        model.lock()
        XCTAssertEqual(model.syncState, .idle)
    }

    func testSyncPresentationRequiresAttentionForDeferredRevisionsAndMigration() {
        let now = Date()
        let synced = VaultSyncSummary(generation: UUID(), bindingEpoch: UUID(), backend: .googleDrive, enabled: true,
                                      itemCount: 1, lastModifiedAt: now, lastSyncedAt: now, hasPendingChanges: false,
                                      remoteMissing: false, removalPending: false, hasDeferredRevisions: false,
                                      migration: nil, accountLabel: "mock")
        XCTAssertEqual(VaultSyncPresentation.resolve(summary: synced), .synced(now))

        let deferred = VaultSyncSummary(generation: UUID(), bindingEpoch: UUID(), backend: .googleDrive, enabled: true,
                                        itemCount: 1, lastModifiedAt: now, lastSyncedAt: now, hasPendingChanges: false,
                                        remoteMissing: false, removalPending: false, hasDeferredRevisions: true,
                                        migration: nil, accountLabel: "mock")
        XCTAssertEqual(VaultSyncPresentation.resolve(summary: deferred), .attention)

        let migrating = VaultSyncSummary(generation: UUID(), bindingEpoch: UUID(), backend: .googleDrive, enabled: true,
                                         itemCount: 1, lastModifiedAt: now, lastSyncedAt: now, hasPendingChanges: false,
                                         remoteMissing: false, removalPending: false, hasDeferredRevisions: false,
                                         migration: VaultMigrationSummary(source: .googleDrive, target: .cloudKit,
                                                                          isFollowing: false, canCancel: true,
                                                                          isCancelling: false),
                                         accountLabel: "mock")
        XCTAssertEqual(VaultSyncPresentation.resolve(summary: migrating), .attention)
    }

    func testSyncSettingsReportUnreadableStateAndRecoverOnRetryWhileSignedOut() async throws {
        let (model, store, session) = try await fixture()
        try await store.enableSync(session, account: "synthetic-drive", backend: .googleDrive)
        let url = await store.url(session.box.name)
        let db = try Database(url)
        let intact = try XCTUnwrap(db.cloudState())
        model.syncState = .remoteMissing
        try db.setCloudState(Data([0xff]))
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.syncState, .error(message: try XCTUnwrap(model.vaultSyncSettingsError)))
        XCTAssertNil(model.cloudSyncEnabled)
        XCTAssertEqual(try db.cloudState(), Data([0xff]))

        try db.setCloudState(intact)
        await model.refreshCloudDomain(session)
        XCTAssertNil(model.vaultSyncSettingsError)
        XCTAssertEqual(model.syncState, .idle)
        XCTAssertEqual(model.cloudSyncEnabled, true)
        XCTAssertEqual(model.vaultSyncBackend, .googleDrive)
        XCTAssertEqual(model.cloudCopyTarget?.paused.enabled, true)
        XCTAssertNotNil(model.syncAvailabilityIssue(for: .googleDrive))
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.cloudSyncEnabled, false)
        XCTAssertEqual(model.vaultSyncBackend, .googleDrive)
    }

    func testFirstCloudImportSelectsTheNewLockedVault() async throws {
        let (_, store, original) = try await fixture()
        let model = makeWorkspace()
        model.store = store
        _ = try await model.finishCloudImport(original.box, from: store)
        XCTAssertEqual(model.boxes, [original.box])
        XCTAssertEqual(model.selected, original.box)
        XCTAssertNil(model.session)
    }

    func testPausedVaultRestoresItsStatusWithoutHidingConnectionFailure() async throws {
        let (model, store, session) = try await fixture()
        try await store.enableSync(session, account: "synthetic-account", backend: .googleDrive)
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.syncState, .paused)
        model.syncState = .error(message: "Synthetic connection failure")
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.syncState, .error(message: "Synthetic connection failure"))
        model.syncState = .paused
        try await store.enableSync(session, account: "synthetic-account", backend: .googleDrive)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.syncState, .idle)
    }

    func testOfflineEditInvalidatesThePreviousSuccessfulMigrationSync() async throws {
        let (model, store, session) = try await fixture()
        model.syncState = .synced(vaultName: session.box.name)
        try await store.save(Entry(kind: .secret, title: "Synthetic offline edit", secret: "Fixture"),
                             item: UUID(), parents: [], session: session)
        model.show(try await store.contents(session), session: session, afterEdit: true)
        XCTAssertEqual(model.syncState, .idle)
        let review = SyncPasswordConflict(session: session, generation: UUID(), local: Data([0]), alternatives: [Data([1])])
        model.syncState = .failure(VaultSyncError.passwords(review))
        model.show(try await store.contents(session), session: session, afterEdit: true)
        XCTAssertEqual(model.syncState.passwordReview, review)
    }

    func testCloudSummaryFailureDoesNotLoseCommittedVault() async throws {
        let (model, store, original) = try await fixture()
        let box = try await store.create(name: "Cloud stats fixture", password: password)
        let db = try Database(await store.url(box.name))
        _ = try db.cloudState()
        try db.setCloudState(Data([0xff]))
        do {
            _ = try await model.finishCloudImport(box, from: store)
            XCTFail("Unreadable sync metadata must be reported")
        } catch is DecodingError {}
        XCTAssertTrue(model.boxes.contains(box))
        XCTAssertEqual(model.session, original)
    }

    func testCloudRebuildClearsOnlyTheReplacedWorkspace() async throws {
        let (model, store, original) = try await fixture()
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: UUID(), parents: [], session: original)
        model.show(try await store.contents(original), session: original)
        XCTAssertFalse(model.heads.isEmpty)
        try await store.enableSync(original, account: "mock")
        let offer = try await store.offer(original, account: "mock")
        let box = original.box
        let file = await store.url(box.name)
        try FileManager.default.moveItem(at: file, to: file.appendingPathExtension("detached"))
        let restored = try await store.importCloudBox(id: box.id, name: box.name, password: password,
            manifest: offer.manifest, delta: .init(records: offer.pending), account: "mock")
        _ = try await model.finishCloudImport(restored, from: store)
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertEqual(model.selected, box)
        XCTAssertEqual(model.boxes, [box])
    }

    func testSameNameBackupReplacementReopensOnlyRestoredContents() async throws {
        let (model, store, previous) = try await fixture()
        let (_, source, incoming) = try await fixture()
        let item = UUID()
        try await source.save(Entry(kind: .secret, title: "Mock restored", secret: "mock"), item: item, parents: [], session: incoming)
        let data = try await source.export(incoming, password: password, authorization: .masterPassword(password))
        let file = await store.url(previous.box.name)
        let detached = file.appendingPathExtension("detached")
        try FileManager.default.moveItem(at: file, to: detached)
        model.panel = .restore(data, independent: false)
        let preview = try await store.inspect(data, password: password)
        XCTAssertEqual(preview.route, .new)
        model.restorePreview = preview
        // Inspecting the catalog retired the detached session. Its sheet cannot
        // authorize a write, even if the incoming archive has the same name.
        XCTAssertTrue(previous.isExpired)
        let stale = try XCTUnwrap(model.presentation)
        model.restoreBackup(for: stale, alias: "", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: detached.path))

        model.panel = .restore(data, independent: false)
        let fresh = try await store.inspect(data, password: password)
        XCTAssertEqual(fresh.route, .new)
        model.restorePreview = fresh
        let origin = try XCTUnwrap(model.presentation)
        model.restoreBackup(for: origin, alias: "", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.boxes, [incoming.box])
        XCTAssertEqual(model.selected, incoming.box)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.session?.box, incoming.box)
        XCTAssertEqual(model.heads.map(\.item), [item])
        XCTAssertTrue(FileManager.default.fileExists(atPath: detached.path))
        model.lock()
    }

    func testSameNameCloudReplacementRetiresDetachedSessionAndWorkspace() async throws {
        let (model, store, previous) = try await fixture()
        let (_, source, incoming) = try await fixture()
        XCTAssertNotEqual(previous.box.id, incoming.box.id)
        try await store.save(Entry(kind: .secret, title: "Mock old", secret: "mock"), item: UUID(), parents: [], session: previous)
        model.show(try await store.contents(previous), session: previous)
        model.itemID = try XCTUnwrap(model.heads.first?.item)
        try await source.enableSync(incoming, account: "mock")
        let offer = try await source.offer(incoming, account: "mock")
        func importIncoming() async throws -> Box {
            try await store.importCloudBox(id: incoming.box.id, name: incoming.box.name, password: password,
                manifest: offer.manifest, delta: .init(records: offer.pending), account: "mock")
        }
        do {
            _ = try await importIncoming()
            XCTFail("Replaced an existing file")
        } catch VaultError.duplicate {}
        let stillActive = await store.isCurrentSession(previous)
        XCTAssertTrue(stillActive)
        XCTAssertEqual(model.boxes, [previous.box])
        let file = await store.url(previous.box.name)
        try FileManager.default.moveItem(at: file, to: file.appendingPathExtension("detached"))
        let box = try await importIncoming()
        let active = await store.isCurrentSession(previous)
        XCTAssertFalse(active)
        _ = try await model.finishCloudImport(box, from: store)
        XCTAssertEqual(model.boxes, [box])
        XCTAssertEqual(model.selected, box)
        XCTAssertNil(model.session)
        XCTAssertNil(model.itemID)
        XCTAssertTrue(model.heads.isEmpty)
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
        model.unlock(model.unlockSelection, password: VaultStore.debugSamplePassword)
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
        let deadline = SuspendingClock.now.advanced(by: .seconds(10))
        while model.busy && SuspendingClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertFalse(model.busy, "The workspace must release its busy state so the user can retry")
    }

    func testInvalidCloudContainerLeavesLocalVaultAvailable() async throws {
        let (_, store, session) = try await fixture()
        let model = makeWorkspace()

        try await model.loadDirectory(store, cloudContainerID: "iCloud.$(UNRESOLVED_CONTAINER)")

        XCTAssertTrue(model.ready)
        XCTAssertEqual(model.boxes, [session.box])
        XCTAssertEqual(model.selected, session.box)
        XCTAssertNil(model.cloud)
        XCTAssertTrue(model.cloudConfigurationInvalid)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        XCTAssertNil(model.error)
    }

    private func firstSecureField(_ view: NSView) -> NSSecureTextField? {
        if let field = view as? NSSecureTextField { return field }
        for subview in view.subviews {
            if let match = firstSecureField(subview) { return match }
        }
        return nil
    }

    func testCountdownRoundsUpAndSkipsMissedTicksAfterSleep() {
        let start = ContinuousClock.now
        let deadline = start.advanced(by: .milliseconds(44_001))
        XCTAssertEqual(deadline.secondsRemaining(at: start), 45)
        XCTAssertEqual(deadline.secondsRemaining(at: start.advanced(by: .seconds(44))), 1)
        XCTAssertEqual(deadline.secondsRemaining(at: deadline), 0)
        XCTAssertEqual(deadline.secondsRemaining(at: start.advanced(by: .seconds(258))), 0)
    }

    func testApprovalShortcutRecoversAfterOpeningLidWithoutUnlocking() async throws {
        let device = DeviceUnlockOperations(supportsEnvelope: { _, _ in true }, enrollmentState: { nil })
        let (model, store, session) = try await fixture(deviceUnlock: device)
        defer { model.lock() }
        let box = session.box
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: box)
        model.lock()
        model.approvalBiometricStatus = { .unavailable }
        var updates: [ApprovalUnlockShortcut] = []
        let recovered = expectation(description: "Touch ID returned on the existing prompt")
        let observation = Task {
            await model.observeUnlockShortcut(for: box) { shortcut in
                updates.append(shortcut)
                if shortcut == .touchID { recovered.fulfill() }
                model.approvalBiometricStatus = { .available }
            }
        }
        defer { observation.cancel() }
        await fulfillment(of: [recovered], timeout: 5)
        XCTAssertEqual(updates, [.unavailable(try XCTUnwrap(DeviceBiometricsStatus.unavailable.approvalProblem)), .touchID])
        XCTAssertFalse(updates.first?.canUnlock == true)
        XCTAssertTrue(updates.last?.canUnlock == true)
        XCTAssertNil(model.session)
        XCTAssertFalse(model.busy)
    }

    func testCLIUnlockInterruptionKeepsReasonAndAllowsPasswordRetry() async throws {
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in throw LAError(.systemCancel) },
                                            supportsEnvelope: { _, _ in true }, enrollmentState: { nil })
        let audit = try await interruptedCLIUnlock(device) { _, _, client in
            do { _ = try await client.value; XCTFail("Interrupted authentication must stop the request") }
            catch let error as LAError { XCTAssertEqual(error.code, .systemCancel) }
        }
        XCTAssertEqual(audit.map(\.result), [.systemCancelled])
        XCTAssertNil(audit.first?.trace?.decision)
        XCTAssertNil(audit.first?.trace?.grantID)
    }

    func testRejectingCLIUnlockCancelsAuthenticationAndAllowsRetry() async throws {
        let started = XCTestExpectation(description: "Device authentication started")
        let cancelled = XCTestExpectation(description: "Device authentication cancelled")
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in
            started.fulfill()
            do { try await Task.sleep(for: .seconds(10)) }
            catch is CancellationError { cancelled.fulfill(); throw CancellationError() }
            return false
        }, supportsEnvelope: { _, _ in true }, enrollmentState: { nil })
        let audit = try await interruptedCLIUnlock(device) { model, prompt, client in
            await self.fulfillment(of: [started], timeout: 3)
            XCTAssertTrue(model.busy)
            model.answerCLI(prompt, .deny)
            do { _ = try await client.value; XCTFail("Rejected unlock succeeded") }
            catch CLIError.refused {}
            catch { XCTFail("Expected an explicit refusal, got \(error)") }
            await self.fulfillment(of: [cancelled], timeout: 2)
        }
        XCTAssertEqual(audit.map(\.result), [.denied])
    }

    private func interruptedCLIUnlock(_ device: DeviceUnlockOperations,
                                      check: (VaultWorkspace, CLIPrompt, Task<[String: String], Error>) async throws -> Void) async throws -> [CLIAuditEvent] {
        let (model, store, session) = try await fixture(deviceUnlock: device)
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); model.lock(); try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let host = try XCTUnwrap(model.sockets?.cli)
        model.lock()
        let request = RunRequest(vault: session.box.name, set: "Mock", argv: ["/usr/bin/true"],
                                 cwd: "/tmp/mock", directoryID: String(repeating: "a", count: 32))
        let client = Task { try await store.releaseEnvironment(request, host: host) }
        let limit = ContinuousClock.now.advanced(by: .seconds(3))
        while model.cliPrompt == nil && ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(10))
        }
        let prompt = try XCTUnwrap(model.cliPrompt)
        let expiry = try XCTUnwrap(model.approvalDeadlines[prompt.id])
        model.lastActivity = .now - .seconds(model.autoLockMinutes * 60)
        model.submitCLIUnlock(prompt, password: nil, allowMacPassword: false)
        model.tick()
        XCTAssertTrue(model.cliBusy)
        XCTAssertEqual(model.approvalDeadlines[prompt.id], expiry)
        try await check(model, prompt, client)
        XCTAssertFalse(model.busy)
        XCTAssertNil(model.session)
        XCTAssertNil(model.cliPrompt)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        return try await store.cliAudit(XCTUnwrap(model.session))
    }

    func testApprovalPanelsDoNotAcceptAnUnfocusedReturnKey() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        func check<V: View>(_ view: V, file: StaticString = #filePath, line: UInt = #line) throws {
            let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 520, height: 450),
                                styleMask: [.titled], backing: .buffered, defer: false)
            panel.contentViewController = NSHostingController(rootView: view)
            defer { panel.contentViewController = nil }
            panel.layoutIfNeeded()
            panel.contentView?.layoutSubtreeIfNeeded()
            func press(_ key: String, _ code: UInt16) throws -> Bool {
                let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber, context: nil,
                    characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: code))
                return panel.performKeyEquivalent(with: event)
            }
            XCTAssertFalse(try press("\r", 36), file: file, line: line)
            XCTAssertTrue(try press("\u{1b}", 53), file: file, line: line)
        }
        let ssh = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: "Mock",
                                  purpose: .signature(namespace: "git"), fingerprint: "SHA256:mock", requestID: "mock")
        try check(SSHApprovalView(model: model, request: ssh))
        for source in ["zv", "mcp_pair", "mcp_ssh", "mcp_run"] {
            var request = CLIApprovalRequest(id: UUID(), box: session.box, set: "Mock", item: UUID(),
                variables: [], argv: ["/usr/bin/true"], cwd: "/tmp/mock", highRisk: false,
                interpreter: false, source: source, sshKey: nil, afterUnlock: false)
            if source == "mcp_pair" { request.project = MCPProject(directoryID: "1", keys: ["mock"]) }
            try check(CLIPromptView(model: model, prompt: .approve(request)))
        }
    }

    private func mountApprovalSheet<V: View>(_ view: V, passwordField: Bool = false, serviceSize: CGSize? = nil, snapshot: AppLanguage? = nil, variant: String = "ZV_CLI_APPROVAL_SNAPSHOT", file: StaticString = #filePath, line: UInt = #line) {
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentViewController: host)
        defer { window.contentViewController = nil }
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()
        let size = host.view.fittingSize
        XCTAssertGreaterThan(size.width, 0, file: file, line: line)
        if let serviceSize {
            let available = NSScreen.main?.visibleFrame.insetBy(dx: 24, dy: 40).size ?? serviceSize
            XCTAssertEqual(size.width, min(serviceSize.width, available.width), accuracy: 1, file: file, line: line)
            XCTAssertEqual(size.height, min(serviceSize.height, available.height), accuracy: 1, file: file, line: line)
        } else {
            XCTAssertLessThanOrEqual(size.width, 600, file: file, line: line)
            XCTAssertLessThanOrEqual(size.height, 650, file: file, line: line)
        }
        XCTAssertEqual(firstSecureField(host.view) != nil, passwordField, file: file, line: line)
        XCTAssertFalse(window.isVisible, file: file, line: line)
        if let snapshot, let path = ProcessInfo.processInfo.environment[variant],
           let image = host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds) {
            host.view.cacheDisplay(in: host.view.bounds, to: image)
            let url = URL(fileURLWithPath: path.replacingOccurrences(of: "{lang}", with: snapshot.rawValue))
            XCTAssertNoThrow(try image.representation(using: .png, properties: [:])?.write(to: url))
        }
    }
    func testVaultSettingsFitWithBiometricsAndRepairInBothLanguages() {
        _ = NSApplication.shared
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            for repair in [false, true] {
                let name = repair ? String(repeating: "Long mock vault name ", count: 6) : "Mock · Work"
                let box = Box(id: UUID(), name: name)
                let sheet = VaultSettingsSheet(box: box, minutes: .constant(5), busy: false,
                    needsRepair: repair, enrollment: BiometricEnrollment(algorithmIdentifier: "mock", isAvailableOnThisDevice: true),
                    biometricsAvailable: true, autoFillConfigured: !repair,
                    enrolledAlgorithmID: repair ? nil : DeviceEnvelopeAlgorithm.p256.rawValue,
                    algorithms: [.p256], autoFillIssue: nil, action: { _ in }, systemEnabled: language == .zhHans)
                mountApprovalSheet(sheet.environment(\.scenePhase, .inactive).background(Color(nsColor: .windowBackgroundColor)), passwordField: false,
                                   snapshot: language, variant: repair ? "ZV_REPAIR_SETTINGS_SNAPSHOT" : "ZV_VAULT_SETTINGS_SNAPSHOT")
            }
        }
    }

    func testConnectionSetupSectionsWithLocalAgentOnAndOff() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer {
            model.stopSockets()
            model.lock()
            L10n.setOverride(nil)
            try? FileManager.default.removeItem(at: root)
        }
        func render(_ section: DeveloperSettings.Section, state: String) {
            for language in [AppLanguage.en, .zhHans] {
                L10n.setOverride(language)
                let view = DeveloperSettings(model: model, showSSHActivity: {}, section: section)
                    .environment(\.locale, language.locale)
                    .preferredColorScheme(state == "CONFIGURED" ? .dark : .light)
                mountApprovalSheet(view, serviceSize: CGSize(width: 720, height: 650),
                                   snapshot: language, variant: "ZV_SETUP_" + state + "_" + section.rawValue)
            }
        }
        for section in DeveloperSettings.Section.allCases { render(section, state: "OFF") }
        XCTAssertNil(model.sockets)
        model.startSockets(directory: root)
        let agent = try XCTUnwrap(model.sockets)
        for section in DeveloperSettings.Section.allCases { render(section, state: "ON") }
        XCTAssertNil(model.sshIdentityFiles)
        XCTAssertFalse(model.hasSSHKnownHosts)
        let hosts = root.appendingPathComponent("known_hosts")
        try Data("# mock".utf8).write(to: hosts)
        try model.loadSSHKnownHosts(hosts, for: session, agent: agent)
        model.setSSHIdentityFilesEnabled(true)
        render(.ssh, state: "CONFIGURED")
        XCTAssertNotNil(model.sshIdentityFiles)
        XCTAssertTrue(model.hasSSHKnownHosts)
        XCTAssertTrue(model.sockets === agent)
        XCTAssertEqual(model.session, session)
    }

    func testCloudSyncSheetShowsLocalCountsAndLastSuccessAcrossServices() async throws {
        _ = NSApplication.shared
        let (model, store, session) = try await fixture()
        defer { L10n.setOverride(.system); model.lock() }
        L10n.setOverride(.zhHans)
        let other = try await store.createAndUnlock(name: "Mock Drive", password: password)
        model.boxes.append(other.box)
        try await store.enableSync(other, account: "mock", backend: .googleDrive)
        try await store.pauseSync(other.box)
        try await store.enableSync(session, account: "mock")
        let initial = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: initial.manifest, offer: initial, session: session)
        let synced = try await store.syncSummary(session.box)
        let lastSync = try XCTUnwrap(synced?.lastSyncedAt)
        XCTAssertEqual(model.syncPresentation(for: session.box, summary: synced), .synced(lastSync))
        try await store.save(Entry(kind: .secret, title: "mock", secret: "mock"), item: UUID(), parents: [], session: session)
        model.heads = try await store.heads(session)
        await model.refreshCloudDomain(session)
        let current = try XCTUnwrap(model.vaultSyncSummary)
        XCTAssertEqual(current.itemCount, 1)
        XCTAssertEqual(current.lastSyncedAt, synced?.lastSyncedAt)
        XCTAssertEqual(model.vaultSyncPresentation, .pending)
        let paused = try await store.syncSummary(other.box)
        XCTAssertEqual(paused?.enabled, false)
        XCTAssertNil(paused?.lastSyncedAt)
        let local = try await store.createAndUnlock(name: "Mock Local", password: password)
        model.boxes.append(local.box)
        let status = await CloudVaultSummaryList.Status.load(local.box, from: store)
        guard case .unconfigured = status else { return XCTFail("Expected a local-only vault") }
        let list = CloudVaultSummaryList(model: model, statuses: [
            session.box.id: .configured(current), other.box.id: .configured(try XCTUnwrap(paused)), local.box.id: status
        ], openVault: { _ in })
        mountApprovalSheet(Form { list }.formStyle(.grouped).frame(width: 590, height: 260)
            .background(Color(nsColor: .windowBackgroundColor)), snapshot: .zhHans, variant: "ZV_CLOUD_LIST")
        let sheet = CloudSyncSheet(model: model, page: .vault, exportBackup: {}, restoreCopy: {})
        mountApprovalSheet(sheet.background(Color(nsColor: .windowBackgroundColor)),
                           serviceSize: CGSize(width: 700, height: 620), snapshot: .zhHans, variant: "ZV_CLOUD_VAULT")
        model.lock()
        mountApprovalSheet(CloudSyncSheet(model: model, page: .vault, exportBackup: {}, restoreCopy: {}),
                           serviceSize: CGSize(width: 700, height: 620))
    }

    func testDeveloperSheetsFitOffscreenAndOnlyUnlockPromptsMountPasswordFields() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        mountApprovalSheet(DeveloperSettings(model: model, showSSHActivity: {}), serviceSize: CGSize(width: 720, height: 650))
        mountApprovalSheet(CloudSyncSheet(model: model, page: .accounts, exportBackup: {}, restoreCopy: {}).background(Color(nsColor: .windowBackgroundColor)),
                           serviceSize: CGSize(width: 700, height: 620), snapshot: .zhHans, variant: "ZV_CLOUD_ACCOUNTS")
        mountApprovalSheet(SystemEnvironmentSheet(model: model, environmentConfigured: false, enrolledAlgorithmID: nil,
                                     availableAlgorithms: [], onEnrollAutoFill: { _ in }, onDisableAutoFill: {}))
        let ssh = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: "Fixture",
                                  purpose: .signature(namespace: "git"), fingerprint: "SHA256:fixture", requestID: "fixture")
        mountApprovalSheet(SSHApprovalView(model: model, request: ssh))
        var setup = ssh
        setup.requiresBiometricSetup = true
        mountApprovalSheet(SSHApprovalView(model: model, request: setup))
        let longValue = String(repeating: "fixture-segment/", count: 80)
        var pairing = CLIApprovalRequest(id: UUID(), box: session.box, set: "", item: UUID(), variables: [],
                                         argv: [], cwd: longValue, highRisk: false, interpreter: false,
                                         source: "mcp_pair", sshKey: nil, afterUnlock: false)
        pairing.project = MCPProject(directoryID: "1", keys: ["deploy"])
        pairing.bridgePID = 42
        mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(pairing)))
        mountApprovalSheet(AgentSessionsView(access: AccessState(), connectionID: nil, history: { _ in }, refresh: {},
                                             revoke: { _ in }).frame(width: 460))
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            defer { L10n.setOverride(.system) }
            var selection = CLIApprovalRequest(id: UUID(), box: session.box, set: "", item: UUID(),
                variables: [], argv: ["/usr/bin/git", "fetch"], cwd: "/tmp/mock-project", highRisk: false,
                interpreter: false, source: "mcp_ssh", sshKey: "mock-deploy", afterUnlock: false)
            selection.requestPreview = try AccessJSON.approval(selection.argv)
            selection.bridgePID = 42
            mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(selection))
                .background(Color(nsColor: .windowBackgroundColor)), snapshot: language, variant: "ZV_MCP_SSH_SNAPSHOT")
            let names = (1...32).map { "mock-environment-\($0)" }
            var command = CLIApprovalRequest(id: UUID(), box: session.box, set: names.joined(separator: " · "), item: UUID(),
                variables: [], argv: ["/usr/bin/true", longValue], cwd: "/tmp/mock", highRisk: false,
                interpreter: false, source: "mcp_run", sshKey: nil, afterUnlock: false)
            command.requestPreview = try AccessJSON.approval(command.argv)
            command.selectedSets = Dictionary(uniqueKeysWithValues: names.enumerated().map { ($1, ["MOCK_\($0)"]) })
            command.repeatableCommand = true
            mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(command)))
            var existing = CLIApprovalRequest(id: UUID(), box: session.box, set: "Mock", item: UUID(),
                                              variables: ["MODE"], argv: ["/usr/bin/env"], cwd: "/tmp/mock",
                                              highRisk: false, interpreter: true, source: "zv",
                                              sshKey: nil, afterUnlock: true)
            existing.hasMatchingGrant = true
            mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(existing))
                .background(Color(nsColor: .windowBackgroundColor)), snapshot: language, variant: "ZV_EXISTING_GRANT_SNAPSHOT")
            var request = CLIApprovalRequest(id: UUID(), box: session.box, set: "Fixture", item: UUID(),
                variables: ["MODE", "--file-var KEY_FILE=KEY", "--map TOKEN=AUTH", "--clean-env"],
                argv: ["/usr/bin/true", longValue], cwd: "/tmp/fixture", highRisk: true, interpreter: true,
                source: "zv", sshKey: nil, afterUnlock: false)
            mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(request)))
            request.redact = true
            mountApprovalSheet(CLIPromptView(model: model, prompt: .approve(request))
                .background(Color(nsColor: .windowBackgroundColor)), snapshot: language)
        }
        model.lock()
        mountApprovalSheet(SSHApprovalView(model: model, request: ssh), passwordField: true)
        mountApprovalSheet(SSHApprovalView(model: model, request: setup), passwordField: true)
        for status in [DeviceBiometricsStatus.unavailable, .notEnrolled, .lockedOut] {
            model.sshBiometricProblem = status.approvalProblem
            mountApprovalSheet(SSHApprovalView(model: model, request: setup))
            mountApprovalSheet(SSHApprovalView(model: model, request: ssh))
        }
        model.sshBiometricProblem = nil
        mountApprovalSheet(SSHSigningStatus(failure: nil, dismiss: {}))
        mountApprovalSheet(SSHSigningStatus(failure: SSHSigningEvent.Result.systemCancelled.sshFailureMessage, dismiss: {}))
        let unlock = CLIUnlockRequest(id: UUID(), source: "mcp", vault: session.box.name, set: "Fixture", argv0: "list_capabilities", cwd: longValue)
        XCTAssertTrue(CLIPrompt.unlock(unlock, UUID()).isMCP)
        let longSSH = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: longValue,
                                      purpose: .login(user: "fixture", knownHost: longValue),
                                      fingerprint: "SHA256:fixture", requestID: "fixture")
        mountApprovalSheet(SSHApprovalView(model: model, request: longSSH), passwordField: true)
        mountApprovalSheet(CLIPromptView(model: model, prompt: .unlock(unlock, UUID())), passwordField: true)
    }

    func testPasswordFieldMountsAfterLockedVaultSettingsLoad() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        model.lock()
        let root = NSHostingController(rootView: VaultWindow(model: model).environment(\.scenePhase, .active))
        let window = NSWindow(contentViewController: root)
        window.setContentSize(NSSize(width: 1050, height: 640))
        defer { window.contentViewController = nil }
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
        XCTAssertEqual(toolbar.items.filter { $0.label == L("保险箱操作") }.count, 1)
        XCTAssertFalse(toolbar.items.contains { $0.label == L("切换外观") })
        XCTAssertFalse(window.isVisible)
    }

    func testRepairSheetUsesSecureMasterPasswordFieldAndKeepsDamageUntilConfirmation() async throws {
        _ = NSApplication.shared
        let (model, store, session) = try await fixture()
        let db = try Database(await store.url(session.box.name))
        let damaged = Data([0, 1, 2])
        try db.setDeviceAuthorization(damaged)
        let candidate = try await store.localAuthorizationReset(session)
        let preview = try XCTUnwrap(candidate)
        let sheet = LocalAuthorizationRepairView(model: model, session: session, preview: preview) {
            XCTFail("Opening the repair sheet must not submit a reset")
        }
        let root = NSHostingController(rootView: sheet)
        let window = NSWindow(contentViewController: root)
        window.setContentSize(NSSize(width: 440, height: 300))
        defer { window.contentViewController = nil }
        root.view.layoutSubtreeIfNeeded()
        let field = try XCTUnwrap(firstSecureField(root.view))
        XCTAssertEqual(field.contentType, VaultTextContentType.plainText)
        XCTAssertEqual(field.stringValue, "")
        XCTAssertEqual(try db.deviceAuthorization(), damaged)
    }

    func testBackupFileReaderPreservesChunksAndRejectsEmptyAndOversizedFiles() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let data = Data(repeating: 0xAA, count: 256 * 1024) + Data([0x01])
        try data.write(to: url)
        let restored = try await CoordinatedFileRead().read(at: url, as: .backup)
        XCTAssertEqual(restored, data)
        try Data().write(to: url)
        do {
            _ = try await CoordinatedFileRead().read(at: url, as: .backup)
            XCTFail("An empty file must not open the restore form")
        } catch VaultError.invalid {}
        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: UInt64(VaultStore.archiveLimit + 1))
        try handle.close()
        do {
            _ = try await CoordinatedFileRead().read(at: url, as: .backup)
            XCTFail("Oversized backup must be rejected")
        } catch VaultError.backupSizeLimit {}
    }

    func testReopenedRestoreDiscardsQueuedCommitAndAllowsImmediateRetry() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        let data = try await store.export(session, password: password, authorization: .masterPassword(password))
        model.panel = .restore(data, independent: true)
        model.restorePreview = try await store.inspect(data, password: password, asCopy: true)
        let old = try XCTUnwrap(model.presentation)
        model.restoreBackup(for: old, alias: "Discarded", password: password)
        model.panel = .restore(data, independent: true)
        let fresh = try XCTUnwrap(model.presentation)
        try await waitForOperation(model)
        XCTAssertEqual(model.presentation?.id, fresh.id)
        XCTAssertNil(model.error)
        XCTAssertNil(model.restorePreview)
        let boxes = try await store.list()
        XCTAssertFalse(boxes.contains { $0.name == "Discarded" })
        model.restorePreview = try await store.inspect(data, password: password, asCopy: true)
        model.restoreBackup(for: old, alias: "Discarded", password: password)
        XCTAssertFalse(model.busy)
        model.restoreBackup(for: fresh, alias: "Retried", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.selected?.name, "Retried")
        XCTAssertNil(model.presentation)
    }

    func testReopenedPasswordFormDropsQueuedChangeAndLocksAfterSuccessfulRetry() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        model.panel = .password
        model.changePassword(for: try XCTUnwrap(model.presentation), current: password, new: "Discarded mock passphrase")
        model.panel = .password
        try await waitForOperation(model)
        XCTAssertEqual(model.session, session)
        XCTAssertNil(model.error)

        let origin = try XCTUnwrap(model.presentation)
        let updated = "Updated mock vault passphrase"
        model.changePassword(for: origin, current: "incorrect", new: updated)
        try await waitForOperation(model)
        XCTAssertNotNil(model.error)
        XCTAssertEqual(model.presentation?.id, origin.id)
        model.changePassword(for: origin, current: password, new: updated)
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertNil(model.presentation)
        XCTAssertNil(model.error)
        _ = try await store.unlock(session.box, password: updated)
    }

    func testClosingBiometricsFormCancelsPendingEnrollmentAndAllowsRetry() async throws {
        let started = expectation(description: "Waiting for mock device approval")
        let first = OSAllocatedUnfairLock(initialState: true)
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in
            if first.withLock({ flag in defer { flag = false }; return flag }) {
                started.fulfill()
                // Simulate a late approval even when cancellation interrupts the wait.
                try? await Task.sleep(for: .seconds(15))
            }
            return true
        }, wrap: { box, key, _, _, _ in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: key.withUnsafeBytes { Data($0) })
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) },
           supportsEnvelope: { _, _ in true })
        let (model, store, session) = try await fixture(deviceUnlock: device)
        defer { model.lock() }
        model.panel = .biometrics
        model.enableBiometrics(for: try XCTUnwrap(model.presentation), password: password, algorithm: .p256) { _ in
            XCTFail("An abandoned approval cannot update the reopened form")
        }
        await fulfillment(of: [started], timeout: 5)
        model.panel = .biometrics
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        let abandoned = try await store.biometricEnrollment(session.box)
        XCTAssertNil(abandoned)

        var enabled = false
        model.enableBiometrics(for: try XCTUnwrap(model.presentation), password: password, algorithm: .p256) {
            enabled = $0?.isAvailableOnThisDevice == true
        }
        try await waitForOperation(model)
        XCTAssertTrue(enabled)
    }

    func testReopenedBackupIgnoresAbandonedAuthorizationAndLateError() async throws {
        let (model, _, _) = try await fixture()
        defer { model.lock() }
        model.panel = .backup
        model.run(for: try XCTUnwrap(model.presentation)) { _ in
            XCTFail("A discarded export must not request authorization")
            return {}
        }
        model.panel = .backup
        try await waitForOperation(model)
        model.run(for: try XCTUnwrap(model.presentation)) { _ in
            model.panel = .backup
            throw VaultError.authentication
        }
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertNil(model.document)
        XCTAssertNotNil(model.presentation)
    }

    func testRestorePreviewFinishingAfterReopenIsDiscardedAndCanRetry() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        let password = self.password
        let data = try await store.export(session, password: password, authorization: .masterPassword(password))
        model.panel = .restore(data)
        var abandoned: RestorePreview?
        model.updateRestorePreview(for: try XCTUnwrap(model.presentation)) { core in
            let plan = try await core.inspect(data, password: password)
            abandoned = plan
            model.panel = .restore(data, independent: true)
            return plan
        } onSuccess: {
            XCTFail("A closed sheet must not populate its replacement")
        }
        try await waitForOperation(model)
        XCTAssertNil(model.restorePreview)
        let old = try XCTUnwrap(abandoned)
        do {
            _ = try await store.recheckRestore(old)
            XCTFail("The discarded preview must be released")
        } catch VaultError.changed {}
        model.updateRestorePreview(for: try XCTUnwrap(model.presentation)) { core in
            try await core.inspect(data, password: password, asCopy: true)
        } onSuccess: {}
        try await waitForOperation(model)
        XCTAssertEqual(model.restorePreview?.route, .independent)
        XCTAssertNil(model.error)
    }

    func testClosingRestorePanelReleasesOnlyItsOwnPreview() async throws {
        let (model, store, session) = try await fixture()
        let data = try await store.export(session, password: password, authorization: .masterPassword(password))
        model.panel = .restore(data)
        model.restorePreview = try await store.inspect(data, password: password)
        let retry = try await store.inspect(data, password: password, asCopy: true)
        model.panel = nil
        XCTAssertNil(model.restorePreview)
        model.panel = .restore(data, independent: true)
        model.restorePreview = retry
        await Task.yield()
        let current = try await store.recheckRestore(retry)
        XCTAssertEqual(current, retry)
        model.panel = nil
        XCTAssertNil(model.restorePreview)
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while ContinuousClock.now < deadline {
            do { _ = try await store.recheckRestore(retry) }
            catch VaultError.changed { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("Closing the restore form did not release its preview")
    }

    func testChangingVaultWhileOpeningABackupDiscardsTheOldRestoreDestination() async throws {
        let (model, store, _) = try await fixture()
        let other = try await store.create(name: "Other restore fixture", password: password)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes = Data("Synthetic encrypted-file selection".utf8)
        try bytes.write(to: url)
        model.importBackup(at: url, independent: false)
        model.select(other)
        XCTAssertNil(model.panel)
        model.importBackup(at: url, independent: true)
        try await waitForOperation(model)
        guard case let .restore(data, independent) = model.panel else { return XCTFail("Expected the new selection") }
        XCTAssertEqual(model.selected, other)
        XCTAssertEqual(data, bytes)
        XCTAssertTrue(independent)
    }

    func testCancellingAWaitingFileProviderReadLeavesRestoreAvailableForRetry() async throws {
        let (model, _, _) = try await fixture()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data([1, 2, 3]).write(to: url)
        let writerOwnsFile = expectation(description: "File provider holds the selected file")
        let releaseFile = DispatchSemaphore(value: 0)
        let writer = Task.detached {
            var error: NSError?
            NSFileCoordinator().coordinate(writingItemAt: url, options: .forReplacing, error: &error) { _ in
                writerOwnsFile.fulfill()
                XCTAssertEqual(releaseFile.wait(timeout: .now() + 10), .success)
            }
            if let error { throw error }
        }
        await fulfillment(of: [writerOwnsFile], timeout: 5)
        let provider = PausedFileCoordinator()
        provider.resume.signal() // Only the existing writer should hold up this read.
        model.importBackup(at: url, independent: false, reader: CoordinatedFileRead(coordinator: provider))
        await fulfillment(of: [provider.started], timeout: 5)
        XCTAssertTrue(model.readingBackup)
        model.cancelBackupImport()
        XCTAssertFalse(model.busy)
        XCTAssertNil(model.panel)
        XCTAssertNil(model.error)
        let retryURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: retryURL) }
        let retryBytes = Data([4, 5, 6])
        try retryBytes.write(to: retryURL)
        model.importBackup(at: retryURL, independent: true)
        XCTAssertTrue(model.readingBackup)
        try await waitForOperation(model)
        releaseFile.signal()
        try await writer.value
        guard case let .restore(data, independent) = model.panel else { return XCTFail("Expected retry to open the restore form") }
        XCTAssertEqual(data, retryBytes)
        XCTAssertTrue(independent)
        XCTAssertNil(model.error)
    }

    func testBackupPickerIgnoresLateCallbacksAndOnlyConsumesOneResult() throws {
        let epoch = UUID()
        let first = BackupSelection(epoch: epoch, independent: false)
        var pending: BackupSelection? = first
        pending?.presented = false
        let retry = BackupSelection(epoch: epoch, independent: true)
        pending = retry
        XCTAssertNil(BackupSelection.consume(first.id, pending: &pending, epoch: epoch))
        XCTAssertEqual(pending?.id, retry.id)
        pending?.presented = false
        let result = try XCTUnwrap(BackupSelection.consume(retry.id, pending: &pending, epoch: epoch))
        XCTAssertTrue(result.independent)
        XCTAssertNil(BackupSelection.consume(retry.id, pending: &pending, epoch: epoch))
        pending = first
        XCTAssertNil(BackupSelection.consume(first.id, pending: &pending, epoch: UUID()))
        XCTAssertNil(pending)
    }

    func testBackupReadCannotReplaceAnEditorEvenAfterItCloses() async throws {
        let (model, _, _) = try await fixture()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data([1]).write(to: url)
        let provider = PausedFileCoordinator()
        model.importBackup(at: url, independent: false, reader: CoordinatedFileRead(coordinator: provider))
        await fulfillment(of: [provider.hasAccess], timeout: 5)
        model.panel = .edit(UUID(), [])
        XCTAssertFalse(model.readingBackup)
        model.importBackup(at: url, independent: true)
        XCTAssertFalse(model.readingBackup)
        model.panel = nil
        provider.resume.signal()
        await fulfillment(of: [provider.finished], timeout: 5)
        try await waitForOperation(model)
        XCTAssertNil(model.panel)
        XCTAssertNil(model.error)
    }

    func testCancelAfterFileAccessIsGrantedCanRetryBeforeOldReadReturns() async throws {
        let (model, _, _) = try await fixture()
        let first = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let retry = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer {
            try? FileManager.default.removeItem(at: first)
            try? FileManager.default.removeItem(at: retry)
        }
        try Data([1]).write(to: first)
        try Data([2]).write(to: retry)
        let oldProvider = PausedFileCoordinator()
        let newProvider = PausedFileCoordinator()
        model.importBackup(at: first, independent: false, reader: CoordinatedFileRead(coordinator: oldProvider))
        await fulfillment(of: [oldProvider.hasAccess], timeout: 5)
        model.cancelBackupImport()
        XCTAssertFalse(model.busy)
        model.importBackup(at: retry, independent: true, reader: CoordinatedFileRead(coordinator: newProvider))
        await fulfillment(of: [newProvider.hasAccess], timeout: 5)
        oldProvider.resume.signal()
        await fulfillment(of: [oldProvider.finished], timeout: 5)
        XCTAssertTrue(model.readingBackup)
        XCTAssertNil(model.panel)
        XCTAssertNil(model.error)
        newProvider.resume.signal()
        try await waitForOperation(model)
        guard case let .restore(data, independent) = model.panel else { return XCTFail("Expected the second backup") }
        XCTAssertEqual(data, Data([2]))
        XCTAssertTrue(independent)
    }

    func testMasterPasswordErrorThenRetryShowsActualContents() async throws {
        let (model, store, session) = try await fixture()
        try await store.save(Entry(kind: .secret, title: "Test", secret: "Synthetic"), item: UUID(), parents: [], session: session)
        model.lock()
        model.unlock(model.unlockSelection, password: "incorrect")
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertNotNil(model.error)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        XCTAssertEqual(model.heads.first?.value?.title, "Test")
        XCTAssertNil(model.error)
    }

    func testFailedShortcutShowsMasterPasswordAndPermitsUnlock() async throws {
        L10n.setOverride(.en)
        defer { L10n.setOverride(nil) }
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
        model.unlockDevice(model.unlockSelection, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.error, "The password is incorrect or the data failed verification.")
        XCTAssertEqual(gate.page(for: box.id, deviceEnabled: true), .password)

        model.unlock(model.unlockSelection, password: password)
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
        let entry = Entry(kind: .secret, title: "Retry fixture", secret: "Synthetic text")
        try await store.save(entry, item: UUID(), parents: [], session: session)
        model.lock()
        var gate = UnlockGate(checkedBoxID: box.id, biometricsAvailable: true)
        model.unlockDevice(model.unlockSelection, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertNil(model.error)
        XCTAssertEqual(gate.page(for: box.id, deviceEnabled: true), .shortcut)
        model.unlockDevice(model.unlockSelection, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertEqual(attempts.withLock { $0 }, 2)
        XCTAssertEqual(model.session?.box, box)
        XCTAssertEqual(model.heads.compactMap(\.value), [entry])
        XCTAssertNil(model.error)
    }

    func testMnemonicRevealShowsTouchIDGuidanceAndAllowsRetry() async throws {
        let (model, _, _) = try await fixture()
        var status = DeviceBiometricsStatus.unavailable
        let guidance = "查看助记词需要 Touch ID。请打开 Mac 上盖或连接已配对的 Touch ID 键盘，然后重试。"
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

    func testHistoryChoiceCannotFollowSelectionOrReopenedSheetAndCanRetryAfterEdit() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let note = Entry(kind: .secret, title: "First", secret: "mock note")
        try await store.save(note, item: item, parents: [], session: session)
        let initial = try await store.versions(of: item, session: session)
        let original = try XCTUnwrap(initial.first)
        try await store.save(nil, item: item, parents: [original.id], session: session)
        let rows = try await store.versions(of: item, session: session)
        let choice = VersionChoice(original, in: rows)
        model.showHistory(for: item, session: session)
        let old = try XCTUnwrap(model.historyTarget)
        model.itemID = UUID()
        XCTAssertNil(model.historyTarget)
        model.showHistory(for: item, session: session)
        let current = try XCTUnwrap(model.historyTarget)
        let stale = try await model.applyVersion(choice, to: old)
        XCTAssertFalse(stale)
        XCTAssertEqual(model.historyTarget?.id, current.id)
        try await store.save(Entry(kind: .secret, title: "Later", secret: "mock change"),
                             item: item, parents: choice.heads, session: session)
        do {
            _ = try await model.applyVersion(choice, to: current)
            XCTFail("A changed head requires a fresh confirmation")
        } catch VaultError.changed {}
        XCTAssertFalse(model.busy)
        let refreshed = try await store.versions(of: item, session: session)
        XCTAssertEqual(refreshed.count, 3)
        let confirmed = try await model.applyVersion(VersionChoice(original, in: refreshed), to: current)
        XCTAssertTrue(confirmed)
        XCTAssertEqual(model.heads.first?.value, note)
        XCTAssertFalse(model.busy)
    }

    func testHistoryConfirmationCannotReviveAnExpiredSession() async throws {
        let (model, store, session) = try await fixture()
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "First", secret: "mock note"),
                             item: item, parents: [], session: session)
        let rows = try await store.versions(of: item, session: session)
        let original = try XCTUnwrap(rows.first)
        try await store.save(nil, item: item, parents: [original.id], session: session)
        let deleted = try await store.versions(of: item, session: session)
        model.showHistory(for: item, session: session)
        let target = try XCTUnwrap(model.historyTarget)
        model.lastActivity = .now - .seconds(model.autoLockMinutes * 60)
        let applied = try await model.applyVersion(VersionChoice(original, in: deleted), to: target)
        XCTAssertFalse(applied)
        XCTAssertNil(model.historyTarget)
        XCTAssertNil(model.session)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let fresh = try XCTUnwrap(model.session)
        let unchanged = try await store.versions(of: item, session: fresh)
        XCTAssertEqual(unchanged.map(\.id), deleted.map(\.id))
    }

    func testReopeningSameEditorInvalidatesQueuedSaveAndOldForm() async throws {
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        model.panel = .edit(item, [])
        let form = VaultForm(presentation: try XCTUnwrap(model.presentation), model: model,
                             biometricEnrollment: .constant(nil), suggestedTag: nil, mfaContext: nil, onSave: { _ in })
        XCTAssertTrue(form.isCurrent)
        model.runEntryEdit(session: session) { _ in XCTFail("The old draft must not be written") }
        model.panel = .edit(item, [])
        XCTAssertFalse(form.isCurrent)
        try await waitForOperation(model)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertNil(model.error)

        let note = Entry(kind: .secret, title: "Mock", secret: "mock note")
        model.runEntryEdit(session: session) { store in
            try await store.save(note, item: item, parents: [], session: session)
            model.panel = .backup
        } onSuccess: {
            XCTFail("The committed draft must not dismiss the new sheet")
        }
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.map(\.value), [note])
        guard case .backup = model.panel else { return XCTFail("Expected the backup sheet") }
    }

    func testCommittedEditWithFailedRefreshLocksAndReopensExactlyOnce() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let note = Entry(kind: .secret, title: "Mock", secret: "mock note")
        model.panel = .edit(item, [])
        model.runEntryEdit(session: session) { core in
            try await core.save(note, item: item, parents: [], session: session)
            await core.endSession(session)
        } onSuccess: {
            XCTFail("A failed refresh must not select an item in the stale view")
        }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertNil(model.panel)
        XCTAssertNil(model.error)
        XCTAssertEqual(model.toast?.text, L("版本已保存。请重新解锁以读取最新条目。"))
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let reopened = try XCTUnwrap(model.session)
        XCTAssertEqual(model.heads.map(\.value), [note])
        let versions = try await store.versions(of: item, session: reopened)
        XCTAssertEqual(versions.count, 1)
        XCTAssertFalse(model.finishEntryEdit(nil, session: session))
        XCTAssertEqual(model.session, reopened)
    }

    func testRejectedEditKeepsDraftOpenAndCanRetry() async throws {
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let note = Entry(kind: .secret, title: "Mock", secret: "mock retry")
        model.panel = .edit(item, [])
        model.runEntryEdit(session: session) { core in
            try await core.save(note, item: item, parents: [UUID()], session: session)
        } onSuccess: {
            XCTFail("A rejected write must keep the editor open")
        }
        try await waitForOperation(model)
        XCTAssertNotNil(model.error)
        XCTAssertNotNil(model.panel)
        XCTAssertEqual(model.session, session)
        XCTAssertTrue(model.heads.isEmpty)
        model.runEntryEdit(session: session) { core in
            try await core.save(note, item: item, parents: [], session: session)
        } onSuccess: {
            model.panel = nil
        }
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        XCTAssertNil(model.panel)
        XCTAssertEqual(model.heads.map(\.value), [note])
    }

    func testEntryActionsExpireAfterRelockOrRevisionChangeAndFreshDeletionWorks() async throws {
        let (model, store, original) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "First", secret: "mock"), item: item, parents: [], session: original)
        model.show(try await store.contents(original), session: original)
        let revision = try XCTUnwrap(model.heads.first)
        let old = EntryActionTarget(revision, session: original)
        model.lock()
        model.editEntry(old)
        XCTAssertNil(model.panel)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let session = try XCTUnwrap(model.session)
        model.showHistory(for: item, session: original)
        XCTAssertNil(model.historyTarget)
        func assertStale(_ target: EntryActionTarget) {
            model.editEntry(target)
            model.deleteEntry(target)
            model.toggleFavorite(target)
            XCTAssertNil(model.panel)
            XCTAssertFalse(model.busy)
            XCTAssertNil(model.error)
        }
        assertStale(old)
        let fresh = EntryActionTarget(revision, session: session)
        try await store.save(Entry(kind: .secret, title: "Updated", secret: "mock"), item: item,
                             parents: [revision.id], session: session)
        model.show(try await store.contents(session), session: session)
        assertStale(fresh)
        let current = EntryActionTarget(try XCTUnwrap(model.heads.first), session: session)
        model.editEntry(current)
        guard case .edit(let edited, let versions) = model.panel else { return XCTFail("Missing editor") }
        XCTAssertEqual(edited, item)
        XCTAssertEqual(versions.first?.value?.title, "Updated")
        model.panel = nil
        model.deleteEntry(current)
        try await waitForOperation(model)
        let rows = try await store.versions(of: item, session: session)
        XCTAssertEqual(rows.count, 3)
        XCTAssertTrue(rows.contains { $0.isDeleted })
        XCTAssertTrue(model.groups.isEmpty)
    }

    func testConflictEditorRequiresAllCurrentBranchesAndOpensTheChosenOneFirst() async throws {
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let first = Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .secret, title: "A", secret: "mock"))
        let second = Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .secret, title: "B", secret: "mock"))
        let deletion = Revision(id: UUID(), item: item, parents: [], value: nil)
        model.heads = [first, deletion, second]
        model.editEntry(EntryActionTarget(first, session: session))
        XCTAssertNil(model.panel)
        let target = EntryActionTarget(second, session: session, among: [second, deletion, first])
        model.toggleFavorite(target)
        model.deleteEntry(target)
        XCTAssertFalse(model.busy)
        model.editEntry(target)
        guard case .edit(_, let versions) = model.panel else { return XCTFail("Missing conflict editor") }
        XCTAssertEqual(versions.first, second)
        XCTAssertEqual(Set(versions.map(\.id)), target.heads)
        model.panel = nil
        model.lastActivity = .now - .seconds(model.autoLockMinutes * 60)
        model.editEntry(target)
        XCTAssertNil(model.panel)
        XCTAssertNil(model.session)
    }

    func testDetailAccessDropsLateVerificationAndAllowsFreshRetry() async throws {
        let (model, store, session) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        try await store.save(Entry(kind: .hardware, title: "Mock device", secret: ""), item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.itemID = item
        let target = EntryActionTarget(try XCTUnwrap(model.heads.first), session: session)
        var access = DetailAccess()
        access.transition(to: .active)
        let left = try XCTUnwrap(access.begin(in: model.detailID))
        access.transition(to: .background)
        access.transition(to: .active)
        XCTAssertFalse(access.consume(left, target: target, model: model))
        let stale = try XCTUnwrap(access.begin(in: model.detailID))
        access.invalidate()
        let retry = try XCTUnwrap(access.begin(in: model.detailID))
        access.transition(to: .inactive)
        access.transition(to: .active)
        XCTAssertFalse(access.consume(stale, target: target, model: model))
        XCTAssertTrue(access.consume(retry, target: target, model: model))
        XCTAssertFalse(access.consume(retry, target: target, model: model))
        let changed = try XCTUnwrap(access.begin(in: model.detailID))
        model.itemID = nil
        XCTAssertFalse(access.consume(changed, target: target, model: model))
        model.itemID = item
        let locked = try XCTUnwrap(access.begin(in: model.detailID))
        model.lock()
        XCTAssertFalse(access.consume(locked, target: target, model: model))
    }

    func testDetailPreviewExpiresEvenBeforeTimerRuns() {
        var access = DetailAccess()
        access.transition(to: .active)
        let now = ContinuousClock.now
        access.show(privateKey: "mock", at: now)
        XCTAssertTrue(access.visible(at: now + .seconds(19)))
        XCTAssertFalse(access.visible(at: now + .seconds(20)))
        access.transition(to: .inactive)
        XCTAssertNil(access.privateKey)
        access.transition(to: .active)
        XCTAssertFalse(access.visible(at: now + .seconds(1)))
    }

    func testCredentialRevealIsBoundToCurrentDetailAndExpires() async throws {
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        let row = Revision(id: UUID(), item: UUID(), parents: [],
                           value: Entry(kind: .login, title: "Mock", secret: "mock password"))
        let other = Revision(id: UUID(), item: UUID(), parents: [], value: row.value)
        let conflict = Revision(id: UUID(), item: row.item, parents: [], value: nil)
        let replaced = Revision(id: row.id, item: row.item, parents: [],
                                value: Entry(kind: .login, title: "Mock", secret: "replacement"))
        model.itemID = row.item
        model.heads = [row]
        let now = ContinuousClock.now
        func reveal(_ id: UUID, _ phase: ScenePhase = .active) -> CredentialReveal? {
            CredentialReveal(revision: row, detailID: id, model: model, phase: phase, now: now)
        }
        XCTAssertNil(reveal(model.detailID, .inactive))
        let first = try XCTUnwrap(reveal(model.detailID))
        model.heads = [other, row]
        XCTAssertTrue(first.visible(row.id, in: model.detailID, at: now + .seconds(19)))
        XCTAssertFalse(first.visible(row.id, in: model.detailID, at: now + .seconds(20)))
        XCTAssertFalse(first.visible(other.id, in: model.detailID, at: now))
        model.heads = [row, conflict]
        XCTAssertFalse(first.visible(row.id, in: model.detailID))
        XCTAssertNil(reveal(first.detailID))
        // A user can still inspect a specific branch to resolve a conflict.
        let branch = try XCTUnwrap(reveal(model.detailID))
        model.heads = [row]
        XCTAssertNil(reveal(branch.detailID))
        let original = model.detailID
        model.heads = [replaced]
        XCTAssertNil(reveal(original))
        XCTAssertNil(reveal(model.detailID))
        model.heads = [row]
        let token = Revision(id: UUID(), item: row.item, parents: [],
                             value: Entry(kind: .secret, title: "Mock", secret: "mock token"))
        model.heads = [token]
        let shown = try XCTUnwrap(CredentialReveal(revision: token, detailID: model.detailID, model: model, phase: .active))
        model.showHistory(for: token.item, session: session)
        XCTAssertFalse(shown.visible(token.id, in: model.detailID))
        model.historyTarget = nil
        model.heads = [row]
        let beforeEdit = model.detailID
        model.panel = .edit(row.item, [row])
        XCTAssertNil(reveal(model.detailID))
        model.panel = nil
        XCTAssertNil(reveal(beforeEdit))
        let beforeLock = model.detailID
        model.lock()
        XCTAssertNil(reveal(beforeLock))
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        model.heads = [row]
        model.itemID = row.item
        XCTAssertNil(reveal(beforeLock))
        XCTAssertNotNil(reveal(model.detailID))
    }

    func testPendingRevealCannotFollowAReopenedDetail() async throws {
        let (model, _, session) = try await fixture()
        defer { model.lock() }
        let row = Revision(id: UUID(), item: UUID(), parents: [], value: Entry(kind: .hardware, title: "Mock", secret: "mock"))
        model.heads = [row]
        model.itemID = row.item
        let target = EntryActionTarget(row, session: session)
        var access = DetailAccess()
        access.transition(to: .active)
        let pending = try XCTUnwrap(access.begin(in: model.detailID))
        model.itemID = nil
        model.itemID = row.item
        XCTAssertFalse(access.consume(pending, target: target, model: model))
        let retry = try XCTUnwrap(access.begin(in: model.detailID))
        XCTAssertTrue(access.consume(retry, target: target, model: model))
    }


    func testProtectedEditorCannotReplaceAnotherFormWhileAwaitingAuthentication() async throws {
        let started = expectation(description: "Mock verification started")
        let resume = AsyncStream<Void>.makeStream()
        let key = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
        let device = DeviceUnlockOperations(unwrap: { _, _, _, _ in
            started.fulfill()
            for await _ in resume.stream { break }
            return key.withLock { $0 }
        })
        let (model, store, session) = try await fixture(deviceUnlock: device)
        defer { model.lock(); resume.continuation.finish() }
        let material = try await store.key(session)
        key.withLock { $0 = material }
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        let item = UUID()
        try await store.save(Entry(kind: .hardware, title: "Mock device", secret: ""), item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.itemID = item
        let target = EntryActionTarget(try XCTUnwrap(model.heads.first), session: session)
        model.editEntry(target)
        await fulfillment(of: [started], timeout: 3)
        model.panel = .create
        let newer = try XCTUnwrap(model.presentation)
        resume.continuation.finish()
        try await waitForOperation(model)
        XCTAssertEqual(model.presentation?.id, newer.id)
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
        XCTAssertNotNil(model.passwordFindings[first.id])
        model.toggleFavorite(EntryActionTarget(first, session: session))
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.first?.value?.isFavorite, true)
        model.syncState = .error(message: "Prior session")
        model.lock()
        XCTAssertTrue(model.availableTags.isEmpty)
        XCTAssertTrue(model.passwordFindings.isEmpty)
        XCTAssertEqual(model.syncState, .idle)
        XCTAssertFalse(model.cloudDomainEnabled)
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let restored = try XCTUnwrap(model.heads.first)
        XCTAssertTrue(restored.value?.isFavorite == true)
        model.toggleFavorite(EntryActionTarget(restored, session: try XCTUnwrap(model.session)))
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.first?.value?.isFavorite, false)
    }

    func testFirstActivityAtDeadlineCannotReviveExpiredSession() async throws {
        let (model, _, session) = try await fixture()
        let interval = Duration.seconds(model.autoLockMinutes * 60)
        let now = ContinuousClock.now
        model.lastActivity = now - interval + .seconds(1)
        XCTAssertTrue(model.recordActivity(at: now))
        XCTAssertEqual(model.session, session)
        XCTAssertFalse(model.recordActivity(at: now + interval))
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
    }

    func testWorkspaceAutoLocksAnExpiredSessionWithoutAWindow() async throws {
        let (model, store, initial) = try await fixture()
        model.lock()
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let session = try XCTUnwrap(model.session)
        XCTAssertEqual(session.box, initial.box)

        XCTAssertGreaterThan(session.remainingLockFraction, 0)
        XCTAssertLessThanOrEqual(session.remainingLockFraction, 1)
        // The SSH approval panel also installs its session through show(_:session:).
        model.lastActivity = ContinuousClock.now - .seconds(model.autoLockMinutes * 60)
        // Only the test watchdog pauses during system sleep. Expiration still uses wall time.
        let deadline = SuspendingClock.now.advanced(by: .seconds(7))
        while model.session != nil && SuspendingClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNil(model.session, "An expired session must lock even when there is no workspace window")
        guard model.session == nil else { return }
        while (try? await store.heads(session)) != nil && SuspendingClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        do {
            _ = try await store.heads(session)
            XCTFail("Automatic locking must revoke the core session")
        } catch VaultError.locked {}
        XCTAssertEqual(session.remainingLockFraction, 0)
    }

    func testRestoringIntoAnotherVaultKeepsGlobalAgentWithoutPreviousSession() async throws {
        let (model, store, source) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets, model.error ?? "")
        defer { sockets.stop() }

        let other = try await store.createAndUnlock(name: "Mock other", password: password)
        let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
        let preview = try await store.inspect(backup, password: password, asCopy: true)
        model.panel = .restore(backup, independent: true)
        model.restorePreview = preview
        model.restoreBackup(for: try XCTUnwrap(model.presentation), alias: "Restored fixture", password: password)
        try await waitForOperation(model)

        XCTAssertNil(model.error)
        XCTAssertEqual(model.selected?.name, "Restored fixture")
        XCTAssertNotEqual(model.selected?.id, source.box.id)
        XCTAssertNil(model.session)
        XCTAssertTrue(model.sockets === sockets)
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockets.agentURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockets.cliURL.path))
        let current = await sockets.cli.session()
        XCTAssertNil(current)
        _ = try await store.heads(other)
    }

    @MainActor
    func testColdLaunchOpensRequestedWindowAfterSceneIsReady() async {
        let delegate = VaultAppDelegate()
        let opened = expectation(description: "Window opened after scene registration")
        delegate.requestMainWindow()
        delegate.requestMainWindow()
        var opens = 0
        delegate.openMainWindow = { opens += 1; opened.fulfill() }
        await fulfillment(of: [opened], timeout: 2)
        delegate.openMainWindow = { opens += 1 }
        XCTAssertEqual(opens, 1)
        delegate.requestMainWindow()
        XCTAssertEqual(opens, 2)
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

    func testKnownHostsSelectionExpiresOnAgentRestartAndLock() async throws {
        let (model, _, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let first = try XCTUnwrap(model.sockets)
        let url = root.appendingPathComponent("known_hosts")
        try Data("# synthetic fixture".utf8).write(to: url)
        try model.loadSSHKnownHosts(url, for: session, agent: first)
        XCTAssertTrue(model.hasSSHKnownHosts)
        model.stopSockets()
        model.startSockets(directory: root)
        let second = try XCTUnwrap(model.sockets)
        XCTAssertThrowsError(try model.loadSSHKnownHosts(url, for: session, agent: first))
        model.lock()
        XCTAssertThrowsError(try model.loadSSHKnownHosts(url, for: session, agent: second))
        XCTAssertFalse(model.hasSSHKnownHosts)
    }

    func testSSHBiometricFailuresHaveDistinctReasons() {
        let cases: [(LAError.Code, SSHSigningEvent.Result)] = [
            (.userCancel, .cancelled), (.appCancel, .appCancelled), (.systemCancel, .systemCancelled),
            (.biometryLockout, .biometryLocked), (.biometryNotAvailable, .biometryUnavailable),
            (.biometryNotEnrolled, .biometryNotEnrolled)
        ]
        for (code, result) in cases {
            XCTAssertEqual(SSHSigningEvent.Result(error: LAError(code)), result)
            XCTAssertFalse(result.sshFailureMessage.isEmpty)
        }
        XCTAssertEqual(Set(cases.map { $0.1.sshLabel }).count, cases.count)
    }

    func testSSHEnrollmentEndsRequestAndRetryNeedsFreshApproval() async throws {
        let interrupt = OSAllocatedUnfairLock(initialState: false)
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in
            if interrupt.withLock({ $0 }) { throw LAError(.systemCancel) }
            return true
        }, wrap: { box, key, _, _, _ in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: key.withUnsafeBytes { Data($0) })
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) },
           supportsEnvelope: { _, _ in true })
        let (model, store, session) = try await fixture(deviceUnlock: device)
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let secret = try SSHIdentity.generate(.ed25519)
        let publicKey = try SSHIdentity(secret).authorizedKey
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Fixture", secret: secret), item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets)
        defer { sockets.stop() }
        var opened = 0
        model.openSSHSetupWindow = { opened += 1 }
        for expected in [SSHSigningEvent.Result.enrollmentRequired, .systemCancelled, .signed] {
            let needsSetup = expected == .enrollmentRequired
            interrupt.withLock { $0 = expected == .systemCancelled }
            let client = Task { try await sockets.testSignature(publicKey: publicKey) }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while model.sshRequests.isEmpty && ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(5))
            }
            let request = try XCTUnwrap(model.sshRequests.first)
            XCTAssertEqual(request.requiresBiometricSetup, needsSetup)
            XCTAssertTrue(request.requiresBiometrics)
            model.approvalBiometricStatus = { .unavailable }
            model.presentSSHRequest(request)
            XCTAssertNotNil(model.sshBiometricProblem)
            let originalDeadline = try XCTUnwrap(model.approvalDeadlines[request.id])
            model.approvalBiometricStatus = { .available }
            if expected == .signed {
                // Opening the lid should restore the existing prompt without approving it.
                let recoveryDeadline = ContinuousClock.now.advanced(by: .seconds(5))
                while model.sshBiometricProblem != nil && ContinuousClock.now < recoveryDeadline {
                    try await Task.sleep(for: .milliseconds(50))
                }
                XCTAssertEqual(model.sshPresentedID, request.id)
                XCTAssertFalse(model.approvingSSH)
                XCTAssertEqual(model.approvalDeadlines[request.id], originalDeadline)
            } else {
                model.checkSSHBiometrics(request)
            }
            XCTAssertNil(model.sshBiometricProblem)
            model.approvalBiometricStatus = { .lockedOut }
            model.submitSSHRequest(request, password: nil, allowMacPassword: true)
            XCTAssertFalse(model.approvingSSH)
            XCTAssertEqual(model.sshBiometricProblem, DeviceBiometricsStatus.lockedOut.approvalProblem)
            XCTAssertEqual(model.approvalDeadlines[request.id], originalDeadline)
            model.approvalBiometricStatus = { .available }
            model.submitSSHRequest(request, password: nil, allowMacPassword: false)
            if needsSetup {
                do { try await client.value; XCTFail("Setup must not authorize signing") } catch AssetError.signatureTest {}
                XCTAssertEqual(model.sshSetupSession, session)
                model.sshSetupSession = nil
                try await store.enableBiometrics(session, password: password)
            } else if expected == .systemCancelled {
                do { try await client.value; XCTFail("An interrupted prompt must not sign") } catch AssetError.signatureTest {}
                XCTAssertNil(model.sshSigningID)
                let status = NSApplication.shared.windows.compactMap {
                    $0.isVisible ? ($0.contentViewController as? NSHostingController<SSHSigningStatus>) : nil
                }.first
                XCTAssertEqual(status?.rootView.failure, expected.sshFailureMessage)
            } else {
                try await client.value
                XCTAssertNil(model.sshSetupSession)
            }
            XCTAssertEqual(opened, 1)
            XCTAssertTrue(model.sshRequests.isEmpty)
        }
        let events = try await store.sshAudit(session, item: item)
        XCTAssertEqual(events.map(\.result), [.signed, .systemCancelled, .enrollmentRequired])
        XCTAssertEqual(events.map { $0.trace?.decision }, [.approved, .approved, nil])
    }

    private func narrowAccess(_ model: VaultWorkspace, session: Session, target: AccessTarget?) -> NSWindow {
        // Unhosted XCTest can receive keyboard focus without activating a regular application.
        let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 420, height: 650),
                             styleMask: [.titled, .nonactivatingPanel], backing: .buffered, defer: false)
        window.alphaValue = 0
        window.ignoresMouseEvents = true
        window.contentView = NSHostingView(rootView: AccessWorkspace(model: model, session: session,
            target: target, cleared: .constant(false), back: {}, setup: {}, history: { _ in }))
        window.orderFront(nil)
        addTeardownBlock { @MainActor in
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
            window.orderOut(nil)
            window.contentView = nil
        }
        return window
    }

    private func refreshAccess(_ window: NSWindow, revoke: Bool = false) throws -> Bool {
        let key = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero,
            modifierFlags: revoke ? [.command, .option] : .command, timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber, context: nil, characters: "r", charactersIgnoringModifiers: "r",
            isARepeat: false, keyCode: 15))
        return window.performKeyEquivalent(with: key)
    }

    func testNarrowAccessRevokesOnlyTargetMCPCommandAndKeepsBothConnections() async throws {
        _ = NSApplication.shared
        let deviceKey = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true },
            unwrap: { _, _, _, _ in deviceKey.withLock { $0 } }, supportsEnvelope: { _, _ in true })
        let (model, store, session) = try await fixture(deviceUnlock: device)
        defer { model.lock() }
        let key = try await store.key(session)
        deviceKey.withLock { $0 = key }
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        try await store.save(Entry(kind: .environment, title: "mock", secret: "TOKEN=mock-value"),
                             item: UUID(), parents: [], session: session)
        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked },
                           approve: { $0.source == "mcp_pair" ? .pair : .session })
        let project = MCPProject(directoryID: "123", keys: [], credentials: ["mock": ["TOKEN"]], clean: false)
        var connections = [UUID]()
        for pid: Int32 in [42, 43] {
            let lease = UUID().uuidString
            let request = RunRequest(vault: session.box.name, cwd: "/tmp/mock", op: "lease",
                                     source: "mcp", lease: lease, project: project)
            let pair = try await store.pairMCP(request, pid: pid, host: host)
            connections.append(pair.id)
            var command = RunRequest(vault: session.box.name, argv: ["/usr/bin/git", "--version"],
                                     cwd: request.cwd, op: "execute", source: "mcp", lease: lease, project: project)
            command.execution = MCPExecution(sets: ["mock"], environment: [], identity: String(repeating: "a", count: 64))
            let permit = try await store.prepareMCPCommand(command, pair: pair, host: host)
            try await store.finishMCPCommand(permit, result: MCPCommandResult(exitCode: 0, outputWithheld: true, error: nil))
        }
        let grants = try await store.activeGrants(session)
        XCTAssertEqual(grants.count, 2)
        let target = try XCTUnwrap(grants.first { $0.connectionID == connections[1] })
        let retained = try XCTUnwrap(grants.first { $0.connectionID == connections[0] })
        XCTAssertEqual(grants.filter(AccessTarget.connection(connections[1]).matches), [target])
        XCTAssertTrue(target.revocationSummary.contains("PID 43"))
        XCTAssertFalse(target.revocationSummary.contains("PID 42"))
        let window = narrowAccess(model, session: session, target: .grant(target.id))
        let deadline = ContinuousClock.now + .seconds(5)
        while !(try refreshAccess(window, revoke: true)) {
            guard ContinuousClock.now < deadline else { return XCTFail("Missing command grant shortcut") }
            try await Task.sleep(for: .milliseconds(30))
        }
        while window.attachedSheet == nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(window.contentView?.bounds.width, 420)
        func revokeButton(_ view: NSView) -> NSButton? {
            if let button = view as? NSButton, button.title == L("撤销") { return button }
            return view.subviews.lazy.compactMap(revokeButton).first
        }
        let sheet = try XCTUnwrap(window.attachedSheet?.contentView)
        try XCTUnwrap(revokeButton(sheet)).performClick(nil)
        var remaining = try await store.activeGrants(session)
        while remaining.count == 2 && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
            remaining = try await store.activeGrants(session)
        }
        XCTAssertEqual(remaining, [retained])
        let status = try await store.mcpStatus(session)
        XCTAssertEqual(Set(status.connections.map(\.id)), Set(connections))
        let audit = try await store.cliAudit(session)
        XCTAssertEqual(audit.first { $0.result == .revoked }?.trace?.grantID, target.id)
    }

    func testConcurrentSSHRequestsReuseInboxAndClearOnDisconnectAndSwitch() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let other = try await store.create(name: "Other", password: password)
        let secret = try SSHIdentity.generate(.ed25519)
        let key = try SSHIdentity(secret).authorizedKey
        try await store.save(Entry(kind: .ssh, title: "Synthetic", secret: secret), item: UUID(), parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets)
        defer { sockets.stop() }
        // An agent packet can arrive before the periodic idle timer has fired.
        model.lastActivity = ContinuousClock.now - .seconds(model.autoLockMinutes * 60)
        do {
            try await sockets.testSignature(publicKey: key)
            XCTFail("The expired session must not authorize the client")
        } catch AssetError.signatureTest {}
        XCTAssertNil(model.session)
        XCTAssertEqual(model.pendingApprovalCount, 0)
        func waitForCount(_ count: Int) async throws {
            let limit = ContinuousClock.now.advanced(by: .seconds(5))
            while model.pendingApprovalCount != count && ContinuousClock.now < limit {
                try await Task.sleep(for: .milliseconds(10))
            }
            XCTAssertEqual(model.pendingApprovalCount, count)
        }
        let clients = (0..<2).map { _ in Task { try await sockets.testSignature(publicKey: key) } }
        try await waitForCount(2)
        let requests = model.sshRequests
        XCTAssertEqual(Set(requests.map(\.id)).count, 2)
        for request in requests {
            XCTAssertTrue(request.requestReference.hasPrefix(request.id.uuidString.prefix(8)))
        }
        model.showApprovalInbox()
        let inbox = try XCTUnwrap(NSApp.windows.first { $0.title == L("ZeroVault · 待审批") && $0.isVisible })
        model.showApprovalInbox()
        XCTAssertTrue(inbox.isVisible)
        model.presentSSHRequest(try XCTUnwrap(requests.first))
        model.presentSSHRequest(try XCTUnwrap(requests.last))
        XCTAssertEqual(model.sshPresentedID, requests.first?.id)
        func requestCLIUnlock() async throws {
            _ = try await store.describeCapabilities(vault: session.box.name, set: nil, host: sockets.cli)
        }
        let access = narrowAccess(model, session: session, target: nil)
        access.makeKeyAndOrderFront(nil)
        access.makeKey()
        XCTAssertTrue(access.makeFirstResponder(access.contentView))
        try await Task.sleep(for: .milliseconds(100))
        let focused = try XCTUnwrap(access.firstResponder)
        XCTAssertTrue(focused === access.contentView)
        XCTAssertTrue(access.isKeyWindow)
        XCTAssertTrue(try refreshAccess(access))
        let cli = Task { try await requestCLIUnlock() }
        try await waitForCount(3)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertTrue(access.isKeyWindow)
        XCTAssertTrue(access.firstResponder === focused)
        XCTAssertTrue(try refreshAccess(access))
        let prompt = try XCTUnwrap(model.cliPrompt)
        XCTAssertFalse(NSApp.windows.contains { $0.title == L("zv 请求") && $0.isVisible })
        XCTAssertEqual(model.sshPresentedID, requests.first?.id)
        XCTAssertEqual(model.approvalDeadlines.count, 3)
        do { _ = try await requestCLIUnlock(); XCTFail("Unexpected second unlock") }
        catch ApprovalError.queueFull {}
        XCTAssertEqual(model.cliPrompt?.id, prompt.id)
        model.focusCLI(prompt)
        XCTAssertTrue(NSApp.windows.contains { $0.title == L("zv 请求") && $0.isVisible })
        model.answerCLI(prompt, .deny)
        do { _ = try await cli.value; XCTFail() } catch CLIError.refused {}
        XCTAssertEqual(model.approvalDeadlines.count, 2)
        XCTAssertEqual(model.sshPresentedID, requests.first?.id)

        // Focusing an expired prompt after waking must not reopen its password field.
        let late = Task { try await requestCLIUnlock() }
        try await waitForCount(3)
        let retryPrompt = try XCTUnwrap(model.cliPrompt)
        model.focusCLI(prompt)
        XCTAssertEqual(model.cliPrompt?.id, retryPrompt.id)
        access.makeKeyAndOrderFront(nil)
        access.makeKey()
        XCTAssertTrue(access.makeFirstResponder(focused))
        XCTAssertTrue(access.isKeyWindow)
        model.focusCLI(retryPrompt, at: try XCTUnwrap(model.approvalDeadlines[retryPrompt.id]))
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertTrue(access.isKeyWindow)
        XCTAssertTrue(access.firstResponder === focused)
        XCTAssertTrue(try refreshAccess(access))
        guard model.cliPrompt == nil else {
            late.cancel()
            return XCTFail("Expired CLI prompt remained active")
        }
        do { _ = try await late.value; XCTFail() } catch CLIError.timedOut {}
        XCTAssertEqual(model.approvalDeadlines.count, 2)
        XCTAssertEqual(model.sshPresentedID, requests.first?.id)
        sockets.disconnectClients()
        try await waitForCount(0)
        for client in clients {
            do { try await client.value; XCTFail() } catch AssetError.signatureTest {}
        }
        XCTAssertFalse(inbox.isVisible)
        XCTAssertNil(model.sshPresentedID)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        let retry = Task { try await sockets.testSignature(publicKey: key) }
        try await waitForCount(1)
        model.rejectSSHRequest(try XCTUnwrap(requests.first))
        XCTAssertEqual(model.pendingApprovalCount, 1)
        model.select(other)
        XCTAssertEqual(model.pendingApprovalCount, 0)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        XCTAssertTrue(model.sockets === sockets)
        do { try await retry.value; XCTFail() } catch AssetError.signatureTest {}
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

        model.lockCurrent()
        XCTAssertTrue(model.sockets === sockets)
        XCTAssertTrue(FileManager.default.fileExists(atPath: files.publicKey.path))
        let client = Task { try await sockets.testSignature(publicKey: publicKey) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while model.sshRequests.isEmpty && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        let request = try XCTUnwrap(model.sshRequests.first)
        XCTAssertEqual(request.box, session.box)
        XCTAssertTrue(request.requiresBiometricSetup)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.pendingApprovalCount, 1)
        let expiry = try XCTUnwrap(model.approvalDeadlines[request.id])
        XCTAssertNil(model.sshPresentedID)
        func visibleInbox() -> NSWindow? {
            NSApplication.shared.windows.first { $0.title == L("ZeroVault · 待审批") && $0.isVisible }
        }
        let reminder = try XCTUnwrap(visibleInbox())
        XCTAssertTrue(reminder.styleMask.contains(.nonactivatingPanel))
        XCTAssertFalse(reminder.isKeyWindow)
        model.hideApprovalInbox()
        XCTAssertNil(visibleInbox())
        XCTAssertEqual(model.approvalDeadlines[request.id], expiry)
        model.showApprovalInbox()
        XCTAssertNil(visibleInbox())
        XCTAssertEqual(model.sshPresentedID, request.id)
        let panel = try XCTUnwrap(NSApp.windows.first { $0.title == L("SSH 签名请求") && $0.isVisible })
        model.showApprovalInbox()
        model.presentSSHRequest(request)
        XCTAssertEqual(NSApp.windows.filter { $0.title == L("SSH 签名请求") && $0.isVisible }, [panel])
        XCTAssertEqual(model.approvalDeadlines[request.id], expiry)
        XCTAssertEqual(model.pendingApprovalCount, 1)
        model.approvalBiometricStatus = { .available }
        model.lastActivity = .now - .seconds(model.autoLockMinutes * 60)
        model.submitSSHRequest(request, password: password, allowMacPassword: false)
        model.tick()
        XCTAssertTrue(model.approvingSSH)
        XCTAssertEqual(model.approvalDeadlines[request.id], expiry)
        let escape = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber, context: nil,
            characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: false, keyCode: 53))
        XCTAssertTrue(panel.performKeyEquivalent(with: escape))
        XCTAssertEqual(model.pendingApprovalCount, 0)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        XCTAssertNil(visibleInbox())
        do {
            try await client.value
            XCTFail("The original SSH client must receive failure")
        } catch AssetError.signatureTest {}
        XCTAssertTrue(model.sshRequests.isEmpty)

        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let active = try XCTUnwrap(model.session)
        let events = try await store.sshAudit(active, item: item)
        XCTAssertEqual(events.first?.requestReference, request.requestReference)
        XCTAssertEqual(events.map(\.result), [.refused])
        XCTAssertEqual(model.sshIdentityFiles?[item]?.publicKey, files.publicKey)

        // A dismissal can reach the main actor before the timeout task after wake.
        let late = Task { try await sockets.testSignature(publicKey: publicKey) }
        let limit = ContinuousClock.now.advanced(by: .seconds(5))
        while model.sshRequests.isEmpty && ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(5))
        }
        let expired = try XCTUnwrap(model.sshRequests.first)
        model.rejectSSHRequest(expired, at: try XCTUnwrap(model.approvalDeadlines[expired.id]))
        do { try await late.value; XCTFail("Expired request succeeded") } catch AssetError.signatureTest {}
        let afterTimeout = try await store.sshAudit(active, item: item)
        XCTAssertEqual(afterTimeout.map(\.result), [.timedOut, .refused])
        XCTAssertTrue(model.approvalDeadlines.isEmpty)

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

    func testSSHApprovalDropsPasswordFieldWhenAnotherWindowUnlocks() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        model.lock()
        let request = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: "Mock",
            purpose: .signature(namespace: "git"), fingerprint: "SHA256:mock", requestID: "mock")
        let host = NSHostingController(rootView: SSHApprovalView(model: model, request: request))
        let window = NSWindow(contentViewController: host)
        defer { window.contentViewController = nil; model.lock() }
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()
        let field = try XCTUnwrap(firstSecureField(host.view))
        field.stringValue = "mock unfinished password"
        field.delegate?.controlTextDidChange?(Notification(name: NSControl.textDidChangeNotification, object: field))
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.session?.box, session.box)
        let deadline = ContinuousClock.now + .seconds(2)
        while firstSecureField(host.view) != nil && ContinuousClock.now < deadline {
            host.view.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertNil(firstSecureField(host.view))
        model.lock()
        let retry = ContinuousClock.now + .seconds(2)
        while firstSecureField(host.view) == nil && ContinuousClock.now < retry {
            host.view.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(try XCTUnwrap(firstSecureField(host.view)).stringValue, "")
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

extension WorkspaceIntegrationTests {
    func testSSHFileImportRejectsLateResultsAfterRetryReopenAndLock() async throws {
        let (model, _, _) = try await fixture()
        let panel = VaultPanel.edit(UUID(), [])
        model.panel = panel
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let key = try SSHIdentity.generate(.ed25519)
        try Data(key.utf8).write(to: url)
        func request() throws -> SSHFileImport {
            SSHFileImport(url: url, target: .privateKey, presentationID: try XCTUnwrap(model.presentation?.id))
        }
        for transition in ["retry", "reopen", "lock"] {
            let original = try request()
            var pending: SSHFileImport? = original
            XCTAssertTrue(original.isCurrent(pending, in: model))
            let provider = PausedFileCoordinator()
            let reader = CoordinatedFileRead(coordinator: provider)
            let task = Task { try await reader.read(at: url, as: .ssh) }
            await fulfillment(of: [provider.hasAccess], timeout: 5)
            switch transition {
            case "retry": pending = try request()
            case "reopen": model.panel = nil; model.panel = panel
            default: model.lock()
            }
            provider.resume.signal()
            let bytes = try await task.value
            XCTAssertTrue(try original.target.validated(bytes, pairedWith: "") == key)
            XCTAssertFalse(original.isCurrent(pending, in: model), transition)
            if transition == "retry" {
                XCTAssertTrue(try XCTUnwrap(pending).isCurrent(pending, in: model))
            }
        }
    }

    func testCancelledSSHReadDiscardsLateFileAndAllowsRetry() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes = Data(try SSHIdentity.generate(.ed25519).utf8)
        try bytes.write(to: url)
        let provider = PausedFileCoordinator()
        let reader = CoordinatedFileRead(coordinator: provider)
        let pending = Task { try await reader.read(at: url, as: .ssh) }
        await fulfillment(of: [provider.hasAccess], timeout: 5)
        pending.cancel()
        provider.resume.signal()
        do {
            _ = try await pending.value
            XCTFail("Cancelled read returned key material")
        } catch is CancellationError {}
        let retry = try await CoordinatedFileRead().read(at: url, as: .ssh)
        XCTAssertEqual(retry, bytes)
    }
}

extension WorkspaceIntegrationTests {
    func testFullApprovalQueueFromOneSourceNeverRecordsAUserDenial() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let key = try SSHIdentity.generate(.ed25519)
        let line = try SSHIdentity(key).authorizedKey
        try await store.save(Entry(kind: .ssh, title: "mock", secret: key), item: UUID(), parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets)
        defer { model.stopSockets() }
        let clients = (0..<2).map { _ in Task { try await sockets.testSignature(publicKey: line) } }
        let deadline = SuspendingClock.now + .seconds(5)
        while model.sshRequests.count < clients.count && SuspendingClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        let pending = model.sshRequests
        guard pending.count == clients.count else { return XCTFail("SSH queue did not fill") }
        do {
            try await sockets.testSignature(publicKey: line)
            XCTFail("Unexpected signature")
        } catch AssetError.signatureTest {}
        XCTAssertEqual(model.sshRequests.map(\.id), pending.map(\.id))
        for request in pending { model.rejectSSHRequest(request) }
        for client in clients {
            do { try await client.value; XCTFail("Unexpected signature") } catch AssetError.signatureTest {}
        }
        let events = try await store.sshAudit(session)
        XCTAssertEqual(events.count, clients.count + 1)
        let overflow = try XCTUnwrap(events.first { $0.result == .queueFull })
        XCTAssertNil(overflow.trace?.decision)
        XCTAssertNil(overflow.trace?.decided)
        XCTAssertEqual(Set(events.filter { $0.trace?.decision == .denied }.map(\.id)), Set(pending.map(\.id)))
        XCTAssertEqual(ActivityRecord.signature(overflow).outcome, .failed)
    }
}

extension WorkspaceIntegrationTests {
    func testDecliningCLIUnlockPersistsDecisionAndTimeoutDoesNot() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets)
        defer { model.stopSockets() }
        model.lock()
        for expired in [false, true] {
            let call = Task {
                try await store.describeCapabilities(vault: session.box.name, set: nil, source: "zv", host: sockets.cli)
            }
            defer { call.cancel() }
            let deadline = SuspendingClock.now + .seconds(5)
            while model.cliPrompt == nil && SuspendingClock.now < deadline {
                try await Task.sleep(for: .milliseconds(10))
            }
            let prompt = try XCTUnwrap(model.cliPrompt)
            if expired { model.focusCLI(prompt, at: try XCTUnwrap(model.approvalDeadlines[prompt.id])) }
            model.answerCLI(prompt, .deny)
            do { _ = try await call.value; XCTFail("Unexpected capability disclosure") }
            catch CLIError.timedOut { XCTAssertTrue(expired) }
            catch CLIError.refused { XCTAssertFalse(expired) }
            XCTAssertNil(model.session)
        }
        model.unlock(model.unlockSelection, password: password)
        try await waitForOperation(model)
        let events = try await store.cliAudit(XCTUnwrap(model.session))
        XCTAssertEqual(events.count, 2)
        let denied = ActivityRecord.access(try XCTUnwrap(events.first { $0.result == .denied }))
        XCTAssertEqual(denied.trace?.decision, .denied)
        XCTAssertNotNil(denied.decisionStep.time)
        XCTAssertFalse(denied.showsExecutionResult)
        let timeout = try XCTUnwrap(events.first { $0.result == .timedOut })
        XCTAssertNil(timeout.trace?.decision)
        XCTAssertNil(timeout.trace?.decided)
    }
}

extension WorkspaceIntegrationTests {
    func testMCPUnlockAndApprovalShareAuditIdentityAndDeadlineAndPauseDoesNotDeny() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); model.lock(); try? FileManager.default.removeItem(at: root) }
        model.startSockets(directory: root)
        let host = try XCTUnwrap(model.sockets?.cli)
        model.lock()
        let request = RunRequest(vault: session.box.name, cwd: "/tmp/mock-project", op: "lease", source: "mcp",
                                 lease: UUID().uuidString, project: MCPProject(directoryID: "123", keys: ["mock-key"]))
        let client = Task { try await store.pairMCP(request, pid: 42, host: host) }
        defer { client.cancel() }
        func nextPrompt(after previous: UUID? = nil) async throws -> CLIPrompt {
            let deadline = SuspendingClock.now + .seconds(5)
            while SuspendingClock.now < deadline {
                if let prompt = model.cliPrompt, prompt.id != previous {
                    XCTAssertNotNil(model.approvalDeadlines[prompt.id])
                    let unlocking = previous == nil
                    let variant = unlocking ? "ZV_MCP_UNLOCK_SNAPSHOT" : "ZV_MCP_PAIR_SNAPSHOT"
                    defer { L10n.setOverride(.system) }
                    for language in [AppLanguage.en, .zhHans] {
                        L10n.setOverride(language)
                        mountApprovalSheet(CLIPromptView(model: model, prompt: prompt)
                            .background(Color(nsColor: .windowBackgroundColor)), passwordField: unlocking,
                            snapshot: language, variant: variant)
                    }
                    return prompt
                }
                try await Task.sleep(for: .milliseconds(10))
            }
            throw CLIError.timedOut
        }
        let unlock = try await nextPrompt()
        let originalDeadline = try XCTUnwrap(model.approvalDeadlines[unlock.id])
        guard case .unlock = unlock else { return XCTFail("Missing unlock") }
        model.submitCLIUnlock(unlock, password: password, allowMacPassword: false)
        let approval = try await nextPrompt(after: unlock.id)
        guard case .approve = approval else { return XCTFail("Missing pairing prompt") }
        XCTAssertEqual(unlock.eventID, approval.eventID)
        XCTAssertEqual(originalDeadline, model.approvalDeadlines[approval.id])
        XCTAssertNil(model.approvalDeadlines[unlock.id])
        model.answerCLI(unlock, .deny)
        model.cancelCLI(unlock)
        XCTAssertEqual(model.cliPrompt?.id, approval.id)
        let active = try XCTUnwrap(model.session)
        let pending = try await store.cliAudit(active)
        XCTAssertEqual(pending.map(\.id), [approval.eventID])
        XCTAssertEqual(pending.first?.result, .unfinished)
        model.cancelCLI(approval)
        try await store.setAgentsPaused(true, session: active)
        do { _ = try await client.value; XCTFail("Cancelled pairing succeeded") } catch is CancellationError {}
        let events = try await store.cliAudit(active).filter { $0.id == approval.eventID }
        XCTAssertEqual(events.map(\.result), [.cancelled])
        XCTAssertNil(events.first?.trace?.decision)
        XCTAssertNil(events.first?.trace?.connectionID)
        XCTAssertNil(model.cliPrompt)
    }
}

extension WorkspaceIntegrationTests {
    func testAgentStartsWithDamagedKeyAndRefreshesAfterRemoval() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); try? FileManager.default.removeItem(at: root) }
        let valid = UUID(), broken = UUID()
        let key = Entry(kind: .ssh, title: "mock-key", secret: try SSHIdentity.generate(.ed25519))
        try await store.save(key, item: valid, parents: [], session: session)
        try await store.save(Entry(kind: .ssh, title: "mock-broken", secret: "invalid"), item: broken, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let agent = try XCTUnwrap(model.sockets)
        XCTAssertTrue(model.hasSkippedSSHKeys)
        model.setSSHIdentityFilesEnabled(true)
        XCTAssertNotNil(model.sshIdentityFiles?[valid])
        XCTAssertNil(model.sshIdentityFiles?[broken])
        let revision = try XCTUnwrap(model.heads.first { $0.item == broken })
        try await store.save(nil, item: broken, parents: [revision.id], session: session)
        model.show(try await store.contents(session), session: session)
        XCTAssertFalse(model.hasSkippedSSHKeys)
        XCTAssertTrue(model.sockets === agent)
        let file = try XCTUnwrap(model.sshIdentityFiles?[valid]?.publicKey)
        model.lock()
        XCTAssertNil(model.sshIdentityFiles)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertTrue(model.sockets === agent)
    }
}

extension WorkspaceIntegrationTests {
    func testAutomaticSyncOnlyRetriesTransientFailures() async throws {
        let (model, store, session) = try await fixture()
        try await store.enableSync(session, account: "mock")
        defer { L10n.setOverride(nil) }
        let review = SyncPasswordConflict(session: session, generation: UUID(), local: Data([0]), alternatives: [Data([1]), Data([2])])
        model.syncState = .failure(VaultSyncError.passwords(review))
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            XCTAssertEqual(model.syncState.passwordReview?.canUseCloud, false)
            XCTAssertTrue(model.syncStatusText?.contains(language == .en ? "several master password versions" : "多个主密码版本") == true)
        }
        for error: Error in [VaultSyncError.passwords(review), VaultSyncError.record, VaultSyncError.storageFull,
                             VaultSyncError.authRequired, VaultError.immutablePrivateKey,
                             SyncFormatIssue.remoteRevision] {
            model.syncState = .failure(error)
            await model.refreshCloudDomain(session)
            XCTAssertFalse(model.syncState.allowsAutomaticSync, String(describing: error))
            XCTAssertTrue(model.syncState.needsAttention, String(describing: error))
        }
        for error: Error in [VaultSyncError.interrupted, URLError(.networkConnectionLost)] {
            XCTAssertTrue(VaultSyncState.failure(error).allowsAutomaticSync)
            XCTAssertFalse(VaultSyncState.failure(error).needsAttention)
        }
        XCTAssertTrue(VaultSyncState.syncing(vaultName: session.box.name).allowsAutomaticSync)
        model.syncState = .failure(VaultError.immutablePrivateKey)
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            mountApprovalSheet(CloudSyncSheet(model: model, page: .vault, exportBackup: {}, restoreCopy: {}),
                               serviceSize: CGSize(width: 700, height: 620))
        }
        let offer = try await store.offer(session, account: "mock")
        try await store.recordRemoteLoss(session.box, state: offer.state, validateAccount: .unrestricted)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.syncState, .remoteMissing)
        XCTAssertFalse(model.syncState.allowsAutomaticSync)
        await model.synchronize(session, perform: { _, _, _, _ in XCTFail("Automatically retried a missing cloud copy") })
        model.lock()
        XCTAssertTrue(model.syncState.allowsAutomaticSync)
    }
}

extension WorkspaceIntegrationTests {
    func testICloudAccountCheckWhileLockedAndStaleResult() async throws {
        let model = makeWorkspace()
        XCTAssertNil(model.selected)
        XCTAssertNil(model.session)
        XCTAssertNil(model.sockets)
        let pending = UUID()
        await model.checkICloudAccount {
            XCTAssertEqual(model.iCloudServiceState, .checking)
            return ("mock first", [pending])
        }
        XCTAssertEqual(model.pendingICloudUpdates, [pending])
        XCTAssertEqual(model.iCloudServiceState, .connected("mock first"))
        await model.checkICloudAccount {
            await model.checkICloudAccount { throw VaultSyncError.signedOut }
            return ("mock stale", [pending])
        }
        XCTAssertTrue(model.pendingICloudUpdates.isEmpty)
        XCTAssertEqual(model.iCloudServiceState, .signedOut)
        await model.checkICloudAccount { throw URLError(.notConnectedToInternet) }
        XCTAssertEqual(model.iCloudServiceState, .offline)
        await model.checkICloudAccount { throw VaultSyncError.restricted }
        XCTAssertEqual(model.iCloudServiceState, .needsAttention(L(VaultSyncError.restricted)))
        await model.checkICloudAccount { ("mock second", []) }
        XCTAssertEqual(model.iCloudServiceState, .connected("mock second"))
        XCTAssertTrue(model.boxes.isEmpty)
        XCTAssertNil(model.selected)
        XCTAssertNil(model.session)
        XCTAssertNil(model.sockets)
    }

    func testGlobalAgentBeforeFirstUnlockAndRetry() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let suite = UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        let events = NotificationCenter()
        let model = makeWorkspace(workspace: events), other = makeWorkspace()
        defer {
            model.stopSockets()
            other.stopSockets()
            preferences.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("mock"), directoryKey: .init(size: .bits256))
        model.store = store
        other.store = store
        let directory = root.appendingPathComponent("agent")
        model.startConfiguredAgent(defaults: preferences, directory: directory)
        XCTAssertNil(model.sockets)
        preferences.set(true, forKey: VaultWorkspace.agentStartupKey)
        model.startConfiguredAgent(defaults: preferences, directory: directory)
        let sockets = try XCTUnwrap(model.sockets)
        XCTAssertNil(model.selected)
        other.startSockets(directory: directory)
        XCTAssertNil(other.sockets)
        XCTAssertNotNil(other.agentStartupError)
        let empty = await sockets.cli.session()
        XCTAssertNil(empty)
        for source in ["zv", "mcp"] {
            do {
                _ = try await store.describeCapabilities(vault: "Mock", set: nil, source: source, host: sockets.cli)
                XCTFail("Disclosed credentials without an unlocked vault")
            } catch CLIError.refused {}
        }
        XCTAssertNil(model.cliPrompt)
        let (status, output) = try await Task.detached {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            process.arguments = ["-L"]
            process.environment = ["SSH_AUTH_SOCK": sockets.agentURL.path, "LC_ALL": "C"]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (process.terminationStatus, String(decoding: data, as: UTF8.self))
        }.value
        XCTAssertEqual(status, 1)
        XCTAssertTrue(output.contains("The agent has no identities."), output)
        model.stopSockets()
        other.startSockets(directory: directory)
        XCTAssertNotNil(other.sockets)
        XCTAssertNil(other.agentStartupError)
        let session = try await store.createAndUnlock(name: "Mock", password: password)
        model.select(session.box)
        events.post(name: NSWorkspace.didWakeNotification, object: nil)
        await Task.yield()
        XCTAssertNil(model.sockets)
    }

    func testStoppingAgentCancelsPendingUnlock() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); try? FileManager.default.removeItem(at: root) }
        model.lock()
        model.startSockets(directory: root)
        let sockets = try XCTUnwrap(model.sockets)
        let call = Task {
            try await store.describeCapabilities(vault: session.box.name, set: nil, host: sockets.cli)
        }
        defer { call.cancel() }
        let deadline = SuspendingClock.now + .seconds(5)
        while model.cliPrompt == nil && SuspendingClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        let pending = try XCTUnwrap(model.cliPrompt)
        model.stopSockets()
        XCTAssertNil(model.cliPrompt)
        XCTAssertNil(model.approvalDeadlines[pending.id])
        do { _ = try await call.value; XCTFail("Access survived shutdown") }
        catch is CancellationError {} catch CLIError.refused {}
        XCTAssertNil(model.session)
    }

    func testStoppingAgentKeepsVaultEditableAndExpiresOldHost() async throws {
        let (model, store, session) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); model.lock(); try? FileManager.default.removeItem(at: root) }
        let secret = try SSHIdentity.generate(.ed25519)
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Mock", secret: secret), item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        model.startSockets(directory: root)
        let previous = try XCTUnwrap(model.sockets)
        model.setSSHIdentityFilesEnabled(true)
        let file = try XCTUnwrap(model.sshIdentityFiles?[item]?.publicKey)
        model.stopSockets()
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertEqual(model.session, session)
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock"), item: UUID(), parents: [], session: session)
        model.startSockets(directory: root)
        let stale = await previous.cli.session()
        let active = await model.sockets?.cli.session()
        XCTAssertNil(stale)
        XCTAssertEqual(active, session)

        let restarted = try XCTUnwrap(model.sockets)
        let publicKey = try SSHIdentity(secret).authorizedKey
        model.lock()
        XCTAssertTrue(model.sockets === restarted)
        do {
            try await restarted.testSignature(publicKey: publicKey)
            XCTFail("Full lock retained a signing identity")
        } catch AssetError.signatureTest {}
        XCTAssertTrue(model.sshRequests.isEmpty)
    }
}

extension WorkspaceIntegrationTests {
    func testExplicitTargetBackgroundUnlockDoesNotSelectOrRenewCurrentBox() async throws {
        let (model, store, current) = try await fixture()
        let target = try await store.create(name: "Mock B", password: password)
        model.boxes.append(target)
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            model.stopSockets()
            model.lock()
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        model.startSockets(directory: root)
        let host = try XCTUnwrap(model.sockets?.cli)
        do {
            _ = try await store.describeCapabilities(vault: target.name, set: nil, host: host)
            XCTFail("Single mode must not silently switch vaults")
        } catch VaultError.locked {}
        XCTAssertNil(model.cliPrompt)
        defaults.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        model.enableMultiVaultTesting(defaults: defaults)
        let activity = model.lastActivity
        let client = Task { try await store.describeCapabilities(vault: target.name, set: nil, host: host) }
        defer { client.cancel() }
        let limit = ContinuousClock.now + .seconds(5)
        while model.cliPrompt == nil && ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(10))
        }
        let prompt = try XCTUnwrap(model.cliPrompt)
        guard case .unlock(let request, _) = prompt else { return XCTFail("Missing unlock") }
        XCTAssertEqual(request.target, target)
        XCTAssertEqual(request.deadline, model.approvalDeadlines[prompt.id])
        do {
            _ = try await store.describeCapabilities(vault: target.name, set: nil, host: host)
            XCTFail("Parallel prompt bypassed queue limit")
        } catch ApprovalError.queueFull {}
        XCTAssertEqual(model.cliPrompt?.id, prompt.id)
        model.submitCLIUnlock(prompt, password: password, allowMacPassword: false)
        _ = try await client.value
        XCTAssertEqual(model.session, current)
        XCTAssertEqual(model.selected, current.box)
        XCTAssertEqual(model.lastActivity, activity)
        let background = try XCTUnwrap(model.unlockedSessions[target.id])
        _ = try await store.describeCapabilities(vault: target.name, set: nil, host: host)
        XCTAssertNil(model.cliPrompt)
        model.lock()
        do {
            _ = try await host.unlock(request)
            XCTFail("Old request crossed lock generation")
        } catch VaultError.locked {}
        XCTAssertNil(model.cliPrompt)
        XCTAssertTrue(background.isExpired)
    }

    func testExplicitTargetColdStartWithNoSelectionAndCancellation() async throws {
        let (model, store, current) = try await fixture()
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); model.lock(); try? FileManager.default.removeItem(at: root) }
        model.lock()
        model.selected = nil
        model.startSockets(directory: root)
        let host = try XCTUnwrap(model.sockets?.cli)
        for name in ["", "Unknown"] {
            do {
                _ = try await store.describeCapabilities(vault: name, set: nil, host: host)
                XCTFail("Missing target was accepted")
            } catch CLIError.refused {}
            XCTAssertNil(model.cliPrompt)
        }
        let client = Task { try await store.describeCapabilities(vault: current.box.name, set: nil, host: host) }
        defer { client.cancel() }
        let limit = ContinuousClock.now + .seconds(5)
        while model.cliPrompt == nil && ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(10))
        }
        let prompt = try XCTUnwrap(model.cliPrompt)
        XCTAssertNil(model.selected)
        model.lock()
        model.submitCLIUnlock(prompt, password: password, allowMacPassword: false)
        do { _ = try await client.value; XCTFail("Cancelled request completed") } catch is CancellationError {}
        XCTAssertNil(model.cliPrompt)
        XCTAssertNil(model.session)
        XCTAssertNil(model.selected)
    }
}

extension WorkspaceIntegrationTests {
    func testExplicitTargetColdLaunchDoesNotSwitchUntilSuccessfulUnlock() async throws {
        let (model, store, current) = try await fixture()
        let other = try await store.create(name: "Mock B", password: password)
        model.boxes.append(other)
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { model.stopSockets(); model.lock(); try? FileManager.default.removeItem(at: root) }
        model.lock()
        model.startSockets(directory: root)
        let host = try XCTUnwrap(model.sockets?.cli)
        model.panel = .create
        do {
            _ = try await store.describeCapabilities(vault: other.name, set: nil, host: host)
            XCTFail("Prompt displaced open form")
        } catch VaultError.locked {}
        XCTAssertNil(model.cliPrompt)
        model.panel = nil
        let client = Task { try await store.describeCapabilities(vault: other.name, set: nil, host: host) }
        defer { client.cancel() }
        let limit = ContinuousClock.now + .seconds(5)
        while model.cliPrompt == nil && ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(10))
        }
        let prompt = try XCTUnwrap(model.cliPrompt)
        XCTAssertEqual(model.selected, current.box)
        XCTAssertNil(model.session)
        model.submitCLIUnlock(prompt, password: password, allowMacPassword: false)
        _ = try await client.value
        XCTAssertEqual(model.selected, other)
        XCTAssertEqual(model.session?.box, other)
    }
}

extension WorkspaceIntegrationTests {
    func testMCPBoxRevocationPreservesOtherPairingAndPauseSurvivesListenerRestart() async throws {
        let (model, store, a) = try await fixture()
        let suite = UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(suite)
        defer {
            model.stopSockets()
            model.lock()
            preferences.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let b = try await store.createAndUnlock(name: "Mock second", password: password)
        preferences.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        model.enableMultiVaultTesting(defaults: preferences)
        model.boxes.append(b.box)
        XCTAssertTrue(model.retainBackgroundSession(b))
        model.startSockets(directory: root)

        func request(_ session: Session) -> RunRequest {
            let directory = session.box.id.uuidString
            return RunRequest(vault: session.box.name, cwd: "/tmp/" + directory, op: "lease",
                              source: "mcp", lease: UUID().uuidString,
                              project: MCPProject(directoryID: directory, keys: ["mock-key"]))
        }

        func pair(_ session: Session, revoking other: MCPPairing? = nil) async throws -> MCPPairing {
            let host = try XCTUnwrap(model.sockets?.cli)
            let lease = request(session)
            let client = Task { try await store.pairMCP(lease, pid: 42, host: host) }
            defer { client.cancel() }
            let deadline = ContinuousClock.now + .seconds(5)
            while model.cliPrompt == nil && ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(10))
            }
            let prompt = try XCTUnwrap(model.cliPrompt)
            XCTAssertEqual(prompt.targetBox, session.box)
            if let other {
                let scope = AccessRevocationScope(grants: [], connections: [other.id], rulesUnavailable: false)
                let revoked = try await model.revokeBoxAccess(scope, session: a, store: store)
                XCTAssertTrue(revoked)
                XCTAssertEqual(model.cliPrompt?.id, prompt.id)
            }
            model.answerCLI(prompt, .pair)
            return try await client.value
        }

        let first = try await pair(a)
        let second = try await pair(b, revoking: first)
        let replacement = try await pair(a)
        XCTAssertEqual(model.session, a)
        let statusA = try await store.mcpStatus(a)
        let statusB = try await store.mcpStatus(b)
        XCTAssertEqual(statusA.connections, [replacement.info])
        XCTAssertEqual(statusB.connections, [second.info])
        try await store.setAgentsPaused(true, session: a)
        model.stopSockets()
        model.startSockets(directory: root)
        let restarted = try XCTUnwrap(model.sockets?.cli)
        _ = await restarted.session()
        for session in [a, b] {
            let status = try await store.mcpStatus(session)
            XCTAssertTrue(status.paused)
            XCTAssertTrue(status.connections.isEmpty)
            do {
                _ = try await store.pairMCP(request(session), pid: 42, host: restarted)
                XCTFail("Paused agent accepted pairing")
            } catch CLIError.refused {}
        }
        XCTAssertNil(model.cliPrompt)
        try await store.setAgentsPaused(false, session: b)
        let fresh = try await pair(b)
        XCTAssertNotEqual(fresh.id, second.id)
        let active = await store.isActiveMCP(second)
        XCTAssertFalse(active)
    }
}
