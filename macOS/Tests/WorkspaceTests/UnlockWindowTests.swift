import CryptoKit
import LocalAuthentication
import SwiftUI
import XCTest
import os
@testable import VaultCore
@testable import ZeroVaultWorkspace

private final class PausedBackupCoordinator: NSFileCoordinator {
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
        model.heads = [login("fixture-replacement")]
        XCTAssertNil(target.login(in: model))
        let empty = login("")
        model.heads = [empty]
        XCTAssertNil(BreachCheckTarget(session: session, revisionID: empty.id).login(in: model))
        model.heads = [original]
        model.lock()
        XCTAssertNil(target.login(in: model))
    }

    func testWalletIndexRejectsChangedAddressesAndClearsOnLock() async throws {
        let (model, _, _) = try await fixture()
        let draft = try WalletDraft(wordCount: 12)
        var entry = draft.verifiedEntry(title: "Fixture", tags: [])
        let id = UUID(), item = UUID()
        model.heads = [Revision(id: id, item: item, parents: [], value: entry)]
        for _ in 0..<200 where model.verifiedWalletAddresses[id] == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(model.verifiedWalletAddresses[id], draft.addresses)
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

    func testCreationFailurePreservesSessionAndSuccessClearsPreviousWorkspace() async throws {
        let (model, store, original) = try await fixture()
        let item = UUID()
        let entry = Entry(kind: .note, title: "Synthetic original", secret: "Synthetic note")
        try await store.save(entry, item: item, parents: [], session: original)
        model.show(try await store.contents(original), session: original)
        model.itemID = item
        model.document = BackupDocument((Data([1, 2, 3]), "synthetic.zvault"))
        let epoch = model.epoch
        model.createVault(name: original.box.name, password: password)
        try await waitForOperation(model)
        XCTAssertNotNil(model.error)
        XCTAssertEqual(model.epoch, epoch)
        XCTAssertEqual(model.session, original)
        XCTAssertEqual(model.groups.map(\.item), [item])
        let preserved = try await store.heads(original)
        XCTAssertEqual(preserved.first?.item, item)

        model.exporting = true
        model.createVault(name: "Another fixture", password: password)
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
        try await store.save(Entry(kind: .note, title: "Synthetic note", secret: "Sample"), item: item, parents: [], session: session)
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
        XCTAssertEqual(try Database(file).read(id), Data([0xff]))
        try Database(file).put(id, ciphertext)
        model.reloadEntries()
        try await waitForOperation(model)
        XCTAssertEqual(model.unreadableRevisions, 0)
        XCTAssertEqual(model.groups.map(\.item), [item])
        XCTAssertEqual(model.session, session)
    }

    func testRestoreAsCopyWithNoReadableVaultPreservesTheOriginalFile() async throws {
        let (_, store, source) = try await fixture()
        let item = UUID()
        try await store.save(Entry(kind: .note, title: "Recovery fixture", secret: "Synthetic note"),
                             item: item, parents: [], session: source)
        let backup = try await store.export(source, password: password, authorization: .masterPassword(password))
        await store.lockAll()
        let file = await store.url(source.box.name)
        try Database(file).put("name", Data([255]))
        let original = try Data(contentsOf: file)
        let model = VaultWorkspace()
        try await model.loadDirectory(store, cloudContainerID: nil)
        XCTAssertTrue(model.boxes.isEmpty)
        let preview = try await store.inspect(backup, password: password, asCopy: true)
        XCTAssertEqual(preview.route, .independent)
        model.restoreBackup(preview, alias: "Recovered fixture", password: password)
        try await waitForOperation(model)
        XCTAssertNil(model.error)
        let restored = try XCTUnwrap(model.selected)
        XCTAssertNotEqual(restored.id, source.box.id)
        XCTAssertNil(model.session)
        model.unlock(password: password)
        try await waitForOperation(model)
        XCTAssertEqual(model.groups.map(\.item), [item])
        XCTAssertEqual(model.unreadableVaultFiles, [file.lastPathComponent])
        XCTAssertEqual(try Data(contentsOf: file), original)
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
        XCTAssertNotNil(model.syncAvailabilityIssue(for: .googleDrive))
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.cloudSyncEnabled, false)
        XCTAssertEqual(model.vaultSyncBackend, .googleDrive)
    }

    func testFirstCloudImportSelectsTheNewLockedVault() async throws {
        let (_, store, original) = try await fixture()
        let model = VaultWorkspace()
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
        try await store.save(Entry(kind: .note, title: "Synthetic offline edit", secret: "Fixture"),
                             item: UUID(), parents: [], session: session)
        model.show(try await store.contents(session), session: session, afterEdit: true)
        XCTAssertEqual(model.syncState, .idle)
        model.syncState = .passwordConflict
        model.show(try await store.contents(session), session: session, afterEdit: true)
        XCTAssertEqual(model.syncState, .passwordConflict)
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
        let deadline = SuspendingClock.now.advanced(by: .seconds(10))
        while model.busy && SuspendingClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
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

    private func firstSecureField(_ view: NSView) -> NSSecureTextField? {
        if let field = view as? NSSecureTextField { return field }
        for subview in view.subviews {
            if let match = firstSecureField(subview) { return match }
        }
        return nil
    }

    func testApprovalCountdownRoundsUpAndStopsAtZero() {
        let now = ContinuousClock.now
        XCTAssertEqual(ApprovalCountdown.seconds(until: now.advanced(by: .milliseconds(44_001)), now: now), 45)
        XCTAssertEqual(ApprovalCountdown.seconds(until: now.advanced(by: .milliseconds(1)), now: now), 1)
        XCTAssertEqual(ApprovalCountdown.seconds(until: now.advanced(by: .seconds(-1)), now: now), 0)
    }

    func testDeveloperSheetsFitOffscreenAndOnlyUnlockPromptsMountPasswordFields() async throws {
        _ = NSApplication.shared
        let (model, _, session) = try await fixture()
        func mount<V: View>(_ view: V, passwordField: Bool = false, file: StaticString = #filePath, line: UInt = #line) {
            let host = NSHostingController(rootView: view)
            let window = NSWindow(contentViewController: host)
            defer { window.contentViewController = nil }
            window.layoutIfNeeded()
            host.view.layoutSubtreeIfNeeded()
            let size = host.view.fittingSize
            XCTAssertGreaterThan(size.width, 0, file: file, line: line)
            XCTAssertLessThanOrEqual(size.width, 600, file: file, line: line)
            XCTAssertLessThanOrEqual(size.height, 650, file: file, line: line)
            XCTAssertEqual(firstSecureField(host.view) != nil, passwordField, file: file, line: line)
            XCTAssertFalse(window.isVisible, file: file, line: line)
        }
        mount(DeveloperSettings(model: model))
        mount(SystemEnvironmentSheet(model: model, environmentConfigured: false, enrolledAlgorithmID: nil,
                                     availableAlgorithms: [], onEnrollAutoFill: { _ in }, onDisableAutoFill: {}))
        mount(ScrollView { SSHSigningAudit(session: session, item: nil, model: model) }.frame(width: 480, height: 420))
        let ssh = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: "Fixture",
                                  purpose: .signature(namespace: "git"), fingerprint: "SHA256:fixture", requestID: "fixture")
        mount(SSHApprovalView(model: model, request: ssh))
        var setup = ssh
        setup.requiresBiometricSetup = true
        mount(SSHApprovalView(model: model, request: setup))
        let longValue = String(repeating: "fixture-segment/", count: 80)
        var pairing = CLIApprovalRequest(id: UUID(), box: session.box, set: "", item: UUID(), variables: [],
                                         argv: [], cwd: longValue, highRisk: false, interpreter: false,
                                         source: "mcp_pair", sshKey: nil, http: nil, afterUnlock: false)
        pairing.project = MCPProject(directoryID: "1", services: ["fixture"], keys: ["deploy"])
        pairing.bridgePID = 42
        mount(CLIPromptView(model: model, prompt: .approve(pairing)))
        mount(AgentSessionsView(session: session, model: model).frame(width: 460))
        for http in [false, true] {
            let request = CLIApprovalRequest(id: UUID(), box: session.box, set: "Fixture", item: UUID(),
                                             variables: http ? ["GET /fixture/*"] : ["MODE"],
                                             argv: http ? [] : ["/usr/bin/true", longValue], cwd: "/tmp/fixture",
                                             highRisk: false, interpreter: false, source: http ? "mcp_http" : "zv",
                                             sshKey: nil, http: http ? "GET https://example.test/" + longValue : nil,
                                             afterUnlock: false)
            mount(CLIPromptView(model: model, prompt: .approve(request)))
        }
        model.lock()
        mount(SSHApprovalView(model: model, request: ssh), passwordField: true)
        mount(SSHApprovalView(model: model, request: setup), passwordField: true)
        for status in [DeviceBiometricsStatus.unavailable, .notEnrolled, .lockedOut] {
            model.sshBiometricProblem = status.sshProblem
            mount(SSHApprovalView(model: model, request: setup))
            mount(SSHApprovalView(model: model, request: ssh))
        }
        model.sshBiometricProblem = nil
        mount(SSHSigningStatus(failure: nil, dismiss: {}))
        mount(SSHSigningStatus(failure: SSHSigningEvent.Result.systemCancelled.sshFailureMessage, dismiss: {}))
        let unlock = CLIUnlockRequest(source: "mcp", vault: session.box.name, set: "Fixture", argv0: "list_capabilities", cwd: longValue)
        XCTAssertTrue(CLIPrompt.unlock(unlock, UUID()).isMCP)
        let longSSH = SSHAgentRequest(id: UUID(), box: session.box, process: "ssh", applicationName: longValue,
                                      purpose: .login(user: "fixture", knownHost: longValue),
                                      fingerprint: "SHA256:fixture", requestID: "fixture")
        mount(SSHApprovalView(model: model, request: longSSH), passwordField: true)
        mount(CLIPromptView(model: model, prompt: .unlock(unlock, UUID())), passwordField: true)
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
        let appearance = try XCTUnwrap(toolbar.items.first { $0.label == L("切换外观") })
        XCTAssertTrue(appearance.isEnabled)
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
        let restored = try await BackupFileRead().read(at: url)
        XCTAssertEqual(restored, data)
        try Data().write(to: url)
        do {
            _ = try await BackupFileRead().read(at: url)
            XCTFail("An empty file must not open the restore form")
        } catch VaultError.invalid {}
        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: UInt64(VaultStore.archiveLimit + 1))
        try handle.close()
        do {
            _ = try await BackupFileRead().read(at: url)
            XCTFail("Oversized backup must be rejected")
        } catch VaultError.backupSizeLimit {}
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
        let provider = PausedBackupCoordinator()
        provider.resume.signal() // Only the existing writer should hold up this read.
        model.importBackup(at: url, independent: false, reader: BackupFileRead(coordinator: provider))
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
        let oldProvider = PausedBackupCoordinator()
        let newProvider = PausedBackupCoordinator()
        model.importBackup(at: first, independent: false, reader: BackupFileRead(coordinator: oldProvider))
        await fulfillment(of: [oldProvider.hasAccess], timeout: 5)
        model.cancelBackupImport()
        XCTAssertFalse(model.busy)
        model.importBackup(at: retry, independent: true, reader: BackupFileRead(coordinator: newProvider))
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
        model.unlockDevice(box, gate: gate, biometricsAvailable: { true }) { gate = $0 }
        try await waitForOperation(model)
        XCTAssertNil(model.session)
        XCTAssertEqual(model.error, "The password is incorrect or the data failed verification.")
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
        XCTAssertNotNil(model.passwordFindings[first.id])
        model.toggleFavorite(first)
        try await waitForOperation(model)
        XCTAssertEqual(model.heads.first?.value?.isFavorite, true)
        model.syncState = .error(message: "Prior session")
        model.lock()
        XCTAssertTrue(model.availableTags.isEmpty)
        XCTAssertTrue(model.passwordFindings.isEmpty)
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

    func testFirstActivityAtDeadlineCannotReviveExpiredSession() async throws {
        let (model, _, session) = try await fixture()
        let interval = TimeInterval(model.autoLockMinutes * 60)
        let now = Date()
        model.lastActivity = now.addingTimeInterval(1 - interval)
        XCTAssertTrue(model.recordActivity(at: now))
        XCTAssertEqual(model.session, session)
        XCTAssertFalse(model.recordActivity(at: now.addingTimeInterval(interval)))
        XCTAssertNil(model.session)
        XCTAssertTrue(model.heads.isEmpty)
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
            model.sshBiometricStatus = { .unavailable }
            model.presentSSHRequest(request)
            XCTAssertNotNil(model.sshBiometricProblem)
            let originalDeadline = try XCTUnwrap(model.approvalDeadlines[request.id])
            model.sshBiometricStatus = { .available }
            model.checkSSHBiometrics(request)
            XCTAssertNil(model.sshBiometricProblem)
            model.sshBiometricStatus = { .lockedOut }
            model.submitSSHRequest(request, password: nil, allowMacPassword: true)
            XCTAssertFalse(model.approvingSSH)
            XCTAssertEqual(model.sshBiometricProblem, DeviceBiometricsStatus.lockedOut.sshProblem)
            XCTAssertEqual(model.approvalDeadlines[request.id], originalDeadline)
            model.sshBiometricStatus = { .available }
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
        let inbox = try XCTUnwrap(visibleInbox())
        XCTAssertTrue(inbox.styleMask.contains(.titled))
        XCTAssertGreaterThan(inbox.frame.height, reminder.frame.height)
        XCTAssertEqual(model.pendingApprovalCount, 1)
        XCTAssertNil(model.sshPresentedID)
        model.rejectSSHRequest(request)
        XCTAssertEqual(model.pendingApprovalCount, 0)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        XCTAssertNil(visibleInbox())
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
