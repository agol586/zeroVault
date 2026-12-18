import AppKit
import CloudKit
import CryptoKit
import os
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

private actor FixtureObjects: SharedObjectStore {
    var bytes: [String: Data] = [:]
    func seed(_ path: SyncObjectPath, bytes: Data) { self.bytes[path.path] = bytes }
    var interrupt = true
    private var listsToHold = 0
    private var waiting: CheckedContinuation<Void, Never>?
    func holdNextTwoLists() { listsToHold = 2 }
    func interruptNextCreate() { interrupt = true }
    func held() -> Bool { waiting != nil }
    func release() { let pending = waiting; waiting = nil; pending?.resume() }

    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        let entries = try bytes.map { name, data in
            SharedObjectEntry(path: try XCTUnwrap(SyncObjectPath(path: name)), size: data.count, handle: name)
        }
        if listsToHold > 0 {
            listsToHold -= 1
            await withCheckedContinuation { waiting = $0 }
        }
        return (entries, Data(), true)
    }

    func find(_ path: SyncObjectPath) -> SharedObjectEntry? {
        bytes[path.path].map { SharedObjectEntry(path: path, size: $0.count, handle: path.path) }
    }

    func read(_ entry: SharedObjectEntry, limit: Int) throws -> Data { try XCTUnwrap(bytes[entry.handle]) }

    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) throws {
        try session()
        guard bytes[path.path] == nil else { throw VaultSyncError.record }
        bytes[path.path] = data
        if interrupt { interrupt = false; throw VaultSyncError.interrupted }
    }
}

private actor FixtureCloud: SharedCloudAccess {
    let objects: FixtureObjects
    var namespace: String
    var refs: [SharedVaultRef] = []
    var active = true
    private var interruptReadback = false
    private var interruptProbe = false

    init(objects: FixtureObjects, namespace: String) {
        self.objects = objects
        self.namespace = namespace
    }

    func changeAccount() { namespace = "another-fixture-account" }
    func acceptFixtures(_ invitations: [SharedVaultRef]) { refs = invitations }
    func interruptNextReadback() { interruptReadback = true }
    func interruptNextProbe() { interruptProbe = true }

    func sharedAccount(_ expected: String?) throws -> SharedVaultAccount {
        if interruptProbe { interruptProbe = false; throw VaultSyncError.accountUnavailable }
        guard expected == nil || expected == namespace else { throw VaultSyncError.account }
        return SharedVaultAccount(account: namespace, validation: .unrestricted)
    }

    func sharedVaults() -> [SharedVaultRef] { refs }

    func createSharedVault(id: UUID, account: String) throws -> SharedVaultRef {
        _ = try sharedAccount(account)
        let ref = SharedVaultRef(id: id, location: "fixture/owner", writable: true)
        refs = [ref]
        return ref
    }

    func sharedConnection(_ ref: SharedVaultRef) throws -> SharedVaultConnection {
        guard active, refs.contains(ref) else { throw VaultSyncError.account }
        let channel = SharedVaultChannel(store: objects, vault: ref.id, limit: .standard, epochFloor: 0,
                                         writable: ref.writable, location: ref.location)
        return SharedVaultConnection(ref: ref, account: namespace, pairingLocation: "fixture-zone",
                                     channel: channel, validation: .unrestricted)
    }

    func sharedInvitation(_ ref: SharedVaultRef, account: String) throws -> CloudKitVaultInvitation { throw VaultSyncError.configuration }
    func acceptSharedInvitation(_ metadata: CKShare.Metadata, generation: UUID) throws -> SharedVaultRef { throw VaultSyncError.configuration }
    func recoveredOwnerRef(_ invite: SharedInvite, account: String) async throws -> SharedVaultRef {
        _ = try sharedAccount(account)
        let ref = try XCTUnwrap(refs.first { $0.id == invite.vaultID && $0.writable })
        let available = await objects.bytes
        let data = try XCTUnwrap(available["ext/" + SharedDirectory.objectID(seq: 1)])
        var trust = SharedTrust(invite: invite)
        _ = try trust.accept([SharedDirectory.decode(data)])
        return ref
    }
    func ownerShareExists(_ ref: SharedVaultRef, account: String) throws -> Bool {
        _ = try sharedAccount(account)
        return active
    }
    func stopSharedVault(_ ref: SharedVaultRef, account: String) throws { _ = try sharedAccount(account); active = false }
    func sharedVaultIsActive(_ ref: SharedVaultRef, account: String) throws -> Bool {
        _ = try sharedAccount(account)
        if interruptReadback { interruptReadback = false; throw VaultSyncError.interrupted }
        return active
    }
}

@MainActor
final class SharedVaultWorkspaceTests: XCTestCase {
    private func workspace(_ root: URL, cloud: FixtureCloud) async throws -> VaultWorkspace {
        let keys = OSAllocatedUnfairLock(initialState: [UUID: SharedDeviceIdentity]())
        let fixtureKeys = SharedIdentityStore(insert: { identity in
            keys.withLock { $0[identity.deviceID] = identity }
        }, read: { id, _ in try keys.withLock { try XCTUnwrap($0[id]) } },
           discard: { id in keys.withLock { $0[id] = nil } })
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256), sharedIdentityStore: fixtureKeys)
        let session = try await store.createAndUnlock(name: "Synthetic personal vault", password: "Fixture sharing passphrase")
        let model = makeWorkspace()
        model.ready = true
        model.store = store
        model.sharedCloud = cloud
        model.show(try await store.contents(session), session: session)
        return model
    }

    private func settled(_ shared: SharedVaultWorkspace) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        while shared.busy && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(shared.busy)
    }

    private func waitForHeldRead(_ objects: FixtureObjects) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while ContinuousClock.now < deadline {
            if await objects.held() { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        throw VaultSyncError.interrupted
    }

    private func capture(_ model: VaultWorkspace, path: URL) async throws {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: SharedVaultViews(model: model, shared: model.sharedVaults)
            .environment(\.scenePhase, .active)
            .background(Color(nsColor: .windowBackgroundColor)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 565, height: 625), styleMask: [.borderless],
                              backing: .buffered, defer: false)
        window.contentView = host
        window.displayIfNeeded()
        host.layoutSubtreeIfNeeded()
        try await settled(model.sharedVaults)
        try await Task.sleep(for: .milliseconds(80))
        host.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        XCTAssertGreaterThan(data.count, 4_096)
        let destination: URL
        if let directory = ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] {
            let folder = URL(fileURLWithPath: directory, isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            destination = folder.appendingPathComponent(path.lastPathComponent)
        } else { destination = path }
        try data.write(to: destination)
    }

    func testIdleDeadlineDiscardsLateSharedAndPersonalResults() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for shared in [false, true] {
            let model = try await workspace(root.appendingPathComponent(String(shared)),
                                            cloud: FixtureCloud(objects: FixtureObjects(), namespace: "mock"))
            let expired = ContinuousClock.now - .seconds(model.autoLockMinutes * 60)
            if shared {
                model.sharedVaults.perform(model) { _ in model.lastActivity = expired }
                try await settled(model.sharedVaults)
                XCTAssertTrue(model.sharedVaults.registrations.isEmpty)
            } else {
                model.run { _ in
                    model.lastActivity = expired
                    return { XCTFail("Late result must not reopen the session") }
                }
                let deadline = ContinuousClock.now.advanced(by: .seconds(5))
                while model.busy && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
            }
            XCTAssertNil(model.session)
        }
    }

    func testSharedRefreshNeverRenewsAnIdleSession() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let model = try await workspace(root, cloud: FixtureCloud(objects: FixtureObjects(), namespace: "mock-idle"))
        let shared = model.sharedVaults
        let previous = ContinuousClock.now - .seconds(30)
        model.lastActivity = previous
        shared.load(model)
        try await settled(shared)
        XCTAssertEqual(model.lastActivity, previous)
        model.lastActivity = ContinuousClock.now - .seconds(model.autoLockMinutes * 60)
        shared.load(model)
        XCTAssertNil(model.session)
        XCTAssertFalse(shared.busy)
    }

    func testExpiredSessionRejectsCopyAndWorkspaceActionsBeforeTimerFires() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for action in ["copy", "operation"] {
            let model = try await workspace(root.appendingPathComponent(action),
                                            cloud: FixtureCloud(objects: FixtureObjects(), namespace: action))
            model.lastActivity = ContinuousClock.now - .seconds(model.autoLockMinutes * 60)
            if action == "copy" {
                model.copySecret("mock secret", session: model.session)
                XCTAssertEqual(model.clipboardSeconds, 0)
            } else {
                model.run { _ in XCTFail("Expired operation ran"); return {} }
                XCTAssertFalse(model.busy)
            }
            XCTAssertNil(model.session)
            model.lock()
        }
    }

    func testSharedMenuPairingPublicationRemovalAndRetirement() async throws {
        let files = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: files) }
        let objects = FixtureObjects()
        let ownerCloud = FixtureCloud(objects: objects, namespace: "fixture-owner")
        let viewerCloud = FixtureCloud(objects: objects, namespace: "fixture-viewer")
        let owner = try await workspace(files.appendingPathComponent("owner"), cloud: ownerCloud)
        let viewer = try await workspace(files.appendingPathComponent("viewer"), cloud: viewerCloud)
        let shared = owner.sharedVaults, reading = viewer.sharedVaults
        let menu = VaultWindow(model: owner).hostedOperationsMenu()
        let actions = try XCTUnwrap(menu.items.first?.submenu)
        let entry = try XCTUnwrap(actions.item(withTitle: L("共享保险箱…")))
        actions.performActionForItem(at: actions.index(of: entry))
        XCTAssertTrue(owner.showingSharedVaults)
        owner.syncState = .synced(vaultName: try XCTUnwrap(owner.session).box.name)
        shared.create(owner)
        try await settled(shared)
        XCTAssertNotNil(shared.failure)
        XCTAssertEqual(owner.syncState, .idle, "The personal admin revision committed before publication failed")
        let draft = try XCTUnwrap(shared.registrations.first)
        XCTAssertTrue(draft.pending)
        XCTAssertEqual(draft.pendingAction, .creation)
        shared.retry(draft, model: owner)
        try await settled(shared)
        let published = try XCTUnwrap(shared.registrations.first)
        XCTAssertFalse(published.pending)
        XCTAssertEqual(published.members, [published.device.deviceID])
        let ref = SharedVaultRef(id: published.id, location: "fixture/viewer", writable: false)
        await viewerCloud.acceptFixtures([ref])
        reading.discover(viewer)
        try await settled(reading)
        XCTAssertEqual(reading.accepted, [ref])
        reading.join(ref, payload: try SharedPairing.encode(published.invite), code: SharedPairing.checkCode(published.invite), model: viewer)
        try await settled(reading)
        XCTAssertEqual(reading.viewer, .pendingApproval, reading.failure ?? "")
        let device = try XCTUnwrap(reading.registrations.first)
        let otherLocation = SharedVaultRef(id: ref.id, location: "fixture/other-owner", writable: false)
        let newID = UUID()
        let ambiguous = SharedVaultRef(id: newID, location: "fixture/first", writable: false)
        let duplicate = SharedVaultRef(id: newID, location: "fixture/second", writable: false)
        let unrelated = SharedVaultRef(id: UUID(), location: "fixture/unrelated", writable: false)
        await viewerCloud.acceptFixtures([otherLocation, ambiguous, ref, unrelated, duplicate, unrelated])
        reading.discover(viewer)
        try await settled(reading)
        XCTAssertEqual(reading.accepted, [ref, unrelated])
        XCTAssertNotNil(reading.status)
        await objects.interruptNextCreate()
        shared.approve(published, payload: try SharedPairing.encode(device.device), code: SharedPairing.checkCode(device.device), model: owner)
        try await settled(shared)
        XCTAssertNotNil(shared.failure)
        shared.close()
        shared.load(owner)
        try await settled(shared)
        shared.select(published.id, model: owner)
        try await settled(shared)
        let approving = try XCTUnwrap(shared.registrations.first)
        XCTAssertEqual(approving.pendingAction, .approval(device.device.deviceID))
        if ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] != nil {
            try await capture(owner, path: files.appendingPathComponent("shared-approval.png"))
        }
        shared.retry(approving, model: owner)
        try await settled(shared)
        XCTAssertEqual(shared.status, L("已批准这台 Mac 读取共享历史和后续笔记。"))
        XCTAssertTrue(shared.registrations.first?.members.contains(device.device.deviceID) == true, shared.failure ?? "")
        let session = try XCTUnwrap(owner.session), store = try XCTUnwrap(owner.store)
        let item = UUID()
        try await store.save(Entry(kind: .sharedNote, title: "Synthetic note", secret: "fixture text"), item: item, parents: [], session: session)
        let contents = try await store.contents(session)
        let note = try XCTUnwrap(contents.heads.first { $0.item == item })
        await objects.interruptNextCreate()
        shared.publish(published, note: note, model: owner)
        try await settled(shared)
        let posting = try XCTUnwrap(shared.registrations.first)
        XCTAssertEqual(posting.pendingAction, .note)
        shared.retry(approving, model: owner)
        XCTAssertFalse(shared.busy)
        shared.retry(posting, model: owner)
        try await settled(shared)
        XCTAssertEqual(shared.status, L("云端已确认发布。"))
        XCTAssertNil(shared.failure)
        reading.refresh(device, model: viewer)
        try await settled(reading)
        guard case .available(let copies) = reading.viewer else { return XCTFail(reading.failure ?? "Expected an online viewer") }
        XCTAssertEqual(copies.first?.value, note.value)
        XCTAssertNotEqual(copies.first?.id, note.id)
        let copied = try XCTUnwrap(copies.first?.id)
        reading.copyNote(copied, in: device.id, model: viewer)
        viewer.copySecret("mock personal copy", session: viewer.session)
        reading.foreground(false, model: viewer)
        XCTAssertGreaterThan(viewer.clipboardSeconds, 0, "Closing a shared note must preserve a newer personal copy")
        reading.foreground(true, model: viewer)
        try await settled(reading)
        reading.copyNote(copied, in: device.id, model: viewer)
        XCTAssertGreaterThan(viewer.clipboardSeconds, 0)
        await objects.holdNextTwoLists()
        reading.refresh(device, model: viewer)
        XCTAssertEqual(viewer.clipboardSeconds, 0)
        reading.copyNote(copied, in: device.id, model: viewer)
        XCTAssertEqual(viewer.clipboardSeconds, 0)
        try await waitForHeldRead(objects)
        reading.foreground(false, model: viewer)
        reading.foreground(true, model: viewer)
        await objects.release()
        try await waitForHeldRead(objects)
        XCTAssertNil(reading.viewer, "An old foreground response cannot reopen shared notes")
        await objects.release()
        try await settled(reading)
        guard case .available = reading.viewer else { return XCTFail("Re-entry needs a fresh online read") }
        if ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] != nil {
            try await capture(owner, path: files.appendingPathComponent("shared-owner.png"))
            try await capture(viewer, path: files.appendingPathComponent("shared-viewer.png"))
            reading.select(device.id, model: viewer)
            try await settled(reading)
        }
        await objects.interruptNextCreate()
        shared.revoke(published, device: device.device.deviceID, model: owner)
        try await settled(shared)
        let removing = try XCTUnwrap(shared.registrations.first)
        XCTAssertTrue(removing.pending)
        XCTAssertEqual(removing.pendingAction, .removal(device.device.deviceID))
        XCTAssertTrue(removing.members.contains(device.device.deviceID))
        shared.retry(removing, model: owner)
        try await settled(shared)
        XCTAssertEqual(shared.status, L("设备已移出。可在系统面板中移除不再需要的 Apple ID，并按需轮换已共享的凭据。"))
        reading.refresh(device, model: viewer)
        XCTAssertNil(reading.viewer)
        try await settled(reading)
        XCTAssertEqual(reading.viewer, .removed)
        reading.close()
        viewer.sharedCloud = nil
        reading.load(viewer)
        try await settled(reading)
        XCTAssertTrue(reading.registrations.isEmpty)
        XCTAssertEqual(reading.cacheIDs, [device.id])
        reading.clearCache(device.id, model: viewer)
        try await settled(reading)
        XCTAssertNil(reading.failure)
        XCTAssertNil(reading.viewer)
        let account = try await ownerCloud.sharedAccount(published.account)
        try await store.setSharedRetirement(session, id: published.id, account: account, to: .pending)
        await ownerCloud.interruptNextReadback()
        shared.reconcile(published, action: .resume, model: owner)
        try await settled(shared)
        XCTAssertNotNil(shared.failure)
        XCTAssertEqual(shared.registrations.first?.retirement, .pending)
        shared.reconcile(published, action: .inspect, model: owner)
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertEqual(shared.registrations.first?.retirement, .pending)
        shared.reconcile(published, action: .resume, model: owner)
        try await settled(shared)
        XCTAssertEqual(shared.registrations.first?.retirement, .active)
        let recovered = try await workspace(files.appendingPathComponent("restored"), cloud: ownerCloud)
        let restoredStore = try XCTUnwrap(recovered.store)
        let password = "Fixture sharing passphrase"
        let backup = try await store.export(session, password: password, authorization: .masterPassword(password))
        let preview = try await restoredStore.inspect(backup, password: password, asCopy: true)
        let imported = try await restoredStore.restore(preview, alias: "Restored fixture", newPassword: password)
        let restoredSession = try await restoredStore.unlock(imported, password: password)
        recovered.show(try await restoredStore.contents(restoredSession), session: restoredSession)
        let recovery = recovered.sharedVaults
        recovery.load(recovered)
        try await settled(recovery)
        XCTAssertTrue(recovery.registrations.isEmpty)
        XCTAssertEqual(recovery.recoveryIDs, [published.id])
        recovery.recover(published.id, stop: false, model: recovered)
        try await settled(recovery)
        XCTAssertEqual(recovery.confirmedRecovery, published.id, recovery.failure ?? "")
        recovery.recover(published.id, stop: true, model: recovered)
        try await settled(recovery)
        XCTAssertNil(recovery.failure)
        XCTAssertTrue(recovery.registrations.isEmpty)
        let isActive = await ownerCloud.active
        XCTAssertFalse(isActive)
        shared.stop(published, model: owner)
        try await settled(shared)
        XCTAssertEqual(shared.registrations.first?.retirement, .retired)
        await ownerCloud.changeAccount()
        var oldAccountActionRan = false
        shared.perform(owner) { _ in oldAccountActionRan = true }
        try await settled(shared)
        XCTAssertFalse(oldAccountActionRan)
        XCTAssertNotNil(shared.failure)
        XCTAssertTrue(shared.registrations.isEmpty)
    }

    func testMountedSharedSheetAndLateResultsAfterLockOrAccountChange() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = FixtureCloud(objects: FixtureObjects(), namespace: "mount-fixture")
        let model = try await workspace(root, cloud: cloud)
        let shared = model.sharedVaults
        try await capture(model, path: root.appendingPathComponent("shared-sheet.png"))
        try await settled(shared)
        let session = try XCTUnwrap(model.session)
        let context = SharedActionContext(model: model, session: session, store: try XCTUnwrap(model.store),
                                          generation: CloudVaultSync.accountGeneration())
        NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
        XCTAssertThrowsError(try context.check())
        model.iCloudAccountDidChange()
        XCTAssertNil(shared.selectedID)
        let ref = SharedVaultRef(id: UUID(), location: "fixture/viewer", writable: false)
        await cloud.acceptFixtures([ref])
        shared.perform(model) { action in
            await cloud.changeAccount()
            _ = try await action.connection(ref)
        }
        try await settled(shared)
        XCTAssertEqual(shared.failure, L(VaultSyncError.account))
        shared.load(model)
        try await settled(shared)
        var resume: CheckedContinuation<Void, Never>?
        var returned = false, accepted = false
        shared.perform(model) { context in
            await withCheckedContinuation { resume = $0 }
            defer { returned = true }
            try context.check()
            accepted = true
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while resume == nil && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        guard resume != nil else { return XCTFail("Fixture action did not start") }
        model.showingSharedVaults = true
        model.lock()
        resume?.resume()
        while !returned && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(returned)
        XCTAssertFalse(accepted)
        XCTAssertFalse(shared.busy)
        XCTAssertFalse(model.showingSharedVaults)
        XCTAssertNil(shared.viewer)
        XCTAssertNil(shared.failure)
    }

    func testOwnerRechecksMissedStopAfterClosingSheetAndRetryingOfflineRead() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = FixtureCloud(objects: FixtureObjects(), namespace: "missed-stop")
        let model = try await workspace(root, cloud: cloud)
        let shared = model.sharedVaults
        shared.create(model)
        try await settled(shared)
        let draft = try XCTUnwrap(shared.registrations.first)
        shared.retry(draft, model: model)
        try await settled(shared)
        let record = try XCTUnwrap(shared.registrations.first)
        shared.select(nil, model: model)
        shared.stop(record, model: model)
        XCTAssertFalse(shared.busy, "A dismissed confirmation must not stop a previously selected vault")
        shared.approve(record, payload: "mock", code: "mock", model: model)
        XCTAssertFalse(shared.busy, "Dismissed approval must not contact the previous shared vault")
        shared.publish(record, note: Revision(id: UUID(), item: UUID(), parents: [],
                                              value: Entry(kind: .sharedNote, title: "Mock", secret: "mock")), model: model)
        XCTAssertFalse(shared.busy, "Dismissed publication must not contact the previous shared vault")
        let stillShared = await cloud.active
        XCTAssertTrue(stillShared)
        shared.select(record.id, model: model)
        try await settled(shared)
        XCTAssertEqual(shared.registrations.first?.retirement, .active)
        XCTAssertNil(shared.status)
        shared.close()
        try await cloud.stopSharedVault(record.cloudRef, account: record.account)
        shared.load(model)
        try await settled(shared)
        await cloud.interruptNextReadback()
        shared.select(record.id, model: model)
        try await settled(shared)
        XCTAssertEqual(shared.failure, L(VaultSyncError.interrupted))
        XCTAssertEqual(shared.registrations.first?.retirement, .active)
        shared.reload(model)
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertEqual(shared.registrations.first?.retirement, .retired)
        XCTAssertFalse(try XCTUnwrap(shared.registrations.first).canManageParticipants)
    }

    func testReopeningPendingOwnerRequiresExplicitResumeAndDetectsStopOnForeground() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = FixtureCloud(objects: FixtureObjects(), namespace: "pending-owner")
        let model = try await workspace(root, cloud: cloud)
        let shared = model.sharedVaults
        shared.create(model)
        try await settled(shared)
        let draft = try XCTUnwrap(shared.registrations.first)
        shared.retry(draft, model: model)
        try await settled(shared)
        shared.panelDidChange(vault: draft.id, model: model)
        try await settled(shared)
        shared.select(nil, model: model)
        shared.select(draft.id, model: model)
        try await settled(shared)
        let paused = try XCTUnwrap(shared.registrations.first)
        XCTAssertEqual(paused.retirement, .pending)
        if ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] != nil {
            try await capture(model, path: root.appendingPathComponent("shared-paused.png"))
        }
        shared.reconcile(paused, action: .resume, model: model)
        try await settled(shared)
        XCTAssertEqual(shared.registrations.first?.retirement, .active)
        shared.foreground(false, model: model)
        let (hold, release) = AsyncStream<Void>.makeStream()
        shared.perform(model) { _ in for await _ in hold {} }
        try await cloud.stopSharedVault(paused.cloudRef, account: paused.account)
        shared.foreground(true, model: model)
        release.finish()
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertEqual(shared.registrations.first?.retirement, .retired)
        if ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] != nil {
            try await capture(model, path: root.appendingPathComponent("shared-retired.png"))
        }
    }

    func testNativeStopCallbackDuringAnotherOperationRetiresResumedOwner() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = FixtureCloud(objects: FixtureObjects(), namespace: "callback-fixture")
        let model = try await workspace(root, cloud: cloud)
        let shared = model.sharedVaults
        shared.create(model)
        try await settled(shared)
        let draft = try XCTUnwrap(shared.registrations.first)
        shared.retry(draft, model: model)
        try await settled(shared)
        let published = try XCTUnwrap(shared.registrations.first)
        XCTAssertFalse(published.pending)
        let (hold, release) = AsyncStream<Void>.makeStream()
        shared.perform(model) { _ in for await _ in hold {} }
        try await cloud.stopSharedVault(published.cloudRef, account: published.account)
        shared.panelDidChange(vault: published.id, model: model)
        shared.panelDidChange(vault: published.id, model: model)
        release.finish()
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertEqual(shared.registrations.first?.retirement, .retired)
        XCTAssertEqual(shared.status, L("确认云端分享已停止。"))
    }

    func testViewerClipboardOnlyCopiesNotesFromMixedHistory() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let objects = FixtureObjects()
        let cloud = FixtureCloud(objects: objects, namespace: "viewer-fixture")
        let model = try await workspace(root, cloud: cloud)
        let shared = model.sharedVaults
        let id = UUID()
        let admin = SharedAdminKey(vaultID: id, pairingLocation: "fixture-zone")
        var (owner, genesis) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let ref = SharedVaultRef(id: id, location: "fixture/viewer", writable: false)
        await cloud.acceptFixtures([ref])
        await objects.seed(.external(id: SharedDirectory.objectID(seq: 1)), bytes: try genesis.encoded())
        shared.join(ref, payload: try SharedPairing.encode(admin.invite), code: SharedPairing.checkCode(admin.invite), model: model)
        try await settled(shared)
        let device = try XCTUnwrap(shared.registrations.first)
        let approval = try owner.add(device.device)
        await objects.seed(.external(id: SharedDirectory.objectID(seq: owner.seq)), bytes: try approval.encoded())
        let note = try owner.copyNote(Entry(kind: .sharedNote, title: "Synthetic note", secret: "Note body"))
        let legacy = Revision(id: UUID(), item: UUID(), parents: [], value: Entry(kind: .login, title: "Synthetic login", secret: "Fixture"))
        var oldToken = Entry(kind: .secret, title: "Managed fixture", secret: "Fixture")
        oldToken.service = "zerovault-shared-admin:" + id.uuidString
        let managed = Revision(id: UUID(), item: UUID(), parents: [], value: oldToken)
        let edited = Revision(id: UUID(), item: managed.item, parents: [managed.id],
                              value: Entry(kind: .sharedNote, title: "Legacy management item", secret: "Fixture"))
        for revision in [note, legacy, managed, edited] {
            let sealed = try owner.seal(revision)
            await objects.seed(.revision(epoch: sealed.epoch, id: revision.id), bytes: sealed.data)
        }
        shared.refresh(device, model: model)
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertEqual(shared.viewer, .available([note]))
        await cloud.interruptNextProbe()
        shared.refresh(device, model: model)
        try await settled(shared)
        XCTAssertNil(shared.selectedID)
        XCTAssertNil(shared.viewer)
        shared.reload(model)
        try await settled(shared)
        XCTAssertEqual(shared.selectedID, id)
        XCTAssertEqual(shared.viewer, .available([note]))
        shared.copyNote(legacy.id, in: id, model: model)
        shared.copyNote(edited.id, in: id, model: model)
        XCTAssertEqual(model.clipboardSeconds, 0)
        shared.copyNote(note.id, in: id, model: model)
        XCTAssertGreaterThan(model.clipboardSeconds, 0)
        shared.clearCache(id, model: model)
        try await settled(shared)
        XCTAssertEqual(shared.clearedCacheID, id)
        XCTAssertEqual(model.clipboardSeconds, 0)
        shared.foreground(false, model: model)
        shared.foreground(true, model: model)
        XCTAssertFalse(shared.busy, "Returning to the app must not silently refill a cleared cache")
        XCTAssertNil(shared.viewer)
        if ProcessInfo.processInfo.environment["ZV_SHARED_UI_SNAPSHOT_DIR"] != nil {
            try await capture(model, path: root.appendingPathComponent("shared-cleared.png"))
        }
        shared.refresh(device, model: model)
        try await settled(shared)
        XCTAssertNil(shared.clearedCacheID)
        XCTAssertEqual(shared.viewer, .available([note]))
        shared.perform(model) { _ in
            shared.foreground(false, model: model)
            shared.foreground(true, model: model)
            throw VaultError.authentication
        }
        try await settled(shared)
        XCTAssertEqual(shared.failure, L(VaultError.authentication))
        XCTAssertNil(shared.viewer, "A failed authentication must not automatically reopen the shared notes")
        XCTAssertEqual(model.clipboardSeconds, 0)
        shared.reload(model)
        try await settled(shared)
        XCTAssertEqual(shared.viewer, .available([note]))
        shared.select(nil, model: model)
        shared.refresh(device, model: model)
        XCTAssertFalse(shared.busy, "Ignore actions left over from the previous selection")
        XCTAssertNil(shared.viewer)
        await cloud.interruptNextProbe()
        shared.select(id, model: model)
        try await settled(shared)
        await cloud.changeAccount()
        shared.reload(model)
        try await settled(shared)
        XCTAssertEqual(shared.failure, L(VaultSyncError.account))
        XCTAssertNil(shared.selectedID)
        XCTAssertNil(shared.viewer)
        shared.close()
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testPendingInvitationsSurvivePersonalLockAndFollowAccountGeneration() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let model = try await workspace(root, cloud: FixtureCloud(objects: FixtureObjects(), namespace: "invite-fixture"))
        let panel = CloudKitSharingPanel.shared
        defer { while let item = panel.pending { panel.dismissInvitation(item.id) } }
        func invite(_ zone: String) -> CloudKitSharingPanel.Pending {
            let id = CKRecord.ID(recordName: "cloudkit.zoneshare", zoneID: .init(zoneName: zone, ownerName: "Synthetic owner"))
            return .init(container: "Synthetic container", recordID: id, generation: CloudVaultSync.accountGeneration()) { _ in
                throw VaultSyncError.configuration
            }
        }
        let first = invite("First")
        let second = invite("Second")
        panel.receive(first)
        panel.receive(second)
        let updated = invite("First")
        panel.receive(updated)
        XCTAssertEqual(panel.pendingCount, 2)
        try await capture(model, path: root.appendingPathComponent("shared-invitations.png"))
        XCTAssertEqual(panel.pending?.id, updated.id)
        panel.dismissInvitation(first.id)
        model.selected = try XCTUnwrap(model.session).box
        model.lock()
        XCTAssertNil(model.session)
        XCTAssertEqual(panel.pending?.id, updated.id)
        model.unlock(model.unlockSelection, password: "Fixture sharing passphrase")
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while model.busy && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNotNil(model.session)
        XCTAssertEqual(panel.pending?.id, updated.id)
        panel.dismissInvitation(updated.id)
        XCTAssertEqual(panel.pendingCount, 1)
        XCTAssertEqual(panel.pending?.id, second.id)

        NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
        XCTAssertNil(panel.pending)
        let fresh = invite("New account")
        panel.receive(fresh)
        model.iCloudAccountDidChange()
        panel.receive(second)
        XCTAssertEqual(panel.pending?.id, fresh.id)
        XCTAssertTrue(model.showingSharedVaults)
        panel.dismissInvitation(fresh.id)
        XCTAssertNil(panel.pending)
    }

    func testReplacingInvitationDuringAcceptancePreservesNewDeliveryAndAllowsRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let model = try await workspace(root, cloud: FixtureCloud(objects: FixtureObjects(), namespace: "retry-fixture"))
        let panel = CloudKitSharingPanel.shared
        let shared = model.sharedVaults
        let ref = SharedVaultRef(id: UUID(), location: "fixture/accepted", writable: false)
        let record = CKRecord.ID(recordName: "cloudkit.zoneshare", zoneID: .init(zoneName: "Synthetic", ownerName: "Owner"))
        let generation = CloudVaultSync.accountGeneration()
        let started = expectation(description: "Initial delivery reached acceptance")
        let (waiting, resume) = AsyncStream<Void>.makeStream()
        let first = CloudKitSharingPanel.Pending(container: "Synthetic", recordID: record, generation: generation) { _ in
            started.fulfill()
            for await _ in waiting {}
            return ref
        }
        var attempts = 0
        let next = CloudKitSharingPanel.Pending(container: first.container, recordID: record, generation: generation) { _ in
            attempts += 1
            if attempts == 1 { throw VaultSyncError.interrupted }
            return ref
        }
        defer { panel.dismissInvitation(first.id); panel.dismissInvitation(next.id); resume.finish() }
        panel.receive(first)
        shared.accept(first, model: model)
        await fulfillment(of: [started], timeout: 4)
        panel.receive(next)
        resume.finish()
        try await settled(shared)
        XCTAssertEqual(panel.pending?.id, next.id)
        XCTAssertTrue(shared.accepted.isEmpty)
        XCTAssertNil(shared.selectedID)
        shared.accept(next, model: model)
        try await settled(shared)
        XCTAssertEqual(panel.pending?.id, next.id)
        XCTAssertNotNil(shared.failure)
        shared.accept(next, model: model)
        try await settled(shared)
        XCTAssertNil(shared.failure)
        XCTAssertNil(panel.pending)
        XCTAssertEqual(shared.accepted, [ref])
        XCTAssertEqual(shared.selectedID, ref.id)
    }
}
