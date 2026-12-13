import XCTest
import CryptoKit
import CloudKit
import os
@testable import VaultCore

private let pw = "Synthetic fixture pw passphrase"

/// In-memory immutable-manifest backend; `failNext` simulates an interrupted round.
private final class FakeBackend: SyncBackend, @unchecked Sendable {
    let kind = SyncBackendKind.googleDrive
    let capabilities = SyncBackendCapabilities(pushNotifications: false, incrementalCursor: false,
                                               immutableManifests: true, externalObjects: true, limit: .standard)
    var namespace = "synthetic-account"
    var graph = ManifestGraph()
    var revisions: [UUID: Data] = [:]
    var failNext: Error?
    var accountGeneration = UUID()
    var changeAccountAfterExchange = false

    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: kind, id: namespace) }
    func accountValidator() -> SyncAccountValidation {
        let generation = accountGeneration
        return SyncAccountValidation { [self] publish in
            guard accountGeneration == generation else { throw VaultSyncError.account }
            try publish()
        }
    }
    func discover(name: String, credential: VaultDiscoveryCredential, open: VaultManifestOpener) async throws -> DiscoveredVault {
        throw VaultSyncError.unsupported
    }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        SyncDelta(records: revisions, checkpoint: Data([9]))
    }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let resolution = try await resolve(try graph.heads())
        if let publish = resolution.publish { try graph.insert(publish) }
        try await validate()
        if let failure = failNext { failNext = nil; throw failure }
        revisions.merge(offer.pending) { old, _ in old }
        if changeAccountAfterExchange { accountGeneration = UUID() }
        return SyncExchangeResult(delta: SyncDelta(records: revisions, acknowledged: Set(offer.pending.keys), checkpoint: Data([1])),
                                  manifest: resolution.selected)
    }
}

final class SyncBackendTests: XCTestCase {
    private func device() throws -> VaultStore {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
    }

    func testObjectPathsRoundTripAndRejectMalformedNames() throws {
        let id = UUID(), hash = Data(SHA256.hash(data: Data("synthetic".utf8)))
        for object in [SyncObjectPath.manifest(hash: hash), .revision(epoch: 0, id: id), .revision(epoch: 7, id: id), .external(id: "members-1")] {
            XCTAssertEqual(SyncObjectPath(path: object.path), object)
        }
        XCTAssertEqual(SyncObjectPath.revision(epoch: 0, id: id).path, "e/0/r/" + id.uuidString)
        for bad in ["manifests/zz.json", "manifests/ab.json", "e/01/r/" + id.uuidString, "e/0/r/" + id.uuidString.lowercased(),
                    "ext/../x", "ext/", "other/x", "manifests/" + hash.hexString.uppercased() + ".json"] {
            XCTAssertNil(SyncObjectPath(path: bad), bad)
        }
    }

    func testErrorKindsAreBackendNeutral() {
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.passwords), .conflict)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.signedOut), .auth)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.interrupted), .retryable)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.sizeLimit), .quota)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.record), .permanent)
        XCTAssertEqual(SyncErrorKind(error: URLError(.networkConnectionLost)), .retryable)
        XCTAssertEqual(SyncErrorKind(error: URLError(.userAuthenticationRequired)), .auth)
    }

    func testVersionOneManifestStaysByteCompatibleAndAddressable() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成清单", password: pw)
        try await store.enableSync(session, account: "a")
        let offer = try await store.offer(session, account: "a")
        let bytes = try offer.manifest.encoded()
        XCTAssertNil(bytes.range(of: Data("parents".utf8)))
        XCTAssertEqual(offer.manifest.version, 1)
        let decoded = try CloudManifest.decode(bytes, hash: offer.manifest.hash())
        let key = try await store.key(session)
        XCTAssertEqual(try decoded.verify(id: session.box.id, key: key), session.box)
        XCTAssertThrowsError(try CloudManifest.decode(bytes, hash: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try CloudManifest.decode(Data(repeating: 0x20, count: CloudManifest.maxBytes + 1), hash: Data()))
    }

    func testImmutableManifestAuthenticatesParentsAndGraphFindsHeads() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成清单", password: pw)
        try await store.enableSync(session, account: "a")
        let offer = try await store.offer(session, account: "a")
        let key = try await store.key(session)
        let root = try CloudManifest(box: session.box, master: offer.manifest.master, key: key, parents: [])
        let child = try CloudManifest(box: session.box, master: offer.manifest.master, key: key, parents: [root.hash()])
        XCTAssertEqual(try child.verify(id: session.box.id, key: key), session.box)

        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(child)) as? [String: Any])
        json["parents"] = [String]()
        let forged = try JSONDecoder().decode(CloudManifest.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertThrowsError(try forged.verify(id: session.box.id, key: key))

        var graph = ManifestGraph()
        try graph.insert(offer.manifest) // legacy single manifest
        try graph.insert(root)
        XCTAssertEqual(try graph.heads().count, 2, "unrelated roots are concurrent")
        var linear = ManifestGraph()
        try linear.insert(root)
        try linear.insert(child)
        XCTAssertEqual(try linear.heads().map { try $0.hash() }, [try child.hash()])
        var dangling = ManifestGraph()
        try dangling.insert(child)
        XCTAssertThrowsError(try dangling.heads()) { guard case VaultSyncError.record = $0 else { return XCTFail("\($0)") } }
    }

    func testConcurrentPasswordHeadsRequireChoiceAndMergeOnResolve() async throws {
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "合成冲突", password: pw)
        try await a.enableSync(sa, account: "n")
        let base = try await a.offer(sa, account: "n")
        let delta = SyncDelta(checkpoint: Data([1]))
        try await a.commit(delta, manifest: base.manifest, offer: base, session: sa)
        let box = try await b.importCloudBox(id: sa.box.id, name: "合成冲突", password: pw, manifest: base.manifest, delta: delta, account: "n")
        let sb = try await b.unlock(box, password: pw)
        let key = try await a.key(sa)
        let root = try CloudManifest(box: sa.box, master: base.manifest.master, key: key, parents: [])
        try await a.changePassword(sa, current: pw, new: "Synthetic fixture a passphrase")
        try await b.changePassword(sb, current: pw, new: "Synthetic fixture b passphrase")
        let offerA = try await a.offer(sa, account: "n"), offerB = try await b.offer(sb, account: "n")
        let rootHash = try root.hash()
        let headA = try CloudManifest(box: sa.box, master: offerA.manifest.master, key: key, parents: [rootHash])
        let headB = try CloudManifest(box: sa.box, master: offerB.manifest.master, key: key, parents: [rootHash])
        var graph = ManifestGraph()
        for m in [root, headA, headB] { try graph.insert(m) }
        let heads = try graph.heads()
        XCTAssertEqual(heads.count, 2)

        do {
            _ = try await a.resolve(heads, offer: offerA, session: sa, choice: .automatic, immutable: true)
            XCTFail("Concurrent heads were silently resolved")
        } catch VaultSyncError.passwords {}

        let local = try await a.resolve(heads, offer: offerA, session: sa, choice: .local, immutable: true)
        XCTAssertEqual(local.action, .upload)
        let publish = try XCTUnwrap(local.publish)
        XCTAssertEqual(Set(publish.parents ?? []), Set(try heads.map { try $0.hash() }))
        XCTAssertEqual(try CloudManifest.digest(publish.master), try CloudManifest.digest(offerA.manifest.master))

        let cloud = try await a.resolve(heads, offer: offerA, session: sa, choice: .cloud, immutable: true)
        XCTAssertEqual(cloud.action, .download)
        XCTAssertEqual(try CloudManifest.digest(cloud.selected.master), try CloudManifest.digest(offerB.manifest.master))
        XCTAssertNotNil(cloud.publish)

        // The merge manifest converges every device to one head.
        try graph.insert(publish)
        XCTAssertEqual(try graph.heads().count, 1)
        let single = try graph.heads()
        do {
            _ = try await b.resolve(single, offer: offerB, session: sb, choice: .automatic, immutable: true)
            XCTFail("b's local password change was overwritten")
        } catch VaultSyncError.passwords {}
        let accepted = try await b.resolve(single, offer: offerB, session: sb, choice: .cloud, immutable: true)
        XCTAssertEqual(accepted.action, .download)
        XCTAssertNil(accepted.publish)
    }

    func testStaleRemoteIsReplacedAndLegacyManifestIsKept() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成旧版", password: pw)
        try await store.enableSync(session, account: "n")
        let first = try await store.offer(session, account: "n")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: first.manifest, offer: first, session: session)
        let same = try await store.offer(session, account: "n")
        let keep = try await store.resolve([first.manifest], offer: same, session: session, choice: .automatic, immutable: false)
        XCTAssertEqual(keep.action, .keep)
        XCTAssertNil(keep.publish)
        try await store.changePassword(session, current: pw, new: "Synthetic fixture next passphrase")
        let changed = try await store.offer(session, account: "n")
        let upload = try await store.resolve([first.manifest], offer: changed, session: session, choice: .automatic, immutable: false)
        XCTAssertEqual(upload.action, .upload)
        XCTAssertNil(upload.publish, "legacy backends overwrite the version 1 record")
        let immutable = try await store.resolve([first.manifest], offer: changed, session: session, choice: .automatic, immutable: true)
        XCTAssertEqual(immutable.publish?.version, 2)
        XCTAssertEqual(immutable.publish?.parents, [try first.manifest.hash()])
    }

    func testCoordinatorCommitsAndKeepsProgressAfterInterruption() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成协调", password: pw)
        try await store.save(Entry(kind: .note, title: "合成条目", secret: "synthetic"), item: UUID(), parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)

        backend.failNext = VaultSyncError.interrupted
        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("Interrupted round committed")
        } catch VaultSyncError.interrupted {}
        var state = try await store.syncState(session.box)
        XCTAssertNil(state?.checkpoint)
        XCTAssertTrue(state?.confirmed.isEmpty == true)

        try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
        state = try await store.syncState(session.box)
        XCTAssertEqual(state?.confirmed.count, 1)
        XCTAssertEqual(state?.account, "synthetic-account")
        XCTAssertEqual(try backend.graph.heads().count, 1)

        backend.namespace = "other-account"
        do {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
            XCTFail("Account switch accepted")
        } catch VaultSyncError.account {}
    }

    func testReturningToTheSameAccountDoesNotCommitAnOldRound() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成账号切换", password: pw)
        try await store.save(Entry(kind: .note, title: "合成", secret: "synthetic"), item: UUID(), parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        backend.changeAccountAfterExchange = true

        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("An old round committed after an account change")
        } catch VaultSyncError.account {}
        let state = try await store.syncState(session.box)
        XCTAssertNil(state?.checkpoint)
        XCTAssertTrue(state?.confirmed.isEmpty == true)
    }

    func testAccountGateEnclosesSQLiteCommitAndCloudImportPublication() async throws {
        let source = try device(), destination = try device()
        let session = try await source.createAndUnlock(name: "Synthetic publication gate", password: pw)
        try await source.enableSync(session, account: "synthetic")
        let offer = try await source.offer(session, account: "synthetic")
        let sourceFile = await source.url(session.box.name)
        let destinationFile = await destination.url(session.box.name)
        let cursor = Data([7])
        let delta = SyncDelta(checkpoint: cursor)
        let commitChecks = OSAllocatedUnfairLock(initialState: [Data?]())
        let commitGate = SyncAccountValidation { publish in
            try publish()
            let bytes = try XCTUnwrap(Database(sourceFile).cloudState())
            let state = try JSONDecoder().decode(SyncState.self, from: bytes)
            commitChecks.withLock { $0.append(state.checkpoint) }
        }
        try await source.commit(delta, manifest: offer.manifest, offer: offer, session: session, validateAccount: commitGate)
        XCTAssertEqual(commitChecks.withLock { $0 }, [nil, Optional(cursor)])

        let importChecks = OSAllocatedUnfairLock(initialState: [Bool]())
        let importGate = SyncAccountValidation { publish in
            try publish()
            importChecks.withLock { $0.append(FileManager.default.fileExists(atPath: destinationFile.path)) }
        }
        _ = try await destination.importCloudBox(id: session.box.id, name: session.box.name, password: pw,
                                                 manifest: offer.manifest, delta: delta, account: "synthetic",
                                                 validateAccount: importGate)
        XCTAssertEqual(importChecks.withLock { $0 }, [false, false, true])
    }

    func testCloudKitAccountNotificationBeforeSQLiteCommitRollsBackThenAllowsFreshRound() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成账号通知", password: pw)
        try await store.enableSync(session, account: "fixture")
        let offer = try await store.offer(session, account: "fixture")
        let generation = CloudVaultSync.accountValidator()
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let changeBeforeCommit = SyncAccountValidation { publish in
            let committing = calls.withLock { $0 += 1; return $0 == 2 }
            if committing { NotificationCenter.default.post(name: .CKAccountChanged, object: nil) }
            try generation(publish)
        }
        let delta = SyncDelta(checkpoint: Data([1]))
        do {
            try await store.commit(delta, manifest: offer.manifest, offer: offer, session: session, validateAccount: changeBeforeCommit)
            XCTFail("An old CloudKit generation advanced the cursor")
        } catch VaultSyncError.account {}
        let after = try await store.syncState(session.box)
        XCTAssertEqual(after, offer.state)
        let retry = try await store.offer(session, account: "fixture")
        try await store.commit(delta, manifest: retry.manifest, offer: retry, session: session, validateAccount: CloudVaultSync.accountValidator())
        let committed = try await store.syncState(session.box)
        XCTAssertEqual(committed?.checkpoint, delta.checkpoint)
    }

    func testCloudKitSkipsManifestPublicationWhenConfirmedRevisionIsMissing() async throws {
        let zone = CKRecordZone.ID(zoneName: "synthetic-zone")
        let revisionID = UUID()
        var state = SyncState(account: "synthetic")
        state.confirmed = [revisionID]
        let sends = OSAllocatedUnfairLock(initialState: 0)
        let publish: @Sendable () async throws -> Void = { sends.withLock { $0 += 1 } }
        let missing = try RevisionExchange(zone: zone, outgoing: [:], state: state, limit: .standard, validate: {})
        do {
            try await missing.prepareToSend(fullSnapshot: true, beforeSending: publish)
            XCTFail("Published a manifest over incomplete remote history")
        } catch VaultSyncError.remoteDataLost {}
        XCTAssertEqual(sends.withLock { $0 }, 0)

        let complete = try RevisionExchange(zone: zone, outgoing: [:], initialRecords: [revisionID: Data([1])],
                                            state: state, limit: .standard, validate: {})
        try await complete.prepareToSend(fullSnapshot: true, beforeSending: publish)
        XCTAssertEqual(sends.withLock { $0 }, 1)
    }

    func testConfirmedRemoteLossPausesWithoutDiscardingLocalHistoryOrCursor() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成云端丢失", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .note, title: "合成", secret: "synthetic"), item: item, parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let saved = try await store.syncState(session.box)

        backend.failNext = VaultSyncError.remoteDataLost
        do {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
            XCTFail("Missing remote data was accepted")
        } catch VaultSyncError.remoteDataLost {}
        let after = try await store.syncState(session.box)
        let local = try await store.heads(session)
        XCTAssertEqual(after?.checkpoint, saved?.checkpoint)
        XCTAssertEqual(after?.confirmed, saved?.confirmed)
        XCTAssertEqual(after?.account, saved?.account)
        XCTAssertEqual(after?.enabled, false)
        XCTAssertEqual(after?.remoteMissing, true)
        XCTAssertEqual(local.map(\.item), [item])
        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("The old binding was re-enabled")
        } catch VaultSyncError.remoteDataLost {}
    }

    func testLocalSyncSummaryCountsLiveItemsAndRetainsTheLastSyncTime() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成同步摘要", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .note, title: "合成", secret: "synthetic"), item: item, parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let shown = try await store.syncSummary(session.box)
        XCTAssertEqual(shown?.itemCount, 1)
        XCTAssertNotNil(shown?.lastSyncedAt)

        let heads = try await store.heads(session)
        try await store.save(nil, item: item, parents: Set(heads.map(\.id)), session: session)
        let updated = try await store.syncSummary(session.box)
        XCTAssertEqual(updated?.itemCount, 0)
        XCTAssertEqual(updated?.lastSyncedAt, shown?.lastSyncedAt)
        XCTAssertNotNil(updated?.lastModifiedAt)
    }
}
