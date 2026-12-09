import XCTest
import CryptoKit
@testable import VaultCore

private let pw = "Synthetic fixture pw passphrase"

/// In-memory Drive v3 subset: appDataFolder files, changes feed, multipart/resumable upload and OAuth token endpoint.
private final class MockDrive: DriveTransport, @unchecked Sendable {
    struct File { var name: String; var props: [String: String]; var data: Data; var trashed = false; var parents: [String] = []; var isFolder = false }
    private let lock = NSLock()
    var files: [String: File] = [:]
    var log: [String] = []
    var changes: [String] = []
    var permission = "synthetic-sub"
    var folder = "synthetic-root"
    var accessToken = "access-1"
    var refreshCount = 0
    var refreshFails = false
    var cursorInvalid = false
    var failUploadsAfter: Int?
    var uploads = 0
    var pendingResumable: (Data, URL)?
    var nextID = 0

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        lock.lock(); defer { lock.unlock() }
        let url = request.url!
        log.append((request.httpMethod ?? "GET") + " " + url.path)
        func reply(_ status: Int, _ body: Any? = nil, raw: Data? = nil, headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
            let data = raw ?? (body.flatMap { try? JSONSerialization.data(withJSONObject: $0) } ?? Data())
            return (data, HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!)
        }
        let query = Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        if url.host == "oauth2.googleapis.com" {
            let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
            if refreshFails { return reply(400, ["error": "invalid_grant"]) }
            refreshCount += 1
            accessToken = "access-\(refreshCount + 1)"
            _ = form
            return reply(200, ["access_token": accessToken, "expires_in": 3600])
        }
        guard request.value(forHTTPHeaderField: "Authorization") == "Bearer " + accessToken else { return reply(401) }
        let path = url.path
        switch (request.httpMethod ?? "GET", path) {
        case ("GET", "/drive/v3/about"): return reply(200, ["user": ["permissionId": permission]])
        case ("GET", "/drive/v3/files/appDataFolder"): return reply(200, ["id": folder])
        case ("GET", "/drive/v3/changes/startPageToken"): return reply(200, ["startPageToken": String(changes.count)])
        case ("GET", "/drive/v3/changes"):
            if cursorInvalid { return reply(410) }
            guard let from = Int(query["pageToken"] ?? ""), from <= changes.count else { return reply(404) }
            let list = changes[from...].compactMap { id -> [String: Any]? in
                guard let file = files[id] else { return ["fileId": id, "removed": true] }
                return ["fileId": id, "removed": false, "file": ["id": id, "name": file.name, "size": String(file.data.count), "trashed": file.trashed, "parents": file.parents]]
            }
            return reply(200, ["changes": list, "newStartPageToken": String(changes.count)])
        case ("GET", "/drive/v3/files"):
            let q = query["q"] ?? ""
            var matches = files.filter { !$0.value.trashed }
            if let r = q.range(of: "key='kind' and value='"), let end = q[r.upperBound...].firstIndex(of: "'") {
                let kind = String(q[r.upperBound..<end])
                matches = matches.filter { $0.value.props["kind"] == kind }
            }
            if let r = q.range(of: "key='zv' and value='"), let end = q[r.upperBound...].firstIndex(of: "'") {
                let vault = String(q[r.upperBound..<end])
                matches = matches.filter { $0.value.props["zv"] == vault }
            }
            if let r = q.range(of: "' in parents"), let start = q[..<r.lowerBound].lastIndex(of: "'") {
                let parent = String(q[q.index(after: start)..<r.lowerBound])
                matches = matches.filter { $0.value.parents.contains(parent) }
            }
            if q.contains("mimeType = 'application/vnd.google-apps.folder'") {
                matches = matches.filter { $0.value.isFolder && $0.value.name.hasPrefix("ZeroVault-") }
            } else if q.contains(" in parents") == false {
                matches = matches.filter { !$0.value.isFolder }
            }
            if let r = q.range(of: "name = '"), let end = q[r.upperBound...].firstIndex(of: "'") {
                let name = String(q[r.upperBound..<end])
                matches = matches.filter { $0.value.name == name }
            }
            if q.hasPrefix("name = '"), let end = q.dropFirst(8).firstIndex(of: "'") {
                let name = String(q[q.index(q.startIndex, offsetBy: 8)..<end])
                matches = matches.filter { $0.value.name == name }
            }
            let list = matches.sorted { $0.key < $1.key }.map { ["id": $0.key, "name": $0.value.name, "size": String($0.value.data.count), "capabilities": ["canAddChildren": true]] as [String: Any] }
            return reply(200, ["files": list])
        case ("POST", "/drive/v3/files"):
            let meta = try! JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as! [String: Any]
            nextID += 1
            let id = "folder-\(nextID)"
            files[id] = File(name: meta["name"] as! String, props: [:], data: Data(), isFolder: true)
            changes.append(id)
            return reply(200, ["id": id])
        case ("POST", "/upload/drive/v3/files"):
            uploads += 1
            if let limit = failUploadsAfter, uploads > limit { return reply(503) }
            if query["uploadType"] == "resumable" {
                let meta = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
                pendingResumable = (Data(meta.utf8), URL(string: "https://www.googleapis.com/upload/session/\(uploads)")!)
                return reply(200, [:], headers: ["Location": "https://www.googleapis.com/upload/session/\(uploads)"])
            }
            let body = request.httpBody ?? Data()
            let separator = Data("\r\n\r\n".utf8)
            let first = body.range(of: separator)!
            let second = body.range(of: separator, in: first.upperBound..<body.endIndex)!
            let jsonEnd = body.range(of: Data("\r\n--zv".utf8), in: first.upperBound..<body.endIndex)!
            let meta = try! JSONSerialization.jsonObject(with: body[first.upperBound..<jsonEnd.lowerBound]) as! [String: Any]
            let closing = body.range(of: Data("\r\n--zv".utf8), options: .backwards)!
            return reply(200, ["id": add(meta, body[second.upperBound..<closing.lowerBound]) ])
        case ("PUT", "/upload/session/\(uploads)"):
            guard let (meta, _) = pendingResumable else { return reply(400) }
            let object = try! JSONSerialization.jsonObject(with: meta) as! [String: Any]
            return reply(200, ["id": add(object, request.httpBody ?? Data())])
        default:
            if request.httpMethod == "GET", path.hasPrefix("/drive/v3/files/"), query["alt"] == "media" {
                guard let file = files[String(path.dropFirst("/drive/v3/files/".count))] else { return reply(404) }
                return reply(200, raw: file.data)
            }
            return reply(404)
        }
    }

    private func add(_ meta: [String: Any], _ data: Data) -> String {
        nextID += 1
        let id = "file-\(nextID)"
        files[id] = File(name: meta["name"] as! String, props: meta["appProperties"] as! [String: String], data: Data(data),
                         parents: meta["parents"] as? [String] ?? [])
        changes.append(id)
        return id
    }

    func names(kind: String) -> [String] { files.values.filter { $0.props["kind"] == kind }.map(\.name).sorted() }
}

private final class MemoryTokens: GoogleDriveTokenStore, @unchecked Sendable {
    var token: GoogleDriveToken? = GoogleDriveToken(accessToken: "access-1", refreshToken: "refresh-1", expiresAt: .distantFuture)
    init(sharing: Bool = false) {
        if sharing { token?.scopes.append(GoogleDriveScope.file.rawValue) }
    }
    func load() throws -> GoogleDriveToken? { token }
    func save(_ token: GoogleDriveToken) throws { self.token = token }
    func clear() throws { token = nil }
}

/// Legacy-style backend standing in for CloudKit during migration tests.
private final class OldBackend: SyncBackend, @unchecked Sendable {
    let kind = SyncBackendKind.cloudKit
    let capabilities = SyncBackendCapabilities(pushNotifications: true, incrementalCursor: true,
                                               immutableManifests: false, externalObjects: false, limit: .standard)
    var manifest: CloudManifest?
    var revisions: [UUID: Data] = [:]
    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: .cloudKit, id: "old-account") }
    func discover(name: String, credential: VaultDiscoveryCredential, open: VaultManifestOpener) async throws -> DiscoveredVault { throw VaultSyncError.unsupported }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta { SyncDelta() }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit, validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let resolution = try await resolve(manifest.map { [$0] } ?? [])
        if resolution.action == .upload { manifest = resolution.selected }
        revisions.merge(offer.pending) { old, _ in old }
        return SyncExchangeResult(delta: SyncDelta(records: revisions, acknowledged: Set(offer.pending.keys), checkpoint: Data([1])), manifest: resolution.selected)
    }
}

final class GoogleDriveSyncTests: XCTestCase {
    private func device() throws -> VaultStore {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
    }
    private func backend(_ drive: MockDrive, tokens: MemoryTokens = MemoryTokens()) -> GoogleDriveSyncBackend {
        GoogleDriveSyncBackend(oauth: GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: drive),
                               tokens: tokens, transport: drive)
    }
    private func note(_ store: VaultStore, _ session: Session, _ title: String) async throws {
        try await store.save(Entry(kind: .note, title: title, secret: "synthetic"), item: UUID(), parents: [], session: session)
    }

    func testTwoDevicesConvergeThroughDriveIncrementally() async throws {
        let drive = MockDrive()
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "合成云盘", password: pw)
        try await note(a, sa, "第一条")
        let syncA = SyncCoordinator(backend: backend(drive), store: a)
        try await syncA.synchronize(sa, enable: true, passwordChoice: .automatic)
        XCTAssertEqual(drive.names(kind: "manifest").count, 1)
        XCTAssertEqual(drive.names(kind: "rev").count, 1)
        XCTAssertTrue(drive.names(kind: "rev")[0].hasPrefix("zv2/" + sa.box.id.uuidString + "/e/0/r/"))

        let syncB = SyncCoordinator(backend: backend(drive), store: b)
        let box = try await syncB.download(name: "合成云盘", credential: .masterPassword(pw))
        let sb = try await b.unlock(box, password: pw)
        let n2039 = try await b.heads(sb).count
        XCTAssertEqual(n2039, 1)

        try await note(a, sa, "第二条")
        try await syncA.synchronize(sa, enable: false, passwordChoice: .automatic)
        drive.log.removeAll()
        try await syncB.synchronize(sb, enable: false, passwordChoice: .automatic)
        let n5668 = try await b.heads(sb).count
        XCTAssertEqual(n5668, 2)
        XCTAssertTrue(drive.log.contains("GET /drive/v3/changes"), "incremental pull used the stored cursor")
        XCTAssertFalse(drive.log.contains("GET /drive/v3/changes/startPageToken"), "no full listing needed")
        let checkpoint = try await b.syncState(sb.box)?.checkpoint
        XCTAssertNotNil(checkpoint)
    }

    func testDefaultRedirectURIDerivation() {
        XCTAssertEqual(
            GoogleDriveVaultSync.defaultRedirectURI(for: " 12345-abc_XYZ.apps.googleusercontent.com "),
            "com.googleusercontent.apps.12345-abc_XYZ:/oauth2redirect"
        )
        XCTAssertNil(GoogleDriveVaultSync.defaultRedirectURI(for: "not-a-google-client-id"))
        XCTAssertNil(GoogleDriveVaultSync.defaultRedirectURI(for: ".apps.googleusercontent.com"))
        XCTAssertNil(GoogleDriveVaultSync.defaultRedirectURI(for: "bad/id.apps.googleusercontent.com"))
    }

    func testSyncBackendReportsCloudKitWhenPersistedBackendIsNilAndGoogleDriveAfterBind() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "兼容箱", password: pw)
        let before = try await store.syncBackend(session.box)
        XCTAssertNil(before)

        try await store.enableSync(session, account: "icloud-acct", backend: .cloudKit)
        let rawCloudState = try await store.syncState(session.box)
        XCTAssertNil(rawCloudState?.backend, "CloudKit persists backend as nil for backward compatibility")
        let cloudBackend = try await store.syncBackend(session.box)
        XCTAssertEqual(cloudBackend, .cloudKit)

        let drive = MockDrive()
        let store2 = try device()
        let session2 = try await store2.createAndUnlock(name: "云盘箱", password: pw)
        let coordinator = SyncCoordinator(backend: backend(drive), store: store2)
        try await coordinator.synchronize(session2, enable: true, passwordChoice: .automatic)
        let driveBackend = try await store2.syncBackend(session2.box)
        XCTAssertEqual(driveBackend, .googleDrive)
    }

    func testInvalidCursorFallsBackToFullListing() async throws {
        let drive = MockDrive()
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "合成游标", password: pw)
        try await note(a, sa, "一")
        let syncA = SyncCoordinator(backend: backend(drive), store: a)
        try await syncA.synchronize(sa, enable: true, passwordChoice: .automatic)
        let syncB = SyncCoordinator(backend: backend(drive), store: b)
        let sb = try await b.unlock(try await syncB.download(name: "合成游标", credential: .masterPassword(pw)), password: pw)
        try await note(a, sa, "二")
        try await syncA.synchronize(sa, enable: false, passwordChoice: .automatic)

        drive.cursorInvalid = true
        drive.log.removeAll()
        try await syncB.synchronize(sb, enable: false, passwordChoice: .automatic)
        let n5668 = try await b.heads(sb).count
        XCTAssertEqual(n5668, 2)
        let tokenIndex = try XCTUnwrap(drive.log.firstIndex(of: "GET /drive/v3/changes/startPageToken"))
        XCTAssertTrue(drive.log[(tokenIndex + 1)...].contains("GET /drive/v3/files"), "fresh cursor is taken before the full listing")
    }

    func testCorruptCheckpointIsTreatedAsInvalid() async throws {
        let drive = MockDrive()
        let a = try device()
        let sa = try await a.createAndUnlock(name: "合成坏游标", password: pw)
        try await note(a, sa, "一")
        let sync = SyncCoordinator(backend: backend(drive), store: a)
        try await sync.synchronize(sa, enable: true, passwordChoice: .automatic)
        let state = try await a.syncState(sa.box)
        XCTAssertEqual(state?.backend, .googleDrive)
        XCTAssertNotNil(state?.checkpoint)
        let delta = try await backend(drive).stageBackground(box: sa.box, state: XCTUnwrap(state).withCheckpoint(Data([0xff])), validate: {})
        XCTAssertNotNil(delta.checkpoint)
    }

    func testSameNameRevisionIsReadBackNotRewrittenAndTamperIsRejected() async throws {
        let drive = MockDrive()
        let a = try device()
        let sa = try await a.createAndUnlock(name: "合成回读", password: pw)
        try await note(a, sa, "一")
        let sync = SyncCoordinator(backend: backend(drive), store: a)
        try await sync.synchronize(sa, enable: true, passwordChoice: .automatic)
        let state = try await a.syncState(sa.box)
        XCTAssertEqual(state?.confirmed.count, 1)

        // A crash after upload but before commit: reset local confirmation, remote name already exists.
        try await a.switchBackendStateForTesting(sa)
        drive.uploads = 0
        try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
        XCTAssertEqual(drive.names(kind: "rev").count, 1)
        XCTAssertEqual(drive.uploads, 0, "existing same-name revision was verified, not uploaded")
        let confirmed = try await a.syncState(sa.box)?.confirmed.count
        XCTAssertEqual(confirmed, 1)

        try await a.switchBackendStateForTesting(sa)
        let key = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" }).key
        drive.files[key]!.data[drive.files[key]!.data.count / 2] ^= 0x01
        do {
            try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
            XCTFail("Tampered remote revision was accepted")
        } catch {}
        let after = try await a.syncState(sa.box)
        XCTAssertTrue(after?.confirmed.isEmpty == true, "rejected round commits nothing")
    }

    func testAccountSwitchIsBlockedAndTokenRefreshContinues() async throws {
        let drive = MockDrive()
        let a = try device()
        let sa = try await a.createAndUnlock(name: "合成账号", password: pw)
        try await note(a, sa, "一")
        let tokens = MemoryTokens()
        let sync = SyncCoordinator(backend: backend(drive, tokens: tokens), store: a)
        try await sync.synchronize(sa, enable: true, passwordChoice: .automatic)
        let bound = try await a.syncState(sa.box)?.account

        // Access token expires on the server: refresh once, keep the refresh token, same namespace.
        drive.accessToken = "rotated"
        try await note(a, sa, "二")
        try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
        XCTAssertEqual(drive.refreshCount, 1)
        XCTAssertEqual(tokens.token?.refreshToken, "refresh-1")
        let same = try await a.syncState(sa.box)?.account
        XCTAssertEqual(same, bound)
        XCTAssertEqual(drive.names(kind: "rev").count, 2)

        drive.permission = "another-google-account"
        do {
            try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
            XCTFail("Different Google account accepted")
        } catch VaultSyncError.account {}
        drive.permission = "synthetic-sub"
        drive.folder = "other-root"
        do {
            try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
            XCTFail("Different root accepted")
        } catch VaultSyncError.account {}
    }

    func testRevokedRefreshTokenRequiresSignInAndNeverPersistsTokensInVault() async throws {
        let drive = MockDrive()
        let a = try device()
        let sa = try await a.createAndUnlock(name: "合成授权", password: pw)
        let tokens = MemoryTokens()
        let sync = SyncCoordinator(backend: backend(drive, tokens: tokens), store: a)
        try await sync.synchronize(sa, enable: true, passwordChoice: .automatic)
        drive.accessToken = "rotated"
        drive.refreshFails = true
        do {
            try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
            XCTFail("Revoked grant accepted")
        } catch VaultSyncError.authRequired {}
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.authRequired), .auth)
        let state = try JSONEncoder().encode(try await a.syncState(sa.box))
        for secret in ["access-1", "refresh-1", "rotated"] { XCTAssertNil(state.range(of: Data(secret.utf8))) }
    }

    func testBatchLimitsUploadParentsFirstAndContinue() async throws {
        let drive = MockDrive()
        let a = try device()
        let sa = try await a.createAndUnlock(name: "合成分批", password: pw)
        let item = UUID()
        try await a.save(Entry(kind: .note, title: "一", secret: "s"), item: item, parents: [], session: sa)
        let first = try await a.heads(sa)
        try await a.save(Entry(kind: .note, title: "二", secret: "s"), item: item, parents: Set(first.map(\.id)), session: sa)
        try await note(a, sa, "三")
        let small = SyncBatchLimit(recordBytes: 16 * 1024 * 1024, batchBytes: 64 * 1024 * 1024, count: 1)
        let drv = backend(drive)
        let identity = try await drv.probeNamespace().id
        try await a.enableSync(sa, account: identity, backend: .googleDrive)

        var rounds = 0
        var more = true
        while more {
            let offer = try await a.offer(sa, account: identity, backend: .googleDrive)
            let result = try await drv.exchange(offer: offer, batchLimit: small, validate: {}) { heads in
                try await a.resolve(heads, offer: offer, session: sa, choice: .automatic, immutable: true)
            }
            XCTAssertEqual(result.delta.acknowledged.count, 1)
            if rounds == 0 { XCTAssertTrue(result.delta.acknowledged.isSubset(of: Set(offer.order.prefix(1)))) }
            try await a.commit(result.delta, manifest: result.manifest, offer: offer, session: sa)
            more = result.more
            rounds += 1
        }
        XCTAssertEqual(rounds, 3)
        XCTAssertEqual(drive.names(kind: "rev").count, 3)

        let oversized = SyncBatchLimit(recordBytes: 8, batchBytes: 64, count: 4)
        try await a.switchBackendStateForTesting(sa)
        let offer = try await a.offer(sa, account: identity, backend: .googleDrive)
        do {
            _ = try await backend(MockDrive()).exchange(offer: offer, batchLimit: oversized, validate: {}) { _ in
                ManifestResolution(action: .keep, selected: offer.manifest, publish: nil)
            }
            XCTFail("Oversized record accepted")
        } catch is VaultSyncError {}
    }

    func testMigrationFromICloudResumesAfterInterruptionAndKeepsOldData() async throws {
        let drive = MockDrive()
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成迁移", password: pw)
        for title in ["一", "二", "三"] { try await note(store, session, title) }
        let old = OldBackend()
        let oldSync = SyncCoordinator(backend: old, store: store)
        try await oldSync.synchronize(session, enable: true, passwordChoice: .automatic)
        XCTAssertEqual(old.revisions.count, 3)
        let oldState = try await store.syncState(session.box)

        let target = SyncCoordinator(backend: backend(drive), store: store)
        drive.failUploadsAfter = 2 // manifest + first revision, then the network drops
        do {
            try await oldSync.migrate(session, to: target)
            XCTFail("Interrupted migration reported success")
        } catch VaultSyncError.interrupted {}
        var state = try await store.syncState(session.box)
        XCTAssertEqual(state?.backend, .googleDrive)
        XCTAssertEqual(state?.previous?.account, oldState?.account)
        XCTAssertNotEqual(state?.account, oldState?.account)
        XCTAssertTrue(state?.confirmed.isEmpty == true, "nothing is confirmed until a verified round commits")

        drive.failUploadsAfter = nil
        try await oldSync.migrate(session, to: target)
        state = try await store.syncState(session.box)
        XCTAssertEqual(state?.confirmed.count, 3)
        XCTAssertEqual(drive.names(kind: "rev").count, 3, "resumed run did not duplicate revisions")
        XCTAssertEqual(old.revisions.count, 3, "old backend data kept for rollback")

        try await store.rollbackBackend(session)
        state = try await store.syncState(session.box)
        XCTAssertNil(state?.backend)
        XCTAssertEqual(state?.account, oldState?.account)
        try await oldSync.synchronize(session, enable: false, passwordChoice: .automatic)
    }

    func testMigrationAbortsOnPasswordConflictBeforeRebinding() async throws {
        let drive = MockDrive()
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成迁移冲突", password: pw)
        let old = OldBackend()
        let oldSync = SyncCoordinator(backend: old, store: store)
        try await oldSync.synchronize(session, enable: true, passwordChoice: .automatic)
        // Simulate another device having changed the remote password.
        let other = try device()
        let s2 = try await other.createAndUnlock(name: "合成迁移冲突", password: "Synthetic fixture other passphrase")
        try await other.enableSync(s2, account: "old-account")
        old.manifest = try await other.offer(s2, account: "old-account").manifest
        try await store.changePassword(session, current: pw, new: "Synthetic fixture next passphrase")
        do {
            try await oldSync.migrate(session, to: SyncCoordinator(backend: backend(drive), store: store))
            XCTFail("Conflicting vault migrated")
        } catch {}
        let state = try await store.syncState(session.box)
        XCTAssertNil(state?.backend, "still bound to the original backend")
        XCTAssertTrue(drive.files.isEmpty)
    }

    func testOAuthUsesPKCEWithAppDataScopeOnly() throws {
        let (verifier, challenge) = try GoogleDriveOAuth.pkce()
        XCTAssertEqual(challenge, GoogleDriveOAuth.base64URL(Data(SHA256.hash(data: Data(verifier.utf8)))))
        let oauth = GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: MockDrive())
        let url = try oauth.authorizationURL(challenge: challenge, state: "s1")
        let items = Dictionary(uniqueKeysWithValues: URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!.map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(items["scope"], "https://www.googleapis.com/auth/drive.appdata")
        XCTAssertEqual(items["code_challenge_method"], "S256")
        XCTAssertNil(verifier.range(of: "="))
        XCTAssertEqual(try oauth.code(from: URL(string: "com.example.zv:/cb?code=abc&state=s1")!, state: "s1"), "abc")
        XCTAssertThrowsError(try oauth.code(from: URL(string: "com.example.zv:/cb?code=abc&state=evil")!, state: "s1"))
    }

    func testDiscoverVaultsByPasswordListsDecryptedNamesAndDownloadsByID() async throws {
        let drive = MockDrive()
        let deviceA = try device(), deviceB = try device()
        let syncA = SyncCoordinator(backend: backend(drive), store: deviceA)
        let syncB = SyncCoordinator(backend: backend(drive), store: deviceB)

        let personal = try await deviceA.createAndUnlock(name: "个人箱", password: pw)
        try await note(deviceA, personal, "个人记录")
        try await syncA.synchronize(personal, enable: true, passwordChoice: .automatic)

        let work = try await deviceA.createAndUnlock(name: "工作箱", password: pw)
        try await note(deviceA, work, "工作记录")
        try await syncA.synchronize(work, enable: true, passwordChoice: .automatic)

        let other = try await deviceA.createAndUnlock(name: "其他箱", password: "different-password-99")
        try await note(deviceA, other, "其他记录")
        try await syncA.synchronize(other, enable: true, passwordChoice: .automatic)

        let found = try await syncB.discoverVaults(password: pw)
        XCTAssertEqual(found.totalRemoteCount, 3)
        XCTAssertEqual(found.matches.map(\.box.name), ["个人箱", "工作箱"])
        XCTAssertEqual(found.matches.map(\.alreadyLocal), [false, false])

        let workMatch = try XCTUnwrap(found.matches.first { $0.box.name == "工作箱" })
        let downloaded = try await syncB.download(vaultID: workMatch.box.id, password: pw)
        XCTAssertEqual(downloaded.id, work.box.id)
        XCTAssertEqual(downloaded.name, "工作箱")
        let unlocked = try await deviceB.unlock(downloaded, password: pw)
        let titles = try await deviceB.heads(unlocked).compactMap(\.value?.title)
        XCTAssertEqual(titles, ["工作记录"])

        let after = try await syncB.discoverVaults(password: pw)
        XCTAssertEqual(after.matches.first { $0.box.name == "工作箱" }?.alreadyLocal, true)
        XCTAssertEqual(after.matches.first { $0.box.name == "个人箱" }?.alreadyLocal, false)
    }
}

private extension SyncState {
    func withCheckpoint(_ data: Data?) -> SyncState { var copy = self; copy.checkpoint = data; return copy }
}

private extension VaultStore {
    /// Forgets local confirmation as after a crash between upload and commit.
    func switchBackendStateForTesting(_ session: Session) throws {
        guard var state = try syncState(session.box) else { return }
        state.confirmed = []
        state.checkpoint = nil
        state.masterDigest = nil
        let db = try Database(url(session.box.name))
        try db.transaction { try db.setCloudState(JSONEncoder().encode(state)) }
    }
}


private actor MemoryObjects: SharedObjectStore {
    var objects: [String: Data] = [:]
    var order: [String] = []
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data) {
        let from = checkpoint.flatMap { String(data: $0, encoding: .utf8) }.flatMap(Int.init) ?? 0
        let entries = order[from...].compactMap { name in
            SyncObjectPath(path: name).map { SharedObjectEntry(path: $0, size: objects[name]!.count, handle: name) }
        }
        return (entries, Data(String(order.count).utf8))
    }
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data { objects[entry.handle]! }
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? {
        objects[path.path].map { SharedObjectEntry(path: path, size: $0.count, handle: path.path) }
    }
    func create(_ path: SyncObjectPath, data: Data) async throws {
        objects[path.path] = data
        order.append(path.path)
    }
    func inject(_ name: String, _ data: Data) { objects[name] = data; order.append(name) }
}

final class SharedChannelTests: XCTestCase {
    private let vault = UUID()
    private func channel(_ store: SharedObjectStore, floor: UInt32 = 0, writable: Bool = true,
                         limit: SyncBatchLimit = .standard) -> SharedVaultChannel {
        SharedVaultChannel(store: store, vault: vault, limit: limit, epochFloor: floor, writable: writable)
    }
    private func driveBackend(_ drive: MockDrive, tokens: MemoryTokens) -> GoogleDriveSyncBackend {
        GoogleDriveSyncBackend(oauth: GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: drive),
                               tokens: tokens, transport: drive)
    }

    func testEpochsKeepSameRevisionIdSeparateAndStaleEpochIsRejected() async throws {
        let store = MemoryObjects()
        let id = UUID()
        let old = channel(store)
        try await old.publish(.revision(epoch: 0, id: id), Data("epoch0".utf8))
        let rotated = channel(store, floor: 1)
        try await rotated.publish(.revision(epoch: 1, id: id), Data("epoch1".utf8))
        let pulled = try await rotated.pull(since: nil)
        XCTAssertEqual(pulled.revisions[SyncRevisionRef(epoch: 0, id: id)], Data("epoch0".utf8))
        XCTAssertEqual(pulled.revisions[SyncRevisionRef(epoch: 1, id: id)], Data("epoch1".utf8))
        do { try await rotated.publish(.revision(epoch: 0, id: UUID()), Data("late".utf8)); XCTFail("stale epoch accepted") } catch {}
        do { try await rotated.publish(.revision(epoch: 0, id: id), Data("other".utf8)); XCTFail("old epoch overwritten") } catch {}
        try await rotated.publish(.revision(epoch: 1, id: id), Data("epoch1".utf8))
        do { try await rotated.publish(.revision(epoch: 1, id: id), Data("changed".utf8)); XCTFail("overwrite accepted") } catch {}
        do { try await channel(store, writable: false).publish(.external(id: "dir"), Data([1])); XCTFail("read-only write") } catch {}
    }

    func testExternalObjectsAboveSixteenKiBAreBounded() async throws {
        let store = MemoryObjects()
        let big = Data(repeating: 7, count: 1 << 20)
        try await channel(store).publish(.external(id: "dir-1"), big)
        let read = try await channel(store).external("dir-1")
        XCTAssertEqual(read, big)
        let missing = try await channel(store).external("none")
        XCTAssertNil(missing)
        let small = SyncBatchLimit(recordBytes: 1024, batchBytes: 2048, count: 8)
        do { try await channel(store, limit: small).publish(.external(id: "x"), Data(count: 1025)); XCTFail("oversize write") } catch VaultSyncError.sizeLimit {}
        do { _ = try await channel(store, limit: small).pull(since: nil); XCTFail("oversize pull") } catch VaultSyncError.sizeLimit {}
    }

    func testUnknownHigherManifestVersionIsRefusedOnWriteAndRead() async throws {
        let store = MemoryObjects()
        let future = Data(#"{"version":3,"future":"synthetic"}"#.utf8)
        let hash = Data(SHA256.hash(data: future))
        do { try await channel(store).publish(.manifest(hash: hash), future); XCTFail("write accepted") } catch VaultError.version {}
        await store.inject(SyncObjectPath.manifest(hash: hash).path, future)
        do { _ = try await channel(store).pull(since: nil); XCTFail("read ignored") } catch VaultError.version {}
    }

    func testPersonalDriveSyncRefusesUnknownManifestVersionWithoutWriting() async throws {
        let drive = MockDrive()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        let a = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let sa = try await a.createAndUnlock(name: "合成高版本", password: pw)
        let future = Data(#"{"version":3}"#.utf8)
        let hash = Data(SHA256.hash(data: future))
        drive.files["future"] = .init(name: "zv2/\(sa.box.id.uuidString)/" + SyncObjectPath.manifest(hash: hash).path,
                                      props: ["zv": sa.box.id.uuidString, "kind": "manifest"], data: future, parents: ["appDataFolder"])
        let sync = SyncCoordinator(backend: driveBackend(drive, tokens: MemoryTokens()), store: a)
        do { try await sync.synchronize(sa, enable: true, passwordChoice: .automatic); XCTFail("accepted") } catch VaultError.version {}
        XCTAssertEqual(drive.files.count, 1)
    }

    func testAuthorizationScopesAreIncremental() throws {
        let oauth = GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: MockDrive())
        let personal = try oauth.authorizationURL(challenge: "c", state: "s").absoluteString
        XCTAssertTrue(personal.contains("drive.appdata"))
        XCTAssertFalse(personal.contains("drive.file"))
        XCTAssertFalse(personal.contains("include_granted_scopes"))
        let sharing = try oauth.authorizationURL(challenge: "c", state: "s", scopes: [.file]).absoluteString
        XCTAssertTrue(sharing.contains("drive.file"))
        XCTAssertTrue(sharing.contains("include_granted_scopes=true"))
        XCTAssertFalse(sharing.contains("drive.appdata"), "only the incremental scope is requested")
    }

    func testSharedOperationsNeedDriveFileScopeAndRefreshKeepsIt() async throws {
        let drive = MockDrive()
        let personal = driveBackend(drive, tokens: MemoryTokens())
        do { _ = try await personal.sharedVaults(); XCTFail("scope missing") } catch VaultSyncError.scopeRequired {}
        do { _ = try await personal.createSharedVault(id: vault); XCTFail("scope missing") } catch VaultSyncError.scopeRequired {}
        XCTAssertFalse(drive.log.contains { $0.contains("/files") }, "no request without the scope")

        let tokens = MemoryTokens(sharing: true)
        tokens.token?.expiresAt = .distantPast
        let backend = driveBackend(drive, tokens: tokens)
        _ = try await backend.createSharedVault(id: vault)
        XCTAssertEqual(drive.refreshCount, 1)
        XCTAssertEqual(tokens.token?.grants(.file), true)
        XCTAssertEqual(tokens.token?.grants(.appData), true)
    }

    func testDriveSharedFolderDiscoveryAndIncrementalExchange() async throws {
        let drive = MockDrive()
        let owner = driveBackend(drive, tokens: MemoryTokens(sharing: true))
        let created = try await owner.createSharedVault(id: vault)
        let ownerChannel = channel(try await owner.sharedStore(created))
        let id = UUID()
        try await ownerChannel.publish(.revision(epoch: 0, id: id), Data("r0".utf8))
        try await ownerChannel.publish(.external(id: "dir"), Data(repeating: 9, count: 100_000))

        let member = driveBackend(drive, tokens: MemoryTokens(sharing: true))
        let found = try await member.sharedVaults()
        XCTAssertEqual(found, [created])
        let memberChannel = channel(try await member.sharedStore(found[0]))
        let first = try await memberChannel.pull(since: nil)
        XCTAssertEqual(first.revisions.count, 1)
        XCTAssertEqual(first.external["dir"]?.count, 100_000)

        try await ownerChannel.publish(.revision(epoch: 1, id: id), Data("r1".utf8))
        drive.log.removeAll()
        let second = try await memberChannel.pull(since: first.checkpoint)
        XCTAssertEqual(second.revisions.keys.map(\.epoch), [1], "only the new epoch's revision is transferred")
        XCTAssertTrue(drive.log.contains("GET /drive/v3/changes"))
        XCTAssertFalse(drive.log.contains("GET /drive/v3/changes/startPageToken"))

        drive.cursorInvalid = true
        let third = try await memberChannel.pull(since: second.checkpoint)
        XCTAssertEqual(third.revisions.count, 2, "invalid cursor falls back to a full listing")
        XCTAssertTrue(drive.files.values.filter { $0.parents.contains("appDataFolder") }.isEmpty, "personal space untouched")

        // Hard-deleted file (removed: true without file object) must trigger full listing instead of silent skip.
        drive.cursorInvalid = false
        drive.changes.append("deleted-without-file-object")
        drive.log.removeAll()
        let fourth = try await memberChannel.pull(since: third.checkpoint)
        XCTAssertEqual(fourth.revisions.count, 2)
        XCTAssertTrue(drive.log.contains("GET /drive/v3/changes/startPageToken"), "removed without file falls back to full listing")
    }

    func testCloudKitRecordNamesRoundTrip() {
        let id = UUID()
        let paths: [SyncObjectPath] = [.manifest(hash: Data(repeating: 0xab, count: 32)), .revision(epoch: 0, id: id),
                                       .revision(epoch: 7, id: id), .external(id: "dir-1")]
        for path in paths { XCTAssertEqual(SyncObjectPath(recordName: path.recordName), path) }
        XCTAssertNil(SyncObjectPath(recordName: "r-01-" + id.uuidString))
        XCTAssertNil(SyncObjectPath(recordName: "manifest"))
        let location = CloudKitSharing.location(shared: true, zone: .init(zoneName: CloudKitSharing.zoneName(id), ownerName: "_synthetic"))
        XCTAssertEqual(CloudKitSharing.parse(location)?.shared, true)
        XCTAssertEqual(CloudKitSharing.vault(zoneName: CloudKitSharing.parse(location)!.zone.zoneName), id)
        XCTAssertNil(CloudKitSharing.vault(zoneName: CloudKitBackend.prefix + id.uuidString), "personal zones are not shared vaults")
    }
}
