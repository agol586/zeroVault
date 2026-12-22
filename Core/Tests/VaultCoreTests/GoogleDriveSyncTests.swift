import XCTest
import CryptoKit
@testable import VaultCore

private let pw = "Synthetic fixture pw passphrase"

/// In-memory Drive v3 subset: appDataFolder files, changes feed, multipart/resumable upload and OAuth token endpoint.
private final class MockDrive: DriveTransport, @unchecked Sendable {
    struct File { var name: String; var props: [String: String]; var data: Data; var trashed = false }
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
    var failDeletesAfter: Int?
    var failUploadsAfter: Int?
    var uploads = 0
    var pendingResumable: (Data, URL)?
    var nextID = 0
    var folderCreated = true
    var candidateScope = "https://www.googleapis.com/auth/drive.appdata"
    var candidateRefreshToken: String? = "candidate-refresh"
    var candidateRefreshFails = false
    var candidateAccountChangesOnRefresh = false
    var profileUnavailable = false
    var intercept: (@Sendable (URLRequest) async -> (Data, HTTPURLResponse)?)?

    func send(_ request: URLRequest, limit: Int) async throws -> (Data, HTTPURLResponse) {
        if let response = await intercept?(request) { return response }
        return lock.withLock { respond(request) }
    }

    private func respond(_ request: URLRequest) -> (Data, HTTPURLResponse) {
        let url = request.url!
        log.append((request.httpMethod ?? "GET") + " " + url.path)
        func reply(_ status: Int, _ body: Any? = nil, raw: Data? = nil, headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
            let data = raw ?? (body.flatMap { try? JSONSerialization.data(withJSONObject: $0) } ?? Data())
            return (data, HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!)
        }
        let query = Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        if url.host == "oauth2.googleapis.com" {
            let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
            if form.contains("grant_type=authorization_code") {
                var result: [String: Any] = ["access_token": "candidate-initial", "expires_in": 3600, "scope": candidateScope]
                result["refresh_token"] = candidateRefreshToken
                return reply(200, result)
            }
            if form.contains("refresh_token=candidate-refresh") {
                if candidateRefreshFails { return reply(400, ["error": "invalid_grant"]) }
                return reply(200, ["access_token": "candidate-renewed", "expires_in": 3600])
            }
            if refreshFails { return reply(400, ["error": "invalid_grant"]) }
            refreshCount += 1
            accessToken = "access-\(refreshCount + 1)"
            return reply(200, ["access_token": accessToken, "expires_in": 3600])
        }
        let authorization = request.value(forHTTPHeaderField: "Authorization")
        let candidate = authorization == "Bearer candidate-initial" || authorization == "Bearer candidate-renewed"
        guard candidate || authorization == "Bearer " + accessToken else { return reply(401) }
        let path = url.path
        switch (request.httpMethod ?? "GET", path) {
        case ("GET", "/drive/v3/about"):
            let wrongCandidate = candidateAccountChangesOnRefresh && authorization == "Bearer candidate-renewed"
            let key = candidate ? (wrongCandidate ? "wrong-candidate" : "candidate-sub") : permission
            var user = ["permissionId": key]
            if query["fields"]?.contains("emailAddress") == true {
                if profileUnavailable { return reply(503) }
                user["emailAddress"] = candidate ? "candidate@example.invalid" : "old@example.invalid"
            }
            return reply(200, ["user": user])
        case ("GET", "/drive/v3/files/appDataFolder"):
            guard folderCreated else { return reply(404) }
            return reply(200, ["id": candidate ? "candidate-folder" : folder])
        case ("GET", "/drive/v3/changes/startPageToken"): return reply(200, ["startPageToken": String(changes.count)])
        case ("GET", "/drive/v3/changes"):
            if cursorInvalid { return reply(410) }
            guard let from = Int(query["pageToken"] ?? ""), from <= changes.count else { return reply(404) }
            let list = changes[from...].compactMap { id -> [String: Any]? in
                guard let file = files[id] else { return ["fileId": id, "removed": true] }
                return ["fileId": id, "removed": false, "file": ["id": id, "name": file.name, "size": String(file.data.count), "trashed": file.trashed]]
            }
            return reply(200, ["changes": list, "newStartPageToken": String(changes.count)])
        case ("GET", "/drive/v3/files"):
            guard query["spaces"] == "appDataFolder" else { return reply(400) }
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
            if let r = q.range(of: "name = '"), let end = q[r.upperBound...].firstIndex(of: "'") {
                let name = String(q[r.upperBound..<end])
                matches = matches.filter { $0.value.name == name }
            }
            if q.hasPrefix("name = '"), let end = q.dropFirst(8).firstIndex(of: "'") {
                let name = String(q[q.index(q.startIndex, offsetBy: 8)..<end])
                matches = matches.filter { $0.value.name == name }
            }
            let list: [[String: Any]] = matches.sorted { $0.key < $1.key }.map {
                ["id": $0.key, "name": $0.value.name, "size": String($0.value.data.count),
                 "mimeType": "application/octet-stream", "appProperties": $0.value.props]
            }
            return reply(200, ["files": list])
        case ("POST", "/drive/v3/files"):
            folderCreated = true
            return reply(200, ["id": "namespace-marker"])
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
            if request.httpMethod == "DELETE", path.hasPrefix("/drive/v3/files/") {
                if let remaining = failDeletesAfter {
                    guard remaining > 0 else { return reply(503) }
                    failDeletesAfter = remaining - 1
                }
                let id = String(path.dropFirst("/drive/v3/files/".count))
                guard files.removeValue(forKey: id) != nil else { return reply(404) }
                changes.append(id)
                return reply(204)
            }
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
        files[id] = File(name: meta["name"] as! String, props: meta["appProperties"] as! [String: String], data: Data(data))
        changes.append(id)
        return id
    }

    func names(kind: String) -> [String] { files.values.filter { $0.props["kind"] == kind }.map(\.name).sorted() }
}

private final class MemoryTokens: GoogleDriveTokenStore, @unchecked Sendable {
    var token: GoogleDriveToken? = GoogleDriveToken(accessToken: "access-1", refreshToken: "refresh-1", expiresAt: .distantFuture)
    func load() throws -> GoogleDriveToken? { token }
    func save(_ token: GoogleDriveToken) throws { self.token = token }
    func clear() throws { token = nil }
}

private actor PausedDriveResponse {
    private var request: URLRequest?
    private var blocked: CheckedContinuation<Void, Never>?
    private var observed: CheckedContinuation<Void, Never>?

    func intercept(_ request: URLRequest, status: Int, body: String = "") async -> (Data, HTTPURLResponse)? {
        guard self.request == nil else { return nil }
        self.request = request
        await withCheckedContinuation { continuation in
            blocked = continuation
            observed?.resume()
            observed = nil
        }
        return (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }

    func waitUntilBlocked() async {
        guard blocked == nil else { return }
        await withCheckedContinuation { observed = $0 }
    }

    func resume() {
        blocked?.resume()
        blocked = nil
    }
}

/// Legacy-style backend standing in for CloudKit during migration tests.
private final class OldBackend: SyncBackend, @unchecked Sendable {
    let kind = SyncBackendKind.cloudKit
    let capabilities = SyncBackendCapabilities(pushNotifications: true, incrementalCursor: true,
                                               immutableManifests: false, externalObjects: false, limit: .standard)
    var manifest: CloudManifest?
    var revisions: [UUID: Data] = [:]
    var offline = false
    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: .cloudKit, id: "old-account") }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta { SyncDelta() }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit, validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        guard !offline else { throw VaultSyncError.interrupted }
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
        try await store.save(Entry(kind: .secret, title: title, secret: "synthetic"), item: UUID(), parents: [], session: session)
    }

    private func connect(_ backend: GoogleDriveSyncBackend) async throws {
        try await backend.connect { _ in (code: "synthetic-code", verifier: "synthetic-verifier") }
    }

    func testCandidateMustBePersonalRefreshableAndInTheSameNamespace() async throws {
        let drive = MockDrive(), tokens = MemoryTokens()
        let backend = backend(drive, tokens: tokens)
        let old = tokens.token

        do {
            try await backend.connect { _ in throw CancellationError() }
            XCTFail("Canceled authorization succeeded")
        } catch is CancellationError {}
        XCTAssertEqual(tokens.token, old)

        drive.candidateScope += " https://www.googleapis.com/auth/drive.file"
        do { try await connect(backend); XCTFail("Unexpected scope accepted") } catch VaultSyncError.authRequired {}
        XCTAssertEqual(tokens.token, old)
        drive.candidateScope = "https://www.googleapis.com/auth/drive.appdata"

        drive.candidateRefreshToken = nil
        do { try await connect(backend); XCTFail("A first connection needs its own refresh token") } catch VaultSyncError.authRequired {}
        XCTAssertEqual(tokens.token, old)
        drive.candidateRefreshToken = "candidate-refresh"

        drive.candidateRefreshFails = true
        do { try await connect(backend); XCTFail("Unrefreshable candidate accepted") } catch VaultSyncError.authRequired {}
        XCTAssertEqual(tokens.token, old)
        drive.candidateRefreshFails = false

        drive.candidateAccountChangesOnRefresh = true
        do { try await connect(backend); XCTFail("Refresh switched candidate accounts") } catch VaultSyncError.account {}
        XCTAssertEqual(tokens.token, old)
        drive.candidateAccountChangesOnRefresh = false

        try await connect(backend)
        let summary = try await backend.accountSummary()
        XCTAssertEqual(summary, "candidate@example.invalid")
        XCTAssertEqual(tokens.token?.accessToken, "candidate-renewed")
        XCTAssertEqual(tokens.token?.refreshToken, "candidate-refresh")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(tokens.token), as: UTF8.self).contains(summary))
    }

    func testEmptyAppDataIsReadOnlyUntilEnableAndProfileFallsBackToMaskedIdentity() async throws {
        let drive = MockDrive(), store = try device(), tokens = MemoryTokens()
        tokens.token = nil
        drive.folderCreated = false
        drive.profileUnavailable = true
        let backend = backend(drive, tokens: tokens)
        let sync = GoogleDriveVaultSync(backend: backend, store: store)
        try await connect(backend)
        let summary = try await sync.accountSummary()
        XCTAssertNotNil(summary.range(of: #"^•••• [0-9a-f]{8}$"#, options: .regularExpression))
        let remoteIDs = try await sync.remoteVaultCatalog().readableIDs
        XCTAssertTrue(remoteIDs.isEmpty)
        XCTAssertFalse(drive.log.contains { $0.hasPrefix("POST /drive/") })

        let session = try await store.createAndUnlock(name: "合成空云盘", password: pw)
        try await note(store, session, "首个条目")
        try await sync.synchronize(session, enable: true)
        XCTAssertTrue(drive.folderCreated)
        XCTAssertEqual(drive.names(kind: "rev").count, 1)
        let binding = try await store.syncState(session.box)
        XCTAssertNotNil(binding?.checkpoint)
    }

    func testLateRefreshCannotRestoreCredentialsAfterSignOutOrClearReplacement() async throws {
        for status in [200, 400] {
            let drive = MockDrive(), tokens = MemoryTokens(), pause = PausedDriveResponse()
            tokens.token?.expiresAt = .distantPast
            drive.intercept = { request in
                let form = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
                guard form.contains("refresh_token=refresh-1") else { return nil }
                let body = status == 200 ? #"{"access_token":"late-old","expires_in":3600}"# : #"{"error":"invalid_grant"}"#
                return await pause.intercept(request, status: status, body: body)
            }
            let backend = backend(drive, tokens: tokens)
            let old = Task { try await backend.probeNamespace() }
            await pause.waitUntilBlocked()
            if status == 200 { try await backend.signOut() }
            else { try await connect(backend) }
            await pause.resume()
            do { _ = try await old.value; XCTFail("A stale refresh completed") } catch VaultSyncError.account {}
            XCTAssertEqual(tokens.token?.accessToken, status == 200 ? nil : "candidate-renewed")
        }
    }

    func testSwitchDuringUploadDoesNotRetryWithReplacementCredentialsOrCommit() async throws {
        let drive = MockDrive(), tokens = MemoryTokens(), store = try device()
        let backend = backend(drive, tokens: tokens)
        let sync = GoogleDriveVaultSync(backend: backend, store: store)
        let session = try await store.createAndUnlock(name: "合成上传竞态", password: pw)
        try await sync.synchronize(session, enable: true)
        try await note(store, session, "等待上传")
        let before = try await store.syncState(session.box)
        let pause = PausedDriveResponse()
        let uploads = drive.uploads
        drive.intercept = { request in
            guard request.httpMethod == "POST", request.url?.path == "/upload/drive/v3/files" else { return nil }
            return await pause.intercept(request, status: 401)
        }
        let old = Task { try await sync.synchronize(session) }
        await pause.waitUntilBlocked()
        try await connect(backend)
        await pause.resume()
        do { try await old.value; XCTFail("Old upload completed after switching accounts") } catch VaultSyncError.account {}
        let after = try await store.syncState(session.box)
        XCTAssertEqual(after, before)
        XCTAssertEqual(drive.uploads, uploads)
        XCTAssertEqual(drive.refreshCount, 0)
    }

    func testFullListingMissingConfirmedRevisionPausesWithoutPublishingOrAdvancingCursor() async throws {
        let drive = MockDrive(), store = try device()
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        let session = try await store.createAndUnlock(name: "合成远端丢失", password: pw)
        try await note(store, session, "已确认条目")
        try await sync.synchronize(session, enable: true)
        let backupPassword = "Synthetic fixture archive passphrase"
        let earlierBackup = try await store.export(session, password: backupPassword, authorization: .masterPassword(pw))
        let before = try await store.syncState(session.box)
        let remoteID = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" }?.key)
        drive.files.removeValue(forKey: remoteID)
        drive.cursorInvalid = true
        let uploads = drive.uploads
        try await note(store, session, "待上传条目")

        do { try await sync.synchronize(session); XCTFail("Missing confirmed revision accepted") } catch VaultSyncError.remoteDataLost {}
        let after = try await store.syncState(session.box)
        XCTAssertEqual(after?.enabled, false)
        XCTAssertEqual(after?.checkpoint, before?.checkpoint)
        XCTAssertEqual(after?.confirmed, before?.confirmed)
        let heads = try await store.heads(session)
        XCTAssertEqual(heads.count, 2)
        XCTAssertEqual(drive.uploads, uploads)

        let latestBackup = try await store.export(session, password: backupPassword, authorization: .masterPassword(pw))
        for (archive, name, count) in [(earlierBackup, "既有备份", 1), (latestBackup, "完整本机箱", 2)] {
            let preview = try await store.inspect(archive, password: backupPassword, asCopy: true)
            let copy = try await store.restore(preview, alias: name, newPassword: pw)
            XCTAssertNotEqual(copy.id, session.box.id)
            let opened = try await store.unlock(copy, password: pw)
            try await sync.synchronize(opened, enable: true)
            let state = try await store.syncState(copy)
            XCTAssertEqual(state?.confirmed.count, count)
        }
        let originalState = try await store.syncState(session.box)
        XCTAssertEqual(originalState, after)
    }

    func testMissingConfirmedDriveManifestKeepsCurrentPasswordAndCursor() async throws {
        for (removeHead, clearCursor) in [(true, false), (false, false), (true, true)] {
            let drive = MockDrive(), store = try device()
            let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
            let session = try await store.createAndUnlock(name: "合成清单恢复", password: pw)
            try await note(store, session, "本机记录")
            try await sync.synchronize(session, enable: true)
            let original = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "manifest" }?.key)
            let newPassword = "Synthetic fixture changed passphrase"
            try await store.changePassword(session, current: pw, new: newPassword)
            try await sync.synchronize(session)
            if clearCursor { try await store.clearDriveCursor(session) }
            let changed = try XCTUnwrap(drive.files.first { $0.key != original && $0.value.props["kind"] == "manifest" }?.key)
            let before = try await store.syncState(session.box)
            let uploads = drive.uploads
            drive.files.removeValue(forKey: removeHead ? changed : original)
            do { try await sync.synchronize(session); XCTFail("Incomplete confirmed manifest history accepted") }
            catch VaultSyncError.remoteDataLost {}
            let after = try await store.syncState(session.box)
            XCTAssertEqual(after?.remoteMissing, true)
            XCTAssertEqual(after?.checkpoint, before?.checkpoint)
            XCTAssertEqual(after?.confirmed, before?.confirmed)
            XCTAssertEqual(drive.uploads, uploads)
            await store.lockAll()
            let reopened = try await store.unlock(session.box, password: newPassword)
            let titles = try await store.heads(reopened).compactMap(\.value?.title)
            XCTAssertEqual(titles, ["本机记录"])
        }
    }

    func testImportKeepsConcurrentDrivePasswordsUntilExplicitResolution() async throws {
        let drive = MockDrive(), source = try device()
        let session = try await source.createAndUnlock(name: "Mock concurrent", password: pw)
        let box = session.box
        try await note(source, session, "mock note")
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(session, enable: true)
        let root = try XCTUnwrap(drive.files.values.first { $0.props["kind"] == "manifest" })
        let key = try await source.key(session)
        let domain = await source.masterDomain(box)
        var passwords: [String: String] = [:]
        for password in ["mock device A passphrase", "mock device B passphrase"] {
            let master = try Envelope(key.withUnsafeBytes { Data($0) }, password: password, domain: domain)
            let branch = try CloudManifest(box: box, master: master, key: key, parents: [Data(SHA256.hash(data: root.data))])
            let hash = try branch.hash()
            let path = "zv2/\(box.id.uuidString)/" + SyncObjectPath.manifest(hash: hash).path
            drive.files[hash.hexString] = .init(name: path, props: root.props, data: try branch.encoded())
            passwords[hash.hexString] = password
        }
        let branches = passwords.keys.sorted()
        let password = try XCTUnwrap(passwords[branches[1]])
        let namedStore = try device()
        let byName = GoogleDriveVaultSync(backend: backend(drive), store: namedStore)
        let named = try await byName.download(name: box.name, password: password)
        XCTAssertEqual(named, box)

        let receiver = try device()
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: receiver)
        let imported = try await sync.download(vaultID: box.id, password: password)
        let active = try await receiver.unlock(imported, password: password)
        let uploads = drive.uploads
        let review: SyncPasswordConflict
        do {
            try await sync.synchronize(active)
            return XCTFail("First sync silently replaced the password used for import")
        } catch VaultSyncError.passwords(let conflict) { review = conflict }
        XCTAssertEqual(drive.uploads, uploads)
        let other = try XCTUnwrap(drive.files.removeValue(forKey: branches[0]))
        do { try await sync.synchronize(active, passwordChoice: .local(review)); XCTFail("Lost branch ignored") }
        catch VaultSyncError.remoteDataLost {}
        XCTAssertEqual(drive.uploads, uploads)
        await receiver.lock(imported)
        _ = try await receiver.unlock(imported, password: password)

        // The device that imported by name can resolve after both branches are available.
        drive.files[branches[0]] = other
        let namedSession = try await namedStore.unlock(named, password: password)
        let choice: SyncPasswordConflict
        do {
            try await byName.synchronize(namedSession)
            return XCTFail("Name import forgot the unresolved branch")
        } catch VaultSyncError.passwords(let conflict) { choice = conflict }
        try await byName.synchronize(namedSession, passwordChoice: .cloud(choice))
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(session)
        let selected = try XCTUnwrap(passwords[branches[0]])
        for store in [source, namedStore] {
            await store.lock(box)
            let reopened = try await store.unlock(box, password: selected)
            let titles = try await store.heads(reopened).compactMap(\.value?.title)
            XCTAssertEqual(titles, ["mock note"])
        }
    }

    func testDriveDeletionStopsOnAmbiguousNotFoundAndChecksWithoutAnotherDelete() async throws {
        let drive = MockDrive()
        let store = try device()
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        let session = try await store.createAndUnlock(name: "Mock paused", password: pw)
        try await note(store, session, "Mock kept")
        try await sync.synchronize(session, enable: true)
        try await store.pauseSync(session.box)
        let snapshot = try await store.syncSummary(session.box)
        let paused = try XCTUnwrap(snapshot)
        drive.intercept = { request in
            guard request.httpMethod == "DELETE" else { return nil }
            drive.log.append("DELETE mock")
            return (Data(), HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!)
        }
        do {
            try await sync.removePersonalCopy(session, paused: paused, password: pw)
            XCTFail("Unconfirmed deletion discarded the binding")
        } catch VaultSyncError.record {}
        XCTAssertEqual(drive.log.filter { $0.hasPrefix("DELETE") }.count, 1)
        let pending = try await store.syncSummary(session.box)
        XCTAssertEqual(pending?.removalPending, true)
        // The remote deletion finished while this device was offline.
        drive.files.removeAll()
        try await sync.removePersonalCopy(session, paused: XCTUnwrap(pending), password: pw)
        XCTAssertEqual(drive.log.filter { $0.hasPrefix("DELETE") }.count, 1)
        let cleared = try await store.syncSummary(session.box)
        XCTAssertNil(cleared)
        let local = try await store.heads(session)
        XCTAssertEqual(local.count, 1)
    }

    func testDriveRemovalRequiresConfirmationAndRecoversAfterPartialDeletion() async throws {
        let drive = MockDrive()
        let store = try device()
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        let first = try await store.createAndUnlock(name: "Mock first", password: pw)
        let other = try await store.createAndUnlock(name: "Mock other", password: pw)
        try await note(store, first, "Mock local")
        try await note(store, other, "Mock preserved")
        for session in [first, other] { try await sync.synchronize(session, enable: true) }
        let original = try await store.heads(first)
        let preserved = drive.files.filter { $0.value.props["zv"] == other.box.id.uuidString }
        func summary() async throws -> VaultSyncSummary {
            let value = try await store.syncSummary(first.box)
            return try XCTUnwrap(value)
        }
        let enabled = try await summary()
        XCTAssertFalse(enabled.canRemoveCloudCopy)
        try await store.pauseSync(first.box)
        let paused = try await summary()
        XCTAssertTrue(paused.canRemoveCloudCopy)
        do {
            try await sync.removePersonalCopy(first, paused: paused, password: "mock wrong")
            XCTFail("Wrong password accepted")
        } catch VaultError.authentication {}
        let folder = drive.folder
        drive.folder = "mock-other-folder"
        do {
            try await sync.removePersonalCopy(first, paused: paused, password: pw)
            XCTFail("Wrong namespace accepted")
        } catch VaultSyncError.account {}
        drive.folder = folder
        XCTAssertFalse(drive.log.contains { $0.hasPrefix("DELETE") })
        drive.failDeletesAfter = 1
        do {
            try await sync.removePersonalCopy(first, paused: paused, password: pw)
            XCTFail("Partial deletion accepted")
        } catch VaultSyncError.interrupted {}
        let pending = try await summary()
        XCTAssertTrue(pending.removalPending)
        XCTAssertEqual(drive.files.count, preserved.count + 1)
        drive.failDeletesAfter = nil
        drive.log.removeAll()
        try await sync.removePersonalCopy(first, paused: pending, password: pw)
        XCTAssertFalse(drive.log.contains { $0.hasPrefix("DELETE") })
        let retry = try await summary()
        XCTAssertFalse(retry.removalPending)
        XCTAssertTrue(retry.removalIncomplete)
        XCTAssertTrue(retry.canRemoveCloudCopy)
        do {
            try await sync.synchronize(first, enable: true)
            XCTFail("Resumed a partially deleted vault")
        } catch VaultSyncError.interrupted {}
        let blocked = try await summary()
        XCTAssertEqual(blocked, retry)
        let warning = try await store.localRemovalPreview(first)
        XCTAssertEqual(warning.risk, .deleting)
        try await sync.removePersonalCopy(first, paused: retry, password: pw)
        let cleared = try await store.syncSummary(first.box)
        XCTAssertNil(cleared)
        let local = try await store.heads(first)
        XCTAssertEqual(local, original)
        XCTAssertEqual(Set(drive.files.keys), Set(preserved.keys))
        for (id, file) in preserved { XCTAssertEqual(drive.files[id]?.data, file.data) }
    }

    func testDiscoveryAndImportChooseNewestNameEvenWithOldBranchPassword() async throws {
        let drive = MockDrive(), source = try device(), receiver = try device()
        let session = try await source.createAndUnlock(name: "Mock old", password: pw)
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(session, enable: true)
        let root = try XCTUnwrap(drive.files.values.first { $0.props["kind"] == "manifest" })
        let key = try await source.key(session)
        let domain = await source.masterDomain(session.box)
        let latest = Box(id: session.box.id, name: "Mock newest", nameRevision: 2)
        for box in [session.box, latest] {
            let password = box == latest ? "Mock other device password" : pw
            let master = try Envelope(key.withUnsafeBytes { Data($0) }, password: password, domain: domain)
            let branch = try CloudManifest(box: box, master: master, key: key, parents: [Data(SHA256.hash(data: root.data))])
            let hash = try branch.hash()
            let path = "zv2/" + box.id.uuidString + "/" + SyncObjectPath.manifest(hash: hash).path
            drive.files[hash.hexString] = .init(name: path, props: root.props, data: try branch.encoded())
        }
        _ = try await receiver.create(name: session.box.name, password: pw)
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: receiver)
        let discovery = try await sync.discoverVaults(password: pw)
        XCTAssertEqual(discovery.matches.first?.box, latest)
        XCTAssertEqual(discovery.matches.first?.nameConflict, false)
        let imported = try await sync.download(name: latest.name, password: pw)
        XCTAssertEqual(imported, latest)
        let active = try await receiver.unlock(imported, password: pw)
        do {
            try await sync.synchronize(active)
            XCTFail("Lost concurrent password conflict")
        } catch VaultSyncError.passwords {}
    }

    func testConcurrentDeletesRetainTitleAndRestoreAllHeads() async throws {
        let drive = MockDrive(), a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "Mock bin", password: pw)
        try await note(a, sa, "Mock deleted")
        let syncA = GoogleDriveVaultSync(backend: backend(drive), store: a)
        let syncB = GoogleDriveVaultSync(backend: backend(drive), store: b)
        try await syncA.synchronize(sa, enable: true)
        let box = try await syncB.download(vaultID: sa.box.id, password: pw)
        let sb = try await b.unlock(box, password: pw)
        let heads = try await a.heads(sa)
        let live = try XCTUnwrap(heads.first)
        try await a.save(nil, item: live.item, parents: [live.id], session: sa)
        try await b.save(nil, item: live.item, parents: [live.id], session: sb)
        try await syncA.synchronize(sa)
        try await syncB.synchronize(sb)
        let deleted = try await b.contents(sb)
        XCTAssertEqual(deleted.heads.count, 2)
        XCTAssertEqual(deleted.deletedTitles[live.item], "Mock deleted")
        try await b.restoreVersion(live.id, of: live.item, currentHeads: Set(deleted.heads.map(\.id)), session: sb)
        try await syncB.synchronize(sb)
        try await syncA.synchronize(sa)
        let restored = try await a.heads(sa)
        XCTAssertEqual(restored.count, 1)
        XCTAssertEqual(restored.first?.value, live.value)
        XCTAssertEqual(restored.first?.parents.count, 2)
    }

    func testOfflineRenamesConvergeThroughDriveWithoutOverwritingLocalVault() async throws {
        let drive = MockDrive()
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "Mock base", password: pw)
        let syncA = SyncCoordinator(backend: backend(drive), store: a)
        let syncB = SyncCoordinator(backend: backend(drive), store: b)
        try await syncA.synchronize(sa, enable: true, passwordChoice: .automatic)
        let box = try await syncB.download(name: sa.box.name, credential: .masterPassword(pw))
        let sb = try await b.unlock(box, password: pw)
        let first = try await a.renameLocalVault(sa, to: "Mock A", password: pw)
        let second = try await b.renameLocalVault(sb, to: "Mock B", password: pw)
        let occupied = try await a.createAndUnlock(name: second.name, password: pw)
        let left = try await a.unlock(first, password: pw)
        let right = try await b.unlock(second, password: pw)
        try await note(b, right, "Mock offline edit")
        try await syncA.synchronize(left, enable: false, passwordChoice: .automatic)
        try await syncB.synchronize(right, enable: false, passwordChoice: .automatic)
        try await syncA.synchronize(left, enable: false, passwordChoice: .automatic)
        do {
            _ = try await a.applySyncedName(left)
            XCTFail("Name collision was ignored")
        } catch VaultError.duplicate {}
        let heads = try await a.heads(left)
        XCTAssertEqual(heads.count, 1)
        _ = try await a.renameLocalVault(occupied, to: "Mock other", password: pw)
        let applied = try await a.applySyncedName(left)
        XCTAssertEqual(applied, second)
        let reopened = try await a.unlock(second, password: pw)
        let count = drive.names(kind: "manifest").count
        try await syncA.synchronize(reopened, enable: false, passwordChoice: .automatic)
        XCTAssertEqual(drive.names(kind: "manifest").count, count)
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
        try await a.save(Entry(kind: .secret, title: "一", secret: "s"), item: item, parents: [], session: sa)
        let first = try await a.heads(sa)
        try await a.save(Entry(kind: .secret, title: "二", secret: "s"), item: item, parents: Set(first.map(\.id)), session: sa)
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

    func testBackupMigrationAndRollbackPreserveOriginalOfflineAndTargetEdits() async throws {
        let drive = MockDrive(), store = try device(), secondDevice = try device()
        let sourceSync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        let secondSync = GoogleDriveVaultSync(backend: backend(drive), store: secondDevice)
        let cloudKit = OldBackend()
        let targetSync = SyncCoordinator(backend: cloudKit, store: store)
        let source = try await store.createAndUnlock(name: "合成源箱", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "源修订", secret: "synthetic"), item: item, parents: [], session: source)
        try await sourceSync.synchronize(source, enable: true)
        let originalHeads = try await store.heads(source)
        let root = try XCTUnwrap(originalHeads.first)
        let downloaded = try await secondSync.download(vaultID: source.box.id, password: pw)
        let offline = try await secondDevice.unlock(downloaded, password: pw)
        try await secondDevice.save(Entry(kind: .secret, title: "离线修订", secret: "synthetic"), item: item, parents: [root.id], session: offline)

        let archivePassword = "Synthetic fixture archive passphrase"
        func independentCopy(of session: Session, named alias: String) async throws -> Session {
            let archive = try await store.export(session, password: archivePassword, authorization: .masterPassword(pw))
            let preview = try await store.inspect(archive, password: archivePassword, asCopy: true)
            let copy = try await store.restore(preview, alias: alias, newPassword: pw)
            return try await store.unlock(copy, password: pw)
        }
        let target = try await independentCopy(of: source, named: "合成目标箱")
        cloudKit.offline = true
        do { try await targetSync.synchronize(target, enable: true, passwordChoice: .automatic); XCTFail("Offline target synchronized") }
        catch VaultSyncError.interrupted {}
        let intact = try await store.unlock(source.box, password: pw)
        let intactHeads = try await store.heads(intact)
        XCTAssertEqual(intactHeads.map(\.id), [root.id])

        cloudKit.offline = false
        let retry = try await store.unlock(target.box, password: pw)
        try await targetSync.synchronize(retry, enable: true, passwordChoice: .automatic)
        try await store.save(Entry(kind: .secret, title: "目标修订", secret: "synthetic"), item: item, parents: [root.id], session: retry)
        try await targetSync.synchronize(retry, enable: false, passwordChoice: .automatic)
        let targetHistory = try await store.versions(of: item, session: retry)
        let recovery = try await independentCopy(of: retry, named: "合成回退箱")
        try await sourceSync.synchronize(recovery, enable: true)
        let recoveredHistory = try await store.versions(of: item, session: recovery)
        XCTAssertEqual(recoveredHistory.map(\.id), targetHistory.map(\.id))
        XCTAssertEqual(targetHistory.count, 2)
        XCTAssertEqual(cloudKit.revisions.count, 2)
        XCTAssertEqual(Set([source.box.id, target.box.id, recovery.box.id]).count, 3)

        try await secondSync.synchronize(offline)
        let original = try await store.unlock(source.box, password: pw)
        try await sourceSync.synchronize(original)
        let originalHistory = try await store.versions(of: item, session: original)
        XCTAssertEqual(Set(originalHistory.map(\.title)), ["源修订", "离线修订"])
        let visibleOnDrive = try await secondSync.remoteVaultCatalog().readableIDs
        XCTAssertEqual(Set(visibleOnDrive), [source.box.id, recovery.box.id])
    }

    func testMissingMutableManifestOrZonePausesOnlyAfterAConfirmedRead() async throws {
        for removeZone in [false, true] {
            let store = try device(), cloud = OldBackend()
            let session = try await store.createAndUnlock(name: "合成私有区域", password: pw)
            try await note(store, session, "本机记录")
            let sync = SyncCoordinator(backend: cloud, store: store)
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            let before = try await store.syncState(session.box)
            cloud.offline = true
            do { try await sync.synchronize(session, enable: false, passwordChoice: .automatic); XCTFail("Offline read succeeded") }
            catch VaultSyncError.interrupted {}
            let afterOutage = try await store.syncState(session.box)
            XCTAssertEqual(afterOutage, before)

            cloud.manifest = nil
            if removeZone { cloud.revisions.removeAll() }
            cloud.offline = false
            do { try await sync.synchronize(session, enable: false, passwordChoice: .automatic); XCTFail("Recreated missing cloud data") }
            catch VaultSyncError.remoteDataLost {}
            let paused = try await store.syncState(session.box)
            XCTAssertEqual(paused?.remoteMissing, true)
            XCTAssertEqual(paused?.confirmed, before?.confirmed)
            XCTAssertEqual(paused?.checkpoint, before?.checkpoint)
            XCTAssertNil(cloud.manifest)
            let local = try await store.heads(session)
            XCTAssertEqual(local.count, 1)
        }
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

    func testFutureManifestIsolatedFromOtherVaultImports() async throws {
        let drive = MockDrive(), source = try device(), destination = try device()
        let session = try await source.createAndUnlock(name: "Mock", password: pw)
        try await note(source, session, "Readable")
        let sender = SyncCoordinator(backend: backend(drive), store: source)
        try await sender.synchronize(session, enable: true, passwordChoice: .automatic)
        let other = UUID()
        let future = Data(#"{"version":99}"#.utf8)
        let path = SyncObjectPath.manifest(hash: Data(SHA256.hash(data: future))).path
        drive.files["future"] = .init(name: "zv2/\(other.uuidString)/" + path,
                                      props: ["zv": other.uuidString, "kind": "manifest"], data: future)
        let receiver = SyncCoordinator(backend: backend(drive), store: destination)
        let result = try await receiver.discoverVaults(password: pw)
        XCTAssertEqual(result.catalog.readableIDs, [session.box.id])
        XCTAssertEqual(result.catalog.unsupportedIDs, [other])
        do { _ = try await receiver.download(vaultID: other, password: pw); XCTFail("Imported unsupported vault") }
        catch SyncFormatIssue.remoteManifest {}
        XCTAssertEqual(result.matches.map(\.id), [session.box.id])
        let imported = try await receiver.download(vaultID: session.box.id, password: pw)
        XCTAssertEqual(imported, session.box)
        XCTAssertEqual(drive.files["future"]?.data, future)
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
        XCTAssertEqual(found.catalog.readableIDs.count, 3)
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

    func testImportRejectsLateRevisionAfterCancelOrAccountChangeAndCanRetry() async throws {
        let drive = MockDrive(), source = try device(), destination = try device()
        let remote = try await source.createAndUnlock(name: "Mock remote", password: pw)
        try await note(source, remote, "expected")
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(remote, enable: true)
        let revision = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" }?.key)
        let receiver = backend(drive)
        let sync = GoogleDriveVaultSync(backend: receiver, store: destination)
        for switchAccount in [false, true] {
            let pause = PausedDriveResponse()
            drive.intercept = { request in
                guard request.url?.lastPathComponent == revision else { return nil }
                // Allow the mock transport to deliver the original valid bytes after cancellation.
                _ = await pause.intercept(request, status: 200)
                return nil
            }
            let download = Task { try await sync.download(vaultID: remote.box.id, password: pw) }
            await pause.waitUntilBlocked()
            if switchAccount { try await connect(receiver) } else { download.cancel() }
            await pause.resume()
            do {
                _ = try await download.value
                XCTFail("A late response published a vault")
            } catch is CancellationError where !switchAccount {
            } catch VaultSyncError.account where switchAccount {}
            let local = try await destination.list()
            XCTAssertTrue(local.isEmpty)
        }
        drive.intercept = nil
        let imported = try await sync.download(vaultID: remote.box.id, password: pw)
        let opened = try await destination.unlock(imported, password: pw)
        let titles = try await destination.heads(opened).compactMap(\.value?.title)
        XCTAssertEqual(titles, ["expected"])
    }

    func testSameNameCloudVaultsRequireIDAndImportOnlyTheSelectedHistory() async throws {
        let drive = MockDrive(), destination = try device()
        var boxes: [Box] = []
        for title in ["first", "second"] {
            let source = try device()
            let session = try await source.createAndUnlock(name: "Mock Vault", password: pw)
            try await note(source, session, title)
            try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(session, enable: true)
            boxes.append(session.box)
        }
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: destination)
        let matches = try await sync.discoverVaults(password: pw).matches
        XCTAssertEqual(Set(matches.map(\.id)), Set(boxes.map(\.id)))
        do { _ = try await sync.download(name: "Mock Vault", password: pw); XCTFail("Ambiguous name accepted") }
        catch VaultError.duplicate {}
        let imported = try await sync.download(vaultID: boxes[1].id, password: pw)
        let opened = try await destination.unlock(imported, password: pw)
        let titles = try await destination.heads(opened).compactMap(\.value?.title)
        XCTAssertEqual(titles, ["second"])
        let after = try await sync.discoverVaults(password: pw).matches
        XCTAssertEqual(after.filter(\.alreadyLocal).map(\.box), [boxes[1]])
        XCTAssertEqual(after.filter(\.nameConflict).map(\.box), [boxes[0]])
    }

    func testImportFailureAndConcurrentRetryPreserveUnlockedVault() async throws {
        let drive = MockDrive(), source = try device(), destination = try device()
        let remote = try await source.createAndUnlock(name: "合成导入", password: pw)
        try await note(source, remote, "远端记录")
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(remote, enable: true)
        let revision = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" }?.key)
        let local = try await destination.createAndUnlock(name: "本机箱", password: pw)
        try await note(destination, local, "本机记录")
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: destination)
        do { _ = try await sync.download(vaultID: remote.box.id, password: "synthetic wrong password"); XCTFail("Wrong password accepted") }
        catch VaultError.authentication {}

        drive.intercept = { request in
            guard let url = request.url, url.lastPathComponent == revision else { return nil }
            return (Data(), HTTPURLResponse(url: url, statusCode: 503, httpVersion: nil, headerFields: nil)!)
        }
        do { _ = try await sync.download(vaultID: remote.box.id, password: pw); XCTFail("Partial download installed") }
        catch VaultSyncError.interrupted {}
        let before = try await destination.list()
        XCTAssertEqual(before, [local.box])
        drive.intercept = nil
        let results = await withTaskGroup(of: Result<Box, Error>.self) { group in
            for _ in 0..<2 {
                group.addTask {
                    do { return .success(try await sync.download(vaultID: remote.box.id, password: pw)) }
                    catch { return .failure(error) }
                }
            }
            var results: [Result<Box, Error>] = []
            for await result in group { results.append(result) }
            return results
        }
        XCTAssertEqual(results.compactMap { try? $0.get() }, [remote.box])
        for case let .failure(error) in results { XCTAssertEqual(error as? VaultError, .duplicate) }
        let installed = try await destination.list()
        XCTAssertEqual(Set(installed.map(\.id)), [local.box.id, remote.box.id])
        let localTitles = try await destination.heads(local).compactMap(\.value?.title)
        XCTAssertEqual(localTitles, ["本机记录"])
    }

    func testImportRejectsSameNameWithDifferentUUIDAndPreservesBothCopies() async throws {
        let drive = MockDrive(), source = try device(), destination = try device()
        let remote = try await source.createAndUnlock(name: "合成同名", password: pw)
        try await note(source, remote, "云端原件")
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(remote, enable: true)
        let local = try await destination.createAndUnlock(name: remote.box.name, password: pw)
        try await note(destination, local, "本机原件")
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: destination)
        let matches = try await sync.discoverVaults(password: pw).matches
        XCTAssertEqual(matches.map(\.nameConflict), [true])
        do { _ = try await sync.download(vaultID: remote.box.id, password: pw); XCTFail("Duplicate name installed") }
        catch VaultError.duplicate {}
        let localTitles = try await destination.heads(local).compactMap(\.value?.title)
        XCTAssertEqual(localTitles, ["本机原件"])
        let other = try device()
        let imported = try await GoogleDriveVaultSync(backend: backend(drive), store: other).download(vaultID: remote.box.id, password: pw)
        let opened = try await other.unlock(imported, password: pw)
        let remoteTitles = try await other.heads(opened).compactMap(\.value?.title)
        XCTAssertEqual(remoteTitles, ["云端原件"])
    }
}

private extension SyncState {
    func withCheckpoint(_ data: Data?) -> SyncState { var copy = self; copy.checkpoint = data; return copy }
}

private extension VaultStore {
    func clearDriveCursor(_ session: Session) throws {
        var state = try XCTUnwrap(syncState(session.box))
        state.checkpoint = nil
        let db = try Database(url(session.box.name))
        try db.setCloudState(JSONEncoder().encode(state))
    }

    /// Forgets local confirmation as after a crash between upload and commit.
    func switchBackendStateForTesting(_ session: Session) throws {
        guard var state = try syncState(session.box) else { return }
        state.confirmed = []
        state.checkpoint = nil
        state.confirmedManifests = nil
        state.masterDigest = nil
        let db = try Database(url(session.box.name))
        try db.transaction { try db.setCloudState(JSONEncoder().encode(state)) }
    }
}


private actor MemoryObjects: SharedObjectStore {
    var objects: [String: Data] = [:]
    var order: [String] = []
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        let from = checkpoint.flatMap { String(data: $0, encoding: .utf8) }.flatMap(Int.init) ?? 0
        let entries = order[from...].compactMap { name in
            SyncObjectPath(path: name).map { SharedObjectEntry(path: $0, size: objects[name]!.count, handle: name) }
        }
        return (entries, Data(String(order.count).utf8), checkpoint == nil)
    }
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data { objects[entry.handle]! }
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? {
        objects[path.path].map { SharedObjectEntry(path: path, size: $0.count, handle: path.path) }
    }
    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) async throws {
        try session()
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
                                      props: ["zv": sa.box.id.uuidString, "kind": "manifest"], data: future)
        let sync = SyncCoordinator(backend: driveBackend(drive, tokens: MemoryTokens()), store: a)
        do { try await sync.synchronize(sa, enable: true, passwordChoice: .automatic); XCTFail("accepted") } catch SyncFormatIssue.remoteManifest {}
        XCTAssertEqual(drive.files.count, 1)
    }

    func testAuthorizationRequestsPersonalScopeAndAccountSelection() throws {
        let oauth = GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: MockDrive())
        let personal = try oauth.authorizationURL(challenge: "c", state: "s")
        let items = URLComponents(url: personal, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "scope" }?.value, "https://www.googleapis.com/auth/drive.appdata")
        XCTAssertEqual(items.first { $0.name == "prompt" }?.value, "consent select_account")
        XCTAssertEqual(items.first { $0.name == "code_challenge_method" }?.value, "S256")
        XCTAssertEqual(items.first { $0.name == "access_type" }?.value, "offline")
        XCTAssertFalse(items.contains { $0.name == "include_granted_scopes" })
    }

    func testOAuthCallbackChecksRedirectAndState() throws {
        let oauth = GoogleDriveOAuth(clientID: "synthetic-client", redirectURI: "com.example.zv:/cb", transport: MockDrive())
        let callback = URL(string: "com.example.zv:/cb?state=synthetic-state&code=synthetic-code")!
        XCTAssertEqual(try oauth.code(from: callback, state: "synthetic-state"), "synthetic-code")
        XCTAssertThrowsError(try oauth.code(from: callback, state: "wrong-state"))
        let wrongPath = URL(string: "com.example.zv:/other?state=synthetic-state&code=synthetic-code")!
        XCTAssertThrowsError(try oauth.code(from: wrongPath, state: "synthetic-state"))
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
