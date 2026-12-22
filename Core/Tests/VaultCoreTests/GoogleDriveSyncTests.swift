import XCTest
import CryptoKit
@testable import VaultCore

private let pw = "Synthetic fixture pw passphrase"

/// In-memory Drive v3 subset: appDataFolder files, changes feed, multipart/resumable upload and OAuth token endpoint.
private final class MockDrive: DriveTransport, @unchecked Sendable {
    struct File { var name: String; var props: [String: String]; var data: Data; var trashed = false; var version = "1" }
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
    var loseDeleteReply = false
    var loseUploadReply = false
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
            if let r = q.range(of: "name contains '"), let end = q[r.upperBound...].firstIndex(of: "'") {
                let prefix = String(q[r.upperBound..<end])
                matches = matches.filter { $0.value.name.hasPrefix(prefix) }
            }
            if q.hasPrefix("name = '"), let end = q.dropFirst(8).firstIndex(of: "'") {
                let name = String(q[q.index(q.startIndex, offsetBy: 8)..<end])
                matches = matches.filter { $0.value.name == name }
            }
            let list: [[String: Any]] = matches.sorted { $0.key < $1.key }.map {
                ["id": $0.key, "name": $0.value.name, "size": String($0.value.data.count),
                 "mimeType": "application/octet-stream", "version": $0.value.version, "appProperties": $0.value.props]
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
            let id = add(meta, body[second.upperBound..<closing.lowerBound])
            return reply(loseUploadReply ? 503 : 200, ["id": id])
        case ("PUT", "/upload/session/\(uploads)"):
            guard let (meta, _) = pendingResumable else { return reply(400) }
            let object = try! JSONSerialization.jsonObject(with: meta) as! [String: Any]
            return reply(200, ["id": add(object, request.httpBody ?? Data())])
        default:
            if path.hasPrefix("/drive/v3/files/") {
                let id = String(path.dropFirst("/drive/v3/files/".count))
                if request.httpMethod == "DELETE" {
                    if let remaining = failDeletesAfter {
                        guard remaining > 0 else { return reply(503) }
                        failDeletesAfter = remaining - 1
                    }
                    guard files.removeValue(forKey: id) != nil else { return reply(404) }
                    changes.append(id)
                    return reply(loseDeleteReply ? 503 : 204)
                }
                guard let file = files[id] else { return reply(404) }
                if request.httpMethod == "GET" {
                    if query["alt"] == "media" { return reply(200, raw: file.data) }
                    return reply(200, ["id": id, "name": file.name, "size": String(file.data.count),
                                       "mimeType": "application/octet-stream", "version": file.version, "appProperties": file.props])
                }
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
    var migrationJournal: [MigrationRecord] = []
    var failMarker: MigrationRecord.Phase?
    var renameAtFreeze: CloudManifest?
    var inFlightAtFreeze: [UUID: Data] = [:]
    var offline = false
    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: .cloudKit, id: "old-account") }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta { SyncDelta() }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit, validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        guard !offline else { throw VaultSyncError.interrupted }
        let resolution = try await resolve(manifest.map { [$0] } ?? [])
        try await validate()
        try await offer.authorizeWrite()
        if resolution.action == .upload { manifest = resolution.selected }
        revisions.merge(offer.pending) { old, _ in old }
        return SyncExchangeResult(delta: SyncDelta(records: revisions, acknowledged: Set(offer.pending.keys), checkpoint: Data([1])), manifest: resolution.selected)
    }
    func migrationRecords(vault: UUID, account: String) async throws -> [MigrationRecord] {
        migrationJournal.filter { $0.move.vault == vault }
    }
    func publishMigration(_ record: MigrationRecord, validate: @Sendable () async throws -> Void) async throws {
        try await validate()
        guard record.phase != failMarker else { throw VaultSyncError.interrupted }
        migrationJournal.append(record)
        if record.phase == .frozen {
            if let renameAtFreeze { manifest = renameAtFreeze }
            revisions.merge(inFlightAtFreeze) { old, _ in old }
            inFlightAtFreeze = [:]
        }
    }
    func migrationSnapshot(vault: UUID) async throws -> MigrationSnapshot {
        guard !offline else { throw VaultSyncError.interrupted }
        return MigrationSnapshot(heads: manifest.map { [$0] } ?? [], delta: SyncDelta(records: revisions))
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

    func testSyncBackendPersistsExplicitBackendForCloudKitAndGoogleDrive() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock CloudKit", password: pw)
        let before = try await store.syncBackend(session.box)
        XCTAssertNil(before)

        try await store.enableSync(session, account: "icloud-acct", backend: .cloudKit)
        let rawCloudState = try await store.syncState(session.box)
        XCTAssertEqual(rawCloudState?.backend, .cloudKit)
        let cloudBackend = try await store.syncBackend(session.box)
        XCTAssertEqual(cloudBackend, .cloudKit)

        let drive = MockDrive()
        let store2 = try device()
        let session2 = try await store2.createAndUnlock(name: "Mock Drive", password: pw)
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
        let key = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" }).key
        drive.files["duplicate"] = drive.files[key]
        var exactReadback = try XCTUnwrap(state)
        exactReadback.confirmed = []
        exactReadback.checkpoint = Data("{\"drive\":1,\"token\":\"\(drive.changes.count)\"}".utf8)
        let db = try Database(await a.url(sa.box.name))
        try db.setCloudState(JSONEncoder().encode(exactReadback))
        drive.uploads = 0
        try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
        XCTAssertEqual(drive.names(kind: "rev").count, 2, "verified duplicates must not be blindly deleted")
        XCTAssertEqual(drive.uploads, 0, "existing same-name revision was verified, not uploaded")
        let confirmed = try await a.syncState(sa.box)?.confirmed.count
        XCTAssertEqual(confirmed, 1)

        try await a.switchBackendStateForTesting(sa)
        drive.files[key]!.data[drive.files[key]!.data.count / 2] ^= 0x01
        do {
            try await sync.synchronize(sa, enable: false, passwordChoice: .automatic)
            XCTFail("Tampered remote revision was accepted")
        } catch {}
        let after = try await a.syncState(sa.box)
        XCTAssertTrue(after?.confirmed.isEmpty == true, "rejected round commits nothing")
    }

    func testInterruptedCloudDeleteReconcilesWithoutDeletingNewFiles() async throws {
        let drive = MockDrive(), store = try device()
        let session = try await store.createAndUnlock(name: "Mock removal", password: pw)
        try await note(store, session, "mock")
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        try await sync.synchronize(session, enable: true)
        let enabled = try await store.syncSummary(session.box)
        let reviewed = try XCTUnwrap(enabled)
        let inventory = try await sync.inspectPersonalCopy(session, reviewed: reviewed)
        XCTAssertEqual(inventory.count, 2)
        do {
            _ = try await sync.deletePersonalCopy(session, reviewed: reviewed, password: "mock wrong", inventory: inventory)
            XCTFail("Accepted the wrong master password")
        } catch VaultError.authentication {}
        let unchanged = try await store.syncSummary(session.box)
        XCTAssertEqual(unchanged, enabled)
        XCTAssertFalse(drive.log.contains { $0.hasPrefix("DELETE ") })

        drive.loseDeleteReply = true
        do {
            _ = try await sync.deletePersonalCopy(session, reviewed: reviewed, password: pw, inventory: inventory)
            XCTFail("Lost deletion reply was treated as confirmed")
        } catch VaultSyncError.interrupted {}
        let pending = try await store.syncSummary(session.box)
        let paused = try XCTUnwrap(pending)
        XCTAssertFalse(paused.enabled)
        XCTAssertTrue(paused.removalPending)
        let deletes = drive.log.filter { $0.hasPrefix("DELETE ") }
        XCTAssertEqual(deletes.count, 1)

        drive.permission = "replacement"
        do {
            _ = try await sync.recoverPersonalCopy(session, reviewed: paused)
            XCTFail("Reconciled against the wrong account")
        } catch VaultSyncError.account {}
        drive.permission = "synthetic-sub"
        let residual = try await sync.recoverPersonalCopy(session, reviewed: paused)
        XCTAssertEqual(residual, .remaining)
        let vault = session.box.id
        drive.files["migration"] = .init(name: "zv2/\(vault.uuidString)/ext/migration", props: [:], data: Data([1]))
        let control = try await sync.recoverPersonalCopy(session, reviewed: paused)
        XCTAssertEqual(control, .changed)
        drive.files["migration"] = nil
        drive.files["new-revision"] = .init(name: "zv2/\(vault.uuidString)/e/0/r/\(UUID().uuidString)",
                                           props: ["zv": vault.uuidString, "kind": "rev"], data: Data([2]))
        let newer = try await sync.inspectPersonalCopy(session, reviewed: paused)
        do {
            _ = try await sync.deletePersonalCopy(session, reviewed: paused, password: pw, inventory: newer)
            XCTFail("Expanded a pending deletion")
        } catch VaultError.changed {}
        let changed = try await sync.recoverPersonalCopy(session, reviewed: paused)
        XCTAssertEqual(changed, .changed)
        XCTAssertNotNil(drive.files["new-revision"])
        XCTAssertEqual(drive.log.filter { $0.hasPrefix("DELETE ") }, deletes)

        drive.files.removeAll() // Mock peer completes cleanup; recovery must only read.
        let recovered = try await sync.recoverPersonalCopy(session, reviewed: paused)
        let detached = try await store.syncSummary(session.box)
        let heads = try await store.heads(session)
        XCTAssertEqual(recovered, .removed)
        XCTAssertNil(detached)
        XCTAssertEqual(heads.count, 1)
        XCTAssertEqual(drive.log.filter { $0.hasPrefix("DELETE ") }, deletes)
    }

    func testDriveRetriesLostUploadWithoutRewritingDeliveredRevision() async throws {
        let drive = MockDrive(), store = try device()
        let session = try await store.createAndUnlock(name: "Mock lost upload", password: pw)
        try await note(store, session, "mock")
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        try await sync.synchronize(session, enable: true)
        try await note(store, session, "second mock")
        let uploads = drive.uploads
        drive.loseUploadReply = true
        do {
            try await sync.synchronize(session)
            XCTFail("Lost upload reply was treated as confirmed")
        } catch VaultSyncError.interrupted {}
        drive.loseUploadReply = false
        try await sync.synchronize(session)
        XCTAssertEqual(drive.uploads, uploads + 1)
        XCTAssertEqual(drive.names(kind: "rev").count, 2)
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

    private func reopen(_ store: VaultStore, _ session: Session) async throws -> (VaultStore, Session) {
        let root = await store.url(session.box.name).deletingLastPathComponent()
        await store.endSession(session)
        let reopened = try await VaultStore(directory: root, directoryKey: store.directoryKey)
        return try await (reopened, reopened.unlock(session.box, password: pw))
    }

    func testMigrationRecoveryInFlightRename() async throws {
        for cancel in [false, true] {
            let a = try device(), old = OldBackend(), drive = MockDrive()
            let sa = try await a.createAndUnlock(name: "Mock", password: pw)
            try await note(a, sa, "one")
            let source = SyncCoordinator(backend: old, store: a)
            try await source.synchronize(sa, enable: true, passwordChoice: .automatic)
            let renamed = Box(id: sa.box.id, name: "Mock late rename", nameRevision: 1)
            old.renameAtFreeze = try await CloudManifest(box: renamed, master: XCTUnwrap(old.manifest).master, key: a.key(sa))
            drive.failUploadsAfter = 1
            do {
                try await source.migrate(sa, to: SyncCoordinator(backend: backend(drive), store: a))
                XCTFail("Expected interrupted transfer")
            } catch VaultSyncError.interrupted {}
            drive.failUploadsAfter = nil
            let (b, sb) = try await reopen(a, sa)
            let resumed = SyncCoordinator(backend: old, store: b)
            let target = SyncCoordinator(backend: backend(drive), store: b)
            if cancel { try await resumed.cancelMigration(sb, to: target) }
            else { try await resumed.migrate(sb, to: target) }
            let result = try await b.syncState(sb.box)
            XCTAssertNil(result?.migration)
            XCTAssertEqual(result?.backend, cancel ? .cloudKit : .googleDrive)
            let applied = try await b.applySyncedName(sb)
            XCTAssertEqual(applied, renamed)
            let unlocked = try await b.unlock(renamed, password: pw)
            let entries = try await b.heads(unlocked)
            XCTAssertEqual(entries.compactMap { $0.value?.title }, ["one"])
        }
    }

    func testMigrationRecoveryRetryAfterRotation() async throws {
        let a = try device(), old = OldBackend(), drive = MockDrive()
        let sa = try await a.createAndUnlock(name: "Mock", password: pw)
        try await note(a, sa, "one")
        let source = SyncCoordinator(backend: old, store: a)
        let target = SyncCoordinator(backend: backend(drive), store: a)
        try await source.synchronize(sa, enable: true, passwordChoice: .automatic)
        drive.failUploadsAfter = 2
        do { try await source.migrate(sa, to: target); XCTFail("Expected partial transfer") }
        catch VaultSyncError.interrupted {}
        drive.failUploadsAfter = nil
        try await source.cancelMigration(sa, to: target)
        let rotated = "Mock new passphrase after rollback"
        try await a.changePassword(sa, current: pw, new: rotated)
        let renamed = try await a.renameLocalVault(sa, to: "Mock new name", password: rotated)
        let current = try await a.unlock(renamed, password: rotated)
        try await source.migrate(current, to: target)
        let other = try device()
        let imported = try await GoogleDriveVaultSync(backend: backend(drive), store: other)
            .download(vaultID: renamed.id, password: rotated)
        XCTAssertEqual(imported, renamed)
        let opened = try await other.unlock(imported, password: rotated)
        let entries = try await other.heads(opened)
        XCTAssertEqual(entries.compactMap { $0.value?.title }, ["one"])
    }

    func testMigrationRecoveryPartialDeletionAfterRestart() async throws {
        let a = try device(), drive = MockDrive()
        let sa = try await a.createAndUnlock(name: "Mock", password: pw)
        try await note(a, sa, "one")
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: a)
        try await sync.synchronize(sa, enable: true)
        let summary = try await a.syncSummary(sa.box)
        let reviewed = try XCTUnwrap(summary)
        let inventory = try await sync.inspectPersonalCopy(sa, reviewed: reviewed)
        drive.failDeletesAfter = 1
        do {
            _ = try await sync.deletePersonalCopy(sa, reviewed: reviewed, password: pw, inventory: inventory)
            XCTFail("Expected partial deletion")
        } catch VaultSyncError.interrupted {}
        XCTAssertTrue(drive.names(kind: "manifest").isEmpty)
        let (b, sb) = try await reopen(a, sa)
        let resumed = GoogleDriveVaultSync(backend: backend(drive), store: b)
        let persisted = try await b.syncSummary(sb.box)
        let pending = try XCTUnwrap(persisted)
        let file = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "rev" })
        drive.files[file.key]?.version = "2"
        let status = try await resumed.recoverPersonalCopy(sb, reviewed: pending)
        XCTAssertEqual(status, .changed)
        try await resumed.cancelPersonalCopyRemoval(sb, reviewed: pending, stopChangedRemoval: true)
        let preview = try await b.localRemovalPreview(sb)
        XCTAssertNotEqual(preview.risk, .synced)
        do { try await resumed.synchronize(sb, enable: false); XCTFail("Recreated lost manifest") }
        catch VaultSyncError.remoteDataLost {}
        let entries = try await b.heads(sb)
        XCTAssertEqual(entries.compactMap { $0.value?.title }, ["one"])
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
        drive.failUploadsAfter = 3 // target fence + manifest + first revision, then the network drops
        do {
            try await oldSync.migrate(session, to: target)
            XCTFail("Interrupted migration reported success")
        } catch VaultSyncError.interrupted {}
        var state = try await store.syncState(session.box)
        XCTAssertEqual(state?.backend, .googleDrive)
        XCTAssertEqual(state?.migration?.move.source.account, oldState?.account)
        XCTAssertNotEqual(state?.account, oldState?.account)
        XCTAssertTrue(state?.confirmed.isEmpty == true, "nothing is confirmed until a verified round commits")

        let preview = try await store.localRemovalPreview(session)
        XCTAssertEqual(preview.risk, .migrating)
        XCTAssertFalse(preview.canRemove)
        do {
            try await store.removeLocalVault(session, password: pw, reviewed: preview)
            XCTFail("Removed the only device that can resume migration")
        } catch VaultStore.LocalChangeError.migration {}
        do {
            _ = try await store.renameLocalVault(session, to: "Mock renamed", password: pw)
            XCTFail("Renamed during interrupted migration")
        } catch VaultStore.LocalChangeError.migration {}
        drive.failUploadsAfter = nil
        try await oldSync.migrate(session, to: target)
        state = try await store.syncState(session.box)
        XCTAssertEqual(state?.confirmed.count, 3)
        XCTAssertEqual(drive.names(kind: "rev").count, 3, "resumed run did not duplicate revisions")
        XCTAssertEqual(old.revisions.count, 3, "old backend data kept for rollback")

        XCTAssertNil(state?.migration)
        do {
            try await oldSync.cancelMigration(session, to: target)
            XCTFail("An already active destination was rolled back")
        } catch VaultSyncError.migrationRollbackUnsafe {}
    }

    func testMigrationCanCancelAfterPartialUploadButNotAfterTargetAddsNewData() async throws {
        for extraTargetData in [false, true] {
            let local = try device(), drive = MockDrive(), old = OldBackend()
            let session = try await local.createAndUnlock(name: "Mock", password: pw)
            for title in ["first", "second"] { try await note(local, session, title) }
            let source = SyncCoordinator(backend: old, store: local)
            let target = SyncCoordinator(backend: backend(drive), store: local)
            try await source.synchronize(session, enable: true, passwordChoice: .automatic)
            drive.failUploadsAfter = 3
            do { try await source.migrate(session, to: target); XCTFail("Expected interruption") }
            catch VaultSyncError.interrupted {}
            drive.failUploadsAfter = nil
            if extraTargetData {
                let other = try device()
                let remote = backend(drive)
                let manifests = try await remote.remoteManifests()
                let manifest = try XCTUnwrap(manifests.readable[session.box.id]?.first)
                let binding = try await remote.probeNamespace()
                let delta = try await remote.fetchVault(id: session.box.id)
                let box = try await other.importCloudBox(id: session.box.id, name: "Mock", password: pw, manifest: manifest,
                                                         delta: delta, account: binding.id, backend: .googleDrive)
                let opened = try await other.unlock(box, password: pw)
                try await note(other, opened, "target-only")
                let offer = try await other.offer(opened, account: binding.id, backend: .googleDrive)
                // Simulate an out-of-band write, bypassing the coordinator's target fence.
                _ = try await remote.exchange(offer: offer, batchLimit: .standard, validate: {}) { heads in
                    ManifestResolution(action: .keep, selected: try XCTUnwrap(heads.first), publish: nil)
                }
                do { try await source.cancelMigration(session, to: target); XCTFail("Target-only data abandoned") }
                catch VaultSyncError.migrationRollbackUnsafe {}
                XCTAssertEqual(old.migrationJournal.last?.phase, .frozen)
            } else {
                try await source.cancelMigration(session, to: target)
                let restored = try await local.syncSummary(session.box)
                XCTAssertEqual(restored?.backend, .cloudKit)
                XCTAssertNil(restored?.migration)
                XCTAssertEqual(old.migrationJournal.last?.phase, .cancelled)
                try await source.migrate(session, to: target)
                let retry = try await local.syncSummary(session.box)
                XCTAssertEqual(retry?.backend, .googleDrive)
                XCTAssertNil(retry?.migration)
            }
        }
    }

    func testMigrationFromDriveResumesIfTargetFreezeFails() async throws {
        let store = try device(), drive = MockDrive(), destination = OldBackend()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        try await note(store, session, "original")
        let source = SyncCoordinator(backend: backend(drive), store: store)
        let target = SyncCoordinator(backend: destination, store: store)
        try await source.synchronize(session, enable: true, passwordChoice: .automatic)
        destination.failMarker = .frozen
        do { try await source.migrate(session, to: target); XCTFail("Expected failure writing target stop marker") }
        catch VaultSyncError.interrupted {}
        let interrupted = try await store.syncState(session.box)
        XCTAssertEqual(interrupted?.binding.backend, .googleDrive)
        XCTAssertEqual(interrupted?.migration?.phase, .preparing)
        XCTAssertEqual(drive.names(kind: "migration").count, 1)
        destination.failMarker = nil
        try await source.migrate(session, to: target)
        let complete = try await store.syncState(session.box)
        XCTAssertEqual(complete?.binding.backend, .cloudKit)
        XCTAssertEqual(destination.revisions.count, 1)
        XCTAssertNil(complete?.migration)
    }

    func testDriveFollowerAcceptsCompetingFreezeDecision() async throws {
        for cancel in [true, false] {
            let drive = MockDrive(), destination = OldBackend(), a = try device(), b = try device()
            let sa = try await a.createAndUnlock(name: "Mock", password: pw)
            let source = SyncCoordinator(backend: backend(drive), store: a)
            let follower = SyncCoordinator(backend: backend(drive), store: b)
            let target = SyncCoordinator(backend: destination, store: a)
            try await source.synchronize(sa, enable: true, passwordChoice: .automatic)
            let box = try await follower.download(name: "Mock", credential: .masterPassword(pw))
            let sb = try await b.unlock(box, password: pw)
            destination.failMarker = .frozen
            do { try await source.migrate(sa, to: target); XCTFail("Expected interrupted freeze") }
            catch VaultSyncError.interrupted {}
            let state = try await a.syncState(sa.box)
            let winner = try XCTUnwrap(state?.migration?.move)
            let competing = MigrationMove(vault: box.id, id: UUID(), generation: winner.generation,
                                          source: winner.source, target: winner.target, sourceMaster: winner.sourceMaster)
            let marker = try MigrationRecord(move: competing, binding: winner.source, phase: .frozen, key: await a.key(sa))
            // Mock Drive initially exposes only the competing create to the follower.
            let (id, file) = try XCTUnwrap(drive.files.first { $0.value.props["kind"] == "migration" })
            drive.files[id]?.data = try marker.encoded()
            do { try await follower.synchronize(sb, enable: false, passwordChoice: .automatic); XCTFail("Source writable") }
            catch VaultSyncError.migrationStopped {}
            let following = try await b.syncState(box)
            XCTAssertEqual(following?.migration?.move, competing)
            let preview = try await b.localRemovalPreview(sb)
            XCTAssertFalse(preview.canRemove)
            XCTAssertEqual(preview.risk, .migrating)
            let late = drive.files[id]
            drive.files[id] = file
            destination.failMarker = nil
            if cancel { try await source.cancelMigration(sa, to: target) }
            else { try await source.migrate(sa, to: target) }
            drive.files["late"] = late
            if cancel { try await follower.synchronize(sb, enable: false, passwordChoice: .automatic) }
            else { try await follower.migrate(sb, to: SyncCoordinator(backend: destination, store: b)) }
            let final = try await b.syncState(box)
            XCTAssertNil(final?.migration)
            XCTAssertEqual(final?.acceptedMigration?.move, winner)
            XCTAssertEqual(final?.backend, cancel ? .googleDrive : .cloudKit)
        }
    }

    func testCancelMigrationWritesSourceCancellationPastSmallerCompetingDriveFreeze() async throws {
        let drive = MockDrive(), destination = OldBackend(), a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "Mock", password: pw)
        try await note(a, sa, "one")
        let sourceA = SyncCoordinator(backend: backend(drive), store: a)
        try await sourceA.synchronize(sa, enable: true, passwordChoice: .automatic)
        let box = try await SyncCoordinator(backend: backend(drive), store: b)
            .download(name: "Mock", credential: .masterPassword(pw))
        let sb = try await b.unlock(box, password: pw)
        let sourceB = SyncCoordinator(backend: backend(drive), store: b)
        let targetB = SyncCoordinator(backend: destination, store: b)

        // Ensure B's move ID sorts after A's competing freeze so MigrationRecord.head
        // without targetFence would prefer A instead of B's CloudKit-fenced move.
        let smallerID = try XCTUnwrap(UUID(uuidString: "00000000-0000-0000-0000-000000000001"))
        let largerID = try XCTUnwrap(UUID(uuidString: "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"))
        let loaded = try await b.syncState(sb.box)
        let stateB = try XCTUnwrap(loaded)
        let sourceBinding = MigrationBinding(backend: .googleDrive, account: stateB.account)
        let targetBinding = MigrationBinding(backend: .cloudKit, account: try await destination.probeNamespace().id)
        let digest = try XCTUnwrap(stateB.masterDigest)
        let moveB = MigrationMove(vault: box.id, id: largerID, generation: 1, source: sourceBinding,
                                  target: targetBinding, sourceMaster: digest)
        let moveA = MigrationMove(vault: box.id, id: smallerID, generation: 1, source: sourceBinding,
                                  target: targetBinding, sourceMaster: digest)
        let keyB = try await b.key(sb)
        let frozenBSource = try MigrationRecord(move: moveB, binding: sourceBinding, phase: .frozen, key: keyB)
        let frozenBTarget = try MigrationRecord(move: moveB, binding: targetBinding, phase: .frozen, key: keyB)
        let frozenASource = try MigrationRecord(move: moveA, binding: sourceBinding, phase: .frozen, key: keyB)
        try await b.changeMigration(sb, expected: stateB,
                                    progress: MigrationProgress(move: moveB, phase: .preparing, sourceConfirmed: stateB.confirmed),
                                    binding: sourceBinding, validate: .unrestricted)
        try await backend(drive).publishMigration(frozenBSource) {}
        try await destination.publishMigration(frozenBTarget) {}
        // Simulate a competing Drive create with a smaller UUID that also exists remotely.
        let path = "zv2/\(box.id.uuidString)/ext/migration-g1-frozen"
        drive.files["competing-a"] = MockDrive.File(
            name: path, props: ["kind": "migration", "zv": box.id.uuidString],
            data: try frozenASource.encoded()
        )

        // Device B cancels: it must fence source lookup with CloudKit's targetHead (moveB)
        // and publish cancelled(moveB) to Drive rather than skipping it and entering .following.
        try await sourceB.cancelMigration(sb, to: targetB)
        let afterCancel = try await b.syncState(box)
        XCTAssertNil(afterCancel?.migration)
        XCTAssertEqual(afterCancel?.backend, .googleDrive)
        XCTAssertEqual(afterCancel?.acceptedMigration?.phase, .cancelled)
        XCTAssertEqual(afterCancel?.acceptedMigration?.move, moveB)

        // Device A can now start a fresh generation-2 migration cleanly.
        try await sourceA.synchronize(sa, enable: false, passwordChoice: .automatic)
        let afterA = try await a.syncState(sa.box)
        XCTAssertNil(afterA?.migration)
        XCTAssertEqual(afterA?.acceptedMigration?.phase, .cancelled)
        XCTAssertEqual(afterA?.acceptedMigration?.move, moveB)
    }

    func testDriveFreezeCollisionAndRetryLimit() async throws {
        let drive = MockDrive(), service = backend(drive)
        let account = try await service.probeNamespace().id
        let source = MigrationBinding(backend: .googleDrive, account: account)
        let target = MigrationBinding(backend: .cloudKit, account: "mock")
        let vault = UUID(), key = SymmetricKey(size: .bits256)
        func freeze() throws -> MigrationRecord {
            let move = MigrationMove(vault: vault, id: UUID(), generation: 1, source: source,
                                     target: target, sourceMaster: Data(repeating: 1, count: 32))
            return try MigrationRecord(move: move, binding: source, phase: .frozen, key: key)
        }
        let a = try freeze(), b = try freeze()
        try await service.publishMigration(a) {}
        do { try await service.publishMigration(b) {}; XCTFail("Overwrote freeze") }
        catch VaultSyncError.migration {}
        XCTAssertEqual(drive.names(kind: "migration"), ["zv2/\(vault.uuidString)/ext/migration-g1-frozen"])
        func head(_ records: [MigrationRecord]) throws -> MigrationRecord? {
            try MigrationRecord.head(in: records, vault: vault, binding: source, key: key)
        }
        XCTAssertEqual(try head([a, b]), try head([b, a]))
        let other = try head([a, b]) == a ? b : a
        let fence = try MigrationRecord(move: other.move, binding: target, phase: .frozen, key: key)
        XCTAssertEqual(try MigrationRecord.head(in: [a, b], vault: vault, binding: source, key: key, accepted: fence), other)
        let active = try MigrationRecord(move: a.move, binding: source, phase: .activated, key: key)
        XCTAssertEqual(try head([a, b, active]), active)
        drive.intercept = { request in
            (Data(), HTTPURLResponse(url: request.url!, statusCode: 429, httpVersion: nil,
                                     headerFields: ["Retry-After": "9223372036854775807"])!)
        }
        do { _ = try await service.probeNamespace(); XCTFail("Ignored backoff") }
        catch VaultSyncError.retryAfter(let delay) { XCTAssertEqual(delay, 3600) }
    }

    func testMigrationJournalRejectsWrongSignatureAndMissingAcceptedStop() throws {
        let key = SymmetricKey(size: .bits256)
        let source = MigrationBinding(backend: .cloudKit, account: "mock-source")
        let target = MigrationBinding(backend: .googleDrive, account: "mock-target")
        let move = MigrationMove(vault: UUID(), id: UUID(), generation: 1, source: source, target: target,
                                 sourceMaster: Data(repeating: 1, count: 32))
        let frozen = try MigrationRecord(move: move, binding: source, phase: .frozen, key: key)
        let forged = try MigrationRecord(move: move, binding: source, phase: .cancelled, key: SymmetricKey(size: .bits256))
        XCTAssertThrowsError(try MigrationRecord.head(in: [frozen, forged], vault: move.vault, binding: source, key: key))
        XCTAssertThrowsError(try MigrationRecord.head(in: [], vault: move.vault, binding: source, key: key, accepted: frozen))
        XCTAssertThrowsError(try MigrationRecord.head(in: [frozen], vault: move.vault, binding: target, key: key))
    }

    func testMigrationFollowerAfterOfflineRename() async throws {
        let a = try device(), b = try device(), old = OldBackend(), drive = MockDrive()
        let original = try await a.createAndUnlock(name: "Mock", password: pw)
        let source = SyncCoordinator(backend: old, store: a)
        try await source.synchronize(original, enable: true, passwordChoice: .automatic)
        let box = try await b.importCloudBox(id: original.box.id, name: "Mock", password: pw,
            manifest: XCTUnwrap(old.manifest), delta: SyncDelta(records: old.revisions), account: "old-account")
        let sb = try await b.unlock(box, password: pw)
        try await note(b, sb, "offline")
        let initiator = try device()
        let local = try await initiator.importCloudBox(id: original.box.id, name: "Mock", password: pw,
            manifest: XCTUnwrap(old.manifest), delta: SyncDelta(records: old.revisions), account: "old-account")
        let stale = try await initiator.unlock(local, password: pw)
        let rotated = "Mock rotated password 123"
        try await a.changePassword(original, current: pw, new: rotated)
        let renamed = try await a.renameLocalVault(original, to: "Mock renamed", password: rotated)
        let sa = try await a.unlock(renamed, password: rotated)
        try await source.synchronize(sa, enable: false, passwordChoice: .automatic)
        let follower = SyncCoordinator(backend: old, store: b)
        do {
            try await SyncCoordinator(backend: old, store: initiator).migrate(stale, to: SyncCoordinator(backend: backend(drive), store: initiator))
            XCTFail("Started with pending rename")
        } catch VaultSyncError.migration {}
        let stopped = try await initiator.syncState(local)
        XCTAssertNil(stopped?.migration)
        XCTAssertTrue(old.migrationJournal.isEmpty)
        try await source.migrate(sa, to: SyncCoordinator(backend: backend(drive), store: a))
        do { try await follower.synchronize(sb, enable: false, passwordChoice: .automatic); XCTFail("Source writable") }
        catch VaultSyncError.migrationStopped {}
        try await follower.migrate(sb, to: SyncCoordinator(backend: backend(drive), store: b))
        let applied = try await b.applySyncedName(sb)
        XCTAssertEqual(applied, renamed)
        _ = try await b.unlock(renamed, password: rotated)
        let fresh = try device()
        _ = try await GoogleDriveVaultSync(backend: backend(drive), store: fresh).download(vaultID: renamed.id, password: rotated)
        XCTAssertEqual(drive.names(kind: "rev").count, 1)
    }

    func testMigrationFollowerMissesTwoCancellations() async throws {
        try await checkMissedCancellations(resumeManually: false)
        try await checkMissedCancellations(resumeManually: true)
    }

    private func checkMissedCancellations(resumeManually: Bool) async throws {
        let a = try device(), b = try device(), old = OldBackend(), drive = MockDrive()
        let sa = try await a.createAndUnlock(name: "Mock", password: pw)
        let source = SyncCoordinator(backend: old, store: a)
        let target = SyncCoordinator(backend: backend(drive), store: a)
        try await source.synchronize(sa, enable: true, passwordChoice: .automatic)
        let box = try await b.importCloudBox(id: sa.box.id, name: "Mock", password: pw,
            manifest: XCTUnwrap(old.manifest), delta: SyncDelta(records: old.revisions), account: "old-account")
        let sb = try await b.unlock(box, password: pw)
        let follower = SyncCoordinator(backend: old, store: b)
        drive.failUploadsAfter = 0
        for attempt in 1...2 {
            do { try await source.migrate(sa, to: target); XCTFail("Expected interrupted target freeze") }
            catch VaultSyncError.interrupted {}
            if attempt == 1 {
                do { try await follower.synchronize(sb, enable: false, passwordChoice: .automatic); XCTFail("Source writable") }
                catch VaultSyncError.migrationStopped {}
            }
            try await source.cancelMigration(sa, to: target)
        }
        try await note(b, sb, "offline")
        if resumeManually {
            try await follower.migrate(sb, to: SyncCoordinator(backend: backend(drive), store: b))
        }
        try await follower.synchronize(sb, enable: false, passwordChoice: .automatic)
        let state = try await b.syncState(box)
        XCTAssertNil(state?.migration)
        XCTAssertEqual(state?.acceptedMigration?.move.generation, 2)
        XCTAssertEqual(old.revisions.count, 1)
    }

    func testMigrationFollowerStopsOldWritesAndMergesOfflineAndInFlightRevisions() async throws {
        let a = try device(), b = try device(), old = OldBackend(), drive = MockDrive()
        let sa = try await a.createAndUnlock(name: "Mock", password: pw)
        try await note(a, sa, "before")
        let source = SyncCoordinator(backend: old, store: a)
        try await source.synchronize(sa, enable: true, passwordChoice: .automatic)
        let box = try await b.importCloudBox(id: sa.box.id, name: "Mock", password: pw, manifest: XCTUnwrap(old.manifest),
                                             delta: SyncDelta(records: old.revisions), account: "old-account")
        let sb = try await b.unlock(box, password: pw)
        try await note(b, sb, "in-flight")
        old.inFlightAtFreeze = try await b.offer(sb, account: "old-account").pending
        try await note(b, sb, "offline")
        let target = SyncCoordinator(backend: backend(drive), store: a)
        old.failMarker = .activated
        do { try await source.migrate(sa, to: target); XCTFail("Expected activation interruption") }
        catch VaultSyncError.interrupted {}
        let follower = SyncCoordinator(backend: old, store: b)
        let next = SyncCoordinator(backend: backend(drive), store: b)
        do { try await follower.synchronize(sb, enable: false, passwordChoice: .automatic); XCTFail("Wrote frozen source") }
        catch VaultSyncError.migrationStopped {}
        XCTAssertEqual(old.revisions.count, 2)
        let stopped = try await b.syncSummary(box)
        XCTAssertEqual(stopped?.migration?.isFollowing, true)
        XCTAssertEqual(stopped?.migration?.target, .googleDrive)
        do { try await follower.migrate(sb, to: next); XCTFail("Followed before source activation") }
        catch VaultSyncError.migrationStopped {}
        old.failMarker = nil
        // A fresh coordinator simulates reopening after the interrupted activation.
        let reopened = SyncCoordinator(backend: old, store: a)
        try await reopened.migrate(sa, to: target)
        try await follower.migrate(sb, to: next)
        try await target.synchronize(sa, enable: false, passwordChoice: .automatic)
        let entries = try await a.heads(sa)
        XCTAssertEqual(Set(entries.compactMap { $0.value?.title }), ["before", "in-flight", "offline"])
        XCTAssertEqual(old.revisions.count, 2)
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
        XCTAssertEqual(state?.backend, .cloudKit, "still bound to the original backend")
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

    func testAccountChangeDuringDeletionLeavesRemovalPending() async throws {
        let drive = MockDrive(), store = try device()
        let service = backend(drive)
        let sync = GoogleDriveVaultSync(backend: service, store: store)
        let session = try await store.createAndUnlock(name: "Mock account switch", password: pw)
        try await note(store, session, "mock")
        try await sync.synchronize(session, enable: true)
        let before = try await store.syncSummary(session.box)
        let summary = try XCTUnwrap(before)
        let inventory = try await sync.inspectPersonalCopy(session, reviewed: summary)
        let pause = PausedDriveResponse()
        drive.intercept = { request in
            guard request.httpMethod == "DELETE" else { return nil }
            return await pause.intercept(request, status: 401)
        }
        let deletion = Task { try await sync.deletePersonalCopy(session, reviewed: summary, password: pw, inventory: inventory) }
        await pause.waitUntilBlocked()
        try await connect(service)
        await pause.resume()
        do { _ = try await deletion.value; XCTFail("Switched accounts during deletion") }
        catch VaultSyncError.account {}
        let after = try await store.syncSummary(session.box)
        let pending = try XCTUnwrap(after)
        XCTAssertTrue(pending.removalPending)
        XCTAssertFalse(pending.enabled)
        do { _ = try await sync.recoverPersonalCopy(session, reviewed: pending); XCTFail("Recovered on another account") }
        catch VaultSyncError.account {}
        do { try await sync.cancelPersonalCopyRemoval(session, reviewed: pending); XCTFail("Cancelled on another account") }
        catch VaultSyncError.account {}
    }

    func testCloudCopyDeletionDeletesManifestBeforeRevisionsAndCancelRestoresWhenIntact() async throws {
        try await checkCancellation(paused: false)
        try await checkCancellation(paused: true)
    }

    func testStopChangedRemovalPreservesPeerWriteAndResumesSync() async throws {
        try await checkCancellation(paused: false, peerWrite: true)
    }

    private func checkCancellation(paused: Bool, peerWrite: Bool = false) async throws {
        let drive = MockDrive(), store = try device()
        let sync = GoogleDriveVaultSync(backend: backend(drive), store: store)
        let session = try await store.createAndUnlock(name: "Mock Delete Order", password: pw)
        try await note(store, session, "item-1")
        try await sync.synchronize(session, enable: true)
        if paused { try await store.pauseSync(session.box) }

        let summaryOpt = try await store.syncSummary(session.box)
        let summary = try XCTUnwrap(summaryOpt)
        let inventory = try await sync.inspectPersonalCopy(session, reviewed: summary)

        // Fail before any delete succeeds, then verify cancelPersonalCopyRemoval restores sync.
        drive.intercept = { request in
            guard request.httpMethod == "DELETE", let url = request.url else { return nil }
            return (Data(), HTTPURLResponse(url: url, statusCode: 503, httpVersion: nil, headerFields: nil)!)
        }
        do {
            _ = try await sync.deletePersonalCopy(session, reviewed: summary, password: pw, inventory: inventory)
            XCTFail("Expected interrupted deletion")
        } catch VaultSyncError.interrupted {}
        let pendingOpt = try await store.syncSummary(session.box)
        let pending = try XCTUnwrap(pendingOpt)
        XCTAssertTrue(pending.removalPending)

        drive.intercept = nil
        if peerWrite {
            let peer = try device()
            let other = SyncCoordinator(backend: backend(drive), store: peer)
            let box = try await other.download(name: session.box.name, credential: .masterPassword(pw))
            let unlocked = try await peer.unlock(box, password: pw)
            try await note(peer, unlocked, "Mock peer write")
            try await other.synchronize(unlocked, enable: false, passwordChoice: .automatic)
            let recovery = try await sync.recoverPersonalCopy(session, reviewed: pending)
            XCTAssertEqual(recovery, .changed)
            do {
                try await sync.cancelPersonalCopyRemoval(session, reviewed: pending)
                XCTFail("Cancelled without confirming the changed inventory")
            } catch VaultError.changed {}
            do {
                try await sync.cancelPersonalCopyRemoval(session, reviewed: pending, stopChangedRemoval: true,
                                                         accountGeneration: UUID())
                XCTFail("Accepted a stale account generation")
            } catch VaultSyncError.account {}
        }
        let before = drive.names(kind: "rev")
        try await sync.cancelPersonalCopyRemoval(session, reviewed: pending, stopChangedRemoval: peerWrite)
        let restoredOpt = try await store.syncSummary(session.box)
        let restored = try XCTUnwrap(restoredOpt)
        XCTAssertFalse(restored.removalPending)
        XCTAssertEqual(restored.enabled, !paused)

        if peerWrite {
            try await sync.synchronize(session, enable: false)
            let heads = try await store.heads(session)
            XCTAssertEqual(heads.count, 2)
            XCTAssertEqual(Set(drive.names(kind: "rev")), Set(before))
            return
        }

        // Now perform actual deletion and verify manifest is deleted before revisions.
        actor DeleteLog {
            var kinds: [String] = []
            func append(_ kind: String) { kinds.append(kind) }
        }
        let deletedKinds = DeleteLog()
        let kindsByID = drive.files.mapValues { $0.props["kind"] ?? "" }
        drive.intercept = { request in
            guard request.httpMethod == "DELETE", let id = request.url?.lastPathComponent,
                  let kind = kindsByID[id] else { return nil }
            await deletedKinds.append(kind)
            return nil
        }
        let freshInventory = try await sync.inspectPersonalCopy(session, reviewed: restored)
        let result = try await sync.deletePersonalCopy(session, reviewed: restored, password: pw, inventory: freshInventory)
        XCTAssertEqual(result, .removed)
        let order = await deletedKinds.kinds
        XCTAssertEqual(order.first, "manifest")
        XCTAssertTrue(order.contains("rev"))
    }

    func testAliasedVaultLocalRemovalPreviewAndMigrationSucceed() async throws {
        let drive = MockDrive(), source = try device(), aliased = try device(), destination = OldBackend()
        let original = try await source.createAndUnlock(name: "Mock", password: pw)
        let renamed = try await source.renameLocalVault(original, to: "共享原名", password: pw)
        let remote = try await source.unlock(renamed, password: pw)
        try await note(source, remote, "云端记录")
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(remote, enable: true)

        let aliasedSync = GoogleDriveVaultSync(backend: backend(drive), store: aliased)
        let imported = try await aliasedSync.download(vaultID: remote.box.id, password: pw, localName: "本机别名")
        let firstAlias = try await aliased.unlock(imported, password: pw)
        let alias = try await aliased.renameLocalVault(firstAlias, to: "Mock alias", password: pw)
        let opened = try await aliased.unlock(alias, password: pw)
        try await aliasedSync.synchronize(opened, enable: false)
        let remoteOffer = try await aliased.offer(opened, account: backend(drive).probeNamespace().id, backend: .googleDrive)
        let key = try await aliased.key(opened)
        XCTAssertEqual(try remoteOffer.manifest.verify(id: alias.id, key: key), renamed)
        let preview = try await aliased.localRemovalPreview(opened)
        XCTAssertFalse(preview.hasUnconfirmedChanges)

        let updated = try await source.renameLocalVault(remote, to: "Mock updated", password: pw)
        let current = try await source.unlock(updated, password: pw)
        try await GoogleDriveVaultSync(backend: backend(drive), store: source).synchronize(current, enable: false)
        try await aliasedSync.synchronize(opened, enable: false)
        let replacement = try await aliased.applySyncedName(opened)
        XCTAssertNil(replacement, "A cloud rename must preserve the local alias")
        let afterSync = try await aliased.localRemovalPreview(opened)
        XCTAssertFalse(afterSync.hasUnconfirmedChanges)

        let sourceCoordinator = SyncCoordinator(backend: backend(drive), store: aliased)
        let targetCoordinator = SyncCoordinator(backend: destination, store: aliased)
        try await sourceCoordinator.migrate(opened, to: targetCoordinator)
        let migrated = try await aliased.syncSummary(opened.box)
        XCTAssertEqual(migrated?.backend, .cloudKit)
        XCTAssertNil(migrated?.migration)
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
        state.confirmedManifests = []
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
