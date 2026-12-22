import CryptoKit
import Foundation
import os

struct GoogleDriveAccountState: Sendable {
    var generation = UUID()
    var summary: String?
}

/// Google Drive implementation of `SyncBackend` for a personal vault stored in `appDataFolder`.
///
/// Objects are flat Drive files named `zv2/<vault-uuid>/<SyncObjectPath>` and tagged with `appProperties`
/// (`zv` = vault id, `kind` = `manifest` or `rev`). Manifests are immutable, so concurrent devices never overwrite each other.
actor GoogleDriveSyncBackend: SyncBackend {
    nonisolated let kind = SyncBackendKind.googleDrive
    nonisolated let capabilities = SyncBackendCapabilities(pushNotifications: false, incrementalCursor: true,
                                                           immutableManifests: true, externalObjects: true, limit: .standard)
    private let transport: DriveTransport
    private let tokens: GoogleDriveTokenStore
    private let oauth: GoogleDriveOAuth
    // Every live service uses the same gate as its shared Keychain item.
    static let liveAccount = OSAllocatedUnfairLock(initialState: GoogleDriveAccountState())
    private nonisolated let account: OSAllocatedUnfairLock<GoogleDriveAccountState>
    @TaskLocal private static var operationGeneration: UUID?
    private let api = "https://www.googleapis.com/drive/v3/"
    private let upload = "https://www.googleapis.com/upload/drive/v3/files"
    static let multipartLimit = 5 * 1024 * 1024

    init(oauth: GoogleDriveOAuth, tokens: GoogleDriveTokenStore, transport: DriveTransport,
         account: OSAllocatedUnfairLock<GoogleDriveAccountState> = .init(initialState: GoogleDriveAccountState())) {
        self.oauth = oauth
        self.tokens = tokens
        self.transport = transport
        self.account = account
    }

    // MARK: Authorized transport

    private nonisolated var generation: UUID {
        Self.operationGeneration ?? accountGeneration()
    }

    nonisolated func accountGeneration() -> UUID { account.withLock { $0.generation } }

    private nonisolated func withGeneration<T>(_ generation: UUID, _ body: (inout GoogleDriveAccountState) throws -> T) throws -> T {
        try account.withLockUnchecked { state in
            try Task.checkCancellation()
            guard state.generation == generation else { throw VaultSyncError.account }
            return try body(&state)
        }
    }

    nonisolated func accountValidator() -> SyncAccountValidation {
        let generation = generation
        return SyncAccountValidation { publish in
            try self.withGeneration(generation) { _ in try publish() }
        }
    }

    nonisolated func withAccount<T: Sendable>(_ operation: @Sendable () async throws -> T) async throws -> T {
        let generation = generation
        return try await Self.$operationGeneration.withValue(generation) {
            let validate = accountValidator()
            try validate()
            let result = try await operation()
            try validate()
            return result
        }
    }

    private func bearer(generation: UUID, rejected: String?) async throws -> String {
        let previous = try withGeneration(generation) { _ in
            guard let token = try tokens.load(), token.isPersonal else { throw VaultSyncError.authRequired }
            return token
        }
        guard previous.accessToken == rejected || previous.expiresAt < Date().addingTimeInterval(30) else {
            return previous.accessToken
        }
        let refreshed: GoogleDriveToken
        do { refreshed = try await oauth.refresh(previous) }
        catch {
            let replacement = try withGeneration(generation) { state -> String? in
                if let current = try tokens.load(), current != previous, current.isPersonal { return current.accessToken }
                guard case VaultSyncError.authRequired = error else { throw error }
                try tokens.clear()
                state = GoogleDriveAccountState()
                return nil
            }
            if let replacement { return replacement }
            NotificationCenter.default.post(name: GoogleDriveVaultSync.accountDidChangeNotification, object: nil)
            throw error
        }
        return try withGeneration(generation) { _ in
            if let current = try tokens.load(), current != previous, current.isPersonal { return current.accessToken }
            try tokens.save(refreshed)
            return refreshed.accessToken
        }
    }

    private struct Candidate {
        let generation: UUID
        let bearer: String
    }

    /// Sends with a bearer token, refreshing the active connection once on 401.
    private func send(_ make: () -> URLRequest, allow: Set<Int> = [], candidate: Candidate? = nil,
                      validate: () throws -> Void = {}, limit: Int = CloudRevisionBuffer.recordLimit) async throws -> (Data, HTTPURLResponse) {
        let generation = candidate?.generation ?? generation
        var rejected: String?
        while true {
            var request = make()
            let accessToken: String
            if let candidate { accessToken = candidate.bearer }
            else { accessToken = try await bearer(generation: generation, rejected: rejected) }
            try withGeneration(generation) { _ in }
            try validate()
            request.setValue("Bearer " + accessToken, forHTTPHeaderField: "Authorization")
            let data: Data, response: HTTPURLResponse
            do { (data, response) = try await transport.send(request, limit: limit) }
            catch {
                try withGeneration(generation) { _ in }
                if error is URLError { throw VaultSyncError.interrupted }
                throw error
            }
            try withGeneration(generation) { _ in }
            if (200..<300).contains(response.statusCode) || allow.contains(response.statusCode) { return (data, response) }
            switch response.statusCode {
            case 401:
                guard candidate == nil, rejected == nil else { throw VaultSyncError.authRequired }
                rejected = accessToken
            case 403:
                let reason = String(decoding: data, as: UTF8.self)
                if reason.contains("storageQuotaExceeded") || reason.contains("quotaExceeded") { throw VaultSyncError.storageFull }
                if reason.contains("ateLimitExceeded") { throw VaultSyncError.interrupted }
                throw VaultSyncError.authRequired
            case 408, 429, 500...599: throw VaultSyncError.interrupted
            default: throw VaultSyncError.record
            }
        }
    }

    private func get(_ path: String, _ query: [String: String], allow: Set<Int> = [], candidate: Candidate? = nil,
                      limit: Int = CloudRevisionBuffer.recordLimit) async throws -> (Data, HTTPURLResponse) {
        var parts = URLComponents(string: api + path)!
        parts.queryItems = query.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
        let url = parts.url!
        return try await send({ URLRequest(url: url) }, allow: allow, candidate: candidate, limit: limit)
    }

    private func json(_ data: Data) throws -> [String: Any] {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw VaultSyncError.record }
        return object
    }

    // MARK: Namespace

    private struct DriveIdentity: Sendable {
        let permissionID: String
        let folderID: String?

        var namespace: SyncNamespace? {
            folderID.map { SyncNamespace(kind: .googleDrive, id: Self.digest("googleDrive/" + permissionID + "/" + $0)) }
        }

        var masked: String { "•••• " + Self.digest("googleDrive/" + permissionID).prefix(8) }

        private static func digest(_ input: String) -> String {
            Data(SHA256.hash(data: Data(input.utf8))).hexString
        }
    }

    func probeNamespace() async throws -> SyncNamespace {
        try await withAccount {
            guard let namespace = try await self.identity().namespace else { throw VaultSyncError.record }
            return namespace
        }
    }

    func namespaceIsEmpty() async throws -> Bool { try await identity().folderID == nil }

    private func identity(candidate: Candidate? = nil) async throws -> DriveIdentity {
        let (about, _) = try await get("about", ["fields": "user(permissionId)"], candidate: candidate)
        guard let user = try json(about)["user"] as? [String: Any],
              let sub = user["permissionId"] as? String, !sub.isEmpty else { throw VaultSyncError.record }
        let (root, response) = try await get("files/appDataFolder", ["fields": "id"], allow: [404], candidate: candidate)
        if response.statusCode != 404 {
            guard let folder = try json(root)["id"] as? String, !folder.isEmpty else { throw VaultSyncError.record }
            return DriveIdentity(permissionID: sub, folderID: folder)
        }

        // Google creates the folder on the first write. A read of its app-private space can verify an empty account.
        var pages = Set<String>()
        var query = ["spaces": "appDataFolder", "fields": "nextPageToken,files(parents)", "pageSize": "1"]
        while true {
            let (data, _) = try await get("files", query, candidate: candidate)
            let page = try json(data)
            if let first = (page["files"] as? [[String: Any]])?.first {
                guard let parents = first["parents"] as? [String], parents.count == 1, !parents[0].isEmpty else {
                    throw VaultSyncError.record
                }
                return DriveIdentity(permissionID: sub, folderID: parents[0])
            }
            guard let next = page["nextPageToken"] as? String else { return DriveIdentity(permissionID: sub, folderID: nil) }
            guard pages.insert(next).inserted, pages.count <= CloudRevisionBuffer.countLimit else { throw VaultSyncError.record }
            query["pageToken"] = next
        }
    }

    /// Only explicit enable on a previously unbound vault may initialize a never-used Drive space.
    func initializeNamespaceIfNeeded(validate: @Sendable () async throws -> Void) async throws {
        guard try await identity().folderID == nil else { return }
        try await validate()
        let metadata = try JSONSerialization.data(withJSONObject: ["name": "zv2-namespace", "parents": ["appDataFolder"]])
        let url = URL(string: api + "files?fields=id")!
        _ = try await send({
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
            request.httpBody = metadata
            return request
        })
    }

    // MARK: Connection

    func isSignedIn() -> Bool {
        account.withLockUnchecked { _ in (try? tokens.load())?.isPersonal == true }
    }

    func signOut() throws {
        try account.withLockUnchecked { state in
            try tokens.clear()
            state = GoogleDriveAccountState()
        }
        NotificationCenter.default.post(name: GoogleDriveVaultSync.accountDidChangeNotification, object: nil)
    }

    func connect(_ authorize: @Sendable (GoogleDriveOAuth) async throws -> (code: String, verifier: String)) async throws {
        let generation = generation
        let validate = accountValidator()
        try validate()
        let authorization = try await authorize(oauth)
        try validate()
        let token = try await oauth.exchange(code: authorization.code, verifier: authorization.verifier)
        let first = try await identity(candidate: Candidate(generation: generation, bearer: token.accessToken))
        try validate()
        let refreshed = try await oauth.refresh(token)
        let candidate = Candidate(generation: generation, bearer: refreshed.accessToken)
        let verified = try await identity(candidate: candidate)
        guard first.permissionID == verified.permissionID, first.folderID == nil || first.folderID == verified.folderID else {
            throw VaultSyncError.account
        }
        let summary = await profile(verified, candidate: candidate)
        try withGeneration(generation) { state in
            try tokens.save(refreshed)
            state = GoogleDriveAccountState(summary: summary)
        }
        NotificationCenter.default.post(name: GoogleDriveVaultSync.accountDidChangeNotification, object: nil)
    }

    func accountSummary() async throws -> String {
        try await withAccount {
            try await self.loadAccountSummary()
        }
    }

    private func loadAccountSummary() async throws -> String {
        let generation = generation
        if let cached = try withGeneration(generation, { $0.summary }) { return cached }
        let identity = try await identity()
        let summary = await profile(identity)
        return try withGeneration(generation) { state in
            state.summary = summary
            return summary
        }
    }

    private func profile(_ identity: DriveIdentity, candidate: Candidate? = nil) async -> String {
        guard let (data, _) = try? await get("about", ["fields": "user(permissionId,emailAddress,displayName)"], candidate: candidate),
              let body = try? json(data), let user = body["user"] as? [String: Any],
              user["permissionId"] as? String == identity.permissionID else {
            return identity.masked
        }
        for field in ["emailAddress", "displayName"] {
            if let value = (user[field] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                return String(value.prefix(160))
            }
        }
        return identity.masked
    }

    // MARK: Listing and objects

    private struct Remote { let id: String; let name: String; let size: Int }
    private static let prefix = "zv2/"

    private func name(_ vault: UUID, _ path: SyncObjectPath) -> String { Self.prefix + vault.uuidString + "/" + path.path }

    private func parse(_ remote: Remote, vault: UUID?) -> (UUID, SyncObjectPath)? {
        guard remote.name.hasPrefix(Self.prefix) else { return nil }
        let rest = remote.name.dropFirst(Self.prefix.count)
        guard let slash = rest.firstIndex(of: "/"), let id = UUID(uuidString: String(rest[..<slash])), id.uuidString == rest[..<slash],
              vault == nil || vault == id, let path = SyncObjectPath(path: String(rest[rest.index(after: slash)...])) else { return nil }
        return (id, path)
    }

    private func list(_ query: String, forRemoval: UUID? = nil) async throws -> [Remote] {
        var pages = Set<String>()
        let fields = forRemoval == nil ? "nextPageToken,incompleteSearch,files(id,name,size)" :
            "nextPageToken,incompleteSearch,files(id,name,size,mimeType,appProperties)"
        var result: [Remote] = []
        var page: String?
        repeat {
            var params = ["q": query, "pageSize": "1000", "fields": fields, "spaces": "appDataFolder"]
            if let page { params["pageToken"] = page }
            let (data, _) = try await get("files", params)
            let body = try json(data)
            guard let files = body["files"] as? [[String: Any]], body["incompleteSearch"] as? Bool != true else {
                throw VaultSyncError.record
            }
            for file in files {
                let object = try remote(file)
                if let vault = forRemoval {
                    guard let props = file["appProperties"] as? [String: String], props["zv"] == vault.uuidString,
                          let mime = file["mimeType"] as? String, !mime.isEmpty, !mime.hasPrefix("application/vnd.google-apps."),
                          !object.id.isEmpty, object.id != "appDataFolder",
                          object.id.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                              (97...122).contains($0) || $0 == 45 || $0 == 95 }),
                          let (_, path) = parse(object, vault: vault), name(vault, path) == object.name else { throw VaultSyncError.record }
                    switch (props["kind"], path) {
                    case ("manifest", .manifest), ("rev", .revision(0, _)): break
                    default: throw VaultSyncError.unsupported
                    }
                }
                result.append(object)
            }
            page = body["nextPageToken"] as? String
            if body["nextPageToken"] != nil {
                guard let page, !page.isEmpty, pages.insert(page).inserted else { throw VaultSyncError.record }
            }
            guard result.count <= 4 * CloudRevisionBuffer.countLimit else { throw VaultSyncError.sizeLimit }
        } while page != nil
        return result
    }

    private func remote(_ file: [String: Any]) throws -> Remote {
        guard let id = file["id"] as? String, let name = file["name"] as? String else { throw VaultSyncError.record }
        let size = (file["size"] as? String).flatMap(Int.init) ?? (file["size"] as? Int) ?? 0
        return Remote(id: id, name: name, size: size)
    }

    private func download(_ remote: Remote, limit: Int) async throws -> Data {
        guard remote.size <= limit else { throw VaultSyncError.sizeLimit }
        let (data, response) = try await get("files/" + remote.id, ["alt": "media"], allow: [404], limit: limit)
        guard response.statusCode != 404, !data.isEmpty else { throw VaultSyncError.record }
        guard data.count <= limit else { throw VaultSyncError.sizeLimit }
        return data
    }

    private func store(name: String, vault: UUID, kind: String, bytes: Data) async throws {
        let metadata = try JSONSerialization.data(withJSONObject: [
            "name": name, "parents": ["appDataFolder"], "appProperties": ["zv": vault.uuidString, "kind": kind]
        ])
        if bytes.count <= Self.multipartLimit {
            let boundary = "zv" + UUID().uuidString
            var body = Data("--\(boundary)\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".utf8)
            body.append(metadata)
            body.append(Data("\r\n--\(boundary)\r\nContent-Type: application/octet-stream\r\n\r\n".utf8))
            body.append(bytes)
            body.append(Data("\r\n--\(boundary)--".utf8))
            let url = URL(string: upload + "?uploadType=multipart&fields=id")!
            _ = try await send({
                var request = URLRequest(url: url)
                request.httpMethod = "POST"
                request.setValue("multipart/related; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
                request.httpBody = body
                return request
            })
            return
        }
        let start = URL(string: upload + "?uploadType=resumable&fields=id")!
        let (_, opened) = try await send({
            var request = URLRequest(url: start)
            request.httpMethod = "POST"
            request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
            request.setValue(String(bytes.count), forHTTPHeaderField: "X-Upload-Content-Length")
            request.httpBody = metadata
            return request
        })
        guard let location = opened.value(forHTTPHeaderField: "Location").flatMap(URL.init(string:)),
              location.scheme == "https", location.host == start.host, (location.port ?? 443) == 443,
              location.user == nil, location.password == nil, location.fragment == nil else { throw VaultSyncError.record }
        _ = try await send({
            var request = URLRequest(url: location)
            request.httpMethod = "PUT"
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.httpBody = bytes
            return request
        })
    }

    private func exact(_ name: String) async throws -> Remote? {
        guard !name.contains("'"), !name.contains("\\") else { throw VaultSyncError.record }
        let found = try await list("name = '\(name)' and trashed = false")
        guard found.count <= 1 else { throw VaultSyncError.record }
        return found.first
    }

    private func vaultFiles(_ vault: UUID?, kind: String) async throws -> [Remote] {
        var query = "appProperties has { key='kind' and value='\(kind)' } and trashed = false"
        if let vault { query += " and appProperties has { key='zv' and value='\(vault.uuidString)' }" }
        return try await list(query)
    }

    private func removalInventory(_ vault: UUID, account: String, deleting: Bool = false) async throws -> [Remote] {
        guard try await probeNamespace().id == account else { throw VaultSyncError.account }
        let files = try await list("appProperties has { key='zv' and value='\(vault.uuidString)' } and trashed = false",
                                   forRemoval: deleting ? vault : nil)
        guard try await probeNamespace().id == account else { throw VaultSyncError.account }
        return files
    }

    func personalCopyExists(_ vault: UUID, account: String) async throws -> Bool {
        try await !removalInventory(vault, account: account).isEmpty
    }

    func deletePersonalFiles(_ vault: UUID, account: String, session: Session) async throws {
        let files = try await removalInventory(vault, account: account, deleting: true)
        // Remove discovery records first. Never follow new writes beyond the confirmed inventory.
        let prefix = Self.prefix + vault.uuidString + "/manifests/"
        let manifests = files.filter { $0.name.hasPrefix(prefix) }
        let revisions = files.filter { !$0.name.hasPrefix(prefix) }
        for file in manifests + revisions {
            let url = URL(string: api + "files/")!.appendingPathComponent(file.id)
            _ = try await send({
                var request = URLRequest(url: url)
                request.httpMethod = "DELETE"
                return request
            }, validate: {
                try Task.checkCancellation()
                guard !session.isExpired else { throw VaultError.locked }
            })
        }
        guard try await !personalCopyExists(vault, account: account) else { throw VaultSyncError.interrupted }
    }

    // MARK: Manifests

    private func manifests(_ vault: UUID) async throws -> (ManifestGraph, Set<Data>) {
        var graph = ManifestGraph()
        var present = Set<Data>()
        for file in try await vaultFiles(vault, kind: "manifest") {
            guard let (_, path) = parse(file, vault: vault), case .manifest(let hash) = path else { throw VaultSyncError.record }
            let bytes = try await download(file, limit: CloudManifest.maxBytes)
            try graph.insert(CloudManifest.decode(bytes, hash: hash))
            present.insert(hash)
        }
        return (graph, present)
    }

    // MARK: Revisions

    private struct Cursor: Codable {
        let drive: Int
        let token: String
    }
    private func cursor(_ data: Data?) -> Cursor? {
        data.flatMap { try? JSONDecoder().decode(Cursor.self, from: $0) }.flatMap { $0.drive == 1 && !$0.token.isEmpty ? $0 : nil }
    }
    private func encode(_ token: String) throws -> Data {
        try JSONEncoder().encode(Cursor(drive: 1, token: token))
    }

    /// Losing any accepted branch must not restore a previous password.
    private func verifyConfirmedManifest(in graph: ManifestGraph, state: SyncState) throws {
        guard let confirmed = state.confirmedManifests, !confirmed.isEmpty else {
            guard state.masterDigest == nil, state.checkpoint == nil, state.confirmed.isEmpty else { throw VaultSyncError.record }
            return
        }
        var pending = Array(confirmed)
        var seen = Set<Data>()
        while let hash = pending.popLast() {
            guard seen.insert(hash).inserted else { continue }
            guard let node = graph.nodes[hash] else { throw VaultSyncError.remoteDataLost }
            pending.append(contentsOf: node.parents ?? [])
        }
    }

    private func startToken() async throws -> String {
        let (data, _) = try await get("changes/startPageToken", [:])
        guard let token = try json(data)["startPageToken"] as? String else { throw VaultSyncError.record }
        return token
    }

    /// Names changed since `token`; nil when the cursor is no longer valid.
    private func changes(since token: String, vault: UUID, confirmed: Set<UUID>) async throws -> (names: [Remote], next: String)? {
        var page = token
        var found: [String: Remote] = [:]
        while true {
            let (data, response) = try await get("changes", [
                "pageToken": page, "spaces": "appDataFolder", "pageSize": "1000", "includeRemoved": "true",
                "fields": "nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,size,trashed))"
            ], allow: [400, 404, 410])
            guard (200..<300).contains(response.statusCode) else { return nil }
            let body = try json(data)
            for change in body["changes"] as? [[String: Any]] ?? [] {
                let removed = change["removed"] as? Bool == true
                guard let file = change["file"] as? [String: Any] else {
                    if removed { return nil }
                    continue
                }
                let item = try remote(file)
                guard let (_, path) = parse(item, vault: vault) else { continue }
                if removed || file["trashed"] as? Bool == true {
                    if case .revision(epoch: 0, let id) = path, confirmed.contains(id) { throw VaultSyncError.remoteDataLost }
                    throw VaultSyncError.record
                }
                if case .revision = path { found[item.id] = item }
            }
            if let next = body["nextPageToken"] as? String { page = next; continue }
            guard let end = body["newStartPageToken"] as? String else { throw VaultSyncError.record }
            return (Array(found.values), end)
        }
    }

    /// Fetches revisions this vault has not confirmed. Returns the exact remote names seen and the next cursor.
    private func pull(vault: UUID, state: SyncState, checkpoint: Data?, into buffer: inout CloudRevisionBuffer,
                      validate: @Sendable () async throws -> Void) async throws -> (seen: Set<UUID>, listed: Bool, token: String) {
        try await validate()
        var names: [Remote]
        var next: String
        var listed = false
        if let token = cursor(checkpoint)?.token, let incremental = try await changes(since: token, vault: vault, confirmed: state.confirmed) {
            (names, next) = (incremental.names, incremental.next)
        } else {
            next = try await startToken() // taken first so nothing written during the listing is missed
            names = try await vaultFiles(vault, kind: "rev")
            listed = true
        }
        var seen = Set<UUID>()
        for file in names {
            guard let (_, path) = parse(file, vault: vault), case .revision(let epoch, let id) = path else { throw VaultSyncError.record }
            guard epoch == 0 else { throw VaultSyncError.unsupported }
            seen.insert(id)
            guard !state.confirmed.contains(id), buffer.records[id] == nil else { continue }
            try await validate()
            try await buffer.insert(id) { capacity in try await self.download(file, limit: capacity) }
        }
        if listed, !state.confirmed.isSubset(of: seen) { throw VaultSyncError.remoteDataLost }
        return (seen, listed, next)
    }

    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        var buffer = try CloudRevisionBuffer(limit: capabilities.limit)
        let result = try await pull(vault: box.id, state: state, checkpoint: state.checkpoint, into: &buffer, validate: validate)
        let checkpoint = try encode(result.token)
        return SyncDelta(records: buffer.records, checkpoint: checkpoint)
    }

    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let vault = offer.box.id
        let (graph, present) = try await manifests(vault)
        try verifyConfirmedManifest(in: graph, state: offer.state)
        let resolution = try await resolve(graph.heads())
        var buffer = try CloudRevisionBuffer(records: offer.inbox?.records ?? [:], limit: batchLimit)
        let pulled = try await pull(vault: vault, state: offer.state, checkpoint: offer.inbox?.checkpoint ?? offer.state.checkpoint,
                                    into: &buffer, validate: validate)
        if let publish = resolution.publish {
            let hash = try publish.hash()
            if !present.contains(hash) {
                try await validate()
                try await store(name: name(vault, .manifest(hash: hash)), vault: vault, kind: "manifest", bytes: publish.encoded())
            }
        }
        // Same-name revisions already stored remotely are read back instead of rewritten; `VaultStore.commit` authenticates
        // and compares them against local history, and rejects a conflicting or tampered one.
        var upload: [UUID] = []
        var uploadBytes = 0
        var more = false
        for id in offer.order where buffer.records[id] == nil {
            guard let data = offer.pending[id] else { throw VaultSyncError.record }
            guard data.count <= batchLimit.recordBytes else { throw VaultSyncError.sizeLimit }
            try await validate()
            let known = pulled.listed ? pulled.seen.contains(id) : nil
            if known != false, let file = try await exact(name(vault, .revision(epoch: 0, id: id))) {
                try await buffer.insert(id) { capacity in try await self.download(file, limit: capacity) }
                continue
            }
            if upload.count >= batchLimit.count || uploadBytes + data.count > batchLimit.batchBytes {
                more = true
                break
            }
            upload.append(id)
            uploadBytes += data.count
        }
        var acknowledged = Set<UUID>()
        for id in upload {
            try await validate()
            try await store(name: name(vault, .revision(epoch: 0, id: id)), vault: vault, kind: "rev", bytes: offer.pending[id]!)
            acknowledged.insert(id)
        }
        let confirmedManifest = resolution.publish ?? resolution.selected
        let checkpoint = try encode(pulled.token)
        let delta = SyncDelta(records: buffer.records, acknowledged: acknowledged, checkpoint: checkpoint)
        return SyncExchangeResult(delta: delta, manifest: confirmedManifest, more: more)
    }

    func remoteManifests() async throws -> RemoteManifests {
        let files = try await vaultFiles(nil, kind: "manifest")
        let ids = Set(files.compactMap { parse($0, vault: nil)?.0 })
        var result = RemoteManifests()
        for id in ids {
            try await result.load(id) {
                let (graph, _) = try await manifests(id)
                return try graph.heads()
            }
        }
        return result
    }

    func fetchVault(id: UUID) async throws -> SyncDelta {
        var buffer = try CloudRevisionBuffer(limit: capabilities.limit)
        let state = SyncState(account: "", backend: .googleDrive)
        let pulled = try await pull(vault: id, state: state, checkpoint: nil, into: &buffer, validate: {})
        return try SyncDelta(records: buffer.records, checkpoint: encode(pulled.token))
    }
}

/// Public Google Drive entry point used by the app; orchestration lives in `SyncCoordinator`.
public actor GoogleDriveVaultSync {
    public static let accountDidChangeNotification = Notification.Name("ZeroVault.GoogleDriveAccountDidChange")

    private let backend: GoogleDriveSyncBackend
    private let coordinator: SyncCoordinator
    private let store: VaultStore

    public init(clientID: String, redirectURI: String, store: VaultStore) {
        let transport = URLSessionDriveTransport()
        self.init(backend: GoogleDriveSyncBackend(
            oauth: GoogleDriveOAuth(clientID: clientID, redirectURI: redirectURI, transport: transport),
            tokens: KeychainGoogleDriveTokenStore(), transport: transport, account: GoogleDriveSyncBackend.liveAccount), store: store)
    }

    init(backend: GoogleDriveSyncBackend, store: VaultStore) {
        self.backend = backend
        self.store = store
        coordinator = SyncCoordinator(backend: backend, store: store)
    }

    /// Reversed-client-ID redirect URI expected by Google OAuth for iOS/macOS installed-app clients.
    public static func defaultRedirectURI(for clientID: String) -> String? {
        let trimmed = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        let suffix = ".apps.googleusercontent.com"
        guard trimmed.hasSuffix(suffix), trimmed.count > suffix.count else { return nil }
        let prefix = String(trimmed.dropLast(suffix.count))
        guard !prefix.isEmpty, prefix.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            return nil
        }
        return "com.googleusercontent.apps.\(prefix):/oauth2redirect"
    }

    public func isSignedIn() async -> Bool { await backend.isSignedIn() }

    public nonisolated func accountGeneration() -> UUID { backend.accountGeneration() }

    public func signOut() async throws { try await backend.signOut() }

    public func accountSummary() async throws -> String { try await backend.accountSummary() }

    #if os(macOS) || canImport(UIKit)
    public func signIn() async throws {
        try await backend.connect { oauth in
            let browser = await GoogleDriveSignIn()
            return try await browser.authorize(oauth)
        }
    }
    #endif

    public func removePersonalCopy(_ session: Session, paused: VaultSyncSummary, password: String) async throws {
        try await backend.withAccount { [backend, store] in
            let account = try await backend.probeNamespace().id
            try await store.removePersonalCopy(session, paused: paused, password: password, account: account,
                                               backend: .googleDrive, validateAccount: backend.accountValidator(),
                                               exists: { try await backend.personalCopyExists($0, account: account) },
                                               delete: { try await backend.deletePersonalFiles($0, account: account, session: session) })
        }
    }

    public func synchronize(_ session: Session, enable: Bool = false, passwordChoice: PasswordChoice = .automatic) async throws {
        try await backend.withAccount { [backend, coordinator, store] in
            if enable, try await store.syncState(session.box) == nil {
                try await backend.initializeNamespaceIfNeeded {
                    _ = try await store.key(session)
                    guard try await store.syncState(session.box) == nil else { throw VaultSyncError.disabled }
                }
            }
            try await coordinator.synchronize(session, enable: enable, passwordChoice: passwordChoice)
        }
    }
    public func remoteVaultCatalog() async throws -> CloudVaultCatalog {
        try await backend.withAccount { [backend, coordinator] in
            if try await backend.namespaceIsEmpty() { return RemoteManifests().catalog }
            return try await coordinator.remoteVaultCatalog()
        }
    }
    public func discoverVaults(password: String) async throws -> CloudVaultDiscovery {
        try await backend.withAccount { [backend, coordinator] in
            if try await backend.namespaceIsEmpty() { return CloudVaultDiscovery(catalog: RemoteManifests().catalog, matches: []) }
            return try await coordinator.discoverVaults(password: password)
        }
    }
    public func download(vaultID: UUID, password: String) async throws -> Box {
        try await backend.withAccount { [coordinator] in try await coordinator.download(vaultID: vaultID, password: password) }
    }
    public func download(name: String, password: String) async throws -> Box {
        try await backend.withAccount { [coordinator] in try await coordinator.download(name: name, credential: .masterPassword(password)) }
    }
    /// Moves a vault bound to iCloud onto Google Drive; call again after an interruption to resume.
    public func migrate(_ session: Session, from cloudKit: CloudVaultSync) async throws {
        try await backend.withAccount { [coordinator] in try await cloudKit.migrate(session, to: coordinator) }
    }
    func migrate(_ session: Session, to target: SyncCoordinator) async throws {
        try await backend.withAccount { [coordinator] in try await coordinator.migrate(session, to: target) }
    }
}
