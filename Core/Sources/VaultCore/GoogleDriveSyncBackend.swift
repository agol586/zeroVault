import CryptoKit
import Foundation

/// Google Drive implementation of `SyncBackend` for a personal vault stored in `appDataFolder`.
///
/// Objects are flat Drive files named `zv2/<vault-uuid>/<SyncObjectPath>` and tagged with `appProperties`
/// (`zv` = vault id, `kind` = `manifest` or `rev`). Manifests are immutable, so concurrent devices never overwrite each other.
actor GoogleDriveSyncBackend: SyncBackend {
    nonisolated let kind = SyncBackendKind.googleDrive
    nonisolated let capabilities = SyncBackendCapabilities(pushNotifications: false, incrementalCursor: true,
                                                           immutableManifests: true, externalObjects: true, limit: .standard,
                                                           sharedVaults: true)
    private let transport: DriveTransport
    private let tokens: GoogleDriveTokenStore
    private let oauth: GoogleDriveOAuth
    private let api = "https://www.googleapis.com/drive/v3/"
    private let upload = "https://www.googleapis.com/upload/drive/v3/files"
    static let multipartLimit = 5 * 1024 * 1024

    init(oauth: GoogleDriveOAuth, tokens: GoogleDriveTokenStore, transport: DriveTransport) {
        self.oauth = oauth
        self.tokens = tokens
        self.transport = transport
    }

    // MARK: Authorized transport

    private func bearer(forceRefresh: Bool) async throws -> String {
        guard var token = try tokens.load() else { throw VaultSyncError.authRequired }
        if forceRefresh || token.expiresAt < Date().addingTimeInterval(30) {
            do { token = try await oauth.refresh(token) }
            catch VaultSyncError.authRequired { try? tokens.clear(); throw VaultSyncError.authRequired }
            try tokens.save(token)
        }
        return token.accessToken
    }

    /// Sends with a bearer token, refreshing once on 401. Statuses in `allow` are returned instead of thrown.
    private func send(_ make: () -> URLRequest, allow: Set<Int> = []) async throws -> (Data, HTTPURLResponse) {
        var refreshed = false
        while true {
            var request = make()
            request.setValue("Bearer " + (try await bearer(forceRefresh: refreshed)), forHTTPHeaderField: "Authorization")
            let data: Data, response: HTTPURLResponse
            do { (data, response) = try await transport.send(request) }
            catch is URLError { throw VaultSyncError.interrupted }
            if (200..<300).contains(response.statusCode) || allow.contains(response.statusCode) { return (data, response) }
            switch response.statusCode {
            case 401:
                guard !refreshed else { throw VaultSyncError.authRequired }
                refreshed = true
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

    private func requireSharingScope() throws {
        guard let token = try tokens.load() else { throw VaultSyncError.authRequired }
        guard token.grants(.file) else { throw VaultSyncError.scopeRequired }
    }

    private func get(_ path: String, _ query: [String: String], allow: Set<Int> = []) async throws -> (Data, HTTPURLResponse) {
        var parts = URLComponents(string: api + path)!
        parts.queryItems = query.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
        let url = parts.url!
        return try await send({ URLRequest(url: url) }, allow: allow)
    }

    private func json(_ data: Data) throws -> [String: Any] {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw VaultSyncError.record }
        return object
    }

    // MARK: Namespace

    func probeNamespace() async throws -> SyncNamespace {
        try Task.checkCancellation()
        let (about, _) = try await get("about", ["fields": "user(permissionId)"])
        let (root, _) = try await get("files/appDataFolder", ["fields": "id"])
        guard let user = try json(about)["user"] as? [String: Any], let sub = user["permissionId"] as? String, !sub.isEmpty,
              let folder = try json(root)["id"] as? String, !folder.isEmpty else { throw VaultSyncError.record }
        let id = SHA256.hash(data: Data(("googleDrive/" + sub + "/" + folder).utf8)).map { String(format: "%02x", $0) }.joined()
        return SyncNamespace(kind: .googleDrive, id: id)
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

    private func list(_ query: String, spaces: String? = "appDataFolder") async throws -> [Remote] {
        var result: [Remote] = []
        var page: String?
        repeat {
            var params = ["q": query, "pageSize": "1000", "fields": "nextPageToken,files(id,name,size)"]
            if let page { params["pageToken"] = page }
            if let spaces { params["spaces"] = spaces }
            let (data, _) = try await get("files", params)
            let body = try json(data)
            for file in body["files"] as? [[String: Any]] ?? [] { result.append(try remote(file)) }
            page = body["nextPageToken"] as? String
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
        let (data, _) = try await get("files/" + remote.id, ["alt": "media"], allow: [404])
        guard !data.isEmpty, data.count <= limit else { throw data.isEmpty ? VaultSyncError.record : VaultSyncError.sizeLimit }
        return data
    }

    private func store(name: String, vault: UUID, kind: String, bytes: Data, parent: String = "appDataFolder") async throws {
        let metadata = try JSONSerialization.data(withJSONObject: [
            "name": name, "parents": [parent], "appProperties": ["zv": vault.uuidString, "kind": kind]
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
              location.scheme == "https", location.host == start.host else { throw VaultSyncError.record }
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

    private struct Cursor: Codable { let drive: Int; let token: String }
    private func cursor(_ data: Data?) -> String? {
        data.flatMap { try? JSONDecoder().decode(Cursor.self, from: $0) }.flatMap { $0.drive == 1 && !$0.token.isEmpty ? $0.token : nil }
    }
    private func encode(_ token: String) throws -> Data { try JSONEncoder().encode(Cursor(drive: 1, token: token)) }

    private func startToken() async throws -> String {
        let (data, _) = try await get("changes/startPageToken", [:])
        guard let token = try json(data)["startPageToken"] as? String else { throw VaultSyncError.record }
        return token
    }

    /// Names changed since `token`; nil when the cursor is no longer valid.
    private func changes(since token: String, vault: UUID) async throws -> (names: [Remote], next: String)? {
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
                if removed || file["trashed"] as? Bool == true { throw VaultSyncError.record }
                if case .revision = path { found[item.id] = item }
            }
            if let next = body["nextPageToken"] as? String { page = next; continue }
            guard let end = body["newStartPageToken"] as? String else { throw VaultSyncError.record }
            return (Array(found.values), end)
        }
    }

    /// Fetches revisions this vault has not confirmed. Returns the exact remote names seen and the next cursor.
    private func pull(vault: UUID, state: SyncState, checkpoint: Data?, into buffer: inout CloudRevisionBuffer,
                      validate: @Sendable () async throws -> Void) async throws -> (seen: Set<UUID>, listed: Bool, checkpoint: Data) {
        try await validate()
        var names: [Remote]
        var next: String
        var listed = false
        if let token = cursor(checkpoint), let incremental = try await changes(since: token, vault: vault) {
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
        return (seen, listed, try encode(next))
    }

    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        var buffer = try CloudRevisionBuffer(limit: capabilities.limit)
        let result = try await pull(vault: box.id, state: state, checkpoint: state.checkpoint, into: &buffer, validate: validate)
        return SyncDelta(records: buffer.records, checkpoint: result.checkpoint)
    }

    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let vault = offer.box.id
        var (graph, present) = try await manifests(vault)
        let resolution = try await resolve(graph.heads())
        if let publish = resolution.publish {
            let hash = try publish.hash()
            if !present.contains(hash) {
                try await validate()
                try await store(name: name(vault, .manifest(hash: hash)), vault: vault, kind: "manifest", bytes: publish.encoded())
            }
        }
        var buffer = try CloudRevisionBuffer(records: offer.inbox?.records ?? [:], limit: batchLimit)
        let pulled = try await pull(vault: vault, state: offer.state, checkpoint: offer.inbox?.checkpoint ?? offer.state.checkpoint,
                                    into: &buffer, validate: validate)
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
        let delta = SyncDelta(records: buffer.records, acknowledged: acknowledged, checkpoint: pulled.checkpoint)
        return SyncExchangeResult(delta: delta, manifest: resolution.selected, more: more)
    }

    func remoteManifests() async throws -> [(id: UUID, manifests: [CloudManifest])] {
        var byVault: [UUID: [Remote]] = [:]
        for file in try await vaultFiles(nil, kind: "manifest") {
            guard let (vault, _) = parse(file, vault: nil) else { continue }
            byVault[vault, default: []].append(file)
        }
        var result: [(id: UUID, manifests: [CloudManifest])] = []
        for (vault, _) in byVault.sorted(by: { $0.key.uuidString < $1.key.uuidString }) {
            let (graph, _) = try await manifests(vault)
            let heads = try graph.heads()
            if !heads.isEmpty { result.append((vault, heads)) }
        }
        return result
    }

    func fetchVault(id: UUID, manifest: CloudManifest) async throws -> DiscoveredVault {
        var buffer = try CloudRevisionBuffer(limit: capabilities.limit)
        let state = SyncState(account: "", backend: .googleDrive)
        let pulled = try await pull(vault: id, state: state, checkpoint: nil, into: &buffer, validate: {})
        return DiscoveredVault(id: id, manifest: manifest, delta: SyncDelta(records: buffer.records, checkpoint: pulled.checkpoint))
    }

    func discover(name: String, credential: VaultDiscoveryCredential, open: VaultManifestOpener) async throws -> DiscoveredVault {
        var match: (UUID, CloudManifest)?
        for (vault, heads) in try await remoteManifests() {
            guard let head = heads.first else { continue }
            do {
                try await open(vault, head)
                guard match == nil else { throw VaultError.duplicate }
                match = (vault, head)
            } catch VaultError.authentication { continue }
        }
        guard let (vault, manifest) = match else { throw VaultSyncError.missing }
        return try await fetchVault(id: vault, manifest: manifest)
    }
}

// MARK: Shared folders (`drive.file`)

extension GoogleDriveSyncBackend {
    static let folderPrefix = "ZeroVault-"
    private static let folderMime = "application/vnd.google-apps.folder"

    private func safeID(_ id: String) throws -> String {
        guard !id.isEmpty, id.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 45 || $0 == 95 })
        else { throw VaultSyncError.record }
        return id
    }

    func sharedVaults() async throws -> [SharedVaultRef] {
        try requireSharingScope()
        var refs: [SharedVaultRef] = []
        var page: String?
        repeat {
            var params = ["q": "mimeType = '\(Self.folderMime)' and name contains '\(Self.folderPrefix)' and trashed = false",
                          "pageSize": "1000", "fields": "nextPageToken,files(id,name,capabilities(canAddChildren))"]
            if let page { params["pageToken"] = page }
            let (data, _) = try await get("files", params)
            let body = try json(data)
            for file in body["files"] as? [[String: Any]] ?? [] {
                guard let id = file["id"] as? String, let name = file["name"] as? String, name.hasPrefix(Self.folderPrefix),
                      let vault = UUID(uuidString: String(name.dropFirst(Self.folderPrefix.count))),
                      Self.folderPrefix + vault.uuidString == name, (try? safeID(id)) != nil else { continue }
                let writable = (file["capabilities"] as? [String: Any])?["canAddChildren"] as? Bool ?? false
                refs.append(SharedVaultRef(id: vault, location: id, writable: writable))
            }
            page = body["nextPageToken"] as? String
        } while page != nil
        return refs
    }

    func createSharedVault(id: UUID) async throws -> SharedVaultRef {
        try requireSharingScope()
        let metadata = try JSONSerialization.data(withJSONObject: ["name": Self.folderPrefix + id.uuidString, "mimeType": Self.folderMime])
        let url = URL(string: api + "files?fields=id")!
        let (data, _) = try await send({
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
            request.httpBody = metadata
            return request
        })
        guard let folder = try json(data)["id"] as? String else { throw VaultSyncError.record }
        return SharedVaultRef(id: id, location: try safeID(folder), writable: true)
    }

    func sharedStore(_ ref: SharedVaultRef) async throws -> SharedObjectStore {
        try requireSharingScope()
        return DriveFolderStore(backend: self, vault: ref.id, folder: try safeID(ref.location))
    }

    private func folderEntry(_ file: Remote) -> SharedObjectEntry? {
        SyncObjectPath(path: file.name).map { SharedObjectEntry(path: $0, size: file.size, handle: file.id) }
    }

    fileprivate func folderFind(_ path: SyncObjectPath, folder: String) async throws -> SharedObjectEntry? {
        try requireSharingScope()
        guard !path.path.contains("'"), !path.path.contains("\\") else { throw VaultSyncError.record }
        let found = try await list("'\(folder)' in parents and name = '\(path.path)' and trashed = false", spaces: nil)
        guard found.count <= 1 else { throw VaultSyncError.record }
        return found.first.flatMap(folderEntry)
    }

    fileprivate func folderCreate(_ path: SyncObjectPath, data: Data, vault: UUID, folder: String) async throws {
        try requireSharingScope()
        let kind: String
        switch path {
        case .manifest: kind = "manifest"
        case .revision: kind = "rev"
        case .external: kind = "ext"
        }
        try await store(name: path.path, vault: vault, kind: kind, bytes: data, parent: folder)
    }

    fileprivate func folderRead(_ entry: SharedObjectEntry, limit: Int) async throws -> Data {
        try requireSharingScope()
        return try await download(Remote(id: try safeID(entry.handle), name: entry.path.path, size: entry.size), limit: limit)
    }

    /// Entries changed since `token`; nil when the cursor is no longer valid.
    private func folderChanges(since token: String, folder: String) async throws -> (entries: [SharedObjectEntry], next: String)? {
        var page = token
        var found: [String: SharedObjectEntry] = [:]
        while true {
            let (data, response) = try await get("changes", [
                "pageToken": page, "pageSize": "1000", "includeRemoved": "true",
                "fields": "nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,size,trashed,parents))"
            ], allow: [400, 404, 410])
            guard (200..<300).contains(response.statusCode) else { return nil }
            let body = try json(data)
            for change in body["changes"] as? [[String: Any]] ?? [] {
                let removed = change["removed"] as? Bool == true
                guard let file = change["file"] as? [String: Any] else {
                    if removed { return nil }
                    continue
                }
                guard (file["parents"] as? [String])?.contains(folder) == true else { continue }
                if removed || file["trashed"] as? Bool == true { throw VaultSyncError.record }
                if let entry = folderEntry(try remote(file)) { found[entry.handle] = entry }
            }
            if let next = body["nextPageToken"] as? String { page = next; continue }
            guard let end = body["newStartPageToken"] as? String else { throw VaultSyncError.record }
            return (Array(found.values), end)
        }
    }

    fileprivate func folderList(since checkpoint: Data?, folder: String) async throws -> (entries: [SharedObjectEntry], checkpoint: Data) {
        try requireSharingScope()
        if let token = cursor(checkpoint), let incremental = try await folderChanges(since: token, folder: folder) {
            return (incremental.entries, try encode(incremental.next))
        }
        let next = try await startToken()
        let files = try await list("'\(folder)' in parents and trashed = false", spaces: nil)
        return (files.compactMap(folderEntry), try encode(next))
    }
}

private struct DriveFolderStore: SharedObjectStore {
    let backend: GoogleDriveSyncBackend
    let vault: UUID
    let folder: String
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data) {
        try await backend.folderList(since: checkpoint, folder: folder)
    }
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data { try await backend.folderRead(entry, limit: limit) }
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? { try await backend.folderFind(path, folder: folder) }
    func create(_ path: SyncObjectPath, data: Data) async throws {
        try await backend.folderCreate(path, data: data, vault: vault, folder: folder)
    }
}

/// Public Google Drive entry point used by the app; orchestration lives in `SyncCoordinator`.
public actor GoogleDriveVaultSync {
    private let backend: GoogleDriveSyncBackend
    private let coordinator: SyncCoordinator
    private let tokens: KeychainGoogleDriveTokenStore

    public init(clientID: String, redirectURI: String, store: VaultStore) {
        let transport = URLSessionDriveTransport()
        let tokens = KeychainGoogleDriveTokenStore()
        self.tokens = tokens
        backend = GoogleDriveSyncBackend(oauth: GoogleDriveOAuth(clientID: clientID, redirectURI: redirectURI, transport: transport),
                                         tokens: tokens, transport: transport)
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

    public func isSignedIn() -> Bool { (try? tokens.load()) != nil }

    public func signOut() throws { try tokens.clear() }

    #if os(macOS) || canImport(UIKit)
    @MainActor
    public static func signIn(clientID: String, redirectURI: String) async throws {
        let oauth = GoogleDriveOAuth(clientID: clientID, redirectURI: redirectURI, transport: URLSessionDriveTransport())
        let token = try await GoogleDriveSignIn().authorize(oauth, scopes: [.appData])
        try KeychainGoogleDriveTokenStore().save(token)
    }
    #endif

    public func synchronize(_ session: Session, enable: Bool = false, passwordChoice: PasswordChoice = .automatic) async throws {
        try await coordinator.synchronize(session, enable: enable, passwordChoice: passwordChoice)
    }
    public func discoverVaults(password: String) async throws -> CloudVaultDiscovery {
        try await coordinator.discoverVaults(password: password)
    }
    public func download(vaultID: UUID, password: String) async throws -> Box {
        try await coordinator.download(vaultID: vaultID, password: password)
    }
    public func download(name: String, password: String) async throws -> Box {
        try await coordinator.download(name: name, credential: .masterPassword(password))
    }
    /// Shared vault folders visible to this account. Requires the `drive.file` scope (`scopeRequired` otherwise).
    public func sharedVaults() async throws -> [SharedVaultRef] { try await coordinator.sharedVaults() }
    public func createSharedVault(id: UUID) async throws -> SharedVaultRef { try await coordinator.createSharedVault(id: id) }
    /// Moves a vault bound to iCloud onto Google Drive; call again after an interruption to resume.
    public func migrate(_ session: Session, from cloudKit: CloudVaultSync) async throws {
        try await cloudKit.migrate(session, to: coordinator)
    }
    func migrate(_ session: Session, to target: SyncCoordinator) async throws {
        try await coordinator.migrate(session, to: target)
    }
}
