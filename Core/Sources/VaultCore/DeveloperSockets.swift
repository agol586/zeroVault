import Foundation
import Darwin

public struct SSHAgentPeer: Sendable {
    public let identifier: String
    public let initiatedByVault: Bool
    public let pid: pid_t
    public let selection: SSHSelectionReference?
}

#if os(macOS)
import Security

extension SSHAgentPeer {
    public func isForeground(applicationPID: pid_t) -> Bool {
        guard applicationPID > 1, let info = Self.processInfo(pid),
              info.e_tpgid != 0, info.e_tpgid == info.pbi_pgid else { return false }
        return processAncestry.contains(applicationPID)
    }

    var parentPID: pid_t? { Self.processInfo(pid).map { pid_t($0.pbi_ppid) } }

    // Only the live signed bridge's direct application parent can receive persistent trust.
    // Never accept an identifier from argv, MCP clientInfo, a shell or a PID saved on disk.
    func signedMCPClient() -> String? {
        guard let parent = parentPID, parent > 1 else { return nil }
        var guest: SecCode?
        var requirement: SecRequirement?
        var code: SecStaticCode?
        var signing: CFDictionary?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid as String: parent] as CFDictionary,
                                             [], &guest) == errSecSuccess, let guest,
              SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecCodeCheckValidity(guest, [], requirement) == errSecSuccess,
              SecCodeCopyStaticCode(guest, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &signing) == errSecSuccess,
              let info = signing as? [String: Any],
              let team = info[kSecCodeInfoTeamIdentifier as String] as? String,
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              let executable = info[kSecCodeInfoMainExecutable as String] as? URL,
              executable.path.contains(".app/Contents/MacOS/"),
              AgentPolicy.displayable(team, limit: 64), AgentPolicy.displayable(identifier, limit: 256),
              parentPID == parent else { return nil }
        return identifier + " (" + team + ")"
    }

    public var processAncestry: [pid_t] {
        var result: [pid_t] = []
        var current = pid
        for _ in 0..<32 {
            guard current > 1, let info = Self.processInfo(current) else { break }
            result.append(current)
            current = pid_t(info.pbi_ppid)
        }
        return result
    }

    private static func processInfo(_ pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info : nil
    }
}

/// The listeners stay up while enabled. Each SSH request receives its own authorization.
public final class DeveloperSockets: @unchecked Sendable {
    private struct LeaseAcknowledgment: Encodable {
        let ok = true
        let version = RunRequest.protocolVersion
    }

    public enum StartupError: LocalizedError {
        case addressInUse

        public var errorDescription: String? { "本机代理的套接字已被占用。" }
    }

    public let agentURL: URL
    public let cliURL: URL
    private let queue = DispatchQueue(label: "ZeroVault.UnixListeners")
    private let slots = DispatchSemaphore(value: 8)
    private var listeners: [DispatchSourceRead] = []
    private let guardLock = NSLock()
    private var clients: [Int32: URL] = [:]
    private var userInitiatedTests = Set<pid_t>()
    private var stopped = false
    private var bound: [URL] = []
    let cliRequirements: [SecRequirement]
    private let store: VaultStore
    private let publicKeyFiles: SSHPublicKeyFiles
    private let sshReply: @Sendable (Data, SSHAgentPeer) async throws -> Data
    let cli: CLIHost

    public convenience init(directory: URL, trustedCLIHashes: Set<String> = [], store: VaultStore, session: Session) throws {
        try self.init(directory: directory, trustedCLIHashes: trustedCLIHashes, store: store,
                      sshReply: { packet, peer in try await store.agentReply(packet, session: session, peer: peer.identifier, selection: peer.selection) },
                      cliSession: { session })
    }

    /// Without a host user interface a locked box is refused and an unlocked one needs only the system prompt.
    public convenience init(directory: URL, trustedCLIHashes: Set<String> = [], store: VaultStore,
                            sshReply: @escaping @Sendable (Data, SSHAgentPeer) async throws -> Data,
                            cliSession: @escaping @Sendable () async -> Session?) throws {
        try self.init(directory: directory, trustedCLIHashes: trustedCLIHashes, store: store, sshReply: sshReply,
                      cli: CLIHost(session: cliSession, unlock: { _ in throw VaultError.locked }, approve: { _ in .once }))
    }

    public init(directory: URL, trustedCLIHashes: Set<String> = [], store: VaultStore,
                sshReply: @escaping @Sendable (Data, SSHAgentPeer) async throws -> Data,
                cli: CLIHost) throws {
        cliRequirements = try trustedCLIHashes.map { hash in
            guard hash.utf8.count == 40, hash.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw VaultError.authentication
            }
            var requirement: SecRequirement?
            guard SecRequirementCreateWithString(("cdhash H\"" + hash + "\"") as CFString, [], &requirement) == errSecSuccess,
                  let requirement else { throw VaultError.authentication }
            return requirement
        }
        self.store = store
        publicKeyFiles = SSHPublicKeyFiles(root: directory)
        self.sshReply = sshReply
        self.cli = cli
        agentURL = directory.appendingPathComponent("agent.sock")
        cliURL = directory.appendingPathComponent("cli.sock")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_uid == getuid(),
              (info.st_mode & S_IFMT) == S_IFDIR, (info.st_mode & 0o077) == 0 else { throw VaultError.io }
        do {
            guardLock.lock()
            defer { guardLock.unlock() }
            try listen(on: agentURL, agent: true)
            try listen(on: cliURL, agent: false)
        } catch { stop(); throw error }
        try? publicKeyFiles.clear() // Discard any projection left by an interrupted host.
    }
    deinit { stop() }

    public func stop() {
        guardLock.lock()
        defer { guardLock.unlock() }
        if stopped { return }
        stopped = true
        listeners.forEach { $0.cancel() }
        for fd in clients.keys { shutdown(fd, SHUT_RDWR) }
        if bound.contains(agentURL) { try? publicKeyFiles.clear() }
        for url in bound { unlink(url.path) }
    }

    public func publishSSHIdentityFiles(_ identities: [SSHAgentIdentity], for box: Box) throws -> [UUID: SSHIdentityFilePaths] {
        guardLock.lock()
        defer { guardLock.unlock() }
        guard !stopped else { throw VaultError.locked }
        return try publicKeyFiles.publish(identities, for: box)
    }

    public func clearSSHIdentityFiles(for box: Box? = nil) throws {
        guardLock.lock()
        defer { guardLock.unlock() }
        if !stopped { try publicKeyFiles.clear(for: box) }
    }

    public func disconnectClients() {
        guardLock.lock()
        defer { guardLock.unlock() }
        for fd in clients.keys { shutdown(fd, SHUT_RDWR) }
    }

    /// OpenSSH generates a challenge, requests an agent signature and verifies it
    /// with the supplied public key. Only the public identity crosses stdin.
    public func testSignature(publicKey: String, userInitiated: Bool = false) async throws {
        let line = try SSHPublicIdentity(publicKey).authorizedKey
        let socket = agentURL.path
        try await Task.detached { [self] in
            let process = Process(), input = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            process.arguments = ["-T", "/dev/stdin"]
            process.environment = ["SSH_AUTH_SOCK": socket]
            process.standardInput = input
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            let pid = process.processIdentifier
            if userInitiated { setUserInitiatedTest(pid, enabled: true) }
            defer {
                if userInitiated { setUserInitiatedTest(pid, enabled: false) }
                try? input.fileHandleForWriting.close()
            }
            try input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
            try input.fileHandleForWriting.close()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw AssetError.signatureTest }
        }.value
    }

    @discardableResult
    private func listen(on url: URL, agent: Bool, scope: SSHScope? = nil) throws -> DispatchSourceRead {
        var addr = sockaddr_un()
        let path = Array(url.path.utf8CString)
        guard path.count <= MemoryLayout.size(ofValue: addr.sun_path) else { throw VaultError.io }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: path.map { UInt8(bitPattern: $0) }) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw VaultError.io }
        var listening = false
        defer { if !listening { close(fd) } }
        try withUnsafePointer(to: &addr) { p in
            try p.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer in
                let length = socklen_t(MemoryLayout<sockaddr_un>.size)
                var entry = stat()
                if lstat(url.path, &entry) == 0 {
                    guard (entry.st_mode & S_IFMT) == S_IFSOCK, entry.st_uid == getuid() else { throw VaultError.io }
                    let probe = socket(AF_UNIX, SOCK_STREAM, 0)
                    guard probe >= 0 else { throw VaultError.io }
                    let res = connect(probe, pointer, length), reason = errno
                    close(probe)
                    if res == 0 { throw StartupError.addressInUse }
                    guard reason == ECONNREFUSED, unlink(url.path) == 0 else { throw VaultError.io }
                }
                guard bind(fd, pointer, length) == 0 else {
                    if errno == EADDRINUSE { throw StartupError.addressInUse }
                    throw VaultError.io
                }
                bound.append(url)
            }
        }
        guard chmod(url.path, 0o600) == 0, Darwin.listen(fd, 8) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw VaultError.io }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in self?.acceptConnection(fd, at: url, agent: agent, scope: scope) }
        listeners.append(source)
        listening = true
        source.resume()
        return source
    }

    /// A per-request agent socket that exposes only the named key's blobs. It is removed with the CLI connection.
    func scopedSocket(grant: SSHAgentScope, owner: Int32) throws -> (URL, DispatchSourceRead) {
        let url = cliURL.deletingLastPathComponent().appendingPathComponent("s-" + UUID().uuidString.prefix(8).lowercased() + ".sock")
        guardLock.lock()
        defer { guardLock.unlock() }
        guard !stopped else { throw VaultError.locked }
        return (url, try listen(on: url, agent: true, scope: SSHScope(grant: grant, owner: owner)))
    }

    func removeScopedSocket(_ url: URL, _ source: DispatchSourceRead) {
        guardLock.lock()
        defer { guardLock.unlock() }
        source.cancel()
        if !stopped { unlink(url.path) }
        for (fd, endpoint) in clients where endpoint == url { shutdown(fd, SHUT_RDWR) }
        bound.removeAll { $0 == url }
        listeners.removeAll { $0 === source }
    }

    private struct SSHScope {
        let grant: SSHAgentScope
        let owner: Int32
    }

    private func scopeIsActive(_ scope: SSHScope, at url: URL) -> Bool {
        guardLock.lock()
        defer { guardLock.unlock() }
        // Removing the listener happens before the owning CLI descriptor can be closed and reused.
        return !stopped && bound.contains(url) && !peerDisconnected(scope.owner)
    }

    /// Track before authenticating the peer so revocation also interrupts connections in setup.
    func trackClient(_ fd: Int32, at url: URL) -> Bool {
        guardLock.lock()
        defer { guardLock.unlock() }
        guard !stopped, bound.contains(url) else { return false }
        clients[fd] = url
        return true
    }

    func closeClient(_ fd: Int32) {
        guardLock.lock()
        defer { guardLock.unlock() }
        clients.removeValue(forKey: fd)
        close(fd)
    }

    private func acceptConnection(_ listener: Int32, at url: URL, agent: Bool, scope: SSHScope?) {
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return }
        guard slots.wait(timeout: .now()) == .success else { close(fd); return }
        guard trackClient(fd, at: url) else { close(fd); slots.signal(); return }
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            defer {
                closeClient(fd)
                slots.signal()
            }
            _ = fcntl(fd, F_SETFL, 0)
            var timeout = timeval(tv_sec: 50, tv_usec: 0), one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4)
            do {
                _ = try verifyPeer(fd, agent: agent, scope: scope?.grant)
                repeat {
                    var size = try SSHReader(data: readBytes(4, fd: fd))
                    let count = try Int(size.word())
                    guard (1...262144).contains(count) else { return }
                    let packet = try readBytes(count, fd: fd)
                    // Reject forwarded connections at the session-bind extension and close the connection.
                    if agent && packet.first == 27 {
                        var request = SSHReader(data: packet, offset: 1)
                        if try request.string() == "session-bind@openssh.com" {
                            _ = try request.field(); _ = try request.field(); _ = try request.field()
                            if try request.take(1).first != 0 { return }
                        }
                    }
                    let done = DispatchSemaphore(value: 0)
                    let task = Task { [self] in
                        defer { done.signal() }
                        var response: Data
                        func finish(_ data: Data) async {
                            guard !Task.isCancelled else { return }
                            try? self.sendBytes(SSHWire.field(data), fd: fd)
                        }
                        do {
                            let peer = try self.verifyPeer(fd, agent: agent, scope: scope?.grant)
                            if agent {
                                guard let scope else { response = try await self.sshReply(packet, peer); return await finish(response) }
                                guard self.scopeIsActive(scope, at: url) else { return }
                                response = try await self.store.scopedAgentReply(packet, scope: scope.grant) {
                                    try await self.sshReply(packet, peer)
                                }
                                guard self.scopeIsActive(scope, at: url) else { return }
                            } else {
                                var caller = self.cli
                                caller.peer = peer
                                let request = try JSONDecoder().decode(RunRequest.self, from: packet)
                                guard request.version == RunRequest.protocolVersion else {
                                    throw CLIError.refused
                                }
                                if request.op == "lease" {
                                    caller.pairingClient = { peer.signedMCPClient() }
                                    let pair = try await self.store.pairMCP(request, pid: peer.pid, host: caller)
                                    let ack = LeaseAcknowledgment()
                                    if (try? self.sendBytes(SSHWire.field(JSONEncoder().encode(ack)), fd: fd)) != nil {
                                        while !Task.isCancelled, !self.isStopped, !self.peerDisconnected(fd) {
                                            guard await self.store.isActiveMCP(pair) else { break }
                                            try? await Task.sleep(for: .milliseconds(200))
                                        }
                                    }
                                    await self.store.endCLILease(pair)
                                    return
                                }
                                // The runner connects directly. Only a signed child of the live paired
                                // bridge may receive the private command frame on its own socket.
                                let bridgePID: pid_t
                                if request.op == "execute" {
                                    guard let parent = peer.parentPID, parent > 1 else { throw CLIError.refused }
                                    bridgePID = parent
                                } else {
                                    bridgePID = peer.pid
                                }
                                let pair = request.isCLI ? nil : try await self.store.pairedMCP(request, pid: bridgePID)
                                switch request.op {
                                case "describe":
                                    response = try JSONEncoder().encode(try await self.store.describeCapabilities(
                                        vault: request.vault, set: request.set, source: request.source, cwd: request.cwd, connection: pair, host: caller))
                                case "ssh":
                                    let grant = try await self.store.prepareSSHScope(request, connection: pair, host: caller)
                                    try await self.store.beginSSHSelection(grant)
                                    defer { Task { await self.store.endSSHSelection(grant) } }
                                    let (url, source) = try self.scopedSocket(grant: grant, owner: fd)
                                    try? self.sendBytes(SSHWire.field(JSONEncoder().encode(["socket": url.path])), fd: fd)
                                    await self.monitorSelection(grant, owner: fd)
                                    self.removeScopedSocket(url, source)
                                    return
                                case "execute":
                                    guard let pair else { throw CLIError.refused }
                                    var prepared = try await self.store.prepareMCPCommand(request, pair: pair, host: caller)
                                    guard try self.verifyPeer(fd, agent: false).parentPID == pair.info.pid else {
                                        throw CLIError.refused
                                    }
                                    let scoped = try prepared.ssh.map { try self.scopedSocket(grant: $0, owner: fd) }
                                    defer { if let scoped { self.removeScopedSocket(scoped.0, scoped.1) } }
                                    var payload = try prepared.takePayload(socket: scoped?.0.path)
                                    let permit = prepared
                                    let active: @Sendable () async -> Bool = { [self] in
                                        guard await self.store.commandAuthorized(permit) else { return false }
                                        return !isStopped && !peerDisconnected(fd) && peer.parentPID == pair.info.pid
                                    }
                                    let reply = try await RunnerChannel.exchange(&payload, fd: fd, validate: { [self] in
                                        await self.store.commandIsActive(permit)
                                    }, active: active)
                                    let result = try JSONDecoder().decode(MCPCommandResult.self, from: reply)
                                    try await self.store.finishMCPCommand(permit, result: result)
                                    response = try JSONEncoder().encode(result)
                                    guard await active() else { throw CLIError.refused }
                                case "run":
                                    let release = try await self.store.prepareCLIRelease(request, host: caller)
                                    try await self.sendCLIRelease(release, set: request.set, fd: fd, pid: peer.pid)
                                    return
                                default: throw AssetError.environment
                                }
                                if let pair, !(await self.store.isActiveMCP(pair)) { throw CLIError.refused }
                            }
                        } catch { response = agent ? Data([5]) : Data("{}".utf8) }
                        guard !Task.isCancelled else { return }
                        try? self.sendBytes(SSHWire.field(response), fd: fd)
                    }
                    while done.wait(timeout: .now() + .milliseconds(200)) == .timedOut {
                        if self.peerDisconnected(fd) || scope.map({ !self.scopeIsActive($0, at: url) }) == true {
                            task.cancel()
                            done.wait()
                            return
                        }
                    }
                } while agent
            } catch { return }
        }
    }

    func sendCLIRelease(_ release: VaultStore.CLIRelease, set: String, fd: Int32, pid: pid_t) async throws {
        struct Delivery: Encodable {
            let values: [String: String]
            let socket: String?
        }
        var scoped: (URL, DispatchSourceRead)?
        defer { if let scoped { removeScopedSocket(scoped.0, scoped.1) } }
        defer { if let grant = release.ssh { Task { await store.endSSHSelection(grant) } } }
        let payload: Data
        do {
            if let grant = release.ssh { try await store.beginSSHSelection(grant) }
            scoped = try release.ssh.map { try scopedSocket(grant: $0, owner: fd) }
            payload = try JSONEncoder().encode(Delivery(values: release.values, socket: scoped?.0.path))
            guard payload.count <= 1_048_576 else { throw AssetError.environment }
            guard try verifyPeer(fd, agent: false).pid == pid else { throw CLIError.refused }
        } catch {
            await store.failCLIRelease(release, error: error)
            throw error
        }
        try await store.validateCLIRelease(release, set: set)
        do {
            guard !Task.isCancelled, !isStopped, !peerDisconnected(fd) else { throw CancellationError() }
            try sendBytes(SSHWire.field(payload), fd: fd)
        } catch {
            // A partial write must not be followed by another response frame.
            await store.failCLIRelease(release, error: error)
            return
        }
        if let grant = release.ssh { await monitorSelection(grant, owner: fd) }
    }

    private var isStopped: Bool {
        guardLock.lock()
        defer { guardLock.unlock() }
        return stopped
    }

    private func verifyPeer(_ fd: Int32, agent: Bool, scope: SSHAgentScope? = nil) throws -> SSHAgentPeer {
        var uid: uid_t = 0, gid: gid_t = 0, token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(),
              getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout<audit_token_t>.size else { throw VaultError.authentication }
        var pid: pid_t = 0
        length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0, pid > 0 else { throw VaultError.authentication }
        let audit = withUnsafeBytes(of: token) { Data($0) }
        var code: SecCode?
        let attrs = [kSecGuestAttributeAudit as String: audit] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { throw VaultError.authentication }
        if agent {
            let allowed = scope == nil
                ? ["com.apple.ssh", "com.apple.ssh-add", "com.apple.ssh-keygen"]
                : ["com.apple.ssh", "com.apple.ssh-keygen"]
            for identifier in allowed {
                var requirement: SecRequirement?
                guard SecRequirementCreateWithString(("anchor apple and identifier \"" + identifier + "\"") as CFString, [], &requirement) == errSecSuccess,
                      let requirement else { throw VaultError.authentication }
                if SecCodeCheckValidity(code, [], requirement) == errSecSuccess {
                    let initiated = identifier == "com.apple.ssh-add" && isUserInitiatedTest(pid)
                    return SSHAgentPeer(identifier: identifier, initiatedByVault: initiated, pid: pid, selection: scope?.selection)
                }
            }
        } else if cliRequirements.contains(where: { SecCodeCheckValidity(code, [], $0) == errSecSuccess }) {
            return SSHAgentPeer(identifier: "zv", initiatedByVault: false, pid: pid, selection: nil)
        }
        throw VaultError.authentication
    }
    private func setUserInitiatedTest(_ pid: pid_t, enabled: Bool) {
        guardLock.lock()
        defer { guardLock.unlock() }
        if enabled { userInitiatedTests.insert(pid) } else { userInitiatedTests.remove(pid) }
    }

    private func isUserInitiatedTest(_ pid: pid_t) -> Bool {
        guardLock.lock()
        defer { guardLock.unlock() }
        return userInitiatedTests.contains(pid)
    }

    private func monitorSelection(_ grant: SSHAgentScope, owner fd: Int32) async {
        var epoch: UUID?
        while !Task.isCancelled, !isStopped, !peerDisconnected(fd) {
            guard let checked = await store.checkedSSHScope(grant, since: epoch) else { return }
            epoch = checked
            try? await Task.sleep(for: .milliseconds(200))
        }
    }

    private func peerDisconnected(_ fd: Int32) -> Bool {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&descriptor, 1, 0) > 0 else { return false }
        if descriptor.revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 { return true }
        var byte: UInt8 = 0
        return recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0
    }

    private func readBytes(_ count: Int, fd: Int32) throws -> Data {
        var data = Data(count: count)
        var complete = false
        defer { if !complete { data.resetBytes(in: data.indices) } }
        try data.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < count {
                let n = recv(fd, buffer.baseAddress!.advanced(by: offset), count - offset, 0)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw VaultError.io }
                offset += n
            }
        }
        complete = true
        return data
    }
    private func sendBytes(_ data: Data, fd: Int32) throws {
        try data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < data.count {
                let n = send(fd, buffer.baseAddress!.advanced(by: offset), data.count - offset, 0)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw VaultError.io }
                offset += n
            }
        }
    }
}
#endif
