#if os(macOS)
import Foundation
import Security
import Darwin

public struct SSHAgentPeer: Sendable {
    public let identifier: String
    public let initiatedByVault: Bool
    let pid: pid_t

    public func isForeground(applicationPID: pid_t) -> Bool {
        guard applicationPID > 1, let info = Self.processInfo(pid),
              info.e_tpgid != 0, info.e_tpgid == info.pbi_pgid else { return false }
        return processAncestry.contains(applicationPID)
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
    private let cliRequirements: [SecRequirement]
    private let store: VaultStore
    private let publicKeyFiles: SSHPublicKeyFiles
    private let sshReply: @Sendable (Data, SSHAgentPeer) async throws -> Data
    private let cli: CLIHost

    public convenience init(directory: URL, trustedCLIHashes: Set<String> = [], store: VaultStore, session: Session) throws {
        try self.init(directory: directory, trustedCLIHashes: trustedCLIHashes, store: store,
                      sshReply: { packet, peer in try await store.agentReply(packet, session: session, peer: peer.identifier) },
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

    public func clearSSHIdentityFiles() throws {
        guardLock.lock()
        defer { guardLock.unlock() }
        if !stopped { try publicKeyFiles.clear() }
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
    func scopedSocket(allowed: Set<Data>, owner: Int32, pair: MCPPairing? = nil) throws -> (URL, DispatchSourceRead) {
        let url = cliURL.deletingLastPathComponent().appendingPathComponent("s-" + UUID().uuidString.prefix(8).lowercased() + ".sock")
        guardLock.lock()
        defer { guardLock.unlock() }
        guard !stopped else { throw VaultError.locked }
        return (url, try listen(on: url, agent: true, scope: SSHScope(keys: allowed, owner: owner, pair: pair)))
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
        let keys: Set<Data>
        let owner: Int32
        let pair: MCPPairing?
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
                _ = try verifyPeer(fd, agent: agent, scoped: scope != nil)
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
                            let peer = try self.verifyPeer(fd, agent: agent, scoped: scope != nil)
                            if agent {
                                guard let scope else { response = try await self.sshReply(packet, peer); return await finish(response) }
                                if let pair = scope.pair, !(await self.store.isActiveMCP(pair)) { return }
                                guard self.scopeIsActive(scope, at: url) else { return }
                                let allowed = scope.keys
                                guard SSHAgentScope.permits(packet, allowed: allowed) else { response = Data([5]); return await finish(response) }
                                var reply = try await self.sshReply(packet, peer)
                                if packet.first == 11 { reply = SSHAgentScope.filter(reply, allowed: allowed) }
                                if let pair = scope.pair, !(await self.store.isActiveMCP(pair)) { return }
                                guard self.scopeIsActive(scope, at: url) else { return }
                                response = reply
                            } else {
                                let request = try JSONDecoder().decode(RunRequest.self, from: packet)
                                if request.op == "lease" {
                                    let pair = try await self.store.pairMCP(request, pid: peer.pid, host: self.cli)
                                    let ack = Data("{\"ok\":true,\"version\":\(RunRequest.protocolVersion)}".utf8)
                                    if (try? self.sendBytes(SSHWire.field(ack), fd: fd)) != nil {
                                        while !Task.isCancelled, !self.isStopped, !self.peerDisconnected(fd) {
                                            guard await self.store.isActiveMCP(pair) else { break }
                                            try? await Task.sleep(for: .milliseconds(200))
                                        }
                                    }
                                    await self.store.endCLILease(pair)
                                    return
                                }
                                let pair = request.isCLI ? nil : try await self.store.pairedMCP(request, pid: peer.pid)
                                switch request.op {
                                case "describe":
                                    response = try JSONEncoder().encode(try await self.store.describeCapabilities(
                                        vault: request.vault, set: request.set, source: request.source, cwd: request.cwd, connection: pair, host: self.cli))
                                case "ssh":
                                    let blobs = try await self.store.prepareSSHScope(request, host: self.cli)
                                    if let pair, !(await self.store.isActiveMCP(pair)) { throw CLIError.refused }
                                    let (url, source) = try self.scopedSocket(allowed: blobs, owner: fd, pair: pair)
                                    try? self.sendBytes(SSHWire.field(JSONEncoder().encode(["socket": url.path])), fd: fd)
                                    while !Task.isCancelled, !self.isStopped, !self.peerDisconnected(fd) {
                                        if let pair, !(await self.store.isActiveMCP(pair)) { break }
                                        try? await Task.sleep(nanoseconds: 200_000_000)
                                    }
                                    self.removeScopedSocket(url, source)
                                    return
                                case "http":
                                    let reply = try await self.store.performHTTP(request, host: self.cli)
                                    _ = try self.verifyPeer(fd, agent: false)
                                    if pair?.returnsOutput == true {
                                        response = try JSONEncoder().encode(reply)
                                    } else {
                                        response = try JSONEncoder().encode(["status": reply.status])
                                    }
                                case "run":
                                    let values = try await self.store.releaseEnvironment(request, host: self.cli)
                                    _ = try self.verifyPeer(fd, agent: false)
                                    response = try JSONEncoder().encode(["values": values])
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
    private var isStopped: Bool {
        guardLock.lock()
        defer { guardLock.unlock() }
        return stopped
    }

    private func verifyPeer(_ fd: Int32, agent: Bool, scoped: Bool = false) throws -> SSHAgentPeer {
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
            for identifier in scoped ? ["com.apple.ssh"] : ["com.apple.ssh", "com.apple.ssh-add"] {
                var requirement: SecRequirement?
                guard SecRequirementCreateWithString(("anchor apple and identifier \"" + identifier + "\"") as CFString, [], &requirement) == errSecSuccess,
                      let requirement else { throw VaultError.authentication }
                if SecCodeCheckValidity(code, [], requirement) == errSecSuccess {
                    let initiated = identifier == "com.apple.ssh-add" && isUserInitiatedTest(pid)
                    return SSHAgentPeer(identifier: identifier, initiatedByVault: initiated, pid: pid)
                }
            }
        } else if cliRequirements.contains(where: { SecCodeCheckValidity(code, [], $0) == errSecSuccess }) {
            return SSHAgentPeer(identifier: "zv", initiatedByVault: false, pid: pid)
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

    private func peerDisconnected(_ fd: Int32) -> Bool {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&descriptor, 1, 0) > 0 else { return false }
        if descriptor.revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 { return true }
        var byte: UInt8 = 0
        return recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0
    }

    private func readBytes(_ count: Int, fd: Int32) throws -> Data {
        var data = Data(count: count)
        try data.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < count {
                let n = recv(fd, buffer.baseAddress!.advanced(by: offset), count - offset, 0)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw VaultError.io }
                offset += n
            }
        }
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

#if os(macOS)
/// Wire-level filter for a scoped agent socket: identity listings and signatures reach only the allowed key blobs.
enum SSHAgentScope {
    static func permits(_ packet: Data, allowed: Set<Data>) -> Bool {
        switch packet.first {
        case 11: return true
        case 13:
            var reader = SSHReader(data: packet, offset: 1)
            guard let blob = try? reader.field() else { return false }
            return allowed.contains(blob)
        default: return false
        }
    }

    static func filter(_ response: Data, allowed: Set<Data>) -> Data {
        var reader = SSHReader(data: response)
        guard (try? reader.take(1).first) == 12, let count = try? reader.word() else { return Data([5]) }
        var kept: [(Data, Data)] = []
        for _ in 0..<count {
            guard let blob = try? reader.field(), let comment = try? reader.field() else { return Data([5]) }
            if allowed.contains(blob) { kept.append((blob, comment)) }
        }
        var out = Data([12])
        out.append(contentsOf: withUnsafeBytes(of: UInt32(kept.count).bigEndian) { Array($0) })
        for (blob, comment) in kept { out.append(SSHWire.field(blob)); out.append(SSHWire.field(comment)) }
        return out
    }
}
#endif
