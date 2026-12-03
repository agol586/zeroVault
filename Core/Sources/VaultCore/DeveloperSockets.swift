#if os(macOS)
import Foundation
import Security
import Darwin

/// The listening sockets belong to one unlocked session and live inside its app container.
public final class DeveloperSockets: @unchecked Sendable {
    public let agentURL: URL
    public let cliURL: URL
    private let queue = DispatchQueue(label: "ZeroVault.UnixListeners")
    private let slots = DispatchSemaphore(value: 8)
    private var listeners: [DispatchSourceRead] = []
    private let guardLock = NSLock()
    private var clients = Set<Int32>()
    private var stopped = false
    private var bound: [URL] = []
    private let helper: URL
    private let store: OfflineStore
    private let session: Session

    public init(directory: URL, helper: URL, store: OfflineStore, session: Session) throws {
        self.helper = helper; self.store = store; self.session = session
        agentURL = directory.appendingPathComponent("agent.sock")
        cliURL = directory.appendingPathComponent("cli.sock")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_uid == getuid(),
              (info.st_mode & S_IFMT) == S_IFDIR, (info.st_mode & 0o077) == 0 else { throw VaultError.io }
        do { try listen(on: agentURL, agent: true); try listen(on: cliURL, agent: false) }
        catch { stop(); throw error }
    }
    deinit { stop() }

    public func stop() {
        guardLock.lock()
        defer { guardLock.unlock() }
        if stopped { return }
        stopped = true
        listeners.forEach { $0.cancel() }
        for fd in clients { shutdown(fd, SHUT_RDWR) }
        for url in bound { unlink(url.path) }
    }

    /// OpenSSH generates a challenge, requests an agent signature and verifies it
    /// with the supplied public key. Only the public identity crosses stdin.
    public func testSignature(publicKey: String) async throws {
        let line = try SSHPublicIdentity(publicKey).authorizedKey
        let socket = agentURL.path
        try await Task.detached {
            let process = Process(), input = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            process.arguments = ["-T", "/dev/stdin"]
            process.environment = ["SSH_AUTH_SOCK": socket]
            process.standardInput = input
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            defer { try? input.fileHandleForWriting.close() }
            try input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
            try input.fileHandleForWriting.close()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw AssetError.signatureTest }
        }.value
    }

    private func listen(on url: URL, agent: Bool) throws {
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
                    guard res != 0 && reason == ECONNREFUSED, unlink(url.path) == 0 else { throw VaultError.io }
                }
                guard bind(fd, pointer, length) == 0 else { throw VaultError.io }
                bound.append(url)
            }
        }
        guard chmod(url.path, 0o600) == 0, Darwin.listen(fd, 8) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw VaultError.io }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in self?.acceptConnection(fd, agent: agent) }
        listeners.append(source)
        listening = true
        source.resume()
    }
    private func acceptConnection(_ listener: Int32, agent: Bool) {
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return }
        guard slots.wait(timeout: .now()) == .success else { close(fd); return }
        guardLock.lock()
        if stopped { guardLock.unlock(); close(fd); slots.signal(); return }
        clients.insert(fd)
        guardLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            defer {
                guardLock.lock(); clients.remove(fd); close(fd); guardLock.unlock()
                slots.signal()
            }
            _ = fcntl(fd, F_SETFL, 0)
            var timeout = timeval(tv_sec: 50, tv_usec: 0), one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4)
            do {
                let peer = try verifyPeer(fd, agent: agent)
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
                    Task { [self] in
                        defer { done.signal() }
                        let response: Data
                        do {
                            if agent { response = try await self.store.agentReply(packet, session: self.session, peer: peer) }
                            else {
                                let request = try JSONDecoder().decode(RunRequest.self, from: packet)
                                let values = try await self.store.releaseEnvironment(request, session: self.session)
                                response = try JSONEncoder().encode(["values": values])
                            }
                        } catch { response = agent ? Data([5]) : Data("{}".utf8) }
                        try? self.sendBytes(SSHWire.field(response), fd: fd)
                    }
                    done.wait()
                } while agent
            } catch { return }
        }
    }
    private func verifyPeer(_ fd: Int32, agent: Bool) throws -> String {
        var uid: uid_t = 0, gid: gid_t = 0, token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(),
              getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout<audit_token_t>.size else { throw VaultError.authentication }
        let audit = withUnsafeBytes(of: token) { Data($0) }
        var code: SecCode?
        let attrs = [kSecGuestAttributeAudit as String: audit] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { throw VaultError.authentication }
        if agent {
            for identifier in ["com.apple.ssh", "com.apple.ssh-add"] {
                var requirement: SecRequirement?
                guard SecRequirementCreateWithString(("anchor apple and identifier \"" + identifier + "\"") as CFString, [], &requirement) == errSecSuccess,
                      let requirement else { throw VaultError.authentication }
                if SecCodeCheckValidity(code, [], requirement) == errSecSuccess { return identifier }
            }
        } else {
            var expected: SecStaticCode?, metadata: CFDictionary?
            guard SecStaticCodeCreateWithPath(helper as CFURL, [], &expected) == errSecSuccess, let expected,
                  SecCodeCopySigningInformation(expected, SecCSFlags(rawValue: kSecCSSigningInformation), &metadata) == errSecSuccess,
                  let hash = (metadata as? [String:Any])?[kSecCodeInfoUnique as String] as? Data else { throw VaultError.authentication }
            let hex = hash.map { String(format: "%02x", $0) }.joined()
            var requirement: SecRequirement?
            if SecRequirementCreateWithString(("cdhash H\"" + hex + "\"") as CFString, [], &requirement) == errSecSuccess,
               let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess { return "zv" }
        }
        throw VaultError.authentication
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
