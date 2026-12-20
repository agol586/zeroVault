#if os(macOS)
import Darwin
import Foundation

enum RunnerChannel {
    /// Caller owns the authenticated descriptor. Consume the payload even on failure.
    static func exchange(_ payload: inout Data, fd: Int32, validate: @Sendable () async -> Bool = { true },
                         active: @Sendable () async -> Bool) async throws -> Data {
        // EOF aborts the command group. On success the caller must still
        // commit the audit record and acknowledge the result on this fd.
        var received = false
        defer {
            if !received { shutdown(fd, SHUT_RDWR) }
            payload.resetBytes(in: payload.indices)
        }
        guard !payload.isEmpty, payload.count <= 4 * 1024 * 1024 else { throw CLIError.refused }
        // On Darwin, a large stream send may block after a partial write
        // despite MSG_DONTWAIT. Preserve the caller's flags for the final ACK.
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw VaultError.io }
        defer { _ = fcntl(fd, F_SETFL, flags) }
        var yes: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes))) == 0
        else { throw VaultError.io }

        let deadline = ContinuousClock.now + .seconds(610)
        func checkActive() async throws {
            guard !Task.isCancelled, ContinuousClock.now < deadline, await active(),
                  !Task.isCancelled, ContinuousClock.now < deadline else { throw CLIError.refused }
        }
        var packet = SSHWire.field(payload)
        payload.resetBytes(in: payload.indices)
        payload.removeAll()
        defer { packet.resetBytes(in: packet.startIndex..<packet.endIndex) }
        var sent = 0
        while sent < packet.count {
            try await checkActive()
            // Validate revisions before handing off the frame and before the runner can decode it.
            if sent == 0 || packet.count - sent <= 16_384 {
                guard await validate() else { throw CLIError.refused }
                // Validation may suspend while the command is cancelled or its lease ends.
                try await checkActive()
            }
            let count = packet.withUnsafeBytes { bytes in
                send(fd, bytes.baseAddress!.advanced(by: sent), min(bytes.count - sent, 16_384), MSG_DONTWAIT)
            }
            if count > 0 {
                sent += count
            } else if count < 0 && (errno == EAGAIN || errno == EINTR) {
                try await Task.sleep(for: .milliseconds(50))
            } else {
                throw VaultError.io
            }
        }
        packet.resetBytes(in: packet.startIndex..<packet.endIndex)
        var reply = Data()
        var buffer = [UInt8](repeating: 0, count: 32 * 1024)
        var expected: Int?
        var nextRevisionCheck = ContinuousClock.now + .seconds(1)
        while true {
            try await checkActive()
            if ContinuousClock.now >= nextRevisionCheck {
                guard await validate() else { throw CLIError.refused }
                nextRevisionCheck = .now + .seconds(1)
            }
            let count = recv(fd, &buffer, buffer.count, MSG_DONTWAIT)
            if count > 0 {
                reply.append(contentsOf: buffer.prefix(count))
                if expected == nil, reply.count >= 4 {
                    var reader = SSHReader(data: reply)
                    let size = try Int(reader.word())
                    guard (1...1_048_576).contains(size) else { throw VaultError.io }
                    expected = size + 4
                }
                if let expected {
                    guard reply.count <= expected else { throw VaultError.io }
                    if reply.count == expected {
                        try await checkActive()
                        received = true
                        return Data(reply.dropFirst(4))
                    }
                }
            } else if count < 0 && (errno == EAGAIN || errno == EINTR) {
                try await Task.sleep(for: .milliseconds(50))
            } else {
                throw VaultError.io
            }
        }
    }
}
#endif
