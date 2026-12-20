#if os(macOS)
import Darwin
import Foundation
import XCTest
@testable import VaultCore

final class SignedCommandRunnerTests: XCTestCase {
    private let payload = Data("mock".utf8)
    private func withChannel(_ test: (Int32, FileHandle) async throws -> Void) async throws {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw VaultError.io }
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        for fd in fds {
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        }
        let peer = FileHandle(fileDescriptor: fds[1], closeOnDealloc: true)
        defer { close(fds[0]); try? peer.close() }
        try await test(fds[0], peer)
        XCTAssertNotEqual(fcntl(fds[0], F_GETFD), -1, "Caller must own the descriptor")
    }

    func testOneShotDeliveryAndBoundedStatus() async throws {
        try await withChannel { fd, peer in
            let expected = SSHWire.field(payload)
            let reader = Task.detached {
                let request = try peer.read(upToCount: expected.count)
                XCTAssertEqual(request, expected)
                try peer.write(contentsOf: SSHWire.word(2))
                try await Task.sleep(for: .milliseconds(100))
                try peer.write(contentsOf: Data("{}".utf8))
            }
            var delivery = payload
            let reply = try await RunnerChannel.exchange(&delivery, fd: fd, active: { true })
            XCTAssertTrue(delivery.isEmpty)
            try await reader.value
            XCTAssertEqual(reply, Data("{}".utf8))
            XCTAssertEqual(send(fd, [1] as [UInt8], 1, 0), 1)
            XCTAssertEqual(try peer.read(upToCount: 1), Data([1]))
        }
    }

    func testRefusesTruncatedOrOversizedFrame() async throws {
        for frame in [SSHWire.word(0), SSHWire.word(1_048_577), SSHWire.word(3) + Data("{}".utf8)] {
            try await withChannel { fd, peer in
                try peer.write(contentsOf: frame)
                shutdown(peer.fileDescriptor, SHUT_WR)
                do {
                    var delivery = payload
                    _ = try await RunnerChannel.exchange(&delivery, fd: fd, active: { true })
                    XCTFail("Unexpected reply")
                } catch VaultError.io {}
            }
        }
    }

    func testRevocationClosesInputDuringExecution() async throws {
        try await withChannel { fd, peer in
            let cutoff = ContinuousClock.now + .milliseconds(150)
            do {
                var delivery = payload
                _ = try await RunnerChannel.exchange(&delivery, fd: fd, active: { .now < cutoff })
                XCTFail("Revoked command returned a result")
            } catch CLIError.refused {
                XCTAssertLessThan(ContinuousClock.now, cutoff + .seconds(2))
                XCTAssertEqual(try peer.readToEnd(), SSHWire.field(payload))
            }
        }
    }

    func testCancellationDuringRevisionCheckPreventsDelivery() async throws {
        try await withChannel { fd, peer in
            let task = Task {
                var delivery = payload
                return try await RunnerChannel.exchange(&delivery, fd: fd, validate: {
                    withUnsafeCurrentTask { $0?.cancel() }
                    return true
                }, active: { true })
            }
            do { _ = try await task.value; XCTFail("Unexpected reply") }
            catch CLIError.refused {}
            XCTAssertTrue(try peer.readToEnd()?.isEmpty ?? true)
        }
    }

    func testCancelDuringBackpressureAndPeerExit() async throws {
        try await withChannel { fd, _ in
            let task = Task {
                var delivery = Data(count: 4 << 20)
                return try await RunnerChannel.exchange(&delivery, fd: fd, active: { true })
            }
            try await Task.sleep(for: .milliseconds(80))
            task.cancel()
            do { _ = try await task.value; XCTFail("Unexpected reply") }
            catch is CancellationError {}
            catch CLIError.refused {}
        }
        try await withChannel { fd, peer in
            try peer.close()
            do {
                var delivery = payload
                _ = try await RunnerChannel.exchange(&delivery, fd: fd, active: { true })
                XCTFail("Unexpected reply")
            } catch VaultError.io {}
        }
    }
}
#endif
