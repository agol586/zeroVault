import CryptoKit
import XCTest
import LocalAuthentication
@testable import VaultCore

#if os(macOS)
/// Uses mock SSH keys and mock `DeviceUnlockOperations`. Vault storage, device envelope sealing/unwrapping,
/// audit log persistence, context lifecycle, and approval flow run for real.
final class SSHParallelApprovalTests: XCTestCase {
    private final class State: @unchecked Sendable {
        private let lock = NSLock()
        private var evalContexts: [ObjectIdentifier] = []
        private var unwrapContexts: [ObjectIdentifier] = []
        private var end: SSHAgentRequest.End?
        func recordEvaluate(_ context: LAContext) { lock.withLock { evalContexts.append(ObjectIdentifier(context)) } }
        func recordUnwrap(_ context: LAContext) { lock.withLock { unwrapContexts.append(ObjectIdentifier(context)) } }
        var evaluated: [ObjectIdentifier] { lock.withLock { evalContexts } }
        var unwrapped: [ObjectIdentifier] { lock.withLock { unwrapContexts } }
        func finish(_ reason: SSHAgentRequest.End) { lock.withLock { end = reason } }
        var reason: SSHAgentRequest.End? { lock.withLock { end } }
    }

    private struct Fixture {
        let store: VaultStore
        let session: Session
        let item: UUID
        let identities: [SSHAgentIdentity]
        let packet: Data
    }

    private func sepFixture(tags: [String] = [],
                            evaluate: @escaping @Sendable (LAContext, LAPolicy, String) async throws -> Bool) async throws -> Fixture {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let signer = P256.Signing.PrivateKey()
        let fields: [String: Any] = ["sealed": Data([1]).base64EncodedString(),
                                     "publicPoint": signer.publicKey.x963Representation.base64EncodedString(),
                                     "allowsDevicePassword": true]
        let secret = "sep-p256:" + (try JSONSerialization.data(withJSONObject: fields)).base64EncodedString()
        let operations = DeviceUnlockOperations(evaluate: evaluate, signSSH: { _, message, flags, _ in
            try SSHIdentity(signer.pemRepresentation).signature(for: message, flags: flags)
        })
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256), deviceUnlock: operations)
        let session = try await store.createAndUnlock(name: "Mock", password: "A mock parallel approval phrase")
        var entry = Entry(kind: .ssh, title: "Mock SEP", secret: secret)
        entry.tags = tags
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        let identity = try SSHIdentity(secret)
        let identities = try await VaultStore.sshCandidates(store.heads(session), includeComments: false)
        let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        return Fixture(store: store, session: session, item: item, identities: identities, packet: packet)
    }

    private func softwareFixture(state: State,
                                 evaluate: @escaping @Sendable (LAContext, LAPolicy, String) async throws -> Bool) async throws -> Fixture {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let wrappingKey = SymmetricKey(size: .bits256)
        let password = "A mock software parallel approval phrase"
        let operations = DeviceUnlockOperations(
            evaluate: { context, policy, reason in
                state.recordEvaluate(context)
                return try await evaluate(context, policy, reason)
            },
            wrap: { box, key, _, _, algorithm in
                let wrapped = try key.withUnsafeBytes { try Cipher.seal(Data($0), key: wrappingKey, domain: box.id.uuidString) }
                return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: wrapped, algorithm: algorithm)
            },
            unwrap: { envelope, box, context, _ in
                state.recordUnwrap(context)
                return try SymmetricKey(data: Cipher.open(envelope.wrapped, key: wrappingKey, domain: box.id.uuidString))
            },
            supportsEnvelope: { envelope, _ in envelope.algorithm != nil },
            enrollmentState: { nil }
        )
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256), deviceUnlock: operations)
        let session = try await store.createAndUnlock(name: "Mock Soft", password: password)
        try await store.enableBiometrics(session, password: password)
        let secret = try SSHIdentity.generate(.ed25519)
        let identity = try SSHIdentity(secret)
        let item = UUID()
        try await store.save(Entry(kind: .ssh, title: "Mock Ed25519", secret: secret), item: item, parents: [], session: session)
        let identities = try await VaultStore.sshCandidates(store.heads(session), includeComments: false)
        let packet = Data([13]) + SSHWire.field(identity.publicBlob) + SSHWire.field(Data([1])) + SSHWire.word(0)
        return Fixture(store: store, session: session, item: item, identities: identities, packet: packet)
    }

    func testParallelSoftwareKeySigningReusesSingleLAContextForEvaluateAndDeviceEnvelopeUnwrap() async throws {
        let state = State()
        let f = try await softwareFixture(state: state) { _, _, _ in true }
        // Reset counts after enableBiometrics.
        let beforeEval = state.evaluated.count
        let beforeUnwrap = state.unwrapped.count
        let reply = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                         peer: "mock.ssh", revealComments: false) { _ in
            SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now + .seconds(30))
        }
        XCTAssertEqual(reply.first, 14)
        let evalIDs = Array(state.evaluated.dropFirst(beforeEval))
        let unwrapIDs = Array(state.unwrapped.dropFirst(beforeUnwrap))
        XCTAssertEqual(evalIDs.count, 1)
        XCTAssertEqual(unwrapIDs.count, 1)
        XCTAssertEqual(evalIDs.first, unwrapIDs.first, "authenticate and DeviceEnvelope.unwrap must share one LAContext")
        let events = try await f.store.sshAudit(f.session, item: f.item)
        XCTAssertEqual(events.map(\.result), [.signed])
        XCTAssertEqual(events.first?.trace?.decision, .approved)
    }

    func testParallelSigningAuthenticatesOnceAndRecordsApprovalAfterSignature() async throws {
        let state = State()
        let f = try await sepFixture { context, _, _ in state.recordEvaluate(context); return true }
        let reply = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                         peer: "mock.ssh", revealComments: false) { _ in
            SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now + .seconds(30))
        }
        XCTAssertEqual(reply.first, 14)
        XCTAssertEqual(state.evaluated.count, 1)
        let events = try await f.store.sshAudit(f.session, item: f.item)
        XCTAssertEqual(events.map(\.result), [.signed])
        XCTAssertEqual(events.first?.trace?.decision, .approved)
    }

    func testParallelRefusalInvalidatesInFlightContextAndAuditsAsRefused() async throws {
        let state = State()
        let started = expectation(description: "evaluate started")
        let requestID = UUID()
        let f = try await sepFixture { context, _, _ in
            started.fulfill()
            // Wait until invalidateSSHContext invalidates this LAContext (canEvaluatePolicy returns false after invalidate).
            let limit = ContinuousClock.now + .seconds(5)
            while ContinuousClock.now < limit {
                var error: NSError?
                if !context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error),
                   (error as? LAError)?.code == .invalidContext {
                    throw LAError(.appCancel)
                }
                try await Task.sleep(for: .milliseconds(10))
            }
            XCTFail("Expected in-flight LAContext to be invalidated")
            return false
        }
        let task = Task {
            try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                 peer: "mock.ssh", revealComments: false, id: requestID) { _ in
                SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now + .seconds(30),
                                         endReason: { state.reason })
            }
        }
        await fulfillment(of: [started], timeout: 5)
        state.finish(.refused)
        await f.store.invalidateSSHContext(id: requestID, for: f.session.box)
        do {
            _ = try await task.value
            XCTFail("A refused request must not sign")
        } catch SSHAgentRequest.End.refused {}
        let event = try await f.store.sshAudit(f.session, item: f.item).first
        XCTAssertEqual(event?.result, .refused)
        XCTAssertEqual(event?.trace?.decision, .denied)
    }

    func testInFlightSharedDeadlineInvalidatesContextAndAuditsAsTimedOut() async throws {
        let f = try await sepFixture { context, _, _ in
            let limit = ContinuousClock.now + .seconds(5)
            while ContinuousClock.now < limit {
                var error: NSError?
                if !context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error),
                   (error as? LAError)?.code == .invalidContext {
                    throw LAError(.appCancel)
                }
                try await Task.sleep(for: .milliseconds(10))
            }
            XCTFail("Expected deadline timer to invalidate LAContext")
            return false
        }
        do {
            _ = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                     peer: "mock.ssh", revealComments: false) { _ in
                SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now + .milliseconds(120))
            }
            XCTFail("A timed-out request must not sign")
        } catch SSHAgentRequest.End.timedOut {}
        let event = try await f.store.sshAudit(f.session, item: f.item).first
        XCTAssertEqual(event?.result, .timedOut)
    }

    func testExpiredSharedDeadlineIsTimedOutWithoutPrompting() async throws {
        let state = State()
        let f = try await sepFixture { context, _, _ in state.recordEvaluate(context); return true }
        do {
            _ = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                     peer: "mock.ssh", revealComments: false) { _ in
                SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now - .seconds(1))
            }
            XCTFail("An expired request must not sign")
        } catch SSHAgentRequest.End.timedOut {}
        XCTAssertEqual(state.evaluated.count, 0)
        let events = try await f.store.sshAudit(f.session, item: f.item)
        XCTAssertEqual(events.first?.result, .timedOut)
    }

    func testCompetingAuthenticationFlagIsSetWhenSameBoxPromptIsInFlight() async throws {
        let f = try await sepFixture { _, _, _ in true }
        let entered = expectation(description: "competing context active")
        let release = expectation(description: "release competing context")
        let competing = Task {
            try await f.store.withSensitiveContext(f.session, reason: "mock competing") { _ in
                entered.fulfill()
                await self.fulfillment(of: [release], timeout: 5)
                return true
            }
        }
        await fulfillment(of: [entered], timeout: 5)
        let sawCompeting = State()
        do {
            _ = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                     peer: "mock.ssh", revealComments: false) { request in
                XCTAssertTrue(request.hasCompetingAuthentication)
                sawCompeting.recordEvaluate(LAContext())
                throw SSHAgentRequest.End.refused
            }
            XCTFail("Expected refusal")
        } catch SSHAgentRequest.End.refused {}
        release.fulfill()
        _ = try await competing.value
        XCTAssertEqual(sawCompeting.evaluated.count, 1)
    }

    func testHighRiskTagSurvivesScopedProjectionButNotLockedProjection() async throws {
        let f = try await sepFixture(tags: ["production"]) { _, _, _ in true }
        XCTAssertTrue(f.identities.allSatisfy(\.highRisk))
        XCTAssertTrue(f.identities.allSatisfy { !$0.publicOnly.highRisk })
        let seen = State()
        _ = try await f.store.agentApprovedReply(f.packet, box: f.session.box, identities: f.identities,
                                                 peer: "mock.ssh", revealComments: false) { request in
            XCTAssertTrue(request.highRisk)
            XCTAssertFalse(request.hasCompetingAuthentication)
            seen.recordEvaluate(LAContext())
            return SSHApprovalAuthorization(session: f.session)
        }
        XCTAssertEqual(seen.evaluated.count, 1)
    }

    func testInvalidatingUnknownRequestIsANoOp() async throws {
        let f = try await sepFixture { _, _, _ in true }
        await f.store.invalidateSSHContext(id: UUID(), for: f.session.box)
    }
}
#endif
