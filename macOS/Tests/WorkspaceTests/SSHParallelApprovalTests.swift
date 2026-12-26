import AppKit
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class SSHParallelApprovalTests: XCTestCase {
    private let open = VaultWorkspace.ParallelSSHGates(
        unlocked: true, foreground: true, idle: true, noCompetition: true, knownPurpose: true,
        lowRisk: true, biometricReady: true, enabled: true, initiatedByVault: false)

    func testAllGatesOpenAllowsParallelApproval() {
        XCTAssertTrue(VaultWorkspace.allowsParallelSSHAuth(open))
    }

    func testEachClosedGateFallsBackToManualApproval() {
        let closed: [WritableKeyPath<VaultWorkspace.ParallelSSHGates, Bool>] = [
            \.unlocked, \.foreground, \.idle, \.noCompetition, \.knownPurpose, \.lowRisk, \.biometricReady, \.enabled,
        ]
        for gate in closed {
            var gates = open
            gates[keyPath: gate] = false
            XCTAssertFalse(VaultWorkspace.allowsParallelSSHAuth(gates), "\(gate)")
        }
        var vaultInitiated = open
        vaultInitiated.initiatedByVault = true
        XCTAssertFalse(VaultWorkspace.allowsParallelSSHAuth(vaultInitiated))
    }

    func testSigningCardAvoidsCentralPrompt() async throws {
        let (model, _, _, request, _) = try await makeMockWorkspace()
        var mock = request
        mock.keyTitle = "ssh-mock-sg"
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let display = CGRect(x: -1440, y: 0, width: 1440, height: 900)
            let visible = CGRect(x: -1440, y: 50, width: 1440, height: 820)
            let top = try XCTUnwrap(ApprovalPanel.signingPanel(model: model, request: mock, screen: display, visible: visible))
            XCTAssertTrue(visible.contains(top.frame))
            XCTAssertEqual(top.frame.midX, visible.midX, accuracy: 1)
            XCTAssertGreaterThanOrEqual(top.frame.minY, display.midY + 180)
            XCTAssertLessThanOrEqual(top.frame.height, 180)
            let short = CGRect(x: 0, y: 0, width: 1280, height: 600)
            let side = try XCTUnwrap(ApprovalPanel.signingPanel(model: model, request: mock, screen: short, visible: short))
            XCTAssertTrue(short.contains(side.frame))
            XCTAssertGreaterThanOrEqual(side.frame.minX, short.midX + 180)
            let dock = CGRect(x: 0, y: 0, width: 1110, height: 600)
            let left = try XCTUnwrap(ApprovalPanel.signingPanel(model: model, request: mock, screen: short, visible: dock))
            XCTAssertLessThanOrEqual(left.frame.maxX, short.midX - 180)
            let small = CGRect(x: 0, y: 0, width: 900, height: 530)
            XCTAssertNil(ApprovalPanel.signingPanel(model: model, request: mock, screen: small, visible: small))
        }
    }

    func testAutoAuthDefaultsOnAndCanBeSwitchedOff() {
        let model = makeWorkspace()
        let key = VaultWorkspace.parallelAutoAuthKey
        let defaults = UserDefaults.standard
        let previous = defaults.object(forKey: key)
        defer { previous == nil ? defaults.removeObject(forKey: key) : defaults.set(previous, forKey: key) }
        defaults.removeObject(forKey: key)
        XCTAssertTrue(model.sshParallelAutoAuth)
        model.sshParallelAutoAuth = false
        XCTAssertFalse(model.sshParallelAutoAuth)
    }

    private func makeMockWorkspace() async throws -> (VaultWorkspace, VaultStore, Session, SSHAgentRequest, SSHAgentRequest) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        let suite = UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock { preferences.removePersistentDomain(forName: suite) }
        let vault = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await vault.createAndUnlock(name: "Mock Box", password: "Mock parallel workspace phrase")
        let model = makeWorkspace()
        model.ready = true
        model.store = vault
        model.boxes = [session.box]
        model.selected = session.box
        model.enableMultiVaultTesting(defaults: preferences)
        model.show(try await vault.contents(session), session: session)
        model.approvalLocalAuthAvailable = { true }
        model.approvalBiometricStatus = { .available }
        model.sshParallelAutoAuth = true

        func makeRequest(id: UUID = UUID(), process: String = "ssh") -> SSHAgentRequest {
            var req = SSHAgentRequest(id: id, box: session.box, process: process, applicationName: "Terminal",
                                      purpose: .login(user: "mock", knownHost: "mock.example"),
                                      fingerprint: "SHA256:" + String(repeating: "a", count: 43), requestID: "mockreq12345")
            req.requiresBiometrics = false
            return req
        }
        return (model, vault, session, makeRequest(process: "ssh"), makeRequest(process: "git"))
    }

    func testApprovedPairingStartsVerificationWithoutATerminalOrAnExtraClick() async throws {
        let (model, _, session, first, _) = try await makeMockWorkspace()
        var request = first
        request.selection = SSHSelectionReference(id: UUID(), connectionID: UUID(), bridgePID: 42,
            pairingApproved: true, box: session.box.id, item: UUID(), revision: UUID())
        let deadline = ContinuousClock.now + .seconds(3)
        let lastActivity = model.lastActivity
        let auth = try await model.enqueueSSHApproval(request, deadline: deadline, initiatedByVault: false,
                                                      foreground: false, initiallyUnlocked: true)
        XCTAssertTrue(auth.parallel)
        XCTAssertEqual(auth.deadline, deadline)
        XCTAssertEqual(model.pendingApprovalCount, 1)
        XCTAssertEqual(model.lastActivity, lastActivity)
        XCTAssertEqual(model.sshParallelID, first.id)
        model.showApprovalInbox()
        XCTAssertEqual(model.sshPresentedID, first.id)
        model.rejectSSHRequest(request)
        model.rejectSSHRequest(request, at: deadline)
        XCTAssertEqual(auth.endReason?() as? SSHAgentRequest.End, .refused)
        model.settleParallelSSH(request.id, error: SSHAgentRequest.End.refused)
        XCTAssertEqual(model.pendingApprovalCount, 0)
    }

    func testUserOpeningOneOfMultipleQueuedRequestsEntersParallelModeAndRejectionSetsRefused() async throws {
        let (model, _, _, first, second) = try await makeMockWorkspace()
        let deadline = ContinuousClock.now + .seconds(30)
        // Queue two background requests so both stay in the inbox.
        let t1 = Task { try await model.enqueueSSHApproval(first, deadline: deadline, initiatedByVault: false, foreground: false, initiallyUnlocked: true) }
        let t2 = Task { try await model.enqueueSSHApproval(second, deadline: deadline, initiatedByVault: false, foreground: false, initiallyUnlocked: true) }
        defer { t1.cancel(); t2.cancel() }
        while model.sshRequests.count < 2 && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNil(model.sshParallelID)

        // User opens the first queued request from the inbox/menu bar: must enter parallel mode even with 2 queued.
        model.presentSSHRequest(first, userOpened: true)
        let auth = try await t1.value
        XCTAssertTrue(auth.parallel)
        XCTAssertEqual(model.sshParallelID, first.id)
        XCTAssertEqual(model.sshPresentedID, first.id)
        XCTAssertEqual(model.sshSigningID, first.id)

        // Rejecting during parallel mode records .refused without waiting for a nonexistent waiter.
        model.rejectSSHRequest(first)
        XCTAssertEqual(auth.endReason?() as? SSHAgentRequest.End, .refused)

        model.settleParallelSSH(first.id, error: SSHAgentRequest.End.refused)
        XCTAssertNil(model.sshParallelID)
        XCTAssertNil(model.sshPresentedID)
        XCTAssertEqual(model.sshRequests.map(\.id), [second.id])
    }

    func testDisablingOrdinarySSHAndLockingCancelInFlightParallelRequest() async throws {
        let (model, _, session, first, second) = try await makeMockWorkspace()
        let deadline = ContinuousClock.now + .seconds(30)

        let t1 = Task { try await model.enqueueSSHApproval(first, deadline: deadline, initiatedByVault: false, foreground: true, initiallyUnlocked: true) }
        let auth1 = try await t1.value
        XCTAssertTrue(auth1.parallel)
        XCTAssertEqual(model.sshParallelID, first.id)

        // Turning off ordinary SSH for this box cancels the in-flight parallel request.
        model.setOrdinarySSH(false, for: session)
        XCTAssertTrue(auth1.endReason?() is CancellationError)
        model.settleParallelSSH(first.id, error: CancellationError())
        XCTAssertNil(model.sshParallelID)

        // Re-enable and verify lock() cancels an in-flight parallel request.
        model.setOrdinarySSH(true, for: session)
        let t2 = Task { try await model.enqueueSSHApproval(second, deadline: deadline, initiatedByVault: false, foreground: true, initiallyUnlocked: true) }
        let auth2 = try await t2.value
        XCTAssertTrue(auth2.parallel)
        model.lock()
        XCTAssertTrue(auth2.endReason?() is CancellationError)
        model.settleParallelSSH(second.id, error: CancellationError())
        XCTAssertNil(model.sshParallelID)
    }

    func testVaultInitiatedSelfTestNeverEntersParallelApproval() async throws {
        let (model, _, _, first, _) = try await makeMockWorkspace()
        let deadline = ContinuousClock.now + .seconds(30)
        let task = Task { try await model.enqueueSSHApproval(first, deadline: deadline, initiatedByVault: true, foreground: true, initiallyUnlocked: true) }
        defer { task.cancel() }
        while model.sshRequests.isEmpty && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNil(model.sshParallelID, "initiatedByVault must not enter parallel approval")
        model.rejectSSHRequest(first)
        do { _ = try await task.value; XCTFail("Expected refusal") } catch SSHAgentRequest.End.refused {}
    }
}
