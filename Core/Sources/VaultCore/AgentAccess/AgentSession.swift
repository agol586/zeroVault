import Foundation

public struct MCPStatus: Equatable, Sendable {
    public let connections: [MCPConnectionInfo]
    public let paused: Bool
}

struct AgentTransfer {
    let grantID: UUID?
    let task: Task<(HTTPURLResponse, Data, Bool), Error>
}

private extension MCPPairing {
    func hasExpired(at time: Date) -> Bool {
        info.expires <= time || deadline <= .now
    }
}

extension VaultStore {
    func endCLILease(_ pair: MCPPairing) {
        let id = pair.lease
        guard mcpPairs[id]?.id == pair.id else { return }
        if let transfers = agentTransfers.removeValue(forKey: id) {
            for transfer in transfers.values { transfer.task.cancel() }
        }
        mcpPairs[id] = nil
        cliGrants[pair.session]?.removeAll { $0.lease == id }
    }

    /// The final allowed read can outlive its grant in the reusable-grants list.
    func cancelAgentTransfers(grantID: UUID, session: Session) -> MCPPairing? {
        for pair in mcpPairs.values where pair.session == session {
            guard let transfers = agentTransfers[pair.lease] else { continue }
            var cancelled = false
            for (request, transfer) in transfers where transfer.grantID == grantID {
                agentTransfers[pair.lease]?[request] = nil
                transfer.task.cancel()
                cancelled = true
            }
            if cancelled { return pair }
        }
        return nil
    }

    /// Stop ephemeral developer access without locking the vault or removing saved rules.
    public func stopDeveloperAccess() {
        cliGrants.removeAll()
        pendingGrants.removeAll()
        endAgentSessions()
    }

    func endAgentSessions(for box: Box? = nil) {
        for pair in Array(mcpPairs.values) where box == nil || pair.session.box == box { endCLILease(pair) }
        if let box {
            let name = VaultName.key(box.name)
            pendingPairings = pendingPairings.filter { $0.value != name }
        } else {
            pendingPairings.removeAll()
        }
    }

    public func mcpStatus(_ session: Session) throws -> MCPStatus {
        _ = try key(session)
        let connections = mcpPairs.values.filter { $0.session == session && isActiveMCP($0) }
        return MCPStatus(connections: connections.map(\.info).sorted { $0.expires < $1.expires }, paused: agentsPaused)
    }

    public func revokeMCP(_ id: UUID, session: Session) throws {
        _ = try key(session)
        guard let pair = mcpPairs.values.first(where: { $0.id == id && $0.session == session }) else { return }
        let expired = pair.hasExpired(at: now())
        endCLILease(pair)
        do { try recordAgentEvent(expired ? .expired : .revoke, pair: pair) }
        catch { throw AccessRevocationError.auditFailed }
    }

    public func setAgentsPaused(_ paused: Bool, session: Session) throws {
        _ = try key(session)
        agentsPaused = paused
        if paused {
            let time = now()
            let pairs = mcpPairs.values.map { ($0, $0.hasExpired(at: time)) }
            endAgentSessions()
            // Each vault owns a separate audit log. Failure in one must not skip the others.
            var auditFailed = false
            for (pair, expired) in pairs {
                do { try recordAgentEvent(expired ? .expired : .pause, pair: pair) }
                catch { auditFailed = true }
            }
            if auditFailed { throw AccessRevocationError.auditFailed }
        }
    }

    func sendAgentRequest(_ request: URLRequest, via transport: HTTPTransport, limit: Int,
                          pair: MCPPairing, grantID: UUID?) async throws -> (HTTPURLResponse, Data, Bool) {
        guard isActiveMCP(pair) else { throw CLIError.refused }
        let id = UUID()
        let transfer = Task {
            try Task.checkCancellation()
            let response: (HTTPURLResponse, Data, Bool)
            do { response = try await transport.send(request, limit) }
            catch is CancellationError { throw CancellationError() }
            catch {
                try Task.checkCancellation()
                // Keep only the timeout classification. Never propagate URLSession userInfo.
                let timedOut = (error as? URLError)?.code == .timedOut
                throw URLError(timedOut ? .timedOut : .cannotLoadFromNetwork)
            }
            // A transport can finish normally after cancellation. Never forward its response.
            try Task.checkCancellation()
            return response
        }
        agentTransfers[pair.lease, default: [:]][id] = AgentTransfer(grantID: grantID, task: transfer)
        defer { agentTransfers[pair.lease]?[id] = nil }
        return try await withTaskCancellationHandler {
            let response = try await transfer.value
            guard agentTransfers[pair.lease]?[id] != nil, !transfer.isCancelled else { throw CancellationError() }
            return response
        } onCancel: { transfer.cancel() }
    }

    func pruneExpiredMCP(_ session: Session, at time: Date) {
        for pair in mcpPairs.values where pair.session == session && pair.hasExpired(at: time) {
            expireMCP(pair)
        }
    }

    private func expireMCP(_ pair: MCPPairing) {
        // The lease monitor, Access and a request may all notice the same deadline.
        endCLILease(pair)
        try? recordAgentEvent(.expired, pair: pair)
    }

    func isActiveMCP(_ pair: MCPPairing) -> Bool {
        guard !agentsPaused, mcpPairs[pair.lease] == pair else { return false }
        if pair.hasExpired(at: now()) {
            expireMCP(pair)
            return false
        }
        return isCurrentSession(pair.session)
    }

    func pairedMCP(_ request: RunRequest, pid: Int32) throws -> MCPPairing {
        guard request.source == "mcp", let id = request.lease.flatMap(UUID.init(uuidString:)),
              let pair = mcpPairs[id], pair.info.pid == pid, isActiveMCP(pair) else { throw CLIError.refused }
        // A changed project must retire the lease even when it no longer validates.
        guard pair.matchesScope(of: request) else {
            endCLILease(pair)
            try? recordAgentEvent(.changed, pair: pair)
            throw CLIError.refused
        }
        guard AgentPolicy.accepts(request) else { throw CLIError.refused }
        return pair
    }

    func pairMCP(_ request: RunRequest, pid: Int32, host: CLIHost) async throws -> MCPPairing {
        guard request.op == "lease", pid > 0, !agentsPaused, AgentPolicy.accepts(request), let project = request.project,
              let id = request.lease.flatMap(UUID.init(uuidString:)), mcpPairs[id] == nil else { throw CLIError.refused }
        var attempt = Attempt(trace: AccessTrace(started: now()), box: nil, item: nil, variables: [], tier: nil, argv0: "pair", cwd: request.cwd, source: "mcp_pair")
        attempt.trace.bridgePID = pid
        // Register before unlock. Revocation must also invalidate a request
        // waiting for its session, without cancelling another vault's prompt.
        pendingPairings[attempt.id] = VaultName.key(request.vault)
        defer { pendingPairings[attempt.id] = nil }
        do {
            let session = try await attemptSession(request.vault, host: host, attempt: &attempt)
            guard pendingPairings[attempt.id] != nil, mcpPairs[id] == nil else { throw CLIError.refused }
            let identity = UUID()
            var prompt = CLIApprovalRequest(id: attempt.id, box: session.box, set: "", item: identity, variables: [],
                                            argv: [], cwd: request.cwd, highRisk: false, interpreter: false,
                                            source: "mcp_pair", sshKey: nil, http: nil, afterUnlock: attempt.afterUnlock)
            prompt.project = project
            prompt.bridgePID = pid
            let decision = try await ask(prompt, host: host, attempt: &attempt)
            try Task.checkCancellation()
            _ = try key(session)
            guard pendingPairings[attempt.id] != nil, mcpPairs[id] == nil,
                  decision == .pairStatus || decision == .pairOutput else { throw CLIError.refused }
            let info = MCPConnectionInfo(id: identity, pid: pid, directory: request.cwd, project: project,
                expires: now().addingTimeInterval(AgentPolicy.lifetime), returnsOutput: decision == .pairOutput)
            let pair = MCPPairing(info: info, session: session, lease: id, deadline: .now.advanced(by: .seconds(AgentPolicy.lifetime)))
            try recordAgentEvent(info.returnsOutput ? .output : .status, pair: pair, request: attempt)
            mcpPairs[id] = pair
            return pair
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }
}
