import Foundation

extension VaultStore {
    func endCLILease(_ pair: MCPPairing) {
        let id = pair.lease
        guard mcpPairs[id]?.id == pair.id else { return }
        if let transfers = agentTransfers.removeValue(forKey: id) {
            for task in transfers.values { task.cancel() }
        }
        mcpPairs[id] = nil
        for key in Array(cliGrants.keys) { cliGrants[key]?.removeAll { $0.lease == id } }
    }

    func endAgentSessions(for box: Box? = nil) {
        for pair in Array(mcpPairs.values) where box == nil || pair.session.box == box { endCLILease(pair) }
        agentGeneration = UUID()
    }

    public func activeMCPConnections(_ session: Session) throws -> [MCPPairing] {
        _ = try key(session)
        return mcpPairs.values.filter { $0.session == session && isActiveMCP($0) }.sorted { $0.expires < $1.expires }
    }

    public func revokeMCP(_ id: UUID, session: Session) throws {
        _ = try key(session)
        guard let pair = mcpPairs.values.first(where: { $0.id == id && $0.session == session }) else { return }
        endCLILease(pair)
        try recordAgentEvent("revoke", pair: pair)
    }

    public func setAgentsPaused(_ paused: Bool, session: Session) throws {
        _ = try key(session)
        agentsPaused = paused
        if paused {
            let pairs = Array(mcpPairs.values)
            endAgentSessions()
            for pair in pairs { try recordAgentEvent("pause", pair: pair) }
        }
    }

    func sendAgentRequest(_ request: URLRequest, via transport: HTTPTransport, limit: Int,
                          pair: MCPPairing) async throws -> (HTTPURLResponse, Data, Bool) {
        guard isActiveMCP(pair) else { throw CLIError.refused }
        let id = UUID()
        let transfer = Task {
            try Task.checkCancellation()
            return try await transport.send(request, limit)
        }
        agentTransfers[pair.lease, default: [:]][id] = transfer
        defer { agentTransfers[pair.lease]?[id] = nil }
        return try await withTaskCancellationHandler {
            try await transfer.value
        } onCancel: { transfer.cancel() }
    }

    func isActiveMCP(_ pair: MCPPairing) -> Bool {
        !agentsPaused && mcpPairs[pair.lease]?.id == pair.id &&
            pair.expires > now() && pair.deadline > .now && (try? key(pair.session)) != nil
    }

    func pairing(_ request: RunRequest, session: Session) throws -> MCPPairing {
        guard request.op != "lease", AgentPolicy.accepts(request), let id = request.lease.flatMap(UUID.init(uuidString:)),
              let pair = mcpPairs[id], pair.session == session, VaultName.key(request.vault) == VaultName.key(session.box.name), pair.project == request.project,
              pair.directory.utf8.elementsEqual(request.cwd.utf8), isActiveMCP(pair) else { throw CLIError.refused }
        return pair
    }

    func pairedMCP(_ request: RunRequest, pid: Int32) throws -> MCPPairing {
        guard AgentPolicy.accepts(request), let id = request.lease.flatMap(UUID.init(uuidString:)),
              let pair = mcpPairs[id], pair.pid == pid else { throw CLIError.refused }
        do { return try pairing(request, session: pair.session) }
        catch {
            endCLILease(pair)
            throw error
        }
    }

    func pairMCP(_ request: RunRequest, pid: Int32, host: CLIHost) async throws -> MCPPairing {
        guard request.op == "lease", pid > 0, !agentsPaused, AgentPolicy.accepts(request), let project = request.project,
              let id = request.lease.flatMap(UUID.init(uuidString:)), mcpPairs[id] == nil else { throw CLIError.refused }
        let generation = agentGeneration
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil, argv0: "pair", cwd: request.cwd, source: "mcp_pair")
        do {
            let session = try await attemptSession(request.vault, host: host, attempt: &attempt)
            guard generation == agentGeneration, mcpPairs[id] == nil else { throw CLIError.refused }
            let identity = UUID()
            var prompt = CLIApprovalRequest(id: UUID(), box: session.box, set: "", item: identity, variables: [],
                                            argv: [], cwd: request.cwd, highRisk: false, interpreter: false,
                                            source: "mcp_pair", sshKey: nil, http: nil, afterUnlock: attempt.afterUnlock)
            prompt.project = project
            prompt.bridgePID = pid
            let decision = try await host.approve(prompt)
            try Task.checkCancellation()
            _ = try key(session)
            guard generation == agentGeneration, mcpPairs[id] == nil,
                  decision == .pairStatus || decision == .pairOutput else { throw CLIError.refused }
            let pair = MCPPairing(id: identity, pid: pid, directory: request.cwd, project: project,
                expires: now().addingTimeInterval(AgentPolicy.lifetime), returnsOutput: decision == .pairOutput,
                session: session, lease: id, deadline: .now.advanced(by: .seconds(AgentPolicy.lifetime)))
            try recordAgentEvent(pair.returnsOutput ? "pair-output" : "pair-status", pair: pair)
            mcpPairs[id] = pair
            return pair
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }
}
