import Foundation

public struct MCPStatus: Equatable, Sendable {
    public let connections: [MCPConnectionInfo]
    public let paused: Bool
    public let savedPairingsUnavailable: Bool

    public func relatedIDs(_ id: UUID) -> Set<UUID> {
        guard let trust = connections.first(where: { $0.id == id })?.trustID else { return [id] }
        return Set(connections.filter { $0.trustID == trust }.map(\.id))
    }
}

extension VaultStore {
    func endCLILease(_ pair: MCPPairing) {
        let id = pair.lease
        guard mcpPairs[id]?.id == pair.id else { return }
        mcpPairs[id] = nil
        singleSelections.remove(pair.id)
        cliGrants[pair.session]?.removeAll { $0.lease == id }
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
        let active = mcpPairs.values.filter { $0.session == session && isActiveMCP($0) }.map(\.info)
        let online = Set(active.compactMap(\.trustID))
        let saved = try? savedPairings(session.box)
        let offline = saved?.filter { !online.contains($0.id) }.map(\.offlineInfo) ?? []
        return MCPStatus(connections: (active + offline).sorted { $0.id.uuidString < $1.id.uuidString },
                         paused: agentsPaused, savedPairingsUnavailable: saved == nil)
    }

    private func savedPairings(_ box: Box) throws -> [MCPTrust] {
        try readLog(CLIRules.self, db: Database(url(box.name)), box: box).pairings ?? []
    }

    public func revokeMCP(_ id: UUID, session: Session) throws {
        _ = try key(session)
        let current = mcpPairs.values.first { $0.id == id && $0.session == session }
        let trustID = current?.info.trustID ?? id
        let affected = mcpPairs.values.filter {
            $0.session == session && ($0.id == id || $0.info.trustID == trustID)
        }
        for pair in affected { endCLILease(pair) }
        let box = session.box
        var removed: MCPTrust?
        if current == nil || current?.info.isSaved == true {
            do {
                let db = try Database(url(box.name))
                _ = try readHeader(db, box: box)
                try db.transaction {
                    var log = try readLog(CLIRules.self, db: db, box: box)
                    guard let index = log.pairings?.firstIndex(where: { $0.id == trustID }) else { return }
                    removed = log.pairings?.remove(at: index)
                    try writeLog(log, db: db, box: box)
                }
            } catch { throw AccessRevocationError.ruleRemovalFailed }
        }
        do {
            for pair in affected {
                try recordAgentEvent(.revoke, pair: pair)
            }
            if affected.isEmpty, let removed {
                var attempt = Attempt(trace: AccessTrace(started: now()), box: box, variables: ["revoke"],
                                      argv0: "disconnect", cwd: removed.directory, source: "mcp_pair")
                attempt.trace.connectionID = removed.id
                attempt.trace.decide(.revoked, at: now())
                try recordCLI(event(attempt, box: box, .revoked), box: box)
            }
        } catch { throw AccessRevocationError.auditFailed }
    }

    public func setAgentsPaused(_ paused: Bool, session: Session) throws {
        _ = try key(session)
        agentsPaused = paused
        if paused {
            let pairs = Array(mcpPairs.values)
            endAgentSessions()
            // Each vault owns a separate audit log. Failure in one must not skip the others.
            var auditFailed = false
            for pair in pairs {
                do { try recordAgentEvent(.pause, pair: pair) }
                catch { auditFailed = true }
            }
            if auditFailed { throw AccessRevocationError.auditFailed }
        }
    }

    func isActiveMCP(_ pair: MCPPairing) -> Bool {
        !agentsPaused && mcpPairs[pair.lease] == pair && isCurrentSession(pair.session)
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

    private func pairingKeys(_ project: MCPProject, session: Session) throws -> [String: MCPTrust.Key] {
        guard !project.keys.isEmpty else { return [:] }
        let available = Self.sshScopes(try usable(.ssh, session))
        var result: [String: MCPTrust.Key] = [:]
        for name in project.keys {
            guard let key = available[name]?.first, !key.highRisk else { continue }
            result[name] = MCPTrust.Key(item: key.item, revision: key.revision, fingerprint: key.fingerprint)
        }
        return result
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
            let client = host.pairingClient?()
            let keys = try pairingKeys(project, session: session)
            let saved = client.flatMap { client in
                (try? savedPairings(session.box))?.first {
                    $0.matches(client: client, directory: request.cwd, project: project) && $0.keys == keys
                }
            }
            var info = MCPConnectionInfo(id: identity, pid: pid, directory: request.cwd, project: project, client: client)
            var save: MCPTrust?
            if let saved {
                try Task.checkCancellation()
                info.trustID = saved.id
                attempt.trace.decide(.ruleReuse, at: now())
            } else {
                var prompt = CLIApprovalRequest(id: attempt.id, box: session.box, set: "", item: identity, variables: [],
                                                argv: [], cwd: request.cwd, highRisk: false, interpreter: false,
                                                source: "mcp_pair", sshKey: nil, afterUnlock: attempt.afterUnlock)
                prompt.project = project
                prompt.bridgePID = pid
                prompt.pairingClient = client
                prompt.pairingKeys = keys.mapValues(\.fingerprint)
                let decision = try await ask(prompt, host: host, attempt: &attempt)
                try Task.checkCancellation()
                _ = try key(session)
                guard pendingPairings[attempt.id] != nil, mcpPairs[id] == nil, !agentsPaused,
                      try pairingKeys(project, session: session) == keys else { throw CLIError.refused }
                switch decision {
                case .always:
                    guard let client, host.pairingClient?() == client else { throw CLIError.refused }
                    let rule = MCPTrust(id: UUID(), client: client, directory: request.cwd, project: project, keys: keys)
                    save = rule
                    info.trustID = rule.id
                case .once: break
                default: throw CLIError.refused
                }
            }
            info.fingerprints = keys.mapValues(\.fingerprint)
            attempt.tier = info.isSaved ? .always : .once
            let pair = MCPPairing(info: info, session: session, lease: id, approvedKeys: keys)
            try recordAgentEvent(.pair, pair: pair, request: attempt, saving: save)
            if !info.isSaved && !keys.isEmpty { singleSelections.insert(identity) }
            mcpPairs[id] = pair
            return pair
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }
}
