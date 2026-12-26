import Foundation

/// The objects shown when opening the confirmation sheet. Compare identifiers,
/// not counts: a new grant may replace an expired one while the sheet is open.
public struct AccessRevocationScope: Equatable, Sendable {
    public let grants: Set<UUID>?
    public let connections: Set<UUID>?
    public let rulesUnavailable: Bool

    public init(grants: Set<UUID>?, connections: Set<UUID>?, rulesUnavailable: Bool) {
        self.grants = grants
        self.connections = connections
        self.rulesUnavailable = rulesUnavailable
    }
}

extension VaultStore {
    /// Validation and mutation must share a single actor turn. A damaged rule
    /// log must not prevent explicitly confirmed bulk removal or disconnect.
    public func revokeConfirmed(_ expected: AccessRevocationScope, connection: UUID?, session: Session) throws -> Bool {
        let snapshot = try? grantSnapshot(session)
        let status = try mcpStatus(session)
        let ids = connection.map { status.relatedIDs($0) }
        let scope = AccessRevocationScope(
            grants: snapshot.map { Set($0.grants.filter { ids == nil || $0.connectionID.map { ids?.contains($0) == true } == true }.map(\.id)) },
            connections: Set(status.connections.filter { ids?.contains($0.id) ?? true }.map(\.id)),
            rulesUnavailable: connection == nil && snapshot?.rulesUnavailable == true)
        guard expected == scope else { return false }
        if let connection {
            guard scope.connections?.contains(connection) == true else { return false }
            try revokeMCP(connection, session: session)
        } else {
            try revokeAllCLIAuthorizations(session)
        }
        return true
    }
}

/// The confirmation shows counts only. A replacement connection with the same
/// client and directory must still invalidate the previous confirmation.
public struct MCPPauseScope: Equatable, Sendable {
    fileprivate let connections: Set<UUID>
    fileprivate let pending: Set<UUID>
    fileprivate let grants: Set<UUID>

    public var connectionCount: Int { connections.count }
    public var pendingCount: Int { pending.count }
    public var grantCount: Int { grants.count }
}

extension VaultStore {
    public func mcpPauseScope(_ session: Session) throws -> MCPPauseScope {
        _ = try key(session)
        guard !agentsPaused else { throw CLIError.refused }
        return MCPPauseScope(connections: Set(mcpPairs.values.map(\.id)),
                             pending: Set(pendingPairings.keys),
                             grants: Set(cliGrants.values.joined().compactMap { $0.lease == nil ? nil : $0.id }))
    }

    public func pauseConfirmed(_ expected: MCPPauseScope, session: Session) throws -> Bool {
        guard try mcpPauseScope(session) == expected else { return false }
        try setAgentsPaused(true, session: session)
        return true
    }

    public func revokeConfirmed(_ grant: ActiveGrant, session: Session) throws -> Bool {
        guard try grantSnapshot(session).grants.contains(grant) else { return false }
        try revokeGrant(grant.id, session: session)
        return true
    }
}
