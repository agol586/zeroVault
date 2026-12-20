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
        let scope = AccessRevocationScope(
            grants: snapshot.map { Set($0.grants.filter { connection == nil || $0.connectionID == connection }.map(\.id)) },
            connections: Set(status.connections.filter { connection == nil || $0.id == connection }.map(\.id)),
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
