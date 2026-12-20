import Foundation

/// Only an explicit user action can produce a denial decision.
public enum ApprovalError: Error {
    case denied, queueFull
}

/// Milestones within one local audit event. IDs are for correlation only, never credentials.
public struct AccessTrace: Codable, Equatable, Sendable {
    public enum Decision: String, Codable, Sendable {
        case approved, denied, sessionReuse, ruleReuse, scope, revoked, paused
    }

    public let started: Date
    public private(set) var decision: Decision?
    public private(set) var decided: Date?
    public internal(set) var directoryID: String?
    public internal(set) var grantID: UUID?
    public internal(set) var connectionID: UUID?
    public internal(set) var bridgePID: Int32?
    /// HTTP uses the audit event's cwd for the service origin.
    public internal(set) var projectDirectory: String?
    /// A selection may produce zero or more independently approved SSH signatures.
    public internal(set) var sshSelectionID: UUID?
    public internal(set) var sshItem: UUID?
    public internal(set) var sshFingerprint: String?
    public internal(set) var redact: Bool?
    public internal(set) var exitCode: Int?
    public internal(set) var httpStatus: Int?
    public internal(set) var outputWithheld: Bool?
    public internal(set) var returnsOutput: Bool?

    mutating func attach(_ pair: MCPPairing) {
        connectionID = pair.id
        bridgePID = pair.info.pid
    }

    mutating func decide(_ value: Decision, at time: Date, grant: UUID? = nil) {
        decision = value
        decided = time
        grantID = grant
    }
}

/// A management view may still offer verified session grants for revocation.
public struct GrantSnapshot: Sendable, Equatable {
    public let grants: [ActiveGrant]
    public let rulesUnavailable: Bool
}

/// A live permission, projected without entry values, session handles or MCP leases.
public struct ActiveGrant: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let item: UUID
    public let title: String
    public let scope: [String]
    public let location: String
    public let directoryID: String?
    public let sshKey: String?
    public let expires: Date?
    public let connection: MCPConnectionInfo?
    public var connectionID: UUID? { connection?.id }
    public let remainingReads: Int?
    /// The command that requested the grant. Other commands can reuse the same CLI scope.
    public let originalCommand: String?
    /// Escaped argv for a live MCP grant only. Never written to the audit log or rules.
    public internal(set) var commandPreview: String? = nil
    public let redact: Bool?
}
