import Foundation

/// The signed bridge resolves the directory and reads the declaration, never the model.
public struct MCPProject: Codable, Equatable, Sendable {
    public let directoryID: String
    public let services: [String]
    public let keys: [String]

    var valid: Bool {
        let names = services + keys
        return !directoryID.isEmpty && directoryID.utf8.count <= 80 && (1...32).contains(names.count)
            && names.allSatisfy { $0 != "*" && AgentPolicy.displayable($0, limit: 128) }
    }
}

public struct MCPPairing: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let pid: Int32
    public let directory: String
    public let project: MCPProject
    public let expires: Date
    public let returnsOutput: Bool
    let session: Session
    let lease: UUID
    let deadline: ContinuousClock.Instant
}

enum AgentPolicy {
    static let lifetime: TimeInterval = 1800
    static let readLimit = 10

    static func displayable(_ value: String, limit: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= limit && !value.unicodeScalars.contains {
            $0.properties.generalCategory == .control || $0.properties.generalCategory == .format
                || $0.properties.generalCategory == .lineSeparator || $0.properties.generalCategory == .paragraphSeparator
        }
    }

    static func accepts(_ request: RunRequest) -> Bool {
        guard request.version == RunRequest.protocolVersion, request.source == "mcp", let project = request.project, project.valid,
              request.cwd.hasPrefix("/"), request.cwd != "/", displayable(request.cwd, limit: 2048),
              displayable(request.vault, limit: 256), request.vars == nil, request.set.isEmpty else { return false }
        switch request.op {
        case "lease", "describe": return request.argv.isEmpty && request.http == nil && request.sshKey == nil
        case "http":
            guard let call = request.http else { return false }
            return request.argv.isEmpty && request.sshKey == nil && project.services.contains(call.service) && HTTPGuard.validate(call)
        case "ssh":
            guard let key = request.sshKey, project.keys.contains(key), request.argv.count > 1,
                  let path = request.argv.first, ["/usr/bin/ssh", "/usr/bin/git"].contains(path) else { return false }
            return request.http == nil && request.argv.allSatisfy { !$0.contains("\0") }
        default: return false
        }
    }

    // Only an exact, parameter-free read can offer a bounded repeat grant.
    static func mayRepeat(_ call: HTTPCall, rule: HTTPService.Rule, highRisk: Bool) -> Bool {
        !highRisk && ["GET", "HEAD"].contains(call.method) && rule.method == call.method &&
            rule.path == call.path && !rule.path.hasSuffix("*") && call.body == nil &&
            (call.query ?? [:]).isEmpty && (call.headers ?? [:]).isEmpty
    }
}
