import Foundation

/// The signed bridge resolves the directory and reads the declaration, never the model.
public struct MCPProject: Codable, Equatable, Sendable {
    public let directoryID: String
    public let services: [String]
    public let keys: [String]

    public var credentials: [String: [String]]?
    public var clean: Bool?

    var valid: Bool {
        let sets = credentials ?? [:]
        let names = services + keys + sets.keys
        guard sets.values.allSatisfy({ variables in
            (1...256).contains(variables.count) && Set(variables).count == variables.count &&
                variables.allSatisfy { $0.utf8.count <= 256 && EnvironmentSet.validName($0) && !$0.hasPrefix(HTTPService.prefix) }
        }) else { return false }
        return !directoryID.isEmpty && directoryID.utf8.count <= 80 && (1...32).contains(names.count)
            && names.allSatisfy { $0 != "*" && AgentPolicy.scopeName($0, limit: 128) }
    }
}

/// The UI can identify and revoke a connection without receiving a lease or session.
public struct MCPConnectionInfo: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let pid: Int32
    public let directory: String
    public let project: MCPProject
    public let expires: Date
    public let returnsOutput: Bool
}

struct MCPPairing: Identifiable, Equatable, Sendable {
    let info: MCPConnectionInfo
    var id: UUID { info.id }
    let session: Session
    let lease: UUID
    let deadline: ContinuousClock.Instant

    func matchesScope(of request: RunRequest) -> Bool {
        request.op != "lease" && request.lease.flatMap(UUID.init(uuidString:)) == lease
            && VaultName.key(request.vault) == VaultName.key(session.box.name)
            && info.project == request.project && info.directory.utf8.elementsEqual(request.cwd.utf8)
    }
}

enum AgentPolicy {
    static let lifetime: TimeInterval = 1800
    static let readLimit = 10

    static let nonPrinting = CharacterSet.controlCharacters.union(.newlines)

    static func displayable(_ value: String, limit: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= limit && value.rangeOfCharacter(from: nonPrinting) == nil
    }

    static func scopeName(_ value: String, limit: Int = 256) -> Bool {
        displayable(value, limit: limit) && !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    static func isAllowedSSHExecutable(_ path: String) -> Bool {
        if ["/usr/bin/ssh", "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"].contains(path) {
            return true
        }
        let suffix = "/bin/git"
        for prefix in ["/opt/homebrew/Cellar/git/", "/usr/local/Cellar/git/"] where path.hasPrefix(prefix) {
            guard path.hasSuffix(suffix) else { return false }
            let version = String(path.dropFirst(prefix.count).dropLast(suffix.count))
            return version != "." && version != ".." && !version.unicodeScalars.contains("/")
                && scopeName(version, limit: 255)
        }
        return false
    }

    static func accepts(_ request: RunRequest) -> Bool {
        guard request.version == RunRequest.protocolVersion, request.source == "mcp", request.directoryID == nil, request.delivery == nil, let project = request.project, project.valid,
              request.cwd.hasPrefix("/"), request.cwd != "/", displayable(request.cwd, limit: 2048),
              scopeName(request.vault), request.vars == nil, request.redact == nil, request.set.isEmpty else { return false }
        guard (request.op == "execute") == (request.execution != nil) else { return false }
        switch request.op {
        case "execute":
            guard let plan = request.execution, request.http == nil,
                  let path = request.argv.first, path.hasPrefix("/"), displayable(path, limit: 1024),
                  request.argv.allSatisfy({ !$0.contains("\0") }) else { return false }
            if let key = request.sshKey {
                guard project.keys.contains(key), isAllowedSSHExecutable(path), request.argv.count > 1 else { return false }
            }
            return plan.valid(for: project)
        case "lease", "describe": return request.argv.isEmpty && request.http == nil && request.sshKey == nil
        case "http":
            guard let call = request.http else { return false }
            return request.argv.isEmpty && request.sshKey == nil && project.services.contains(call.service) && HTTPGuard.validate(call)
        case "ssh":
            guard let key = request.sshKey, project.keys.contains(key), request.argv.count > 1,
                  let path = request.argv.first, isAllowedSSHExecutable(path) else { return false }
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

/// Encode the original value once per output format. ICU handles Unicode
/// escape sequences, including surrogate pairs, without editing JSON fields.
enum AccessJSON {
    // Preserve structural whitespace emitted by the pretty printer.
    private static let preview = StringTransform(#"[[[:Cc:][:Cf:][:Zl:][:Zp:]]-[\t\r\n]] Any-Hex/Java"#)
    // Match the HTML/JavaScript-safe JSON profile used by Go's encoding/json.
    private static let web = StringTransform(#"[\<\>\&[:Zl:][:Zp:]]; Any-Hex/Java; Lower"#)

    static func approval(_ value: some Encodable, pretty: Bool = false) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        if pretty { encoder.outputFormatting.insert(.prettyPrinted) }
        let json = String(decoding: try encoder.encode(value), as: UTF8.self)
        guard let text = json.applyingTransform(preview, reverse: false) else { throw AssetError.environment }
        return text
    }

    static func credentialForms(_ value: String) throws -> Set<String> {
        let encoder = JSONEncoder()
        var forms = Set<String>()
        for format in [JSONEncoder.OutputFormatting.withoutEscapingSlashes, []] {
            encoder.outputFormatting = format
            let quoted = try encoder.encode(value)
            let content = String(decoding: quoted.dropFirst().dropLast(), as: UTF8.self)
            guard let safe = content.applyingTransform(web, reverse: false) else { throw AssetError.environment }
            forms.insert(content)
            forms.insert(safe)
        }
        return forms
    }
}
