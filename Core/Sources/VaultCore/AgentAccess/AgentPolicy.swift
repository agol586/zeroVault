import Foundation

/// The signed bridge resolves the directory and reads the declaration, never the model.
public struct MCPProject: Codable, Equatable, Sendable {
    public let directoryID: String
    public let keys: [String]

    public var credentials: [String: [String]]?
    public var clean: Bool?

    var valid: Bool {
        let sets = credentials ?? [:]
        let names = keys + sets.keys
        guard sets.values.allSatisfy({ variables in
            (1...256).contains(variables.count) && Set(variables).count == variables.count &&
                variables.allSatisfy { $0.utf8.count <= 256 && EnvironmentSet.validName($0) }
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
    public internal(set) var client: String?
    public internal(set) var trustID: UUID?
    public internal(set) var fingerprints: [String: String] = [:]
    public var isSaved: Bool { trustID != nil }
    public var offline: Bool { pid == 0 }
}

struct MCPTrust: Codable, Equatable, Sendable {
    struct Key: Codable, Equatable, Sendable {
        let item: UUID
        let revision: UUID
        let fingerprint: String
    }
    let id: UUID
    let client: String
    let directory: String
    let project: MCPProject
    let keys: [String: Key]

    func matches(client: String, directory: String, project: MCPProject) -> Bool {
        self.client == client && self.directory.utf8.elementsEqual(directory.utf8) && self.project == project
    }

    var offlineInfo: MCPConnectionInfo {
        MCPConnectionInfo(id: id, pid: 0, directory: directory, project: project, client: client, trustID: id,
                          fingerprints: keys.mapValues(\.fingerprint))
    }
}

struct MCPPairing: Identifiable, Equatable, Sendable {
    let info: MCPConnectionInfo
    var id: UUID { info.id }
    let session: Session
    let lease: UUID
    var approvedKeys: [String: MCPTrust.Key] = [:]

    func matchesScope(of request: RunRequest) -> Bool {
        request.op != "lease" && request.lease.flatMap(UUID.init(uuidString:)) == lease
            && VaultName.key(request.vault) == VaultName.key(session.box.name)
            && info.project == request.project && info.directory.utf8.elementsEqual(request.cwd.utf8)
    }
}

enum AgentPolicy {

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
            guard let plan = request.execution,
                  let path = request.argv.first, path.hasPrefix("/"), displayable(path, limit: 1024),
                  request.argv.allSatisfy({ !$0.contains("\0") }) else { return false }
            if let key = request.sshKey {
                guard project.keys.contains(key), isAllowedSSHExecutable(path), request.argv.count > 1 else { return false }
            }
            return plan.valid(for: project)
        case "lease", "describe": return request.argv.isEmpty && request.sshKey == nil
        case "ssh":
            guard let key = request.sshKey, project.keys.contains(key), request.argv.count > 1,
                  let path = request.argv.first, isAllowedSSHExecutable(path) else { return false }
            return request.argv.allSatisfy { !$0.contains("\0") }
        default: return false
        }
    }
}

/// Encode the original value once per output format. ICU handles Unicode
/// escape sequences, including surrogate pairs, without editing JSON fields.
enum AccessJSON {
    private static let preview = StringTransform(#"[[[:Cc:][:Cf:][:Zl:][:Zp:]]-[\t\r\n]] Any-Hex/Java"#)

    static func approval(_ value: some Encodable) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let json = String(decoding: try encoder.encode(value), as: UTF8.self)
        guard let text = json.applyingTransform(preview, reverse: false) else { throw AssetError.environment }
        return text
    }
}
