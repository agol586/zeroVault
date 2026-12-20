import Foundation

public enum EnvironmentSet {
    static func validName(_ name: String) -> Bool {
        name.wholeMatch(of: #/[A-Za-z_][A-Za-z_0-9]*/#) != nil
    }

    public static func parse(_ source: String) throws -> [String: String] {
        var values: [String: String] = [:]
        for line in source.components(separatedBy: .newlines) where !line.isEmpty && !line.hasPrefix("#") {
            // Split on the first ASCII byte even when the value starts with a combining mark.
            let bytes = line.utf8
            guard let separator = bytes.firstIndex(of: 61), !bytes.contains(0) else { throw AssetError.environment }
            let name = String(decoding: bytes[..<separator], as: UTF8.self)
            guard validName(name), values[name] == nil else { throw AssetError.environment }
            values[name] = String(decoding: bytes[bytes.index(after: separator)...], as: UTF8.self)
        }
        guard !values.isEmpty else { throw AssetError.environment }
        return values
    }

    static func variables(_ fields: [String: String]) -> [String: String] {
        fields.filter { !$0.key.hasPrefix(HTTPService.prefix) }
    }

    /// Public metadata only. Neither the editor summary nor the detail view needs the values.
    public struct Summary: Equatable, Sendable {
        public let names: [String]
        public let origin: String?
    }

    public static func summary(_ source: String) throws -> Summary {
        let fields = try parse(source)
        do {
            let service = try HTTPService.parse(fields)
            return Summary(names: variables(fields).keys.sorted(), origin: service?.origin)
        } catch { throw AssetError.httpService }
    }
}

/// Canonical CLI scope shared by approval, grant matching and Activity.
/// Only validated identifiers may be rendered as a delivery destination.
public enum CLIDeliveryField: Equatable, Sendable {
    case environment(source: String, target: String)
    case pipe(source: String, target: String)
    case clean

    public init?(_ field: String) {
        if field == "--clean-env" { self = .clean; return }
        if EnvironmentSet.validName(field) { self = .environment(source: field, target: field); return }
        guard let space = field.firstIndex(of: " "), let equal = field.firstIndex(of: "="), space < equal else { return nil }
        let left = String(field[field.index(after: space)..<equal])
        let right = String(field[field.index(after: equal)...])
        guard EnvironmentSet.validName(left), EnvironmentSet.validName(right) else { return nil }
        switch field[..<space] {
        case "--map": self = .environment(source: left, target: right)
        case "--file-var": self = .pipe(source: right, target: left)
        default: return nil
        }
    }

    var canonical: String {
        switch self {
        case .environment(let source, let target): source == target ? source : "--map " + source + "=" + target
        case .pipe(let source, let target): "--file-var " + target + "=" + source
        case .clean: "--clean-env"
        }
    }
}

/// Only identifiers cross the approval boundary. Normalize the effective destinations
/// once, before approval, so the audit and both grant tiers use the same scope.
struct CLIEnvironmentDelivery: Codable, Sendable {
    var renames: [String: String] = [:] // source -> environment name
    var files: [String: String] = [:]   // descriptor variable -> source
    var clean = false

    func resolve(_ selected: [String]?, fields: [String: String],
                 reserved: Set<String>) throws -> (scope: [String], values: [String: String]) {
        // With --file-var, omitted --vars requests no ordinary environment values.
        let plain = selected.map(Set.init) ?? (files.isEmpty ? Set(fields.keys) : [])
        let sources = plain.union(files.values)
        guard !sources.isEmpty, plain.count + files.count <= 256,
              sources.allSatisfy({ fields[$0] != nil }), plain.isSuperset(of: renames.keys),
              files.keys.allSatisfy(EnvironmentSet.validName) else { throw AssetError.environment }

        // Variable names cannot contain spaces, '=' or '-'. These canonical CLI
        // arguments distinguish direct, renamed and pipe delivery without values.
        var destinations = Set(files.keys)
        var scope = files.map { CLIDeliveryField.pipe(source: $0.value, target: $0.key).canonical }
        for source in plain {
            let target = renames[source] ?? source
            guard EnvironmentSet.validName(target), destinations.insert(target).inserted else {
                throw AssetError.environment
            }
            scope.append(CLIDeliveryField.environment(source: source, target: target).canonical)
        }
        if clean { scope.append(CLIDeliveryField.clean.canonical) }
        guard scope.count <= 256, destinations.isDisjoint(with: reserved) else { throw AssetError.environment }
        return (scope.sorted(), fields.filter { sources.contains($0.key) })
    }
}

#if os(macOS)
extension VaultStore {
    public enum ProjectDeclarationError: Error {
        case stale, name, key, variables, restricted
    }

    /// TOML basic strings and arrays of validated single-line names share JSON's quoting rules.
    public static func cliProjectDeclaration(for revision: Revision, vault: String, heads: [Revision], mcp: Bool = false) throws -> String {
        guard let entry = revision.value, heads.filter({ $0.item == revision.item }) == [revision] else {
            throw ProjectDeclarationError.stale
        }
        let candidates = unconflicted(heads).filter { $0.value?.kind == entry.kind }
        guard candidates.named[entry.title]?.id == revision.id else { throw ProjectDeclarationError.name }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        func quoted<T: Encodable>(_ value: T) throws -> String {
            String(decoding: try encoder.encode(value), as: UTF8.self)
        }
        guard AgentPolicy.scopeName(vault) else { throw ProjectDeclarationError.name }
        if mcp && (entry.title == "*" || !AgentPolicy.scopeName(entry.title, limit: 128)) {
            throw ProjectDeclarationError.name
        }
        let box = try quoted(vault)
        let name = try quoted(entry.title)
        let fields: String
        switch entry.kind {
        case .ssh:
            guard sshScopes(candidates)[entry.title]?.first?.revision == revision.id else {
                throw ProjectDeclarationError.key
            }
            fields = "ssh_key = [\(name)]"
        case .environment:
            guard !entry.isHTTPOnly else { throw ProjectDeclarationError.restricted }
            guard let names = try? EnvironmentSet.summary(entry.secret).names, !names.isEmpty,
                  names.allSatisfy({ $0.utf8.count <= 256 }) else {
                throw ProjectDeclarationError.variables
            }
            guard names.count <= 256, !mcp || !names.contains(where: MCPExecution.protected) else {
                throw ProjectDeclarationError.variables
            }
            fields = mcp ? "[mcp.credentials]\n\(name) = \(try quoted(names))"
                         : "set = \(name)\nvars = \(try quoted(names))"
        default: throw ProjectDeclarationError.stale
        }
        let text = "vault = \(box)\n\(fields)\n"
        guard text.utf8.count <= 65536 else { throw ProjectDeclarationError.variables }
        return text
    }
}
#endif
