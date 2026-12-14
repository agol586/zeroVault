import CryptoKit
import Foundation
import LocalAuthentication

public enum CLIApprovalDecision: String, Codable, Sendable { case deny, once, session, always, pairStatus, pairOutput }
public enum CLIGrantTier: String, Codable, Sendable { case once, session, always }

public enum CLIError: LocalizedError {
    case refused, timedOut, httpOnly, rateLimited

    public var errorDescription: String? {
        switch self {
        case .refused: "已拒绝 zv 的环境变量请求。"
        case .timedOut: "zv 的环境变量请求已超时。"
        case .httpOnly: "该条目仅限 API 代理，不能交付明文变量。"
        case .rateLimited: "请求过于频繁，请稍后再试。"
        }
    }
}

/// Shown while the target box is locked. It carries no secret and no variable names.
public struct CLIUnlockRequest: Sendable {
    public let source: String
    public let vault: String
    public let set: String
    public let argv0: String
    public let cwd: String
}

public struct CLIApprovalRequest: Identifiable, Sendable {
    public let id: UUID
    public let box: Box
    public let set: String
    public let item: UUID
    public let variables: [String]
    public let argv: [String]
    public let cwd: String
    public let highRisk: Bool
    public let interpreter: Bool
    /// `zv` or `mcp`.
    public let source: String
    public let sshKey: String?
    /// `METHOD https://host/path` for an `http_request`, without the query. Nil for environment releases.
    public let http: String?
    /// The box was unlocked on behalf of this request, so standing rules were not consulted.
    public let afterUnlock: Bool
    public var project: MCPProject?
    public var bridgePID: Int32?
    public var connection: MCPPairing?
    public var requestPreview: String?
    public var repeatableRead = false
    public var allowsSession: Bool { source == "zv" || repeatableRead }
    public var allowsAlways: Bool { !highRisk && source == "zv" }
}

/// The host owns the user interface. The store owns every decision about secrets and authorization.
public struct CLIHost: Sendable {
    public var session: @Sendable () async -> Session?
    public var unlock: @Sendable (CLIUnlockRequest) async throws -> Session
    public var approve: @Sendable (CLIApprovalRequest) async throws -> CLIApprovalDecision

    public init(session: @escaping @Sendable () async -> Session?,
                unlock: @escaping @Sendable (CLIUnlockRequest) async throws -> Session,
                approve: @escaping @Sendable (CLIApprovalRequest) async throws -> CLIApprovalDecision) {
        self.session = session
        self.unlock = unlock
        self.approve = approve
    }
}

/// An Always rule binds one entry revision, one variable subset and one working directory.
public struct CLIRule: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let item: UUID
    public let revision: UUID
    public let title: String
    public let variables: [String]
    public let cwd: String
    public let argv0: String
    public let interpreter: Bool
    public let created: Date
    public let source: String
    public let sshKey: String?
}

public struct CLIAuditEvent: Codable, Equatable, Identifiable, Sendable {
    public enum Result: String, Codable, Sendable {
        case released, denied, cancelled, timedOut, locked, changed, authenticationFailed, failed

        init(error: Error) {
            switch error {
            case CLIError.refused, CLIError.httpOnly, CLIError.rateLimited: self = .denied
            case CLIError.timedOut: self = .timedOut
            case is CancellationError, VaultError.locked: self = .cancelled
            case let error as LAError:
                switch error.code {
                case .userCancel, .systemCancel, .appCancel: self = .cancelled
                default: self = .authenticationFailed
                }
            case VaultError.changed: self = .changed
            case VaultError.authentication, VaultError.deviceRequired: self = .authenticationFailed
            default: self = .failed
            }
        }
    }

    public let id: UUID
    public let time: Date
    public let source: String
    public let result: Result
    public let tier: CLIGrantTier?
    public let box: UUID
    public let item: UUID?
    public let variables: [String]
    public let argv0: String
    public let cwd: String
}

struct CLISessionGrant {
    let revision: UUID
    let variables: [String]
    let cwd: String
    let expires: Date
    let source: String
    let sshKey: String?
    /// MCP grants live and die with their lease.
    let lease: UUID?
    var uses = 0
}

/// Names only. Never contains a secret value.
public struct CLICapabilities: Codable, Equatable, Sendable {
    public struct SetNames: Codable, Equatable, Sendable { public let name: String; public let variables: [String] }
    public struct SSHKeyName: Codable, Equatable, Sendable { public let name: String; public let description: String }
    /// An `http_request` upstream: its origin and the `METHOD /path` rules it allows. Never the credential.
    public struct ServiceName: Codable, Equatable, Sendable { public let name: String; public let base: String; public let allow: [String] }
    public let sets: [SetNames]
    public let sshKeys: [SSHKeyName]
    public let services: [ServiceName]
    enum CodingKeys: String, CodingKey { case sets, sshKeys = "ssh_keys", services }
}

private struct CLILog<Element: Codable>: Codable {
    var version = 1
    var items: [Element] = []
}

extension Entry {
    public static let highRiskTags = ["production", "high-risk"]
    /// Entries tagged for production or high risk can never receive a standing grant.
    public var isHighRisk: Bool { Self.highRiskTags.contains { hasTag($0) } }
    /// Entries tagged `http-only` are reachable only through `http_request`, never as plaintext variables.
    public static let httpOnlyTag = "http-only"
    public var isHTTPOnly: Bool { hasTag(Self.httpOnlyTag) }
}

extension VaultStore {
    static let cliAuditLimit = 200
    static let cliRuleLimit = 64
    static let cliSessionTTL: TimeInterval = 600
    private static let interpreters: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "env", "sudo", "xargs", "awk", "osascript",
        "node", "deno", "bun", "npx", "ruby", "perl", "php", "lua", "java", "python", "tclsh", "make"
    ]

    public nonisolated static func isInterpreter(_ executable: String) -> Bool {
        let name = (executable as NSString).lastPathComponent.lowercased()
        return interpreters.contains(name) || name.hasPrefix("python") || name.hasPrefix("pypy")
    }

    // MARK: Management

    public func cliRules(_ session: Session) throws -> [CLIRule] {
        let revisions = Set(try usable(.environment, session).map(\.id))
        return try readCLIRules(Database(url(session.box.name)), box: session.box).items.filter { rule in
            rule.source == "zv" && revisions.contains(rule.revision)
        }
    }

    public func revokeCLIRule(_ id: UUID, session: Session) throws {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        _ = try readHeader(db, box: session.box)
        try db.transaction {
            var log = try readCLIRules(db, box: session.box)
            log.items.removeAll { $0.id == id }
            try writeCLI(log, table: "cli_rules", domain: "cli-rules/1/", db: db, box: session.box)
        }
    }

    /// Revokes every standing rule and every session grant for the box.
    public func revokeAllCLIAuthorizations(_ session: Session) throws {
        _ = try key(session)
        cliGrants.removeValue(forKey: session)
        endAgentSessions(for: session.box)
        let db = try Database(url(session.box.name))
        _ = try readHeader(db, box: session.box)
        try db.transaction {
            try writeCLI(CLILog<CLIRule>(), table: "cli_rules", domain: "cli-rules/1/", db: db, box: session.box)
        }
    }

    public func cliAudit(_ session: Session) throws -> [CLIAuditEvent] {
        _ = try key(session)
        return try readCLIAudit(Database(url(session.box.name)), box: session.box).items
    }

    // MARK: Encrypted state

    private func cliKey(_ box: Box, _ domain: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: directoryKey, info: Data((domain + box.id.uuidString).utf8), outputByteCount: 32)
    }

    private func readCLI<T: Codable>(_ type: T.Type, table: String, domain: String, db: Database, box: Box) throws -> CLILog<T> {
        guard let sealed = try db.localBlob(table) else { return CLILog() }
        let log = try JSONDecoder().decode(CLILog<T>.self, from: Cipher.open(sealed, key: cliKey(box, domain), domain: domain + box.id.uuidString))
        guard log.version == 1 else { throw VaultError.version }
        return log
    }

    private func writeCLI<T: Codable>(_ log: CLILog<T>, table: String, domain: String, db: Database, box: Box) throws {
        try db.setLocalBlob(table, Cipher.seal(JSONEncoder().encode(log), key: cliKey(box, domain), domain: domain + box.id.uuidString))
    }

    private func readCLIRules(_ db: Database, box: Box) throws -> CLILog<CLIRule> {
        try readCLI(CLIRule.self, table: "cli_rules", domain: "cli-rules/1/", db: db, box: box)
    }

    private func readCLIAudit(_ db: Database, box: Box) throws -> CLILog<CLIAuditEvent> {
        try readCLI(CLIAuditEvent.self, table: "cli_audit", domain: "cli-audit/1/", db: db, box: box)
    }

    private func recordCLI(_ event: CLIAuditEvent, box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try readCLIAudit(db, box: box)
            log.items = [event] + log.items.prefix(Self.cliAuditLimit - 1)
            try writeCLI(log, table: "cli_audit", domain: "cli-audit/1/", db: db, box: box)
        }
    }

    private func saveCLIRule(_ rule: CLIRule, box: Box, currentRevisions: Set<UUID>) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try readCLIRules(db, box: box)
            log.items.removeAll { existing in
                guard existing.source == "zv", currentRevisions.contains(existing.revision) else { return true }
                return existing.item == rule.item && existing.variables == rule.variables && existing.cwd == rule.cwd
                    && existing.sshKey == rule.sshKey
            }
            guard log.items.count < Self.cliRuleLimit else { throw VaultError.invalid }
            log.items.append(rule)
            try writeCLI(log, table: "cli_rules", domain: "cli-rules/1/", db: db, box: box)
        }
    }

    // MARK: Release

    struct Attempt {
        var box: Box?
        var item: UUID?
        var variables: [String]
        var tier: CLIGrantTier?
        let argv0: String
        var cwd: String
        var source = "zv"
        var afterUnlock = false
    }

    private static func displayable(_ text: String, limit: Int = 1024) -> String {
        let clean = String(String.UnicodeScalarView(text.unicodeScalars.map {
            $0.properties.generalCategory == .control ? "?" : $0
        }))
        return clean.utf8.count <= limit ? clean : String(decoding: clean.utf8.prefix(limit), as: UTF8.self)
    }

    private func event(_ attempt: Attempt, box: Box, _ result: CLIAuditEvent.Result) -> CLIAuditEvent {
        CLIAuditEvent(id: UUID(), time: now(), source: attempt.source, result: result, tier: attempt.tier, box: box.id,
                      item: attempt.item, variables: Array(attempt.variables.prefix(256)),
                      argv0: attempt.argv0, cwd: attempt.cwd)
    }

    private func grantIndex(_ session: Session, revision: UUID, scope: CLIScope) -> Int? {
        let now = now()
        return cliGrants[session]?.firstIndex {
            $0.revision == revision && $0.variables == scope.names && $0.cwd == scope.cwd
                && $0.source == scope.source && $0.sshKey == scope.sshKey
                && $0.lease == (scope.source == "zv" ? nil : scope.lease) && $0.expires > now
                && (scope.source == "zv" || $0.uses < AgentPolicy.readLimit)
        }
    }

    func recordAgentEvent(_ action: String, pair: MCPPairing) throws {
        let attempt = Attempt(box: pair.session.box, item: nil, variables: [action], tier: nil,
                              argv0: String(pair.id.uuidString.prefix(8)), cwd: pair.directory, source: "mcp_pair")
        try recordCLI(event(attempt, box: pair.session.box, .released), box: pair.session.box)
    }

    func attemptSession(_ vault: String, set: String = "", host: CLIHost, attempt: inout Attempt) async throws -> Session {
        var session = await host.session()
        if let current = session, (try? key(current)) == nil { session = nil }
        if session == nil {
            attempt.afterUnlock = true
            session = try await host.unlock(CLIUnlockRequest(source: attempt.source, vault: vault, set: set,
                                                             argv0: attempt.argv0, cwd: attempt.cwd))
        }
        guard let session, VaultName.key(vault) == VaultName.key(session.box.name) else { throw AssetError.environment }
        _ = try key(session)
        attempt.box = session.box
        return session
    }

    /// Metadata only: names of sets, variables and SSH keys. Needs an unlocked box but no approval, and releases no value.
    public func describeCapabilities(vault: String, set: String?, source: String = "zv", cwd: String = "", connection: MCPPairing? = nil, host: CLIHost) async throws -> CLICapabilities {
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil,
                              argv0: source == "mcp" ? "list_capabilities" : "zv vars",
                              cwd: Self.displayable(cwd), source: source == "mcp" ? "mcp" : "zv")
        let session = try await attemptSession(vault, set: set ?? "", host: host, attempt: &attempt)
        let heads = try heads(session)
        if source == "mcp" {
            guard let connection, connection.session == session, connection.directory == cwd, isActiveMCP(connection) else { throw CLIError.refused }
        }
        let environments = try usable(.environment, session).compactMap { revision -> (Entry, [String:String])? in
            guard let entry = revision.value else { return nil }
            return (entry, try EnvironmentSet.parse(entry.secret))
        }
        let sets = environments.compactMap { entry, fields -> CLICapabilities.SetNames? in
            let names = fields.keys.filter { !$0.hasPrefix(HTTPService.prefix) }.sorted()
            guard !entry.isHTTPOnly, !names.isEmpty, set == nil || set == "" || entry.title == set else { return nil }
            return .init(name: entry.title, variables: names)
        }.sorted { $0.name < $1.name }
        let services = environments.compactMap { entry, fields -> CLICapabilities.ServiceName? in
            guard let service = try? HTTPService.parse(fields) else { return nil }
            return .init(name: entry.title, base: service.origin, allow: service.allow.map(\.text))
        }.sorted { $0.name < $1.name }
        let keys = try Self.sshAgentIdentities(heads, includeComments: false).compactMap { identity -> CLICapabilities.SSHKeyName? in
            guard !identity.certificate, let entry = heads.first(where: { $0.item == identity.item })?.value else { return nil }
            return .init(name: entry.title, description: identity.algorithm + " " + identity.fingerprint)
        }.sorted { $0.name < $1.name }
        if source == "mcp", let connection {
            try recordAgentEvent("capabilities", pair: connection)
            return CLICapabilities(sets: [], sshKeys: keys.filter { connection.project.keys.contains($0.name) },
                                  services: services.filter { connection.project.services.contains($0.name) })
        }
        return CLICapabilities(sets: sets, sshKeys: keys, services: services)
    }

    /// Resolves the one SSH key a scoped agent socket may expose, after unlocking on demand. The audit record is fail-closed.
    public func prepareSSHScope(_ request: RunRequest, host: CLIHost) async throws -> Set<Data> {
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil,
                              argv0: Self.displayable(request.argv.first ?? "ssh"), cwd: Self.displayable(request.cwd),
                              source: request.source == "mcp" ? "mcp_ssh" : "zv_ssh")
        do {
            guard request.op == "ssh", request.isCLI || AgentPolicy.accepts(request),
                  let name = request.sshKey, !name.isEmpty else { throw AssetError.environment }
            let session = try await attemptSession(request.vault, host: host, attempt: &attempt)
            let heads = try heads(session)
            let blobs = try Self.sshAgentIdentities(heads, includeComments: false).filter { identity in
                heads.first(where: { $0.item == identity.item })?.value?.title == name
            }
            guard !blobs.isEmpty, Set(blobs.map(\.item)).count == 1 else { throw AssetError.environment }
            attempt.item = blobs[0].item
            if request.source == "mcp" {
                let pair = try pairing(request, session: session)
                var approval = CLIApprovalRequest(id: UUID(), box: session.box, set: "", item: blobs[0].item, variables: [],
                    argv: request.argv, cwd: request.cwd, highRisk: false, interpreter: false, source: "mcp_ssh",
                    sshKey: name, http: nil, afterUnlock: attempt.afterUnlock)
                approval.connection = pair
                guard try await host.approve(approval) == .once, isActiveMCP(pair),
                      try self.heads(session).filter({ $0.item == blobs[0].item }) == heads.filter({ $0.item == blobs[0].item })
                else { throw CLIError.refused }
                try Task.checkCancellation()
            }
            attempt.tier = .once
            try recordCLI(event(attempt, box: session.box, .released), box: session.box)
            return Set(blobs.map(\.blob))
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    public func releaseEnvironment(_ request: RunRequest, host: CLIHost) async throws -> [String:String] {
        var attempt = Attempt(box: nil, item: nil, variables: Self.requestedNames(request),
                              tier: nil, argv0: Self.displayable(request.argv.first ?? ""),
                              cwd: Self.displayable(request.cwd), source: request.source == "mcp" ? "mcp" : "zv")
        do { return try await release(request, host: host, attempt: &attempt) }
        catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    private static func requestedNames(_ request: RunRequest) -> [String] {
        Array(Set((request.vars ?? []).map { displayable($0, limit: 128) })).sorted().prefix(256).map { $0 }
    }

    private func release(_ request: RunRequest, host: CLIHost, attempt: inout Attempt) async throws -> [String:String] {
        guard request.isCLI, request.op == "run" else { throw CLIError.refused }
        guard request.sshKey.map({ !$0.isEmpty && $0.utf8.count <= 256 && !$0.contains("\0") }) ?? true,
              let executable = request.argv.first, executable.hasPrefix("/"),
              request.cwd.hasPrefix("/"), !request.argv.contains(where: { $0.contains("\0") }),
              !request.cwd.contains("\0"), (request.vars?.count ?? 0) <= 256,
              (request.vars ?? []).allSatisfy({ $0.range(of: #"^[A-Za-z_][A-Za-z_0-9]*$"#, options: .regularExpression) != nil })
        else { throw AssetError.environment }
        let session = try await attemptSession(request.vault, set: request.set, host: host, attempt: &attempt)
        let entries = try usable(.environment, session).filter { $0.value?.title == request.set }
        guard entries.count == 1, let selected = entries.first, let entry = selected.value else { throw VaultError.invalid }
        attempt.item = selected.item
        guard !entry.isHTTPOnly else { throw CLIError.httpOnly }
        let fields = try EnvironmentSet.parse(entry.secret).filter { !$0.key.hasPrefix(HTTPService.prefix) }
        let names = request.vars.map { Array(Set($0)).sorted() } ?? fields.keys.sorted()
        guard !names.isEmpty, names.allSatisfy({ fields[$0] != nil }) else { throw AssetError.environment }
        attempt.variables = names
        let values = fields.filter { names.contains($0.key) }
        guard try JSONEncoder().encode(["values": values]).count <= 1_048_576 else { throw AssetError.environment }

        let source = attempt.source, sshKey = request.sshKey
        let cwd = request.cwd, item = selected.item, executableIsInterpreter = Self.isInterpreter(executable)
        let args = String(decoding: try JSONEncoder().encode(request.argv), as: UTF8.self)
        let prompt = [
            promptText("允许 zv 运行 %@？", args), promptText("目录：%@", cwd), promptText("保险箱：%@", session.box.name),
            promptText("来源：%@", "zv"), sshKey.map { promptText("SSH 密钥：%@", $0) },
            promptText("变量集：%@", entry.title), promptText("变量：%@", names.joined(separator: ", "))
        ].compactMap { $0 }.joined(separator: "\n")
        let scope = CLIScope(item: item, names: names, cwd: cwd, source: source, sshKey: sshKey, lease: nil)
        let approval = CLIApprovalRequest(id: UUID(), box: session.box, set: entry.title, item: item, variables: names,
                                          argv: request.argv, cwd: cwd, highRisk: entry.isHighRisk,
                                          interpreter: executableIsInterpreter, source: source, sshKey: sshKey, http: nil,
                                          afterUnlock: attempt.afterUnlock)
        let (tier, ruleID) = try await authorize(session, selected: selected, scope: scope, approval: approval, prompt: prompt,
                                                 argv0: attempt.argv0, host: host)
        attempt.tier = tier
        try confirm(session, selected: selected, scope: scope, tier: tier, ruleID: ruleID)
        try recordCLI(event(attempt, box: session.box, .released), box: session.box)
        return values
    }

    /// Everything a standing rule or Session grant is bound to.
    private struct CLIScope {
        let item: UUID
        let names: [String]
        let cwd: String
        let source: String
        let sshKey: String?
        let lease: UUID?
    }

    /// Standing rule, live Session grant, or an approval from the host followed by the system prompt.
    private func authorize(_ session: Session, selected: Revision, scope: CLIScope, approval: CLIApprovalRequest, prompt: String,
                           argv0: String, host: CLIHost) async throws -> (CLIGrantTier, UUID?) {
        guard let entry = selected.value else { throw VaultError.invalid }
        let item = scope.item, names = scope.names, cwd = scope.cwd, source = scope.source, sshKey = scope.sshKey, lease = scope.lease
        let leaseActive = approval.connection.map(isActiveMCP) ?? false
        let afterUnlock = approval.afterUnlock
        var tier: CLIGrantTier
        var ruleID: UUID?
        let now = now()
        cliGrants[session] = (cliGrants[session] ?? []).filter { $0.expires > now }
        if source == "zv", !afterUnlock, !entry.isHighRisk,
           let rule = try readCLIRules(Database(url(session.box.name)), box: session.box).items
               .first(where: {
                   $0.item == item && $0.revision == selected.id && $0.variables == names && $0.cwd == cwd
                       && $0.source == source && $0.sshKey == sshKey
               }) {
            return (.always, rule.id)
        }
        if !afterUnlock, approval.allowsSession, source == "zv" || leaseActive,
           grantIndex(session, revision: selected.id, scope: scope) != nil {
            return (.session, nil)
        }
        let decision = try await host.approve(approval)
        switch decision {
        case .deny, .pairStatus, .pairOutput: throw CLIError.refused
        case .once: tier = .once
        case .session:
            guard approval.allowsSession, source == "zv" || leaseActive else { throw CLIError.refused }
            tier = .session
        case .always:
            guard approval.allowsAlways else { throw CLIError.refused }
            tier = .always
        }
        guard prompt.utf8.count <= 2048 else { throw AssetError.environment }
        try Task.checkCancellation()
        if let pair = approval.connection, !isActiveMCP(pair) { throw CLIError.refused }
        try await approveSensitiveUse(session, reason: prompt)
        try Task.checkCancellation()
        if let pair = approval.connection, !isActiveMCP(pair) { throw CLIError.refused }
        let current = try usable(.environment, session)
        guard current.contains(selected) else { throw VaultError.changed }
        if tier == .always {
            // Persist only after the system prompt succeeds; `confirm` checks the rule survived.
            let rule = CLIRule(id: UUID(), item: item, revision: selected.id, title: entry.title, variables: names, cwd: cwd,
                               argv0: argv0, interpreter: approval.interpreter, created: self.now(),
                               source: source, sshKey: sshKey)
            try saveCLIRule(rule, box: session.box, currentRevisions: Set(current.map(\.id)))
            ruleID = rule.id
        } else if tier == .session {
            let ttl = source != "zv" ? AgentPolicy.lifetime : Self.cliSessionTTL
            cliGrants[session, default: []].append(CLISessionGrant(
                revision: selected.id, variables: names, cwd: cwd, expires: self.now().addingTimeInterval(ttl),
                source: source, sshKey: sshKey, lease: source != "zv" ? lease : nil))
        }
        return (tier, ruleID)
    }

    /// Nothing here suspends: the checks, any grant use and the caller's audit write are one atomic step.
    private func confirm(_ session: Session, selected: Revision, scope: CLIScope, tier: CLIGrantTier, ruleID: UUID?) throws {
        _ = try key(session)
        guard try usable(.environment, session).contains(selected) else { throw VaultError.changed }
        if let ruleID,
           try !readCLIRules(Database(url(session.box.name)), box: session.box).items.contains(where: { $0.id == ruleID }) {
            throw CLIError.refused
        }
        if tier == .session {
            let leaseActive = scope.lease.flatMap { mcpPairs[$0] }.map(isActiveMCP) ?? false
            guard let index = grantIndex(session, revision: selected.id, scope: scope),
                  scope.source == "zv" || leaseActive else { throw CLIError.refused }
            cliGrants[session]![index].uses += 1
            if scope.source != "zv", cliGrants[session]![index].uses >= AgentPolicy.readLimit { cliGrants[session]!.remove(at: index) }
        }
    }

    func recordRefusal(_ error: Error, vault: String, attempt: inout Attempt) {
        // A refusal releases nothing, so a failed denial record cannot weaken the boundary.
        if attempt.box == nil {
            attempt.box = (try? list())?.first { VaultName.key($0.name) == VaultName.key(vault) }
        }
        if let box = attempt.box { try? recordCLI(event(attempt, box: box, .init(error: error)), box: box) }
    }

    // MARK: HTTP proxy

    static let httpResponseLimit = 1_048_576

    /// Performs one upstream HTTPS call with the credential injected here. The credential never leaves this actor.
    public func performHTTP(_ request: RunRequest, host: CLIHost, transport: HTTPTransport = .live()) async throws -> HTTPReply {
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil,
                              argv0: Self.displayable(request.http?.method ?? "", limit: 12),
                              cwd: "", source: "mcp_http")
        do { return try await http(request, host: host, transport: transport, attempt: &attempt) }
        catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    private func http(_ request: RunRequest, host: CLIHost, transport: HTTPTransport, attempt: inout Attempt) async throws -> HTTPReply {
        guard AgentPolicy.accepts(request), request.op == "http", let call = request.http,
              HTTPGuard.validate(call) else { throw AssetError.environment }
        let session = try await attemptSession(request.vault, host: host, attempt: &attempt)
        let pair = try pairing(request, session: session)
        let entries = try usable(.environment, session).filter { $0.value?.title == call.service }
        guard entries.count == 1, let selected = entries.first, let entry = selected.value else { throw VaultError.invalid }
        attempt.item = selected.item
        let fields = try EnvironmentSet.parse(entry.secret)
        guard let service = try HTTPService.parse(fields) else { throw AssetError.environment }
        attempt.cwd = service.origin
        guard (call.headers ?? [:]).keys.allSatisfy({ $0.lowercased() != service.authName.lowercased() }) else { throw AssetError.environment }
        guard let rule = service.allow.first(where: { $0.permits(call.method, call.path) }) else { throw CLIError.refused }
        attempt.variables = [rule.text]
        guard httpAllowance(selected.item, limit: service.rate) else { throw CLIError.rateLimited }
        // The name is resolved once here. A resolver answer that differs at connect time is a residual risk.
        let addresses = await transport.resolve(service.host)
        guard !addresses.isEmpty, !addresses.contains(where: HTTPGuard.isPrivate) else { throw CLIError.refused }

        let scope = CLIScope(item: selected.item, names: [rule.text], cwd: service.origin, source: "mcp_http", sshKey: nil, lease: pair.lease)
        let line = call.method + " " + service.origin + service.basePath + call.path
        let prompt = promptText("允许 MCP 调用「%@」？\n请求：%@\n规则：%@\n保险箱：%@", entry.title, line, rule.text, session.box.name)
        var approval = CLIApprovalRequest(id: UUID(), box: session.box, set: entry.title, item: selected.item, variables: [rule.text],
                                          argv: [], cwd: service.origin, highRisk: entry.isHighRisk, interpreter: false,
                                          source: "mcp_http", sshKey: nil, http: line,
                                          afterUnlock: attempt.afterUnlock)
        approval.connection = pair
        approval.repeatableRead = AgentPolicy.mayRepeat(call, rule: rule, highRisk: entry.isHighRisk)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        approval.requestPreview = String(decoding: try encoder.encode(call), as: UTF8.self)
        guard isActiveMCP(pair) else { throw CLIError.refused }
        let (tier, ruleID) = try await authorize(session, selected: selected, scope: scope, approval: approval, prompt: prompt,
                                                 argv0: attempt.argv0, host: host)
        attempt.tier = tier
        try confirm(session, selected: selected, scope: scope, tier: tier, ruleID: ruleID)
        guard isActiveMCP(pair) else { throw CLIError.refused }
        try Task.checkCancellation()
        guard httpAllowance(selected.item, limit: service.rate, consume: true) else { throw CLIError.rateLimited }
        try recordCLI(event(attempt, box: session.box, .released), box: session.box)

        var upstream = URLRequest(url: try service.url(for: call), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        upstream.httpMethod = call.method
        upstream.httpShouldHandleCookies = false
        upstream.setValue("zv-mcp", forHTTPHeaderField: "User-Agent")
        for (name, value) in call.headers ?? [:] { upstream.setValue(value, forHTTPHeaderField: name) }
        let credential = try service.header(fields)
        upstream.setValue(credential, forHTTPHeaderField: service.authName)
        upstream.httpBody = call.body.map { Data($0.utf8) }

        let secrets = fields.filter { !$0.key.hasPrefix(HTTPService.prefix) && (service.references.contains($0.key) || $0.value.count >= 8) }
            .map { (name: $0.key, value: $0.value) } + [(name: "AUTH", value: credential)]
        let redactor = HTTPRedactor(secrets: secrets)
        let (response, data, more) = try await sendAgentRequest(upstream, via: transport,
            limit: Self.httpResponseLimit + redactor.reach, pair: pair)

        try Task.checkCancellation()
        guard isActiveMCP(pair), try usable(.environment, session).contains(selected) else { throw CLIError.refused }
        if (300..<400).contains(response.statusCode), let location = response.value(forHTTPHeaderField: "Location") {
            let target = URL(string: location, relativeTo: upstream.url)?.absoluteURL
            guard let target, target.scheme == "https", target.host?.lowercased() == service.host,
                  target.port == nil || target.port == 443 else {
                throw CLIError.refused
            }
        }
        try recordAgentEvent("HTTP " + String(response.statusCode) + (pair.returnsOutput ? " · output" : " · status"), pair: pair)
        guard pair.returnsOutput else {
            return HTTPReply(status: response.statusCode, headers: [:], body: "", truncated: false, redacted: 0)
        }
        var count = 0
        var headers: [String:String] = [:]
        for (name, value) in response.allHeaderFields {
            guard let name = name as? String, let value = value as? String,
                  ["content-type", "retry-after"].contains(name.lowercased()) else { continue }
            let (text, hits) = redactor.apply(value)
            headers[name] = text
            count += hits
        }
        let (text, hits) = redactor.apply(String(decoding: data, as: UTF8.self))
        count += hits
        let bytes = Array(text.utf8)
        let truncated = more || bytes.count > Self.httpResponseLimit
        let body = bytes.count > Self.httpResponseLimit ? String(decoding: bytes.prefix(Self.httpResponseLimit), as: UTF8.self) : text
        return HTTPReply(status: response.statusCode, headers: headers, body: body, truncated: truncated, redacted: count)
    }

    /// A sliding one-minute window per service entry.
    private func httpAllowance(_ item: UUID, limit: Int, consume: Bool = false) -> Bool {
        let now = now()
        var calls = (httpCalls[item] ?? []).filter { now.timeIntervalSince($0) < 60 }
        defer { httpCalls[item] = calls }
        guard calls.count < limit else { return false }
        if consume { calls.append(now) }
        return true
    }
}
