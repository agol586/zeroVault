import CryptoKit
import Foundation
import LocalAuthentication

public enum CLIApprovalDecision: String, Codable, Sendable { case deny, once, session, always }
public enum CLIGrantTier: String, Codable, Sendable { case once, session, always }

public enum CLIError: LocalizedError {
    case refused, timedOut

    public var errorDescription: String? {
        switch self {
        case .refused: "已拒绝 zv 的环境变量请求。"
        case .timedOut: "zv 的环境变量请求已超时。"
        }
    }
}

/// Shown while the target box is locked. It carries no secret and no variable names.
public struct CLIUnlockRequest: Sendable {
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
    /// The box was unlocked on behalf of this request, so standing rules were not consulted.
    public let afterUnlock: Bool
    public var allowsAlways: Bool { !highRisk }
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

/// An Always rule binds one entry, one variable subset and one working directory.
public struct CLIRule: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let item: UUID
    public let title: String
    public let variables: [String]
    public let cwd: String
    public let argv0: String
    public let interpreter: Bool
    public let created: Date
    /// Absent in rules written before MCP support, which belong to `zv`.
    public let source: String?
    public let sshKey: String?
}

public struct CLIAuditEvent: Codable, Equatable, Identifiable, Sendable {
    public enum Result: String, Codable, Sendable {
        case released, denied, cancelled, timedOut, locked, changed, authenticationFailed, failed

        init(error: Error) {
            switch error {
            case CLIError.refused: self = .denied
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
    let item: UUID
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
    public let sets: [SetNames]
    public let sshKeys: [SSHKeyName]
    enum CodingKeys: String, CodingKey { case sets, sshKeys = "ssh_keys" }
}

private struct CLILog<Element: Codable>: Codable {
    var version = 1
    var items: [Element] = []
}

extension Entry {
    public static let highRiskTags = ["production", "high-risk"]
    /// Entries tagged for production or high risk can never receive a standing grant.
    public var isHighRisk: Bool { Self.highRiskTags.contains { hasTag($0) } }
}

extension VaultStore {
    static let cliAuditLimit = 200
    static let cliRuleLimit = 64
    static let cliSessionTTL: TimeInterval = 600
    static let cliLeaseTTL: TimeInterval = 8 * 3600
    static let cliLeaseUses = 50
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
        _ = try key(session)
        return try readCLIRules(Database(url(session.box.name)), box: session.box).items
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

    private func saveCLIRule(_ rule: CLIRule, box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try readCLIRules(db, box: box)
            log.items.removeAll { $0.item == rule.item && $0.variables == rule.variables && $0.cwd == rule.cwd }
            guard log.items.count < Self.cliRuleLimit else { throw VaultError.invalid }
            log.items.append(rule)
            try writeCLI(log, table: "cli_rules", domain: "cli-rules/1/", db: db, box: box)
        }
    }

    // MARK: Release

    private struct Attempt {
        var box: Box?
        var item: UUID?
        var variables: [String]
        var tier: CLIGrantTier?
        let argv0: String
        let cwd: String
        var source = "zv"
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

    private func grantIndex(_ session: Session, _ item: UUID, _ names: [String], _ cwd: String,
                            _ source: String, _ sshKey: String?, _ lease: UUID?) -> Int? {
        let now = now()
        return cliGrants[session]?.firstIndex {
            $0.item == item && $0.variables == names && $0.cwd == cwd && $0.source == source && $0.sshKey == sshKey
                && $0.lease == (source == "mcp" ? lease : nil) && $0.expires > now
                && (source == "zv" || $0.uses < Self.cliLeaseUses)
        }
    }

    public func beginCLILease(_ id: UUID) { cliLeases.insert(id) }

    /// Ending a lease, because the agent exited or the connection dropped, deactivates its Session grants at once.
    public func endCLILease(_ id: UUID) {
        cliLeases.remove(id)
        for key in Array(cliGrants.keys) { cliGrants[key] = cliGrants[key]?.filter { $0.lease != id } }
    }

    private func attemptSession(_ vault: String, argv0: String, cwd: String, host: CLIHost, attempt: inout Attempt) async throws -> Session {
        var session = await host.session()
        if let current = session, (try? key(current)) == nil { session = nil }
        if session == nil {
            session = try await host.unlock(CLIUnlockRequest(vault: vault, set: "", argv0: argv0, cwd: cwd))
        }
        guard let session, VaultName.key(vault) == VaultName.key(session.box.name) else { throw AssetError.environment }
        _ = try key(session)
        attempt.box = session.box
        return session
    }

    /// Metadata only: names of sets, variables and SSH keys. Needs an unlocked box but no approval, and releases no value.
    public func describeCapabilities(vault: String, set: String?, host: CLIHost) async throws -> CLICapabilities {
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil, argv0: "zv vars", cwd: "")
        let session = try await attemptSession(vault, argv0: "zv vars", cwd: "", host: host, attempt: &attempt)
        let heads = try heads(session)
        let sets = try usable(.environment, session).compactMap { revision -> CLICapabilities.SetNames? in
            guard let entry = revision.value, set == nil || set == "" || entry.title == set else { return nil }
            return .init(name: entry.title, variables: try EnvironmentSet.parse(entry.secret).keys.sorted())
        }.sorted { $0.name < $1.name }
        let keys = try Self.sshAgentIdentities(heads, includeComments: false).compactMap { identity -> CLICapabilities.SSHKeyName? in
            guard !identity.certificate, let entry = heads.first(where: { $0.item == identity.item })?.value else { return nil }
            return .init(name: entry.title, description: identity.algorithm + " " + identity.fingerprint)
        }.sorted { $0.name < $1.name }
        return CLICapabilities(sets: sets, sshKeys: keys)
    }

    /// Resolves the one SSH key a scoped agent socket may expose, after unlocking on demand. The audit record is fail-closed.
    public func prepareSSHScope(_ request: RunRequest, host: CLIHost) async throws -> Set<Data> {
        var attempt = Attempt(box: nil, item: nil, variables: [], tier: nil,
                              argv0: Self.displayable(request.argv.first ?? "ssh"), cwd: Self.displayable(request.cwd),
                              source: request.source == "mcp" ? "mcp_ssh" : "zv_ssh")
        do {
            guard request.version == 1, let name = request.sshKey, !name.isEmpty else { throw AssetError.environment }
            let session = try await attemptSession(request.vault, argv0: attempt.argv0, cwd: attempt.cwd, host: host, attempt: &attempt)
            let heads = try heads(session)
            let blobs = try Self.sshAgentIdentities(heads, includeComments: false).filter { identity in
                heads.first(where: { $0.item == identity.item })?.value?.title == name
            }
            guard !blobs.isEmpty, Set(blobs.map(\.item)).count == 1 else { throw AssetError.environment }
            attempt.item = blobs[0].item
            attempt.tier = .once
            try recordCLI(event(attempt, box: session.box, .released), box: session.box)
            return Set(blobs.map(\.blob))
        } catch {
            if attempt.box == nil {
                attempt.box = (try? list())?.first { VaultName.key($0.name) == VaultName.key(request.vault) }
            }
            if let box = attempt.box { try? recordCLI(event(attempt, box: box, .init(error: error)), box: box) }
            throw error
        }
    }

    public func releaseEnvironment(_ request: RunRequest, host: CLIHost) async throws -> [String:String] {
        var attempt = Attempt(box: nil, item: nil, variables: Self.requestedNames(request),
                              tier: nil, argv0: Self.displayable(request.argv.first ?? ""),
                              cwd: Self.displayable(request.cwd), source: request.source == "mcp" ? "mcp" : "zv")
        do { return try await release(request, host: host, attempt: &attempt) }
        catch {
            // A refusal releases nothing, so a failed denial record cannot weaken the boundary.
            if attempt.box == nil {
                attempt.box = (try? list())?.first { VaultName.key($0.name) == VaultName.key(request.vault) }
            }
            if let box = attempt.box { try? recordCLI(event(attempt, box: box, .init(error: error)), box: box) }
            throw error
        }
    }

    private static func requestedNames(_ request: RunRequest) -> [String] {
        Array(Set((request.vars ?? []).map { displayable($0, limit: 128) })).sorted().prefix(256).map { $0 }
    }

    private func release(_ request: RunRequest, host: CLIHost, attempt: inout Attempt) async throws -> [String:String] {
        guard request.version == 1, [nil, "zv", "mcp"].contains(request.source), request.op == nil || request.op == "run",
              request.sshKey.map({ !$0.isEmpty && $0.utf8.count <= 256 && !$0.contains("\0") }) ?? true,
              let executable = request.argv.first, executable.hasPrefix("/"),
              request.cwd.hasPrefix("/"), !request.argv.contains(where: { $0.contains("\0") }),
              !request.cwd.contains("\0"), (request.vars?.count ?? 0) <= 256,
              (request.vars ?? []).allSatisfy({ $0.range(of: #"^[A-Za-z_][A-Za-z_0-9]*$"#, options: .regularExpression) != nil })
        else { throw AssetError.environment }
        var session = await host.session()
        if let current = session, (try? key(current)) == nil { session = nil }
        let afterUnlock = session == nil
        if session == nil {
            session = try await host.unlock(CLIUnlockRequest(vault: request.vault, set: request.set,
                                                             argv0: attempt.argv0, cwd: attempt.cwd))
        }
        guard let session, VaultName.key(request.vault) == VaultName.key(session.box.name) else { throw AssetError.environment }
        _ = try key(session)
        attempt.box = session.box

        let entries = try usable(.environment, session).filter { $0.value?.title == request.set }
        guard entries.count == 1, let selected = entries.first, let entry = selected.value else { throw VaultError.invalid }
        attempt.item = selected.item
        let fields = try EnvironmentSet.parse(entry.secret)
        let names = request.vars.map { Array(Set($0)).sorted() } ?? fields.keys.sorted()
        guard !names.isEmpty, names.allSatisfy({ fields[$0] != nil }) else { throw AssetError.environment }
        attempt.variables = names
        let values = fields.filter { names.contains($0.key) }
        guard try JSONEncoder().encode(["values": values]).count <= 1_048_576 else { throw AssetError.environment }

        let source = attempt.source, sshKey = request.sshKey
        let lease = request.lease.flatMap(UUID.init(uuidString:))
        let leaseActive = lease.map(cliLeases.contains) ?? false
        let cwd = request.cwd, item = selected.item, executableIsInterpreter = Self.isInterpreter(executable)
        var tier: CLIGrantTier
        var ruleID: UUID?
        let now = now()
        cliGrants[session] = (cliGrants[session] ?? []).filter { $0.expires > now }
        if !afterUnlock, !entry.isHighRisk,
           let rule = try readCLIRules(Database(url(session.box.name)), box: session.box).items
               .first(where: { $0.item == item && $0.variables == names && $0.cwd == cwd && ($0.source ?? "zv") == source && $0.sshKey == sshKey }) {
            tier = .always
            ruleID = rule.id
        } else if !afterUnlock, source == "zv" || leaseActive,
                  grantIndex(session, item, names, cwd, source, sshKey, lease) != nil {
            tier = .session
        } else {
            let approval = CLIApprovalRequest(id: UUID(), box: session.box, set: entry.title, item: item, variables: names,
                                              argv: request.argv, cwd: cwd, highRisk: entry.isHighRisk,
                                              interpreter: executableIsInterpreter, source: source, sshKey: sshKey,
                                              afterUnlock: afterUnlock)
            let decision = try await host.approve(approval)
            switch decision {
            case .deny: throw CLIError.refused
            case .once: tier = .once
            // An MCP Session grant needs a live lease; otherwise it degrades to a single use.
            case .session: tier = source == "mcp" && !leaseActive ? .once : .session
            case .always:
                guard approval.allowsAlways else { throw CLIError.refused }
                tier = .always
            }
            let args = String(decoding: try JSONEncoder().encode(request.argv), as: UTF8.self)
            let prompt = "允许 zv 运行 " + args + "？\n目录：" + cwd + "\n保险箱：" + session.box.name + "\n来源：" + (source == "mcp" ? "MCP" : "zv") + (sshKey.map { "\nSSH 密钥：" + $0 } ?? "") + "\n变量集：" + entry.title + "\n变量：" + names.joined(separator: ", ")
            guard prompt.utf8.count <= 2048 else { throw AssetError.environment }
            try await approveSensitiveUse(session, reason: prompt)
            if tier == .always {
                // Persist only after the system prompt succeeds; the final check below confirms the rule survived.
                let rule = CLIRule(id: UUID(), item: item, title: entry.title, variables: names, cwd: cwd,
                                   argv0: attempt.argv0, interpreter: executableIsInterpreter, created: self.now(),
                                   source: source, sshKey: sshKey)
                try saveCLIRule(rule, box: session.box)
                ruleID = rule.id
            } else if tier == .session {
                let ttl = source == "mcp" ? Self.cliLeaseTTL : Self.cliSessionTTL
                cliGrants[session, default: []].append(CLISessionGrant(
                    item: item, variables: names, cwd: cwd, expires: self.now().addingTimeInterval(ttl),
                    source: source, sshKey: sshKey, lease: source == "mcp" ? lease : nil))
            }
        }
        attempt.tier = tier

        // Nothing below suspends: the checks, the audit write and the release are one atomic step.
        _ = try key(session)
        guard try usable(.environment, session).contains(selected) else { throw VaultError.changed }
        if let ruleID,
           try !readCLIRules(Database(url(session.box.name)), box: session.box).items.contains(where: { $0.id == ruleID }) {
            throw CLIError.refused
        }
        if tier == .session {
            guard let index = grantIndex(session, item, names, cwd, source, sshKey, lease),
                  source == "zv" || leaseActive else { throw CLIError.refused }
            cliGrants[session]![index].uses += 1
            if source == "mcp", cliGrants[session]![index].uses >= Self.cliLeaseUses { cliGrants[session]!.remove(at: index) }
        }
        try recordCLI(event(attempt, box: session.box, .released), box: session.box)
        return values
    }
}
