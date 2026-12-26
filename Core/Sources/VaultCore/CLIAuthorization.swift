import CryptoKit
import Foundation
import LocalAuthentication

public enum CLIApprovalDecision: String, Codable, Sendable { case deny, once, onceOutput, session, always }
public enum CLIGrantTier: String, Codable, Sendable { case once, session, always }

/// A failed audit never restores access that was already removed.
public enum AccessRevocationError: Error {
    case ruleRemovalFailed
    case auditFailed
}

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
public struct CLIUnlockRequest: Identifiable, Sendable {
    public let id: UUID
    public let source: String
    public let vault: String
    public let set: String
    public let argv0: String
    public let cwd: String
    public internal(set) var target: Box?
    public internal(set) var peer: SSHAgentPeer?
    public internal(set) var generation: UUID?
    public internal(set) var deadline: ContinuousClock.Instant?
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
    public let source: String
    public let sshKey: String?
    /// The box was unlocked on behalf of this request, so existing grants cannot approve it automatically.
    public let afterUnlock: Bool
    public internal(set) var deadline: ContinuousClock.Instant?
    public internal(set) var peer: SSHAgentPeer?
    public internal(set) var generation: UUID?
    public var directoryID: String?
    public var project: MCPProject?
    public var bridgePID: Int32?
    public internal(set) var pairingClient: String?
    public internal(set) var pairingKeys: [String: String] = [:]
    public var connection: MCPConnectionInfo?
    public var requestPreview: String?
    public var redact = false
    public var keyFingerprint: String?
    public var selectedSets: [String: [String]] = [:]
    public var overriddenVariables: [String] = []
    public internal(set) var hasMatchingGrant = false
    var repeatableCommand = false
    public var allowsSession: Bool { !hasMatchingGrant && (source == "zv" || repeatableCommand) }
    public var allowsAlways: Bool {
        if source == "mcp_pair" { return pairingClient != nil }
        return !hasMatchingGrant && !highRisk && source == "zv"
    }
}

/// The host owns the user interface. The store owns every decision about secrets and authorization.
public struct CLIHost: Sendable {
    public var session: @Sendable () async -> Session?
    var peer: SSHAgentPeer?
    var pairingClient: (@Sendable () -> String?)?
    public var resolve: (@Sendable (Box) async throws -> (Session?, UUID))?
    /// Throw ApprovalError.denied only when the user declines the unlock prompt.
    public var unlock: @Sendable (CLIUnlockRequest) async throws -> Session
    public var approve: @Sendable (CLIApprovalRequest) async throws -> CLIApprovalDecision

    public init(session: @escaping @Sendable () async -> Session?,
                unlock: @escaping @Sendable (CLIUnlockRequest) async throws -> Session,
                approve: @escaping @Sendable (CLIApprovalRequest) async throws -> CLIApprovalDecision) {
        self.resolve = nil
        self.session = session
        self.unlock = unlock
        self.approve = approve
    }
}

/// A CLI grant is scoped to both the exact path and the directory the signed client opened.
struct GrantLocation: Codable, Equatable, Sendable {
    let path: String
    let directoryID: String?
    var sshRevision: UUID?

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.path.utf8.elementsEqual(rhs.path.utf8) && lhs.directoryID == rhs.directoryID && lhs.sshRevision == rhs.sshRevision
    }
}

/// An Always rule binds one entry revision, one variable subset and one working directory.
public struct CLIRule: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let item: UUID
    public let revision: UUID
    public let title: String
    public let variables: [String]
    let location: GrantLocation
    public var cwd: String { location.path }
    public let argv0: String
    public let interpreter: Bool
    public let created: Date
    public let source: String
    public let sshKey: String?
    public let redact: Bool?
}

public struct CLIAuditEvent: Codable, Equatable, Identifiable, Sendable {
    public enum Result: String, Codable, Sendable {
        case unfinished, queueFull, revoked, paused, expired, released, denied, cancelled, timedOut, locked, changed, authenticationFailed, failed
        case systemCancelled, appCancelled, biometryUnavailable, biometryLocked, biometryNotEnrolled, enrollmentRequired

        init(error: Error) {
            switch error {
            case CLIError.refused: self = .denied
            case CLIError.timedOut: self = .timedOut
            case ApprovalError.queueFull: self = .queueFull
            case is CancellationError, VaultError.locked: self = .cancelled
            case let error as LAError:
                switch error.code {
                case .userCancel: self = .cancelled
                case .systemCancel: self = .systemCancelled
                case .appCancel: self = .appCancelled
                case .biometryNotAvailable: self = .biometryUnavailable
                case .biometryLockout: self = .biometryLocked
                case .biometryNotEnrolled: self = .biometryNotEnrolled
                default: self = .authenticationFailed
                }
            case VaultError.changed: self = .changed
            case VaultError.deviceRequired: self = .enrollmentRequired
            case VaultError.authentication: self = .authenticationFailed
            default: self = .failed
            }
        }
    }

    public let id: UUID
    public let time: Date
    public let source: String
    public internal(set) var trace: AccessTrace? = nil
    public let result: Result
    public let tier: CLIGrantTier?
    public let box: UUID
    public let item: UUID?
    public let variables: [String]
    public let argv0: String
    public let cwd: String
}

struct CLISessionGrant {
    let id: UUID
    let item: UUID
    let revision: UUID
    let variables: [String]
    let location: GrantLocation
    let expires: Date
    let deadline: ContinuousClock.Instant
    let originalCommand: String
    let source: String
    let sshKey: String?
    let redact: Bool?
    /// MCP grants live and die with their lease.
    let lease: UUID?

    var command: MCPCommandBinding?
    var commandPreview: String?
}

public struct CLICapabilities: Codable, Equatable, Sendable {
    public struct SetNames: Codable, Equatable, Sendable { public let name: String; public let variables: [String] }
    public struct SSHKeyName: Codable, Equatable, Sendable { public let name: String }
    public let sets: [SetNames]
    public let sshKeys: [SSHKeyName]
    enum CodingKeys: String, CodingKey { case sets, sshKeys = "ssh_keys" }
}

// Access selects by name within one kind. Resolve ambiguity before parsing any secrets.
extension Array where Element == Revision {
    var named: [String: Revision] {
        Dictionary(grouping: self, by: { $0.value?.title ?? "" }).compactMapValues { group in
            guard group.count == 1, let entry = group[0].value, AgentPolicy.scopeName(entry.title) else { return nil }
            return group[0]
        }
    }
}

struct CLIRules: LocalLog {
    var pairings: [MCPTrust]?
    static let table = "cli_rules"
    static let domain = "cli-rules/1/"
    var version = 1
    var items: [CLIRule] = []
}

/// Safe to include in version summaries without exposing variables or tag names.
public struct EnvironmentRestrictions: OptionSet, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let highRisk = Self(rawValue: 1)
}

extension Entry {
    public var environmentRestrictions: EnvironmentRestrictions? {
        guard kind == .environment else { return nil }
        return isHighRisk ? [.highRisk] : []
    }

    public static let highRiskTags = ["production", "high-risk"]
    /// Entries tagged for production or high risk can never receive a standing grant.
    public var isHighRisk: Bool { Self.highRiskTags.contains { hasTag($0) } }
}

extension VaultStore {
    /// CLI and MCP share one local log per vault.
    public static let cliAuditLimit = 200
    static let cliRuleLimit = 64
    static let cliSessionTTL: TimeInterval = 600
    private static let interpreters: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "env", "sudo", "xargs", "awk", "osascript",
        "node", "deno", "bun", "npx", "ruby", "perl", "php", "lua", "java", "python", "tclsh", "make"
    ]

    public nonisolated static func isInterpreter(_ executable: String) -> Bool {
        let name = (executable as NSString).lastPathComponent.lowercased()
        // Versioned interpreter binaries may be the resolved target of a system symlink.
        let base = name.prefix { !$0.isNumber }
        return interpreters.contains(String(base)) || name.hasPrefix("python") || name.hasPrefix("pypy") ||
            ["wish", "swift", "jshell", "jrunscript"].contains(String(base))
    }

    // MARK: Management

    public func cliRules(_ session: Session) throws -> [CLIRule] {
        let revisions = Set(try usable(.environment, session).map(\.id))
        return try readCLIRules(Database(url(session.box.name)), box: session.box).items.filter { rule in
            rule.source == "zv" && revisions.contains(rule.revision)
        }
    }

    public func activeGrants(_ session: Session) throws -> [ActiveGrant] {
        let snapshot = try grantSnapshot(session)
        guard !snapshot.rulesUnavailable else { throw VaultError.invalid }
        return snapshot.grants
    }

    func hasRevisionAccess(_ session: Session) -> Bool {
        cliGrants[session]?.isEmpty == false || sshSelections[session]?.isEmpty == false
    }

    /// Both sync and restore call this after the revision transaction commits.
    func revokeChangedAccess(_ session: Session, before: [Revision], after: [Revision]) -> Set<String> {
        let current = Self.unconflicted(after)
        let old = Dictionary(uniqueKeysWithValues: Self.unconflicted(before).map { ($0.id, $0) })
        let sets = current.filter { $0.value?.kind == .environment }.named.mapValues(\.id)
        let keys = current.filter { $0.value?.kind == .ssh }.named.mapValues(\.id)
        let revisions = Set(sets.values)
        let now = ContinuousClock.now
        var affected = Set<UUID>()
        var revoked = Set<UUID>()
        for grant in cliGrants[session] ?? [] {
            var changed = Set<UUID>()
            if !revisions.contains(grant.revision) { changed.insert(grant.revision) }
            if let name = grant.sshKey, let revision = grant.command?.keyRevision ?? grant.location.sshRevision,
               keys[name] != revision { changed.insert(revision) }
            for (name, revision) in grant.command?.revisions ?? [:] where sets[name] != revision {
                changed.insert(revision)
            }
            if grant.deadline > now, grant.lease.map({ mcpPairs[$0].map(isActiveMCP) == true }) ?? true {
                affected.formUnion(changed)
            }
            if !changed.isEmpty { revoked.insert(grant.id) }
        }
        cliGrants[session]?.removeAll { revoked.contains($0.id) }
        for scope in (sshSelections[session] ?? [:]).values where isActiveSSHScope(scope) {
            var changed = Set<UUID>()
            if !keys.values.contains(scope.revision) { changed.insert(scope.revision) }
            for (name, revision) in scope.environmentRevisions where sets[name] != revision {
                changed.insert(revision)
            }
            if !changed.isEmpty {
                scope.revoked.withLock { $0 = true }
                affected.formUnion(changed)
                endSSHSelection(scope)
            }
        }
        return Set(affected.compactMap { old[$0]?.value?.title })
    }

    public func takeRevisionAccessNotice(for session: Session) -> [String] {
        (revisionAccessNotices.removeValue(forKey: session) ?? []).sorted()
    }

    public func grantSnapshot(_ session: Session) throws -> GrantSnapshot {
        _ = try key(session)
        // Expiry is final even if the rule log or revision graph cannot be read.
        pruneExpiredGrants(session)
        let db = try Database(url(session.box.name))
        let rules = try? readCLIRules(db, box: session.box).items
        // Access and Activity poll this list. Only candidate grants need the decrypted revision graph.
        if rules?.isEmpty != false && cliGrants[session, default: []].isEmpty {
            return GrantSnapshot(grants: [], rulesUnavailable: rules == nil)
        }
        let all = Self.unconflicted(try heads(session))
        let entries = all.filter { $0.value?.kind == .environment }
        let named = entries.named
        let keys = all.filter { $0.value?.kind == .ssh }.named
        let current = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, $0) })
        var result = (rules ?? []).compactMap { rule -> ActiveGrant? in
            guard rule.source == "zv", let revision = current[rule.revision], revision.item == rule.item,
                  let entry = revision.value, !entry.isHighRisk else { return nil }
            if let key = rule.sshKey, keys[key]?.id != rule.location.sshRevision { return nil }
            return ActiveGrant(id: rule.id, item: rule.item, title: entry.title, scope: rule.variables,
                               location: rule.cwd, directoryID: rule.location.directoryID, sshKey: rule.sshKey, expires: nil, connection: nil,
                               originalCommand: rule.argv0, redact: rule.redact)
        }
        // Reading a large vault can cross another deadline.
        if cliGrants[session]?.isEmpty == false { pruneExpiredGrants(session) }
        for grant in cliGrants[session] ?? [] {
            guard let revision = current[grant.revision], revision.item == grant.item, let entry = revision.value else { continue }
            if grant.source == "zv", let key = grant.sshKey, keys[key]?.id != grant.location.sshRevision { continue }
            let pair = grant.lease.flatMap { mcpPairs[$0] }
            if grant.source != "zv" {
                guard let pair, pair.session == session, isActiveMCP(pair) else { continue }
            }
            if let command = grant.command {
                guard command.revisions.allSatisfy({ named[$0.key]?.id == $0.value }) else { continue }
                if let key = grant.sshKey, keys[key]?.id != command.keyRevision { continue }
            }
            let title = grant.command?.revisions.keys.sorted().joined(separator: " · ") ?? entry.title
            result.append(ActiveGrant(id: grant.id, item: revision.item, title: title, scope: grant.variables,
                                      location: grant.location.path, directoryID: grant.location.directoryID, sshKey: grant.sshKey,
                                      expires: grant.expires,
                                      connection: pair?.info, originalCommand: grant.originalCommand, commandPreview: grant.commandPreview, redact: grant.redact))
        }
        result.sort { ($0.expires ?? .distantFuture) < ($1.expires ?? .distantFuture) }
        return GrantSnapshot(grants: result, rulesUnavailable: rules == nil)
    }

    /// Recheck identity in this session. A stale link can never revoke a replacement grant.
    public func revokeGrant(_ id: UUID, session: Session) throws {
        _ = try key(session)
        pruneExpiredGrants(session)
        let grant = cliGrants[session]?.first { $0.id == id }
        if let grant {
            cliGrants[session]?.removeAll { $0.id == id }
            let connection = grant.lease.flatMap { mcpPairs[$0] }
            try recordRevocation(session.box, grant: id, item: grant.item, temporary: true, connection: connection)
        } else {
            try revokeCLIRule(id, session: session)
        }
    }

    public func revokeCLIRule(_ id: UUID, session: Session) throws {
        _ = try key(session)
        try removeStandingRules(id, box: session.box)
    }

    /// Revokes every standing rule and every session grant for the box.
    public func revokeAllCLIAuthorizations(_ session: Session) throws {
        _ = try key(session)
        pruneExpiredGrants(session)
        pendingGrants.removeValue(forKey: session)
        cliGrants.removeValue(forKey: session)
        endAgentSessions(for: session.box)
        try removeStandingRules(nil, box: session.box)
    }

    private func removeStandingRules(_ id: UUID?, box: Box) throws {
        let removed: Bool
        var item: UUID?
        do {
            let db = try Database(url(box.name))
            _ = try readHeader(db, box: box)
            removed = try db.transaction {
                // Bulk removal must also work when the existing rule log cannot be decoded.
                var log = CLIRules()
                if let id {
                    log = try readCLIRules(db, box: box)
                    guard let index = log.items.firstIndex(where: { $0.id == id }) else { return false }
                    item = log.items[index].item
                    log.items.removeAll { $0.id == id }
                }
                try writeLog(log, db: db, box: box)
                return true
            }
        } catch {
            var attempt = Attempt(trace: AccessTrace(started: now()), box: box, variables: [],
                                  argv0: "", cwd: "", source: "zv_revoke")
            attempt.trace.grantID = id
            attempt.item = item
            try? recordCLI(event(attempt, box: box, .failed), box: box)
            throw AccessRevocationError.ruleRemovalFailed
        }
        if removed { try recordRevocation(box, grant: id, item: item) }
    }

    private func recordRevocation(_ box: Box, grant: UUID?, item: UUID?, temporary: Bool = false, connection: MCPPairing? = nil) throws {
        var attempt = Attempt(trace: AccessTrace(started: now()), box: box, item: item, variables: [],
                              argv0: "", cwd: connection?.info.directory ?? "", source: connection != nil ? "mcp_revoke" : temporary ? "zv_session_revoke" : "zv_revoke")
        if let connection { attempt.trace.attach(connection) }
        attempt.trace.decide(.revoked, at: now(), grant: grant)
        do { try recordCLI(event(attempt, box: box, .revoked), box: box) }
        catch { throw AccessRevocationError.auditFailed }
    }

    public func cliAudit(_ session: Session) throws -> [CLIAuditEvent] {
        _ = try key(session)
        pruneExpiredGrants(session)
        return try readLog(AccessAuditLog.self, db: Database(url(session.box.name)), box: session.box).events
    }

    public func cliAuditHistory(_ session: Session) throws -> AuditHistory<CLIAuditEvent> {
        _ = try key(session)
        pruneExpiredGrants(session)
        return try auditHistory(AccessAuditLog.self, box: session.box)
    }

    private func readCLIRules(_ db: Database, box: Box) throws -> CLIRules {
        try readLog(CLIRules.self, db: db, box: box)
    }

    func recordCLI(_ event: CLIAuditEvent, box: Box, updateRules: ((Database) throws -> Void)? = nil) throws {
        try recordCLI([event], box: box, updateRules: updateRules)
    }

    private func recordCLI(_ events: [CLIAuditEvent], box: Box, updateRules: ((Database) throws -> Void)? = nil) throws {
        guard events.allSatisfy({ $0.box == box.id }) else { throw VaultError.invalid }
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            try updateRules?(db)
            var log = try readLog(AccessAuditLog.self, db: db, box: box)
            let ids = Set(events.map(\.id))
            log.events.removeAll { ids.contains($0.id) }
            log.events = Array((events + log.events).prefix(Self.cliAuditLimit))
            try writeLog(log, db: db, box: box)
        }
    }

    private func saveCLIRule(_ rule: CLIRule, scope: CLIScope, box: Box, currentRevisions: Set<UUID>, db: Database) throws {
        var log = try readCLIRules(db, box: box)
        log.items.removeAll { $0.source != "zv" || !currentRevisions.contains($0.revision) }
        guard !log.items.contains(where: { scope.matches($0, revision: rule.revision) }) else { throw VaultError.changed }
        guard log.items.count < Self.cliRuleLimit else { throw VaultError.invalid }
        log.items.append(rule)
        try writeLog(log, db: db, box: box)
    }

    // MARK: Release

    struct Attempt {
        let id = UUID()
        let deadline = ContinuousClock.now + .seconds(45)
        var generation: UUID?
        var trace: AccessTrace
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
        let clean = text.components(separatedBy: AgentPolicy.nonPrinting).joined(separator: "?")
        return clean.utf8.count <= limit ? clean : String(decoding: clean.utf8.prefix(limit), as: UTF8.self)
    }

    func event(_ attempt: Attempt, box: Box, _ result: CLIAuditEvent.Result) -> CLIAuditEvent {
        CLIAuditEvent(id: attempt.id, time: now(), source: attempt.source, trace: attempt.trace, result: result, tier: attempt.tier, box: box.id,
                      item: attempt.item, variables: Array(attempt.variables.prefix(256)),
                      argv0: attempt.argv0, cwd: attempt.cwd)
    }

    // Once observed, expiry is final even if the system clock later moves back.
    private func pruneExpiredGrants(_ session: Session) {
        let time = now()
        var expired: [CLISessionGrant] = []
        cliGrants[session]?.removeAll { grant in
            if grant.expires > time, grant.deadline > .now { return false }
            expired.append(grant)
            return true
        }
        guard !expired.isEmpty else { return }
        // A wake from sleep can expire many grants. Remove them before the single audit write.
        let events = expired.suffix(Self.cliAuditLimit).reversed().map { grant in
            var trace = AccessTrace(started: time)
            trace.grantID = grant.id
            trace.directoryID = grant.location.directoryID
            if let lease = grant.lease, let pair = mcpPairs[lease] { trace.attach(pair) }
            let source = grant.command == nil ? "zv_session_expired" : "mcp_session_expired"
            return CLIAuditEvent(id: UUID(), time: time, source: source, trace: trace,
                                 result: .expired, tier: .session, box: session.box.id, item: grant.item,
                                 variables: [], argv0: grant.originalCommand, cwd: grant.location.path)
        }
        try? recordCLI(events, box: session.box)
    }

    func commandGrantActive(_ id: UUID, session: Session) -> Bool {
        // Observing expiry during execution must be as final as observing it in Access.
        pruneExpiredGrants(session)
        return cliGrants[session]?.contains { $0.id == id && $0.command != nil } == true
    }

    private func grantIndex(_ session: Session, revision: UUID, scope: CLIScope, matching id: UUID? = nil) -> Int? {
        pruneExpiredGrants(session)
        return cliGrants[session]?.firstIndex {
            (id == nil || $0.id == id) && $0.revision == revision && $0.variables == scope.names && $0.location == scope.location
                && $0.source == scope.source && $0.sshKey == scope.sshKey && $0.redact == scope.redact
                && $0.lease == scope.lease && $0.command == scope.command
        }
    }

    enum PairAction: String {
        case pair, pause, revoke, changed = "scope-changed"
    }

    func recordAgentEvent(_ action: PairAction, pair: MCPPairing, request: Attempt? = nil,
                          saving trust: MCPTrust? = nil) throws {
        var attempt = request ?? Attempt(trace: AccessTrace(started: now()), box: pair.session.box, item: nil, variables: [], tier: nil,
                              argv0: String(pair.id.uuidString.prefix(8)), cwd: pair.info.directory, source: "mcp_pair")
        attempt.variables = [action.rawValue]
        attempt.trace.attach(pair)
        let result: CLIAuditEvent.Result
        switch action {
        case .pause:
            attempt.trace.decide(.paused, at: now())
            result = .paused
        case .revoke:
            attempt.trace.decide(.revoked, at: now())
            result = .revoked
        case .changed:
            result = .denied
        case .pair:
            result = .released
        }
        try recordCLI(event(attempt, box: pair.session.box, result), box: pair.session.box) { db in
            guard let trust else { return }
            let box = pair.session.box
            var log = try self.readCLIRules(db, box: box)
            var saved = log.pairings ?? []
            guard saved.count < Self.cliRuleLimit,
                  !saved.contains(where: { $0.matches(client: trust.client, directory: trust.directory, project: trust.project) && $0.keys == trust.keys })
            else { throw VaultError.changed }
            saved.append(trust)
            log.pairings = saved
            try self.writeLog(log, db: db, box: box)
        }
    }

    func attemptSession(_ vault: String, set: String = "", host: CLIHost, attempt: inout Attempt) async throws -> Session {
        guard AgentPolicy.scopeName(vault), set.isEmpty || AgentPolicy.scopeName(set) else { throw CLIError.refused }
        let matches = try catalog().boxes.filter { VaultName.key($0.name) == VaultName.key(vault) }
        guard matches.count == 1, let target = matches.first else { throw CLIError.refused }
        var session: Session?
        if let resolve = host.resolve {
            (session, attempt.generation) = try await resolve(target)
        } else {
            session = await host.session()
        }
        if let current = session, (try? key(current)) == nil { session = nil }
        if session == nil {
            // The unlock prompt is already part of the audited request.
            attempt.box = target
            try recordCLI(event(attempt, box: target, .unfinished), box: target)
            try Task.checkCancellation()
            var request = CLIUnlockRequest(id: attempt.id, source: attempt.source, vault: target.name, set: set,
                                           argv0: attempt.argv0, cwd: attempt.cwd)
            request.peer = host.peer
            request.target = target
            request.generation = attempt.generation
            request.deadline = attempt.deadline
            do {
                let unlocked = try await host.unlock(request)
                guard ContinuousClock.now < attempt.deadline else { throw CLIError.timedOut }
                try Task.checkCancellation()
                guard unlocked.box == target else { throw VaultError.changed }
                session = unlocked
                attempt.afterUnlock = true
            } catch ApprovalError.denied {
                attempt.trace.decide(.denied, at: now())
                throw CLIError.refused
            }
        }
        guard let session, session.box == target, VaultName.key(vault) == VaultName.key(session.box.name) else { throw AssetError.environment }
        _ = try key(session)
        attempt.box = session.box
        return session
    }

    // Only initial pairing can unlock. A pending operation belongs to the exact
    // connection verified by the socket, even if a new bridge reuses its lease.
    func pairedSession(_ pair: MCPPairing, host: CLIHost, attempt: inout Attempt) async throws -> Session {
        attempt.box = pair.session.box
        attempt.trace.attach(pair)
        guard isActiveMCP(pair) else { throw CLIError.refused }
        let active: Session?
        if let resolve = host.resolve {
            (active, attempt.generation) = try await resolve(pair.session.box)
        } else {
            active = await host.session()
        }
        guard active == pair.session, isActiveMCP(pair) else { throw CLIError.refused }
        try Task.checkCancellation()
        return pair.session
    }

    /// Metadata only: names of sets, variables and SSH keys. Needs an unlocked box but no approval, and releases no value.
    func describeCapabilities(vault: String, set: String?, source: String = "zv", cwd: String = "", connection: MCPPairing? = nil, host: CLIHost) async throws -> CLICapabilities {
        guard (source == "zv" && connection == nil) || (source == "mcp" && connection != nil) else { throw CLIError.refused }
        var attempt = Attempt(trace: AccessTrace(started: now()), box: nil, variables: [],
                              argv0: connection == nil ? "zv vars" : "list_credentials",
                              cwd: Self.displayable(cwd, limit: 2048), source: source + "_describe")
        do {
            let session: Session
            if let connection {
                guard VaultName.key(connection.session.box.name) == VaultName.key(vault) else { throw CLIError.refused }
                session = try await pairedSession(connection, host: host, attempt: &attempt)
                guard connection.info.directory.utf8.elementsEqual(cwd.utf8) else { throw CLIError.refused }
            } else {
                session = try await attemptSession(vault, set: set ?? "", host: host, attempt: &attempt)
            }
            let result = try Self.capabilities(heads(session), set: set, project: connection?.info.project)
            try Task.checkCancellation()
            if let connection, !isActiveMCP(connection) { throw CLIError.refused }
            attempt.trace.decide(.scope, at: now())
            try recordCLI(event(attempt, box: session.box, .released), box: session.box)
            return result
        } catch {
            recordRefusal(error, vault: vault, attempt: &attempt)
            throw error
        }
    }

    // Group before filtering by project. A renamed conflict must stay hidden.
    private static func capabilities(_ heads: [Revision], set: String?, project: MCPProject?) -> CLICapabilities {
        let entries = unconflicted(heads)
        var sets: [CLICapabilities.SetNames] = []
        var keys: [CLICapabilities.SSHKeyName] = []
        for (name, revision) in entries.filter({ $0.value?.kind == .environment }).named {
            if let project, project.credentials?[name] == nil { continue }
            guard let entry = revision.value, let fields = try? EnvironmentSet.parse(entry.secret) else { continue }
            if let requested = project?.credentials?[name],
               requested.allSatisfy({ !MCPExecution.protected($0) && fields[$0] != nil }) {
                // The paired client learns set names only. Never enumerate the vault's other variables.
                sets.append(.init(name: name, variables: []))
            }
            if project == nil, set == nil || set == "" || name == set {
                let names = fields.keys.sorted()
                if !names.isEmpty { sets.append(.init(name: name, variables: names)) }
            }
        }
        for name in sshScopes(entries.filter { $0.value?.kind == .ssh }).keys {
            if let project, !project.keys.contains(name) { continue }
            keys.append(.init(name: name))
        }
        return CLICapabilities(sets: sets.sorted { $0.name < $1.name }, sshKeys: keys.sorted { $0.name < $1.name })
    }

    /// CLI may unlock on demand. MCP must keep its original pairing through approval.
    func prepareSSHScope(_ request: RunRequest, connection: MCPPairing? = nil, host: CLIHost) async throws -> SSHAgentScope {
        var attempt = Attempt(trace: AccessTrace(started: now()), box: nil, item: nil, variables: [], tier: nil,
                              argv0: Self.displayable(request.argv.first ?? "ssh"), cwd: Self.displayable(request.cwd, limit: 2048),
                              source: request.source == "mcp" ? "mcp_ssh" : "zv_ssh")
        do {
            guard request.op == "ssh", let name = request.sshKey, AgentPolicy.scopeName(name) else { throw AssetError.environment }
            let session: Session
            if let connection {
                guard AgentPolicy.accepts(request), connection.matchesScope(of: request) else { throw CLIError.refused }
                session = try await pairedSession(connection, host: host, attempt: &attempt)
            } else {
                guard request.isCLI else { throw CLIError.refused }
                session = try await attemptSession(request.vault, host: host, attempt: &attempt)
            }
            let keys = try usable(.ssh, session)
            guard let identities = Self.sshScopes(keys)[name], let selected = identities.first else { throw AssetError.environment }
            var scope = SSHAgentScope(selectionID: attempt.id, session: session, pair: connection, item: selected.item, revision: selected.revision,
                                      blobs: identities.map(\.blob), keyRevisions: Set(keys.map(\.id)))
            attempt.item = selected.item
            attempt.trace.sshFingerprint = selected.fingerprint
            if let pair = connection, let approved = pair.approvedKeys[name],
               approved.item == selected.item, approved.revision == selected.revision,
               !selected.highRisk, pair.info.isSaved || singleSelections.remove(pair.id) != nil {
                scope.pairingApproved = true
                attempt.trace.decide(pair.info.isSaved ? .ruleReuse : .scope, at: now())
                attempt.tier = pair.info.isSaved ? .always : .once
            } else if let pair = connection {
                var approval = CLIApprovalRequest(id: attempt.id, box: session.box, set: "", item: selected.item, variables: [],
                    argv: request.argv, cwd: request.cwd,
                    highRisk: keys.first(where: { $0.id == selected.revision })?.value?.isHighRisk == true,
                    interpreter: false, source: "mcp_ssh",
                    sshKey: name, afterUnlock: attempt.afterUnlock)
                approval.connection = pair.info
                approval.keyFingerprint = selected.fingerprint
                approval.requestPreview = try AccessJSON.approval(request.argv)
                let decision = try await ask(approval, host: host, attempt: &attempt)
                try Task.checkCancellation()
                guard decision == .once, try matchesSSHScope(scope) else { throw CLIError.refused }
            }
            if request.isCLI { attempt.trace.decide(.scope, at: now()) }
            if attempt.tier == nil { attempt.tier = .once }
            try recordCLI(event(attempt, box: session.box, .released), box: session.box)
            return scope
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    public func releaseEnvironment(_ request: RunRequest, host: CLIHost) async throws -> [String:String] {
        let release = try await prepareCLIRelease(request, host: host)
        try validateCLIRelease(release, set: request.set)
        return release.values
    }

    struct CLIRelease: Sendable {
        let attempt: Attempt
        let session: Session
        let revision: UUID
        let values: [String: String]
        let ssh: SSHAgentScope?
    }

    func validateCLIRelease(_ release: CLIRelease, set: String) throws {
        do {
            try Task.checkCancellation()
            guard try usable(.environment, release.session).named[set]?.id == release.revision else { throw VaultError.changed }
            if let ssh = release.ssh, try !matchesSSHScope(ssh) { throw VaultError.changed }
            let session = release.session
            let grantID = release.attempt.trace.grantID
            switch release.attempt.tier {
            case .once: break
            case .session:
                pruneExpiredGrants(session)
                guard let grantID, cliGrants[session]?.contains(where: { $0.id == grantID }) == true
                else { throw CLIError.refused }
            case .always:
                guard let grantID, try readCLIRules(Database(url(session.box.name)), box: session.box)
                    .items.contains(where: { $0.id == grantID }) else { throw CLIError.refused }
            case nil: throw CLIError.refused
            }
        } catch {
            failCLIRelease(release, error: error)
            throw error
        }
    }

    // Correct the original event when the prepared reply cannot be delivered.
    func failCLIRelease(_ release: CLIRelease, error: Error) {
        var attempt = release.attempt
        recordRefusal(error, vault: release.session.box.name, attempt: &attempt)
    }

    func prepareCLIRelease(_ request: RunRequest, host: CLIHost) async throws -> CLIRelease {
        // Only audit names resolved against the selected entry. Invalid input may contain values.
        var attempt = Attempt(trace: AccessTrace(started: now()), box: nil, item: nil, variables: [],
                              tier: nil, argv0: Self.displayable(request.argv.first ?? ""),
                              cwd: Self.displayable(request.cwd, limit: 2048), source: request.source == "mcp" ? "mcp" : "zv")
        do { return try await release(request, host: host, attempt: &attempt) }
        catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    private func release(_ request: RunRequest, host: CLIHost, attempt: inout Attempt) async throws -> CLIRelease {
        guard request.isCLI, request.op == "run", let delivery = request.delivery, let directoryID = request.directoryID,
              directoryID.utf8.count == 32, directoryID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { throw CLIError.refused }
        attempt.trace.directoryID = directoryID
        guard !request.set.isEmpty, request.sshKey.map({ AgentPolicy.scopeName($0) }) ?? true,
              let executable = request.argv.first, executable.hasPrefix("/"), AgentPolicy.displayable(executable, limit: 1024),
              request.cwd.hasPrefix("/"), !request.argv.contains(where: { $0.contains("\0") }),
              AgentPolicy.displayable(request.cwd, limit: 2048), (request.vars?.count ?? 0) <= 256,
              (request.vars ?? []).allSatisfy(EnvironmentSet.validName)
        else { throw AssetError.environment }
        let session = try await attemptSession(request.vault, set: request.set, host: host, attempt: &attempt)
        guard let selected = try usable(.environment, session).named[request.set], let entry = selected.value else { throw VaultError.invalid }
        attempt.item = selected.item
        let fields = try EnvironmentSet.parse(entry.secret)
        // Match the destinations installed by zv's scopedEnv after delivery.
        var reserved = Set<String>()
        if request.sshKey != nil {
            reserved.insert("SSH_AUTH_SOCK")
            if (executable as NSString).lastPathComponent == "git" {
                reserved.formUnion(["GIT_SSH_COMMAND", "GIT_SSH_VARIANT"])
            }
        }
        let (names, values) = try delivery.resolve(request.vars, fields: fields, reserved: reserved)
        attempt.variables = names
        guard try JSONEncoder().encode(["values": values]).count <= 1_048_576 else { throw AssetError.environment }

        // Resolve the key before approval, on the very same session as the environment.
        let ssh = try request.sshKey.map { name -> SSHAgentScope in
            let keys = try usable(.ssh, session)
            guard let identities = Self.sshScopes(keys)[name], let key = identities.first else { throw AssetError.environment }
            attempt.trace.sshItem = key.item
            attempt.trace.sshFingerprint = key.fingerprint
            return SSHAgentScope(selectionID: attempt.id, session: session, pair: nil, item: key.item, revision: key.revision,
                                 blobs: identities.map(\.blob), keyRevisions: Set(keys.map(\.id)),
                                 environmentRevisions: [entry.title: selected.id])
        }
        let source = attempt.source, sshKey = request.sshKey
        let cwd = request.cwd, item = selected.item, executableIsInterpreter = Self.isInterpreter(executable)
        let args = try AccessJSON.approval(request.argv)
        let prompt = [
            promptText("允许 zv 运行 %@？", args), promptText("目录：%@", cwd), promptText("保险箱：%@", session.box.name),
            promptText("来源：%@", "zv"), sshKey.map { promptText("SSH 密钥：%@", $0) },
            promptText("变量集：%@", entry.title), promptText("变量：%@", names.joined(separator: ", "))
        ].compactMap { $0 }.joined(separator: "\n")
        let scope = CLIScope(item: item, names: names, location: GrantLocation(path: cwd, directoryID: directoryID, sshRevision: ssh?.revision),
                             source: source, sshKey: sshKey, pair: nil, redact: request.redact == true)
        var approval = CLIApprovalRequest(id: attempt.id, box: session.box, set: entry.title, item: item, variables: names,
                                          argv: request.argv, cwd: cwd, highRisk: entry.isHighRisk,
                                          interpreter: executableIsInterpreter, source: source, sshKey: sshKey,
                                          afterUnlock: attempt.afterUnlock)
        approval.directoryID = directoryID
        approval.requestPreview = args
        approval.redact = request.redact == true
        attempt.trace.redact = approval.redact
        try await authorize(session, selected: selected, scope: scope, approval: approval, prompt: prompt,
                            attempt: &attempt, host: host)
        if let ssh, try !matchesSSHScope(ssh) { throw VaultError.changed }
        try commitAuthorization(session, selected: selected, scope: scope, attempt: &attempt, result: .released)
        return CLIRelease(attempt: attempt, session: session, revision: selected.id, values: values, ssh: ssh)
    }

    /// Everything a standing rule or Session grant is bound to.
    struct CLIScope {
        let item: UUID
        let names: [String]
        let location: GrantLocation
        let source: String
        let sshKey: String?
        let pair: MCPPairing?
        var lease: UUID? { pair?.lease }
        var command: MCPCommandBinding?
        var commandPreview: String?
        let redact: Bool?

        func matches(_ rule: CLIRule, revision: UUID) -> Bool {
            rule.item == item && rule.revision == revision && rule.variables == names && rule.location == location
                && rule.source == source && rule.sshKey == sshKey && rule.redact == redact
        }
    }

    func ask(_ approval: CLIApprovalRequest, host: CLIHost, attempt: inout Attempt) async throws -> CLIApprovalDecision {
        try recordCLI(event(attempt, box: approval.box, .unfinished), box: approval.box)
        var approval = approval
        approval.peer = host.peer
        approval.deadline = attempt.deadline
        approval.generation = attempt.generation
        guard ContinuousClock.now < attempt.deadline else { throw CLIError.timedOut }
        let choice = try await host.approve(approval)
        try Task.checkCancellation()
        guard ContinuousClock.now < attempt.deadline else { throw CLIError.timedOut }
        attempt.trace.decide(choice == .deny ? .denied : .approved, at: now())
        return choice
    }

    private static func shortPromptTarget(_ name: String) -> String {
        name.count > 32 ? String(name.prefix(16)) + "…" + String(name.suffix(12)) : name
    }

    /// Standing rule, live Session grant, or an approval from the host followed by the system prompt.
    func authorize(_ session: Session, selected: Revision, scope: CLIScope, approval: CLIApprovalRequest, prompt: String,
                           attempt: inout Attempt, host: CLIHost) async throws {
        guard let entry = selected.value else { throw VaultError.invalid }
        var approval = approval
        let source = scope.source
        approval.connection = scope.pair?.info
        let leaseActive = scope.pair.map(isActiveMCP) ?? false
        var tier: CLIGrantTier
        if source == "zv", !entry.isHighRisk,
           let rule = try readCLIRules(Database(url(session.box.name)), box: session.box).items
               .first(where: { scope.matches($0, revision: selected.id) }) {
            if !approval.afterUnlock {
                attempt.trace.decide(.ruleReuse, at: now(), grant: rule.id)
                attempt.tier = .always
                return
            }
            approval.hasMatchingGrant = true
        } else if approval.allowsSession, source == "zv" || leaseActive,
                  let index = grantIndex(session, revision: selected.id, scope: scope) {
            if !approval.afterUnlock {
                attempt.trace.decide(.sessionReuse, at: now(), grant: cliGrants[session]?[index].id)
                attempt.tier = .session
                return
            }
            approval.hasMatchingGrant = true
        }
        guard prompt.utf8.count <= 2048 else { throw AssetError.environment }
        // Keep approval and device verification inside the same revocation boundary.
        let id = attempt.id
        pendingGrants[session, default: []].insert(id)
        defer {
            pendingGrants[session]?.remove(id)
            if pendingGrants[session]?.isEmpty == true { pendingGrants[session] = nil }
        }
        let decision = try await ask(approval, host: host, attempt: &attempt)
        switch decision {
        case .deny: throw CLIError.refused
        case .onceOutput:
            guard source == "mcp_run" else { throw CLIError.refused }
            attempt.trace.returnsOutput = true
            tier = .once
        case .once: tier = .once
        case .session:
            guard approval.allowsSession, source == "zv" || leaseActive else { throw CLIError.refused }
            tier = .session
        case .always:
            guard approval.allowsAlways else { throw CLIError.refused }
            tier = .always
        }
        attempt.tier = tier
        try recordCLI(event(attempt, box: session.box, .unfinished), box: session.box)
        try Task.checkCancellation()
        _ = try key(session)
        guard pendingGrants[session]?.contains(id) == true else { throw CLIError.refused }
        if let pair = scope.pair, !isActiveMCP(pair) { throw CLIError.refused }
        // Keep the full request for approval and size validation, but identify only the target in Touch ID.
        guard let executable = approval.argv.first else { throw CLIError.refused }
        let command = Self.shortPromptTarget((executable as NSString).lastPathComponent)
        let reason = source == "zv"
            ? authenticationReason("确认向已批准的 CLI 命令「%@」提供环境变量", command)
            : authenticationReason("确认 MCP 执行已批准的命令「%@」", command)
        try await approveSensitiveUse(session, reason: reason)
        try Task.checkCancellation()
        _ = try key(session)
        guard pendingGrants[session]?.contains(id) == true else { throw CLIError.refused }
        if let pair = scope.pair, !isActiveMCP(pair) { throw CLIError.refused }
    }

    /// No suspension between the last scope check and delivery. A failed audit must not
    /// publish a grant. Persistent rules share the audit transaction, memory changes follow it.
    func commitAuthorization(_ session: Session, selected: Revision, scope: CLIScope,
                                     attempt pending: inout Attempt, result: CLIAuditEvent.Result) throws {
        try Task.checkCancellation()
        let current = try usable(.environment, session)
        guard let entry = selected.value, current.named[entry.title] == selected else { throw VaultError.changed }
        let box = session.box
        // Publish the link only if the new grant and its audit entry both commit.
        var attempt = pending
        if attempt.trace.decision == .approved, attempt.tier == .session || attempt.tier == .always {
            // Another approval may have committed during the system prompt.
            guard grantIndex(session, revision: selected.id, scope: scope) == nil else { throw VaultError.changed }
            attempt.trace.grantID = attempt.id
        }
        let audit = event(attempt, box: box, result)
        switch (attempt.tier, attempt.trace.decision) {
        case (.once, .approved):
            try recordCLI(audit, box: box)
        case (.always, .approved):
            let rule = CLIRule(id: attempt.id, item: scope.item, revision: selected.id, title: entry.title,
                               variables: scope.names, location: scope.location, argv0: attempt.argv0,
                               interpreter: Self.isInterpreter(attempt.argv0), created: now(),
                               source: scope.source, sshKey: scope.sshKey, redact: scope.redact)
            try recordCLI(audit, box: box) { db in
                try self.saveCLIRule(rule, scope: scope, box: box, currentRevisions: Set(current.map(\.id)), db: db)
            }
        case (.always, .ruleReuse):
            try recordCLI(audit, box: box) { db in
                guard try self.readCLIRules(db, box: box).items.contains(where: { $0.id == attempt.trace.grantID })
                else { throw CLIError.refused }
            }
        case (.session, .approved):
            let ttl = Self.cliSessionTTL
            let grant = CLISessionGrant(id: attempt.id, item: selected.item, revision: selected.id, variables: scope.names, location: scope.location,
                                        expires: now().addingTimeInterval(ttl), deadline: .now.advanced(by: .seconds(ttl)),
                                        originalCommand: attempt.argv0,
                                        source: scope.source, sshKey: scope.sshKey,
                                        redact: scope.redact, lease: scope.lease, command: scope.command,
                                        commandPreview: scope.commandPreview)
            try recordCLI(audit, box: box) { db in
                if scope.source == "zv", !entry.isHighRisk,
                   try self.readCLIRules(db, box: box).items.contains(where: { scope.matches($0, revision: selected.id) }) {
                    throw VaultError.changed
                }
            }
            cliGrants[session, default: []].append(grant)
        case (.session, .sessionReuse):
            guard let id = attempt.trace.grantID,
                  grantIndex(session, revision: selected.id, scope: scope, matching: id) != nil
            else { throw CLIError.refused }
            try recordCLI(audit, box: box)
        default: throw CLIError.refused
        }
        pending.trace = attempt.trace
    }

    func recordRefusal(_ error: Error, vault: String, attempt: inout Attempt) {
        // A refusal releases nothing, so a failed denial record cannot weaken the boundary.
        if attempt.box == nil {
            attempt.box = try? catalogBox(at: url(vault))
        }
        if let box = attempt.box { try? recordCLI(event(attempt, box: box, .init(error: error)), box: box) }
    }
}
