import Foundation

/// One upstream call made on behalf of an agent. It never carries credentials.
public struct HTTPCall: Codable, Equatable, Sendable {
    public let service: String
    public let method: String
    public let path: String
    public let query: [String:String]?
    public let headers: [String:String]?
    public let body: String?

    public init(service: String, method: String, path: String, query: [String:String]? = nil,
                headers: [String:String]? = nil, body: String? = nil) {
        self.service = service; self.method = method; self.path = path
        self.query = query; self.headers = headers; self.body = body
    }
}

/// Already redacted. The credential never reaches the caller.
public struct HTTPReply: Codable, Equatable, Sendable {
    public let status: Int
    public let headers: [String:String]
    public let body: String
    public let truncated: Bool
    public let redacted: Int
}

public struct HTTPTransport: Sendable {
    public var resolve: @Sendable (String) async -> [String]
    /// Sends one request without following redirects. Returns at most `limit` body bytes and whether more existed.
    public var send: @Sendable (URLRequest, Int) async throws -> (HTTPURLResponse, Data, Bool)

    public init(resolve: @escaping @Sendable (String) async -> [String],
                send: @escaping @Sendable (URLRequest, Int) async throws -> (HTTPURLResponse, Data, Bool)) {
        self.resolve = resolve; self.send = send
    }

    func requirePublicDestination(_ host: String) async throws {
        try Task.checkCancellation()
        let addresses = await resolve(host)
        try Task.checkCancellation()
        guard !addresses.isEmpty, !addresses.contains(where: HTTPGuard.isPrivate) else { throw CLIError.refused }
    }

    public static func live(protocolClasses: [AnyClass]? = nil) -> HTTPTransport {
        let client = BoundedHTTPClient(protocolClasses: protocolClasses)
        return HTTPTransport(resolve: { await HTTPGuard.resolve($0) },
                             send: { try await client.send($0, limit: $1) })
    }
}

enum HTTPGuard {
    static let methods: Set<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    static let bodyLimit = 1_048_576
    static let reserved: Set<String> = [
        "host", "authorization", "proxy-authorization", "cookie", "set-cookie", "content-length", "transfer-encoding",
        "connection", "upgrade", "te", "trailer", "keep-alive", "expect", "forwarded", "via", "x-real-ip",
        "x-http-method-override", "x-method-override"
    ]
    private static let blockedSuffixes = [".local", ".internal", ".localhost", ".localdomain", ".lan", ".home", ".corp", ".intranet"]
    // A decoded path cannot introduce another escape layer or change URL components.
    private static let pathDelimiters = CharacterSet(charactersIn: "%\\?#")
    static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    static func isToken(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 128 && text.range(of: #"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"#, options: .regularExpression) != nil
    }

    static func isPlain(_ text: String) -> Bool {
        !text.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// Validate the encoded path without rewriting the bytes used for matching and transport.
    static func validPath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.utf8.count <= 2048,
              let parts = URLComponents(string: path, encodingInvalidCharacters: false),
              parts.percentEncodedPath == path, let decoded = path.removingPercentEncoding,
              isPlain(decoded), decoded.rangeOfCharacter(from: pathDelimiters) == nil else { return false }
        return !decoded.components(separatedBy: "/").contains { $0 == "." || $0 == ".." }
    }

    static func validHost(_ host: String) -> Bool {
        let host = host.lowercased()
        guard host.contains("."), host.utf8.count <= 253, !host.hasPrefix("."), !host.hasSuffix("."),
              host.range(of: #"^[a-z0-9.-]+$"#, options: .regularExpression) != nil,
              !blockedSuffixes.contains(where: { host.hasSuffix($0) }) else { return false }
        // IP literals, including the shorthand forms some resolvers accept, are never valid upstreams.
        return host.range(of: #"^[0-9.]+$"#, options: .regularExpression) == nil && parse(host) == nil
    }

    private static func parse(_ text: String) -> Data? {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return withUnsafeBytes(of: &v4) { Data($0) } }
        if inet_pton(AF_INET6, text, &v6) == 1 { return withUnsafeBytes(of: &v6) { Data($0) } }
        return nil
    }

    // IPv4-mapped IPv6 and the well-known NAT64 prefix both carry IPv4 in the last 32 bits.
    private static let embeddedIPv4Prefixes = ["::ffff:0:0", "64:ff9b::"].map { parse($0)!.prefix(12) }

    /// Loopback, private, link-local, CGNAT, multicast, reserved and mapped forms of them.
    static func isPrivate(_ address: String) -> Bool {
        guard let raw = parse(address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) else { return true }
        let bytes = Array(raw)
        if bytes.count == 4 { return isPrivateV4(bytes) }
        if bytes.dropLast(4).allSatisfy({ $0 == 0 }) { return true } // ::, ::1 and IPv4-compatible
        if embeddedIPv4Prefixes.contains(raw.prefix(12)) { return isPrivateV4(Array(bytes.suffix(4))) }
        return bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || bytes[0] == 0xff
            || (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8)
    }

    private static func isPrivateV4(_ b: [UInt8]) -> Bool {
        b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
            || (b[0] == 100 && (64...127).contains(b[1])) || (b[0] == 169 && b[1] == 254)
            || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168)
            || (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (18...19).contains(b[1]))
    }

    // getaddrinfo is blocking. Bound outstanding system calls independently of
    // socket lifetimes so a canceled request can release its socket immediately.
    private static let resolverQueue: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "ZeroVault.HTTPResolver"
        queue.maxConcurrentOperationCount = 4
        return queue
    }()

    static func resolve(_ host: String,
                        lookup: @escaping @Sendable (String) -> [String] = { addresses(of: $0) }) async -> [String] {
        guard !Task.isCancelled else { return [] }
        let (results, continuation) = AsyncStream<[String]>.makeStream()
        let operation = BlockOperation {
            continuation.yield(lookup(host))
            continuation.finish()
        }
        continuation.onTermination = { _ in operation.cancel() }
        resolverQueue.addOperation(operation)
        var iterator = results.makeAsyncIterator()
        return await iterator.next() ?? []
    }

    private static func addresses(of host: String) -> [String] {
        var hints = addrinfo(), result: UnsafeMutablePointer<addrinfo>?
        hints.ai_socktype = SOCK_STREAM
        guard getaddrinfo(host, "443", &hints, &result) == 0, let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var found: [String] = []
        for pointer in sequence(first: first, next: { $0.pointee.ai_next }) {
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(pointer.pointee.ai_addr, pointer.pointee.ai_addrlen, &buffer,
                              socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { return [] }
            found.append(String(cString: buffer))
        }
        return found
    }

    static func encode(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "" }

    /// Shape checks that need no vault state.
    static func validate(_ call: HTTPCall) -> Bool {
        guard !call.service.isEmpty, call.service.utf8.count <= 256, methods.contains(call.method), validPath(call.path),
              (call.body?.utf8.count ?? 0) <= bodyLimit, call.body == nil || !["GET", "HEAD"].contains(call.method),
              (call.query?.count ?? 0) <= 32, (call.headers?.count ?? 0) <= 16 else { return false }
        for (name, value) in call.query ?? [:] where name.isEmpty || name.utf8.count > 256 || value.utf8.count > 2048 || !isPlain(name + value) {
            return false
        }
        var seen = Set<String>()
        for (name, value) in call.headers ?? [:] {
            guard isToken(name), value.utf8.count <= 1024, isPlain(value), !reserved.contains(name.lowercased()),
                  !name.lowercased().hasPrefix("x-forwarded-"), !name.lowercased().hasPrefix("proxy-"),
                  seen.insert(name.lowercased()).inserted else { return false }
        }
        return true
    }
}

/// A service is an environment set whose reserved `ZV_HTTP_*` variables describe one fixed HTTPS upstream.
/// Compile only the original placeholders. A credential is never interpreted as template text.
private struct CredentialTemplate {
    private enum Part {
        case literal(String)
        case field(String)
    }

    private let parts: [Part]
    let references: Set<String>

    init(_ source: String, fields: [String: String]) throws {
        guard source.utf8.count <= 4096, HTTPGuard.isPlain(source) else { throw AssetError.environment }
        var parts: [Part] = []
        var names = Set<String>()
        var remaining = 4096
        func literal(_ text: Substring) throws {
            guard !text.contains("{"), !text.contains("}"), text.utf8.count <= remaining else { throw AssetError.environment }
            remaining -= text.utf8.count
            if !text.isEmpty { parts.append(.literal(String(text))) }
        }
        var start = source.startIndex
        for match in source.matches(of: #/\{([A-Za-z_][A-Za-z_0-9]*)\}/#) {
            try literal(source[start..<match.range.lowerBound])
            let name = String(match.output.1)
            guard !name.hasPrefix(HTTPService.prefix), let value = fields[name], !value.isEmpty,
                  value.utf8.count <= remaining, HTTPGuard.isPlain(value) else { throw AssetError.environment }
            remaining -= value.utf8.count
            names.insert(name)
            parts.append(.field(name))
            start = match.range.upperBound
        }
        try literal(source[start...])
        guard !names.isEmpty else { throw AssetError.environment }
        self.parts = parts
        references = names
    }

    func render(_ fields: [String: String]) throws -> String {
        var header = ""
        for part in parts {
            switch part {
            case .literal(let text): header += text
            case .field(let name):
                guard let value = fields[name], !value.isEmpty, value.utf8.count <= 4096 - header.utf8.count,
                      HTTPGuard.isPlain(value) else { throw AssetError.environment }
                header += value
            }
        }
        guard header.utf8.count <= 4096 else { throw AssetError.environment }
        return header
    }
}

struct HTTPService {
    static let prefix = "ZV_HTTP_"
    struct Rule: Equatable {
        let method: String
        let path: String
        var text: String { method + " " + path }
        func permits(_ method: String, _ path: String) -> Bool {
            guard method == self.method else { return false }
            return self.path.hasSuffix("*") ? path.hasPrefix(String(self.path.dropLast())) : path == self.path
        }
    }

    let host: String
    let basePath: String
    let authName: String
    private let authTemplate: CredentialTemplate
    let allow: [Rule]
    let rate: Int
    var references: Set<String> { authTemplate.references }
    var origin: String { "https://" + host }

    /// Nil when the set declares no upstream. Throws when it declares one that is unsafe or malformed.
    static func parse(_ fields: [String:String]) throws -> HTTPService? {
        let configuration = fields.keys.filter { $0.hasPrefix(prefix) }
        guard !configuration.isEmpty else { return nil }
        guard configuration.allSatisfy({ ["ZV_HTTP_BASE", "ZV_HTTP_AUTH", "ZV_HTTP_ALLOW", "ZV_HTTP_RATE"].contains($0) }),
              let base = fields[prefix + "BASE"] else { throw AssetError.environment }
        guard let components = URLComponents(string: base, encodingInvalidCharacters: false), components.scheme == "https", components.user == nil,
              components.password == nil, components.query == nil, components.fragment == nil,
              components.port == nil || components.port == 443, let host = components.host?.lowercased(),
              HTTPGuard.validHost(host) else { throw AssetError.environment }
        let path = components.percentEncodedPath
        guard path.isEmpty || HTTPGuard.validPath(path) else { throw AssetError.environment }
        let basePath = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard let auth = fields[prefix + "AUTH"], let colon = auth.firstIndex(of: ":") else { throw AssetError.environment }
        let name = String(auth[..<colon]).trimmingCharacters(in: .whitespaces)
        let template = String(auth[auth.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        guard HTTPGuard.isToken(name), name.lowercased() == "authorization" || !HTTPGuard.reserved.contains(name.lowercased())
        else { throw AssetError.environment }
        let credential = try CredentialTemplate(template, fields: fields)
        let rules = try (fields[prefix + "ALLOW"] ?? "").split(separator: ",").map { item -> Rule in
            let parts = item.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count == 2, HTTPGuard.methods.contains(String(parts[0])), parts[1].hasPrefix("/") else { throw AssetError.environment }
            let stem = parts[1].hasSuffix("*") ? String(parts[1].dropLast()) : String(parts[1])
            guard !stem.contains("*"), HTTPGuard.validPath(stem) else { throw AssetError.environment }
            return Rule(method: String(parts[0]), path: String(parts[1]))
        }
        guard !rules.isEmpty, rules.count <= 64 else { throw AssetError.environment }
        let rate = try fields[prefix + "RATE"].map { text -> Int in
            guard let value = Int(text), (1...600).contains(value) else { throw AssetError.environment }
            return value
        } ?? 30
        return HTTPService(host: host, basePath: basePath, authName: name, authTemplate: credential, allow: rules, rate: rate)
    }

    func header(_ fields: [String:String]) throws -> String {
        try authTemplate.render(fields)
    }

    func url(for call: HTTPCall) throws -> URL {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.percentEncodedPath = basePath + call.path
        if let query = call.query, !query.isEmpty {
            components.percentEncodedQuery = query.sorted { $0.key < $1.key }
                .map { HTTPGuard.encode($0.key) + "=" + HTTPGuard.encode($0.value) }.joined(separator: "&")
        }
        guard let url = components.url, url.host?.lowercased() == host else { throw AssetError.environment }
        return url
    }
}

/// Replaces secret values and common Base64, URL and JSON encodings with `[REDACTED:NAME]`.
struct HTTPRedactor {
    private struct Pattern {
        let bytes: [UInt8]
        let replacement: [UInt8]
    }
    private let byFirstByte: [UInt8: [Pattern]]
    let reach: Int

    init(secrets: [(name: String, value: String)]) throws {
        var patterns: [Pattern] = []
        for (name, value) in secrets where !value.isEmpty {
            let standard = Data(value.utf8).base64EncodedString()
            let url = standard.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            let encoded = HTTPGuard.encode(value)
            var forms: Set<String> = [value, standard, url, encoded, encoded.replacingOccurrences(of: "%20", with: "+")]
            for form in [standard, url] {
                forms.insert(form.trimmingCharacters(in: CharacterSet(charactersIn: "=")))
            }
            forms.formUnion(try AccessJSON.credentialForms(value))
            let replacement = Array(("[REDACTED:" + name + "]").utf8)
            for form in forms where !form.isEmpty {
                patterns.append(Pattern(bytes: Array(form.utf8), replacement: replacement))
            }
        }
        patterns.sort { $0.bytes.count > $1.bytes.count }
        reach = patterns.first?.bytes.count ?? 0
        byFirstByte = Dictionary(grouping: patterns) { $0.bytes[0] }
    }

    // Match original bytes only. Read-ahead can finish a match but cannot refill
    // the output after a shortening replacement, even if the transfer ended there.
    func apply(_ data: Data, more: Bool = false, limit: Int = .max) -> (text: String, hits: Int, truncated: Bool) {
        let bytes = Array(data)
        let end = more ? max(0, bytes.count - reach) : bytes.count
        let inputLimit = min(end, limit)
        var result: [UInt8] = []
        var cursor = 0, coveredUntil = 0, hits = 0
        scan: while cursor < end {
            // A second credential can start inside the first and extend beyond it.
            let covered = cursor < coveredUntil
            if !covered && (cursor >= inputLimit || result.count >= limit) { break }
            if let match = byFirstByte[bytes[cursor]]?.first(where: {
                cursor + $0.bytes.count > coveredUntil && bytes[cursor...].starts(with: $0.bytes)
            }) {
                if !covered {
                    hits += 1
                    guard match.replacement.count <= limit - result.count else { break }
                    result += match.replacement
                }
                coveredUntil = cursor + match.bytes.count
            } else if !covered && bytes[cursor] >= 0x80 {
                // A malformed sequence can expand to U+FFFD. Charge the encoded
                // scalar to the output budget and its original width to the input.
                var parser = UTF8.ForwardParser()
                var input = bytes[cursor...].makeIterator()
                let scalar: UTF8.EncodedScalar
                let width: Int
                switch parser.parseScalar(from: &input) {
                case .valid(let value): (scalar, width) = (value, value.count)
                case .error(let length): (scalar, width) = (UTF8.encodedReplacementCharacter, length)
                case .emptyInput: break scan
                }
                guard width <= inputLimit - cursor, scalar.count <= limit - result.count else { break }
                result.append(contentsOf: scalar)
                cursor += width
                continue
            } else if !covered {
                result.append(bytes[cursor])
            }
            cursor += 1
        }
        return (String(decoding: result, as: UTF8.self), hits, more || cursor < end)
    }
}
