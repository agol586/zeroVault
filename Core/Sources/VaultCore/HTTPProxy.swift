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

    private final class BoundedDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let limit: Int
        private var continuation: CheckedContinuation<(HTTPURLResponse, Data, Bool), Error>?
        private var response: HTTPURLResponse?
        private var data = Data()
        private var truncated = false

        init(limit: Int, continuation: CheckedContinuation<(HTTPURLResponse, Data, Bool), Error>) {
            self.limit = max(0, limit)
            self.continuation = continuation
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            guard let http = response as? HTTPURLResponse else {
                completionHandler(.cancel)
                return
            }
            self.response = http
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let remaining = limit - data.count
            if chunk.count > remaining {
                if remaining > 0 { data.append(chunk.prefix(remaining)) }
                truncated = true
                dataTask.cancel()
            } else {
                data.append(chunk)
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            defer { continuation = nil }
            guard let continuation else { return }
            if let http = response, truncated, (error as? URLError)?.code == .cancelled {
                continuation.resume(returning: (http, data, true))
            } else if let error {
                continuation.resume(throwing: error)
            } else if let http = response {
                continuation.resume(returning: (http, data, truncated))
            } else {
                continuation.resume(throwing: URLError(.badServerResponse))
            }
        }
    }

    // Cancellation may arrive before the delegate has installed its continuation.
    private final class Transfer: @unchecked Sendable {
        private let lock = NSLock()
        private var task: URLSessionDataTask?
        private var cancelled = false

        func start(_ task: URLSessionDataTask) {
            let stopped = lock.withLock {
                self.task = task
                return cancelled
            }
            if stopped { task.cancel() } else { task.resume() }
        }

        func cancel() {
            let current = lock.withLock {
                cancelled = true
                return task
            }
            current?.cancel()
        }
    }

    /// System TLS validation, no cookies, no cache and no redirects.
    public static func live(protocolClasses: [AnyClass]? = nil) -> HTTPTransport {
        HTTPTransport(resolve: { host in await Task.detached { HTTPGuard.addresses(of: host) }.value }, send: { request, limit in
            let configuration = URLSessionConfiguration.ephemeral
            configuration.urlCache = nil
            configuration.httpCookieStorage = nil
            configuration.httpShouldSetCookies = false
            configuration.timeoutIntervalForRequest = 30
            configuration.timeoutIntervalForResource = 60
            if let protocolClasses { configuration.protocolClasses = protocolClasses }
            let transfer = Transfer()
            return try await withTaskCancellationHandler {
                try Task.checkCancellation()
                return try await withCheckedThrowingContinuation { continuation in
                    let queue = OperationQueue()
                    queue.maxConcurrentOperationCount = 1
                    let delegate = BoundedDelegate(limit: limit, continuation: continuation)
                    let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: queue)
                    transfer.start(session.dataTask(with: request))
                    session.finishTasksAndInvalidate()
                }
            } onCancel: { transfer.cancel() }
        })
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
    private static let pathCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@%/")
    static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    static func isToken(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 128 && text.range(of: #"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"#, options: .regularExpression) != nil
    }

    static func isPlain(_ text: String) -> Bool {
        !text.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// Syntax only. The path must already be percent-encoded and may not climb out of the allowed prefix.
    static func validPath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.utf8.count <= 2048, path.unicodeScalars.allSatisfy({ pathCharacters.contains($0) }),
              path.range(of: #"%(?![0-9A-Fa-f]{2})"#, options: .regularExpression) == nil else { return false }
        var current = path
        for _ in 0..<3 {
            guard let decoded = current.removingPercentEncoding else { return false }
            guard isPlain(decoded), !decoded.contains("\\"), !decoded.contains("?"), !decoded.contains("#"),
                  !decoded.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0 == "." || $0 == ".." })
            else { return false }
            if decoded == current { break }
            current = decoded
        }
        return true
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

    /// Loopback, private, link-local, CGNAT, multicast, reserved and mapped forms of them.
    static func isPrivate(_ address: String) -> Bool {
        guard let raw = parse(address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) else { return true }
        let bytes = Array(raw)
        if bytes.count == 4 { return isPrivateV4(bytes) }
        if bytes.dropLast(4).allSatisfy({ $0 == 0 }) { return true } // ::, ::1 and IPv4-compatible
        if bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff { return isPrivateV4(Array(bytes[12...])) }
        if bytes[0] == 0x64, bytes[1] == 0xff, bytes[2] == 0x9b { return isPrivateV4(Array(bytes[12...])) } // NAT64
        return bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || bytes[0] == 0xff
            || (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8)
    }

    private static func isPrivateV4(_ b: [UInt8]) -> Bool {
        b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
            || (b[0] == 100 && (64...127).contains(b[1])) || (b[0] == 169 && b[1] == 254)
            || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168)
            || (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (18...19).contains(b[1]))
    }

    static func addresses(of host: String) -> [String] {
        var hints = addrinfo(), result: UnsafeMutablePointer<addrinfo>?
        hints.ai_socktype = SOCK_STREAM
        guard getaddrinfo(host, "443", &hints, &result) == 0, let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var found: [String] = []
        for pointer in sequence(first: first, next: { $0.pointee.ai_next }) {
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(pointer.pointee.ai_addr, pointer.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                found.append(String(cString: buffer))
            }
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
    let authTemplate: String
    let allow: [Rule]
    let rate: Int
    let references: [String]
    var origin: String { "https://" + host }

    /// Nil when the set declares no upstream. Throws when it declares one that is unsafe or malformed.
    static func parse(_ fields: [String:String]) throws -> HTTPService? {
        guard let base = fields[prefix + "BASE"] else { return nil }
        guard let components = URLComponents(string: base), components.scheme == "https", components.user == nil,
              components.password == nil, components.query == nil, components.fragment == nil,
              components.port == nil || components.port == 443, let host = components.host?.lowercased(),
              HTTPGuard.validHost(host), components.path.isEmpty || HTTPGuard.validPath(components.path) else { throw AssetError.environment }
        let basePath = components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path
        guard let auth = fields[prefix + "AUTH"], let colon = auth.firstIndex(of: ":") else { throw AssetError.environment }
        let name = String(auth[..<colon]).trimmingCharacters(in: .whitespaces)
        let template = String(auth[auth.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        guard HTTPGuard.isToken(name), !["host", "content-length", "transfer-encoding", "connection", "cookie"].contains(name.lowercased()),
              !template.isEmpty else { throw AssetError.environment }
        let references = template.matches(of: #/\{([A-Za-z_][A-Za-z_0-9]*)\}/#).map { String($0.output.1) }
        guard !references.isEmpty, references.allSatisfy({ !$0.hasPrefix(prefix) && fields[$0] != nil }) else { throw AssetError.environment }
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
        return HTTPService(host: host, basePath: basePath, authName: name, authTemplate: template, allow: rules,
                           rate: rate, references: Array(Set(references)))
    }

    func header(_ fields: [String:String]) throws -> String {
        var value = authTemplate
        for name in references { value = value.replacingOccurrences(of: "{" + name + "}", with: fields[name] ?? "") }
        guard HTTPGuard.isPlain(value), value.utf8.count <= 4096 else { throw AssetError.environment }
        return value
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

/// Replaces secret values, and their Base64 and URL-encoded forms, with `[REDACTED:NAME]`.
struct HTTPRedactor {
    private let forms: [(form: String, name: String)]
    /// The longest form, in bytes. A response is read this far past its limit so no form is cut in half.
    let reach: Int

    init(secrets: [(name: String, value: String)]) {
        var found: [(String, String)] = []
        for (name, value) in secrets where !value.isEmpty {
            let data = Data(value.utf8)
            let standard = data.base64EncodedString()
            let url = standard.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            for form in Set([value, standard, standard.trimmingCharacters(in: CharacterSet(charactersIn: "=")), url,
                             url.trimmingCharacters(in: CharacterSet(charactersIn: "=")), HTTPGuard.encode(value)]) {
                found.append((form, name))
            }
        }
        forms = found.sorted { $0.0.utf8.count > $1.0.utf8.count }
        reach = forms.first?.form.utf8.count ?? 0
    }

    func apply(_ text: String) -> (String, Int) {
        var text = text, count = 0
        for (form, name) in forms {
            let pieces = text.components(separatedBy: form)
            guard pieces.count > 1 else { continue }
            count += pieces.count - 1
            text = pieces.joined(separator: "[REDACTED:" + name + "]")
        }
        return (text, count)
    }
}
