import CryptoKit
import Foundation
import Security
#if os(macOS)
import AppKit
import AuthenticationServices
#elseif canImport(UIKit)
import UIKit
import AuthenticationServices
#endif

/// Seam for HTTP so Drive traffic can be replayed with synthetic responses.
protocol DriveTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

struct URLSessionDriveTransport: DriveTransport {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        guard let http = response as? HTTPURLResponse else { throw VaultSyncError.interrupted }
        return (data, http)
    }
}

enum GoogleDriveScope: String, Sendable {
    /// Personal vaults, hidden in `appDataFolder`.
    case appData = "https://www.googleapis.com/auth/drive.appdata"
    /// Shared vault folders only; requested incrementally when a shared vault is created or joined.
    case file = "https://www.googleapis.com/auth/drive.file"
}

struct GoogleDriveToken: Codable, Equatable, Sendable {
    var accessToken: String
    var refreshToken: String
    var expiresAt: Date
    var scopes: [String] = [GoogleDriveScope.appData.rawValue]

    init(accessToken: String, refreshToken: String, expiresAt: Date, scopes: [String] = [GoogleDriveScope.appData.rawValue]) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.scopes = scopes
    }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        accessToken = try values.decode(String.self, forKey: .accessToken)
        refreshToken = try values.decode(String.self, forKey: .refreshToken)
        expiresAt = try values.decode(Date.self, forKey: .expiresAt)
        scopes = try values.decodeIfPresent([String].self, forKey: .scopes) ?? [GoogleDriveScope.appData.rawValue]
    }
    func grants(_ scope: GoogleDriveScope) -> Bool { scopes.contains(scope.rawValue) }
}

/// Tokens live only here. They never reach SQLite, logs, backups or synced ciphertext.
protocol GoogleDriveTokenStore: Sendable {
    func load() throws -> GoogleDriveToken?
    func save(_ token: GoogleDriveToken) throws
    func clear() throws
}

struct KeychainGoogleDriveTokenStore: GoogleDriveTokenStore {
    let service: String
    var group: String?
    init(service: String = "ZeroVault.GoogleDrive", group: String? = nil) {
        self.service = service
        self.group = group
    }
    private var query: [String: Any] {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service, kSecAttrAccount as String: "token"]
        if let group {
            query[kSecAttrAccessGroup as String] = group
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }
    func load() throws -> GoogleDriveToken? {
        var lookup = query
        lookup[kSecReturnData as String] = true
        var value: CFTypeRef?
        switch SecItemCopyMatching(lookup as CFDictionary, &value) {
        case errSecSuccess:
            guard let data = value as? Data else { throw VaultError.keychain }
            return try JSONDecoder().decode(GoogleDriveToken.self, from: data)
        case errSecItemNotFound: return nil
        default: throw VaultError.keychain
        }
    }
    func save(_ token: GoogleDriveToken) throws {
        let data = try JSONEncoder().encode(token)
        let update = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw VaultError.keychain }
        var create = query
        create[kSecValueData as String] = data
        create[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(create as CFDictionary, nil) == errSecSuccess else { throw VaultError.keychain }
    }
    func clear() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw VaultError.keychain }
    }
}

/// OAuth 2.0 authorization-code flow with PKCE for an installed app; only the `drive.appdata` scope is requested.
struct GoogleDriveOAuth: Sendable {
    static let authorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
    static let tokenEndpoint = "https://oauth2.googleapis.com/token"
    let clientID: String
    let redirectURI: String
    let transport: DriveTransport

    static func pkce() throws -> (verifier: String, challenge: String) {
        let verifier = base64URL(try Cipher.random(32))
        return (verifier, base64URL(Data(SHA256.hash(data: Data(verifier.utf8)))))
    }
    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    /// Personal sign-in asks for `drive.appdata` only. Sharing adds `drive.file` on top of what was already granted.
    func authorizationURL(challenge: String, state: String, scopes: [GoogleDriveScope] = [.appData]) throws -> URL {
        var parts = URLComponents(string: Self.authorizationEndpoint)!
        parts.queryItems = [
            .init(name: "client_id", value: clientID), .init(name: "redirect_uri", value: redirectURI),
            .init(name: "response_type", value: "code"), .init(name: "scope", value: scopes.map(\.rawValue).joined(separator: " ")),
            .init(name: "code_challenge", value: challenge), .init(name: "code_challenge_method", value: "S256"),
            .init(name: "state", value: state), .init(name: "access_type", value: "offline"), .init(name: "prompt", value: "consent")
        ]
        if scopes.contains(.file) { parts.queryItems?.append(.init(name: "include_granted_scopes", value: "true")) }
        guard let url = parts.url else { throw VaultSyncError.configuration }
        return url
    }
    /// Extracts the code from the redirect, rejecting a mismatched `state` or an error response.
    func code(from callback: URL, state: String) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        guard value("state") == state, value("error") == nil, let code = value("code"), !code.isEmpty else { throw VaultSyncError.authRequired }
        return code
    }
    func exchange(code: String, verifier: String) async throws -> GoogleDriveToken {
        try await token(["grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                         "client_id": clientID, "redirect_uri": redirectURI], previous: nil, scopes: [GoogleDriveScope.appData.rawValue])
    }
    func refresh(_ token: GoogleDriveToken) async throws -> GoogleDriveToken {
        try await self.token(["grant_type": "refresh_token", "refresh_token": token.refreshToken, "client_id": clientID],
                             previous: token.refreshToken, scopes: token.scopes)
    }
    private func token(_ form: [String: String], previous: String?, scopes: [String]) async throws -> GoogleDriveToken {
        struct Response: Decodable { let access_token: String; let refresh_token: String?; let expires_in: Double; let scope: String? }
        var request = URLRequest(url: URL(string: Self.tokenEndpoint)!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        request.httpBody = Data(form.sorted { $0.key < $1.key }.map {
            $0.key + "=" + ($0.value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")
        }.joined(separator: "&").utf8)
        let (data, response) = try await transport.send(request)
        switch response.statusCode {
        case 200..<300:
            guard let parsed = try? JSONDecoder().decode(Response.self, from: data),
                  let refresh = parsed.refresh_token ?? previous else { throw VaultSyncError.authRequired }
            return GoogleDriveToken(accessToken: parsed.access_token, refreshToken: refresh, expiresAt: Date().addingTimeInterval(parsed.expires_in),
                                    scopes: parsed.scope.map { $0.split(separator: " ").map(String.init) } ?? scopes)
        case 400, 401: throw VaultSyncError.authRequired
        case 408, 429, 500...599: throw VaultSyncError.interrupted
        default: throw VaultSyncError.authRequired
        }
    }
}

#if os(macOS) || canImport(UIKit)
/// Interactive sign-in through `ASWebAuthenticationSession`.
@MainActor
final class GoogleDriveSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    func authorize(_ oauth: GoogleDriveOAuth, scopes: [GoogleDriveScope] = [.appData]) async throws -> GoogleDriveToken {
        let (verifier, challenge) = try GoogleDriveOAuth.pkce()
        let state = GoogleDriveOAuth.base64URL(try Cipher.random(16))
        let url = try oauth.authorizationURL(challenge: challenge, state: state, scopes: scopes)
        guard let scheme = URL(string: oauth.redirectURI)?.scheme else { throw VaultSyncError.configuration }
        let callback: URL = try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { url, error in
                if let url { continuation.resume(returning: url) } else { continuation.resume(throwing: error ?? VaultSyncError.authRequired) }
            }
            session.presentationContextProvider = self
            self.session = session
            if !session.start() { continuation.resume(throwing: VaultSyncError.authRequired) }
        }
        session = nil
        return try await oauth.exchange(code: oauth.code(from: callback, state: state), verifier: verifier)
    }
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if os(macOS)
        return NSApplication.shared.keyWindow ?? ASPresentationAnchor()
        #else
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        return scene?.windows.first(where: \.isKeyWindow) ?? scene?.windows.first ?? ASPresentationAnchor()
        #endif
    }
}
#endif
