import XCTest
@testable import VaultCore

final class BoundedHTTPClientTests: XCTestCase {
    private final class MockProtocol: URLProtocol, @unchecked Sendable {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func stopLoading() {}
        override func startLoading() {
            let url = request.url!
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
            switch url.host {
            case "api.pwnedpasswords.com":
                XCTAssertEqual(url.absoluteString, "https://api.pwnedpasswords.com/range/E4E5A")
                XCTAssertEqual(request.httpMethod, "GET")
                XCTAssertEqual(request.value(forHTTPHeaderField: "Add-Padding"), "true")
                XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
                XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
                XCTAssertNil(request.httpBody)
                client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data("6DB7C25E6CDCD15099EA3A0E47A2045F2C1:4294967296\r\n".utf8))
            case "oauth2.googleapis.com":
                let next = URL(string: "https://redirect.invalid/token")!
                let redirect = HTTPURLResponse(url: url, statusCode: 307, httpVersion: nil,
                                               headerFields: ["Location": next.absoluteString])!
                client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: next), redirectResponse: redirect)
                // When the redirect is declined URLSession still needs the original 307 response.
                client?.urlProtocol(self, didReceive: redirect, cacheStoragePolicy: .notAllowed)
            case "www.googleapis.com":
                client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data([1, 2]))
                client?.urlProtocol(self, didLoad: Data([3, 4]))
            default:
                XCTFail("Unexpected destination")
                client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                return
            }
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    private let client = BoundedHTTPClient(protocolClasses: [MockProtocol.self])

    func testBreachQuerySendsOnlyPrefixAndMatchesLocally() async throws {
        let count = try await PasswordAudit.breachCount(password: "mock-login-passphrase", using: client)
        XCTAssertEqual(count, 4_294_967_296)
        do {
            _ = try await PasswordAudit.breachCount(password: "", using: client)
            XCTFail("Empty password sent")
        } catch AssetError.breach {}
    }

    func testBreachQueryRejectsDuplicateUnrelatedRows() async throws {
        final class DuplicateRange: URLProtocol, @unchecked Sendable {
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func stopLoading() {}
            override func startLoading() {
                let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                let key = String(repeating: "B", count: 35)
                client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data((key + ":1\r\n" + key.lowercased() + ":2").utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
        }
        let duplicate = BoundedHTTPClient(protocolClasses: [DuplicateRange.self])
        do {
            _ = try await PasswordAudit.breachCount(password: "mock-login-passphrase", using: duplicate)
            XCTFail("Invalid data reported as a completed breach check")
        } catch AssetError.breach {}
    }

    func testBreachFailureDoesNotExposeRequestURLAndAllowsRetry() async throws {
        final class Offline: URLProtocol, @unchecked Sendable {
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func stopLoading() {}
            override func startLoading() {
                let failure = URLError(.notConnectedToInternet, userInfo: [NSLocalizedDescriptionKey: request.url!.absoluteString])
                client?.urlProtocol(self, didFailWithError: failure)
            }
        }
        let offline = BoundedHTTPClient(protocolClasses: [Offline.self])
        do {
            _ = try await PasswordAudit.breachCount(password: "mock-login-passphrase", using: offline)
            XCTFail("Network failure must not be shown as a clean result")
        } catch AssetError.breach {}
        let retry = try await PasswordAudit.breachCount(password: "mock-login-passphrase", using: client)
        XCTAssertEqual(retry, 4_294_967_296)
    }

    func testTokenRequestDoesNotFollowRedirect() async throws {
        var request = URLRequest(url: URL(string: GoogleDriveOAuth.tokenEndpoint)!)
        request.httpMethod = "POST"
        request.httpBody = Data("refresh_token=mock".utf8)
        let transport = URLSessionDriveTransport(client: client)
        do {
            _ = try await transport.send(request, limit: 1024)
            XCTFail("Unexpected successful token response")
        } catch VaultSyncError.interrupted {}
    }

    func testDriveRejectsTruncationWhileAgentCanReportIt() async throws {
        let request = URLRequest(url: URL(string: "https://www.googleapis.com/mock")!)
        let transport = URLSessionDriveTransport(client: client)
        let (data, _) = try await transport.send(request, limit: 4)
        XCTAssertEqual(data, Data([1, 2, 3, 4]))
        do {
            _ = try await transport.send(request, limit: 3)
            XCTFail("Partial cloud object accepted")
        } catch VaultSyncError.sizeLimit {}
        let (_, partial, truncated) = try await client.send(request, limit: 3)
        XCTAssertEqual(partial, Data([1, 2, 3]))
        XCTAssertTrue(truncated)
    }
}
