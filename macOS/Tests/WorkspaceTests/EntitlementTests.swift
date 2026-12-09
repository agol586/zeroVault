import XCTest

final class EntitlementTests: XCTestCase {
    /// `http_request` makes outbound HTTPS calls from the sandboxed host, which needs com.apple.security.network.client.
    func testHostTargetsAllowOutgoingNetwork() throws {
        let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("ZeroVault.xcodeproj/project.pbxproj")
        let text = try String(contentsOf: project, encoding: .utf8)
        XCTAssertTrue(text.contains("ENABLE_APP_SANDBOX = YES"))
        XCTAssertGreaterThanOrEqual(text.components(separatedBy: "ENABLE_OUTGOING_NETWORK_CONNECTIONS = YES").count - 1, 2)
    }
}
