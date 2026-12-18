// swift-tools-version: 5.9
import PackageDescription

// Compile the same window and menu sources for unhosted tests, without starting the app.
let package = Package(
    name: "ZeroVaultWorkspace",
    defaultLocalization: "zh-Hans",
    platforms: [.macOS("15.0")],
    dependencies: [.package(path: "../Core")],
    targets: [
        .executableTarget(name: "ZeroVaultWorkspace", dependencies: [.product(name: "VaultCore", package: "Core")],
                          path: ".", exclude: ["Tests", "CredentialProvider/Info.plist", "Signing", "ZeroVault.xcodeproj",
                                               "ZeroVault/Info.plist", "ZeroVault/ZeroVault.entitlements",
                                               "TestSupport/AccessAcceptance.swift", "ZeroVault/Assets.xcassets"],
                          sources: ["ZeroVault", "CredentialProvider/CredentialProviderController.swift", "TestSupport/BundledCLIIdentity.swift", "TestSupport/HostedMenus.swift"],
                          resources: [.process("Resources")]),
        .testTarget(name: "WorkspaceTests", dependencies: ["ZeroVaultWorkspace", .product(name: "VaultCore", package: "Core")])
    ]
)
