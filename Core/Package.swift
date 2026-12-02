// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "VaultCore",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "VaultCore", targets: ["VaultCore"])],
    targets: [
        .target(name: "CArgon2", exclude: ["LICENSE"], cSettings: [.define("ARGON2_NO_THREADS")]),
        .systemLibrary(name: "CSQLite"),
        .target(name: "VaultCore", dependencies: ["CArgon2", "CSQLite"], resources: [.copy("Wordlists")]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"])
    ]
)
