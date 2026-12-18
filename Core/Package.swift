// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "VaultCore",
    platforms: [.macOS("15.0"), .iOS("18.0")],
    products: [.library(name: "VaultCore", targets: ["VaultCore"])],
    targets: [
        .target(name: "CArgon2", path: ".external/argon2", exclude: ["LICENSE"], cSettings: [.define("ARGON2_NO_THREADS")]),
        .target(name: "CWallet", exclude: ["UPSTREAM.md", "LICENSE", "upstream/LICENSE", "upstream/AUTHORS",
                                           "upstream/CONTRIBUTORS", "upstream/ed25519-donna/README.md"],
                cSettings: [.headerSearchPath("upstream"), .define("USE_ETHEREUM", to: "1"),
                            .define("USE_BIP32_CACHE", to: "0"),
                            .define("blake2b", to: "zv_wallet_blake2b"),
                            .define("blake2b_init_param", to: "zv_wallet_blake2b_init_param")]),
        .target(name: "CMLDSA44", exclude: ["UPSTREAM.md"],
                cSettings: [.headerSearchPath("../../.external")]),
        .systemLibrary(name: "CSQLite"),
        .target(name: "VaultCore", dependencies: ["CArgon2", "CSQLite", "CWallet", "CMLDSA44"], resources: [.copy("Wordlists")]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"])
    ]
)
