// The Xcode build generates these signing identities when it embeds the CLI.
// The unhosted test executable has no bundled CLI to authorize.
enum BundledCLIIdentity { static let cdHashes: Set<String> = [] }
