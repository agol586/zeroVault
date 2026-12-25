import XCTest
import VaultCore
@testable import ZeroVaultWorkspace

final class SSHAgentSetupTests: XCTestCase {
    private let agent = URL(fileURLWithPath: "/tmp/Mock Agent/agent.sock")
    private let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

    func testGitHubDefaultHostAndAliasWithEscapedPaths() {
        XCTAssertEqual(SSHAgentSetup.githubSnippet(agent: agent), """
        Host github.com
          User git
          IdentityAgent "/tmp/Mock Agent/agent.sock"
          IdentitiesOnly yes
        """)
        let config = SSHAgentSetup.githubSnippet(
            agent: URL(fileURLWithPath: "/tmp/Mock %h/agent.sock"), alias: "github.com-work",
            publicKeyPath: #"~/.ssh/Mock "Work"\key.pub"#, certificatePath: "~/.ssh/Mock %u-cert.pub")
        XCTAssertEqual(config, #"""
        Host github.com-work
          HostName github.com
          User git
          IdentityAgent "/tmp/Mock %%h/agent.sock"
          IdentityFile "~/.ssh/Mock \"Work\"\\key.pub"
          CertificateFile "~/.ssh/Mock %%u-cert.pub"
          IdentitiesOnly yes
        """#)
        let literalPercent = URL(fileURLWithPath: "/tmp/Mock%00.sock")
        XCTAssertTrue(SSHAgentSetup.githubSnippet(agent: literalPercent)?.contains("Mock%%00.sock") == true)
    }

    func testSigningCommandsUseOnlyLiteralPublicKey() {
        XCTAssertEqual(SSHAgentSetup.gitSigningSnippet(publicKeyLine: key + " Mock's key"), """
        git config --global gpg.format ssh
        git config --global user.signingkey 'key::\(key)'
        git config --global gpg.ssh.program /usr/bin/ssh-keygen
        git config --global commit.gpgsign true
        """)
        let securityKey = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAABHNzaDo="
        XCTAssertTrue(SSHAgentSetup.gitSigningSnippet(publicKeyLine: securityKey)?.contains("'key::\(securityKey)'") == true)
    }

    func testGitSigningAcceptsECDSAKeysWithoutCopyingComments() throws {
        let software = try SSHIdentity(SSHIdentity.generate(.ecdsa)).authorizedKey(comment: nil)
        let mockP384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBGf+g4x2AmTr0xUclqfuVpTu55rMBf8KyTXD751auFQYoJbDh5NAvdDM0yIZM8bkeDz393osPhaHEhtl9DKYwLbrxYlBpxahI7AP9mVW1oz5818o9ENx+mSFu3SRaANeoQ=="
        for key in [software, mockP384] {
            let line = key + " Mock's account"
            let global = try XCTUnwrap(SSHAgentSetup.gitSigningSnippet(publicKeyLine: line))
            XCTAssertTrue(global.contains("'key::\(key)'"))
            let profile = try XCTUnwrap(SSHAgentSetup.gitMultiAccountSigningSnippet(publicKeyLine: line))
            XCTAssertTrue(profile.contains("signingkey = key::\(key)\n"))
            XCTAssertEqual(SSHAgentSetup.allowedSignersLine(email: "mock@example.com", publicKeyLine: line),
                           "mock@example.com namespaces=\"git\" \(key)")
        }
    }

    func testMultiAccountConfigNamesBothFilesAndEscapesDirectory() throws {
        XCTAssertEqual(SSHAgentSetup.gitMultiAccountSigningSnippet(publicKeyLine: key + " mock@example.com"), """
        # ~/.gitconfig
        [includeIf "gitdir:~/work/"]
            path = ~/.gitconfig-work

        # ~/.gitconfig-work
        [gpg]
            format = ssh
        [user]
            signingkey = key::\(key)
        [gpg "ssh"]
            program = /usr/bin/ssh-keygen
        [commit]
            gpgsign = true
        """)
        let config = try XCTUnwrap(SSHAgentSetup.gitMultiAccountSigningSnippet(
            directory: #"~/Mock "A"\B/100%/"#, profileName: "team-2", publicKeyLine: key))
        XCTAssertTrue(config.contains(#"[includeIf "gitdir:~/Mock \"A\"\\B/100%/"]"#))
        XCTAssertTrue(config.contains("path = ~/.gitconfig-team-2\n\n# ~/.gitconfig-team-2"))
        XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(directory: "~/work", publicKeyLine: key))
    }

    func testAllowedSignersAcceptsOneLiteralEmailOrUsesPlaceholder() {
        let email = "mock.dev+work@example.com"
        let suffix = " namespaces=\"git\" \(key)"
        XCTAssertEqual(SSHAgentSetup.allowedSignersLine(email: email, publicKeyLine: key + " mock"), email + suffix)
        for email: String? in [nil, "", "mock", "mock@name", " mock@example.com", "mock @example.com",
                               "mock\n@example.com", "mock\u{7f}@example.com", "*@example.com",
                               "mock@example.com,other@example.com", "${mock}@example.com"] {
            XCTAssertEqual(SSHAgentSetup.allowedSignersLine(email: email, publicKeyLine: key),
                           "<your-email@example.com>" + suffix)
        }
    }

    func testRejectsUnsafeNamesAndMalformedKeyFields() {
        for name in ["", "two names", "mock\"", "mock'", "*", "!mock", "../mock", "工作"] {
            XCTAssertNil(SSHAgentSetup.githubSnippet(agent: agent, alias: name))
            XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(profileName: name, publicKeyLine: key))
        }
        for line in ["", " " + key, "mock AAAA", "ssh-ed25519", "ssh-ed25519 ab'd", "ssh-a'bc AAAA", "ssh-ed25519 !!!"] {
            XCTAssertNil(SSHAgentSetup.gitSigningSnippet(publicKeyLine: line))
            XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(publicKeyLine: line))
            XCTAssertNil(SSHAgentSetup.allowedSignersLine(email: nil, publicKeyLine: line))
        }
    }

    func testRejectsUnsafeInputAcrossAllConfigFormats() {
        // fileURLWithPath drops a trailing NUL. Preserve it in a URL using percent encoding.
        XCTAssertNil(SSHAgentSetup.githubSnippet(agent: URL(string: "file:///tmp/mock%00")!))
        for input in ["\nHost *", "\r", "\t", "\0", "\u{1b}", "\u{7f}", "\u{2028}", "${HOME}"] {
            let path = "/tmp/mock\(input)path"
            let url = URL(fileURLWithPath: path)
            XCTAssertNil(SSHAgentSetup.snippet(agent: url))
            XCTAssertNil(SSHAgentSetup.snippet(agent: agent, publicKey: url))
            XCTAssertNil(SSHAgentSetup.githubSnippet(agent: url))
            XCTAssertNil(SSHAgentSetup.githubSnippet(agent: agent, alias: "mock" + input))
            XCTAssertNil(SSHAgentSetup.githubSnippet(agent: agent, publicKeyPath: path))
            XCTAssertNil(SSHAgentSetup.githubSnippet(agent: agent, certificatePath: path))
            XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(directory: path + "/", publicKeyLine: key))
            XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(profileName: "mock" + input, publicKeyLine: key))
            let line = key + " mock" + input
            XCTAssertNil(SSHAgentSetup.gitSigningSnippet(publicKeyLine: line))
            XCTAssertNil(SSHAgentSetup.gitMultiAccountSigningSnippet(publicKeyLine: line))
            XCTAssertNil(SSHAgentSetup.allowedSignersLine(email: nil, publicKeyLine: line))
        }
    }

    func testSuggestedFilenameIsOneBoundedVisibleComponent() {
        XCTAssertEqual(SSHAgentSetup.suggestedPublicKeyFilename(title: "../Mock Work\n\"Key\""), "Mock-Work-Key.pub")
        XCTAssertEqual(SSHAgentSetup.suggestedPublicKeyFilename(title: "工作.pub"), "工作.pub")
        XCTAssertEqual(SSHAgentSetup.suggestedPublicKeyFilename(title: "../\t${"), "id_zerovault.pub")
        XCTAssertLessThan(SSHAgentSetup.suggestedPublicKeyFilename(title: String(repeating: "测", count: 300)).utf8.count, 256)
    }

    func testDeveloperSetupSnippetsEncodeJSONAndQuotePaths() throws {
        let devPath = "/Applications/ZeroVault Dev's.app/Contents/Helpers/zv"
        let jsonText = try XCTUnwrap(DeveloperSetupSnippets.mcpJSON(executablePath: devPath))
        let decoded = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(jsonText.utf8)) as? [String: Any])
        let servers = try XCTUnwrap(decoded["mcpServers"] as? [String: Any])
        let zv = try XCTUnwrap(servers["zerovault"] as? [String: Any])
        XCTAssertEqual(zv["command"] as? String, devPath)
        XCTAssertEqual(zv["args"] as? [String], ["mcp"])

        let quoted = "'/Applications/ZeroVault Dev'\\''s.app/Contents/Helpers/zv'"
        XCTAssertEqual(DeveloperSetupSnippets.claudeCodeCommand(executablePath: devPath), "claude mcp add zerovault -- \(quoted) mcp")
        XCTAssertEqual(DeveloperSetupSnippets.codexCommand(executablePath: devPath), "codex mcp add zerovault -- \(quoted) mcp")
        XCTAssertEqual(DeveloperSetupSnippets.installCLICommand(executablePath: devPath), "mkdir -p ~/.local/bin && ln -sf \(quoted) ~/.local/bin/zv")

        XCTAssertTrue(DeveloperSetupSnippets.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/ZeroVault.app")))
        XCTAssertFalse(DeveloperSetupSnippets.isInApplicationsFolder(URL(fileURLWithPath: "/tmp/ZeroVault.app")))

        let vscodeText = try XCTUnwrap(DeveloperSetupSnippets.vscodeMCPJSON(executablePath: devPath))
        let vscodeDecoded = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(vscodeText.utf8)) as? [String: Any])
        let serversDict = try XCTUnwrap(vscodeDecoded["servers"] as? [String: Any])
        let vscodeZV = try XCTUnwrap(serversDict["zerovault"] as? [String: Any])
        XCTAssertEqual(vscodeZV["type"] as? String, "stdio")
        XCTAssertEqual(vscodeZV["command"] as? String, devPath)
        XCTAssertEqual(vscodeZV["args"] as? [String], ["mcp"])

        XCTAssertEqual(DeveloperSetupSnippets.addLocalBinToPathCommand(),
                       #"echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc"#)
        XCTAssertEqual(DeveloperSetupSnippets.sshHostConfigSnippet(agent: agent, host: "github.com"),
                       "Host github.com\n    IdentityAgent \"/tmp/Mock Agent/agent.sock\"")
        XCTAssertNil(DeveloperSetupSnippets.sshHostConfigSnippet(agent: agent, host: "bad host"))
        XCTAssertNil(DeveloperSetupSnippets.sshHostConfigSnippet(agent: agent, host: " "))
        XCTAssertEqual(DeveloperSetupSnippets.sshExportCommand(agent: agent),
                       "export SSH_AUTH_SOCK='/tmp/Mock Agent/agent.sock'")
        XCTAssertEqual(DeveloperSetupSnippets.sshVerifyCommand(agent: agent),
                       "SSH_AUTH_SOCK='/tmp/Mock Agent/agent.sock' /usr/bin/ssh-add -L")
        XCTAssertEqual(DeveloperSetupSnippets.sshQuickCommand(vaultName: "Work's Vault", keyTitle: "deploy"),
                       "zv ssh --vault 'Work'\\''s Vault' --key 'deploy' user@example.invalid")
        XCTAssertEqual(DeveloperSetupSnippets.sshQuickCommand(vaultName: nil, keyTitle: nil),
                       "zv ssh --vault DefaultVault --key deploy user@example.invalid")
        XCTAssertEqual(DeveloperSetupSnippets.cliQuickRunCommand(vaultName: "Work", setName: "staging"),
                       "zv run --vault 'Work' --set 'staging' -- your-command")
        XCTAssertEqual(DeveloperSetupSnippets.cliQuickRunCommand(vaultName: nil, setName: nil),
                       "zv run --vault Work --set dev -- your-command")
        XCTAssertEqual(DeveloperSetupSnippets.mcpProjectTomlExample(vaultName: "Work \"A\"", envSetName: "dev env", sshKeyName: "id\\work"),
                       "vault = \"Work \\\"A\\\"\"\nssh_key = [\"id\\\\work\"]\n\n[mcp.credentials]\n\"dev env\" = [\"APP_MODE\"]")
        XCTAssertEqual(DeveloperSetupSnippets.mcpProjectTomlExample(vaultName: nil, envSetName: nil, sshKeyName: nil),
                       "vault = \"Work\"\nssh_key = [\"work-ssh\"]\n\n[mcp.credentials]\ndev = [\"APP_MODE\"]")
    }
}
