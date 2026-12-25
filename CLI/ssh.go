//go:build darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const systemSSH = "/usr/bin/ssh"
const systemSSHKeygen = "/usr/bin/ssh-keygen"

func gitConfigCount(raw string) uint64 {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return uint64(n)
}

func appendGitConfigEnv(env []string, key, value string) []string {
	var count uint64
	for _, pair := range env {
		if raw, ok := strings.CutPrefix(pair, "GIT_CONFIG_COUNT="); ok {
			count = gitConfigCount(raw)
		}
	}
	index := strconv.FormatUint(count, 10)
	env = setEnv(env, "GIT_CONFIG_COUNT", strconv.FormatUint(count+1, 10))
	env = setEnv(env, "GIT_CONFIG_KEY_"+index, key)
	return setEnv(env, "GIT_CONFIG_VALUE_"+index, value)
}

// OpenSSH takes the first value. Avoid a previous agent's multiplexed connection
// and allow the scoped agent to offer its key even with a global IdentitiesOnly.
func agentOptions() []string {
	return []string{"-o", "IdentityAgent=SSH_AUTH_SOCK", "-o", "IdentitiesOnly=no", "-o", "ControlPath=none", "-o", "IdentityFile=none"}
}

// Keep the project key allowlist, approval and socket lifetime in the run path.
func sshRunArgs(args []string) ([]string, error) {
	flags := newCommandFlags("ssh")
	vault := flags.scope("vault", "target vault")
	key := flags.scope("key", "SSH key name")
	if err := flags.parse(args); err != nil {
		return nil, fmt.Errorf("%w; place SSH options after --", err)
	}
	if flags.NArg() == 0 {
		return nil, errors.New("usage: zv ssh [--vault VAULT] [--key KEY] [--] [SSH options] TARGET [COMMAND]")
	}
	if *key == "" {
		cwd, err := absoluteDir("")
		if err != nil {
			return nil, err
		}
		cfg, err := readProject(cwd)
		if err != nil {
			return nil, err
		}
		switch len(cfg.SSHKeys) {
		case 0:
			return nil, errors.New("no project SSH key found; pass --key or declare ssh_key in .zv.toml")
		case 1:
			*key = cfg.SSHKeys[0]
		default:
			return nil, errors.New(".zv.toml declares multiple SSH keys; select one with --key")
		}
	}
	out := []string{"run", "--ssh-key", *key}
	if *vault != "" {
		out = append(out, "--vault", *vault)
	}
	return append(append(out, "--", systemSSH), flags.Args()...), nil
}

func socketStatus(path string) (string, os.FileInfo) {
	if path == "" {
		return "unset", nil
	}
	info, err := os.Stat(path)
	switch {
	case os.IsNotExist(err):
		return "not found", nil
	case err != nil:
		return "unreadable", nil
	case info.Mode()&os.ModeSocket == 0:
		return "not a socket", nil
	default:
		return "socket detected", info
	}
}

func doctor(w io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	endpoint, err := hostEndpoint()
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "ZeroVault", hostBundleIdentifier)
	sock := os.Getenv("SSH_AUTH_SOCK")
	status, selected := socketStatus(sock)
	cliState, cli := socketStatus(endpoint)
	fmt.Fprintf(w, "ZeroVault CLI  %s\n", cliState)
	var matches []string
	for _, check := range []struct{ name, path string }{
		{"ZeroVault SSH", filepath.Join(filepath.Dir(endpoint), "agent.sock")},
		{"Secretive", filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")},
		{"1Password", filepath.Join(home, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")},
		{"1Password (~/.1password)", filepath.Join(home, ".1password/agent.sock")},
		{"Bitwarden", filepath.Join(home, "Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock")},
		{"Bitwarden (~)", filepath.Join(home, ".bitwarden-ssh-agent.sock")},
	} {
		state, socket := socketStatus(check.path)
		fmt.Fprintf(w, "%s  %s\n", check.name, state)
		// Compare file identities, not path spellings. Agent paths are often symlinks.
		if socket == nil {
			continue
		}
		if cli != nil && os.SameFile(cli, socket) {
			fmt.Fprintf(w, "ZV_SOCKET points to the same socket as %s; verify ZV_SOCKET points to cli.sock.\n", check.name)
		}
		if selected != nil && os.SameFile(selected, socket) {
			matches = append(matches, check.name)
		}
	}
	fmt.Fprintf(w, "SSH_AUTH_SOCK  %s\n", status)
	launchd := strings.HasPrefix(sock, "/private/tmp/com.apple.launchd.") || strings.HasPrefix(sock, "/tmp/com.apple.launchd.")
	if launchd {
		fmt.Fprintln(w, "SSH_AUTH_SOCK uses the macOS launchd agent path.")
	}
	switch {
	case len(matches) > 0:
		fmt.Fprintf(w, "SSH_AUTH_SOCK points to the same socket as %s.\n", strings.Join(matches, ", "))
	case selected != nil:
		// Also check the conventional CLI endpoint if the two variables were swapped.
		_, sibling := socketStatus(filepath.Join(filepath.Dir(endpoint), "cli.sock"))
		if os.SameFile(selected, cli) || os.SameFile(selected, sibling) {
			fmt.Fprintln(w, "SSH_AUTH_SOCK points to the CLI endpoint; point SSH_AUTH_SOCK to agent.sock for ZeroVault SSH.")
		} else if !launchd {
			fmt.Fprintln(w, "SSH_AUTH_SOCK does not match any known agent path above.")
		}
	}
	inspectProject(w)
	inspectGitSigning(w, home)
	fmt.Fprintln(w, "Read-only check; does not connect to agents or evaluate SSH Match rules.")
	path := filepath.Join(home, ".ssh", "config")
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("unable to inspect ~/.ssh/config")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("unable to open ~/.ssh/config")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return errors.New("~/.ssh/config changed; retry")
	}
	if err := inspectSSHConfig(w, f); err != nil {
		return errors.New("failed to read ~/.ssh/config completely")
	}
	return nil
}

// Project names can themselves be paths. Keep only masked labels in shareable output.
func maskedProjectName(name string) string {
	if name == "" {
		return "unset"
	}
	runes := []rune(name)
	if len(runes) < 3 || strings.ContainsAny(name, "/\\") || !validScopeName(name) {
		return "hidden"
	}
	masked := string(runes[0]) + "..." + string(runes[len(runes)-1])
	if masked == name {
		return "hidden"
	}
	return masked
}

func inspectProject(w io.Writer) {
	cwd, err := absoluteDir("")
	if err != nil {
		fmt.Fprintln(w, ".zv.toml  unable to inspect working directory")
		return
	}
	cfg, err := readProject(cwd)
	if err != nil {
		fmt.Fprintln(w, ".zv.toml  invalid or unreadable")
		return
	}
	if cfg.Path == "" {
		fmt.Fprintln(w, ".zv.toml  not found")
		return
	}
	var names []string
	for _, name := range cfg.SSHKeys {
		names = append(names, maskedProjectName(name))
	}
	fmt.Fprintf(w, ".zv.toml  valid (names masked) vault=%s set=%s vars=%d ssh_key=%d %s\n",
		maskedProjectName(cfg.vaultName("")), maskedProjectName(cfg.setName("")), len(cfg.Vars), len(names), strings.Join(names, ", "))
	if cfg.Credentials != nil || len(cfg.SSHKeys) > 0 {
		var count int
		for _, variables := range cfg.Credentials {
			count += len(variables)
		}
		fmt.Fprintf(w, "MCP declaration  sets=%d vars=%d ssh_keys=%d\n", len(cfg.Credentials), count, len(cfg.SSHKeys))
		if err := cfg.checkMCPScope(); err != nil {
			fmt.Fprintf(w, "MCP cannot pair  %s\n", err)
		}
	}
	if gh := cfg.GitHub; gh != nil {
		fmt.Fprintf(w, "[github]  host=%s set=%s token_var=%s ssh_key=%s\n",
			maskedProjectName(gh.Host), maskedProjectName(gh.Set), maskedProjectName(gh.TokenVar), maskedProjectName(gh.SSHKey))
	}
}

func gitFileStatus(home, path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		path = filepath.Join(home, rest)
	}
	// Check access without opening the file, which may be a private key.
	const readAccess = 4 // R_OK
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || syscall.Access(path, readAccess) != nil {
		return "file unreadable"
	}
	return "file readable"
}

func inspectGitSigning(w io.Writer, home string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, key := range []string{"gpg.format", "user.signingkey", "gpg.ssh.program", "gpg.ssh.allowedSignersFile"} {
		out, err := exec.CommandContext(ctx, "git", "config", "--get", key).Output()
		var exit *exec.ExitError
		if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
			fmt.Fprintf(w, "Git %s  unable to check\n", key)
			continue
		}
		value := strings.TrimSuffix(string(out), "\n")
		fmt.Fprintf(w, "Git %s  %s\n", key, gitSigningStatus(home, key, value))
	}
}

func gitSigningStatus(home, key, value string) string {
	if value == "" {
		if key == "gpg.ssh.program" {
			return "unset (may use Homebrew OpenSSH)"
		}
		return "unset"
	}
	switch key {
	case "gpg.format":
		if value == "ssh" {
			return "SSH signing enabled"
		}
		return "SSH signing disabled"
	case "gpg.ssh.program":
		if value == systemSSHKeygen {
			return "uses system ssh-keygen"
		}
		return "does not use system ssh-keygen"
	case "user.signingkey":
		if strings.HasPrefix(value, "key::") || strings.HasPrefix(value, "ssh-") || strings.HasPrefix(value, "sk-ssh-") {
			return "inline public key set"
		}
	}
	return gitFileStatus(home, value)
}

func inspectSSHConfig(w io.Writer, r io.Reader) error {
	scan := bufio.NewScanner(r)
	indirect := false
	var wildcard, wildcardAgent, githubConflict bool
	limited := 0
	for n := 1; scan.Scan(); n++ {
		fields := strings.FieldsFunc(scan.Text(), func(c rune) bool { return c == ' ' || c == '\t' || c == '=' })
		if len(fields) < 2 {
			continue
		}
		value := strings.Trim(fields[1], "\"")
		switch strings.ToLower(fields[0]) {
		case "host":
			wildcard = false
			for _, field := range fields[1:] {
				if strings.HasPrefix(field, "#") {
					break
				}
				host := strings.ToLower(strings.Trim(field, "\""))
				if host == "*" {
					wildcard = true
				}
				if wildcardAgent && (host == "github.com" || strings.HasPrefix(host, "github.com-") || strings.HasSuffix(host, ".github.com")) {
					githubConflict = true
				}
			}
		case "match":
			wildcard = false
			indirect = true
		case "include":
			indirect = true
		case "identityagent":
			wildcardAgent = wildcardAgent || wildcard
			if strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "line %d: IdentityAgent none disables the SSH agent when matched.\n", n)
			} else if value != "SSH_AUTH_SOCK" && value != "$SSH_AUTH_SOCK" && value != "${SSH_AUTH_SOCK}" {
				fmt.Fprintf(w, "line %d: IdentityAgent overrides SSH_AUTH_SOCK when matched. Use zv ssh --key KEY TARGET.\n", n)
			}
		case "controlpath":
			if !strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "line %d: ControlPath may reuse an existing connection without signing again.\n", n)
			}
		case "identityfile":
			if !strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "line %d: IdentityFile may also offer the specified identity file when matched.\n", n)
			}
		case "identitiesonly":
			if strings.EqualFold(value, "yes") {
				limited++
			}
		}
	}
	if githubConflict {
		fmt.Fprintln(w, "A preceding Host * IdentityAgent may override GitHub; move the GitHub Host block before Host *.")
	}
	if limited > 0 {
		fmt.Fprintf(w, "Found %d IdentitiesOnly yes directive(s); only configured identities are offered when matched.\n", limited)
	}
	if indirect {
		fmt.Fprintln(w, "Include or Match directive present and not expanded; effective config depends on target host.")
	}
	return scan.Err()
}
