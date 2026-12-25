//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSSHUsesRunWithoutVariableSet(t *testing.T) {
	t.Chdir(t.TempDir())
	args, err := sshRunArgs([]string{"--vault", "work", "--key", "prod key", "--", "-p", "2222", "user@fixture.invalid", "echo", "a b"})
	want := []string{"run", "--ssh-key", "prod key", "--vault", "work", "--", systemSSH, "-p", "2222", "user@fixture.invalid", "echo", "a b"}
	if err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("%q %v", args, err)
	}
	for _, bad := range [][]string{{"host"}, {"--key", " ", "host"}, {"--key", "test"}} {
		if _, err := sshRunArgs(bad); err == nil {
			t.Fatal(bad)
		}
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte("vault = \"fixture\"\nssh_key = \"allowed\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	if err := run([]string{"ssh", "--key", "other", "fixture.invalid"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), ".zv.toml") {
		t.Fatal(err)
	}
}

func TestScopedSSHOverridesHostAgentWithoutChangingConfig(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "/tmp/fixture-original")
	for _, other := range []string{"/tmp/Secretive/socket.ssh", "/tmp/1Password Agent/agent.sock"} {
		cfg := filepath.Join(t.TempDir(), "config")
		contents := "Host *\n IdentityAgent \"" + other + "\"\n IdentitiesOnly yes\n ControlPath /tmp/other-master\n"
		if err := os.WriteFile(cfg, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		argv := []string{systemSSH, "-G", "-F", cfg, "fixture.invalid"}
		b := newFake()
		plan := runPlan{Vault: "fixture", SSHKey: "deploy", Argv: argv, Cwd: t.TempDir()}
		p, err := prepare(b, plan)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.requests) != 1 || !reflect.DeepEqual(b.requests[0].Argv, p.argv) || b.requests[0].Set != "" {
			t.Fatal("scope and launched command differ")
		}
		cmd := exec.Command(p.path, p.argv[1:]...)
		cmd.Env = p.env
		out, err := cmd.Output()
		p.release()
		if err != nil || b.released != 1 {
			t.Fatalf("ssh -G: %v", err)
		}
		text := string(out)
		if !strings.Contains(text, "identityagent SSH_AUTH_SOCK\n") || !strings.Contains(text, "identitiesonly no\n") || strings.Contains(text, "/tmp/other-master") || strings.Contains(text, other) {
			t.Fatal("wrong agent or connection reuse")
		}
		got, err := os.ReadFile(cfg)
		if err != nil || string(got) != contents || os.Getenv("SSH_AUTH_SOCK") != "/tmp/fixture-original" {
			t.Fatal("global state changed")
		}
		plan.SSHKey = ""
		plan.Set = "dev"
		plain, err := prepare(b, plan)
		if err != nil || !reflect.DeepEqual(plain.argv, argv) {
			t.Fatal("unscoped argv changed", err)
		}
	}
}

func TestScopedGitUsesSystemSSHOnlyInChild(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "mock.option")
	t.Setenv("GIT_CONFIG_VALUE_0", "mock")
	t.Setenv("GIT_SSH_COMMAND", "fixture")
	plan := runPlan{Vault: "fixture", SSHKey: "deploy", Argv: []string{"/usr/bin/git", "status"}, Cwd: t.TempDir()}
	p, err := prepare(newFake(), plan)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release()
	if !slices.Contains(p.env, "GIT_SSH_COMMAND="+systemSSH+" "+strings.Join(agentOptions(), " ")) || os.Getenv("GIT_SSH_COMMAND") != "fixture" {
		t.Fatal("git agent override")
	}
	for _, pair := range []string{"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=mock.option", "GIT_CONFIG_VALUE_0=mock",
		"GIT_CONFIG_KEY_1=gpg.ssh.program", "GIT_CONFIG_VALUE_1=/usr/bin/ssh-keygen"} {
		if !slices.Contains(p.env, pair) {
			t.Errorf("missing %s", pair)
		}
	}
	for _, name := range []string{"GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1"} {
		if plan.checkDestinations(map[string]string{name: "mock"}) == nil {
			t.Errorf("overwrote mapped destination %s", name)
		}
	}
	if err := plan.checkDestinations(map[string]string{"GIT_CONFIG_VALUE_0": "mock"}); err != nil {
		t.Fatal(err)
	}
	plan.CleanEnv = true
	if plan.checkDestinations(map[string]string{"GIT_CONFIG_VALUE_0": "mock"}) == nil {
		t.Fatal("clean environment must reserve the first Git slot")
	}
}

func TestMCPGitUsesSystemSigningProgram(t *testing.T) {
	root := pairedProject(t)
	t.Setenv("HOME", root)
	if err := os.WriteFile(filepath.Join(root, ".gitconfig"), []byte("[gpg \"ssh\"]\nprogram = mock-override\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Git returns success only when the effective value matches the pattern.
	args, err := json.Marshal(map[string]any{"cwd": root, "ssh_key": "deploy",
		"argv": []string{"/usr/bin/git", "config", "--get", "gpg.ssh.program", "^/usr/bin/ssh-keygen$"}})
	if err != nil {
		t.Fatal(err)
	}
	server := mcpServer{b: newFake()}
	if server.runCommand(args).IsError {
		t.Fatal("MCP Git did not use the system signing program")
	}
}

func TestDoctorMatchesSocketAliasesWithoutDisclosingPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	t.Setenv("PATH", home)
	dir, err := os.MkdirTemp("/private/tmp", "mock-agent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cli, ssh := filepath.Join(dir, "cli.sock"), filepath.Join(dir, "agent.sock")
	t.Setenv("ZV_SOCKET", cli)
	other := filepath.Join(dir, "mock-other.sock")
	bitwarden := filepath.Join(dir, "mock-bitwarden.sock")
	for _, path := range []string{cli, ssh, other, bitwarden} {
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}
	alias := filepath.Join(home, ".1password", "agent.sock")
	if err := os.MkdirAll(filepath.Dir(alias), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".bitwarden-ssh-agent.sock", "Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock"} {
		path = filepath.Join(home, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(bitwarden, path); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ socket, hint string }{
		{other, "points to the same socket as 1Password (~/.1password)"},
		{"/private/tmp/com.apple.launchd.mock/Listeners", "launchd agent path"},
		{"/tmp/com.apple.launchd.mock/Listeners", "launchd agent path"},
		{bitwarden, "points to the same socket as Bitwarden, Bitwarden (~)"},
		{ssh, "points to the same socket as ZeroVault SSH"},
		{cli, "point SSH_AUTH_SOCK to agent.sock"},
		{"", "SSH_AUTH_SOCK  unset"},
	} {
		t.Setenv("SSH_AUTH_SOCK", tc.socket)
		var out bytes.Buffer
		if err := doctor(&out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tc.hint) || strings.Contains(out.String(), dir) || strings.Contains(out.String(), home) || strings.Contains(out.String(), "launchd.mock") {
			t.Errorf("expected %q without disclosing local paths", tc.hint)
		}
	}
	t.Setenv("ZV_SOCKET", ssh)
	t.Setenv("SSH_AUTH_SOCK", cli)
	var swapped bytes.Buffer
	if err := doctor(&swapped); err != nil || !strings.Contains(swapped.String(), "verify ZV_SOCKET") ||
		!strings.Contains(swapped.String(), "point SSH_AUTH_SOCK to agent.sock") {
		t.Fatal("missed reversed socket configuration")
	}
}

func TestDoctorDistinguishesDisabledAgentAndConnectionReuse(t *testing.T) {
	config := "# IdentityAgent mock\n IdentityAgent = none\n IdentityAgent SSH_AUTH_SOCK\n ControlPath none\n ControlPath \"mock name\"\n IdentityFile none\n IdentityFile mock-key\n"
	var out bytes.Buffer
	if err := inspectSSHConfig(&out, strings.NewReader(config)); err != nil {
		t.Fatal(err)
	}
	for _, hint := range []string{"line 2: IdentityAgent none", "line 5: ControlPath", "line 7: IdentityFile"} {
		if !strings.Contains(out.String(), hint) {
			t.Errorf("missing %s", hint)
		}
	}
	if strings.Contains(out.String(), "mock") || strings.Count(out.String(), "line ") != 3 {
		t.Fatal("unexpected diagnostic or unfiltered input")
	}
}

func TestDoctorDoesNotExecuteOrPrintConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	t.Setenv("PATH", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "ran")
	cfg := "Include other\nHost *\n IdentityAgent=/tmp/hidden-fixture\n IdentitiesOnly yes\nMatch exec \"touch " + marker + "\"\n"
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	socket, err := os.CreateTemp("/private/tmp", "zv-doctor-*")
	if err != nil {
		t.Fatal(err)
	}
	socket.Close()
	os.Remove(socket.Name())
	l, err := net.Listen("unix", socket.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("ZV_SOCKET", socket.Name())
	var out bytes.Buffer
	if err := run([]string{"doctor"}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "ZeroVault CLI  socket detected") || !strings.Contains(text, "line 3: IdentityAgent") || !strings.Contains(text, "IdentitiesOnly") || strings.Contains(text, "hidden-fixture") {
		t.Fatal(text)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("executed config")
	}
}

func TestSSHDefaultsToSingleProjectKey(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(child)
	for _, keys := range []string{"[]", "['mock deploy']", "['one', 'two']"} {
		if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte("set='mock'\nssh_key="+keys), 0600); err != nil {
			t.Fatal(err)
		}
		args, err := sshRunArgs([]string{"mock.invalid"})
		if keys == "['mock deploy']" {
			want := []string{"run", "--ssh-key", "mock deploy", "--", systemSSH, "mock.invalid"}
			if err != nil || !slices.Equal(args, want) {
				t.Fatalf("got %q, %v", args, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "--key") {
			t.Errorf("expected key selection hint for %s", keys)
		}
	}
}

func TestAppendGitConfigEnv(t *testing.T) {
	for _, env := range [][]string{nil, {"GIT_CONFIG_COUNT=-1"}, {"GIT_CONFIG_COUNT=invalid", "GIT_CONFIG_KEY_0=old"}} {
		got := appendGitConfigEnv(env, "gpg.ssh.program", systemSSHKeygen)
		want := []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=gpg.ssh.program", "GIT_CONFIG_VALUE_0=/usr/bin/ssh-keygen"}
		if !slices.Equal(got, want) {
			t.Fatal(got)
		}
	}
	got := appendGitConfigEnv([]string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=mock.key", "GIT_CONFIG_VALUE_0=a=b"}, "mock.second", "mock")
	want := []string{"GIT_CONFIG_KEY_0=mock.key", "GIT_CONFIG_VALUE_0=a=b", "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_1=mock.second", "GIT_CONFIG_VALUE_1=mock"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestAllowedMCPSSHExecutable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mock")
	if err := os.WriteFile(path, nil, 0700); err != nil {
		t.Fatal(err)
	}
	stat := func(path string) os.FileInfo {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	info := stat(path)
	for _, allowed := range []string{systemSSH, "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git",
		"/opt/homebrew/Cellar/git/2.47.0/bin/git", "/usr/local/Cellar/git/2.47.0/bin/git"} {
		if !isAllowedMCPSSHExecutable(allowed, info) {
			t.Error(allowed)
		}
	}
	denied := []string{"/tmp/git", systemSSHKeygen, "/opt/homebrew/bin/ssh", "/usr/local/Cellar/git/2/bin/ssh"}
	for _, segment := range []string{"", ".", "..", "2/sub", "2\n", "2\u202e"} {
		denied = append(denied, "/opt/homebrew/Cellar/git/"+segment+"/bin/git")
	}
	for _, path := range denied {
		if isAllowedMCPSSHExecutable(path, info) {
			t.Errorf("accepted %q", path)
		}
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []os.FileInfo{nil, stat(dir), stat(path)} {
		if isAllowedMCPSSHExecutable("/usr/bin/git", bad) || isAllowedMCPSSHExecutable(systemSSH, bad) {
			t.Fatal("invalid executable metadata")
		}
	}
}

func TestDoctorProjectAndGitSigningPrivacy(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	t.Setenv("HOME", home)
	t.Setenv("PATH", home)
	t.Setenv("ZV_SOCKET", filepath.Join(home, "mock-cli"))
	t.Setenv("SSH_AUTH_SOCK", "")
	write := func(name, data string) {
		if err := os.WriteFile(name, []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("git", `#!/bin/sh
[ "$#" = 3 ] && [ "$1" = config ] && [ "$2" = --get ] || exit 2
echo "mock stderr $HOME" >&2
case "$3" in
gpg.format) echo ssh ;;
user.signingkey) echo "$MOCK_KEY" ;;
gpg.ssh.program) [ -n "$MOCK_PROGRAM" ] || exit 1; echo "$MOCK_PROGRAM" ;;
gpg.ssh.allowedSignersFile) echo "$HOME/mock-signers" ;;
*) exit 2 ;;
esac
`)
	write("mock-signers", "mock")
	write("mock.pub", "mock")
	write(projectConfigName, "vault='mock vault'\nset='mock set'\nvars=['MOCK_TOKEN']\nssh_key=['mock deploy', '"+home+"']")
	check := func(hints ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := doctor(&out); err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{home, "mock", "MOCK_", "key::", "ssh-ed25519", "/usr/bin", "/tmp/", "/private/"} {
			if strings.Contains(out.String(), raw) {
				t.Fatal("doctor exposed a mock path or config value")
			}
		}
		for _, hint := range hints {
			if !strings.Contains(out.String(), hint) {
				t.Errorf("missing %q in %s", hint, out.String())
			}
		}
	}
	t.Setenv("MOCK_PROGRAM", systemSSHKeygen)
	for _, key := range []string{"key::mock", "ssh-ed25519 mock", "sk-ssh-ed25519@openssh.com mock"} {
		t.Setenv("MOCK_KEY", key)
		check(".zv.toml  valid", "vault=m...t set=m...t vars=1 ssh_key=2 m...y, hidden", "gpg.format  SSH signing enabled",
			"user.signingkey  inline public key set", "gpg.ssh.program  uses system ssh-keygen", "gpg.ssh.allowedSignersFile  file readable")
	}
	t.Setenv("MOCK_KEY", "~/mock.pub")
	t.Setenv("MOCK_PROGRAM", "")
	check("user.signingkey  file readable", "Homebrew OpenSSH")
	write(projectConfigName, "ssh_key=['mock']\n[mcp.credentials]\nmock=['MOCK_TOKEN','MOCK_OTHER']")
	check("MCP declaration  sets=1 vars=2 ssh_keys=1")
	write(projectConfigName, "ssh_key=['*']\n[mcp.credentials]\nmock=['MOCK_TOKEN']")
	check("MCP cannot pair", "128 bytes")
	write(projectConfigName, "mock-invalid = [")
	t.Setenv("MOCK_PROGRAM", "/tmp/mock")
	t.Setenv("MOCK_KEY", "~/mock-missing.pub")
	check(".zv.toml  invalid", "user.signingkey  file unreadable", "gpg.ssh.program  does not use system ssh-keygen")
}

func TestDoctorGitHubHostOrder(t *testing.T) {
	const wildcard = "Host *\n IdentityAgent /tmp/mock-other\n"
	for _, host := range []string{"github.com", "github.com-mock", "*.github.com", "mock.github.com"} {
		block := "Host " + host + "\n IdentityAgent /tmp/mock-github\n"
		for _, config := range []string{wildcard + block, block + wildcard, "Host *\nMatch all\n IdentityAgent /tmp/mock-other\n" + block} {
			var out bytes.Buffer
			if err := inspectSSHConfig(&out, strings.NewReader(config)); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "preceding Host *") != (config == wildcard+block) ||
				strings.Contains(out.String(), "mock") || strings.Count(out.String(), "line ") != 2 {
				t.Fatal("incorrect Host ordering or unsafe SSH diagnostic")
			}
		}
	}
}
