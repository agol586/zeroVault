//go:build darwin

package main

import (
	"bytes"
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
	if plan.checkDestinations(map[string]string{"GIT_SSH_COMMAND": "fixture"}) == nil {
		t.Fatal("overwrote mapped command")
	}
}

func TestDoctorMatchesSocketAliasesWithoutDisclosingPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir, err := os.MkdirTemp("/private/tmp", "mock-agent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cli, ssh := filepath.Join(dir, "cli.sock"), filepath.Join(dir, "agent.sock")
	t.Setenv("ZV_SOCKET", cli)
	other := filepath.Join(dir, "mock-other.sock")
	for _, path := range []string{cli, ssh, other} {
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
	for _, tc := range []struct{ socket, hint string }{
		{other, "与 1Password (~/.1password) 指向同一套接字"},
		{ssh, "与 ZeroVault SSH 指向同一套接字"},
		{cli, "请将 SSH_AUTH_SOCK 指向 agent.sock"},
		{"", "SSH_AUTH_SOCK  未设置"},
	} {
		t.Setenv("SSH_AUTH_SOCK", tc.socket)
		var out bytes.Buffer
		if err := doctor(&out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tc.hint) || strings.Contains(out.String(), dir) || strings.Contains(out.String(), home) {
			t.Errorf("expected %q without disclosing local paths", tc.hint)
		}
	}
	t.Setenv("ZV_SOCKET", ssh)
	t.Setenv("SSH_AUTH_SOCK", cli)
	var swapped bytes.Buffer
	if err := doctor(&swapped); err != nil || !strings.Contains(swapped.String(), "请检查 ZV_SOCKET") ||
		!strings.Contains(swapped.String(), "请将 SSH_AUTH_SOCK 指向 agent.sock") {
		t.Fatal("missed reversed socket configuration")
	}
}

func TestDoctorDistinguishesDisabledAgentAndConnectionReuse(t *testing.T) {
	config := "# IdentityAgent mock\n IdentityAgent = none\n IdentityAgent SSH_AUTH_SOCK\n ControlPath none\n ControlPath \"mock name\"\n IdentityFile none\n IdentityFile mock-key\n"
	var out bytes.Buffer
	if err := inspectSSHConfig(&out, strings.NewReader(config)); err != nil {
		t.Fatal(err)
	}
	for _, hint := range []string{"第 2 行 IdentityAgent none", "第 5 行 ControlPath", "第 7 行 IdentityFile"} {
		if !strings.Contains(out.String(), hint) {
			t.Errorf("missing %s", hint)
		}
	}
	if strings.Contains(out.String(), "mock") || strings.Count(out.String(), "第 ") != 3 {
		t.Fatal("unexpected diagnostic or unfiltered input")
	}
}

func TestDoctorDoesNotExecuteOrPrintConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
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
	if !strings.Contains(text, "ZeroVault CLI  检测到套接字") || !strings.Contains(text, "第 3 行 IdentityAgent") || !strings.Contains(text, "IdentitiesOnly") || strings.Contains(text, "hidden-fixture") {
		t.Fatal(text)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("executed config")
	}
}
