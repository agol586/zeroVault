//go:build darwin

package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
		plan := runPlan{Vault: "fixture", SSHKey: "deploy", Argv: argv, Source: "zv", Cwd: t.TempDir()}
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
	plan := runPlan{Vault: "fixture", SSHKey: "deploy", Argv: []string{"/usr/bin/git", "status"}, Source: "zv"}
	p, err := prepare(newFake(), plan)
	if err != nil {
		t.Fatal(err)
	}
	defer p.release()
	if !containsString(p.env, "GIT_SSH_COMMAND="+systemSSH+" "+strings.Join(agentOptions(), " ")) || os.Getenv("GIT_SSH_COMMAND") != "fixture" {
		t.Fatal("git agent override")
	}
	if plan.checkDestinations(map[string]string{"GIT_SSH_COMMAND": "fixture"}) == nil {
		t.Fatal("overwrote mapped command")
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
