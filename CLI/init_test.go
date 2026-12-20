//go:build darwin

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func readInitFile(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(projectConfigName)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInitFlagsRoundTripAndForce(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ZV_SOCKET", "/missing/mock.sock")
	const vault = " 团队 #1 ' \" \\ "
	args := []string{"init", "--vault", vault, "--set", "dev", "--vars", "A,B", "--ssh-key", "work",
		"--github-host", "GHE.example", "--github-set", "auth", "--github-token-var", "GH_TOKEN", "--github-ssh-key", "work"}
	if err := run(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	before := readInitFile(t)
	cfg, err := parseProjectConfig(before)
	want := &projectConfig{Vault: vault, Set: "dev", Vars: []string{"A", "B"}, SSHKeys: []string{"work"},
		GitHub: &githubConfig{Host: "ghe.example", Set: "auth", TokenVar: "GH_TOKEN", SSHKey: "work"}}
	if err != nil || !reflect.DeepEqual(cfg, want) {
		t.Fatalf("round trip: %q, %v", before, err)
	}
	info, err := os.Stat(projectConfigName)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	update := []string{"init", "--vault", "mock"}
	if err := run(update, io.Discard); err == nil || !strings.Contains(err.Error(), "--force") || readInitFile(t) != before {
		t.Fatal("existing file was not protected")
	}
	if err := run(append(update, "--force"), io.Discard); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(projectConfigName)
	if err != nil || os.SameFile(info, after) || after.Mode().Perm() != 0600 {
		t.Fatal("expected replacement by a new private file")
	}
	cfg, err = parseProjectConfig(readInitFile(t))
	if err != nil || !reflect.DeepEqual(cfg, &projectConfig{Vault: "mock"}) {
		t.Fatalf("replacement: %+v %v", cfg, err)
	}
}

func TestInitRejectsSymlinksAndInvalidTargets(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("original", []byte("mock"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("original", projectConfigName); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--vault", "mock"}, {"--vault", "mock", "--force"}, {"--check"}} {
		if err := runInit(args, nil, io.Discard, false, nil); err == nil {
			t.Fatalf("accepted symlink with %v", args)
		}
	}
	if dest, err := os.Readlink(projectConfigName); err != nil || dest != "original" || readInitFile(t) != "mock" {
		t.Fatal("symlink or target changed")
	}
	if err := checkInitTarget("original", true); err == nil {
		t.Fatal("accepted a non-directory parent")
	}
}

func TestInitInvalidFlagsAndNonTTY(t *testing.T) {
	t.Chdir(t.TempDir())
	b := newFake()
	for _, args := range [][]string{
		nil, {"--force"}, {"extra"}, {"--vault="}, {"--set", " "}, {"--ssh-key", "a\nb"},
		{"--vars", "A=MOCK_MARKER"}, {"--github-host", "github.com"},
		{"--github-host", "https://mock.example", "--github-token-var", "TOKEN"},
		{"--github-token-var", "ZV_HTTP_TOKEN"}, {"--github-token-var", "TOKEN=MOCK_MARKER"},
		{"--github-token-var", "TOKEN", "--ssh-key", "work", "--github-ssh-key", "other", "--check"},
		{"--vars", strings.Repeat("A", projectConfigLimit)},
	} {
		if err := runInit(args, nil, io.Discard, false, b); err == nil || strings.Contains(err.Error(), "MOCK_MARKER") {
			t.Fatal("expected a safe init error")
		}
	}
	if files, err := os.ReadDir("."); err != nil || len(files) != 0 || len(b.requests) != 0 {
		t.Fatal("invalid flags caused a write or broker request")
	}
}

func TestInitGuidedPreviewAndConfirmation(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ZV_VAULT", "")
	b := newFake()
	var out bytes.Buffer
	const choices = "mock\ndev\nDB_PASSWORD\ndeploy\ny\nGHE.example\n\nAPI_TOKEN\ndeploy\n"
	if err := runInit(nil, strings.NewReader(choices+"yes\n"), &out, true, b); err != nil {
		t.Fatal(err)
	}
	data := readInitFile(t)
	cfg, err := parseProjectConfig(data)
	want := &projectConfig{Vault: "mock", Set: "dev", Vars: []string{"DB_PASSWORD"}, SSHKeys: []string{"deploy"},
		GitHub: &githubConfig{Host: "ghe.example", TokenVar: "API_TOKEN", SSHKey: "deploy"}}
	if err != nil || !reflect.DeepEqual(cfg, want) || !strings.Contains(out.String(), data) || !strings.Contains(out.String(), "other") {
		t.Fatalf("unexpected preview: %q, %v", out.String(), err)
	}
	if len(b.requests) != 1 || b.requests[0].Vault != "mock" || b.requests[0].Set != "" || b.requests[0].Source != "zv" || strings.Contains(out.String()+data, "synthetic-token") {
		t.Fatal("expected only a names query")
	}
	t.Setenv("ZV_VAULT", "mock")
	for _, tc := range []struct {
		input   string
		wantErr bool
	}{
		{"dev\n\n\nn\nn\n", false},
		{"dev\n\n\nn\n", true},
		{"dev\nUNKNOWN\n\nn\ny\n", true},
	} {
		err := runInit([]string{"--force"}, strings.NewReader(tc.input), io.Discard, true, b)
		if (err != nil) != tc.wantErr || readInitFile(t) != data {
			t.Fatalf("unexpected cancellation result: %v", err)
		}
	}
}

type mockVaultBroker struct{ *fakeBroker }

func (b mockVaultBroker) describe(req request) (*capabilities, error) {
	if req.Vault != "mock" {
		return nil, errors.New("mock vault unavailable")
	}
	return b.fakeBroker.describe(req)
}

func TestInitCheckExistingAndBeforeWriting(t *testing.T) {
	t.Chdir(t.TempDir())
	b := mockVaultBroker{newFake()}
	auth := b.caps.Sets[0]
	auth.Name, auth.Variables = "auth", []string{"GH_TOKEN"}
	b.caps.Sets = append(b.caps.Sets, auth)
	args := []string{"--vault", "mock", "--set", "dev", "--vars", "DB_PASSWORD", "--ssh-key", "deploy", "--github-set", "auth", "--github-token-var", "GH_TOKEN", "--github-ssh-key", "deploy", "--check"}
	if err := runInit(args, nil, io.Discard, false, b); err != nil {
		t.Fatal(err)
	}
	before := readInitFile(t)
	info, err := os.Stat(projectConfigName)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runInit([]string{"--check", "--force"}, nil, &out, true, b); err != nil || !strings.Contains(out.String(), "校验通过") || len(b.requests) != 2 {
		t.Fatalf("standalone check: %q %v", out.String(), err)
	}
	if err := runInit(append(args, "--force", "--github-set", "dev"), nil, io.Discard, false, b); err == nil || !strings.Contains(err.Error(), "token_var") {
		t.Fatalf("accepted token from wrong set: %v", err)
	}
	if after, err := os.Stat(projectConfigName); err != nil || !os.SameFile(info, after) || readInitFile(t) != before {
		t.Fatal("check modified existing file")
	}
	const valid = "vault='mock'\nset='dev'\nvars=['DB_PASSWORD']\n[github]\ntoken_var='API_TOKEN'\nssh_key='deploy'"
	for _, tc := range []struct{ from, to, field string }{
		{"", "", ""}, {"mock", "unknown", "vault"}, {"dev", "unknown", "set"}, {"DB_PASSWORD", "MISSING", "vars"},
		{"API_TOKEN", "GH_TOKEN", "[github].token_var"}, {"deploy", "unknown", "[github].ssh_key"},
		{"[github]", "ssh_key=['deploy','unknown']\n[github]", "ssh_key"},
		{"[github]", "[github]\nset='missing'", "[github].set"},
	} {
		text := strings.Replace(valid, tc.from, tc.to, 1)
		if err := os.WriteFile(projectConfigName, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		err := runInit([]string{"--check"}, nil, io.Discard, false, b)
		if tc.field == "" && err != nil || tc.field != "" && (err == nil || !strings.Contains(err.Error(), tc.field)) || readInitFile(t) != text {
			t.Fatalf("standalone check for %q: %v", tc.field, err)
		}
	}
}

func TestInitCheckRequiresLocalProjectAndRechecksAfterDescribe(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := run([]string{"init", "--vault", "mock"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "child"))
	if err := runInit([]string{"--check"}, nil, io.Discard, false, nil); err == nil {
		t.Fatal("checked parent configuration")
	}
	b := editingBroker{newFake(), func(string) {
		if err := os.WriteFile(projectConfigName, []byte("vault='changed'"), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	for _, args := range [][]string{{"--vault", "mock", "--check"}, {"--check"}} {
		if len(args) == 1 {
			if err := os.WriteFile(projectConfigName, []byte("vault='mock'"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := runInit(args, nil, io.Discard, false, b); err == nil || readInitFile(t) != "vault='changed'" {
			t.Fatal("failed to protect a concurrent edit")
		}
		if files, err := os.ReadDir("."); err != nil || len(files) != 1 {
			t.Fatal("temporary file left behind")
		}
	}
}

func TestInitRefusesSymlinkParent(t *testing.T) {
	root := t.TempDir()
	dir, alias := filepath.Join(root, "project"), filepath.Join(root, "alias")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	t.Chdir(alias)
	t.Setenv("PWD", alias)
	if err := run([]string{"init", "--vault", "mock", "--force"}, io.Discard); err == nil {
		t.Fatal("accepted symlink parent")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("wrote through symlink parent")
	}
}

func TestInitCheckAmbiguousNames(t *testing.T) {
	t.Chdir(t.TempDir())
	b := newFake()
	args := []string{"--check", "--vault", "mock", "--set", "dev", "--vars", "API_TOKEN", "--github-token-var", "API_TOKEN", "--ssh-key", "deploy"}
	b.caps.SSHKeys = append(b.caps.SSHKeys, b.caps.SSHKeys[0])
	b.caps.Sets[0].Variables = append(b.caps.Sets[0].Variables, "API_TOKEN")
	err := runInit(args, nil, io.Discard, false, b)
	for _, field := range []string{"vars", "ssh_key", "[github].token_var"} {
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Fatalf("expected ambiguous %s: %v", field, err)
		}
	}
	b.caps.Sets = append(b.caps.Sets, b.caps.Sets[0])
	if err := runInit(args, nil, io.Discard, false, b); err == nil || !strings.Contains(err.Error(), "[github].set") {
		t.Fatalf("expected ambiguous set: %v", err)
	}
}

func TestInitCheckCredentialAndMapReferences(t *testing.T) {
	t.Chdir(t.TempDir())
	b := mockVaultBroker{newFake()}
	auth := b.caps.Sets[0]
	auth.Name, auth.Variables = "auth", []string{"GH_TOKEN"}
	b.caps.Sets = append(b.caps.Sets, auth)
	for _, tc := range []struct{ declaration, missing string }{
		{"[map]\nAPI_TOKEN='TARGET'\n[mcp.credentials]\ndev=['API_TOKEN']\nauth=['GH_TOKEN']", ""},
		{"ssh_key=['*']\n[mcp.credentials]\ndev=['API_TOKEN']", "128 字节"},
		{"ssh_key=[" + strings.Repeat("'mock',", 32) + "]\n[mcp.credentials]\ndev=['API_TOKEN']", "32 项"},
		{"[map]\nMISSING='TARGET'", "[map]"},
		{"[mcp.credentials]\nMISSING=['API_TOKEN']", "[mcp.credentials]"},
		{"[mcp.credentials]\ndev=['MISSING']", "[mcp.credentials]"},
		{"[mcp.credentials]\ndev=['API_TOKEN']\nauth=['API_TOKEN']", "[mcp.credentials]"},
	} {
		data := "vault='mock'\nset='dev'\n" + tc.declaration
		if err := os.WriteFile(projectConfigName, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		err := runInit([]string{"--check"}, nil, io.Discard, false, b)
		if tc.missing == "" && err != nil || tc.missing != "" && (err == nil || !strings.Contains(err.Error(), tc.missing) || strings.Contains(err.Error(), "MISSING")) {
			t.Errorf("%q: %v", tc.declaration, err)
		}
		if readInitFile(t) != data {
			t.Fatal("check modified existing file")
		}
	}
}

func TestInitCheckGitHubUsesWrapperSetFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	b := mockVaultBroker{newFake()}
	t.Setenv("ZV_GITHUB_SET", "dev")
	args := []string{"--check", "--vault", "mock", "--github-token-var", "API_TOKEN"}
	if err := runInit(args, nil, io.Discard, false, b); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZV_GITHUB_SET", "missing")
	if err := runInit([]string{"--check"}, nil, io.Discard, false, b); err == nil || !strings.Contains(err.Error(), "[github].set") {
		t.Fatalf("expected missing GitHub set: %v", err)
	}
}
