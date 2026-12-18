//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseProjectConfig(t *testing.T) {
	cfg, err := parseProjectConfig(`# 仓库声明
vault = "团队箱"
set = 'dev'
vars = ["API_TOKEN", "DB_PASSWORD"] # 变量名
services = [
  "github",
  "stripe",
]
ssh_key = "deploy"

[map]
API_TOKEN = "TOKEN"
`)
	if err != nil {
		t.Fatal(err)
	}
	want := &projectConfig{Vault: "团队箱", Set: "dev", Vars: []string{"API_TOKEN", "DB_PASSWORD"},
		Services: []string{"github", "stripe"}, SSHKeys: []string{"deploy"}, Map: [][2]string{{"API_TOKEN", "TOKEN"}}}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("%+v", cfg)
	}
	for _, bad := range []string{
		`API_TOKEN = "synthetic-secret"`, `password = "x"`, `vars = ["1bad"]`, `[other]`, "vault = 1",
		"vars = [\"A\"\n", `vars = ["A"]` + "\n[map]\nB = \"C\"", "set = \"a\"\nset = \"b\"",
		"[map]\nA = 'B'\nA = 'C'", "vault = 'a' 'b'", `set = "mock\nname"`,
		`ssh_key = ["mock\rkey"]`, `services = ["mock\u0000service"]`, "vault = '\xff'",
	} {
		if _, err := parseProjectConfig(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestProjectTOMLSchema(t *testing.T) {
	cfg, err := parseProjectConfig(`"vault" = "mock\u0023vault" # comment
set = 'mock\141'
services = ["mock, #1", 'mock #2',]
vars = []
ssh_key = []`)
	want := &projectConfig{Vault: "mock#vault", Set: `mock\141`, Services: []string{"mock, #1", "mock #2"}, Vars: []string{}, SSHKeys: []string{}}
	if err != nil || !reflect.DeepEqual(cfg, want) {
		t.Fatalf("decoded %+v, error %v", cfg, err)
	}
	for _, bad := range []string{
		`vault = "\141"`, `services = [true, "mock"]`, `vars = [[]]`, `map = []`,
		`Vault = "mock"`, `ssh_key = {name = "mock"}`, `map.X.Y = "Z"`,
		"vars = []\n\"vars\" = ['MOCK']", `map = {X = "Y", "X" = "Z"}`,
	} {
		if _, err := parseProjectConfig(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestProjectMappingsHaveStableSnapshotOrder(t *testing.T) {
	first, err := parseProjectConfig(`map = {X = "A", Y = "B"}`)
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseProjectConfig("[map]\nY = 'B'\nX = 'A'")
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("equivalent mappings differ: %+v %+v %v", first, second, err)
	}
}

func TestProjectLookupStopsAtHomeDirectoryIdentity(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(home, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", alias)
	if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte("vault = 'outer'"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := findProjectConfig(home); err != nil || cfg != nil {
		t.Fatalf("read above home: %+v %v", cfg, err)
	}
}

func TestProjectErrorsOmitUntrustedMappingNames(t *testing.T) {
	for _, config := range []string{
		"[map]\nMOCK_MARKER = 'A'\nMOCK_MARKER = 'B'",
		"vars = ['A']\n[map]\nMOCK_MARKER = 'B'",
	} {
		_, err := parseProjectConfig(config)
		if err == nil || strings.Contains(err.Error(), "MOCK_MARKER") || !strings.Contains(err.Error(), "第") {
			t.Fatal("expected a position without the supplied name")
		}
	}
}

func TestFindProjectConfigWalksUp(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if cfg, err := findProjectConfig(nested); err != nil || cfg != nil && cfg.Path != "" && !strings.HasPrefix(cfg.Path, root) {
		t.Fatalf("%v %v", cfg, err)
	}
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(`vault = "v"`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := findProjectConfig(nested)
	if err != nil || cfg == nil || cfg.Vault != "v" || cfg.Path != filepath.Join(root, ".zv.toml") {
		t.Fatalf("%+v %v", cfg, err)
	}
}

func TestProjectLookupStopsOnFilesystemError(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte("vault = 'outer'"), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := findProjectConfig(file); err == nil {
		t.Fatal("used parent config after lookup error")
	}
}

type changedProjectBroker struct {
	*fakeBroker
	change func()
}

func (b changedProjectBroker) lease(req request) string {
	b.change()
	return b.fakeBroker.lease(req)
}

func TestMCPProjectChangedDuringPairingStopsBeforeHTTP(t *testing.T) {
	root := pairedProject(t)
	b := changedProjectBroker{newFake(), func() {
		if err := os.Remove(filepath.Join(root, projectConfigName)); err != nil {
			t.Fatal(err)
		}
	}}
	server := mcpServer{b: b}
	args, _ := json.Marshal(map[string]string{"cwd": root, "service": "github", "method": "GET", "path": "/repos/a"})
	if !server.httpRequest(args).IsError || len(b.calls) != 0 {
		t.Fatal("sent HTTP request after project declaration disappeared")
	}
}

func TestProjectConfigReadLimit(t *testing.T) {
	root := t.TempDir()
	for _, size := range []int{projectConfigLimit, projectConfigLimit + 1} {
		if err := os.WriteFile(filepath.Join(root, projectConfigName), bytes.Repeat([]byte("#"), size), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := findProjectConfig(root); (err == nil) != (size == projectConfigLimit) {
			t.Fatalf("unexpected result at %d bytes: %v", size, err)
		}
	}
}

func TestMCPRechecksProjectBeforeDelivery(t *testing.T) {
	for _, change := range []string{"service", "key", "vault", "missing", "unchanged"} {
		t.Run(change, func(t *testing.T) {
			root := pairedProject(t)
			server := mcpServer{b: newFake()}
			req, err := server.projectRequest(root, "", "http", "github")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, projectConfigName)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			text := string(data)
			switch change {
			case "service":
				text = strings.ReplaceAll(text, "github", "other")
			case "key":
				text = strings.ReplaceAll(text, "deploy", "other")
			case "vault":
				text = strings.ReplaceAll(text, req.Vault, "other")
			case "unchanged":
				text += "\n# comment only\n"
			}
			if change == "missing" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, []byte(text), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			result := server.deliver(req, []byte("mock-response"), false)
			encoded, _ := json.Marshal(result)
			if result.IsError != (change != "unchanged") || strings.Contains(string(encoded), "mock-response") != (change == "unchanged") {
				t.Fatalf("unexpected delivery after %s", change)
			}
		})
	}
}

type editingBroker struct {
	*fakeBroker
	edit func(string)
}

func (b editingBroker) values(req request) (map[string]string, error) {
	b.edit("values")
	return b.fakeBroker.values(req)
}
func (b editingBroker) scope(req request) (sshScope, error) {
	b.edit("scope")
	return b.fakeBroker.scope(req)
}
func (b editingBroker) describe(req request) (*capabilities, error) {
	b.edit("describe")
	return b.fakeBroker.describe(req)
}

func TestCLIDirectoryIdentityTracksSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "current")
	var first string
	for _, name := range []string{"original", "replacement"} {
		target := filepath.Join(root, name)
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		link := target + "-link"
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(link, path); err != nil {
			t.Fatal(err)
		}
		broker := newFake()
		p, err := prepare(broker, runPlan{Vault: "mock", Set: "dev", Argv: []string{"/usr/bin/true"}, Cwd: path})
		if err != nil {
			t.Fatal(err)
		}
		p.release()
		if len(broker.requests) != 1 {
			t.Fatal("expected a single authorization request")
		}
		req := broker.requests[0]
		if req.Cwd != path || len(req.DirectoryID) != 32 || req.DirectoryID != directoryID(target) || req.DirectoryID == first {
			t.Fatal("directory identity did not follow the current target")
		}
		first = req.DirectoryID
	}
}

func TestCLIRechecksProjectAfterApproval(t *testing.T) {
	for _, action := range []string{"values", "scope", "describe", "comment", "directory"} {
		t.Run(action, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "project")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, projectConfigName)
			const original = "vault = 'mock'\nset = 'dev'\nssh_key = 'deploy'\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			b := editingBroker{newFake(), func(stage string) {
				if stage != action && !(stage == "values" && (action == "comment" || action == "directory")) {
					return
				}
				next := original
				switch action {
				case "values":
					next += "[map]\nAPI_TOKEN = 'OTHER'\n"
				case "scope":
					next = "vault = 'mock'\nssh_key = []\n"
				case "describe":
					next += "vars = []\n"
				case "comment":
					next += "# comment\n"
				case "directory":
					if err := os.Rename(root, root+"-old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(root, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(path, []byte(next), 0600); err != nil {
					t.Fatal(err)
				}
			}}
			if action == "describe" {
				if view, err := describeFor(b, root, "", ""); err == nil || view != nil {
					t.Fatal("returned stale names")
				}
				return
			}
			plan := runPlan{Vault: "mock", Set: "dev", SSHKey: "deploy", Argv: []string{"/usr/bin/true"}, Cwd: root}
			if action == "scope" {
				plan.Set = ""
			}
			p, err := prepare(b, plan)
			if p != nil {
				defer p.release()
			}
			if action == "comment" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if p != nil || err == nil {
				t.Fatal("kept stale launch plan")
			}
			if len(b.requests) != 1 {
				t.Fatal("requested additional access after declaration changed")
			}
			if action == "scope" && b.released != 1 {
				t.Fatal("scoped socket was not released")
			}
		})
	}
}

func TestCLIAndMCPUsePhysicalProjectThroughDirectoryAlias(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	child := filepath.Join(project, "child")
	alias := filepath.Join(root, "alias")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, alias); err != nil {
		t.Fatal(err)
	}
	for dir, declaration := range map[string]string{
		root:    "vault = 'outer'\nssh_key = 'deploy'\n",
		project: "vault = 'inner'\nservices = ['github']\nssh_key = []\nvars = []\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, projectConfigName), []byte(declaration), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(alias)
	t.Setenv("PWD", alias)
	b := newFake()
	var out bytes.Buffer
	if err := runVars([]string{"--names-only"}, &out, b); err != nil {
		t.Fatal(err)
	}
	var view capabilityView
	if err := json.Unmarshal(out.Bytes(), &view); err != nil || view.Vault != "inner" || len(view.SSHKeys) != 0 || len(view.Variables) != 1 || len(view.Variables[0].Variables) != 0 {
		t.Fatalf("CLI read the wrong project: %+v, %v", view, err)
	}
	server := mcpServer{b: b}
	req, err := server.projectRequest(alias, "", "http", "github")
	if err != nil || req.Vault != view.Vault || req.Cwd != b.requests[0].Cwd {
		t.Fatalf("CLI and MCP disagree on the project: %v", err)
	}
	// No child command is supplied, so even a regression cannot contact SSH.
	if err := run([]string{"run", "--ssh-key", "deploy"}, &out); err == nil || !strings.Contains(err.Error(), ".zv.toml") {
		t.Fatalf("CLI missed the project's empty SSH list: %v", err)
	}
}

func TestEmptyScopeNeverSelectsDefaults(t *testing.T) {
	t.Chdir(pairedProject(t))
	t.Setenv("ZV_VAULT", "mock-vault")
	t.Setenv("ZV_SET", "mock-set")
	for _, arg := range []string{"--vault=", "--set=", "--vault=  ", "--set=  "} {
		var out bytes.Buffer
		b := newFake()
		if err := runVars([]string{"--names-only", arg}, &out, b); err == nil || out.Len() != 0 || len(b.requests) != 0 {
			t.Errorf("invalid %q triggered a names query", arg)
		}
	}
	for _, arg := range []string{
		`vault = "  "`, `set = "  "`, `services = ["  "]`, `ssh_key = "  "`,
	} {
		if _, err := parseProjectConfig(arg); err == nil {
			t.Errorf("accepted blank project name in %s", arg)
		}
	}
	b := newFake()
	server := mcpServer{b: changedProjectBroker{fakeBroker: b, change: func() {
		t.Fatal("invalid scope triggered pairing")
	}}}
	for _, arg := range []string{`{"cwd":""}`, `{"vault":""}`, `{"vault":"  "}`, `{"cwd":null}`, `{"vault":null}`} {
		if !server.listCapabilities([]byte(arg)).IsError {
			t.Errorf("accepted invalid capability scope %s", arg)
		}
	}
	if !server.httpRequest([]byte(`{"cwd":"","service":"github","method":"GET","path":"/items"}`)).IsError || len(b.requests) != 0 {
		t.Fatal("invalid scope fell back to the paired project")
	}
	server.b = b
	if server.listCapabilities(nil).IsError || server.httpRequest([]byte(`{"service":"github","method":"GET","path":"/items"}`)).IsError {
		t.Fatal("omitted scope must still use the current project")
	}
}

func TestScopeFlagsPreserveLiteralNames(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ZV_VAULT", "mock-vault")
	t.Setenv("ZV_SET", "mock-set")
	const name = " mock #1 = 工作 "
	b := newFake()
	var out bytes.Buffer
	if err := runVars([]string{"--names-only", "--vault", name, "--set", name}, &out, b); err != nil {
		t.Fatal(err)
	}
	if len(b.requests) != 1 || b.requests[0].Vault != name || b.requests[0].Set != name {
		t.Fatal("scope name changed during parsing")
	}
}

func TestApprovalScopeNames(t *testing.T) {
	t.Chdir(pairedProject(t))
	for _, name := range []string{"  ", "mock\nallow", "mock\u202e", "mock\u2028", "mock\u2029", strings.Repeat("界", 86)} {
		t.Setenv("ZV_SET", name)
		for _, args := range [][]string{{"--names-only"}, {"--names-only", "--set", name}} {
			var out bytes.Buffer
			b := newFake()
			if err := runVars(args, &out, b); err == nil || out.Len() != 0 || len(b.requests) != 0 {
				t.Errorf("invalid scope %q reached broker or produced output", name)
			}
		}
	}
	if !validScopeName(strings.Repeat("界", 85) + "a") {
		t.Fatal("valid 256-byte name refused")
	}
}
