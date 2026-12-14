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
	"time"
)

type fakeBroker struct {
	values_   map[string]string
	caps      *capabilities
	requests  []request
	released  int
	calls     []*httpCall
	leaseName string
}

func (f *fakeBroker) describe(r request) (*capabilities, error) {
	f.requests = append(f.requests, r)
	return f.caps, nil
}

func (f *fakeBroker) values(r request) (map[string]string, error) {
	f.requests = append(f.requests, r)
	out := map[string]string{}
	for k, v := range f.values_ {
		if r.Vars == nil || containsString(r.Vars, k) {
			out[k] = v
		}
	}
	return out, nil
}

func (f *fakeBroker) http(r request) (*httpReply, error) {
	f.requests = append(f.requests, r)
	f.calls = append(f.calls, r.HTTP)
	return &httpReply{Status: 200, Headers: map[string]string{}, Body: "ok [REDACTED:TOKEN]"}, nil
}

func (f *fakeBroker) scope(r request) (string, func(), error) {
	f.requests = append(f.requests, r)
	return "/private/tmp/zv-test-scoped.sock", func() { f.released++ }, nil
}

func (f *fakeBroker) lease() string { return f.leaseName }

func newFake() *fakeBroker {
	caps := &capabilities{}
	caps.Sets = append(caps.Sets, struct {
		Name      string   `json:"name"`
		Variables []string `json:"variables"`
	}{"dev", []string{"API_TOKEN", "DB_PASSWORD"}})
	caps.SSHKeys = append(caps.SSHKeys, struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}{"deploy", "ed25519 SHA256:synthetic"}, struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}{"other", "ed25519 SHA256:other"})
	caps.Services = []serviceView{{"github", "https://api.github.com", []string{"GET /repos/*"}}, {"stripe", "https://api.stripe.com", []string{"GET /v1/*"}}}
	return &fakeBroker{values_: map[string]string{"API_TOKEN": "synthetic-token-a", "DB_PASSWORD": "synthetic-token-b"},
		caps: caps, leaseName: "11111111-2222-4333-8444-555555555555"}
}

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
	} {
		if _, err := parseProjectConfig(bad); err == nil {
			t.Fatalf("accepted %q", bad)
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

func TestVarsNamesOnlyFiltersByDeclarationAndNeverHoldsValues(t *testing.T) {
	root := t.TempDir()
	toml := "vault = \"合成箱\"\nvars = [\"API_TOKEN\"]\nservices = [\"github\"]\nssh_key = \"deploy\"\n"
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	old, _ := os.Getwd()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	b := newFake()
	var out bytes.Buffer
	if err := runVars([]string{"--names-only"}, &out, b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "synthetic-token") || strings.Contains(out.String(), "DB_PASSWORD") || strings.Contains(out.String(), "other") {
		t.Fatalf("%s", out.String())
	}
	var view capabilityView
	if err := json.Unmarshal(out.Bytes(), &view); err != nil || view.Vault != "合成箱" ||
		len(view.Services) != 1 || view.Services[0].Name != "github" || len(view.SSHKeys) != 1 || view.SSHKeys[0].Name != "deploy" {
		t.Fatalf("%+v %v", view, err)
	}
	if b.requests[0].Op != "" || len(b.requests) != 1 {
		t.Fatal("vars must be a single describe request")
	}
	if runVars(nil, &out, b) == nil || runVars([]string{"--names-only", "x"}, &out, b) == nil {
		t.Fatal("accepted a values query")
	}
}

func TestEmptyProjectSelectionsDoNotRequestUndeclaredCapabilities(t *testing.T) {
	root := t.TempDir()
	config := "vault = \"fixture\"\nset = \"dev\"\nvars = []\nssh_key = []\nservices = []\n"
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	view, err := describeFor(b, root, "", "", "zv")
	if err != nil || len(view.Variables) != 1 || len(view.Variables[0].Variables) != 0 || len(view.Services) != 0 || len(view.SSHKeys) != 0 {
		t.Fatalf("empty project declarations: %+v, %v", view, err)
	}
	server := &mcpServer{b: b}
	for _, args := range []map[string]any{
		{"argv": []string{"/usr/bin/true"}, "cwd": root},
		{"argv": []string{"/usr/bin/true"}, "cwd": root, "ssh_key": "deploy"},
	} {
		payload, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		if result := server.runWithSecrets(payload); !result.IsError {
			t.Fatal("empty declaration allowed a command")
		}
	}
	payload, err := json.Marshal(map[string]string{"service": "github", "method": "GET", "path": "/repos/a", "cwd": root})
	if err != nil {
		t.Fatal(err)
	}
	if result := server.httpRequest(payload); !result.IsError || len(b.requests) != 1 {
		t.Fatal("empty declaration reached the broker")
	}
}

func TestFileVarUsesPipeAndLeavesNoFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	large := strings.Repeat("synthetic-", 20000) // 大于管道缓冲区
	var out, errOut bytes.Buffer
	_, err := runChild(childOptions{
		Path: "/bin/sh", Argv: []string{"sh", "-c", `case "$KEYFILE" in /dev/fd/*) ;; *) exit 9;; esac; cat "$KEYFILE" | wc -c`},
		Env: []string{"PATH=/usr/bin:/bin", "TMPDIR=" + tmp}, Files: []fileInject{{Env: "KEYFILE", Value: large}},
		Stdout: &out, Stderr: &errOut,
	})
	if err != nil || strings.TrimSpace(out.String()) != "200000" {
		t.Fatalf("%q %q %v", out.String(), errOut.String(), err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("wrote files: %v", entries)
	}
}

func TestPrepareSplitsFileVarsAndSSHScope(t *testing.T) {
	b := newFake()
	plan := runPlan{Vault: "合成箱", Set: "dev", Vars: []string{"API_TOKEN"}, FileVars: [][2]string{{"DB_FILE", "DB_PASSWORD"}},
		SSHKey: "deploy", Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp", Source: "zv", CleanEnv: true}
	plan.Map.Set("API_TOKEN=TOKEN")
	p, err := prepare(b, plan)
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Join(p.env, "\n")
	if !strings.Contains(env, "TOKEN=synthetic-token-a") || strings.Contains(env, "synthetic-token-b") ||
		!strings.Contains(env, "SSH_AUTH_SOCK=/private/tmp/zv-test-scoped.sock") {
		t.Fatalf("%s", env)
	}
	if len(p.files) != 1 || p.files[0].Env != "DB_FILE" || p.files[0].Value != "synthetic-token-b" {
		t.Fatalf("%+v", p.files)
	}
	if got := b.requests[0].Vars; !reflect.DeepEqual(got, []string{"API_TOKEN", "DB_PASSWORD"}) || b.requests[0].SSHKey != "deploy" {
		t.Fatalf("%+v", b.requests[0])
	}
	if b.requests[1].SSHKey != "deploy" || b.requests[1].Set != "" {
		t.Fatalf("%+v", b.requests[1])
	}
	p.release()
	if b.released != 1 {
		t.Fatal("scope not released")
	}
}

func TestSSHOnlyRequestsNoValuesAndFileVarOnlyInjectsNoPlainEnv(t *testing.T) {
	b := newFake()
	_, err := prepare(b, runPlan{Vault: "合成箱", SSHKey: "deploy", Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp", Source: "zv"})
	if err != nil || len(b.requests) != 1 || b.requests[0].Op != "" && b.requests[0].SSHKey != "deploy" {
		t.Fatalf("%v %+v", err, b.requests)
	}
	b = newFake()
	p, err := prepare(b, runPlan{Vault: "合成箱", Set: "dev", FileVars: [][2]string{{"F", "API_TOKEN"}},
		Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp", Source: "zv", CleanEnv: true})
	if err != nil || strings.Contains(strings.Join(p.env, "\n"), "synthetic-token") ||
		!reflect.DeepEqual(b.requests[0].Vars, []string{"API_TOKEN"}) {
		t.Fatalf("%v %v", err, p)
	}
}

func rpc(t *testing.T, b broker, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := runMCP(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, b); err != nil {
		t.Fatal(err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q", line)
		}
		replies = append(replies, m)
	}
	return replies
}

func toolText(t *testing.T, reply map[string]any) (string, bool) {
	t.Helper()
	result := reply["result"].(map[string]any)
	content := result["content"].([]any)[0].(map[string]any)
	isError, _ := result["isError"].(bool)
	return content["text"].(string), isError
}

func TestMCPHandshakeAndToolsExposeNoSecretGetter(t *testing.T) {
	replies := rpc(t, newFake(),
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{}}}`)
	if len(replies) != 3 {
		t.Fatalf("notifications must not be answered: %d", len(replies))
	}
	if replies[0]["result"].(map[string]any)["protocolVersion"] != "2025-03-26" {
		t.Fatalf("%v", replies[0])
	}
	var names []string
	for _, tool := range replies[1]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	if !reflect.DeepEqual(names, []string{"list_capabilities", "run_with_secrets", "http_request"}) {
		t.Fatalf("%v", names)
	}
	if replies[2]["error"] == nil {
		t.Fatal("unknown tool accepted")
	}
}

func TestMCPListCapabilitiesIsNamesOnly(t *testing.T) {
	root := t.TempDir()
	b := newFake()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_capabilities","arguments":{"cwd":"` + root + `","vault":"合成箱"}}}`
	text, isError := toolText(t, rpc(t, b, call)[0])
	if len(b.requests) != 1 || b.requests[0].Source != "mcp" || b.requests[0].Cwd != root {
		t.Fatalf("missing MCP source or project directory: %+v", b.requests)
	}
	if isError || strings.Contains(text, "synthetic-token") || !strings.Contains(text, "API_TOKEN") || !strings.Contains(text, "deploy") {
		t.Fatalf("%v %s", isError, text)
	}
}

func TestMCPRunWithSecretsRedactsBindsSourceAndLease(t *testing.T) {
	root := t.TempDir()
	b := newFake()
	args := map[string]any{"argv": []string{"/bin/sh", "-c", `echo "$TOKEN"; echo "$LEAK" >&2; echo done`},
		"vars": []string{"API_TOKEN"}, "map": map[string]string{"API_TOKEN": "TOKEN"}, "cwd": root}
	t.Setenv("LEAK", "inherited-value")
	t.Setenv("ZV_VAULT", "合成箱")
	t.Setenv("ZV_SET", "dev")
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "run_with_secrets", "arguments": args}})
	text, isError := toolText(t, rpc(t, b, string(payload))[0])
	if isError || strings.Contains(text, "synthetic-token-a") {
		t.Fatalf("%v %s", isError, text)
	}
	var result struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		Count    int    `json:"redacted_count"`
	}
	if err := json.Unmarshal([]byte(text), &result); err != nil || result.Stdout != "[REDACTED:TOKEN]\ndone\n" ||
		result.Stderr != "\n" || result.Count != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	r := b.requests[0]
	if r.Source != "mcp" || r.Lease != b.leaseName || r.Cwd != root || !reflect.DeepEqual(r.Vars, []string{"API_TOKEN"}) {
		t.Fatalf("%+v", r)
	}
}

func TestMCPRunUsesProjectMappings(t *testing.T) {
	root := t.TempDir()
	config := "vault = \"合成箱\"\nset = \"dev\"\n[map]\nAPI_TOKEN = \"PROJECT_TOKEN\"\nDB_PASSWORD = \"PROJECT_DB\"\n"
	if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		options map[string]any
		check   string
	}{
		{"project defaults", map[string]any{}, `test "$PROJECT_TOKEN" = synthetic-token-a && test "$PROJECT_DB" = synthetic-token-b && test -z "${API_TOKEN+x}"`},
		{"explicit override", map[string]any{"map": map[string]string{"API_TOKEN": "CUSTOM"}}, `test "$CUSTOM" = synthetic-token-a && test "$PROJECT_DB" = synthetic-token-b && test -z "${PROJECT_TOKEN+x}"`},
		{"selected subset", map[string]any{"vars": []string{"DB_PASSWORD"}}, `test "$PROJECT_DB" = synthetic-token-b && test -z "${PROJECT_TOKEN+x}"`},
		{"file only", map[string]any{"file_vars": map[string]string{"INPUT": "API_TOKEN"}}, `test -p "$INPUT" && test -z "${PROJECT_TOKEN+x}" && test -z "${API_TOKEN+x}"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.options["argv"] = []string{"/bin/sh", "-c", tc.check}
			tc.options["cwd"] = root
			arguments, err := json.Marshal(tc.options)
			if err != nil {
				t.Fatal(err)
			}
			server := mcpServer{b: newFake()}
			if result := server.runWithSecrets(arguments); result.IsError {
				t.Fatal(result.Content)
			}
		})
	}
}

func TestMCPRunRejectsShellStringsAndEscalation(t *testing.T) {
	root := t.TempDir()
	b := newFake()
	for _, arguments := range []string{
		`{"argv":"echo hi","cwd":"` + root + `"}`,
		`{"argv":["/usr/bin/true"],"cwd":"relative"}`,
		`{"argv":["/usr/bin/true"],"cwd":"` + root + `","vars":[]}`,
		`{"argv":["/usr/bin/true"],"cwd":"` + root + `","secret":"x"}`,
		`{"argv":["/usr/bin/true"],"cwd":"` + root + `","vars":["A;B"]}`,
	} {
		text, isError := toolText(t, rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_with_secrets","arguments":`+arguments+`}}`)[0])
		if !isError {
			t.Fatalf("accepted %s: %s", arguments, text)
		}
	}
	if len(b.requests) != 0 {
		t.Fatal("rejected input reached the host")
	}
}

func TestMCPSSHKeyMustBeDeclared(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte("vault = \"合成箱\"\nssh_key = \"deploy\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	call := func(key string) bool {
		_, isError := toolText(t, rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_with_secrets","arguments":{"argv":["/usr/bin/true"],"cwd":"`+root+`","ssh_key":"`+key+`"}}}`)[0])
		return isError
	}
	if !call("other") {
		t.Fatal("accepted an undeclared ssh key")
	}
	if call("deploy") {
		t.Fatal("refused the declared key")
	}
	if b.released != 1 || b.requests[len(b.requests)-1].SSHKey != "deploy" {
		t.Fatalf("%d %+v", b.released, b.requests)
	}
}

func TestMCPHTTPRequestForwardsWithoutCredentials(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZV_VAULT", "合成箱")
	b := newFake()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http_request","arguments":{"service":"github","method":"GET","path":"/repos/a","query":{"q":"x"},"cwd":"` + root + `"}}}`
	text, isError := toolText(t, rpc(t, b, call)[0])
	if isError || !strings.Contains(text, "[REDACTED:TOKEN]") {
		t.Fatalf("%v %s", isError, text)
	}
	r := b.requests[0]
	if r.Op != "" || r.Source != "mcp" || r.Lease != b.leaseName || r.HTTP.Service != "github" || r.HTTP.Path != "/repos/a" || r.Vault != "合成箱" {
		t.Fatalf("%+v", r)
	}
	// .zv.toml 声明了 services 时，未声明的服务不得转发。
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte("services = [\"stripe\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, isError := toolText(t, rpc(t, b, call)[0]); !isError || len(b.calls) != 1 {
		t.Fatal("undeclared service forwarded")
	}
	bad := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_request","arguments":{"service":"github","method":"GET","path":"repos"}}}`
	if _, isError := toolText(t, rpc(t, b, bad)[0]); !isError || len(b.calls) != 1 {
		t.Fatal("relative path accepted")
	}
}

func TestRedactedTimeoutReturnsWhenGrandchildHoldsPipes(t *testing.T) {
	var out, errOut bytes.Buffer
	start := time.Now()
	_, err := runChild(childOptions{
		Path: "/bin/sh", Argv: []string{"sh", "-c", "sleep 30 & sleep 30"}, Env: []string{"PATH=/usr/bin:/bin"},
		Redact: map[string]string{"K": "synthetic-secret"}, Stdout: &out, Stderr: &errOut, Timeout: 300 * time.Millisecond,
	})
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestMCPRejectsOversizedFrame(t *testing.T) {
	var out bytes.Buffer
	huge := strings.Repeat("a", maxMCPFrameBytes+128)
	err := runMCP(strings.NewReader(huge), &out, newFake())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected frame size error, got %v", err)
	}
}

func TestPrepareRejectsConflictingDestinationsBeforeApproval(t *testing.T) {
	for _, dest := range []string{"TOKEN", "SSH_AUTH_SOCK"} {
		b := newFake()
		plan := runPlan{Vault: "fixture", Set: "dev", Vars: []string{"API_TOKEN"},
			FileVars: [][2]string{{dest, "DB_PASSWORD"}}, SSHKey: "deploy",
			Argv: []string{"/usr/bin/true"}, Cwd: t.TempDir(), Source: "zv"}
		plan.Map.Set("API_TOKEN=TOKEN")
		if p, err := prepare(b, plan); err == nil {
			p.release()
			t.Errorf("accepted conflicting destination %s", dest)
		}
		if len(b.requests) != 0 {
			t.Errorf("requested approval for conflicting destination %s", dest)
		}
	}
}

func TestMCPInvalidRequestDoesNotReachBrokerAndNextPingWorks(t *testing.T) {
	b := newFake()
	replies := rpc(t, b,
		`{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"list_capabilities","arguments":{"vault":"fixture"}}}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"next","method":"ping"}`)
	if len(b.requests) != 0 || len(replies) != 3 || replies[2]["id"] != "next" || replies[2]["result"] == nil {
		t.Fatalf("unexpected requests or replies: %d, %v", len(b.requests), replies)
	}
	for _, reply := range replies[:2] {
		if e, ok := reply["error"].(map[string]any); !ok || e["code"] != float64(-32600) {
			t.Fatalf("expected invalid request: %v", reply)
		}
	}
}

func TestMCPRejectsFileDestinationMatchingMappedVariable(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZV_VAULT", "fixture")
	t.Setenv("ZV_SET", "dev")
	b := newFake()
	server := mcpServer{b: b}
	args, err := json.Marshal(map[string]any{
		"argv": []string{"/usr/bin/true"}, "cwd": root, "vars": []string{"API_TOKEN"},
		"map": map[string]string{"API_TOKEN": "TOKEN"}, "file_vars": map[string]string{"TOKEN": "DB_PASSWORD"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := server.runWithSecrets(args); !result.IsError || len(b.requests) != 0 {
		t.Fatal("file destination conflict reached the host")
	}
}

func TestWholeSetConflictStopsBeforeSSHScope(t *testing.T) {
	b := newFake()
	plan := runPlan{Vault: "fixture", Set: "dev", SSHKey: "deploy",
		Argv: []string{"/usr/bin/true"}, Cwd: t.TempDir(), Source: "zv"}
	if err := plan.Map.Set("API_TOKEN=SSH_AUTH_SOCK"); err != nil {
		t.Fatal(err)
	}
	if p, err := prepare(b, plan); err == nil {
		p.release()
		t.Fatal("mapped variable was silently replaced by the SSH socket")
	}
	if len(b.requests) != 1 || b.released != 0 {
		t.Fatal("requested an SSH scope after detecting the conflict")
	}
}

func TestMCPRelativeCommandUsesRequestedDirectory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZV_VAULT", "fixture")
	t.Setenv("ZV_SET", "dev")
	if err := os.Symlink("/usr/bin/true", filepath.Join(root, "fixture-command")); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	server := mcpServer{b: b}
	args, err := json.Marshal(map[string]any{"cwd": root, "argv": []string{"./fixture-command"}})
	if err != nil {
		t.Fatal(err)
	}
	result := server.runWithSecrets(args)
	if result.IsError || len(b.requests) != 1 || b.requests[0].Argv[0] != "/usr/bin/true" || b.requests[0].Cwd != root {
		t.Fatalf("unexpected relative command: %v, %+v", result.Content, b.requests)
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
