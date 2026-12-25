//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeBroker struct {
	values_   map[string]string
	caps      *capabilities
	requests  []request
	released  int
	leaseName string
}

func (f *fakeBroker) describe(r request) (*capabilities, error) {
	f.requests = append(f.requests, r)
	return f.caps, nil
}

func (f *fakeBroker) values(r request) (*cliDelivery, error) {
	f.requests = append(f.requests, r)
	out := map[string]string{}
	for k, v := range f.values_ {
		file := false
		for _, src := range r.Delivery.Files {
			file = file || src == k
		}
		if file || r.Vars == nil && len(r.Delivery.Files) == 0 || slices.Contains(r.Vars, k) {
			out[k] = v
		}
	}
	reply := &cliDelivery{Values: out, release: func() {}}
	if r.SSHKey != "" {
		reply.Socket = "/private/tmp/zv-test-scoped.sock"
		reply.release = func() { f.released++ }
	}
	return reply, nil
}

func (f *fakeBroker) execute(r request) ([]byte, error) {
	f.requests = append(f.requests, r)
	return []byte(`{"exit_code":0,"output_withheld":true}`), nil
}

func (f *fakeBroker) scope(r request) (sshScope, error) {
	f.requests = append(f.requests, r)
	return sshScope{socket: "/private/tmp/zv-test-scoped.sock", release: func() { f.released++ }}, nil
}

func (f *fakeBroker) acceptsProject(request, projectSnapshot) bool { return true }
func (f *fakeBroker) currentLease() string                         { return f.leaseName }
func (f *fakeBroker) lease(request) string                         { return f.leaseName }

func newFake() *fakeBroker {
	caps := &capabilities{}
	caps.Sets = append(caps.Sets, struct {
		Name      string   `json:"name"`
		Variables []string `json:"variables"`
	}{"dev", []string{"API_TOKEN", "DB_PASSWORD"}})
	caps.SSHKeys = []capabilityName{{"deploy"}, {"other"}}
	return &fakeBroker{values_: map[string]string{"API_TOKEN": "synthetic-token-a", "DB_PASSWORD": "synthetic-token-b"},
		caps: caps, leaseName: "11111111-2222-4333-8444-555555555555"}
}

func prepare(b broker, p runPlan) (*prepared, error) {
	cfg, err := readProject(p.Cwd)
	if err != nil {
		return nil, err
	}
	return cfg.prepare(b, p)
}

func TestVarsNamesOnlyFiltersByDeclarationAndNeverHoldsValues(t *testing.T) {
	root := t.TempDir()
	toml := "vault = \"合成箱\"\nvars = [\"API_TOKEN\"]\nssh_key = \"deploy\"\n"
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
	if err := runVars([]string{"--names-only", "--json"}, &out, b); err != nil {
		t.Fatal(err)
	}
	var view capabilityView
	want := capabilityView{
		Vault: "合成箱", Variables: []namedItems{{"dev", []string{"API_TOKEN"}}},
		SSHKeys: []capabilityName{{"deploy"}},
	}
	if err := decodeWire(out.Bytes(), &view); err != nil || !reflect.DeepEqual(view, want) {
		t.Fatal("names-only output differs from the declared names")
	}
	if len(b.requests) != 1 || b.requests[0].Op != "" {
		t.Fatal("vars must be a single describe request")
	}
	if runVars([]string{"--names-only", "x"}, &out, b) == nil {
		t.Fatal("accepted a positional argument")
	}
}

func TestEmptyProjectSelectionsDoNotRequestUndeclaredCapabilities(t *testing.T) {
	root := t.TempDir()
	config := "vault = \"fixture\"\nset = \"dev\"\nvars = []\nssh_key = []\n"
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	view, err := describeFor(b, root, "", "")
	if err != nil || len(view.Variables) != 1 || len(view.Variables[0].Variables) != 0 || len(view.SSHKeys) != 0 {
		t.Fatalf("empty project declarations: %+v, %v", view, err)
	}
	server := &mcpServer{b: b}
	for _, args := range []map[string]any{
		{"argv": []string{"/usr/bin/git", "--version"}, "cwd": root},
		{"argv": []string{"/usr/bin/git", "--version"}, "cwd": root, "ssh_key": "deploy"},
	} {
		payload, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		if result := server.runCommand(payload); !result.IsError {
			t.Fatal("empty declaration allowed a command")
		}
	}
	if len(b.requests) != 1 {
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
		SSHKey: "deploy", Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp", CleanEnv: true}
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
	if got := b.requests[0].Vars; !reflect.DeepEqual(got, []string{"API_TOKEN"}) || b.requests[0].SSHKey != "deploy" ||
		b.requests[0].Delivery.Files["DB_FILE"] != "DB_PASSWORD" || b.requests[0].Delivery.Renames["API_TOKEN"] != "TOKEN" {
		t.Fatalf("%+v", b.requests[0])
	}
	if len(b.requests) != 1 {
		t.Fatal("expected one combined request")
	}
	p.release()
	if b.released != 1 {
		t.Fatal("scope not released")
	}
}

func TestSSHOnlyRequestsNoValuesAndFileVarOnlyInjectsNoPlainEnv(t *testing.T) {
	b := newFake()
	_, err := prepare(b, runPlan{Vault: "合成箱", SSHKey: "deploy", Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp"})
	if err != nil || len(b.requests) != 1 || b.requests[0].Op != "" && b.requests[0].SSHKey != "deploy" {
		t.Fatalf("%v %+v", err, b.requests)
	}
	b = newFake()
	p, err := prepare(b, runPlan{Vault: "合成箱", Set: "dev", FileVars: [][2]string{{"F", "API_TOKEN"}},
		Argv: []string{"/usr/bin/true"}, Cwd: "/private/tmp", CleanEnv: true})
	if err != nil || strings.Contains(strings.Join(p.env, "\n"), "synthetic-token") ||
		len(b.requests[0].Vars) != 0 || b.requests[0].Delivery.Files["F"] != "API_TOKEN" || !b.requests[0].Delivery.Clean {
		t.Fatalf("%v %v", err, p)
	}
}

func rpc(t *testing.T, b mcpBroker, lines ...string) []map[string]any {
	t.Helper()
	client, done := mcpPipe(t, b)
	decoder := json.NewDecoder(client)
	var replies []map[string]any
	for _, line := range lines {
		if _, err := client.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(line, `"method":"notifications/initialized"`) {
			continue
		}
		var m map[string]any
		if err := decoder.Decode(&m); err != nil {
			t.Fatalf("%q", line)
		}
		replies = append(replies, m)
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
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
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{}}}`)
	if len(replies) != 3 {
		t.Fatalf("notifications must not be answered: %d", len(replies))
	}
	if replies[0]["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("%v", replies[0])
	}
	var names []string
	for _, tool := range replies[1]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	if !reflect.DeepEqual(names, []string{"list_credentials", "run"}) {
		t.Fatalf("%v", names)
	}
	if replies[2]["error"] == nil {
		t.Fatal("unknown tool accepted")
	}
}

func pairedProject(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(`vault = "合成箱"
ssh_key = "deploy"
[mcp.credentials]
dev = ["API_TOKEN"]
`), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestMCPListCredentialsReturnsOnlyDeclaredNames(t *testing.T) {
	root := pairedProject(t)
	b := newFake()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":"` + root + `","vault":"合成箱"}}}`
	text, isError := toolText(t, rpc(t, b, call)[0])
	if len(b.requests) != 1 || b.requests[0].Source != "mcp" || b.requests[0].Cwd != root {
		t.Fatalf("missing MCP source or project directory: %+v", b.requests)
	}
	var view struct {
		Credentials []string `json:"credentials"`
		SSHKeys     []string `json:"ssh_keys"`
	}
	if isError || decodeWire([]byte(text), &view) != nil ||
		!reflect.DeepEqual(view.Credentials, []string{"dev"}) || !reflect.DeepEqual(view.SSHKeys, []string{"deploy"}) {
		t.Fatal("incorrect MCP capability scope")
	}
}

func TestMCPNoPlaintextOrLeaseFallback(t *testing.T) {
	b := newFake()
	server := mcpServer{b: b}
	root := pairedProject(t)
	for _, field := range []string{"vars", "file_vars", "clean_env", "map"} {
		args, _ := json.Marshal(map[string]any{"cwd": root, "argv": []string{"/usr/bin/git", "--version"}, "ssh_key": "deploy", field: nil})
		if !server.runCommand(args).IsError {
			t.Fatal(field)
		}
	}
	b.leaseName = ""
	args, _ := json.Marshal(map[string]string{"cwd": root})
	if !server.listCredentials(args).IsError || len(b.requests) != 0 {
		t.Fatal("unexpected fallback")
	}
}

func TestMCPRejectsInvalidSSHArguments(t *testing.T) {
	root := pairedProject(t)
	b := newFake()
	for _, arguments := range []string{
		`{"argv":["/usr/bin/git","--version",null],"cwd":"` + root + `","ssh_key":"deploy"}`,
		`{"argv":"git --version","cwd":"` + root + `","ssh_key":"deploy"}`,
		`{"argv":["git","--version"],"cwd":"relative","ssh_key":"deploy"}`,
		`{"argv":["git","--version"],"cwd":"` + root + `","ssh_key":"deploy","secret":"x"}`,
	} {
		text, isError := toolText(t, rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":`+arguments+`}}`)[0])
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
		_, isError := toolText(t, rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"argv":["/usr/bin/git","--version"],"cwd":"`+root+`","ssh_key":"`+key+`"}}}`)[0])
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
	err := runMCP(strings.NewReader(huge), &out, newFake(), false)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected frame size error, got %v", err)
	}
}

func TestPrepareRejectsConflictingDestinationsBeforeApproval(t *testing.T) {
	for _, dest := range []string{"TOKEN", "SSH_AUTH_SOCK"} {
		b := newFake()
		plan := runPlan{Vault: "fixture", Set: "dev", Vars: []string{"API_TOKEN"},
			FileVars: [][2]string{{dest, "DB_PASSWORD"}}, SSHKey: "deploy",
			Argv: []string{"/usr/bin/true"}, Cwd: t.TempDir()}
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
		`{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"list_credentials","arguments":{"vault":"fixture"}}}`,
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

func TestScopedGitAliasReservesGitVariablesBeforeApproval(t *testing.T) {
	root := t.TempDir()
	alias := filepath.Join(root, "client")
	if err := os.Symlink("/usr/bin/git", alias); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	plan := runPlan{Vault: "fixture", Set: "dev", Vars: []string{"API_TOKEN"}, SSHKey: "deploy",
		Argv: []string{alias}, Cwd: root}
	if err := plan.Map.Set("API_TOKEN=GIT_SSH_COMMAND"); err != nil {
		t.Fatal(err)
	}
	if p, err := prepare(b, plan); err == nil {
		p.release()
		t.Fatal("accepted a destination reserved by Git")
	}
	if len(b.requests) != 0 {
		t.Fatal("requested approval before resolving the Git alias")
	}
}

func TestWholeSetConflictClosesCombinedScope(t *testing.T) {
	b := newFake()
	plan := runPlan{Vault: "fixture", Set: "dev", SSHKey: "deploy",
		Argv: []string{"/usr/bin/true"}, Cwd: t.TempDir()}
	if err := plan.Map.Set("API_TOKEN=SSH_AUTH_SOCK"); err != nil {
		t.Fatal(err)
	}
	if p, err := prepare(b, plan); err == nil {
		p.release()
		t.Fatal("mapped variable was silently replaced by the SSH socket")
	}
	if len(b.requests) != 1 || b.released != 1 {
		t.Fatal("combined scope survived a mapping conflict")
	}
}

func TestMCPRejectsNonSystemCommand(t *testing.T) {
	root := pairedProject(t)
	if err := os.Symlink("/usr/bin/true", filepath.Join(root, "fixture-command")); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	server := mcpServer{b: b}
	args, err := json.Marshal(map[string]any{"cwd": root, "argv": []string{"./fixture-command", "--version"}, "ssh_key": "deploy"})
	if err != nil {
		t.Fatal(err)
	}
	result := server.runCommand(args)
	if !result.IsError || len(b.requests) != 0 {
		t.Fatalf("unexpected relative command: %v, %+v", result.Content, b.requests)
	}
}

func TestChildHonorsEmptyEnvironment(t *testing.T) {
	t.Setenv("ZV_MOCK_PARENT", "only-in-parent")
	var out bytes.Buffer
	_, err := runChild(childOptions{Path: "/usr/bin/env", Argv: []string{"env"}, Env: []string{}, Stdout: &out})
	if err != nil || bytes.Contains(out.Bytes(), []byte("ZV_MOCK_PARENT=")) {
		t.Fatal("explicitly empty environment inherited parent variables")
	}
}

func TestChildClosesPipesBeforeLaunchFailure(t *testing.T) {
	nextFD := func() uintptr {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return f.Fd()
	}
	before := nextFD()
	revoked := make(chan struct{})
	close(revoked)
	for _, cancel := range []<-chan struct{}{revoked, nil} {
		for i := 0; i < 8; i++ {
			_, err := runChild(childOptions{Path: "/dev/null", Argv: []string{"mock"}, Revoked: cancel,
				Files: []fileInject{{Env: "MOCK_FILE", Value: "mock"}}})
			if err == nil {
				t.Fatal("unexpected launch")
			}
		}
	}
	// A leaked writer leaves a gap at the reader slot, so also check the next slot.
	first, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if nextFD() > before+3 {
		t.Fatal("failed child launches leaked pipe descriptors")
	}
}

func TestChildRefusesRevokedScope(t *testing.T) {
	revoked := make(chan struct{})
	close(revoked)
	_, err := runChild(childOptions{Path: "/usr/bin/true", Argv: []string{"/usr/bin/true"}, Revoked: revoked})
	if err == nil {
		t.Fatal("started with revoked scope")
	}
}

func TestMCPLateResponseDiscarded(t *testing.T) {
	b := newFake()
	server := mcpServer{b: b}
	req, err := server.projectRequest(pairedProject(t), "", "describe", "")
	if err != nil {
		t.Fatal(err)
	}
	b.leaseName = "replacement"
	result := server.deliver(req, []byte("mock-business-data"), false)
	data, _ := json.Marshal(result)
	if !result.IsError || strings.Contains(string(data), "mock-business-data") {
		t.Fatal(string(data))
	}
}

func TestRedactionKeepsBothSecretsWhenMappedNameMatchesPipeSource(t *testing.T) {
	b := newFake()
	p, err := prepare(b, runPlan{Vault: "demo", Set: "dev", Vars: []string{"API_TOKEN"},
		Map:      mappings{pairs: [][2]string{{"API_TOKEN", "DB_PASSWORD"}}},
		FileVars: [][2]string{{"PASSWORD_FILE", "DB_PASSWORD"}}, Redact: true,
		Argv: []string{"/bin/sh", "-c", "printf %s \"$DB_PASSWORD\"; cat \"$PASSWORD_FILE\" >&2; exit 7"}, Cwd: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.release()
	if !b.requests[0].Redact {
		t.Fatal("redaction mode missing from approval")
	}
	var out, stderr bytes.Buffer
	count, err := runChild(childOptions{Path: p.path, Argv: p.argv, Env: p.env, Files: p.files,
		Redact: p.secrets, Stdout: &out, Stderr: &stderr})
	if err != exitError(7) || count != 2 || out.String() != "[REDACTED:API_TOKEN]" || stderr.String() != "[REDACTED:DB_PASSWORD]" {
		t.Fatal("unexpected exit code or unprotected mapped or file output")
	}
}

func TestChildRevokedWhileRunningDoesNotReturnExitStatus(t *testing.T) {
	root := t.TempDir()
	revoked := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := runChild(childOptions{Path: "/bin/sh", Argv: []string{"sh", "-c", "/bin/sleep 10 & echo ready > started; wait"},
			Dir: root, Timeout: 5 * time.Second, Revoked: revoked})
		done <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(root, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			close(revoked)
			t.Fatal("child did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(revoked)
	select {
	case err := <-done:
		if _, ok := err.(exitError); ok || err == nil {
			t.Fatalf("revocation was returned as a command result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not stop child")
	}
}

func TestScopedCommandCannotLeaveBackgroundWorkAfterExit(t *testing.T) {
	root := t.TempDir()
	revoked := make(chan struct{})
	_, err := runChild(childOptions{
		Path: "/bin/sh", Dir: root, Timeout: 3 * time.Second, Revoked: revoked,
		Argv: []string{"sh", "-c", "(/bin/sleep 0.25; echo late > orphan) </dev/null >/dev/null 2>&1 & echo ready > started"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "started")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(root, "orphan")); !os.IsNotExist(err) {
		t.Fatal("background work continued after the scoped command returned")
	}
}

func TestMCPConnectionGuidanceIsVisibleToClients(t *testing.T) {
	replies := rpc(t, newFake(),
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	instructions, _ := replies[0]["result"].(map[string]any)["instructions"].(string)
	if !strings.Contains(instructions, "Reuse the current ZeroVault MCP connection") || !strings.Contains(instructions, "cwd") {
		t.Fatal("missing MCP connection reuse guidance")
	}
	// Some clients only expose individual tool descriptions to the model.
	for _, raw := range replies[1]["result"].(map[string]any)["tools"].([]any) {
		tool := raw.(map[string]any)
		description, _ := tool["description"].(string)
		if !strings.Contains(description, "connection") || (tool["name"] != "list_credentials" && !strings.Contains(description, "cwd")) {
			t.Errorf("%v does not describe project connection reuse", tool["name"])
		}
	}
}

func TestRetiredMCPToolsNeverReachBroker(t *testing.T) {
	b := newFake()
	for _, name := range []string{"list_capabilities", "run_ssh", "http_request"} {
		call := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)
		if rpc(t, b, call)[0]["error"] == nil || len(b.requests) != 0 {
			t.Fatal("retired tool accepted", name)
		}
	}
}

func TestMCPRunExamplesUseDeclaredNames(t *testing.T) {
	root := t.TempDir()
	config := `vault = "mock"
ssh_key = ["work-ssh"]
[mcp.credentials]
demo = ["APP_MODE"]
`
	if err := os.WriteFile(filepath.Join(root, ".zv.toml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	reply := rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)[0]
	for _, raw := range reply["result"].(map[string]any)["tools"].([]any) {
		tool := raw.(map[string]any)
		if tool["name"] != "run" {
			continue
		}
		schema := tool["inputSchema"].(map[string]any)
		for _, example := range schema["examples"].([]any) {
			args := example.(map[string]any)
			// SSH-only requests really launch Git, even with a mock broker.
			if args["credentials"] == nil && !reflect.DeepEqual(args["argv"], []any{"/usr/bin/git", "--version"}) {
				t.Fatal("expected a local Git version check")
			}
			args["cwd"] = root
			data, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":` + string(data) + `}}`
			text, failed := toolText(t, rpc(t, b, call)[0])
			var result commandResult
			if failed || decodeWire([]byte(text), &result) != nil || !result.valid() || result.ExitCode == nil || *result.ExitCode != 0 || !*result.Withheld {
				t.Fatalf("unexpected result for mock example %s: %s", data, text)
			}
		}
	}
	if len(b.requests) != 3 || b.released != 1 {
		t.Fatal("expected environment, SSH and combined examples")
	}
}

func TestMCPRunExplainsMissingSelectionBeforeApproval(t *testing.T) {
	b := newFake()
	for _, args := range []string{
		`{"argv":["/usr/bin/true"]}`,
		`{"argv":["/usr/bin/true"],"credentials":[]}`,
		`{"argv":["/usr/bin/true"],"vault":"mock"}`,
	} {
		text, failed := toolText(t, rpc(t, b, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":`+args+`}}`)[0])
		if !failed || !strings.Contains(text, "credentials") || !strings.Contains(text, "ssh_key") || len(b.requests) != 0 {
			t.Fatalf("missing selection guidance or unexpected request: %s", text)
		}
	}
}
