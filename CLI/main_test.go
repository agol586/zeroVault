//go:build darwin

package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHostEndpointUsesBundledAppContainer(t *testing.T) {
	original := hostBundleIdentifier
	t.Cleanup(func() { hostBundleIdentifier = original })
	t.Setenv("HOME", "/fixture")
	t.Setenv("ZV_SOCKET", "")
	for _, id := range []string{"agol586.zerovault", "agol586.zerovault.dev"} {
		hostBundleIdentifier = id
		got, err := hostEndpoint()
		if err != nil || got != "/fixture/Library/Containers/"+id+"/Data/zv/cli.sock" {
			t.Fatalf("hostEndpoint for %s = %q, %v", id, got, err)
		}
	}
	t.Setenv("ZV_SOCKET", "/fixture/custom.sock")
	if got, err := hostEndpoint(); err != nil || got != "/fixture/custom.sock" {
		t.Fatalf("custom endpoint = %q, %v", got, err)
	}
}

func TestHelpPrintsUsageWithoutConnectingOrReadingScopeIntoOutput(t *testing.T) {
	t.Setenv("ZV_SOCKET", "/missing/zerovault.sock")
	t.Setenv("ZV_VAULT", "synthetic-vault-name")
	t.Setenv("ZV_SET", "synthetic-set-name")
	for _, args := range [][]string{{"--help"}, {"-h"}, {"run", "--help"}, {"run", "-h"}, {"vars", "--help"}, {"vars", "-h"}, {"mcp", "--help"}, {"mcp", "-h"}, {"ssh", "--key", "mock", "--help"}, {"doctor", "-h"}} {
		var output bytes.Buffer
		if err := run(args, &output); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if text := output.String(); !strings.Contains(text, usage) || strings.Contains(text, "synthetic-") {
			t.Fatalf("%v: unexpected help output %q", args, text)
		}
	}
}

func TestInvalidArgumentsNeverEchoInput(t *testing.T) {
	const marker = "MOCK_PRIVATE_MARKER"
	t.Setenv("ZV_SOCKET", "/missing/zerovault.sock")
	for _, tc := range []struct {
		args []string
		hint string
	}{
		{[]string{"run", "--vars", "A,KEY=" + marker}, "--vars"},
		{[]string{"run", "--map", "A=B,KEY=" + marker + "!"}, "--map"},
		{[]string{"run", "--file-var=FILE=" + marker + "!"}, "--file-var"},
		{[]string{"run", "--file-var", marker + "=A", "--file-var", marker + "=B"}, "--file-var"},
		{[]string{"run", "--vars", "A", "--map", marker + "=B"}, "--map"},
		{[]string{"run", "--redact=" + marker}, "run"},
		{[]string{"vars", "--names-only=" + marker}, "vars"},
		{[]string{"ssh", "--" + marker}, "SSH"},
		{[]string{"run", "--" + marker}, "run"},
		{[]string{"doctor", "--" + marker}, "doctor"},
		{[]string{"mcp", "--" + marker}, "mcp"},
		{[]string{"run", "--vault", "mock", "--set", "mock", "--", "/missing/" + marker}, "命令"},
	} {
		var output bytes.Buffer
		err := run(tc.args, &output)
		if err == nil || strings.Contains(err.Error(), marker) || !strings.Contains(err.Error(), tc.hint) || output.Len() != 0 {
			t.Errorf("%s: expected a useful error without the supplied input", tc.hint)
		}
	}
}

func TestSSHOnlyRejectsExplicitMappingInsteadOfIgnoringIt(t *testing.T) {
	for _, set := range []string{"", "default"} {
		t.Setenv("ZV_SET", set)
		args := []string{"run", "--vault", "fixture", "--ssh-key", "deploy", "--map", "KEY=TARGET", "--", "/nonexistent/mock"}
		if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "--map") {
			t.Fatalf("expected a mapping error before command lookup, got %v", err)
		}
	}
}

func TestRejectsMissingScopeAndUnverifiedSocket(t *testing.T) {
	t.Setenv("ZV_VAULT", "")
	t.Setenv("ZV_SET", "")
	for _, args := range [][]string{nil, {"run", "--", "/usr/bin/true"}, {"run", "--vault", "fixture", "--set", "dev", "--"}} {
		if run(args, io.Discard) == nil {
			t.Fatal("accepted incomplete request")
		}
	}
	dir, err := os.MkdirTemp("/private/tmp", "zv-go-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "cli")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("ZV_SOCKET", socket)
	received := make(chan int, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			received <- -1
			return
		}
		defer conn.Close()
		var b [1]byte
		n, _ := conn.Read(b[:])
		received <- n
	}()
	if run([]string{"run", "--vault", "fixture", "--set", "dev", "--", "/usr/bin/true"}, io.Discard) == nil {
		t.Fatal("accepted unauthenticated host")
	}
	if n := <-received; n != 0 {
		t.Fatalf("sent bytes before verifying peer: %d", n)
	}
}

func TestVerifyExecutableRejectsChangedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "command")
	if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	approved, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyExecutable(path, approved); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("longer fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = verifyExecutable(path, approved); err == nil {
		t.Fatal("accepted a changed executable")
	}
}

func TestRedactorJSONVariantsAcrossEverySplit(t *testing.T) {
	values := map[string]string{"TOKEN": `mock/"<&>\tail`}
	for _, form := range []string{
		`mock/\"<&>\\tail`, `mock\/\"<&>\\tail`,
		`mock/\"\u003c\u0026\u003e\\tail`, `mock\/\"\u003c\u0026\u003e\\tail`,
	} {
		input := []byte(`{"key":"` + form + `"}`)
		for split := 0; split <= len(input); split++ {
			var out bytes.Buffer
			r := compileRedactions(values).writer(&out)
			r.Write(input[:split])
			r.Write(input[split:])
			if err := r.Flush(); err != nil || out.String() != `{"key":"[REDACTED:TOKEN]"}` {
				t.Fatalf("JSON variant %q at split %d not redacted: %v", form, split, err)
			}
		}
	}
}

func TestRedactorHandlesEncodingsAndSplitChunks(t *testing.T) {
	secret := "synthetic secret/value+1"
	values := map[string]string{"API_TOKEN": secret}
	forms := []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), url.QueryEscape(secret), strings.ReplaceAll(url.QueryEscape(secret), "+", "%20")}
	for _, form := range forms {
		input := "before " + form + " after"
		for split := 0; split <= len(input); split++ {
			var out bytes.Buffer
			r := compileRedactions(values).writer(&out)
			r.Write([]byte(input[:split]))
			r.Write([]byte(input[split:]))
			if err := r.Flush(); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != "before [REDACTED:API_TOKEN] after" {
				t.Fatalf("split %d of %q: %q", split, form, got)
			}
		}
	}
}

func TestRedactorCoversOverlappingSecretsAcrossEverySplit(t *testing.T) {
	values := map[string]string{"A": "mock-abc", "B": "abc-middle", "C": "dle-tail"}
	input := "before mock-abc-middle-tailmock-abc after"
	for split := 0; split <= len(input); split++ {
		var out bytes.Buffer
		r := compileRedactions(values).writer(&out)
		for _, part := range []string{input[:split], input[split:]} {
			if _, err := r.Write([]byte(part)); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Flush(); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); got != "before [REDACTED:A][REDACTED:A] after" {
			t.Fatalf("split %d: %q", split, got)
		}
	}
}

func TestParseVarsAndMap(t *testing.T) {
	if _, err := parseVars(""); err == nil {
		t.Fatal("accepted an empty explicit variable selection")
	}
	vars, err := parseVars("A,B,A")
	if err != nil || !reflect.DeepEqual(vars, []string{"A", "B"}) {
		t.Fatalf("%v %v", vars, err)
	}
	if _, err = parseVars("A,1bad"); err == nil {
		t.Fatal("accepted invalid name")
	}
	var m mappings
	if m.Set("A=X") != nil || m.Set("bad") == nil {
		t.Fatal("map parsing")
	}
	delivery, err := (runPlan{Map: m}).delivery()
	if err != nil {
		t.Fatal(err)
	}
	out, err := delivery.environment(map[string]string{"A": "1", "B": "2"})
	if err != nil || !reflect.DeepEqual(out, map[string]string{"X": "1", "B": "2"}) {
		t.Fatalf("%v %v", out, err)
	}
	var clash mappings
	clash.Set("A=B")
	delivery, err = (runPlan{Map: clash}).delivery()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = delivery.environment(map[string]string{"A": "1", "B": "2"}); err == nil {
		t.Fatal("overwrote an authorized variable")
	}
}

func TestBuildEnvCleanKeepsOnlyBaseAndAuthorized(t *testing.T) {
	current := []string{"PATH=/bin", "HOME=/h", "AWS_SECRET=leak", "API_TOKEN=old"}
	got := buildEnv(current, map[string]string{"API_TOKEN": "new"}, true)
	if !reflect.DeepEqual(got, []string{"PATH=/bin", "HOME=/h", "API_TOKEN=new"}) {
		t.Fatalf("%v", got)
	}
	if got = buildEnv(current, map[string]string{"API_TOKEN": "new"}, false); len(got) != 4 {
		t.Fatalf("%v", got)
	}
}

func TestRunRedactedStreamsAndForwardsExitCode(t *testing.T) {
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := runRedacted("/bin/sh", []string{"sh", "-c", "echo $API_TOKEN; exit 3"}, []string{"API_TOKEN=synthetic-token"}, map[string]string{"API_TOKEN": "synthetic-token"})
	os.Stdout = old
	w.Close()
	data, _ := io.ReadAll(r)
	if string(data) != "[REDACTED:API_TOKEN]\n" || err != exitError(3) {
		t.Fatalf("%q %v", data, err)
	}
}

func TestResolveCommandPreservesPathComponents(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "project", "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("project/bin", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, filepath.Join(root, "project")} {
		if err := os.WriteFile(filepath.Join(dir, "tool"), []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"./missing/../tool", "./tool/", "./tool/../tool"} {
		if path, _, err := resolveCommand(name, root); err == nil {
			t.Errorf("%q incorrectly resolved to %q", name, path)
		}
	}
	want, err := os.Stat(filepath.Join(root, "project", "tool"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"./link/../tool", root + "/link/../tool"} {
		path, got, err := resolveCommand(name, root)
		if err != nil || !os.SameFile(want, got) {
			t.Errorf("%q resolved to %q instead of project/tool: %v", name, path, err)
		}
	}
}

func TestMCPWorkingDirectoryPreservesParentTraversal(t *testing.T) {
	root := t.TempDir()
	if _, err := absoluteDir(root + "/missing/.."); err == nil {
		t.Error("accepted a missing intermediate directory")
	}
	if err := os.MkdirAll(filepath.Join(root, "project", "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("project/bin", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	got, err := absoluteDir(root + "/link/..")
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(root, "project"))
	if err != nil || got != want {
		t.Fatalf("working directory = %q, want %q: %v", got, want, err)
	}
}

func TestVarsFormatsOnlyExposeNames(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("ZV_VAULT", "mock-vault")
	t.Setenv("ZV_SET", "")
	b := newFake()
	var plain string
	for _, args := range [][]string{nil, {"--names-only"}, {"--names-only=false"}, {"--json"}, {"--json", "--names-only"}} {
		var out bytes.Buffer
		if err := runVars(args, &out, b); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		for _, forbidden := range []string{b.values_["API_TOKEN"], b.values_["DB_PASSWORD"], "https://", "/repos/"} {
			if strings.Contains(text, forbidden) {
				t.Fatal("exposed a mock value or service rule")
			}
		}
		if args != nil && args[0] == "--json" {
			var view capabilityView
			want := capabilityView{Vault: "mock-vault", Variables: []namedItems{{"dev", []string{"API_TOKEN", "DB_PASSWORD"}}},
				Services: []capabilityName{{"github"}, {"stripe"}}, SSHKeys: b.caps.SSHKeys}
			if err := decodeWire(out.Bytes(), &view); err != nil || !reflect.DeepEqual(view, want) || !strings.Contains(text, "\n  \"vault\"") {
				t.Fatalf("unexpected JSON: %q, %v", text, err)
			}
			continue
		}
		if args == nil {
			plain = text
			for _, part := range []string{"Vault  mock-vault", "Sets\n", "dev  API_TOKEN, DB_PASSWORD", "Services\n  github\n  stripe", "SSH Keys\n  deploy\n  other"} {
				if !strings.Contains(text, part) {
					t.Fatalf("missing %q in %q", part, text)
				}
			}
		} else if text != plain {
			t.Fatal("--names-only changed output")
		}
	}
	b.caps = &capabilities{}
	var out bytes.Buffer
	if err := runVars(nil, &out, b); err != nil || strings.Count(out.String(), "（无）") != 3 {
		t.Fatalf("empty view: %q, %v", out.String(), err)
	}
}

func TestRunEnvironmentMatchesApprovedDelivery(t *testing.T) {
	t.Setenv("ZV_MOCK_TARGET", "mock-parent")
	t.Setenv("ZV_MOCK_OTHER", "mock-inherited")
	t.Setenv("LANG", "C")
	for _, argv := range [][]string{
		{"/bin/sh", "-c", `printf '%s/%s/%s' "$ZV_MOCK_TARGET" "$ZV_MOCK_OTHER" "$LANG"`},
		{"/usr/bin/awk", `BEGIN { printf "%s/%s/%s", ENVIRON["ZV_MOCK_TARGET"], ENVIRON["ZV_MOCK_OTHER"], ENVIRON["LANG"] }`},
	} {
		for _, clean := range []bool{false, true} {
			b := newFake()
			b.values_ = map[string]string{"ZV_MOCK_SOURCE": "mock-approved", "ZV_MOCK_OTHER": "mock-unselected"}
			plan := runPlan{Vault: "mock", Set: "mock", Vars: []string{"ZV_MOCK_SOURCE"},
				Argv: argv, Cwd: t.TempDir(), CleanEnv: clean}
			if err := plan.Map.Set("ZV_MOCK_SOURCE=ZV_MOCK_TARGET"); err != nil {
				t.Fatal(err)
			}
			p, err := prepare(b, plan)
			if err != nil {
				t.Fatal(err)
			}
			defer p.release()
			d := b.requests[0].Delivery
			if d.Clean != clean || d.Renames["ZV_MOCK_SOURCE"] != "ZV_MOCK_TARGET" {
				t.Fatal("approval omitted the environment mode or destination")
			}
			var out bytes.Buffer
			_, err = runChild(childOptions{Path: p.path, Argv: p.argv, Env: p.env, Dir: plan.Cwd, Stdout: &out})
			want := "mock-approved/mock-inherited/C"
			if clean {
				want = "mock-approved//C"
			}
			if err != nil || out.String() != want {
				t.Fatalf("%s clean=%t: child environment differs from approval (%v)", argv[0], clean, err)
			}
			if os.Getenv("ZV_MOCK_TARGET") != "mock-parent" || os.Getenv("ZV_MOCK_OTHER") != "mock-inherited" {
				t.Fatal("parent environment changed")
			}
		}
	}
}
