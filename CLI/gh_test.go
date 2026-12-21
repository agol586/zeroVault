//go:build darwin

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const ghProject = `vault = "mock"
set = "dev"
[github]
token_var = "API_TOKEN"
`

func mockGH(t *testing.T, project, body string) *fakeBroker {
	t.Helper()
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("HOME", root)
	t.Setenv("PATH", root)
	for _, name := range []string{"ZV_VAULT", "ZV_GITHUB_SET", "ZV_GITHUB_TOKEN_VAR", "GIT_CONFIG_COUNT", "SSH_AUTH_SOCK", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"} {
		t.Setenv(name, "")
	}
	if err := os.WriteFile(projectConfigName, []byte(project), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("gh", []byte("#!/bin/sh\nset -e\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return newFake()
}

func TestGHFlagsAndPassthrough(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"gh", "--help"}, &help); err != nil || !strings.Contains(help.String(), "zv gh [") {
		t.Fatalf("help: %v %q", err, help.String())
	}
	for _, tc := range []struct {
		prefix, forwarded []string
	}{
		{nil, []string{"pr", "create", "-t", "mock title", "--host", "unparsed", "--set", "other", "--redact", "--", "--no-ssh"}},
		{[]string{"--"}, []string{"--host", "unparsed", "--token-var", "other", "api", "/user"}},
		{nil, []string{"-R", "org/repo", "auth", "status"}},
		{[]string{"--"}, []string{"auth", "status", "--", "-t", "--show-token"}},
		{nil, []string{"auth", "status", "--hostname", "github.com"}},
		{nil, []string{"issue", "view", "auth", "token"}},
	} {
		t.Setenv("MOCK_UNRELATED", "inherited")
		b := mockGH(t, "", `test -z "$MOCK_UNRELATED" && printf '%s\n' "$@"`)
		args := []string{"--host=GHE.Example.COM", "--vault", "other", "--set", "auth", "--token-var", "CUSTOM", "--timeout", "5s", "--clean-env"}
		args = append(args, tc.prefix...)
		b.values_["CUSTOM"] = "mock-value"
		var out bytes.Buffer
		if err := runGH(append(args, tc.forwarded...), &out, io.Discard, func(io.Writer) bool { return true }, b); err != nil {
			t.Fatal(err)
		}
		r := b.requests[0]
		if r.Vault != "other" || r.Set != "auth" || !slices.Equal(r.Vars, []string{"CUSTOM"}) ||
			r.Redact || !r.Delivery.Clean || r.Delivery.Renames["CUSTOM"] != "GH_ENTERPRISE_TOKEN" ||
			!slices.Equal(r.Argv[1:], tc.forwarded) || out.String() != strings.Join(tc.forwarded, "\n")+"\n" {
			t.Fatalf("unexpected request or arguments: %+v %q", r, out.String())
		}
	}
}

func TestGHRefusesTokenOutputBeforeBroker(t *testing.T) {
	b := mockGH(t, ghProject, "exit 9")
	for _, args := range []string{
		"auth token", "auth token --hostname github.com", "-R org/repo auth token",
		"--repo org/repo auth token", "--repo=org/repo auth token", "-- --version auth token",
		"--host github.com -h auth token", "--help auth token", "-- -R org/repo auth status -ht",
		"auth status -t", "auth status --show-token", "auth status -ht", "auth status -th",
		"auth status -tR org/repo", "auth status --show-token=true", "auth status --active -t=false",
	} {
		err := runGH(strings.Fields(args), io.Discard, io.Discard, ghTerminal, b)
		if err == nil || !strings.Contains(err.Error(), "明文 Token") || len(b.requests) != 0 {
			t.Errorf("%q: %v (%d requests)", args, err, len(b.requests))
		}
	}
}

func TestGHValidationBeforeBroker(t *testing.T) {
	b := mockGH(t, "ssh_key = ['deploy']\n"+ghProject, "exit 9")
	for _, args := range []string{"", "--", "--host github.com", "--host https://mock.invalid api",
		"--host mock.invalid api", "--vault Other api", "--set Other api", "--token-var OTHER api", "--host= api", "--token-var= api", "--token-var ZV_HTTP_TOKEN api", "--token-var 1bad api",
		"--vault= api", "--set= api", "--ssh-key other api", "--timeout -1s api", "--timeout 0 api", "--timeout bad api"} {
		if err := runGH(strings.Fields(args), io.Discard, io.Discard, ghTerminal, b); err == nil || len(b.requests) != 0 {
			t.Errorf("%q: %v (%d requests)", args, err, len(b.requests))
		}
	}
	if err := os.Chmod("gh", 0600); err != nil {
		t.Fatal(err)
	}
	if err := runGH([]string{"api"}, io.Discard, io.Discard, ghTerminal, b); err == nil || !strings.Contains(err.Error(), "gh") || len(b.requests) != 0 {
		t.Fatalf("non-executable gh: %v", err)
	}
}

func TestGHSingleTokenEnvironment(t *testing.T) {
	for _, tc := range []struct {
		host, source, target, wantHost string
	}{
		{"GitHub.COM", "API_TOKEN", "GH_TOKEN", ""},
		{"GHE.Example.com", "API_TOKEN", "GH_ENTERPRISE_TOKEN", "ghe.example.com"},
		{"github.com", "GH_TOKEN", "GH_TOKEN", ""},
		{"ghe.example.com", "GH_ENTERPRISE_TOKEN", "GH_ENTERPRISE_TOKEN", "ghe.example.com"},
	} {
		t.Run(tc.host+"/"+tc.source, func(t *testing.T) {
			project := fmt.Sprintf(`vault = "mock"
set = "dev"
vars = ["DB_PASSWORD"]
[map]
DB_PASSWORD = "OTHER"
[github]
host = %q
set = "github-auth"
token_var = %q
`, tc.host, tc.source)
			b := mockGH(t, project, `printf '%s\n' "$GH_TOKEN" "$GH_ENTERPRISE_TOKEN" "$GH_HOST" "$GITHUB_TOKEN" "$GITHUB_ENTERPRISE_TOKEN" "$API_TOKEN" "$OTHER" "$DB_PASSWORD"`)
			for _, key := range []string{"GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GH_HOST", "GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "API_TOKEN"} {
				t.Setenv(key, "mock-stale")
			}
			t.Setenv("ZV_GITHUB_SET", "unused")
			t.Setenv("ZV_GITHUB_TOKEN_VAR", "unused")
			t.Setenv("DB_PASSWORD", "")
			t.Setenv("OTHER", "")
			b.values_[tc.source] = "mock-fresh"
			var out bytes.Buffer
			if err := runGH([]string{"api", "user"}, &out, io.Discard, func(io.Writer) bool { return true }, b); err != nil {
				t.Fatal(err)
			}
			if len(b.requests) != 1 {
				t.Fatalf("requests: %d", len(b.requests))
			}
			r := b.requests[0]
			if r.Vault != "mock" || r.Set != "github-auth" || r.DirectoryID != directoryID(".") ||
				!slices.Equal(r.Vars, []string{tc.source}) || len(r.Delivery.Files) > 0 ||
				!maps.Equal(r.Delivery.Renames, map[string]string{tc.source: tc.target}) {
				t.Fatalf("wrong token selection: %+v", r)
			}
			want := []string{"", "", tc.wantHost, "", "", "", "", ""}
			if tc.source != "API_TOKEN" {
				want[5] = "mock-stale"
			}
			if tc.target == "GH_TOKEN" {
				want[0] = "mock-fresh"
			} else {
				want[1] = "mock-fresh"
			}
			if out.String() != strings.Join(want, "\n")+"\n" {
				t.Fatalf("unexpected child environment %q", out.String())
			}
		})
	}
}

func TestGHSSHLinkage(t *testing.T) {
	for _, tc := range []struct {
		top, github, flags, key string
	}{
		{"'deploy'", "", "", "deploy"},
		{"['deploy', 'other']", "ssh_key = 'other'", "", "other"},
		{"['deploy', 'other']", "ssh_key = 'other'", "--ssh-key deploy", "deploy"},
		{"['deploy', 'other']", "", "", ""},
		{"'deploy'", "", "--no-ssh", ""},
		{"'deploy'", "ssh_key = 'deploy'", "--no-ssh", ""},
	} {
		project := "ssh_key = " + tc.top + "\n" + ghProject + tc.github
		b := mockGH(t, project, `printf '%s\n' "$SSH_AUTH_SOCK" "$GIT_SSH_COMMAND" "$GIT_SSH_VARIANT" "$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_KEY_1" "$GIT_CONFIG_VALUE_1"`)
		t.Setenv("GIT_CONFIG_COUNT", "1")
		t.Setenv("GIT_CONFIG_KEY_0", "user.name")
		t.Setenv("GIT_CONFIG_VALUE_0", "mock")
		t.Setenv("GIT_CONFIG_KEY_1", "")
		t.Setenv("GIT_CONFIG_VALUE_1", "")
		var out bytes.Buffer
		err := runGH(strings.Fields(tc.flags+" repo clone org/repo"), &out, io.Discard, ghTerminal, b)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"", "", "", "1", "user.name", "mock", "", ""}
		if tc.key != "" {
			want[0] = "/private/tmp/zv-test-scoped.sock"
			want[1] = systemSSH + " " + strings.Join(agentOptions(), " ")
			want[2], want[3] = "ssh", "2"
			want[6], want[7] = "gpg.ssh.program", "/usr/bin/ssh-keygen"
			if len(b.requests) != 1 || b.requests[0].SSHKey != tc.key || b.released != 1 {
				t.Fatalf("wrong SSH scope: %+v releases=%d", b.requests, b.released)
			}
		} else if len(b.requests) != 1 || b.released != 0 {
			t.Fatal("unexpected SSH request")
		}
		if b.requests[0].SSHKey != tc.key || out.String() != strings.Join(want, "\n")+"\n" {
			t.Fatalf("key %q: %+v %q", tc.key, b.requests, out.String())
		}
	}
}

func TestGHTTYRedaction(t *testing.T) {
	const token = `mock/+"<&>`
	quoted, _ := json.Marshal(token)
	forms := []string{token, base64.StdEncoding.EncodeToString([]byte(token)), url.QueryEscape(token), string(quoted[1 : len(quoted)-1])}
	body := fmt.Sprintf(`show() {
	printf '%%s\n' "$GH_ENTERPRISE_TOKEN" '%s' '%s' '%s' "$GH_HOST"
}
show
show >&2
exit 7`, forms[1], forms[2], forms[3])
	for _, tc := range []struct {
		stdout, stderr bool
		option         string
		redact         bool
	}{
		{false, false, "", true}, {true, false, "", true}, {false, true, "", true},
		{false, false, "--redact=false", true}, {true, true, "", false}, {true, true, "--redact", true},
	} {
		b := mockGH(t, ghProject+"host = 'ghe.example.com'\n", body)
		b.values_["API_TOKEN"] = token
		var out, errOut bytes.Buffer
		terminal := func(w io.Writer) bool { return w == &out && tc.stdout || w == &errOut && tc.stderr }
		err := runGH(strings.Fields(tc.option+" pr create"), &out, &errOut, terminal, b)
		if err != exitError(7) || b.requests[0].Redact != tc.redact {
			t.Fatalf("%+v: exit or redaction mismatch: %v", tc, err)
		}
		want := strings.Join(forms, "\n") + "\n"
		if tc.redact {
			want = strings.Repeat("[REDACTED:API_TOKEN]\n", len(forms))
		}
		want += "ghe.example.com\n"
		if out.String() != want || errOut.String() != want {
			t.Fatalf("%+v: stdout %q stderr %q", tc, out.String(), errOut.String())
		}
	}
}

func TestGHRechecksProjectAndExecutable(t *testing.T) {
	for _, path := range []string{projectConfigName, "gh"} {
		b := mockGH(t, "ssh_key = 'deploy'\n"+ghProject, "echo started")
		edit := editingBroker{b, func(stage string) {
			if stage != "values" {
				return
			}
			body := ghProject + "host = 'other.example.com'\n"
			if path == "gh" {
				body = "#!/bin/sh\necho changed executable\n"
			}
			if err := os.WriteFile(path, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
		}}
		var out bytes.Buffer
		err := runGH([]string{"pr", "list"}, &out, io.Discard, ghTerminal, edit)
		if err == nil || !strings.Contains(err.Error(), "变化") || out.Len() != 0 || b.released != 1 {
			t.Fatalf("%s changed during approval: %v, releases %d", path, err, b.released)
		}
	}
}

func TestGHEnvironmentDefaultsAndTimeout(t *testing.T) {
	b := mockGH(t, "", "exec /bin/sleep 3")
	t.Setenv("ZV_VAULT", "mock")
	t.Setenv("ZV_GITHUB_SET", "auth")
	t.Setenv("ZV_GITHUB_TOKEN_VAR", "API_TOKEN")
	err := runGH([]string{"--timeout", "100ms", "api", "user"}, io.Discard, io.Discard, ghTerminal, b)
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("timeout: %v", err)
	}
	r := b.requests[0]
	if r.Vault != "mock" || r.Set != "auth" || !slices.Equal(r.Vars, []string{"API_TOKEN"}) ||
		r.Delivery.Renames["API_TOKEN"] != "GH_TOKEN" || filepath.Base(r.Argv[0]) != "gh" {
		t.Fatalf("environment defaults: %+v", r)
	}
}

// Run in a terminal to check the actual descriptors inherited by the mock gh.
// A redirected character device alone must never enable passthrough.
func TestGHOutputDescriptors(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if ghTerminal(null) {
		t.Fatal("/dev/null treated as a terminal")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no controlling terminal")
	}
	defer tty.Close()
	for _, tc := range []struct {
		stdout, stderr *os.File
		force, redact  bool
	}{
		{tty, tty, false, false},
		{tty, tty, true, true},
		{tty, null, false, true},
		{null, tty, false, true},
	} {
		body := "test -t 1 && test -t 2"
		if tc.redact {
			body = "test -p /dev/fd/1 && test -p /dev/fd/2"
		}
		b := mockGH(t, ghProject, body)
		args := []string{"auth", "status"}
		if tc.force {
			args = append([]string{"--redact"}, args...)
		}
		if err := runGH(args, tc.stdout, tc.stderr, ghTerminal, b); err != nil {
			t.Fatalf("child descriptors (redact=%t): %v", tc.redact, err)
		}
		if b.requests[0].Redact != tc.redact {
			t.Fatalf("expected redact=%t", tc.redact)
		}
	}
}
