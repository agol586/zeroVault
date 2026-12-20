//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func mockCommand(t *testing.T, root string, argv []string, clean bool) privateCommand {
	t.Helper()
	b := newFake()
	s := mcpServer{b: b, clean: clean}
	input, _ := json.Marshal(map[string]any{"credentials": []string{"dev"}, "cwd": root, "argv": argv})
	result := s.runCommand(input)
	if result.IsError || len(b.requests) != 1 {
		t.Fatal("single-set run failed")
	}
	req := b.requests[0]
	if req.Op != "execute" || req.Set != "" || req.SSHKey != "" || req.Project.Clean != clean || req.Execution == nil || len(req.Execution.Identity) != 64 {
		t.Fatal("incorrect command scope")
	}
	// Keep test processes independent from developer environment variables.
	execution := *req.Execution
	execution.Environment = executionEnvironment([]string{"PATH=/bin:/usr/bin", "API_TOKEN=mock-parent", "MOCK_EXTRA=mock-extra", "DYLD_MOCK=mock-invalid"}, clean)
	return privateCommand{Argv: req.Argv, Cwd: req.Cwd, Execution: execution, Values: map[string]string{"API_TOKEN": "mock-approved"}, Clean: clean}
}

func startRunnerExchange(t *testing.T, c privateCommand) (net.Conn, <-chan []byte) {
	t.Helper()
	child, host := net.Pipe()
	t.Cleanup(func() { host.Close() })
	host.SetDeadline(time.Now().Add(4 * time.Second))
	req := request{Execution: &c.Execution, Argv: c.Argv, Cwd: c.Cwd, Project: &mcpProject{Clean: c.Clean}}
	if c.Socket != "" {
		req.SSHKey = "deploy"
	}
	done := make(chan []byte, 1)
	go func() { defer child.Close(); done <- exchangeCommand(context.Background(), req, child) }()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = sendFrame(host, body); err != nil {
		t.Fatal(err)
	}
	return host, done
}

func launchMockRunner(t *testing.T, c privateCommand) (io.WriteCloser, <-chan []byte) {
	t.Helper()
	host, done := startRunnerExchange(t, c)
	go func() {
		reply, err := readFrame(host)
		if err == nil {
			_ = sendFrame(host, reply)
		}
	}()
	return host, done
}

func runnerResult(t *testing.T, done <-chan []byte) string {
	t.Helper()
	select {
	case data := <-done:
		if bytes.Contains(data, []byte("mock-")) {
			t.Fatal("invalid runner response or leaked output")
		}
		return string(data)
	case <-time.After(4 * time.Second):
		t.Fatal("runner timeout")
		return ""
	}
}

func TestRunnerIsolatesStatusAndChildEnvironment(t *testing.T) {
	root := pairedProject(t)
	for _, clean := range []bool{true, false} {
		extra := "mock-extra"
		if clean {
			extra = ""
		}
		for _, argv := range [][]string{
			{"/bin/sh", "-c", fmt.Sprintf(`echo "$API_TOKEN"; echo "$API_TOKEN" >&2; test "$API_TOKEN" = mock-approved && test "$MOCK_EXTRA" = "%s" && test -z "$DYLD_MOCK" && exit 23; exit 99`, extra)},
			{"/usr/bin/awk", fmt.Sprintf(`BEGIN { print ENVIRON["API_TOKEN"]; exit (ENVIRON["API_TOKEN"]=="mock-approved" && ENVIRON["MOCK_EXTRA"]=="%s" && !("DYLD_MOCK" in ENVIRON)) ? 23 : 99 }`, extra)},
		} {
			c := mockCommand(t, root, argv, clean)
			_, done := launchMockRunner(t, c)
			if got := runnerResult(t, done); got != `{"exit_code":23,"output_withheld":true}` {
				t.Fatalf("unexpected runner status %s", got)
			}
		}
	}
}

func TestRunnerRechecksScopeBeforeStart(t *testing.T) {
	root := pairedProject(t)
	c := mockCommand(t, root, []string{"/usr/bin/true"}, false)
	if c.Execution.Environment == nil || !slices.Equal(c.Execution.Sets, []string{"dev"}) {
		t.Fatal("missing scope")
	}
	for _, modify := range []func(*privateCommand){

		func(c *privateCommand) { c.Execution.Identity = "changed" },
		func(c *privateCommand) { c.Execution.Environment = []string{"LD_MOCK=bad"} },
		func(c *privateCommand) { c.Values = map[string]string{"OTHER": "mock"} },
		func(c *privateCommand) { c.Argv = []string{"/usr/bin/false"} },
		func(c *privateCommand) {
			if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte("[mcp.credentials]\ndev=['API_TOKEN']\n"), 0600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		changed := c
		modify(&changed)
		_, done := launchMockRunner(t, changed)
		if !strings.Contains(runnerResult(t, done), `"error":"not_started"`) {
			t.Fatal("changed plan started")
		}
	}
}

func TestRunnerStopsOnEOFOrSecondFrame(t *testing.T) {
	for _, eof := range []bool{true, false} {
		root := pairedProject(t)
		c := mockCommand(t, root, []string{"/bin/sh", "-c", "touch started; exec /bin/sleep 15"}, false)
		writer, done := launchMockRunner(t, c)
		deadline := time.Now().Add(3 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(root, "started")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("command did not start")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if eof {
			writer.Close()
		} else if _, err := writer.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if runnerResult(t, done) != "" {
			t.Fatal("cancelled command returned a result")
		}
	}
}

func TestRunRejectsInvalidCredentialArguments(t *testing.T) {
	t.Chdir(pairedProject(t))
	b := newFake()
	s := mcpServer{b: b}
	for _, field := range []string{`"credentials":[]`, `"credentials":["missing"]`, `"credentials":["dev","dev"]`, `"credentials":["dev"],"environment":[]`, `"credentials":["dev"],"output":true`, `"credentials":["dev"],"clean":true`, `"credentials":["dev"],"cwd":""`} {
		if !s.runCommand([]byte(`{"argv":["/usr/bin/true"],` + field + `}`)).IsError {
			t.Fatal("invalid arguments accepted")
		}
	}
	if len(b.requests) != 0 {
		t.Fatal("invalid command reached host")
	}
	t.Setenv("ZV_MOCK_INHERITED", "test")
	for _, clean := range []bool{false, true} {
		s.clean = clean
		if s.runCommand([]byte(`{"argv":["/usr/bin/true"],"credentials":["dev"]}`)).IsError {
			t.Fatal("omitted cwd rejected")
		}
		req := b.requests[len(b.requests)-1]
		if slices.Contains(req.Execution.Environment, "ZV_MOCK_INHERITED=test") == clean || !strings.HasPrefix(req.Cwd, "/") {
			t.Fatal("wrong startup environment or directory")
		}
	}
}

func TestMCPCombinedCredentialPlanAndScopedGit(t *testing.T) {
	root := pairedProject(t)
	t.Chdir(root)
	project := filepath.Join(root, projectConfigName)
	if err := os.WriteFile(project, []byte(`vault="mock"
ssh_key="deploy"
[mcp.credentials]
dev=["API_TOKEN"]
region=["REGION"]
other=["REGION"]
git=["GIT_CONFIG_COUNT"]
`), 0600); err != nil {
		t.Fatal(err)
	}
	b := newFake()
	s := mcpServer{b: b}
	for _, fields := range []string{
		`"credentials":["region","other"]`,
		`"credentials":["dev","dev"]`,
		`"credentials":["git"],"ssh_key":"deploy"`,
		`"credentials":["dev"],"ssh_key":"unknown"`,
	} {
		if !s.runCommand([]byte(`{"argv":["/usr/bin/git","--version"],`+fields+`}`)).IsError || len(b.requests) != 0 {
			t.Fatal("partial authorization or duplicate accepted")
		}
	}
	for _, args := range []string{
		`{"credentials":["dev","region"],"argv":["/bin/sh","-c","test \"$API_TOKEN\" = mock-approved && test \"$REGION\" = west"]}`,
		`{"credentials":["dev","region"],"ssh_key":"deploy","argv":["/usr/bin/git","-c","alias.mock=!test \"$SSH_AUTH_SOCK\" = /mock/scoped.sock && test \"$API_TOKEN\" = mock-approved && test \"$REGION\" = west","mock"]}`,
	} {
		if s.runCommand([]byte(args)).IsError {
			t.Fatal("combined command refused")
		}
		req := b.requests[len(b.requests)-1]
		if req.Op != "execute" || len(req.Execution.Sets) != 2 {
			t.Fatal("incomplete execution request")
		}
		c := privateCommand{Argv: req.Argv, Cwd: req.Cwd, Execution: *req.Execution, Values: map[string]string{"API_TOKEN": "mock-approved", "REGION": "west"}}
		c.Execution.Environment = []string{"PATH=/usr/bin:/bin", "SSH_AUTH_SOCK=/mock/unrestricted.sock", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if req.SSHKey != "" {
			_, done := launchMockRunner(t, c)
			if !strings.Contains(runnerResult(t, done), `"error":"not_started"`) {
				t.Fatal("missing scoped proxy did not prevent start")
			}
			c.Socket = "/mock/scoped.sock"
		}
		_, done := launchMockRunner(t, c)
		if result := runnerResult(t, done); result != `{"exit_code":0,"output_withheld":true}` {
			t.Fatalf("unexpected combined result %s", result)
		}
	}
}

func TestRunnerRedactsBeforeOutputLimit(t *testing.T) {
	root := pairedProject(t)
	for _, padding := range []int{32764, 65532, 65540} {
		script := fmt.Sprintf(`for stream in 1 2; do printf '%%0%dd%%s' 0 "$API_TOKEN" >&$stream; done; exit 7`, padding)
		c := mockCommand(t, root, []string{"/bin/sh", "-c", script}, false)
		c.Output = true
		_, done := launchMockRunner(t, c)
		var r commandResult
		if err := decodeWire([]byte(runnerResult(t, done)), &r); err != nil || !r.valid() || *r.Withheld || *r.ExitCode != 7 || *r.Truncated != (padding > 32764) {
			t.Fatal("invalid redacted result")
		}
		want := strings.Repeat("0", padding) + "[REDACTED:API_TOKEN]"
		want = want[:min(len(want), maxStreamOutput)]
		if *r.Stdout != want || *r.Stderr != want {
			t.Fatal("invalid truncation or partial secret")
		}
	}
}

func TestRunnerHidesBothStreamsOnInvalidText(t *testing.T) {
	c := mockCommand(t, pairedProject(t), []string{"/bin/sh", "-c", `echo public; printf '\377' >&2`}, false)
	c.Output = true
	_, done := launchMockRunner(t, c)
	if runnerResult(t, done) != `{"exit_code":0,"output_withheld":true}` {
		t.Fatal("undecodable stream was not withheld")
	}
}

func TestCommandResultRejectsMixedOutputModes(t *testing.T) {
	for _, raw := range []string{
		`{"exit_code":0,"output_withheld":true,"stdout":"unexpected"}`,
		`{"exit_code":0,"output_withheld":false,"stdout":"partial","stderr":""}`,
		`{"exit_code":0,"stdout":"","stderr":"","truncated":false}`,
		`{"error":"unknown","stderr":"unexpected"}`,
		`{"error":"not_started","stage":"arbitrary"}`,
	} {
		var r commandResult
		if decodeWire([]byte(raw), &r) == nil && r.valid() {
			t.Fatal("invalid response accepted")
		}
	}
}

func TestRunnerNeedsFinalHostConfirmation(t *testing.T) {
	c := mockCommand(t, pairedProject(t), []string{"/usr/bin/true"}, false)
	for _, invalid := range []string{"", `{"exit_code":0,"output_withheld":false,"stdout":"mock-private","stderr":"","truncated":false}`, `{"exit_code":3,"output_withheld":true}`, `{"values":{"API_TOKEN":"mock-private"}}`} {
		host, done := startRunnerExchange(t, c)
		if _, err := readFrame(host); err != nil {
			t.Fatal(err)
		}
		if invalid == "" {
			host.Close()
		} else if err := sendFrame(host, []byte(invalid)); err != nil {
			t.Fatal(err)
		}
		if runnerResult(t, done) != "" {
			t.Fatal("released unconfirmed result")
		}
	}
}

func TestRunnerRejectsInterruptedDelivery(t *testing.T) {
	child, host := net.Pipe()
	defer host.Close()
	defer child.Close()
	host.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan []byte, 1)
	go func() { done <- exchangeCommand(context.Background(), request{}, child) }()
	// Announce a larger frame than the host can deliver before disconnect.
	if _, err := host.Write([]byte("\x00\x00\x00\x40" + `{"values":{"API_TOKEN":"mock-private"`)); err != nil {
		t.Fatal(err)
	}
	host.Close()
	if runnerResult(t, done) != "" {
		t.Fatal("partial host frame returned a result")
	}
}
