//go:build darwin

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Only the standalone signed fixture invokes this entry. There is no broker,
// lookup by ID, or production CLI mode that can fetch an environment.
func TestSignedRunnerProbe(t *testing.T) {
	if os.Getenv("ZV_RUNNER_PROBE") != "1" {
		t.Skip("run scripts/test-signed-runner.py")
	}
	os.Exit(runProbe())
}

func runProbe() int {
	// stdin is a private, one-shot pipe. Exactly one mock UUID is accepted.
	var mock [36]byte
	if _, err := io.ReadFull(os.Stdin, mock[:]); err != nil {
		return 70
	}
	revoked := make(chan struct{})
	go func() {
		var extra [1]byte
		// EOF (host exit), revocation, or any second request ends this run.
		_, _ = os.Stdin.Read(extra[:])
		close(revoked)
	}()
	path := "/bin/sh"
	script := `test "${#MOCK_TOKEN}" = 36 || exit 1
	test -z "$ZV_RUNNER_PROBE" || exit 2
	printf '%s' "$MOCK_TOKEN"
	printf '%s' "$MOCK_TOKEN" >&2
	exit 23`
	switch os.Getenv("ZV_MOCK_ACTION") {
	case "missing":
		path = "/nonexistent/zv-mock"
	case "wait":
		script = `printf '%s' "$$" > child.pid; exec /bin/sleep 15`
	}
	_, err := runChild(childOptions{
		Path: path, Argv: []string{path, "-c", script},
		Env:     []string{"MOCK_TOKEN=" + string(mock[:])},
		Timeout: 10 * time.Second, Revoked: revoked,
	})
	var code exitError
	if errors.As(err, &code) {
		return int(code)
	}
	select {
	case <-revoked:
		return 71
	default:
		return 72
	}
}

// A mock bridge sends a public request to its signed child over stdin.
// Use the product resolver instead of reimplementing file identity in Swift.
func TestRunnerInterruptionInput(t *testing.T) {
	if os.Getenv("ZV_INTERRUPT_PROBE") != "1" {
		t.Skip("run scripts/test-signed-runner.py")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cmd := mockCommand(t, root, []string{"/bin/sh", "-c", `
		test "${#API_TOKEN}" = 36 || exit 1
		/bin/sleep 20 &
		printf '%s %s' "$$" "$!" > child.pid
		wait
	`}, false)
	cfg, err := readProject(root)
	if err != nil {
		t.Fatal(err)
	}
	req := request{Version: localProtocol, Op: "execute", Source: "mcp", Cwd: root, Vault: "mock",
		Lease: "61313b90-ff50-47fe-8b8e-1a70044afb03", Argv: cmd.Argv,
		Project: cfg.mcpScope(false), Execution: &cmd.Execution}
	data, err := req.encode()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Getenv("ZV_MOCK_HELPER"), "_execute")
	child.Env = []string{"ZV_SOCKET=host.sock"}
	pipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	if err = binary.Write(pipe, binary.BigEndian, uint32(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err = pipe.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
}
