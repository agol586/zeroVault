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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mcpPipe(t *testing.T, b mcpBroker) (net.Conn, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- runMCP(server, server, b, false)
	}()
	return client, done
}

func TestMCPUpgradeReportsReplacementBeforeExiting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zv")
	if err := os.WriteFile(path, []byte("mock"), 0600); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- serveMCP(server, server, newFake(), false, path)
	}()
	decoder := json.NewDecoder(client)
	call := func(id int) string {
		t.Helper()
		if _, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_credentials","arguments":{}}}`+"\n", id); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			ID     int
			Result toolResult
		}
		if err := decoder.Decode(&reply); err != nil || reply.ID != id || len(reply.Result.Content) != 1 {
			t.Fatalf("bad response: %+v (%v)", reply, err)
		}
		return reply.Result.Content[0]["text"]
	}
	if strings.Contains(call(1), "Reload") {
		t.Fatal("unchanged executable rejected")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("mock"), 0600); err != nil {
		t.Fatal(err)
	}
	if text := call(2); !strings.Contains(text, "Reload the ZeroVault MCP server") {
		t.Fatalf("missing restart guidance: %s", text)
	}
	if err := decoder.Decode(new(rpcResponse)); err != io.EOF {
		t.Fatalf("expected stale bridge to exit, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMCPRequestIdentity(t *testing.T) {
	for _, tc := range []struct {
		first, second string
		equal         bool
	}{
		{"0", "-0", true},
		{`"0"`, `"\u0030"`, true},
		{`""`, "0", false},
		{`"1"`, "1", false},
		{"9007199254740992", "9007199254740993", false},
		{"18446744073709551616", "18446744073709551617", false},
	} {
		a, b := rpcID(json.RawMessage(tc.first)), rpcID(json.RawMessage(tc.second))
		if a == "" || b == "" || (a == b) != tc.equal {
			t.Errorf("unexpected ID comparison for %s and %s", tc.first, tc.second)
		}
	}
}

func TestMCPStreamCancellationAndEOF(t *testing.T) {
	for _, eof := range []bool{false, true} {
		t.Run(fmt.Sprintf("EOF=%v", eof), func(t *testing.T) {
			root := pairedProject(t)
			// Keep a previously approved lease. Only the operation socket should close.
			lease, other := net.Pipe()
			defer lease.Close()
			defer other.Close()
			seen := make(chan net.Conn, 2)
			cfg, err := readProject(root)
			if err != nil {
				t.Fatal(err)
			}
			b := &socketBroker{bound: request{Cwd: root, Vault: cfg.Vault, Project: cfg.mcpScope(false)}, leaseC: lease, leaseID: "fixture", open: func(r request, _ time.Duration) (net.Conn, error) {
				client, server := net.Pipe()
				seen <- server
				return client, nil
			}}
			client, done := mcpPipe(t, b)
			write := func(line string) {
				t.Helper()
				if _, err := fmt.Fprintln(client, line); err != nil {
					t.Fatal(err)
				}
			}
			call := func(id string) {
				write(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":%q}}}`, id, root))
			}
			call("-0")
			var host net.Conn
			select {
			case host = <-seen:
			case <-time.After(3 * time.Second):
				t.Fatal("missing catalog request")
			}
			defer host.Close()
			host.SetDeadline(time.Now().Add(4 * time.Second))
			write(`{"jsonrpc":"2.0","method":"ping","id":0}`)
			var duplicate rpcResponse
			if err := json.NewDecoder(client).Decode(&duplicate); err != nil ||
				duplicate.Error == nil || duplicate.Error.Code != -32600 {
				t.Fatalf("active integer ID was not reserved: %v %+v", err, duplicate)
			}
			call(`"0"`)
			write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"0","requestId":0}}`)
			write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"RequestId":0}}`)
			write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"\u0030"}}`)
			ping := func() {
				write(`{"jsonrpc":"2.0","method":"ping","id":"ok"}`)
				var reply rpcResponse
				if err := json.NewDecoder(client).Decode(&reply); err != nil || string(reply.ID) != `"ok"` {
					t.Fatalf("unexpected reply: %v %s", err, reply.ID)
				}
			}
			ping()
			// The string ID was cancelled, the numeric ID must still be reading its frame.
			if _, err := host.Write([]byte{0}); err != nil {
				t.Fatal("cancelling queued request interrupted the active call", err)
			}
			if eof {
				// Queued calls must not be started as part of shutdown.
				for i := 0; i < maxWaitingTools; i++ {
					call(fmt.Sprint(i + 2))
				}
				call(`"overflow"`)
				var overflow rpcResponse
				if err := json.NewDecoder(client).Decode(&overflow); err != nil ||
					string(overflow.ID) != `"overflow"` || overflow.Error == nil || overflow.Error.Code != -32000 {
					t.Fatal("queue limit did not reject the extra tool", err)
				}
				client.Close()
			} else {
				if b.currentLease() != "fixture" {
					t.Fatal("lease lost")
				}
				write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":0,"reason":"mock","_meta":{}}}`)
			}
			var one [1]byte
			if _, err := host.Read(one[:]); err != io.EOF {
				t.Fatal("cancellation did not close socket", err)
			}
			if !eof {
				ping()
				call("2")
				select {
				case retry := <-seen:
					defer retry.Close()
					retry.SetDeadline(time.Now().Add(3 * time.Second))
					body := `{"sets":[],"ssh_keys":[]}`
					if _, err := retry.Write(append([]byte{0, 0, 0, byte(len(body))}, body...)); err != nil {
						t.Fatal(err)
					}
					var reply rpcResponse
					if err := json.NewDecoder(client).Decode(&reply); err != nil || string(reply.ID) != "2" || reply.Error != nil || !strings.Contains(fmt.Sprint(reply.Result), `"credentials":[]`) {
						t.Fatalf("retry failed: %v %+v", err, reply)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("retry never reached broker")
				}
				client.Close()
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server did not stop")
			}
			if len(seen) != 0 {
				t.Fatal("cancelled queued request reached broker")
			}
		})
	}
}

func TestMCPCancelDuringPairingStopsBeforeOperation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, host := net.Pipe()
	defer host.Close()
	b := &socketBroker{open: func(r request, _ time.Duration) (net.Conn, error) {
		if r.Op != "lease" {
			t.Errorf("operation after cancelled pairing: %s", r.Op)
		}
		cancel()
		return client, nil
	}}
	server := mcpServer{b: b, ctx: ctx}
	args, _ := json.Marshal(map[string]string{"cwd": pairedProject(t)})
	done := make(chan toolResult, 1)
	go func() { done <- server.listCredentials(args) }()
	select {
	case result := <-done:
		if !result.IsError || b.leaseC != nil {
			t.Fatal("cancelled pairing was cached")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled pairing did not close")
	}
}

func TestMCPImmediateRetryWhileCancelledPairingDrains(t *testing.T) {
	first, retry := pairedProject(t), pairedProject(t)
	started, release := make(chan struct{}), make(chan struct{})
	var prompts []string
	b := &socketBroker{open: func(r request, _ time.Duration) (net.Conn, error) {
		prompts = append(prompts, r.Cwd)
		if len(prompts) == 1 {
			close(started)
			<-release
		}
		return nil, io.ErrClosedPipe
	}}
	client, done := mcpPipe(t, b)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	call := func(id int, path string) {
		t.Helper()
		if _, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":%q}}}`+"\n", id, path); err != nil {
			t.Fatal(err)
		}
	}
	call(1, first)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing first prompt")
	}
	const cancel = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`
	call(2, first)
	fmt.Fprintln(client, cancel)
	call(3, retry)
	fmt.Fprintln(client, cancel) // Duplicate cancellation must not start another batch.
	call(4, first)
	fmt.Fprintln(client, `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	decoder := json.NewDecoder(client)
	var pong rpcResponse
	if err := decoder.Decode(&pong); err != nil || string(pong.ID) != "5" {
		t.Fatal("stream did not accept the retry before cleanup", err)
	}
	close(release)
	for _, id := range []string{"2", "3", "4"} {
		var result struct {
			ID     json.RawMessage
			Result toolResult
		}
		if err := decoder.Decode(&result); err != nil || string(result.ID) != id || !result.Result.IsError {
			t.Fatal("expected refusal", id, err)
		}
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 2 || prompts[0] != first || prompts[1] != retry {
		t.Fatalf("only first call and explicit retry should prompt, got %v", prompts)
	}
}

func TestQueuedMCPCallDoesNotReopenFailedPairing(t *testing.T) {
	root := pairedProject(t)
	first, host := net.Pipe()
	defer host.Close()
	attempts := 0
	b := &socketBroker{open: func(r request, _ time.Duration) (net.Conn, error) {
		attempts++
		if attempts == 1 && r.Op == "lease" {
			return first, nil
		}
		return nil, io.ErrClosedPipe
	}}
	client, done := mcpPipe(t, b)
	decoder := json.NewDecoder(client)
	for i := 1; i <= 2; i++ {
		_, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":%q}}}`+"\n", i, root)
		if err != nil {
			t.Fatal(err)
		}
	}
	// A ping confirms the second call is queued before the first pairing fails.
	if _, err := fmt.Fprintln(client, `{"jsonrpc":"2.0","id":3,"method":"ping"}`); err != nil {
		t.Fatal(err)
	}
	var pong rpcResponse
	if err := decoder.Decode(&pong); err != nil || string(pong.ID) != "3" {
		t.Fatal("missing ping", err)
	}
	host.Close()
	for _, id := range []string{"1", "2"} {
		var result struct {
			ID     json.RawMessage
			Result toolResult
		}
		if err := decoder.Decode(&result); err != nil || string(result.ID) != id || !result.Result.IsError {
			t.Fatal("expected a failed tool call", id, err)
		}
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("one pairing failure triggered %d prompts", attempts)
	}
}

// A client may keep stdin open while it stops draining stdout. A blocked ping
// must not keep an approval alive or let queued work run after disconnection.
func TestMCPBlockedOutput(t *testing.T) {
	for _, mode := range []string{"cancel", "disconnect", "broken", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			project := pairedProject(t)
			in, client := io.Pipe()
			out, server := io.Pipe()
			defer client.Close()
			defer out.Close()
			started := make(chan net.Conn, 2)
			b := &socketBroker{open: func(r request, _ time.Duration) (net.Conn, error) {
				conn, host := net.Pipe()
				started <- host
				return conn, nil
			}}
			done := make(chan error, 1)
			go func() {
				defer in.Close()
				defer server.Close()
				done <- runMCP(in, server, b, false)
			}()
			call := func(id int) {
				t.Helper()
				_, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":%q}}}`+"\n", id, project)
				if err != nil {
					t.Fatal(err)
				}
			}
			call(1)
			var host net.Conn
			select {
			case host = <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("missing pairing request")
			}
			defer host.Close()
			call(2)
			ping := func(id int) {
				fmt.Fprintf(client, `{"jsonrpc":"2.0","method":"ping","id":%d}`+"\n", id)
			}
			ping(3)
			switch mode {
			case "cancel":
				fmt.Fprintln(client, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
			case "disconnect":
				client.Close()
			case "broken":
				out.Close()
			case "overflow":
				go func() {
					for id := 4; id < 32; id++ {
						ping(id)
					}
				}()
			}
			host.SetReadDeadline(time.Now().Add(2 * time.Second))
			var one [1]byte
			if _, err := host.Read(one[:]); err != io.EOF {
				t.Fatalf("approval survived blocked output: %v", err)
			}
			if mode == "cancel" {
				dec := json.NewDecoder(out)
				for _, id := range []string{"3", "2"} {
					var response rpcResponse
					if err := dec.Decode(&response); err != nil || string(response.ID) != id {
						t.Fatalf("expected reply %s after cancellation, got %s (%v)", id, response.ID, err)
					}
				}
				client.Close()
			}
			select {
			case err := <-done:
				if (err != nil) != (mode == "overflow" || mode == "broken") {
					t.Fatalf("unexpected shutdown: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server waiting on blocked output")
			}
			if len(started) != 0 {
				t.Fatal("queued call reopened pairing")
			}
		})
	}
}

type stalledReplyBroker struct {
	*fakeBroker
	ready, finish, checked chan struct{}
}

func (b *stalledReplyBroker) describe(r request) (*capabilities, error) {
	close(b.ready)
	select {
	case <-b.finish:
		return b.caps, nil
	case <-r.ctx.Done():
		return nil, r.ctx.Err()
	}
}

func (b *stalledReplyBroker) currentLease() string {
	lease := b.leaseName
	select {
	case <-b.finish:
		select {
		case <-b.checked:
		default:
			close(b.checked)
		}
	default:
	}
	return lease
}

func TestMCPRechecksLeaseAfterBlockedPing(t *testing.T) {
	b := &stalledReplyBroker{newFake(), make(chan struct{}), make(chan struct{}), make(chan struct{})}
	client, done := mcpPipe(t, b)
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("tool stopped before delivery")
		}
	}
	fmt.Fprintf(client, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_credentials","arguments":{"cwd":%q}}}`+"\n", pairedProject(t))
	wait(b.ready)
	fmt.Fprintln(client, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	// The reader can accept the next line only after dispatching the ping.
	fmt.Fprintln(client, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	close(b.finish)
	wait(b.checked)
	b.leaseName = ""
	decoder := json.NewDecoder(client)
	var pong rpcResponse
	if err := decoder.Decode(&pong); err != nil || string(pong.ID) != "2" {
		t.Fatal("missing ping", err)
	}
	var reply struct {
		ID     json.RawMessage
		Result toolResult
	}
	if err := decoder.Decode(&reply); err != nil || string(reply.ID) != "1" || !reply.Result.IsError ||
		len(reply.Result.Content) != 1 || reply.Result.Content[0]["text"] != refused {
		t.Fatal("stale data delivered after revocation", err)
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Run signal handling in a separate test process so the parent test runner
// never changes its signal disposition or receives the termination request.
type terminationBroker struct{ *fakeBroker }

func (b terminationBroker) scope(r request) (sshScope, error) {
	return sshScope{socket: "/private/tmp/mock.sock", release: func() {}, revoked: r.ctx.Done()}, nil
}

func TestMCPTerminationStopsChildAndBacklog(t *testing.T) {
	if os.Getenv("ZV_TEST_MCP_TERMINATION") == "1" {
		if err := runMCP(os.Stdin, os.Stdout, terminationBroker{newFake()}, false); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			checkBridgeTermination(t, sig)
		})
	}
}

func checkBridgeTermination(t *testing.T, sig syscall.Signal) {
	project := pairedProject(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPTerminationStopsChildAndBacklog$")
	cmd.Env = []string{"ZV_TEST_MCP_TERMINATION=1", "HOME=" + project, "PATH=/usr/bin:/bin", "GORACE=atexit_sleep_ms=0"}
	cmd.Dir = project
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	call := func(id int, script string) {
		args := map[string]any{"cwd": project, "ssh_key": "deploy",
			"argv": []string{"/usr/bin/git", "-c", "alias.mock=!" + script, "mock"}}
		data, _ := json.Marshal(args)
		if _, err := fmt.Fprintf(in, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"run","arguments":%s}}`+"\n", id, data); err != nil {
			t.Fatal(err)
		}
	}
	call(1, "trap '' INT TERM HUP; echo $$ > started; /bin/sleep 5; echo late > orphan")
	call(2, "echo late > backlog")
	var group int
	for {
		if data, err := os.ReadFile(filepath.Join(project, "started")); err == nil && bytes.HasSuffix(data, []byte("\n")) {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			group, err = syscall.Getpgid(pid)
			if err != nil || group <= 1 || group == syscall.Getpgrp() {
				t.Fatal("expected isolated command group", group, err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("helper exited before command start: %v %s", err, output.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || bytes.Contains(output.Bytes(), []byte("jsonrpc")) {
			t.Fatalf("unexpected termination: %v %s", err, output.String())
		}
	case <-time.After(3 * time.Second):
		in.Close()
		<-done
		t.Fatal("MCP kept running after", sig)
	}
	// Signal zero only checks existence. Reparented grandchildren may take
	// a moment to be reaped by the system.
	until := time.Now().Add(time.Second)
	for syscall.Kill(-group, 0) != syscall.ESRCH {
		if time.Now().After(until) {
			t.Fatal("command group survived bridge shutdown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, name := range []string{"orphan", "backlog"} {
		if _, err := os.Stat(filepath.Join(project, name)); !os.IsNotExist(err) {
			t.Fatalf("work continued after shutdown: %s", name)
		}
	}
}

func TestMCPAmbiguousRequestsNeverReachBroker(t *testing.T) {
	root := pairedProject(t)
	b := newFake()
	for _, fields := range []string{
		`"id":2,"\u0069d":1,"method":"tools/call"`,
		`"id":1,"method":"ping","method":"tools/call"`,
		`"id":1,"method":"ping","Method":"tools/call"`,
	} {
		line := fmt.Sprintf(`{"jsonrpc":"2.0",%s,"params":{"name":"list_credentials","arguments":{"cwd":%q}}}`, fields, root)
		rpc(t, b, line)
	}
	for _, fields := range []string{
		`"name":"run","name":"list_credentials","arguments":{"cwd":%q}`,
		`"name":"list_credentials","arguments":{"cwd":"/","Cwd":%q}`,
		`"name":"list_credentials","arguments":{"cwd":%q,"vault":null}`,
		`"name":"run","arguments":{"cwd":%q,"argv":["git","--version"],"ssh_key":"deploy","clean":true}`,
		`"name":"run","arguments":{"cwd":%q,"argv":["git","--version"],"ssh_key":"deploy","ssh_key":"other"}`,
		`"name":"list_credentials","arguments":{"cwd":%q,"clean":false}`,
	} {
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{%s}}`, fmt.Sprintf(fields, root))
		rpc(t, b, line)
	}
	if len(b.requests) != 0 {
		t.Fatalf("ambiguous requests reached broker %d times", len(b.requests))
	}
}

// Run the actual child with a mock credential. Return a late success even
// after cancellation so the bridge must discard it independently.
type mockExecutionBroker struct{ *fakeBroker }

func (b mockExecutionBroker) execute(r request) ([]byte, error) {
	c := privateCommand{Argv: r.Argv, Cwd: r.Cwd, Execution: *r.Execution,
		Values: map[string]string{"API_TOKEN": "mock-approved"}, Output: true}
	result := c.execute(r.ctx.Done())
	if r.ctx.Err() != nil {
		return []byte(`{"exit_code":0,"output_withheld":false,"stdout":"mock-late","stderr":"","truncated":false}`), nil
	}
	return json.Marshal(result)
}

func TestMCPStdioCancelExecutionAndRetry(t *testing.T) {
	if os.Getenv("ZV_TEST_MCP_EXECUTION") == "1" {
		if err := runMCP(os.Stdin, os.Stdout, mockExecutionBroker{newFake()}, false); err != nil {
			t.Fatal(err)
		}
		os.Exit(0) // Keep the test harness's PASS line off the RPC stream.
	}
	project := pairedProject(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPStdioCancelExecutionAndRetry$")
	cmd.Dir = project
	cmd.Env = []string{"ZV_TEST_MCP_EXECUTION=1", "HOME=" + project, "PATH=/usr/bin:/bin", "GORACE=atexit_sleep_ms=0"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	call := func(id int, script string) {
		argv, err := json.Marshal([]string{"/bin/sh", "-c", script})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(in, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"run","arguments":{"credentials":["dev"],"argv":%s}}}`+"\n", id, argv); err != nil {
			t.Fatal(err)
		}
	}
	call(1, `test "$API_TOKEN" = mock-approved || exit 1; echo $$ > started; exec /bin/sleep 15`)
	var pid int
	for pid == 0 {
		data, _ := os.ReadFile(filepath.Join(project, "started"))
		if bytes.HasSuffix(data, []byte("\n")) {
			pid, err = strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil || pid <= 1 {
				t.Fatal("invalid command PID")
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("credential command did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	call(2, "touch queued")
	for _, id := range []int{2, 1} {
		if _, err := fmt.Fprintf(in, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`+"\n", id); err != nil {
			t.Fatal(err)
		}
	}
	call(3, `printf 'retry:%s' "$API_TOKEN"`)
	dec := json.NewDecoder(out)
	var reply struct {
		ID     int
		Result toolResult
	}
	if err := dec.Decode(&reply); err != nil || reply.ID != 3 || reply.Result.IsError || len(reply.Result.Content) != 1 ||
		!strings.Contains(reply.Result.Content[0]["text"], "retry:[REDACTED:API_TOKEN]") {
		t.Fatal("expected only the redacted retry result", err)
	}
	if syscall.Kill(-pid, 0) != syscall.ESRCH {
		t.Fatal("cancelled process group survived retry")
	}
	if _, err := os.Stat(filepath.Join(project, "queued")); !os.IsNotExist(err) {
		t.Fatal("cancelled queued call ran")
	}
	in.Close()
	if err := dec.Decode(&reply); err != io.EOF {
		t.Fatal("unexpected response after retry", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("bridge failed after retry", err)
	}
}
