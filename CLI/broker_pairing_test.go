//go:build darwin

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFirstHTTPHasIndependentPairingDeadlineAndRetriesOnlyOnRequest(t *testing.T) {
	root := pairedProject(t)
	args, _ := json.Marshal(map[string]string{"cwd": root, "service": "github", "method": "GET", "path": "/repos/a"})
	var denied, approved string
	calls := 0
	b := &socketBroker{open: func(req request, budget time.Duration) (net.Conn, error) {
		calls++
		if req.Cwd != root || req.Project == nil || req.Lease == "" {
			t.Fatalf("missing project or lease on %s", req.Op)
		}
		var reply string
		switch calls {
		case 1, 2:
			// Simulate 40s each for unlock and pairing without sleeping.
			if req.Op != "lease" || req.HTTP != nil || budget < 80*time.Second {
				t.Fatalf("pairing: %s %s", req.Op, budget)
			}
			if calls == 1 {
				denied = req.Lease
				reply = "{}"
			} else {
				approved = req.Lease
				if approved == denied {
					t.Fatal("denied lease reused")
				}
				reply = fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":false}`, localProtocol)
			}
		case 3, 4:
			// 40s approval, 30s system authentication and 60s transport.
			if req.Op != "http" || req.HTTP == nil || req.Lease != approved || budget < 130*time.Second {
				t.Fatalf("operation: %s %s", req.Op, budget)
			}
			reply = `{"status":200}`
		default:
			t.Fatal("unexpected retry")
		}
		return mockHostFrame(t, reply), nil
	}}
	server := mcpServer{b: b}
	if !server.httpRequest(args).IsError || calls != 1 || b.currentLease() != "" {
		t.Fatal("denied pairing retained or request sent")
	}
	if server.httpRequest(args).IsError || calls != 3 {
		t.Fatal("immediate retry failed")
	}
	if server.httpRequest(args).IsError || calls != 4 {
		t.Fatal("approved lease was not reused")
	}
}

func TestBrokerDeliveryRequiresExactSources(t *testing.T) {
	for _, tc := range []struct {
		name     string
		vars     []string
		file     string
		response string
		valid    bool
	}{
		{"mixed", []string{"DIRECT"}, "PIPE", `{"values":{"PIPE":"mock","DIRECT":"value"}}`, true},
		{"pipe only", nil, "PIPE", `{"values":{"PIPE":"mock"}}`, true},
		{"shared source", []string{"PIPE"}, "PIPE", `{"values":{"PIPE":"mock"}}`, true},
		{"empty string", []string{"A"}, "", `{"values":{"A":""}}`, true},
		{"whole", nil, "", `{"values":{"A":"a","B":"b"}}`, true},
		{"explicit empty", []string{}, "", `{"values":{"A":"a"}}`, false},
		{"extra file-only", nil, "PIPE", `{"values":{"PIPE":"mock","EXTRA":"mock"}}`, false},
		{"missing ordinary", []string{"DIRECT"}, "PIPE", `{"values":{"PIPE":"mock"}}`, false},
		{"missing pipe", []string{"DIRECT"}, "PIPE", `{"values":{"DIRECT":"mock"}}`, false},
		{"wrong key", []string{"A"}, "", `{"values":{"B":"mock"}}`, false},
		{"duplicate", nil, "", `{"values":{"A":"mock","A":"second"}}`, false},
		{"null", nil, "", `{"values":{"A":null}}`, false},
		{"invalid name", nil, "", `{"values":{"A=B":"mock"}}`, false},
		{"reserved", nil, "", `{"values":{"ZV_HTTP_AUTH":"mock"}}`, false},
		{"nul", nil, "", `{"values":{"A":"mock\u0000"}}`, false},
		{"trailing", nil, "", `{"values":{"A":"mock"}}{}`, false},
		{"denied", nil, "", `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &environmentDelivery{}
			if tc.file != "" {
				d.Files = map[string]string{"FILE": tc.file}
			}
			wire, err := (request{Vars: tc.vars, Delivery: d}).encode()
			if err != nil {
				t.Fatal(err)
			}
			var req request
			if err := decodeWire(wire, &req); err != nil {
				t.Fatal(err)
			}
			values, err := req.decodeValues([]byte(tc.response))
			if (err == nil) != tc.valid || (values != nil) != tc.valid {
				t.Fatal("unexpected variable delivery decision")
			}
		})
	}
}

func TestBrokerRejectsLossyRequests(t *testing.T) {
	const invalid = "mock-private-argument\xff"
	for _, req := range []request{
		{Argv: []string{"/usr/bin/true", invalid}},
		{Vault: invalid},
		{SSHKey: invalid},
		{HTTP: &httpCall{Headers: map[string]string{"Mock": invalid}}},
	} {
		payload, err := req.encode()
		if err == nil || len(payload) != 0 || strings.Contains(err.Error(), "mock-private") {
			t.Error("lossy request accepted or error disclosed input")
		}
	}
}

func TestBrokerWirePreservesOptionalFields(t *testing.T) {
	empty := ""
	for _, body := range []*string{nil, &empty} {
		for _, vars := range [][]string{nil, {}, {"SAMPLE"}} {
			req := request{Vars: vars, HTTP: &httpCall{Body: body}, Argv: []string{"mock", "原文\uFFFD"}}
			wire, err := req.encode()
			if err != nil {
				t.Fatal(err)
			}
			var got request
			if err := decodeWire(wire, &got); err != nil {
				t.Fatal(err)
			}
			if got.HTTP == nil || (got.HTTP.Body == nil) != (body == nil) ||
				(got.Vars == nil) != (vars == nil) || !slices.Equal(got.Vars, vars) || !slices.Equal(got.Argv, req.Argv) {
				t.Fatal("request fields changed during encoding")
			}
			var fields map[string]json.RawMessage
			if err := decodeWire(wire, &fields); err != nil || fields["redact"] != nil {
				t.Fatal("unset output mode must be omitted for MCP")
			}
		}
	}
}

func mockHostFrame(t *testing.T, reply string) net.Conn {
	t.Helper()
	client, host := net.Pipe()
	t.Cleanup(func() { host.Close(); client.Close() })
	go func() {
		_ = binary.Write(host, binary.BigEndian, uint32(len(reply)))
		_, _ = host.Write([]byte(reply))
	}()
	return client
}

func TestBrokerRejectsUnapprovedHTTPOutput(t *testing.T) {
	lease, peer := net.Pipe()
	defer lease.Close()
	defer peer.Close()
	for _, data := range []string{
		`{"status":200,"headers":{},"body":"mock-private","truncated":false,"redacted":0}`,
		`{"status":200,"body":"mock-private"}`, `{"status":-1}`, `{"status":600}`,
	} {
		b := &socketBroker{leaseC: lease, leaseID: "mock", open: func(request, time.Duration) (net.Conn, error) {
			return mockHostFrame(t, data), nil
		}}
		if reply, err := b.http(request{Lease: "mock"}); err == nil || reply != nil || strings.Contains(err.Error(), "mock-private") {
			t.Error("status-only pairing accepted an invalid or overbroad response")
		}
	}
}

func TestBrokerRejectsIncompleteCapabilities(t *testing.T) {
	for _, data := range []string{
		`{"sets":[]}`, `{"ssh_keys":[]}`, `{"sets":[],"ssh_keys":[]}`,
		`{"sets":[],"services":[{"name":"mock"}],"ssh_keys":[]}`,
		`{"sets":[{"name":"mock","variables":[]}],"services":[],"ssh_keys":[]}`,
	} {
		b := &socketBroker{open: func(request, time.Duration) (net.Conn, error) {
			return mockHostFrame(t, data), nil
		}}
		if caps, err := b.describe(request{Source: "mcp"}); err == nil || caps != nil {
			t.Error("accepted incomplete or out-of-scope capabilities")
		}
	}
}

func TestBrokerBindsHTTPOutputToPairing(t *testing.T) {
	const full = `{"status":200,"headers":{},"body":"","truncated":false,"redacted":0}`
	for _, tc := range []struct {
		output bool
		data   string
		valid  bool
	}{
		{false, `{"status":204}`, true},
		{false, full, false},
		{false, `{"status":200,"headers":null}`, false},
		{true, full, true},
		{true, `{"status":429,"headers":{"Retry-After":"30"},"body":"mock","truncated":false,"redacted":1}`, true},
		{true, `{"status":200,"headers":{},"truncated":false,"redacted":0}`, false},
		{true, `{"status":200,"headers":{},"body":null,"truncated":false,"redacted":0}`, false},
		{true, `{"status":200,"body":"","truncated":false,"redacted":0}`, false},
		{true, `{"status":200,"headers":{},"body":"","truncated":false,"redacted":-1}`, false},
		{true, `{"status":200,"headers":{"Set-Cookie":"mock-private"},"body":"","truncated":false,"redacted":0}`, false},
	} {
		b := &socketBroker{open: func(req request, _ time.Duration) (net.Conn, error) {
			if req.Op == "lease" {
				return mockHostFrame(t, fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":%t}`, localProtocol, tc.output)), nil
			}
			return mockHostFrame(t, tc.data), nil
		}}
		id := b.lease(request{Op: "lease"})
		if id == "" {
			t.Fatal("pairing failed")
		}
		reply, err := b.http(request{Lease: id})
		if (err == nil) != tc.valid || (reply != nil) != tc.valid || reply != nil && reply.returnsOutput != tc.output ||
			err != nil && strings.Contains(err.Error(), "mock-private") {
			t.Errorf("wrong delivery for output=%t, mock frame %s", tc.output, tc.data)
		}
	}
}

func TestBrokerRequiresExplicitOutputDecision(t *testing.T) {
	for _, ack := range []string{
		fmt.Sprintf(`{"ok":true,"version":%d}`, localProtocol),
		fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":null}`, localProtocol),
		fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":true}`, localProtocol-1),
	} {
		b := &socketBroker{open: func(request, time.Duration) (net.Conn, error) {
			return mockHostFrame(t, ack), nil
		}}
		if b.lease(request{Op: "lease"}) != "" {
			t.Fatal("invalid pairing retained")
		}
	}
}

func TestBrokerAcceptsEmptyCapabilities(t *testing.T) {
	b := &socketBroker{open: func(request, time.Duration) (net.Conn, error) {
		return mockHostFrame(t, `{"sets":[],"services":[],"ssh_keys":[]}`), nil
	}}
	if caps, err := b.describe(request{Source: "mcp"}); err != nil || caps == nil {
		t.Fatal("empty capability list rejected")
	}
}

func TestBrokerRejectsInvalidCapabilityNames(t *testing.T) {
	for _, data := range []string{
		`{"sets":[{"name":"mock\u202e","variables":["A"]}],"services":[],"ssh_keys":[]}`,
		`{"sets":[{"name":"mock","variables":["A=mock-private"]}],"services":[],"ssh_keys":[]}`,
		`{"sets":[{"name":"mock","variables":["ZV_HTTP_AUTH"]}],"services":[],"ssh_keys":[]}`,
		`{"sets":[],"services":[{"name":"mock\nname"}],"ssh_keys":[]}`,
		`{"sets":[],"services":[],"ssh_keys":[{"name":"  "}]}`,
	} {
		b := &socketBroker{open: func(request, time.Duration) (net.Conn, error) {
			return mockHostFrame(t, data), nil
		}}
		if caps, err := b.describe(request{Source: "zv"}); err == nil || caps != nil || strings.Contains(err.Error(), "mock-private") {
			t.Error("invalid capability exposed")
		}
	}
}
