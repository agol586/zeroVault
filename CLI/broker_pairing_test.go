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

func TestFirstCatalogHasIndependentPairingDeadlineAndRetriesOnlyOnRequest(t *testing.T) {
	root := pairedProject(t)
	args, _ := json.Marshal(map[string]string{"cwd": root})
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
			if req.Op != "lease" || budget < 80*time.Second {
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
			// The operation receives its own deadline.
			if req.Op != "describe" || req.Lease != approved || budget < 130*time.Second {
				t.Fatalf("operation: %s %s", req.Op, budget)
			}
			reply = `{"sets":[],"ssh_keys":[],"services":[]}`
		default:
			t.Fatal("unexpected retry")
		}
		return mockHostFrame(t, reply), nil
	}}
	server := mcpServer{b: b}
	if !server.listCredentials(args).IsError || calls != 1 || b.currentLease() != "" {
		t.Fatal("denied pairing retained or request sent")
	}
	if server.listCredentials(args).IsError || calls != 3 {
		t.Fatal("immediate retry failed")
	}
	if server.listCredentials(args).IsError || calls != 4 {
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
		{Project: &mcpProject{Credentials: map[string][]string{"Mock": {invalid}}}},
	} {
		payload, err := req.encode()
		if err == nil || len(payload) != 0 || strings.Contains(err.Error(), "mock-private") {
			t.Error("lossy request accepted or error disclosed input")
		}
	}
}

func TestBrokerWirePreservesOptionalFields(t *testing.T) {
	for _, vars := range [][]string{nil, {}, {"SAMPLE"}} {
		req := request{Vars: vars, Argv: []string{"mock", "原文\uFFFD"}}
		wire, err := req.encode()
		if err != nil {
			t.Fatal(err)
		}
		var got request
		if err := decodeWire(wire, &got); err != nil {
			t.Fatal(err)
		}
		if (got.Vars == nil) != (vars == nil) || !slices.Equal(got.Vars, vars) || !slices.Equal(got.Argv, req.Argv) {
			t.Fatal("request fields changed during encoding")
		}
		var fields map[string]json.RawMessage
		if err := decodeWire(wire, &fields); err != nil || fields["redact"] != nil {
			t.Fatal("unset output mode must be omitted for MCP")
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

func TestBrokerRejectsIncompleteCapabilities(t *testing.T) {
	for _, data := range []string{
		`{"sets":[]}`, `{"ssh_keys":[]}`, `{"sets":[],"ssh_keys":[]}`,
		`{"sets":[],"services":[{"name":"mock"}],"ssh_keys":[]}`,
		`{"sets":[{"name":"mock","variables":["A"]}],"services":[],"ssh_keys":[]}`,
	} {
		b := &socketBroker{open: func(request, time.Duration) (net.Conn, error) {
			return mockHostFrame(t, data), nil
		}}
		if caps, err := b.describe(request{Source: "mcp"}); err == nil || caps != nil {
			t.Error("accepted incomplete or out-of-scope capabilities")
		}
	}
}

func TestBrokerRequiresExplicitOutputDecision(t *testing.T) {
	for _, ack := range []string{
		fmt.Sprintf(`{"ok":true,"version":%d}`, localProtocol),
		fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":null}`, localProtocol),
		fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":true}`, localProtocol),
		fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":false}`, localProtocol-1),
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

func TestMCPProjectWireCarriesOnlySelectedNamesAndStartupMode(t *testing.T) {
	root := pairedProject(t)
	args, _ := json.Marshal(map[string]string{"cwd": root})
	for _, clean := range []bool{false, true} {
		b := &socketBroker{open: func(req request, _ time.Duration) (net.Conn, error) {
			data, err := req.encode()
			var got request
			if err != nil || decodeWire(data, &got) != nil || got.Project == nil || got.Project.Clean != clean || !slices.Equal(got.Project.Credentials["dev"], []string{"API_TOKEN"}) {
				t.Fatal("missing project scope")
			}
			if req.Op == "lease" {
				return mockHostFrame(t, fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":false}`, localProtocol)), nil
			}
			return mockHostFrame(t, `{"sets":[{"name":"dev","variables":[]},{"name":"undeclared","variables":[]}],"ssh_keys":[],"services":[]}`), nil
		}}
		s := mcpServer{b: b, clean: clean}
		result := s.listCredentials(args)
		if result.IsError || result.Content[0]["text"] != `{"credentials":["dev"],"ssh_keys":[]}` {
			t.Fatal("catalog did not restrict credentials to declared names")
		}
	}
}
