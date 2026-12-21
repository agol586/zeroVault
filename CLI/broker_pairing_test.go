//go:build darwin

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

type mockMCPExecution struct {
	*socketBroker
	runs []request
}

func (b *mockMCPExecution) execute(req request) ([]byte, error) {
	b.runs = append(b.runs, req)
	return []byte(`{"exit_code":0,"output_withheld":true}`), nil
}

func TestMCPProjectsKeepIndependentLeases(t *testing.T) {
	t.Setenv("ZV_MOCK_PARENT", "inherited")
	roots := []string{pairedProject(t), pairedProject(t)}
	servers := make([]mcpServer, 2)
	args := make([]json.RawMessage, 2)
	results := make([]toolResult, 2)
	var wg sync.WaitGroup
	for i, root := range roots {
		vault := fmt.Sprintf("Mock-%d", i)
		cfg := fmt.Sprintf("vault = %q\nssh_key = \"deploy\"\n[mcp.credentials]\ndev = [\"API_TOKEN\"]\n", vault)
		if err := os.WriteFile(filepath.Join(root, projectConfigName), []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		args[i], _ = json.Marshal(map[string]string{"cwd": root})
		b := &socketBroker{open: func(req request, _ time.Duration) (net.Conn, error) {
			if req.Cwd != root || req.Vault != vault || req.Source != "mcp" || req.Project.Clean != (i == 1) {
				t.Error("misdirected MCP request")
			}
			switch req.Op {
			case "lease":
				return mockHostFrame(t, fmt.Sprintf(`{"ok":true,"version":%d,"returnsOutput":false}`, localProtocol)), nil
			case "ssh":
				if req.SSHKey != "deploy" || req.Execution != nil || req.Lease == "" {
					t.Error("incorrect SSH scope")
				}
				return mockHostFrame(t, `{"socket":"/mock/scoped.sock"}`), nil
			case "describe":
				return mockHostFrame(t, `{"sets":[{"name":"dev","variables":[]},{"name":"other","variables":[]}],"ssh_keys":[{"name":"deploy"},{"name":"other"}],"services":[]}`), nil
			default:
				t.Error("unexpected request")
				return nil, net.ErrClosed
			}
		}}
		servers[i] = mcpServer{b: &mockMCPExecution{socketBroker: b}, clean: i == 1}
		wg.Go(func() { results[i] = servers[i].listCredentials(args[i]) })
	}
	wg.Wait()
	for _, result := range results {
		if result.IsError || result.Content[0]["text"] != `{"credentials":["dev"],"ssh_keys":["deploy"]}` {
			t.Fatal("catalog exposed undeclared entries or lost scope")
		}
	}
	for i, server := range servers {
		wg.Go(func() {
			for _, fields := range []string{`"ssh_key":"deploy"`, `"credentials":["dev"]`, `"credentials":["dev"],"ssh_key":"deploy"`} {
				cmd := fmt.Sprintf(`{"cwd":%q,"argv":["/usr/bin/ssh","-V"],%s}`, roots[i], fields)
				result := server.runCommand([]byte(cmd))
				if result.IsError || result.Content[0]["text"] != `{"exit_code":0,"output_withheld":true}` {
					t.Error("unexpected output policy")
				}
			}
			runs := server.b.(*mockMCPExecution).runs
			if len(runs) != 2 || runs[0].SSHKey != "" || runs[1].SSHKey != "deploy" {
				t.Error("incorrect runner scope")
			}
			for _, req := range runs {
				if req.Vault != fmt.Sprintf("Mock-%d", i) || req.Lease != server.b.currentLease() || req.Cwd != roots[i] ||
					slices.Contains(req.Execution.Environment, "ZV_MOCK_PARENT=inherited") == server.clean {
					t.Error("runner crossed project or environment boundary")
				}
			}
		})
	}
	wg.Wait()
	a, b := servers[0], servers[1]
	old := a.b.currentLease()
	if old == "" || old == b.b.currentLease() {
		t.Fatal("shared or missing lease")
	}
	a.queued = true
	if !a.listCredentials(args[1]).IsError || !results[0].current() {
		t.Fatal("queued cross-project request borrowed or replaced lease")
	}
	path := filepath.Join(roots[0], projectConfigName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, bytes.Replace(data, []byte("Mock-0"), []byte("Mock-1"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	if !a.listCredentials(args[0]).IsError || a.b.currentLease() != "" || !results[1].current() {
		t.Fatal("target change did not close exactly A")
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if !a.listCredentials(args[0]).IsError || results[0].current() {
		t.Fatal("reverting declaration revived approval")
	}
	a.queued = false
	if a.listCredentials(args[0]).IsError || a.b.currentLease() == old || results[0].current() || b.listCredentials(args[1]).IsError {
		t.Fatal("fresh pairing retained stale response or blocked B")
	}
}
