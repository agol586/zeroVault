//go:build darwin

package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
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
				reply = `{"ok":true,"version":2}`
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
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close(); client.Close() })
		go func() {
			_ = binary.Write(server, binary.BigEndian, uint32(len(reply)))
			_, _ = server.Write([]byte(reply))
		}()
		return client, nil
	}}
	server := mcpServer{b: b}
	if !server.httpRequest(args).IsError || calls != 1 || b.activeLease(denied) {
		t.Fatal("denied pairing retained or request sent")
	}
	if server.httpRequest(args).IsError || calls != 3 {
		t.Fatal("immediate retry failed")
	}
	if server.httpRequest(args).IsError || calls != 4 {
		t.Fatal("approved lease was not reused")
	}
}
