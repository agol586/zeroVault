//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPMissingProjectConfigReturnsGuidance(t *testing.T) {
	dir := t.TempDir()
	server := &mcpServer{b: newFake()}
	_, err := server.projectRequest(dir, "", "describe", "")
	if err == nil || !strings.Contains(err.Error(), "no .zv.toml found") || !strings.Contains(err.Error(), "zv init") {
		t.Fatalf("expected missing .zv.toml guidance, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".zv.toml"), []byte("vault = \"Mock\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = server.projectRequest(dir, "", "describe", "")
	if err == nil || !strings.Contains(err.Error(), "declare [mcp.credentials] or ssh_key in .zv.toml") {
		t.Fatalf("expected missing MCP scope error, got %v", err)
	}
}
