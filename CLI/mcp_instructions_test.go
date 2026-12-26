//go:build darwin

package main

import (
	"strings"
	"testing"
)

func TestMCPSSHGuidanceInInstructionsAndRunDescription(t *testing.T) {
	var runDesc string
	for _, tool := range mcpTools() {
		if tool["name"] == "run" {
			runDesc, _ = tool["description"].(string)
		}
	}
	want := []string{
		"authorizes individual SSH signatures",
		"does not maintain persistent cross-call SSH connections",
		"non-interactive command",
		"explicitly chooses an interactive terminal workflow",
		"single interactive ssh or zv ssh session",
		"Never switch to a terminal PTY session",
		"refusal, cancellation, revocation, or unknown result",
		"ControlMaster or ControlPath",
		"outside MCP project scope and output withholding",
		"does not disconnect already-established remote SSH sessions",
	}
	for name, text := range map[string]string{"instructions": mcpInstructions, "run description": runDesc} {
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s missing %q", name, w)
			}
		}
	}
}
