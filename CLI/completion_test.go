//go:build darwin

package main

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestCompletionScripts(t *testing.T) {
	t.Setenv("ZV_SOCKET", "/missing/mock.sock")
	t.Setenv("ZV_VAULT", "mock-private-vault")
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			var out bytes.Buffer
			if err := run([]string{"completion", shell}, &out); err != nil {
				t.Fatal(err)
			}
			script := out.String()
			if strings.Contains(script, "mock-private-vault") || strings.Contains(script, "zv vars") {
				t.Fatal("expected static output")
			}
			for _, name := range strings.Fields("run vars ssh doctor init gh mcp completion zsh bash fish") {
				if !strings.Contains(script, name) {
					t.Errorf("missing %s", name)
				}
			}
			for _, option := range strings.Fields("vault set vars map file-var ssh-key clean-env redact key names-only json github-host github-set github-token-var github-ssh-key check force token-var host no-ssh help licenses") {
				prefix := "--"
				if shell == "fish" {
					prefix = "-l "
				}
				if !strings.Contains(script, prefix+option) {
					t.Errorf("missing %s", option)
				}
			}
			if shell == "fish" {
				for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
					if !strings.HasPrefix(line, "complete -c zv -f ") || strings.Count(line, "'")%2 != 0 {
						t.Fatalf("invalid Fish completion: %q", line)
					}
				}
			}
			path, err := exec.LookPath(shell)
			if err != nil {
				t.Logf("%s unavailable for runtime check", shell)
				return
			}
			var cmd *exec.Cmd
			switch shell {
			case "bash":
				cmd = exec.Command(path, "--noprofile", "--norc", "-c", script+`
COMP_WORDS=(zv init --github-t)
COMP_CWORD=2
_zv
printf '%s\n' "${COMPREPLY[@]}"`)
			case "zsh":
				cmd = exec.Command(path, "-f", "-c", `compdef() { :; }
compadd() { print -l -- "$@"; }
`+script+`
words=(zv init --github-t)
CURRENT=3
_zv`)
			case "fish":
				cmd = exec.Command(path, "--no-config", "-c", script+"\ncomplete -C 'zv init --github-t'")
			}
			if result, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(result), "--github-token-var") {
				t.Fatalf("%s: %s %v", shell, result, err)
			}
		})
	}
}

func TestCompletionUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"completion"}, {"completion", "mock-marker"}, {"completion", "zsh", "bash"}} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || !strings.Contains(err.Error(), "zsh|bash|fish") || strings.Contains(err.Error(), "mock-marker") || out.Len() != 0 {
			t.Fatalf("unexpected usage result: %v %q", err, out.String())
		}
	}
}
