//go:build darwin

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

type executionScope struct {
	Sets        []string `json:"sets"`
	Environment []string `json:"environment"`
	Identity    string   `json:"identity"`
}

// Both the requesting bridge and the independently launched runner resolve this
// from disk. Only the effective MCP declaration contributes, not TOML comments.
func executionIdentity(cwd, path string, target os.FileInfo, p *mcpProject, scoped bool) string {
	stat, ok := target.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	data, err := json.Marshal([]any{cwd, p.DirectoryID, p.configPath, p.declaredVault, p.Keys, p.Credentials, p.Clean, scoped,
		path, stat.Dev, stat.Ino, stat.Gen, target.Mode(), target.Size(), target.ModTime().UnixNano()})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func loaderVariable(name string) bool {
	return strings.HasPrefix(name, "DYLD_") || strings.HasPrefix(name, "LD_")
}

func reservedDestination(name string) bool {
	switch name {
	case "PATH", "SSH_AUTH_SOCK", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT":
		return true
	}
	return loaderVariable(name)
}

func executionVariables(available map[string][]string, sets []string, scoped bool) (map[string]bool, bool) {
	if len(sets) == 0 || len(sets) > len(available) {
		return nil, false
	}
	names := map[string]bool{}
	for _, set := range sets {
		variables := available[set]
		if len(variables) == 0 {
			return nil, false
		}
		for _, name := range variables {
			if names[name] || reservedDestination(name) ||
				scoped && (name == "GIT_CONFIG_COUNT" || strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_")) {
				return nil, false
			}
			names[name] = true
		}
	}
	return names, true
}

func executionEnvironment(raw []string, clean bool) []string {
	env := buildEnv(raw, nil, clean)
	return slices.DeleteFunc(env, func(pair string) bool {
		name, _, _ := strings.Cut(pair, "=")
		return loaderVariable(name)
	})
}

type privateCommand struct {
	Argv      []string          `json:"argv"`
	Cwd       string            `json:"cwd"`
	Execution executionScope    `json:"execution"`
	Values    map[string]string `json:"values"`
	Clean     bool              `json:"clean"`
	Socket    string            `json:"socket,omitempty"`
	Output    bool              `json:"output"`
}

type commandResult struct {
	Stage     string  `json:"stage,omitempty"`
	ExitCode  *int    `json:"exit_code,omitempty"`
	Withheld  *bool   `json:"output_withheld,omitempty"`
	Stdout    *string `json:"stdout,omitempty"`
	Stderr    *string `json:"stderr,omitempty"`
	Truncated *bool   `json:"truncated,omitempty"`
	Error     string  `json:"error,omitempty"`
}

func (r commandResult) valid() bool {
	if r.Stage != "" && (r.Error != "not_started" || !slices.Contains([]string{"input", "directory", "project", "variables", "environment", "executable", "identity", "socket", "launch"}, r.Stage)) {
		return false
	}
	empty := r.Stdout == nil && r.Stderr == nil && r.Truncated == nil
	if r.ExitCode == nil {
		return empty && r.Withheld == nil && (r.Error == "not_started" || r.Error == "unknown")
	}
	if r.Error != "" || r.Withheld == nil || *r.ExitCode < 0 || *r.ExitCode > 255 {
		return false
	}
	if *r.Withheld {
		return empty
	}
	return r.Stdout != nil && r.Stderr != nil && r.Truncated != nil && len(*r.Stdout) <= maxStreamOutput && len(*r.Stderr) <= maxStreamOutput
}

// Keep both streams within a 1 MiB JSON frame, including worst-case escaping.
// Only the redactor writes here. Drain excess bytes so credentials crossing
// the truncation boundary are matched before applying the limit.
const maxStreamOutput = 64 << 10

type boundedOutput struct {
	data      []byte
	truncated bool
}

func (o *boundedOutput) Write(data []byte) (int, error) {
	n := min(len(data), maxStreamOutput-len(o.data))
	o.data = append(o.data, data[:n]...)
	o.truncated = o.truncated || n != len(data)
	return len(data), nil
}

func (o *boundedOutput) text() *string {
	data := o.data
	if o.truncated && len(data) > 0 {
		start := len(data) - 1
		for start > 0 && !utf8.RuneStart(data[start]) {
			start--
		}
		if !utf8.FullRune(data[start:]) {
			data = data[:start]
		}
	}
	if !utf8.Valid(data) {
		return nil
	}
	return new(string(data))
}

func (c privateCommand) execute(revoked <-chan struct{}) commandResult {
	stopped := commandResult{Error: "not_started", Stage: "input"}
	if len(c.Argv) == 0 || !filepath.IsAbs(c.Argv[0]) || !filepath.IsAbs(c.Cwd) || c.Execution.Identity == "" || c.Execution.Environment == nil {
		return stopped
	}
	stopped.Stage = "directory"
	cwd, err := absoluteDir(c.Cwd)
	if err != nil || cwd != c.Cwd || cwd == "/" {
		return stopped
	}
	stopped.Stage = "project"
	cfg, err := readProject(cwd)
	if err != nil {
		return stopped
	}
	stopped.Stage = "variables"
	variables, ok := executionVariables(cfg.Credentials, c.Execution.Sets, c.Socket != "")
	if !ok || len(c.Values) != len(variables) {
		return stopped
	}
	for name := range variables {
		value, ok := c.Values[name]
		if !ok || strings.ContainsRune(value, 0) {
			return stopped
		}
	}
	stopped.Stage = "environment"
	env := executionEnvironment(c.Execution.Environment, c.Clean)
	if !slices.Equal(env, c.Execution.Environment) {
		return stopped
	}
	seen := map[string]bool{}
	for _, pair := range env {
		name, _, ok := strings.Cut(pair, "=")
		if !ok || name == "" || seen[name] || strings.ContainsRune(pair, 0) {
			return stopped
		}
		seen[name] = true
	}
	stopped.Stage = "executable"
	path, target, err := resolveCommand(c.Argv[0], cwd)
	if err != nil || path != c.Argv[0] {
		return stopped
	}
	stopped.Stage = "identity"
	if executionIdentity(cwd, path, target, cfg.mcpScope(c.Clean), c.Socket != "") != c.Execution.Identity {
		return stopped
	}
	stopped.Stage = "socket"
	env = buildEnv(env, c.Values, false)
	if c.Socket != "" {
		if !filepath.IsAbs(c.Socket) || !isAllowedMCPSSHExecutable(path, target) {
			return stopped
		}
		if opts := agentOptions(); path == systemSSH && (len(c.Argv) <= len(opts) || !slices.Equal(c.Argv[1:1+len(opts)], opts)) {
			return stopped
		}
		env = scopedEnv(env, path, c.Socket)
	}
	stopped.Stage = "launch"
	opts := childOptions{Path: path, Argv: c.Argv, Dir: cwd, Env: env, Timeout: 10 * time.Minute, Revoked: revoked}
	var stdout, stderr boundedOutput
	if c.Output {
		opts.Stdout, opts.Stderr, opts.Redact = &stdout, &stderr, c.Values
	}
	_, err = runChild(opts)
	var code exitError
	if err != nil && !errors.As(err, &code) {
		var startErr *os.PathError
		if errors.As(err, &startErr) {
			return stopped
		}
		return commandResult{Error: "unknown"}
	}
	if c.Output {
		out, errOut := stdout.text(), stderr.text()
		if out != nil && errOut != nil {
			return commandResult{ExitCode: new(int(code)), Withheld: new(false), Stdout: out, Stderr: errOut, Truncated: new(stdout.truncated || stderr.truncated)}
		}
	}
	return commandResult{ExitCode: new(int(code)), Withheld: new(true)}
}

const executionBudget = 13 * time.Minute
const maxExecutionRequest = 262144

// The paired bridge is the direct parent. It only sends the command and its
// startup environment; the host delivers credentials exclusively to the child.
func launchExecutor(req request) ([]byte, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	endpoint, err := hostEndpoint()
	if err != nil {
		return nil, err
	}
	data, err := req.encode()
	if err != nil || len(data) > maxExecutionRequest {
		return nil, errors.New("invalid execution request")
	}
	defer clear(data)
	parent := req.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, executionBudget)
	defer cancel()
	cmd := exec.Command(path, "_execute")
	cmd.Env = []string{"ZV_SOCKET=" + endpoint}
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer output.Close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	detach := context.AfterFunc(ctx, func() { input.Close() })
	defer detach()
	if err = sendFrame(input, data); err != nil {
		input.Close()
		output.Close()
		cmd.Wait()
		return nil, err
	}
	reply, err := readFrame(output)
	output.Close()
	waitErr := cmd.Wait()
	if err != nil || waitErr != nil || ctx.Err() != nil {
		return nil, errors.New("execution result unknown")
	}
	return reply, nil
}

func runExecutor(in io.Reader, out io.Writer) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	data, err := readLimitedFrame(in, maxExecutionRequest)
	if err != nil {
		return
	}
	defer clear(data)
	var req request
	if decodeWire(data, &req) != nil || req.Op != "execute" || req.Source != "mcp" || req.Execution == nil || req.Project == nil || req.Lease == "" {
		return
	}
	go func() {
		var extra [1]byte
		_, _ = in.Read(extra[:])
		stop()
	}()
	req.ctx = ctx
	conn, err := openSocket(req, executionBudget)
	if err != nil {
		return
	}
	defer conn.Close()
	if result := exchangeCommand(ctx, req, conn); result != nil && ctx.Err() == nil {
		_ = sendFrame(out, result)
	}
}

// Do not forward a runner result until the host has committed its final audit
// and explicitly confirmed the result. Any earlier close revokes the process.
func exchangeCommand(ctx context.Context, req request, conn net.Conn) []byte {
	detach := context.AfterFunc(ctx, func() { conn.Close() })
	defer detach()
	data, err := readLimitedFrame(conn, 4<<20)
	if err != nil {
		return nil
	}
	var c privateCommand
	err = decodeWire(data, &c)
	clear(data)
	if err != nil || !slices.Equal(c.Argv, req.Argv) || c.Cwd != req.Cwd ||
		!reflect.DeepEqual(c.Execution, *req.Execution) || c.Clean != req.Project.Clean || (c.Socket != "") != (req.SSHKey != "") {
		return nil
	}
	active, cancel := context.WithCancel(ctx)
	defer cancel()
	final := make(chan []byte, 1)
	go func() {
		var first [1]byte
		_, err := io.ReadFull(conn, first[:])
		cancel()
		if err != nil {
			final <- nil
			return
		}
		ack, err := readLimitedFrame(io.MultiReader(bytes.NewReader(first[:]), conn), 1<<20)
		if err != nil {
			ack = nil
		}
		final <- ack
	}()
	result := c.execute(active.Done())
	reply, err := json.Marshal(result)
	if active.Err() != nil || err != nil || sendFrame(conn, reply) != nil {
		return nil
	}
	ack := <-final
	var confirmed commandResult
	if decodeWire(ack, &confirmed) != nil || !confirmed.valid() || ctx.Err() != nil {
		return nil
	}
	if !reflect.DeepEqual(confirmed, result) {
		if confirmed.ExitCode == nil || result.ExitCode == nil || *confirmed.ExitCode != *result.ExitCode || !*confirmed.Withheld {
			return nil
		}
	}
	return ack
}
