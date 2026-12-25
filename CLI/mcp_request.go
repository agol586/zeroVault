//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

func (cfg projectSnapshot) mcpScope(clean bool) *mcpProject {
	return &mcpProject{DirectoryID: cfg.directory, Keys: append([]string{}, cfg.SSHKeys...),
		Credentials: cfg.Credentials, Clean: clean, configPath: cfg.Path, declaredVault: cfg.Vault}
}

// CLI-only projects can have a broader SSH key list than MCP accepts.
func (cfg projectConfig) checkMCPScope() error {
	switch count := len(cfg.Credentials) + len(cfg.SSHKeys); {
	case count == 0:
		return errors.New("declare [mcp.credentials] or ssh_key in .zv.toml")
	case count > 32:
		return errors.New("combined MCP credential sets and SSH keys cannot exceed 32")
	}
	for _, key := range cfg.SSHKeys {
		if key == "*" || len(key) > 128 {
			return errors.New("MCP SSH key name cannot be '*' or exceed 128 bytes")
		}
	}
	return nil
}

func (s *mcpServer) projectRequest(path, vault, op, key string, sets ...string) (request, error) {
	cwd, err := absoluteDir(path)
	if err != nil || cwd == "/" {
		return request{}, errors.New("select a project directory")
	}
	cfg, err := readProject(cwd)
	vault = cfg.vaultName(vault)
	req := request{ctx: s.ctx, Version: localProtocol, Op: "lease", Source: "mcp", Vault: vault, Cwd: cwd, Argv: []string{},
		Project: cfg.mcpScope(s.clean)}
	if !s.b.acceptsProject(req, cfg) {
		return request{}, errors.New("connection is bound to the original project and vault; reconnect and re-pair after changing targets or declarations")
	}
	if err != nil {
		return request{}, errors.New("failed to read .zv.toml; check syntax and directory permissions")
	}
	if cfg.Path == "" {
		return request{}, errors.New("no .zv.toml found; run zv init or create .zv.toml declaring vault, ssh_key, or [mcp.credentials]")
	}
	if err := cfg.checkMCPScope(); err != nil {
		return request{}, err
	}
	if key != "" && !slices.Contains(cfg.SSHKeys, key) {
		return request{}, errors.New("ssh_key is not declared in this project; check ssh_keys")
	}
	if op == "execute" {
		if _, ok := executionVariables(cfg.Credentials, sets, key != ""); !ok {
			return request{}, errors.New("check set names in credentials for duplicates, variable conflicts, or reserved names")
		}
	}
	if !cfg.permitsVault(vault) {
		return request{}, errors.New("check vault in .zv.toml or ZV_VAULT to match this connection")
	}
	// A backlog must not reopen pairing after denial, disconnection or revocation.
	if s.queued {
		req.Lease = s.b.currentLease()
	} else {
		req.Lease = s.b.lease(req)
	}
	if req.Lease == "" {
		return request{}, errors.New("pairing not completed; verify the project vault, ensure the local agent is running and MCP is not paused, then retry pairing")
	}
	if !s.projectCurrent(req) {
		return request{}, errors.New("project declaration or connection changed; check config and re-pair")
	}
	req.Op = op
	return req, nil
}

const refused = "no result obtained; check ZeroVault authorization and remote state to avoid duplicate execution. Reconnect after changing projects."

// Never open a replacement lease while checking an existing operation.
func (s *mcpServer) projectCurrent(req request) bool {
	p := req.Project
	if p == nil || req.ctx != nil && req.ctx.Err() != nil {
		return false
	}
	cfg, err := readProject(req.Cwd)
	return req.Lease != "" && s.b.currentLease() == req.Lease && s.b.acceptsProject(req, cfg) && err == nil && cfg.matchesMCP(p)
}

func (cfg projectSnapshot) matchesMCP(p *mcpProject) bool {
	return p != nil && cfg.directory == p.DirectoryID && cfg.Path == p.configPath && cfg.Vault == p.declaredVault &&
		maps.EqualFunc(cfg.Credentials, p.Credentials, slices.Equal[[]string]) && slices.Equal(cfg.SSHKeys, p.Keys)
}

func (s *mcpServer) deliver(req request, data []byte, failed bool) toolResult {
	if !s.projectCurrent(req) {
		return textResult(refused, true)
	}
	result := textResult(string(data), failed)
	// Keep only the scope, not command arguments, while
	// another response is being written to the client.
	scope := request{Cwd: req.Cwd, Vault: req.Vault, Project: req.Project, Lease: req.Lease}
	result.current = func() bool { return s.projectCurrent(scope) }
	return result
}

func (s *mcpServer) listCredentials(arguments json.RawMessage) toolResult {
	var args struct {
		Cwd   scopeText `json:"cwd"`
		Vault scopeText `json:"vault"`
	}
	if len(arguments) != 0 && decodeWire(arguments, &args) != nil {
		return textResult("invalid arguments", true)
	}
	req, err := s.projectRequest(string(args.Cwd), string(args.Vault), "describe", "")
	if err != nil {
		return textResult(err.Error(), true)
	}
	caps, err := s.b.describe(req)
	if err != nil {
		return textResult(refused, true)
	}
	credentials, keys := []string{}, []string{}
	for _, set := range caps.Sets {
		if _, ok := req.Project.Credentials[set.Name]; ok {
			credentials = append(credentials, set.Name)
		}
	}
	for _, k := range caps.SSHKeys {
		if slices.Contains(req.Project.Keys, k.Name) {
			keys = append(keys, k.Name)
		}
	}
	data, _ := json.Marshal(map[string]any{"credentials": credentials, "ssh_keys": keys})
	return s.deliver(req, data, false)
}

func isAllowedMCPGitPath(path string) bool {
	switch path {
	case "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git":
		return true
	}
	for _, prefix := range []string{"/opt/homebrew/Cellar/git/", "/usr/local/Cellar/git/"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			version, ok := strings.CutSuffix(rest, "/bin/git")
			return ok && version != "." && version != ".." && !strings.Contains(version, "/") &&
				len(version) <= 255 && validScopeText(version)
		}
	}
	return false
}

func isAllowedMCPSSHExecutable(path string, info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm()&0o002 == 0 &&
		(path == systemSSH || isAllowedMCPGitPath(path))
}

func (s *mcpServer) runCommand(arguments json.RawMessage) toolResult {
	var args struct {
		Cwd  scopeText `json:"cwd"`
		Argv []string  `json:"argv"`
		Key  scopeText `json:"ssh_key"`
		Sets []string  `json:"credentials"`
	}
	if decodeWire(arguments, &args) != nil || len(args.Argv) == 0 || args.Argv[0] == "" || slices.ContainsFunc(args.Argv, func(arg string) bool { return strings.ContainsRune(arg, 0) }) {
		return textResult("run accepts only argv (string array), credentials (array of variable set names), ssh_key (single key name), and cwd (absolute path). Omit unused fields.", true)
	}
	useSet := args.Sets != nil
	if useSet && len(args.Sets) == 0 || !useSet && args.Key == "" {
		return textResult("provide a non-empty credentials array, a single ssh_key, or both. Omit credentials when selecting only an SSH key.", true)
	}
	if args.Key != "" && len(args.Argv) < 2 {
		return textResult("when ssh_key is set, argv must include at least one argument after the ssh or git executable.", true)
	}
	cwd, err := absoluteDir(string(args.Cwd))
	if err != nil {
		return textResult("cwd must be an absolute path", true)
	}
	path, target, err := resolveCommand(args.Argv[0], cwd)
	if err != nil || !utf8.ValidString(path) {
		return textResult("unable to locate executable command", true)
	}
	if args.Key != "" && !isAllowedMCPSSHExecutable(path, target) {
		return textResult("only system ssh, system Git, or Homebrew Git is supported", true)
	}
	op := "ssh"
	if useSet {
		op = "execute"
	}
	req, err := s.projectRequest(cwd, "", op, string(args.Key), args.Sets...)
	if err != nil {
		return textResult(err.Error(), true)
	}
	req.SSHKey = string(args.Key)
	req.Argv = []string{path}
	if args.Key != "" && path == systemSSH {
		req.Argv = append(req.Argv, agentOptions()...)
	}
	req.Argv = append(req.Argv, args.Argv[1:]...)
	if useSet {
		if verifyExecutable(path, target) != nil {
			return textResult(refused, true)
		}
		req.Execution = &executionScope{Sets: args.Sets, Environment: executionEnvironment(os.Environ(), s.clean), Identity: executionIdentity(cwd, path, target, req.Project, req.SSHKey != "")}
		data, err := s.b.execute(req)
		var result commandResult
		if err != nil || decodeWire(data, &result) != nil || !result.valid() {
			return textResult(refused, true)
		}
		data, _ = json.Marshal(result)
		return s.deliver(req, data, result.Error != "" || *result.ExitCode != 0)
	}
	scope, err := s.b.scope(req)
	if err != nil {
		return textResult(refused, true)
	}
	defer scope.release()
	if verifyExecutable(path, target) != nil || !s.projectCurrent(req) {
		return textResult(refused, true)
	}
	env := scopedEnv(executionEnvironment(os.Environ(), s.clean), path, scope.socket)
	// Leave both outputs nil so exec uses /dev/null. A descendant retaining
	// stdout or stderr must not delay cleanup of the scoped process group.
	_, err = runChild(childOptions{Path: path, Argv: req.Argv, Env: env, Dir: req.Cwd,
		Timeout: 10 * time.Minute, Revoked: scope.revoked})
	var code exitError
	if err != nil && !errors.As(err, &code) {
		return textResult(refused, true)
	}
	data, _ := json.Marshal(map[string]any{"exit_code": int(code), "output_withheld": true})
	return s.deliver(req, data, code != 0)
}
