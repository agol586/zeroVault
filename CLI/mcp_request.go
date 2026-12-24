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
		return errors.New("请在项目 .zv.toml 声明 [mcp.credentials] 或 ssh_key")
	case count > 32:
		return errors.New("MCP 环境变量集与 SSH 密钥合计不能超过 32 项")
	}
	for _, key := range cfg.SSHKeys {
		if key == "*" || len(key) > 128 {
			return errors.New("MCP 的 SSH 密钥名不能为 * 或超过 128 字节")
		}
	}
	return nil
}

func (s *mcpServer) projectRequest(path, vault, op, key string, sets ...string) (request, error) {
	cwd, err := absoluteDir(path)
	if err != nil || cwd == "/" {
		return request{}, errors.New("请选择项目目录")
	}
	cfg, err := readProject(cwd)
	vault = cfg.vaultName(vault)
	req := request{ctx: s.ctx, Version: localProtocol, Op: "lease", Source: "mcp", Vault: vault, Cwd: cwd, Argv: []string{},
		Project: cfg.mcpScope(s.clean)}
	if !s.b.acceptsProject(req, cfg) {
		return request{}, errors.New("连接仅允许原项目和保险箱。更换目标或修改项目声明后，请重新连接并配对")
	}
	if err != nil {
		return request{}, errors.New("无法读取项目 .zv.toml，请检查配置和目录权限")
	}
	if cfg.Path == "" {
		return request{}, errors.New("未找到项目 .zv.toml。请先运行 zv init 或在项目根目录创建 .zv.toml，声明 vault、ssh_key 或 [mcp.credentials]。")
	}
	if err := cfg.checkMCPScope(); err != nil {
		return request{}, err
	}
	if key != "" && !slices.Contains(cfg.SSHKeys, key) {
		return request{}, errors.New("项目未声明此 ssh_key，请核对 ssh_keys 中的名称")
	}
	if op == "execute" {
		if _, ok := executionVariables(cfg.Credentials, sets, key != ""); !ok {
			return request{}, errors.New("请核对 credentials 中的变量集名称，确保没有重复、变量名冲突或保留字段")
		}
	}
	if !cfg.permitsVault(vault) {
		return request{}, errors.New("请核对 .zv.toml 的 vault 或启动环境的 ZV_VAULT，确保与当前连接一致")
	}
	// A backlog must not reopen pairing after denial, disconnection or revocation.
	if s.queued {
		req.Lease = s.b.currentLease()
	} else {
		req.Lease = s.b.lease(req)
	}
	if req.Lease == "" {
		return request{}, errors.New("配对未完成。请核对项目指定的保险箱，并确认本机代理已启动、MCP 未暂停。需要继续时请重新申请配对。")
	}
	if !s.projectCurrent(req) {
		return request{}, errors.New("项目声明或连接已变化，请检查配置后重新配对")
	}
	req.Op = op
	return req, nil
}

const refused = "未取得结果，请检查 ZeroVault 授权和远端状态，避免重复执行。更换项目后请重新连接。"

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
		return textResult("参数无效", true)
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
		return textResult("run 只接受 argv（程序和参数的字符串数组）、credentials（变量集名称数组）、ssh_key（单个密钥名）和 cwd（绝对路径）。请省略不用的字段。", true)
	}
	useSet := args.Sets != nil
	if useSet && len(args.Sets) == 0 || !useSet && args.Key == "" {
		return textResult("请提供非空的 credentials 名称数组或单个 ssh_key，可同时提供。仅选密钥时省略 credentials。", true)
	}
	if args.Key != "" && len(args.Argv) < 2 {
		return textResult("指定 ssh_key 时，argv 中的 ssh 或 Git 程序后至少需要一个参数。", true)
	}
	cwd, err := absoluteDir(string(args.Cwd))
	if err != nil {
		return textResult("cwd 必须是绝对路径", true)
	}
	path, target, err := resolveCommand(args.Argv[0], cwd)
	if err != nil || !utf8.ValidString(path) {
		return textResult("无法定位可执行命令", true)
	}
	if args.Key != "" && !isAllowedMCPSSHExecutable(path, target) {
		return textResult("仅支持系统 ssh、系统 Git 或 Homebrew Git", true)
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
