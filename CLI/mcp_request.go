//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func (s *mcpServer) projectRequest(path, vault, op, name string) (request, error) {
	cwd, err := absoluteDir(path)
	if err != nil || cwd == "/" {
		return request{}, errors.New("请选择项目目录")
	}
	cfg, err := readProject(cwd)
	if err != nil || len(cfg.Services)+len(cfg.SSHKeys) == 0 {
		return request{}, errors.New("请在项目 .zv.toml 声明 services 或 ssh_key")
	}
	if op == "http" && !slices.Contains(cfg.Services, name) || op == "ssh" && !slices.Contains(cfg.SSHKeys, name) {
		return request{}, errors.New("项目没有声明该能力")
	}
	vault = cfg.vaultName(vault)
	if !validScopeName(vault) || cfg.Vault != "" && vault != cfg.Vault {
		return request{}, errors.New("请确认项目保险箱")
	}
	req := request{ctx: s.ctx, Version: localProtocol, Op: "lease", Source: "mcp", Vault: vault, Cwd: cwd, Argv: []string{},
		Project: &mcpProject{DirectoryID: cfg.directory, Services: append([]string{}, cfg.Services...), Keys: append([]string{}, cfg.SSHKeys...),
			configPath: cfg.Path, declaredVault: cfg.Vault}}
	// A backlog must not reopen pairing after denial, disconnection or revocation.
	if s.queued {
		req.Lease = s.b.currentLease()
	} else {
		req.Lease = s.b.lease(req)
	}
	if req.Lease == "" {
		return request{}, errors.New("配对未完成。请核对项目请求的保险箱名称与 ZeroVault 当前保险箱是否一致，并确认本机代理已启动、MCP 未暂停。需要继续时请重新申请配对。")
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
	return err == nil && cfg.directory == p.DirectoryID && cfg.Path == p.configPath && cfg.Vault == p.declaredVault &&
		slices.Equal(cfg.Services, p.Services) && slices.Equal(cfg.SSHKeys, p.Keys) && req.Lease != "" && s.b.currentLease() == req.Lease
}

func (s *mcpServer) deliver(req request, data []byte, failed bool) toolResult {
	if !s.projectCurrent(req) {
		return textResult(refused, true)
	}
	result := textResult(string(data), failed)
	// Keep only the scope, not the HTTP body or command arguments, while
	// another response is being written to the client.
	scope := request{Cwd: req.Cwd, Project: req.Project, Lease: req.Lease}
	result.current = func() bool { return s.projectCurrent(scope) }
	return result
}

func (s *mcpServer) listCapabilities(arguments json.RawMessage) toolResult {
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
	services := []serviceView{}
	keys := []string{}
	for _, v := range caps.Services {
		if slices.Contains(req.Project.Services, v.Name) {
			services = append(services, v)
		}
	}
	for _, k := range caps.SSHKeys {
		if slices.Contains(req.Project.Keys, k.Name) {
			keys = append(keys, k.Name)
		}
	}
	data, _ := json.Marshal(map[string]any{"services": services, "ssh_keys": keys})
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

func (s *mcpServer) runSSH(arguments json.RawMessage) toolResult {
	var args struct {
		Cwd  string   `json:"cwd"`
		Argv []string `json:"argv"`
		Key  string   `json:"ssh_key"`
	}
	if decodeWire(arguments, &args) != nil || args.Key == "" || args.Cwd == "" || len(args.Argv) < 2 {
		return textResult("请指定已声明的 SSH 密钥、工作目录和命令，不接受变量注入", true)
	}
	if !filepath.IsAbs(args.Cwd) {
		return textResult("cwd 必须是绝对路径", true)
	}
	path, target, err := resolveCommand(args.Argv[0], args.Cwd)
	if err != nil || !isAllowedMCPSSHExecutable(path, target) {
		return textResult("仅支持系统 ssh、系统 Git 或 Homebrew Git", true)
	}
	req, err := s.projectRequest(args.Cwd, "", "ssh", args.Key)
	if err != nil {
		return textResult(err.Error(), true)
	}
	req.SSHKey = args.Key
	req.Argv = []string{path}
	if path == systemSSH {
		req.Argv = append(req.Argv, agentOptions()...)
	}
	req.Argv = append(req.Argv, args.Argv[1:]...)
	scope, err := s.b.scope(req)
	if err != nil {
		return textResult(refused, true)
	}
	defer scope.release()
	if verifyExecutable(path, target) != nil || !s.projectCurrent(req) {
		return textResult(refused, true)
	}
	env := scopedEnv(buildEnv(os.Environ(), nil, true), path, scope.socket)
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

func (s *mcpServer) httpRequest(arguments json.RawMessage) toolResult {
	var args struct {
		httpCall
		Cwd scopeText `json:"cwd"`
	}
	if decodeWire(arguments, &args) != nil {
		return textResult("参数无效", true)
	}
	if args.Service == "" || args.Method == "" || !strings.HasPrefix(args.Path, "/") {
		return textResult("service、method 与以 / 开头的 path 为必填项", true)
	}
	req, err := s.projectRequest(string(args.Cwd), "", "http", args.Service)
	if err != nil {
		return textResult(err.Error(), true)
	}
	req.HTTP = &args.httpCall
	reply, err := s.b.http(req)
	if err != nil {
		return textResult(refused, true)
	}
	if !reply.returnsOutput {
		data, _ := json.Marshal(map[string]any{"status": reply.Status, "output_withheld": true})
		return s.deliver(req, data, reply.Status >= 400)
	}
	data, _ := json.Marshal(reply)
	return s.deliver(req, data, reply.Status >= 400)
}
