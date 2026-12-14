//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func directoryID(path string) string {
	var stat syscall.Stat_t
	if syscall.Stat(path, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return ""
	}
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
}

// Resolve links before cleaning ".." so the declaration matches the actual directory.
func absoluteDir(path string) (string, error) {
	if path == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = cwd
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("cwd 必须是绝对路径")
	}
	return filepath.EvalSymlinks(path)
}

func (s *mcpServer) projectRequest(path, vault, op, name string) (request, error) {
	cwd, err := absoluteDir(path)
	if err != nil || cwd == "/" {
		return request{}, errors.New("请选择项目目录")
	}
	id := directoryID(cwd)
	if id == "" {
		return request{}, errors.New("项目目录不可用")
	}
	cfg, err := findProjectConfig(cwd)
	if err != nil || cfg == nil || len(cfg.Services)+len(cfg.SSHKeys) == 0 {
		return request{}, errors.New("请在项目 .zv.toml 声明 services 或 ssh_key")
	}
	if op == "http" && !containsString(cfg.Services, name) || op == "ssh" && !containsString(cfg.SSHKeys, name) {
		return request{}, errors.New("项目没有声明该能力")
	}
	if vault == "" {
		vault = resolveText(false, "", cfg.Vault, os.Getenv("ZV_VAULT"))
	}
	if vault == "" || cfg.Vault != "" && vault != cfg.Vault {
		return request{}, errors.New("请确认项目保险箱")
	}
	req := request{Version: localProtocol, Op: "lease", Source: "mcp", Vault: vault, Cwd: cwd, Argv: []string{},
		Project: &mcpProject{id, append([]string{}, cfg.Services...), append([]string{}, cfg.SSHKeys...)}}
	req.Lease = s.b.lease(req)
	if req.Lease == "" {
		return request{}, errors.New("未能配对，请检查保险箱、授权和暂停状态后重试")
	}
	req.Op = op
	return req, nil
}

const refused = "未取得结果，请检查 ZeroVault 授权和远端状态，避免重复执行。更换项目后请重新连接。"

// Recheck without opening a replacement lease. A new connection needs fresh consent.
func (s *mcpServer) deliver(req request, data []byte, failed bool) toolResult {
	if !s.b.activeLease(req.Lease) || directoryID(req.Cwd) != req.Project.DirectoryID {
		return textResult(refused, true)
	}
	return textResult(string(data), failed)
}

func (s *mcpServer) listCapabilities(arguments json.RawMessage) toolResult {
	var args struct{ Cwd, Vault string }
	if strictDecode(arguments, &args) != nil {
		return textResult("参数无效", true)
	}
	req, err := s.projectRequest(args.Cwd, args.Vault, "describe", "")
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
		if containsString(req.Project.Services, v.Name) {
			services = append(services, v)
		}
	}
	for _, k := range caps.SSHKeys {
		if containsString(req.Project.Keys, k.Name) {
			keys = append(keys, k.Name)
		}
	}
	data, _ := json.Marshal(map[string]any{"services": services, "ssh_keys": keys})
	return s.deliver(req, data, false)
}

func (s *mcpServer) runSSH(arguments json.RawMessage) toolResult {
	var args struct {
		Cwd  string
		Argv []string
		Key  string `json:"ssh_key"`
	}
	if strictDecode(arguments, &args) != nil || args.Key == "" || args.Cwd == "" || len(args.Argv) < 2 {
		return textResult("仅支持已声明的 SSH 密钥和系统 ssh 或 git，不接受变量注入", true)
	}
	if !filepath.IsAbs(args.Cwd) {
		return textResult("cwd 必须是绝对路径", true)
	}
	path, target, err := resolveCommand(args.Argv[0], args.Cwd)
	if err != nil || (path != systemSSH && path != "/usr/bin/git") {
		return textResult("仅支持系统 ssh 或 git", true)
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
	if !s.b.activeLease(req.Lease) || verifyExecutable(path, target) != nil || directoryID(req.Cwd) != req.Project.DirectoryID {
		return textResult(refused, true)
	}
	env := scopedEnv(buildEnv(os.Environ(), nil, true), path, scope.socket)
	_, err = runChild(childOptions{Path: path, Argv: req.Argv, Env: env, Dir: req.Cwd, Stdout: io.Discard, Stderr: io.Discard, Timeout: 10 * time.Minute, Revoked: scope.revoked})
	var code exitError
	if err != nil && !errors.As(err, &code) {
		return textResult(refused, true)
	}
	data, _ := json.Marshal(map[string]any{"exit_code": int(code), "output_withheld": true})
	return s.deliver(req, data, code != 0)
}

func (s *mcpServer) httpRequest(arguments json.RawMessage) toolResult {
	var args struct {
		Service string            `json:"service"`
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Query   map[string]string `json:"query"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Cwd     string            `json:"cwd"`
	}
	if err := strictDecode(arguments, &args); err != nil {
		return textResult("参数无效", true)
	}
	if args.Service == "" || args.Method == "" || !strings.HasPrefix(args.Path, "/") {
		return textResult("service、method 与以 / 开头的 path 为必填项", true)
	}
	req, err := s.projectRequest(args.Cwd, "", "http", args.Service)
	if err != nil {
		return textResult(err.Error(), true)
	}
	req.HTTP = &httpCall{Service: args.Service, Method: args.Method, Path: args.Path, Query: args.Query, Headers: args.Headers, Body: args.Body}
	reply, err := s.b.http(req)
	if err != nil {
		return textResult(refused, true)
	}
	if reply.Headers == nil {
		data, _ := json.Marshal(map[string]any{"status": reply.Status, "output_withheld": true})
		return s.deliver(req, data, reply.Status >= 400)
	}
	data, _ := json.Marshal(reply)
	return s.deliver(req, data, reply.Status >= 400)
}
