//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	mcpOutputLimit = 1 << 20
	mcpRunTimeout  = 10 * time.Minute
	mcpVersion     = "0.2.0"
)

var mcpProtocols = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

var integerID = regexp.MustCompile(`^-?[0-9]+$`)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolResult struct {
	Content []map[string]string `json:"content"`
	IsError bool                `json:"isError,omitempty"`
}

func textResult(text string, isError bool) toolResult {
	return toolResult{Content: []map[string]string{{"type": "text", "text": text}}, IsError: isError}
}

var objectSchema = func(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

var stringList = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
var stringMap = map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}

// 刻意没有 get_secret：任何工具都不得返回未脱敏的密钥明文。
func mcpTools() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_capabilities",
			"description": "列出当前项目可用的环境变量名、服务名与 SSH 密钥名及说明。只返回名称，不返回任何密钥值。",
			"inputSchema": objectSchema(map[string]any{
				"cwd":   map[string]any{"type": "string", "description": "项目目录（绝对路径），用于查找 .zv.toml"},
				"vault": map[string]any{"type": "string"},
				"set":   map[string]any{"type": "string"},
			}),
		},
		{
			"name": "run_with_secrets",
			"description": "在用户批准后，以所需密钥运行一条命令并返回已脱敏的输出。argv 必须是数组，不会经过 shell。" +
				"密钥不会返回给你；输出中的密钥明文会被替换为 [REDACTED:NAME]。",
			"inputSchema": objectSchema(map[string]any{
				"argv":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": "命令及参数数组"},
				"vars":      stringList,
				"ssh_key":   map[string]any{"type": "string", "description": "仅暴露该名称的 SSH 密钥"},
				"cwd":       map[string]any{"type": "string", "description": "工作目录（绝对路径）"},
				"map":       map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "变量重映射 SRC→DST"},
				"file_vars": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "ENV_NAME→KEY_NAME，经内存管道以 /dev/fd/N 提供"},
				"clean_env": map[string]any{"type": "boolean", "description": "默认 true：仅保留基础环境与授权变量"},
			}, "argv", "cwd"),
		},
		{
			"name": "http_request",
			"description": "经 ZeroVault 向已配置的服务发起一次 HTTPS 请求，认证头由 ZeroVault 注入，你拿不到凭证。" +
				"仅限 list_capabilities 中该服务的 allow 列表；响应已脱敏并有大小限制。",
			"inputSchema": objectSchema(map[string]any{
				"service": map[string]any{"type": "string", "description": "list_capabilities 返回的服务名"},
				"method":  map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}},
				"path":    map[string]any{"type": "string", "description": "以 / 开头的路径，不含查询串"},
				"query":   stringMap,
				"headers": stringMap,
				"body":    map[string]any{"type": "string"},
				"cwd":     map[string]any{"type": "string", "description": "项目目录（绝对路径），用于读取 .zv.toml"},
			}, "service", "method", "path"),
		},
	}
}

type mcpServer struct {
	b broker
}

const maxMCPFrameBytes = 1 << 20

func readLineLimited(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			return nil, fmt.Errorf("mcp frame exceeds %d bytes", limit)
		}
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

func runMCP(in io.Reader, out io.Writer, b broker) error {
	s := &mcpServer{b: b}
	reader := bufio.NewReaderSize(in, 64<<10)
	encoder := json.NewEncoder(out)
	for {
		line, err := readLineLimited(reader, maxMCPFrameBytes)
		if len(bytes.TrimSpace(line)) > 0 {
			if resp := s.handle(line); resp != nil {
				if encErr := encoder.Encode(resp); encErr != nil {
					return encErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (s *mcpServer) handle(line []byte) *rpcResponse {
	invalid := func(code int, message string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{code, message}}
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		if !json.Valid(line) {
			return invalid(-32700, "无法解析 JSON")
		}
		return invalid(-32600, "请求无效")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return invalid(-32600, "请求无效")
	}
	if len(req.ID) == 0 { // 通知不需要回复
		return nil
	}
	if req.ID[0] != '"' && !integerID.Match(req.ID) {
		return invalid(-32600, "请求 ID 必须是字符串或整数")
	}
	reply := func(result any) *rpcResponse { return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result} }
	fail := func(code int, message string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{code, message}}
	}
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		version := mcpProtocols[0]
		for _, v := range mcpProtocols {
			if v == params.ProtocolVersion {
				version = v
			}
		}
		return reply(map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "zv", "version": mcpVersion},
			"instructions":    "先用 list_capabilities 查看可用名称，再用 run_with_secrets 运行命令。密钥不会返回，每次使用需用户在 ZeroVault 中批准。",
		})
	case "ping":
		return reply(map[string]any{})
	case "tools/list":
		return reply(map[string]any{"tools": mcpTools()})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(req.Params, &params) != nil {
			return fail(-32602, "参数无效")
		}
		switch params.Name {
		case "list_capabilities":
			return reply(s.listCapabilities(params.Arguments))
		case "run_with_secrets":
			return reply(s.runWithSecrets(params.Arguments))
		case "http_request":
			return reply(s.httpRequest(params.Arguments))
		}
		return fail(-32602, "未知工具")
	}
	return fail(-32601, "未知方法")
}

func strictDecode(data json.RawMessage, into any) error {
	if len(data) == 0 {
		data = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into)
}

func absoluteDir(path string) (string, error) {
	if path == "" {
		return os.Getwd()
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("cwd 必须是绝对路径")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return "", errors.New("cwd 不是现有目录")
	}
	// Preserve ordinary directory aliases, but resolve links before traversing parents.
	if strings.Contains(path+"/", "/../") {
		return filepath.EvalSymlinks(path)
	}
	return filepath.Clean(path), nil
}

func (s *mcpServer) listCapabilities(arguments json.RawMessage) toolResult {
	var args struct {
		Cwd   string `json:"cwd"`
		Vault string `json:"vault"`
		Set   string `json:"set"`
	}
	if err := strictDecode(arguments, &args); err != nil {
		return textResult("参数无效："+err.Error(), true)
	}
	cwd, err := absoluteDir(args.Cwd)
	if err != nil {
		return textResult(err.Error(), true)
	}
	view, err := describeFor(s.b, cwd, args.Vault, args.Set, "mcp")
	if err != nil {
		return textResult(err.Error(), true)
	}
	data, _ := json.MarshalIndent(view, "", "  ")
	return textResult(string(data), false)
}

func (s *mcpServer) runWithSecrets(arguments json.RawMessage) toolResult {
	var args struct {
		Argv     []string          `json:"argv"`
		Vars     []string          `json:"vars"`
		SSHKey   string            `json:"ssh_key"`
		Cwd      string            `json:"cwd"`
		Map      map[string]string `json:"map"`
		FileVars map[string]string `json:"file_vars"`
		CleanEnv *bool             `json:"clean_env"`
	}
	if err := strictDecode(arguments, &args); err != nil {
		return textResult("参数无效："+err.Error(), true)
	}
	if len(args.Argv) == 0 || args.Cwd == "" {
		return textResult("argv 与 cwd 为必填项，argv 必须是数组", true)
	}
	cwd, err := absoluteDir(args.Cwd)
	if err != nil {
		return textResult(err.Error(), true)
	}
	cfg, err := findProjectConfig(cwd)
	if err != nil {
		return textResult(err.Error(), true)
	}
	if cfg == nil {
		cfg = &projectConfig{}
	}
	plan := runPlan{Argv: args.Argv, Cwd: cwd, Source: "mcp", CleanEnv: true,
		Vault: resolveText(false, "", cfg.Vault, os.Getenv("ZV_VAULT")),
		Set:   resolveText(false, "", cfg.Set, os.Getenv("ZV_SET"))}
	if args.CleanEnv != nil {
		plan.CleanEnv = *args.CleanEnv
	}
	if args.Vars != nil {
		if plan.Vars, err = checkedVars(args.Vars); err != nil {
			return textResult(err.Error(), true)
		}
	} else {
		plan.Vars = cfg.Vars
	}
	var mapped mappings
	for _, src := range sortedKeys(args.Map) {
		if err := mapped.Set(src + "=" + args.Map[src]); err != nil {
			return textResult(err.Error(), true)
		}
	}
	for _, pair := range mapped.pairs {
		if plan.Vars != nil && !containsString(plan.Vars, pair[0]) {
			return textResult(fmt.Sprintf("map 的来源变量 %s 不在 vars 中", pair[0]), true)
		}
	}
	var files fileVars
	for _, env := range sortedKeys(args.FileVars) {
		if err := files.Set(env + "=" + args.FileVars[env]); err != nil {
			return textResult(err.Error(), true)
		}
	}
	plan.FileVars = files.pairs
	plan.setMappings(cfg.Map, mapped)
	switch {
	case args.SSHKey != "":
		if cfg.SSHKeys != nil && !containsString(cfg.SSHKeys, args.SSHKey) {
			return textResult("ssh_key 不在 .zv.toml 声明的 ssh_key 中", true)
		}
		plan.SSHKey = args.SSHKey
		if args.Vars == nil && len(files.pairs) == 0 {
			plan.Set, plan.Vars, plan.Map = "", nil, mappings{}
		}
	}
	prep, err := prepare(s.b, plan)
	if err != nil {
		return textResult(err.Error(), true)
	}
	defer prep.release()
	stdout, stderr := &capBuffer{limit: mcpOutputLimit}, &capBuffer{limit: mcpOutputLimit}
	count, err := runChild(childOptions{Path: prep.path, Argv: prep.argv, Env: prep.env, Dir: cwd, Files: prep.files,
		Redact: prep.secrets, Stdout: stdout, Stderr: stderr, Timeout: mcpRunTimeout})
	exit := 0
	var code exitError
	if errors.As(err, &code) {
		exit, err = int(code), nil
	}
	if err != nil {
		return textResult(err.Error(), true)
	}
	data, _ := json.Marshal(map[string]any{
		"exit_code": exit, "stdout": stdout.buf.String(), "stderr": stderr.buf.String(),
		"truncated": stdout.truncated || stderr.truncated, "redacted_count": count,
	})
	return textResult(string(data), exit != 0)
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
		return textResult("参数无效："+err.Error(), true)
	}
	if args.Service == "" || args.Method == "" || !strings.HasPrefix(args.Path, "/") {
		return textResult("service、method 与以 / 开头的 path 为必填项", true)
	}
	cwd, err := absoluteDir(args.Cwd)
	if err != nil {
		return textResult(err.Error(), true)
	}
	cfg, err := findProjectConfig(cwd)
	if err != nil {
		return textResult(err.Error(), true)
	}
	if cfg == nil {
		cfg = &projectConfig{}
	}
	if cfg.Services != nil && !containsString(cfg.Services, args.Service) {
		return textResult("service 不在 .zv.toml 声明的 services 中", true)
	}
	vault := resolveText(false, "", cfg.Vault, os.Getenv("ZV_VAULT"))
	if vault == "" {
		return textResult("请指定保险箱", true)
	}
	reply, err := s.b.http(request{Version: 1, Vault: vault, Set: "", Argv: []string{}, Cwd: "/", Source: "mcp", Lease: s.b.lease(),
		HTTP: &httpCall{Service: args.Service, Method: args.Method, Path: args.Path, Query: args.Query, Headers: args.Headers, Body: args.Body}})
	if err != nil {
		return textResult(err.Error(), true)
	}
	data, _ := json.Marshal(reply)
	return textResult(string(data), reply.Status >= 400)
}

func checkedVars(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, errors.New("vars 不能为空数组")
	}
	for _, name := range list {
		if !varName.MatchString(name) {
			return nil, fmt.Errorf("无效的变量名：%q", name)
		}
	}
	return parseVars(strings.Join(list, ","))
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
