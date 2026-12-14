//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	mcpVersion  = "0.3.0"
	mcpProtocol = "2025-06-18"
)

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

var stringMap = map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}

// 刻意没有 get_secret：任何工具都不得返回未脱敏的密钥明文。
func mcpTools() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_capabilities",
			"description": "列出配对项目可申请的服务和 SSH 密钥名称。只返回名称，不返回任何密钥值。",
			"inputSchema": objectSchema(map[string]any{
				"cwd":   map[string]any{"type": "string", "description": "项目目录（绝对路径），用于查找 .zv.toml"},
				"vault": map[string]any{"type": "string"},
			}),
		},
		{
			"name":        "run_ssh",
			"description": "用户批准后运行系统 ssh 或 git，仅返回退出状态。禁止环境变量及文件注入。",
			"inputSchema": objectSchema(map[string]any{
				"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 2, "description": "命令及参数数组"},
				"ssh_key": map[string]any{"type": "string", "description": "仅暴露该名称的 SSH 密钥"},
				"cwd":     map[string]any{"type": "string", "description": "工作目录（绝对路径）"},
			}, "argv", "cwd", "ssh_key"),
		},
		{
			"name": "http_request",
			"description": "经 ZeroVault 向已配置的服务发起一次 HTTPS 请求，认证头由 ZeroVault 注入，你拿不到凭证。" +
				"仅限 list_capabilities 中该服务的 allow 列表；默认仅返回状态，用户可选择返回脱敏响应。",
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
	b mcpBroker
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

func runMCP(in io.Reader, out io.Writer, b mcpBroker) error {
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
		return reply(map[string]any{
			"protocolVersion": mcpProtocol,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "zv", "version": mcpVersion},
			"instructions":    "用 list_capabilities 查看项目能力，用 run_ssh 或 http_request 申请操作。",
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
		case "run_ssh":
			return reply(s.runSSH(params.Arguments))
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
