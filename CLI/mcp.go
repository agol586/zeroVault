//go:build darwin

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"unicode/utf8"
)

const mcpProtocol = "2025-06-18"

var integerID = regexp.MustCompile(`^-?[0-9]+$`)

// The envelope has already validated the JSON. Compare IDs by type and
// value, while preserving the original token for the response.
func rpcID(raw json.RawMessage) string {
	if integerID.Match(raw) {
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil {
			// Out-of-range JSON integers already have unique decimal spellings.
			return string(raw)
		}
		return strconv.FormatInt(n, 10)
	}
	var id string
	if len(raw) > 0 && raw[0] == '"' && decodeWire(raw, &id) == nil {
		return "s:" + id
	}
	return ""
}

type rpcRequest struct {
	key     string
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
	current func() bool         // Local delivery check. Never part of the wire result.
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

const mcpInstructions = "同一项目和保险箱内，优先复用当前 ZeroVault MCP 连接，保持项目目录 cwd 一致。" +
	"已知所需能力时直接调用 http_request 或 run_ssh，无需重复调用 list_capabilities。" +
	"切换项目或保险箱时重新配对。用户拒绝、取消或撤权后不要自动重试。"

// 刻意没有 get_secret：任何工具都不得返回未脱敏的密钥明文。
func mcpTools() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_capabilities",
			"description": "列出项目的服务名、地址、请求规则和 SSH 密钥名，不返回凭证值。优先沿用当前连接的清单，仅在未知或需要刷新时查询。",
			"inputSchema": objectSchema(map[string]any{
				"cwd":   map[string]any{"type": "string", "minLength": 1, "description": "项目目录（绝对路径），用于查找 .zv.toml"},
				"vault": map[string]any{"type": "string", "minLength": 1},
			}),
		},
		{
			"name":        "run_ssh",
			"description": "沿用当前项目的 MCP 连接和 cwd 运行系统 ssh 或 git。每条命令单独审批，仅返回退出状态。禁止环境变量及文件注入。",
			"inputSchema": objectSchema(map[string]any{
				"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 2, "description": "命令及参数数组"},
				"ssh_key": map[string]any{"type": "string", "description": "仅暴露该名称的 SSH 密钥"},
				"cwd":     map[string]any{"type": "string", "minLength": 1, "description": "工作目录（绝对路径）"},
			}, "argv", "cwd", "ssh_key"),
		},
		{
			"name": "http_request",
			"description": "沿用当前项目的 MCP 连接和 cwd，按服务的 allow 规则发起 HTTPS 请求。ZeroVault 注入认证头并判断能否复用读取授权。" +
				"保留实际需要的请求参数。默认仅返回状态，用户可允许返回脱敏响应。",
			"inputSchema": objectSchema(map[string]any{
				"service": map[string]any{"type": "string", "description": "list_capabilities 返回的服务名"},
				"method":  map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}},
				"path":    map[string]any{"type": "string", "description": "以 / 开头的路径，不含查询串"},
				"query":   stringMap,
				"headers": stringMap,
				"body":    map[string]any{"type": "string"},
				"cwd":     map[string]any{"type": "string", "minLength": 1, "description": "项目目录（绝对路径），用于读取 .zv.toml"},
			}, "service", "method", "path"),
		},
	}
}

type mcpServer struct {
	ctx    context.Context
	b      mcpBroker
	queued bool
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

func decodeRPC(line []byte, req *rpcRequest) *rpcResponse {
	invalid := func(code int, message string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{code, message}}
	}
	if decodeWire(line, req) != nil {
		// Never dispatch a partially decoded frame. Inspect only its envelope
		// to classify protocol errors and avoid replying to notifications.
		*req = rpcRequest{}
		if !utf8.Valid(line) || !json.Valid(line) {
			return invalid(-32700, "无法解析 JSON")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(line, &fields) == nil && fields["id"] == nil && fields["method"] != nil {
			return nil
		}
		return invalid(-32600, "请求无效")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return invalid(-32600, "请求无效")
	}
	if len(req.ID) == 0 { // 通知不需要回复
		return nil
	}
	req.key = rpcID(req.ID)
	if req.key == "" {
		return invalid(-32600, "请求 ID 必须是字符串或整数")
	}
	return nil
}

func (s *mcpServer) handle(req rpcRequest) *rpcResponse {
	reply := func(result any) *rpcResponse { return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result} }
	fail := func(code int, message string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{code, message}}
	}
	switch req.Method {
	case "initialize":
		return reply(map[string]any{
			"protocolVersion": mcpProtocol,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "zv", "version": hostVersion},
			"instructions":    mcpInstructions,
		})
	case "ping":
		return reply(map[string]any{})
	case "tools/list":
		return reply(map[string]any{"tools": mcpTools()})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      json.RawMessage `json:"_meta"`
		}
		if decodeWire(req.Params, &params) != nil {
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
