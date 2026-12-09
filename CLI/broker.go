//go:build darwin

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type request struct {
	Version int       `json:"version"`
	Op      string    `json:"op,omitempty"`
	Source  string    `json:"source,omitempty"`
	Lease   string    `json:"lease,omitempty"`
	SSHKey  string    `json:"ssh_key,omitempty"`
	Vault   string    `json:"vault"`
	Set     string    `json:"set"`
	Argv    []string  `json:"argv"`
	Cwd     string    `json:"cwd"`
	Vars    []string  `json:"vars,omitempty"`
	HTTP    *httpCall `json:"http,omitempty"`
}

// httpCall 是 http_request 的调用描述；认证头由服务端注入，这里没有任何凭证。
type httpCall struct {
	Service string            `json:"service"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type httpReply struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"`
	Truncated bool              `json:"truncated"`
	Redacted  int               `json:"redacted"`
}

type serviceView struct {
	Name  string   `json:"name"`
	Base  string   `json:"base"`
	Allow []string `json:"allow"`
}

// capabilities 只含名称与说明，不含任何密钥值。
type capabilities struct {
	Sets []struct {
		Name      string   `json:"name"`
		Variables []string `json:"variables"`
	} `json:"sets"`
	SSHKeys []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"ssh_keys"`
	Services []serviceView `json:"services"`
}

// broker 是与 ZeroVault 本机授权服务的唯一接口；密钥解密、授权与审计都在服务端。
type broker interface {
	describe(request) (*capabilities, error)
	values(request) (map[string]string, error)
	// http 让服务端注入凭证并转发一次受限的 HTTPS 请求，只返回已脱敏的响应。
	http(request) (*httpReply, error)
	// scope 请求一个只暴露指定 SSH 密钥的代理套接字；release 在子进程结束后撤销它。
	scope(request) (socket string, release func(), err error)
	// lease 返回与本进程生命周期绑定的租约标识；无法建立时为空。
	lease() string
}

type socketBroker struct {
	mu      sync.Mutex
	leaseID string
	leaseC  net.Conn
}

func hostEndpoint() (string, error) {
	if endpoint := os.Getenv("ZV_SOCKET"); endpoint != "" {
		return endpoint, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Containers", hostBundleIdentifier, "Data", "zv", "cli.sock"), nil
}

// open 连接并校验服务端，随后发送一帧请求。
func (*socketBroker) open(req request, deadline time.Duration) (*net.UnixConn, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(payload) > 65536 {
		return nil, errors.New("命令过长")
	}
	endpoint, err := hostEndpoint()
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: endpoint, Net: "unix"})
	if err != nil {
		return nil, errors.New("无法连接 ZeroVault，请解锁目标箱并启用本机代理")
	}
	fail := func(err error) (*net.UnixConn, error) { conn.Close(); return nil, err }
	if err = verifyServer(conn); err != nil {
		return fail(err)
	}
	if deadline > 0 {
		if err = conn.SetDeadline(time.Now().Add(deadline)); err != nil {
			return fail(err)
		}
	}
	w := bufio.NewWriter(conn)
	if err = binary.Write(w, binary.BigEndian, uint32(len(payload))); err != nil {
		return fail(err)
	}
	if _, err = w.Write(payload); err != nil {
		return fail(err)
	}
	if err = w.Flush(); err != nil {
		return fail(err)
	}
	return conn, nil
}

func readFrame(conn net.Conn) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, errors.New("请求未获授权")
	}
	if size == 0 || size > 1024*1024 {
		return nil, errors.New("响应无效")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (b *socketBroker) roundTrip(req request) ([]byte, error) {
	conn, err := b.open(req, 150*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return readFrame(conn)
}

func (b *socketBroker) describe(req request) (*capabilities, error) {
	req.Op = "describe"
	data, err := b.roundTrip(req)
	if err != nil {
		return nil, err
	}
	var caps capabilities
	if json.Unmarshal(data, &caps) != nil || (caps.Sets == nil && caps.SSHKeys == nil) {
		return nil, errors.New("请求未获授权")
	}
	return &caps, nil
}

func (b *socketBroker) http(req request) (*httpReply, error) {
	req.Op = "http"
	data, err := b.roundTrip(req)
	if err != nil {
		return nil, err
	}
	var reply httpReply
	if json.Unmarshal(data, &reply) != nil || reply.Status == 0 {
		return nil, errors.New("请求未获授权")
	}
	return &reply, nil
}

func (b *socketBroker) values(req request) (map[string]string, error) {
	req.Op = "run"
	data, err := b.roundTrip(req)
	if err != nil {
		return nil, err
	}
	var response struct {
		Values map[string]string `json:"values"`
	}
	if json.Unmarshal(data, &response) != nil || len(response.Values) == 0 {
		return nil, errors.New("请求未获授权")
	}
	for k := range response.Values {
		if req.Vars != nil && !containsString(req.Vars, k) {
			return nil, errors.New("响应包含未请求的变量")
		}
	}
	return response.Values, nil
}

func (b *socketBroker) scope(req request) (string, func(), error) {
	req.Op = "ssh"
	conn, err := b.open(req, 150*time.Second)
	if err != nil {
		return "", nil, err
	}
	data, err := readFrame(conn)
	if err != nil {
		conn.Close()
		return "", nil, err
	}
	var response struct {
		Socket string `json:"socket"`
	}
	if json.Unmarshal(data, &response) != nil || !filepath.IsAbs(response.Socket) {
		conn.Close()
		return "", nil, errors.New("请求未获授权")
	}
	_ = conn.SetDeadline(time.Time{})
	// 服务端在连接关闭时撤销该套接字。
	return response.Socket, func() { conn.Close() }, nil
}

func (b *socketBroker) lease() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.leaseC != nil {
		return b.leaseID
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	h := hex.EncodeToString(raw[:])
	id := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	conn, err := b.open(request{Version: 1, Op: "lease", Source: "mcp", Lease: id, Argv: []string{}, Cwd: "/"}, 10*time.Second)
	if err != nil {
		return ""
	}
	if _, err = readFrame(conn); err != nil {
		conn.Close()
		return ""
	}
	_ = conn.SetDeadline(time.Time{})
	b.leaseID, b.leaseC = id, conn
	go func() {
		var one [1]byte
		_, _ = conn.Read(one[:]) // 服务端断开后下一次请求会重建租约
		b.mu.Lock()
		if b.leaseC == conn {
			b.leaseC, b.leaseID = nil, ""
		}
		b.mu.Unlock()
		conn.Close()
	}()
	return id
}
