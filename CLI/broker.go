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

const localProtocol = 2

type mcpProject struct {
	DirectoryID string   `json:"directoryID"`
	Services    []string `json:"services"`
	Keys        []string `json:"keys"`
}

type request struct {
	Project *mcpProject `json:"project,omitempty"`
	Version int         `json:"version"`
	Op      string      `json:"op"`
	Source  string      `json:"source"`
	Lease   string      `json:"lease,omitempty"`
	SSHKey  string      `json:"ssh_key,omitempty"`
	Vault   string      `json:"vault"`
	Set     string      `json:"set"`
	Argv    []string    `json:"argv"`
	Cwd     string      `json:"cwd"`
	Vars    []string    `json:"vars,omitempty"`
	HTTP    *httpCall   `json:"http,omitempty"`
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

type localBroker interface {
	describe(request) (*capabilities, error)
	scope(request) (sshScope, error)
}

type broker interface {
	localBroker
	values(request) (map[string]string, error)
}

// MCP cannot retrieve environment values.
type mcpBroker interface {
	localBroker
	http(request) (*httpReply, error)
	lease(request) string
	activeLease(string) bool
}

func newSocketBroker() *socketBroker { return &socketBroker{open: openSocket} }

type socketBroker struct {
	open    func(request, time.Duration) (net.Conn, error)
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

// openSocket 连接并校验服务端，随后发送一帧请求。
func openSocket(req request, deadline time.Duration) (net.Conn, error) {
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
	fail := func(err error) (net.Conn, error) { conn.Close(); return nil, err }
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
	return readLimitedFrame(conn, 1<<20)
}

func readLimitedFrame(conn net.Conn, limit uint32) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, errors.New("请求未获授权")
	}
	if size == 0 || size > limit {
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
	if req.Op == "http" {
		// Swift bounds the raw body to 1 MiB. A JSON escape can occupy six bytes.
		return readLimitedFrame(conn, 7<<20)
	}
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

type sshScope struct {
	socket  string
	release func()
	revoked <-chan struct{}
}

func (b *socketBroker) scope(req request) (sshScope, error) {
	req.Op = "ssh"
	conn, err := b.open(req, 150*time.Second)
	if err != nil {
		return sshScope{}, err
	}
	data, err := readFrame(conn)
	if err != nil {
		conn.Close()
		return sshScope{}, err
	}
	var response struct {
		Socket string `json:"socket"`
	}
	if json.Unmarshal(data, &response) != nil || !filepath.IsAbs(response.Socket) {
		conn.Close()
		return sshScope{}, errors.New("请求未获授权")
	}
	_ = conn.SetDeadline(time.Time{})
	// 服务端在连接关闭时撤销该套接字。
	scope := sshScope{socket: response.Socket, release: func() { conn.Close() }}
	if req.Source == "mcp" {
		revoked := make(chan struct{})
		scope.revoked = revoked
		go func() {
			defer close(revoked)
			var buf [1]byte
			_, _ = conn.Read(buf[:])
		}()
	}
	return scope, nil
}

func (b *socketBroker) activeLease(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.leaseC != nil && id == b.leaseID
}

func (b *socketBroker) lease(req request) string {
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
	// Unlock and pairing each have a 45s prompt. Only cache an approved lease.
	// The operation then starts on its own socket with a fresh deadline.
	req.Lease = id
	conn, err := b.open(req, 2*time.Minute)
	if err != nil {
		return ""
	}
	data, err := readFrame(conn)
	var ack struct {
		OK      bool
		Version int
	}
	if err != nil || json.Unmarshal(data, &ack) != nil || !ack.OK || ack.Version != localProtocol {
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
