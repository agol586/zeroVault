//go:build darwin

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const localProtocol = 6

type mcpProject struct {
	DirectoryID string   `json:"directoryID"`
	Services    []string `json:"services"`
	Keys        []string `json:"keys"`
	// Local checks only. The wire request carries the resolved vault.
	configPath, declaredVault string
}

// Names only. The host resolves whole-set requests before asking for approval.
type environmentDelivery struct {
	Renames map[string]string `json:"renames"` // source -> environment name
	Files   map[string]string `json:"files"`   // descriptor variable -> source
	Clean   bool              `json:"clean"`
}

type request struct {
	ctx         context.Context      // local cancellation only, never serialized
	Delivery    *environmentDelivery `json:"delivery,omitzero"`
	DirectoryID string               `json:"directoryID,omitempty"`
	Redact      bool                 `json:"redact,omitzero"`
	Project     *mcpProject          `json:"project,omitzero"`
	Version     int                  `json:"version"`
	Op          string               `json:"op"`
	Source      string               `json:"source"`
	Lease       string               `json:"lease,omitempty"`
	SSHKey      string               `json:"ssh_key,omitempty"`
	Vault       string               `json:"vault"`
	Set         string               `json:"set"`
	Argv        []string             `json:"argv"`
	Cwd         string               `json:"cwd"`
	// Only omission without pipes selects the entire set. Preserve explicit [].
	Vars []string  `json:"vars,omitzero"`
	HTTP *httpCall `json:"http,omitzero"`
}

// httpCall 是 http_request 的调用描述；认证头由服务端注入，这里没有任何凭证。
type httpCall struct {
	Service string            `json:"service"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	// An explicitly empty body still disqualifies a GET or HEAD from reuse.
	Body *string `json:"body,omitzero"`
}

type httpReply struct {
	Status        int               `json:"status"`
	Headers       map[string]string `json:"headers"`
	Body          *string           `json:"body"`
	Truncated     *bool             `json:"truncated"`
	Redacted      *int              `json:"redacted"`
	returnsOutput bool
}

type serviceView struct {
	Name  string   `json:"name"`
	Base  string   `json:"base"`
	Allow []string `json:"allow"`
}

type capabilityName struct {
	Name string `json:"name"`
}

// Only paired MCP requests include service origins and rules.
type capabilities struct {
	Sets []struct {
		Name      string   `json:"name"`
		Variables []string `json:"variables"`
	} `json:"sets"`
	SSHKeys  []capabilityName `json:"ssh_keys"`
	Services []serviceView    `json:"services"`
}

func validSourceName(name string) bool {
	return varName.MatchString(name) && !strings.HasPrefix(name, "ZV_HTTP_")
}

func (caps capabilities) valid(paired bool) bool {
	if caps.Sets == nil || caps.SSHKeys == nil || caps.Services == nil || paired && len(caps.Sets) != 0 {
		return false
	}
	for _, set := range caps.Sets {
		if !validScopeName(set.Name) || len(set.Variables) == 0 {
			return false
		}
		for _, name := range set.Variables {
			if !validSourceName(name) {
				return false
			}
		}
	}
	for _, key := range caps.SSHKeys {
		if !validScopeName(key.Name) {
			return false
		}
	}
	for _, service := range caps.Services {
		if !validScopeName(service.Name) || paired && (service.Base == "" || len(service.Allow) == 0) ||
			!paired && (service.Base != "" || service.Allow != nil) {
			return false
		}
	}
	return true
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
	currentLease() string
}

func newSocketBroker() *socketBroker { return &socketBroker{open: openSocket} }

type socketBroker struct {
	open          func(request, time.Duration) (net.Conn, error)
	mu            sync.Mutex
	leaseID       string
	leaseC        net.Conn
	returnsOutput bool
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
	payload, err := req.encode()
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
	w := bufio.NewWriterSize(conn, len(payload)+4)
	if err = binary.Write(w, binary.BigEndian, uint32(len(payload))); err != nil {
		return fail(err)
	}
	if _, err = w.Write(payload); err != nil {
		return fail(err)
	}
	if req.ctx != nil && req.ctx.Err() != nil {
		return fail(req.ctx.Err())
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

// Half-close on cancellation so the host can dismiss its pending approval
// before EOF releases the next tool. Bound the wait if the host stalls.
// Detach an acknowledged pairing so later calls can still use it.
func (b *socketBroker) openCall(req request, timeout time.Duration) (net.Conn, func() bool, error) {
	if req.ctx != nil && req.ctx.Err() != nil {
		return nil, nil, req.ctx.Err()
	}
	conn, err := b.open(req, timeout)
	if err != nil {
		return nil, nil, err
	}
	if req.ctx == nil {
		return conn, func() bool { return true }, nil
	}
	return conn, context.AfterFunc(req.ctx, func() {
		if socket, ok := conn.(*net.UnixConn); ok &&
			socket.SetReadDeadline(time.Now().Add(time.Second)) == nil && socket.CloseWrite() == nil {
			return
		}
		conn.Close()
	}), nil
}

func (b *socketBroker) roundTrip(req request) ([]byte, error) {
	conn, detach, err := b.openCall(req, 150*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer detach()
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
	if decodeWire(data, &caps) != nil || !caps.valid(req.Source == "mcp") {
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
	b.mu.Lock()
	active := b.leaseC != nil && b.leaseID == req.Lease
	output := b.returnsOutput
	b.mu.Unlock()
	if !active {
		return nil, errors.New("请求未获授权")
	}
	return decodeHTTPReply(data, output)
}

func decodeHTTPReply(data []byte, output bool) (*httpReply, error) {
	refused := errors.New("请求未获授权")
	var reply httpReply
	if output {
		if decodeWire(data, &reply) != nil || reply.Headers == nil || reply.Body == nil ||
			reply.Truncated == nil || reply.Redacted == nil || *reply.Redacted < 0 {
			return nil, refused
		}
		for name := range reply.Headers {
			switch strings.ToLower(name) {
			case "content-type", "retry-after":
			default:
				return nil, refused
			}
		}
		reply.returnsOutput = true
	} else {
		var status struct {
			Status int `json:"status"`
		}
		if decodeWire(data, &status) != nil {
			return nil, refused
		}
		reply.Status = status.Status
	}
	if reply.Status < 200 || reply.Status > 599 {
		return nil, refused
	}
	return &reply, nil
}

func (b *socketBroker) values(req request) (map[string]string, error) {
	req.Op = "run"
	data, err := b.roundTrip(req)
	if err != nil {
		return nil, err
	}
	return req.decodeValues(data)
}

// The host returns source names. File inputs can overlap ordinary ones or be
// the only requested values. Only an omitted selection without pipes means all.
func (req request) decodeValues(data []byte) (map[string]string, error) {
	refused := errors.New("请求未获授权或返回的变量与申请不符")
	if req.Delivery == nil {
		return nil, refused
	}
	expected := make(map[string]bool)
	for _, name := range req.Vars {
		expected[name] = true
	}
	for _, name := range req.Delivery.Files {
		expected[name] = true
	}
	whole := req.Vars == nil && len(req.Delivery.Files) == 0

	var response struct {
		Values map[string]string `json:"values"`
	}
	if decodeWire(data, &response) != nil || len(response.Values) == 0 || (!whole && len(response.Values) != len(expected)) {
		return nil, refused
	}
	for name, value := range response.Values {
		if !validSourceName(name) || (!whole && !expected[name]) || strings.IndexByte(value, 0) >= 0 {
			return nil, refused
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
	conn, detach, err := b.openCall(req, 150*time.Second)
	if err != nil {
		return sshScope{}, err
	}
	data, err := readFrame(conn)
	if err != nil {
		detach()
		conn.Close()
		return sshScope{}, err
	}
	var response struct {
		Socket string `json:"socket"`
	}
	if decodeWire(data, &response) != nil || !filepath.IsAbs(response.Socket) {
		detach()
		conn.Close()
		return sshScope{}, errors.New("请求未获授权")
	}
	_ = conn.SetDeadline(time.Time{})
	// 服务端在连接关闭时撤销该套接字。
	scope := sshScope{socket: response.Socket, release: func() { detach(); conn.Close() }}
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

func (b *socketBroker) currentLease() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.leaseID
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
	conn, detach, err := b.openCall(req, 2*time.Minute)
	if err != nil {
		return ""
	}
	data, err := readFrame(conn)
	var ack struct {
		OK            bool  `json:"ok"`
		Version       int   `json:"version"`
		ReturnsOutput *bool `json:"returnsOutput"`
	}
	if !detach() || err != nil || decodeWire(data, &ack) != nil || !ack.OK || ack.Version != localProtocol || ack.ReturnsOutput == nil {
		conn.Close()
		return ""
	}
	_ = conn.SetDeadline(time.Time{})
	b.leaseID, b.leaseC, b.returnsOutput = id, conn, *ack.ReturnsOutput
	go func() {
		var one [1]byte
		_, _ = conn.Read(one[:]) // 服务端断开后下一次请求会重建租约
		b.mu.Lock()
		if b.leaseC == conn {
			b.leaseC, b.leaseID, b.returnsOutput = nil, "", false
		}
		b.mu.Unlock()
		conn.Close()
	}()
	return id
}
