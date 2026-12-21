//go:build darwin

package main

import (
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

const localProtocol = 7

type mcpProject struct {
	DirectoryID string              `json:"directoryID"`
	Services    []string            `json:"services"`
	Keys        []string            `json:"keys"`
	Credentials map[string][]string `json:"credentials,omitempty"`
	Clean       bool                `json:"clean,omitzero"`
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
	Execution   *executionScope      `json:"execution,omitzero"`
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
	Vars []string `json:"vars,omitzero"`
}

type serviceView struct {
	Name  string   `json:"name"`
	Base  string   `json:"base"`
	Allow []string `json:"allow"`
}

type capabilityName struct {
	Name string `json:"name"`
}

// Only ordinary CLI queries can include variable names and HTTP service names.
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
	if caps.Sets == nil || caps.SSHKeys == nil || caps.Services == nil || paired && len(caps.Services) != 0 {
		return false
	}
	for _, set := range caps.Sets {
		if !validScopeName(set.Name) || set.Variables == nil || paired != (len(set.Variables) == 0) {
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
		if !validScopeName(service.Name) || service.Base != "" || service.Allow != nil {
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
	values(request) (*cliDelivery, error)
}

// MCP cannot retrieve environment values.
type mcpBroker interface {
	localBroker
	lease(request) string
	acceptsProject(request, projectSnapshot) bool
	currentLease() string
	execute(request) ([]byte, error)
}

func newSocketBroker() *socketBroker { return &socketBroker{open: openSocket} }

type socketBroker struct {
	open    func(request, time.Duration) (net.Conn, error)
	mu      sync.Mutex
	leaseID string
	leaseC  net.Conn
	bound   request // Only the approved directory, vault and project declaration.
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
	defer clear(payload)
	limit := 65536
	if req.Op == "execute" {
		limit = maxExecutionRequest
	}
	if len(payload) > limit {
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
	if req.ctx != nil && req.ctx.Err() != nil {
		return fail(req.ctx.Err())
	}
	if err = sendFrame(conn, payload); err != nil {
		return fail(err)
	}
	return conn, nil
}

func sendFrame(w io.Writer, payload []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(payload))); err != nil {
		return err
	}
	n, err := w.Write(payload)
	if err == nil && n != len(payload) {
		return io.ErrShortWrite
	}
	return err
}

func readFrame(conn io.Reader) ([]byte, error) {
	return readLimitedFrame(conn, 1<<20)
}

func readLimitedFrame(conn io.Reader, limit uint32) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, errors.New("请求未获授权")
	}
	if size == 0 || size > limit {
		return nil, errors.New("响应无效")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		clear(data)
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

func (b *socketBroker) execute(req request) ([]byte, error) {
	if req.Op != "execute" || req.Execution == nil || req.Source != "mcp" || req.Lease == "" || req.Lease != b.currentLease() {
		return nil, errors.New("执行申请无效")
	}
	return launchExecutor(req)
}

func (b *socketBroker) roundTrip(req request) ([]byte, error) {
	conn, detach, err := b.openCall(req, 150*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer detach()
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

type cliDelivery struct {
	Values  map[string]string `json:"values"`
	Socket  string            `json:"socket"`
	release func()
}

func (b *socketBroker) values(req request) (*cliDelivery, error) {
	req.Op = "run"
	conn, detach, err := b.openCall(req, 150*time.Second)
	if err != nil {
		return nil, err
	}
	closeCall := func() { detach(); conn.Close() }
	data, err := readFrame(conn)
	if err != nil {
		closeCall()
		return nil, err
	}
	defer clear(data)
	reply, err := req.decodeValues(data)
	if err != nil {
		closeCall()
		return nil, err
	}
	if req.SSHKey == "" {
		closeCall()
		reply.release = func() {}
	} else {
		_ = conn.SetDeadline(time.Time{})
		reply.release = closeCall
	}
	return reply, nil
}

// The host returns source names. File inputs can overlap ordinary ones or be
// the only requested values. Only an omitted selection without pipes means all.
func (req request) decodeValues(data []byte) (*cliDelivery, error) {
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

	var response cliDelivery
	if decodeWire(data, &response) != nil || len(response.Values) == 0 || (!whole && len(response.Values) != len(expected)) {
		return nil, refused
	}
	for name, value := range response.Values {
		if !validSourceName(name) || (!whole && !expected[name]) || strings.IndexByte(value, 0) >= 0 {
			return nil, refused
		}
	}
	if req.SSHKey != "" && !filepath.IsAbs(response.Socket) || req.SSHKey == "" && response.Socket != "" {
		return nil, refused
	}
	return &response, nil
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

// Check queued calls too. A different caller-supplied cwd or vault cannot
// borrow an existing lease. A changed declaration invalidates the original
// lease even if the file is subsequently restored.
func (b *socketBroker) acceptsProject(req request, cfg projectSnapshot) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if req.Lease != "" && req.Lease != b.leaseID {
		return false
	}
	if b.leaseC == nil {
		return true
	}
	if req.Cwd != b.bound.Cwd {
		return false
	}
	if !cfg.matchesMCP(b.bound.Project) {
		b.leaseC.Close()
		b.leaseC, b.leaseID, b.bound = nil, "", request{}
		return false
	}
	return req.Vault == b.bound.Vault && req.Project.Clean == b.bound.Project.Clean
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
	// Unlock and pairing share a two-minute deadline. Only cache an approved lease.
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
	if !detach() || err != nil || decodeWire(data, &ack) != nil || !ack.OK || ack.Version != localProtocol || ack.ReturnsOutput == nil || *ack.ReturnsOutput {
		conn.Close()
		return ""
	}
	_ = conn.SetDeadline(time.Time{})
	b.leaseID, b.leaseC = id, conn
	b.bound = request{Cwd: req.Cwd, Vault: req.Vault, Project: req.Project}
	go func() {
		var one [1]byte
		_, _ = conn.Read(one[:]) // 服务端断开后下一次请求会重建租约
		b.mu.Lock()
		if b.leaseC == conn {
			b.leaseC, b.leaseID, b.bound = nil, "", request{}
		}
		b.mu.Unlock()
		conn.Close()
	}()
	return id
}
