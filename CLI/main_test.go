//go:build darwin

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestRejectsMissingScopeAndUnverifiedSocket(t *testing.T) {
	t.Setenv("ZV_VAULT", "")
	t.Setenv("ZV_SET", "")
	for _, args := range [][]string{nil, {"run", "--", "/usr/bin/true"}, {"run", "--vault", "fixture", "--set", "dev", "--"}} {
		if run(args) == nil {
			t.Fatal("accepted incomplete request")
		}
	}
	dir, err := os.MkdirTemp("/private/tmp", "zv-go-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "cli")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("ZV_SOCKET", socket)
	received := make(chan int, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			received <- -1
			return
		}
		defer conn.Close()
		var b [1]byte
		n, _ := conn.Read(b[:])
		received <- n
	}()
	if run([]string{"run", "--vault", "fixture", "--set", "dev", "--", "/usr/bin/true"}) == nil {
		t.Fatal("accepted unauthenticated host")
	}
	if n := <-received; n != 0 {
		t.Fatalf("sent bytes before verifying peer: %d", n)
	}
}

func TestVerifyExecutableRejectsChangedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "command")
	if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	approved, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyExecutable(path, approved); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("longer fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = verifyExecutable(path, approved); err == nil {
		t.Fatal("accepted a changed executable")
	}
}
