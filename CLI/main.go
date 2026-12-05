//go:build darwin

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var hostBundleIdentifier = "com.agol586.zerovault"

const usage = "用法：zv run --vault 箱名 --set 变量集 -- 命令 [参数]"

type request struct {
	Version int      `json:"version"`
	Vault   string   `json:"vault"`
	Set     string   `json:"set"`
	Argv    []string `json:"argv"`
	Cwd     string   `json:"cwd"`
}

func printUsage(output io.Writer) error {
	_, err := fmt.Fprintln(output, usage+"\n也可以用 ZV_VAULT 和 ZV_SET 指定箱名和变量集。")
	return err
}

func run(args []string, output io.Writer) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return printUsage(output)
	}
	if len(args) < 1 || args[0] != "run" {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	vault := flags.String("vault", os.Getenv("ZV_VAULT"), "目标保险箱")
	set := flags.String("set", os.Getenv("ZV_SET"), "环境变量集")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return printUsage(output)
		}
		return err
	}
	argv := flags.Args()
	if *vault == "" || *set == "" || len(argv) == 0 {
		return errors.New("请指定保险箱、变量集与命令")
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	target, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !target.Mode().IsRegular() {
		return errors.New("所选命令不是普通文件")
	}
	argv[0] = path
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(request{1, *vault, *set, argv, cwd})
	if err != nil {
		return err
	}
	endpoint := os.Getenv("ZV_SOCKET")
	if endpoint == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		endpoint = filepath.Join(home, "Library", "Containers", hostBundleIdentifier, "Data", "zv", "cli.sock")
	}
	addr := &net.UnixAddr{Name: endpoint, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return errors.New("无法连接 ZeroVault，请解锁目标箱并启用本机代理")
	}
	defer conn.Close()
	if err = verifyServer(conn); err != nil {
		return err
	}
	if err = conn.SetDeadline(time.Now().Add(50 * time.Second)); err != nil {
		return err
	}
	if len(payload) > 65536 {
		return errors.New("命令过长")
	}
	w := bufio.NewWriter(conn)
	if err = binary.Write(w, binary.BigEndian, uint32(len(payload))); err != nil {
		return err
	}
	if _, err = w.Write(payload); err != nil {
		return err
	}
	if err = w.Flush(); err != nil {
		return err
	}
	var size uint32
	if err = binary.Read(conn, binary.BigEndian, &size); err != nil {
		return errors.New("请求未获授权")
	}
	if size == 0 || size > 1024*1024 {
		return errors.New("响应无效")
	}
	data := make([]byte, size)
	if _, err = io.ReadFull(conn, data); err != nil {
		return err
	}
	var response struct {
		Values map[string]string `json:"values"`
	}
	if json.Unmarshal(data, &response) != nil || len(response.Values) == 0 {
		return errors.New("请求未获授权")
	}
	conn.Close()
	env := make([]string, 0, len(os.Environ())+len(response.Values))
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(pair, "=")
		if _, found := response.Values[key]; !found {
			env = append(env, pair)
		}
	}
	for k, v := range response.Values {
		env = append(env, k+"="+v)
	}
	if err = verifyExecutable(path, target); err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}

func verifyExecutable(path string, approved os.FileInfo) error {
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(approved, current) || approved.Size() != current.Size() ||
		approved.Mode() != current.Mode() || !approved.ModTime().Equal(current.ModTime()) {
		return errors.New("命令文件在授权期间发生变化，请重新发起请求")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
