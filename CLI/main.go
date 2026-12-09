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
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var hostBundleIdentifier = "com.agol586.zerovault"

const usage = "用法：zv run --vault 箱名 --set 变量集 [--vars A,B] [--map SRC=DST] [--clean-env] [--redact] -- 命令 [参数]"

type request struct {
	Version int      `json:"version"`
	Vault   string   `json:"vault"`
	Set     string   `json:"set"`
	Argv    []string `json:"argv"`
	Cwd     string   `json:"cwd"`
	Vars    []string `json:"vars,omitempty"`
}

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// 子进程默认保留的基础环境；--clean-env 之外的变量均被丢弃。
var baseEnv = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ"}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("子进程退出码 %d", int(e)) }

type mappings struct {
	pairs [][2]string
}

func (m *mappings) String() string { return "" }

func (m *mappings) Set(value string) error {
	for _, item := range strings.Split(value, ",") {
		src, dst, ok := strings.Cut(item, "=")
		if !ok || !varName.MatchString(src) || !varName.MatchString(dst) {
			return fmt.Errorf("无效的 --map：%q，应为 SRC=DST", item)
		}
		m.pairs = append(m.pairs, [2]string{src, dst})
	}
	return nil
}

func parseVars(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var names []string
	for _, name := range strings.Split(value, ",") {
		if !varName.MatchString(name) {
			return nil, fmt.Errorf("无效的变量名：%q", name)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, nil
}

// applyMap 重命名已授权的变量，不会覆盖其他已授权变量。
func applyMap(values map[string]string, m mappings) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for k, v := range values {
		out[k] = v
	}
	for _, pair := range m.pairs {
		v, ok := out[pair[0]]
		if !ok {
			return nil, fmt.Errorf("--map 的来源变量 %s 未被授权注入", pair[0])
		}
		if pair[0] == pair[1] {
			continue
		}
		if _, exists := out[pair[1]]; exists {
			return nil, fmt.Errorf("--map 的目标变量 %s 已存在", pair[1])
		}
		delete(out, pair[0])
		out[pair[1]] = v
	}
	return out, nil
}

func buildEnv(current []string, values map[string]string, clean bool) []string {
	keep := map[string]bool{}
	for _, name := range baseEnv {
		keep[name] = true
	}
	env := make([]string, 0, len(current)+len(values))
	for _, pair := range current {
		key, _, _ := strings.Cut(pair, "=")
		if _, found := values[key]; found || (clean && !keep[key]) {
			continue
		}
		env = append(env, pair)
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+values[k])
	}
	return env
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
	varsFlag := flags.String("vars", "", "仅注入的变量子集，逗号分隔")
	redact := flags.Bool("redact", false, "脱敏子进程输出中的注入密钥")
	cleanEnv := flags.Bool("clean-env", false, "仅保留基础环境与授权变量")
	var mapped mappings
	flags.Var(&mapped, "map", "变量名重映射 SRC=DST")
	vault := flags.String("vault", os.Getenv("ZV_VAULT"), "目标保险箱")
	set := flags.String("set", os.Getenv("ZV_SET"), "环境变量集")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return printUsage(output)
		}
		return err
	}
	vars, err := parseVars(*varsFlag)
	if err != nil {
		return err
	}
	for _, pair := range mapped.pairs {
		if vars != nil && !containsString(vars, pair[0]) {
			return fmt.Errorf("--map 的来源变量 %s 不在 --vars 中", pair[0])
		}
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
	payload, err := json.Marshal(request{Version: 1, Vault: *vault, Set: *set, Argv: argv, Cwd: cwd, Vars: vars})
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
	if err = conn.SetDeadline(time.Now().Add(150 * time.Second)); err != nil {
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
	for k := range response.Values {
		if vars != nil && !containsString(vars, k) {
			return errors.New("响应包含未请求的变量")
		}
	}
	values, err := applyMap(response.Values, mapped)
	if err != nil {
		return err
	}
	env := buildEnv(os.Environ(), values, *cleanEnv)
	if err = verifyExecutable(path, target); err != nil {
		return err
	}
	if *redact {
		return runRedacted(path, argv, env, values)
	}
	return syscall.Exec(path, argv, env)
}

func containsString(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

func runRedacted(path string, argv, env []string, values map[string]string) error {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Env = env
	cmd.Stdin = os.Stdin
	stdout, stderr := newRedactor(os.Stdout, values), newRedactor(os.Stderr, values)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range signals {
			_ = cmd.Process.Signal(sig)
		}
	}()
	err := cmd.Wait()
	signal.Stop(signals)
	close(signals)
	flushErr := errors.Join(stdout.Flush(), stderr.Flush())
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return exitError(128 + int(status.Signal()))
			}
			return exitError(exit.ExitCode())
		}
		return err
	}
	return flushErr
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
		var code exitError
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
