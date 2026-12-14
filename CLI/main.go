//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

var hostBundleIdentifier = "agol586.zerovault"

const usage = "用法：zv run --vault 箱名 --set 变量集 [--vars A,B] [--map SRC=DST] [--file-var ENV=KEY] [--ssh-key 名称] [--clean-env] [--redact] -- 命令 [参数]\n      zv vars --names-only [--vault 箱名] [--set 变量集]\n      zv ssh [--vault 箱名] --key 密钥名 [--] [SSH 选项] 目标 [命令]\n      zv doctor\n      zv mcp"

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
	_, err := fmt.Fprintln(output, usage+"\n也可以用 ZV_VAULT 和 ZV_SET 或仓库内的 .zv.toml 指定箱名和变量集。")
	return err
}

type fileVars struct {
	pairs [][2]string // ENV_NAME, KEY_NAME
}

func (f *fileVars) String() string { return "" }

func (f *fileVars) Set(value string) error {
	env, key, ok := strings.Cut(value, "=")
	if !ok || !varName.MatchString(env) || !varName.MatchString(key) {
		return fmt.Errorf("无效的 --file-var：%q，应为 ENV_NAME=KEY_NAME", value)
	}
	for _, pair := range f.pairs {
		if pair[0] == env {
			return fmt.Errorf("--file-var 的环境变量 %s 重复", env)
		}
	}
	f.pairs = append(f.pairs, [2]string{env, key})
	return nil
}

// runPlan 描述一次受控运行；仅用于普通 CLI。
type runPlan struct {
	Vault, Set string
	Vars       []string // nil：整组（无 file-var 时）或不注入普通变量（有 file-var 时）
	Map        mappings
	FileVars   [][2]string
	SSHKey     string
	CleanEnv   bool
	Argv       []string
	Cwd        string
}

type prepared struct {
	path    string
	argv    []string
	env     []string
	files   []fileInject
	secrets map[string]string // 全部已放行的值，仅用于脱敏
	release func()
}

func setEnv(env []string, key, value string) []string {
	out := make([]string, 0, len(env)+1)
	for _, pair := range env {
		if k, _, _ := strings.Cut(pair, "="); k != key {
			out = append(out, pair)
		}
	}
	return append(out, key+"="+value)
}

func resolveCommand(argv0, cwd string) (string, os.FileInfo, error) {
	// Keep ".." and trailing slashes intact until LookPath checks the actual file.
	if cwd != "" && !filepath.IsAbs(argv0) && strings.ContainsRune(argv0, os.PathSeparator) {
		argv0 = cwd + string(os.PathSeparator) + argv0
	}
	path, err := exec.LookPath(argv0)
	if err != nil {
		return "", nil, err
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return "", nil, err
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", nil, err
	}
	target, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	if !target.Mode().IsRegular() {
		return "", nil, errors.New("所选命令不是普通文件")
	}
	return path, target, nil
}

// A child environment can carry only one value per destination.
func (p runPlan) checkDestinations(plain map[string]string) error {
	reserved := func(name string) bool {
		return p.SSHKey != "" && (name == "SSH_AUTH_SOCK" ||
			(len(p.Argv) > 0 && filepath.Base(p.Argv[0]) == "git" && (name == "GIT_SSH_COMMAND" || name == "GIT_SSH_VARIANT")))
	}
	for name := range plain {
		if reserved(name) {
			return fmt.Errorf("%s 已用于指定的 SSH 代理", name)
		}
	}
	for _, pair := range p.FileVars {
		name := pair[0]
		if _, exists := plain[name]; exists || reserved(name) {
			return fmt.Errorf("--file-var 的目标变量 %s 已被占用", name)
		}
	}
	return nil
}

func scopedEnv(env []string, path, socket string) []string {
	env = setEnv(env, "SSH_AUTH_SOCK", socket)
	if filepath.Base(path) == "git" {
		env = setEnv(env, "GIT_SSH_COMMAND", systemSSH+" "+strings.Join(agentOptions(), " "))
		env = setEnv(env, "GIT_SSH_VARIANT", "ssh")
	}
	return env
}

func prepare(b broker, p runPlan) (*prepared, error) {
	if p.Vault == "" || len(p.Argv) == 0 {
		return nil, errors.New("请指定保险箱、变量集与命令")
	}
	if p.Set == "" && (p.Vars != nil || len(p.FileVars) > 0) {
		return nil, errors.New("请指定保险箱、变量集与命令")
	}
	if p.Set == "" && p.SSHKey == "" {
		return nil, errors.New("请指定保险箱、变量集与命令")
	}
	if p.Vars != nil && len(p.Vars) == 0 && len(p.FileVars) == 0 {
		return nil, errors.New("未选择要注入的变量")
	}
	// Explicit selections can be checked before prompting. Whole sets are only known after approval.
	if p.Vars != nil || len(p.FileVars) > 0 {
		selected := make(map[string]string, len(p.Vars))
		for _, name := range p.Vars {
			selected[name] = ""
		}
		mapped, err := applyMap(selected, p.Map)
		if err != nil {
			return nil, err
		}
		if err := p.checkDestinations(mapped); err != nil {
			return nil, err
		}
	}
	argv := append([]string(nil), p.Argv...)
	path, target, err := resolveCommand(argv[0], p.Cwd)
	if err != nil {
		return nil, err
	}
	argv[0] = path
	p.Argv = argv
	if p.SSHKey != "" && path == systemSSH {
		argv = append(append([]string{path}, agentOptions()...), argv[1:]...)
	}
	out := &prepared{path: path, argv: argv, secrets: map[string]string{}, release: func() {}}
	plain := map[string]string{}
	if p.Set != "" {
		var requested []string
		if p.Vars != nil || len(p.FileVars) > 0 {
			requested = []string{}
			for _, name := range p.Vars {
				requested = append(requested, name)
			}
			for _, pair := range p.FileVars {
				if !containsString(requested, pair[1]) {
					requested = append(requested, pair[1])
				}
			}
		}
		released, err := b.values(request{Version: localProtocol, Source: "zv", SSHKey: p.SSHKey,
			Vault: p.Vault, Set: p.Set, Argv: argv, Cwd: p.Cwd, Vars: requested})
		if err != nil {
			return nil, err
		}
		for _, pair := range p.FileVars {
			value, ok := released[pair[1]]
			if !ok {
				return nil, fmt.Errorf("--file-var 的变量 %s 未被授权", pair[1])
			}
			out.files = append(out.files, fileInject{Env: pair[0], Value: value})
			out.secrets[pair[1]] = value
		}
		for k, v := range released {
			if p.Vars != nil && containsString(p.Vars, k) || p.Vars == nil && len(p.FileVars) == 0 {
				plain[k] = v
			}
		}
		if plain, err = applyMap(plain, p.Map); err != nil {
			return nil, err
		}
		for k, v := range plain {
			out.secrets[k] = v
		}
	}
	if err := p.checkDestinations(plain); err != nil {
		return nil, err
	}
	out.env = buildEnv(os.Environ(), plain, p.CleanEnv)
	if p.SSHKey != "" {
		scope, err := b.scope(request{Version: localProtocol, Source: "zv", SSHKey: p.SSHKey,
			Vault: p.Vault, Argv: argv, Cwd: p.Cwd})
		if err != nil {
			return nil, err
		}
		out.release = scope.release
		out.env = scopedEnv(out.env, path, scope.socket)
	}
	if err = verifyExecutable(path, target); err != nil {
		out.release()
		return nil, err
	}
	return out, nil
}

func resolveText(explicit bool, flagValue, configValue, envValue string) string {
	switch {
	case explicit:
		return flagValue
	case configValue != "":
		return configValue
	}
	return envValue
}

func run(args []string, output io.Writer) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return printUsage(output)
	}
	if len(args) > 0 && (args[0] == "ssh" || args[0] == "doctor") {
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			return printUsage(output)
		}
		if args[0] == "doctor" {
			if len(args) != 1 {
				return errors.New("用法：zv doctor")
			}
			return doctor(output)
		}
		translated, err := sshRunArgs(args[1:])
		if err != nil {
			return err
		}
		args = translated
	}
	if len(args) >= 1 && args[0] == "vars" {
		return runVars(args[1:], output, newSocketBroker())
	}
	if len(args) >= 1 && args[0] == "mcp" {
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			return printUsage(output)
		}
		if len(args) != 1 {
			return errors.New("用法：zv mcp")
		}
		return runMCP(os.Stdin, output, newSocketBroker())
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
	var files fileVars
	flags.Var(&files, "file-var", "经匿名管道注入：ENV_NAME=KEY_NAME")
	sshKey := flags.String("ssh-key", "", "仅暴露指定 SSH 密钥的代理")
	vault := flags.String("vault", "", "目标保险箱")
	set := flags.String("set", "", "环境变量集")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return printUsage(output)
		}
		return err
	}
	explicit := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	cfg, err := findProjectConfig(cwd)
	if err != nil {
		return err
	}
	if cfg == nil {
		cfg = &projectConfig{}
	}
	plan := runPlan{Argv: flags.Args(), Cwd: cwd, CleanEnv: *cleanEnv, FileVars: files.pairs}
	plan.Vault = resolveText(explicit["vault"], *vault, cfg.Vault, os.Getenv("ZV_VAULT"))
	plan.Set = resolveText(explicit["set"], *set, cfg.Set, os.Getenv("ZV_SET"))
	if explicit["vars"] {
		if plan.Vars, err = parseVars(*varsFlag); err != nil {
			return err
		}
	} else {
		plan.Vars = cfg.Vars
	}
	plan.setMappings(cfg.Map, mapped)
	for _, pair := range mapped.pairs {
		if plan.Vars != nil && !containsString(plan.Vars, pair[0]) {
			return fmt.Errorf("--map 的来源变量 %s 不在 --vars 中", pair[0])
		}
	}
	switch {
	case explicit["ssh-key"]:
		if strings.TrimSpace(*sshKey) == "" || (cfg.SSHKeys != nil && !containsString(cfg.SSHKeys, *sshKey)) {
			return errors.New("--ssh-key 不在 .zv.toml 声明的 ssh_key 中")
		}
		plan.SSHKey = *sshKey
		// 只要 SSH 密钥时不读取变量集。
		if !explicit["vars"] && !explicit["set"] && len(files.pairs) == 0 {
			plan.Set, plan.Vars, plan.Map = "", nil, mappings{}
		}
	case len(cfg.SSHKeys) == 1:
		plan.SSHKey = cfg.SSHKeys[0]
	}
	prep, err := prepare(newSocketBroker(), plan)
	if err != nil {
		return err
	}
	defer prep.release()
	if !*redact && len(prep.files) == 0 && plan.SSHKey == "" {
		prep.release()
		return syscall.Exec(prep.path, prep.argv, prep.env)
	}
	opts := childOptions{Path: prep.path, Argv: prep.argv, Env: prep.env, Files: prep.files,
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	if *redact {
		opts.Redact = prep.secrets
	}
	_, err = runChild(opts)
	return err
}

func (p *runPlan) setMappings(defaults [][2]string, explicit mappings) {
	var merged [][2]string
	allVars := p.Vars == nil && len(p.FileVars) == 0
	for _, pair := range defaults {
		if (allVars || containsString(p.Vars, pair[0])) && !containsMapSource(explicit.pairs, pair[0]) {
			merged = append(merged, pair)
		}
	}
	p.Map.pairs = append(merged, explicit.pairs...)
}

func containsMapSource(pairs [][2]string, src string) bool {
	for _, pair := range pairs {
		if pair[0] == src {
			return true
		}
	}
	return false
}

// runVars 只输出可用的变量名、服务名与 SSH 密钥名，绝不输出任何值。
func runVars(args []string, output io.Writer, b broker) error {
	flags := flag.NewFlagSet("vars", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	namesOnly := flags.Bool("names-only", false, "仅输出名称（必需）")
	vault := flags.String("vault", "", "目标保险箱")
	set := flags.String("set", "", "环境变量集")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return printUsage(output)
		}
		return err
	}
	if !*namesOnly || flags.NArg() != 0 {
		return errors.New("用法：zv vars --names-only [--vault 箱名] [--set 变量集]")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	result, err := describeFor(b, cwd, *vault, *set)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

type capabilityView struct {
	Vault     string        `json:"vault"`
	Variables []namedItems  `json:"sets"`
	Services  []serviceView `json:"services"`
	SSHKeys   []sshKeyView  `json:"ssh_keys"`
}

type namedItems struct {
	Name      string   `json:"name"`
	Variables []string `json:"variables"`
}

type sshKeyView struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// describeFor 合并服务端的名称清单与 .zv.toml 的声明；声明存在时只显示其允许的变量与 SSH 密钥。
func describeFor(b broker, cwd, vault, set string) (*capabilityView, error) {
	cfg, err := findProjectConfig(cwd)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &projectConfig{}
	}
	if vault == "" {
		vault = resolveText(false, "", cfg.Vault, os.Getenv("ZV_VAULT"))
	}
	if set == "" {
		set = resolveText(false, "", cfg.Set, os.Getenv("ZV_SET"))
	}
	if vault == "" {
		return nil, errors.New("请指定保险箱")
	}
	caps, err := b.describe(request{Version: localProtocol, Vault: vault, Set: set, Argv: []string{}, Cwd: cwd, Source: "zv"})
	if err != nil {
		return nil, err
	}
	view := &capabilityView{Vault: vault, Variables: []namedItems{}, Services: []serviceView{}, SSHKeys: []sshKeyView{}}
	for _, s := range caps.Sets {
		item := namedItems{Name: s.Name, Variables: []string{}}
		for _, v := range s.Variables {
			if cfg.Vars == nil || containsString(cfg.Vars, v) {
				item.Variables = append(item.Variables, v)
			}
		}
		view.Variables = append(view.Variables, item)
	}
	for _, s := range caps.Services {
		if cfg.Services == nil || containsString(cfg.Services, s.Name) {
			view.Services = append(view.Services, s)
		}
	}
	for _, k := range caps.SSHKeys {
		if cfg.SSHKeys == nil || containsString(cfg.SSHKeys, k.Name) {
			view.SSHKeys = append(view.SSHKeys, sshKeyView{Name: k.Name, Description: k.Description})
		}
	}
	return view, nil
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
	_, err := runChild(childOptions{Path: path, Argv: argv, Env: env, Redact: values,
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})
	return err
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
