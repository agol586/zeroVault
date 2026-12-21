//go:build darwin

package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
)

// Xcode supplies both values when embedding zv in the host app.
var hostBundleIdentifier = "agol586.zerovault"
var hostVersion = "dev"

//go:embed THIRD_PARTY_NOTICES.txt
var thirdPartyNotices string

const usage = `用法：zv run [--vault 箱名] [--set 变量集] [--vars A,B] [--map SRC=DST] [--file-var ENV=KEY]
             [--ssh-key 名称] [--clean-env] [--redact] -- 命令 [参数]
      zv vars [--json] [--vault 箱名] [--set 变量集]
      zv init [--vault 箱名] [--set 变量集] [--vars A,B] [--ssh-key 名称]
              [--github-host 域名] [--github-set 变量集] [--github-token-var 变量名]
              [--github-ssh-key 密钥名] [--check] [--force]
      zv completion zsh|bash|fish
      zv gh [--vault 箱名] [--set 变量集] [--token-var 变量名] [--host 主机名]
            [--ssh-key 密钥名 | --no-ssh] [--clean-env] [--redact] [--timeout 时长] [--] <gh 子命令与参数>
      zv ssh [--vault 箱名] [--key 密钥名] [--] [SSH 选项] 目标 [命令]
      zv doctor
      zv mcp [--clean-env]
      zv --licenses`

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// 子进程默认保留的基础环境；--clean-env 之外的变量均被丢弃。
var baseEnv = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ"}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("子进程退出码 %d", int(e)) }

type mappings struct {
	pairs [][2]string
}

func (m *mappings) Set(value string) error {
	for i, item := range strings.Split(value, ",") {
		src, dst, ok := strings.Cut(item, "=")
		if !ok || !varName.MatchString(src) || !varName.MatchString(dst) {
			return fmt.Errorf("--map 第 %d 项应为 SRC=DST，两端都须是变量名", i+1)
		}
		m.pairs = append(m.pairs, [2]string{src, dst})
	}
	return nil
}

func parseVars(value string) ([]string, error) {
	seen := map[string]bool{}
	var names []string
	for i, name := range strings.Split(value, ",") {
		if !varName.MatchString(name) {
			return nil, fmt.Errorf("--vars 第 %d 项应为变量名，请勿传入变量值", i+1)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, nil
}

func (p runPlan) delivery() (*environmentDelivery, error) {
	d := &environmentDelivery{Renames: map[string]string{}, Files: map[string]string{}, Clean: p.CleanEnv}
	for i, pair := range p.Map.pairs {
		if _, exists := d.Renames[pair[0]]; exists {
			return nil, fmt.Errorf("--map 第 %d 项重复使用来源变量", i+1)
		}
		d.Renames[pair[0]] = pair[1]
	}
	for _, pair := range p.FileVars {
		d.Files[pair[0]] = pair[1]
	}
	return d, nil
}

func (d environmentDelivery) environment(values map[string]string) (map[string]string, error) {
	for src := range d.Renames {
		if _, ok := values[src]; !ok {
			return nil, errors.New("--map 的来源变量未被授权注入，请检查 --vars")
		}
	}
	out := make(map[string]string, len(values))
	for src, v := range values {
		dest := src
		if mapped, ok := d.Renames[src]; ok {
			dest = mapped
		}
		if _, exists := out[dest]; exists {
			return nil, errors.New("--map 的目标变量与其他变量重名")
		}
		out[dest] = v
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
	for _, k := range slices.Sorted(maps.Keys(values)) {
		env = append(env, k+"="+values[k])
	}
	return env
}

func printUsage(output io.Writer) error {
	_, err := fmt.Fprintln(output, usage+`
箱名和变量集优先使用命令行参数，其次是 .zv.toml，最后是 ZV_VAULT 和 ZV_SET。显式指定的名称不能为空。
zv run 默认继承启动环境，--clean-env 仅保留基础变量。两种模式下注入的变量都会覆盖同名继承值。
zv run 单独指定 --ssh-key 时不读取默认变量集。使用 --file-var 时默认只交付管道，同时注入普通变量需指定 --vars。
zv vars 只显示名称，使用 --json 输出结构化清单。
zv init 在终端中引导创建 .zv.toml。单独使用 --check 只校验当前目录的声明，覆盖已有文件需 --force。
zv gh 使用 [github] 或 ZV_GITHUB_SET、ZV_GITHUB_TOKEN_VAR 指定的单个变量。任一输出不在终端时强制脱敏。
zv doctor 只读检查本机代理、项目、SSH 和 Git 签名配置。zv ssh 省略 --key 时使用项目声明的唯一 SSH 密钥。`)
	return err
}

type fileVars struct {
	pairs [][2]string // ENV_NAME, KEY_NAME
}

func (f *fileVars) Set(value string) error {
	env, key, ok := strings.Cut(value, "=")
	if !ok || !varName.MatchString(env) || !varName.MatchString(key) {
		return errors.New("--file-var 应为 ENV_NAME=KEY_NAME，两端都须是变量名")
	}
	for i, pair := range f.pairs {
		if pair[0] == env {
			return fmt.Errorf("--file-var 的目标与第 %d 项重复", i+1)
		}
	}
	f.pairs = append(f.pairs, [2]string{env, key})
	return nil
}

// runPlan 描述一次受控运行；仅用于普通 CLI。
type runPlan struct {
	github     bool
	Vault, Set string
	Vars       []string // nil：整组（无 file-var 时）或不注入普通变量（有 file-var 时）
	Map        mappings
	FileVars   [][2]string
	SSHKey     string
	CleanEnv   bool
	Redact     bool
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
	// The signing override owns only the next Git config slot, not earlier entries.
	reserved := map[string]bool{}
	if p.SSHKey != "" {
		reserved["SSH_AUTH_SOCK"] = true
		if len(p.Argv) > 0 && filepath.Base(p.Argv[0]) == "git" {
			index := "0"
			if !p.CleanEnv {
				index = strconv.FormatUint(gitConfigCount(os.Getenv("GIT_CONFIG_COUNT")), 10)
			}
			for _, key := range []string{"GIT_SSH_COMMAND", "GIT_SSH_VARIANT", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_" + index, "GIT_CONFIG_VALUE_" + index} {
				reserved[key] = true
			}
		}
	}
	for name := range plain {
		if reserved[name] {
			return fmt.Errorf("%s 已用于指定的 SSH 代理", name)
		}
	}
	for _, pair := range p.FileVars {
		name := pair[0]
		if _, exists := plain[name]; exists || reserved[name] {
			return errors.New("--file-var 的目标已被环境变量或 SSH 代理占用")
		}
	}
	return nil
}

func scopedEnv(env []string, path, socket string) []string {
	env = setEnv(env, "SSH_AUTH_SOCK", socket)
	if filepath.Base(path) == "git" {
		env = setEnv(env, "GIT_SSH_COMMAND", systemSSH+" "+strings.Join(agentOptions(), " "))
		env = setEnv(env, "GIT_SSH_VARIANT", "ssh")
		env = appendGitConfigEnv(env, "gpg.ssh.program", systemSSHKeygen)
	}
	return env
}

func (cfg projectSnapshot) prepare(b broker, p runPlan) (*prepared, error) {
	if !validScope(p.Vault, p.Set, p.SSHKey) {
		return nil, errScope
	}
	if err := cfg.checkPlan(p); err != nil {
		return nil, err
	}
	if len(p.Argv) == 0 || p.Set == "" && (p.SSHKey == "" || p.Vars != nil || len(p.FileVars) > 0) {
		return nil, errors.New("请指定保险箱、变量集与命令")
	}
	if p.Vars != nil && len(p.Vars) == 0 && len(p.FileVars) == 0 {
		return nil, errors.New("未选择要注入的变量")
	}
	delivery, err := p.delivery()
	if err != nil {
		return nil, err
	}
	// Resolve aliases before deciding which destinations belong to Git.
	argv := append([]string(nil), p.Argv...)
	path, target, err := resolveCommand(argv[0], p.Cwd)
	if err != nil {
		return nil, errors.New("无法定位可执行命令，请检查命令路径和执行权限")
	}
	argv[0] = path
	p.Argv = argv
	// The host also checks whole sets before approval.
	if p.Vars != nil || len(p.FileVars) > 0 {
		selected := make(map[string]string, len(p.Vars))
		for _, name := range p.Vars {
			selected[name] = ""
		}
		mapped, err := delivery.environment(selected)
		if err != nil {
			return nil, err
		}
		if err := p.checkDestinations(mapped); err != nil {
			return nil, err
		}
	}
	if p.SSHKey != "" && path == systemSSH {
		argv = append(append([]string{path}, agentOptions()...), argv[1:]...)
	}
	out := &prepared{path: path, argv: argv, secrets: map[string]string{}, release: func() {}}
	var socket string
	ready := false
	defer func() {
		if !ready {
			out.release()
		}
	}()
	plain := map[string]string{}
	if p.Set != "" {
		reply, err := b.values(request{Version: localProtocol, Source: "zv", DirectoryID: cfg.directory, Redact: p.Redact, SSHKey: p.SSHKey,
			Vault: p.Vault, Set: p.Set, Argv: argv, Cwd: p.Cwd, Vars: p.Vars, Delivery: delivery})
		if err != nil {
			return nil, err
		}
		released := reply.Values
		socket = reply.Socket
		out.release = reply.release
		if err = cfg.verify(p.Cwd); err != nil {
			return nil, err
		}
		for _, pair := range p.FileVars {
			value, ok := released[pair[1]]
			if !ok {
				return nil, errors.New("--file-var 的来源变量未被授权")
			}
			out.files = append(out.files, fileInject{Env: pair[0], Value: value})
		}
		for k, v := range released {
			if p.Vars != nil && slices.Contains(p.Vars, k) || p.Vars == nil && len(p.FileVars) == 0 {
				plain[k] = v
			}
		}
		if plain, err = delivery.environment(plain); err != nil {
			return nil, err
		}
		// Index by the source name. A mapped destination may equal another pipe's source.
		out.secrets = released
	}
	if err := p.checkDestinations(plain); err != nil {
		return nil, err
	}
	out.env = buildEnv(os.Environ(), plain, p.CleanEnv)
	if p.SSHKey != "" {
		if p.Set == "" {
			scope, err := b.scope(request{Version: localProtocol, Source: "zv", SSHKey: p.SSHKey,
				Vault: p.Vault, Argv: argv, Cwd: p.Cwd, DirectoryID: cfg.directory})
			if err != nil {
				return nil, err
			}
			out.release, socket = scope.release, scope.socket
		}
		if !filepath.IsAbs(socket) {
			return nil, errors.New("限钥代理不可用")
		}
		if err = cfg.verify(p.Cwd); err != nil {
			return nil, err
		}
		out.env = scopedEnv(out.env, path, socket)
	}
	if err = verifyExecutable(path, target); err != nil {
		return nil, err
	}
	ready = true
	return out, nil
}

// flag's default errors may include user input. All subcommands use the
// same parser and only return diagnostics authored by this CLI.
type commandFlags struct {
	*flag.FlagSet
	validationErr error
}

func newCommandFlags(name string) *commandFlags {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return &commandFlags{FlagSet: flags}
}

func (f *commandFlags) validated(name, usage string, set func(string) error) {
	f.Func(name, usage, func(value string) error {
		f.validationErr = set(value)
		return f.validationErr
	})
}

func (f *commandFlags) scope(name, usage string) *string {
	var value string
	f.validated(name, usage, func(text string) error {
		if !validScopeName(text) {
			return fmt.Errorf("--%s 需要非空的 UTF-8 名称，最多 256 字节，不能包含控制字符或换行", name)
		}
		value = text
		return nil
	})
	return &value
}

func (f *commandFlags) parse(args []string) error {
	err := f.Parse(args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return err
	}
	if f.validationErr != nil {
		return f.validationErr
	}
	return fmt.Errorf("zv %[1]s 选项无效或缺少参数，请运行 zv %[1]s --help 查看用法", f.Name())
}

func run(args []string, output io.Writer) error {
	err := dispatch(args, output)
	if errors.Is(err, flag.ErrHelp) {
		return printUsage(output)
	}
	return err
}

func dispatch(args []string, output io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "--licenses":
		if len(args) != 1 {
			return errors.New(usage)
		}
		_, err := io.WriteString(output, thirdPartyNotices)
		return err
	case "--help", "-h":
		return flag.ErrHelp
	case "ssh":
		translated, err := sshRunArgs(args[1:])
		if err != nil {
			return err
		}
		args = translated
	case "vars":
		return runVars(args[1:], output, newSocketBroker())
	case "init":
		return runInit(args[1:], os.Stdin, output, isTerminal(os.Stdin) && isTerminal(output), newSocketBroker())
	case "completion":
		return runCompletion(args[1:], output)
	case "gh":
		return runGH(args[1:], output, os.Stderr, ghTerminal, newSocketBroker())
	case "doctor", "mcp":
		flags := newCommandFlags(args[0])
		var clean bool
		if args[0] == "mcp" {
			flags.BoolVar(&clean, "clean-env", false, "仅保留基础环境与授权变量")
		}
		if err := flags.parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("用法：zv %s", flags.Name())
		}
		if args[0] == "doctor" {
			return doctor(output)
		}
		// A closed stdout must return EPIPE through the dispatcher so it
		// can cancel active approvals and reap the scoped child before exit.
		broken := make(chan os.Signal, 1)
		signal.Notify(broken, syscall.SIGPIPE)
		defer signal.Stop(broken)
		return runMCP(os.Stdin, output, newSocketBroker(), clean)
	case "run":
	default:
		return errors.New(usage)
	}
	flags := newCommandFlags("run")
	varsFlag := flags.String("vars", "", "仅注入的变量子集，逗号分隔")
	redact := flags.Bool("redact", false, "脱敏子进程输出中的注入密钥")
	cleanEnv := flags.Bool("clean-env", false, "仅保留基础环境与授权变量")
	var mapped mappings
	flags.validated("map", "变量名重映射 SRC=DST", mapped.Set)
	var files fileVars
	flags.validated("file-var", "经匿名管道注入：ENV_NAME=KEY_NAME", files.Set)
	sshKey := flags.scope("ssh-key", "仅暴露指定 SSH 密钥的代理")
	vault := flags.scope("vault", "目标保险箱")
	set := flags.scope("set", "环境变量集")
	if err := flags.parse(args[1:]); err != nil {
		return err
	}
	explicit := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	cwd, err := absoluteDir("")
	if err != nil {
		return err
	}
	cfg, err := readProject(cwd)
	if err != nil {
		return err
	}
	if cfg.directory != directoryID(".") {
		return errors.New("当前目录与项目路径不匹配")
	}
	plan := runPlan{Argv: flags.Args(), Cwd: cwd, CleanEnv: *cleanEnv, Redact: *redact, FileVars: files.pairs}
	plan.Vault = cfg.vaultName(*vault)
	plan.Set = cfg.setName(*set)
	if explicit["vars"] {
		if plan.Vars, err = parseVars(*varsFlag); err != nil {
			return err
		}
	} else if len(plan.FileVars) != 0 {
		// File-only delivery must not inherit plaintext project defaults.
		plan.Vars = []string{}
	} else {
		plan.Vars = cfg.Vars
	}
	plan.setMappings(cfg.Map, mapped)
	for i, pair := range mapped.pairs {
		if plan.Vars != nil && !slices.Contains(plan.Vars, pair[0]) {
			return fmt.Errorf("--map 第 %d 项的来源不在 --vars 中", i+1)
		}
	}
	switch {
	case explicit["ssh-key"]:
		if cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, *sshKey) {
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
	if plan.Set == "" && explicit["map"] {
		return errors.New("使用 --map 时请用 --set 明确指定变量集")
	}
	prep, err := cfg.prepare(newSocketBroker(), plan)
	if err != nil {
		return err
	}
	defer prep.release()
	if cfg.directory != directoryID(".") {
		return errors.New("当前目录已变化，已停止执行")
	}
	if !*redact && len(prep.files) == 0 && plan.SSHKey == "" {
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
		if (allVars || slices.Contains(p.Vars, pair[0])) && !containsMapSource(explicit.pairs, pair[0]) {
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
	flags := newCommandFlags("vars")
	flags.Bool("names-only", false, "仅输出名称（默认）")
	asJSON := flags.Bool("json", false, "输出 JSON")
	vault := flags.scope("vault", "目标保险箱")
	set := flags.scope("set", "环境变量集")
	if err := flags.parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("用法：zv vars [--json] [--vault 箱名] [--set 变量集]")
	}
	cwd, err := absoluteDir("")
	if err != nil {
		return err
	}
	result, err := describeFor(b, cwd, *vault, *set)
	if err != nil {
		return err
	}
	if !*asJSON {
		return result.print(output)
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

type capabilityView struct {
	Vault     string           `json:"vault"`
	Variables []namedItems     `json:"sets"`
	Services  []capabilityName `json:"services"`
	SSHKeys   []capabilityName `json:"ssh_keys"`
}

type namedItems struct {
	Name      string   `json:"name"`
	Variables []string `json:"variables"`
}

func (v capabilityView) print(output io.Writer) error {
	w := tabwriter.NewWriter(output, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "Vault\t%s\nSets\n", v.Vault)
	if len(v.Variables) == 0 {
		fmt.Fprintln(w, "  （无）")
	}
	for _, set := range v.Variables {
		names := strings.Join(set.Variables, ", ")
		if names == "" {
			names = "（无）"
		}
		fmt.Fprintf(w, "  %s\t%s\n", set.Name, names)
	}
	group := func(label string, names []capabilityName) {
		fmt.Fprintln(w, label)
		if len(names) == 0 {
			fmt.Fprintln(w, "  （无）")
		}
		for _, item := range names {
			fmt.Fprintf(w, "  %s\n", item.Name)
		}
	}
	group("Services", v.Services)
	group("SSH Keys", v.SSHKeys)
	return w.Flush()
}

// describeFor 合并服务端的名称清单与 .zv.toml 的声明；声明存在时只显示其允许的变量与 SSH 密钥。
func describeFor(b broker, cwd, vault, set string) (*capabilityView, error) {
	cfg, err := readProject(cwd)
	if err != nil {
		return nil, err
	}
	vault = cfg.vaultName(vault)
	set = cfg.setName(set)
	if !validScope(vault, set, "") {
		return nil, errScope
	}
	if !cfg.permitsVault(vault) || cfg.Set != "" && set != cfg.Set {
		return nil, errors.New("请确认项目保险箱和变量集")
	}
	caps, err := b.describe(request{Version: localProtocol, Vault: vault, Set: set, Argv: []string{}, Cwd: cwd, Source: "zv"})
	if err != nil {
		return nil, err
	}
	if err = cfg.verify(cwd); err != nil {
		return nil, err
	}
	view := &capabilityView{Vault: vault, Variables: []namedItems{}, Services: []capabilityName{}, SSHKeys: []capabilityName{}}
	for _, s := range caps.Sets {
		if set != "" && s.Name != set {
			continue
		}
		item := namedItems{Name: s.Name, Variables: []string{}}
		for _, v := range s.Variables {
			if cfg.Vars == nil || slices.Contains(cfg.Vars, v) {
				item.Variables = append(item.Variables, v)
			}
		}
		view.Variables = append(view.Variables, item)
	}
	for _, s := range caps.Services {
		if cfg.Services == nil || slices.Contains(cfg.Services, s.Name) {
			view.Services = append(view.Services, capabilityName{Name: s.Name})
		}
	}
	for _, k := range caps.SSHKeys {
		if cfg.SSHKeys == nil || slices.Contains(cfg.SSHKeys, k.Name) {
			view.SSHKeys = append(view.SSHKeys, k)
		}
	}
	return view, nil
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
	if len(os.Args) == 2 && os.Args[1] == "_execute" {
		runExecutor(os.Stdin, os.Stdout)
		return
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		var code exitError
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
