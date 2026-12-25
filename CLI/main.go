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

const usage = `usage: zv run [--vault VAULT] [--set SET] [--vars A,B] [--map SRC=DST] [--file-var ENV=KEY]
              [--ssh-key NAME] [--clean-env] [--redact] -- COMMAND [ARGS...]
       zv vars [--json] [--vault VAULT] [--set SET]
       zv init [--vault VAULT] [--set SET] [--vars A,B] [--ssh-key NAME]
               [--github-host HOST] [--github-set SET] [--github-token-var VAR]
               [--github-ssh-key KEY] [--check] [--force]
       zv completion zsh|bash|fish
       zv gh [--vault VAULT] [--set SET] [--token-var VAR] [--host HOST]
             [--ssh-key KEY | --no-ssh] [--clean-env] [--redact] [--timeout DURATION] [--] <gh subcommand and args>
       zv ssh [--vault VAULT] [--key KEY] [--] [SSH options] TARGET [COMMAND]
       zv doctor
       zv mcp [--clean-env]
       zv --licenses`

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Base environment preserved by default; everything else is dropped under --clean-env.
var baseEnv = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ"}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("child exited with status %d", int(e)) }

type mappings struct {
	pairs [][2]string
}

func (m *mappings) Set(value string) error {
	for i, item := range strings.Split(value, ",") {
		src, dst, ok := strings.Cut(item, "=")
		if !ok || !varName.MatchString(src) || !varName.MatchString(dst) {
			return fmt.Errorf("--map item %d must be SRC=DST using valid variable names", i+1)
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
			return nil, fmt.Errorf("--vars item %d must be a variable name, not a value", i+1)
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
			return nil, fmt.Errorf("--map item %d duplicates a source variable", i+1)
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
			return nil, errors.New("--map source variable is not authorized; check --vars")
		}
	}
	out := make(map[string]string, len(values))
	for src, v := range values {
		dest := src
		if mapped, ok := d.Renames[src]; ok {
			dest = mapped
		}
		if _, exists := out[dest]; exists {
			return nil, errors.New("--map target variable conflicts with another variable")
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
Vault and set names resolve in order: CLI flags, .zv.toml, then ZV_VAULT / ZV_SET. Explicit names cannot be empty.
zv run inherits the caller environment by default; --clean-env keeps only base variables. Injected values override inherited names.
zv run with --ssh-key alone does not read the default variable set. With --file-var, only pipes are delivered unless --vars is also passed.
zv vars prints names only; pass --json for structured output.
zv init runs an interactive setup wizard in a terminal. Pass --check alone to validate the current directory declaration; --force overwrites an existing file.
zv gh uses a single token variable declared in [github] or ZV_GITHUB_SET / ZV_GITHUB_TOKEN_VAR. Both output streams are redacted if either is not connected to a terminal.
zv doctor performs read-only checks on local agents, .zv.toml, SSH, and Git signing config. zv ssh uses the project's sole SSH key when --key is omitted.`)
	return err
}

type fileVars struct {
	pairs [][2]string // ENV_NAME, KEY_NAME
}

func (f *fileVars) Set(value string) error {
	env, key, ok := strings.Cut(value, "=")
	if !ok || !varName.MatchString(env) || !varName.MatchString(key) {
		return errors.New("--file-var must be ENV_NAME=KEY_NAME using valid variable names")
	}
	for i, pair := range f.pairs {
		if pair[0] == env {
			return fmt.Errorf("--file-var target duplicates item %d", i+1)
		}
	}
	f.pairs = append(f.pairs, [2]string{env, key})
	return nil
}

// runPlan describes a single controlled invocation; used only by the CLI.
type runPlan struct {
	github     bool
	Vault, Set string
	Vars       []string // nil means full set (without file-var) or no plain vars (with file-var)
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
	secrets map[string]string // all released values, used solely for redaction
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
		return "", nil, errors.New("command is not a regular file")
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
			return fmt.Errorf("%s is reserved for the scoped SSH agent", name)
		}
	}
	for _, pair := range p.FileVars {
		name := pair[0]
		if _, exists := plain[name]; exists || reserved[name] {
			return errors.New("--file-var target conflicts with an environment variable or SSH agent")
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
		return nil, errors.New("specify vault, variable set, and command")
	}
	if p.Vars != nil && len(p.Vars) == 0 && len(p.FileVars) == 0 {
		return nil, errors.New("no variables selected to inject")
	}
	delivery, err := p.delivery()
	if err != nil {
		return nil, err
	}
	// Resolve aliases before deciding which destinations belong to Git.
	argv := append([]string(nil), p.Argv...)
	path, target, err := resolveCommand(argv[0], p.Cwd)
	if err != nil {
		return nil, errors.New("unable to locate executable command; check path and permissions")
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
				return nil, errors.New("--file-var source variable is not authorized")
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
			return nil, errors.New("scoped SSH agent is unavailable")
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
			return fmt.Errorf("--%s must be a non-empty UTF-8 name up to 256 bytes without control or newline characters", name)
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
	return fmt.Errorf("zv %[1]s: invalid option or missing argument; run zv %[1]s --help for usage", f.Name())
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
			flags.BoolVar(&clean, "clean-env", false, "keep only base environment and authorized variables")
		}
		if err := flags.parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("usage: zv %s", flags.Name())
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
	varsFlag := flags.String("vars", "", "comma-separated subset of variables to inject")
	redact := flags.Bool("redact", false, "redact injected secret values from child output")
	cleanEnv := flags.Bool("clean-env", false, "keep only base environment and authorized variables")
	var mapped mappings
	flags.validated("map", "rename variable SRC=DST", mapped.Set)
	var files fileVars
	flags.validated("file-var", "inject via anonymous pipe: ENV_NAME=KEY_NAME", files.Set)
	sshKey := flags.scope("ssh-key", "expose only the specified SSH key via agent")
	vault := flags.scope("vault", "target vault")
	set := flags.scope("set", "variable set")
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
		return errors.New("current directory does not match the project path")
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
			return fmt.Errorf("--map item %d source is not listed in --vars", i+1)
		}
	}
	switch {
	case explicit["ssh-key"]:
		if cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, *sshKey) {
			return errors.New("--ssh-key is not declared in ssh_key in .zv.toml")
		}
		plan.SSHKey = *sshKey
		// Do not read a variable set when only an SSH key is requested.
		if !explicit["vars"] && !explicit["set"] && len(files.pairs) == 0 {
			plan.Set, plan.Vars, plan.Map = "", nil, mappings{}
		}
	case len(cfg.SSHKeys) == 1:
		plan.SSHKey = cfg.SSHKeys[0]
	}
	if plan.Set == "" && explicit["map"] {
		return errors.New("specify a variable set with --set when using --map")
	}
	prep, err := cfg.prepare(newSocketBroker(), plan)
	if err != nil {
		return err
	}
	defer prep.release()
	if cfg.directory != directoryID(".") {
		return errors.New("current directory changed; aborting")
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

// runVars prints only available variable and SSH key names, never values.
func runVars(args []string, output io.Writer, b broker) error {
	flags := newCommandFlags("vars")
	flags.Bool("names-only", false, "print names only (default)")
	asJSON := flags.Bool("json", false, "output JSON")
	vault := flags.scope("vault", "target vault")
	set := flags.scope("set", "variable set")
	if err := flags.parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: zv vars [--json] [--vault VAULT] [--set SET]")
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
		fmt.Fprintln(w, "  (none)")
	}
	for _, set := range v.Variables {
		names := strings.Join(set.Variables, ", ")
		if names == "" {
			names = "(none)"
		}
		fmt.Fprintf(w, "  %s\t%s\n", set.Name, names)
	}
	group := func(label string, names []capabilityName) {
		fmt.Fprintln(w, label)
		if len(names) == 0 {
			fmt.Fprintln(w, "  (none)")
		}
		for _, item := range names {
			fmt.Fprintf(w, "  %s\n", item.Name)
		}
	}
	group("SSH Keys", v.SSHKeys)
	return w.Flush()
}

// describeFor intersects host capability names with .zv.toml declarations when present.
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
		return nil, errors.New("check project vault and variable set")
	}
	caps, err := b.describe(request{Version: localProtocol, Vault: vault, Set: set, Argv: []string{}, Cwd: cwd, Source: "zv"})
	if err != nil {
		return nil, err
	}
	if err = cfg.verify(cwd); err != nil {
		return nil, err
	}
	view := &capabilityView{Vault: vault, Variables: []namedItems{}, SSHKeys: []capabilityName{}}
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
		return errors.New("executable changed during authorization; retry the request")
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
