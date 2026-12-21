//go:build darwin

package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

func ghTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	// Character devices also include /dev/null.
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && isTerminal(file)
}

// FlagSet stops at a positional argument or --. Also allow gh's leading
// global options without a separator, keeping their values and suffix intact.
func parseGHFlags(flags *commandFlags, args []string) ([]string, error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			break
		}
		name, _, inline := strings.Cut(arg, "=")
		if strings.HasPrefix(name, "-R") || name == "--repo" || name == "--version" ||
			(i+1 < len(args) && (name == "-h" || name == "--help")) {
			return args[i:], flags.parse(args[:i])
		}
		f := flags.Lookup(strings.TrimLeft(name, "-"))
		if f == nil {
			break
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !inline && !(ok && b.IsBoolFlag()) {
			i++
		}
	}
	if err := flags.parse(args); err != nil {
		return nil, err
	}
	return flags.Args(), nil
}

func ghPrintsToken(args []string) bool {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			break
		}
		if (arg == "-R" || arg == "--repo") && len(args) > 0 {
			args = args[1:]
		}
	}
	if len(args) < 2 || args[0] != "auth" {
		return false
	}
	switch args[1] {
	case "token":
		return true
	case "status":
		for _, arg := range args[2:] {
			if arg == "--" {
				break
			}
			name, _, _ := strings.Cut(arg, "=")
			short, ok := strings.CutPrefix(name, "-")
			if name == "--show-token" || (ok && !strings.HasPrefix(short, "-") && strings.Contains(short, "t")) {
				return true
			}
		}
	}
	return false
}

func (gh githubConfig) setName(explicit, project string) string {
	return cmp.Or(explicit, gh.Set, project, os.Getenv("ZV_GITHUB_SET"))
}

func runGH(args []string, stdout, stderr io.Writer, terminal func(io.Writer) bool, b broker) error {
	flags := newCommandFlags("gh")
	vault := flags.scope("vault", "目标保险箱")
	set := flags.scope("set", "GitHub 变量集")
	host := flags.scope("host", "GitHub 主机名")
	token := flags.scope("token-var", "GitHub Token 变量名")
	key := flags.scope("ssh-key", "SSH 密钥名")
	noSSH := flags.Bool("no-ssh", false, "不申请限钥代理")
	clean := flags.Bool("clean-env", false, "仅保留基础环境与授权变量")
	redact := flags.Bool("redact", false, "强制脱敏输出")
	var timeout time.Duration
	flags.validated("timeout", "子进程运行时限", func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return errors.New("--timeout 应为正时长，例如 30s 或 2m")
		}
		timeout = d
		return nil
	})
	argv, err := parseGHFlags(flags, args)
	if err != nil {
		return err
	}
	if len(argv) == 0 {
		return errors.New("用法：zv gh [选项] [--] <gh 子命令与参数>")
	}
	if ghPrintsToken(argv) {
		return errors.New("为防止凭据泄露，zv gh 禁止直接打印明文 Token。如需本机调试，请改用 zv run 显式授权运行")
	}

	cwd, err := absoluteDir("")
	if err != nil {
		return err
	}
	cfg, err := readProject(cwd)
	if err != nil {
		return err
	}
	var gh githubConfig
	if cfg.GitHub != nil {
		gh = *cfg.GitHub
	}
	gh.Host, err = normalizeGitHubHost(cmp.Or(*host, gh.Host, "github.com"))
	if err != nil {
		return errors.New("--host 应为 ASCII 主机名")
	}
	if cfg.GitHub != nil && cfg.GitHub.Host != gh.Host {
		return errors.New("主机与 .zv.toml 的 [github] 声明不一致")
	}
	gh.Set = gh.setName(*set, cfg.Set)
	gh.TokenVar = cmp.Or(*token, gh.TokenVar, os.Getenv("ZV_GITHUB_TOKEN_VAR"))
	if !validSourceName(gh.TokenVar) {
		return errors.New("请用 --token-var 或 [github].token_var 指定有效变量名，不能以 ZV_HTTP_ 开头")
	}
	if gh.Set == "" {
		return errors.New("请用 --set 或 .zv.toml 指定 GitHub 变量集")
	}
	if *noSSH {
		gh.SSHKey = ""
	} else {
		gh.SSHKey = cmp.Or(*key, gh.SSHKey)
		if gh.SSHKey == "" && len(cfg.SSHKeys) == 1 {
			gh.SSHKey = cfg.SSHKeys[0]
		}
		if gh.SSHKey != "" && cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, gh.SSHKey) {
			return errors.New("--ssh-key 不在 .zv.toml 声明的 ssh_key 中")
		}
	}

	target := "GH_TOKEN"
	if gh.Host != "github.com" {
		target = "GH_ENTERPRISE_TOKEN"
	}
	plan := runPlan{
		github: true,
		Vault:  cfg.vaultName(*vault), Set: gh.Set, SSHKey: gh.SSHKey,
		Vars: []string{gh.TokenVar}, Map: mappings{pairs: [][2]string{{gh.TokenVar, target}}},
		Cwd: cwd, Argv: append([]string{"gh"}, argv...), CleanEnv: *clean,
		Redact: *redact || !terminal(stdout) || !terminal(stderr),
	}
	if cfg.directory != directoryID(".") {
		return errors.New("当前目录与项目路径不匹配")
	}
	if err := cfg.verify(cwd); err != nil {
		return err
	}
	prep, err := cfg.prepare(b, plan)
	if err != nil {
		return fmt.Errorf("zv gh 无法启动 GitHub CLI：%w", err)
	}
	defer prep.release()
	if prep.secrets[gh.TokenVar] == "" {
		return errors.New("GitHub Token 为空，已停止执行")
	}
	opts := childOptions{Path: prep.path, Argv: prep.argv, Env: ghChildEnv(prep.env, gh, target),
		Stdin: os.Stdin, Stdout: stdout, Stderr: stderr, Timeout: timeout}
	if plan.Redact {
		opts.Redact = prep.secrets
	}
	if cfg.directory != directoryID(".") {
		return errors.New("当前目录已变化，已停止执行")
	}
	_, err = runChild(opts)
	return err
}

// prepare already replaced the target and, if requested, SSH_AUTH_SOCK.
// Remove all other token sources before adding non-secret routing settings.
func ghChildEnv(env []string, gh githubConfig, target string) []string {
	var socket string
	env = slices.DeleteFunc(env, func(pair string) bool {
		name, value, _ := strings.Cut(pair, "=")
		if name == target {
			return false
		}
		if name == "SSH_AUTH_SOCK" && gh.SSHKey != "" {
			socket = value
		}
		switch name {
		case "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", gh.TokenVar:
			return true
		}
		return false
	})
	if gh.Host != "github.com" {
		env = setEnv(env, "GH_HOST", gh.Host)
	}
	if gh.SSHKey != "" {
		// gh may start Git itself. Apply the same overrides as zv run -- git.
		env = scopedEnv(env, "git", socket)
	}
	return env
}
