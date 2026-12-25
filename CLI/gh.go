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
	vault := flags.scope("vault", "target vault")
	set := flags.scope("set", "GitHub variable set")
	host := flags.scope("host", "GitHub hostname")
	token := flags.scope("token-var", "GitHub token variable name")
	key := flags.scope("ssh-key", "SSH key name")
	noSSH := flags.Bool("no-ssh", false, "do not request a scoped SSH agent")
	clean := flags.Bool("clean-env", false, "keep only base environment and authorized variables")
	redact := flags.Bool("redact", false, "force redaction of output")
	var timeout time.Duration
	flags.validated("timeout", "child process time limit", func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return errors.New("--timeout must be a positive duration such as 30s or 2m")
		}
		timeout = d
		return nil
	})
	argv, err := parseGHFlags(flags, args)
	if err != nil {
		return err
	}
	if len(argv) == 0 {
		return errors.New("usage: zv gh [options] [--] <gh subcommand and args>")
	}
	if ghPrintsToken(argv) {
		return errors.New("zv gh refuses to print plaintext tokens; use zv run with explicit authorization for local debugging")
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
		return errors.New("--host must be an ASCII hostname")
	}
	if cfg.GitHub != nil && cfg.GitHub.Host != gh.Host {
		return errors.New("host does not match [github] in .zv.toml")
	}
	gh.Set = gh.setName(*set, cfg.Set)
	gh.TokenVar = cmp.Or(*token, gh.TokenVar, os.Getenv("ZV_GITHUB_TOKEN_VAR"))
	if !varName.MatchString(gh.TokenVar) {
		return errors.New("specify a valid variable name with --token-var or [github].token_var")
	}
	if gh.Set == "" {
		return errors.New("specify a GitHub variable set with --set or .zv.toml")
	}
	if *noSSH {
		gh.SSHKey = ""
	} else {
		gh.SSHKey = cmp.Or(*key, gh.SSHKey)
		if gh.SSHKey == "" && len(cfg.SSHKeys) == 1 {
			gh.SSHKey = cfg.SSHKeys[0]
		}
		if gh.SSHKey != "" && cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, gh.SSHKey) {
			return errors.New("--ssh-key is not declared in ssh_key in .zv.toml")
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
		return errors.New("current directory does not match the project path")
	}
	if err := cfg.verify(cwd); err != nil {
		return err
	}
	prep, err := cfg.prepare(b, plan)
	if err != nil {
		return fmt.Errorf("zv gh failed to launch GitHub CLI: %w", err)
	}
	defer prep.release()
	if prep.secrets[gh.TokenVar] == "" {
		return errors.New("GitHub token is empty; aborting")
	}
	opts := childOptions{Path: prep.path, Argv: prep.argv, Env: ghChildEnv(prep.env, gh, target),
		Stdin: os.Stdin, Stdout: stdout, Stderr: stderr, Timeout: timeout}
	if plan.Redact {
		opts.Redact = prep.secrets
	}
	if cfg.directory != directoryID(".") {
		return errors.New("current directory changed; aborting")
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
