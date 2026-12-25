//go:build darwin

package main

// #include <unistd.h>
// #include <stdio.h>
// #include <stdlib.h>
import "C"

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"github.com/pelletier/go-toml/v2"
)

func isTerminal(stream any) bool {
	file, ok := stream.(*os.File)
	return ok && C.isatty(C.int(file.Fd())) == 1
}

// Only the read-only capability query is available to init.
type nameBroker interface {
	describe(request) (*capabilities, error)
}

type initDeclaration struct {
	Vault  string        `toml:"vault,omitempty"`
	Set    string        `toml:"set,omitempty"`
	Vars   []string      `toml:"vars,omitempty"`
	SSHKey string        `toml:"ssh_key,omitempty"`
	GitHub *githubConfig `toml:"github,omitempty"`
}

func runInit(args []string, input io.Reader, output io.Writer, tty bool, b nameBroker) error {
	flags := newCommandFlags("init")
	vault := flags.scope("vault", "vault name")
	set := flags.scope("set", "variable set name")
	key := flags.scope("ssh-key", "SSH key name")
	var vars []string
	flags.validated("vars", "comma-separated variable names", func(value string) error {
		var err error
		vars, err = parseVars(value)
		return err
	})
	host := flags.scope("github-host", "GitHub hostname")
	ghSet := flags.scope("github-set", "GitHub variable set")
	var token string
	flags.validated("github-token-var", "GitHub token variable name", func(value string) error {
		if !varName.MatchString(value) {
			return errors.New("--github-token-var must be a valid variable name")
		}
		token = value
		return nil
	})
	ghKey := flags.scope("github-ssh-key", "GitHub SSH key name")
	check := flags.Bool("check", false, "validate declaration against host")
	force := flags.Bool("force", false, "overwrite existing declaration")
	if err := flags.parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("zv init does not accept positional arguments; run zv init --help for usage")
	}
	decl := initDeclaration{Vault: *vault, Set: *set, Vars: vars, SSHKey: *key}
	if *host != "" || *ghSet != "" || token != "" || *ghKey != "" {
		decl.GitHub = &githubConfig{Host: *host, Set: *ghSet, TokenVar: token, SSHKey: *ghKey}
	}
	noFields := decl.Vault == "" && decl.Set == "" && decl.Vars == nil && decl.SSHKey == "" && decl.GitHub == nil
	if noFields && !*check && !tty {
		return errors.New("zv init interactive setup requires a terminal; pass flags such as --vault, or use --check to validate an existing declaration")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	cwd, err := absoluteDir(dir)
	if err != nil {
		return err
	}
	if noFields && *check {
		return checkExistingProject(cwd, b, output)
	}
	if err := checkInitTarget(dir, *force); err != nil {
		return err
	}
	wizard := initWizard{bufio.NewScanner(input), output}
	var caps *capabilities
	if noFields {
		caps, err = wizard.guide(&decl, cwd, b)
		if err != nil {
			return err
		}
	}
	data, cfg, err := decl.render()
	if err != nil {
		return err
	}
	if *check {
		caps, err = describeInit(b, cwd, cfg.vaultName(""))
		if err != nil {
			return err
		}
	}
	if caps != nil {
		if err := checkReferences(cfg, caps); err != nil {
			return err
		}
	}
	if noFields {
		answer, err := wizard.ask("Preview .zv.toml\n%s\nWrite file? [y/N] ", data)
		if err != nil {
			return err
		}
		if !confirmed(answer) {
			_, err = fmt.Fprintln(output, "Canceled; .zv.toml was not written")
			return err
		}
	}
	if err := writeProject(dir, data, *force); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, "Wrote .zv.toml")
	return err
}

func (decl initDeclaration) render() ([]byte, *projectConfig, error) {
	if gh := decl.GitHub; gh != nil && gh.Host != "" {
		host, err := normalizeGitHubHost(gh.Host)
		if err != nil {
			return nil, nil, err
		}
		gh.Host = host
	}
	data, err := toml.Marshal(decl)
	if err != nil {
		return nil, nil, errors.New("failed to generate .zv.toml")
	}
	data = append([]byte("# ZeroVault - declare names only, never secret values.\n"), data...)
	cfg, err := parseProjectConfig(string(data))
	return data, cfg, err
}

func describeInit(b nameBroker, cwd, vault string) (*capabilities, error) {
	if !validScopeName(vault) {
		return nil, errors.New("specify a valid vault name or set ZV_VAULT")
	}
	// The vault is selected by the broker. Leave Set empty to include GitHub's set too.
	caps, err := b.describe(request{Version: localProtocol, Source: "zv", Vault: vault, Cwd: cwd, Argv: []string{}})
	if err != nil {
		return nil, fmt.Errorf("failed to verify vault; check vault name and host status: %w", err)
	}
	return caps, nil
}

func checkExistingProject(cwd string, b nameBroker, output io.Writer) error {
	project, err := readProject(cwd)
	if err != nil {
		return err
	}
	if project.Path != filepath.Join(cwd, projectConfigName) {
		return errors.New("no .zv.toml found in current directory")
	}
	caps, err := describeInit(b, cwd, project.vaultName(""))
	if err != nil {
		return err
	}
	if err := project.verify(cwd); err != nil {
		return err
	}
	if err := checkReferences(&project.projectConfig, caps); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, ".zv.toml is valid; vault and all declared names are available")
	return err
}

func setVariables(caps *capabilities, name string) ([]string, error) {
	var vars []string
	for _, set := range caps.Sets {
		if set.Name == name {
			if vars != nil {
				return nil, errors.New("duplicate variable set name")
			}
			vars = set.Variables
		}
	}
	if vars == nil {
		return nil, errors.New("select a variable set from the list")
	}
	return vars, nil
}

func listedOnce[T comparable](items []T, name T) bool {
	i := slices.Index(items, name)
	return i >= 0 && !slices.Contains(items[i+1:], name)
}

func checkReferences(cfg *projectConfig, caps *capabilities) error {
	if cfg.Credentials != nil {
		if err := cfg.checkMCPScope(); err != nil {
			return err
		}
	}
	var failures []string
	checkNames := func(field string, declared, available []string) {
		for i, name := range declared {
			if !listedOnce(available, name) {
				failures = append(failures, fmt.Sprintf("%s item %d", field, i+1))
			}
		}
	}
	if cfg.Set != "" || len(cfg.Vars) > 0 || len(cfg.Map) > 0 {
		vars, err := setVariables(caps, cfg.setName(""))
		if err != nil {
			failures = append(failures, "set")
		} else {
			checkNames("vars", cfg.Vars, vars)
			// When vars is declared, the parser already requires each source to be in it.
			if cfg.Vars == nil {
				for i, pair := range cfg.Map {
					if !listedOnce(vars, pair[0]) {
						failures = append(failures, fmt.Sprintf("[map] item %d", i+1))
					}
				}
			}
		}
	}
	for i, set := range slices.Sorted(maps.Keys(cfg.Credentials)) {
		field := fmt.Sprintf("[mcp.credentials] group %d", i+1)
		vars, err := setVariables(caps, set)
		if err != nil {
			failures = append(failures, field)
		} else {
			checkNames(field, cfg.Credentials[set], vars)
		}
	}
	checkKey := func(field, name string) {
		if !listedOnce(caps.SSHKeys, capabilityName{Name: name}) {
			failures = append(failures, field)
		}
	}
	for i, key := range cfg.SSHKeys {
		checkKey(fmt.Sprintf("ssh_key item %d", i+1), key)
	}
	if gh := cfg.GitHub; gh != nil {
		vars, err := setVariables(caps, gh.setName("", cfg.Set))
		if err != nil {
			failures = append(failures, "[github].set (falls back to top-level set or ZV_GITHUB_SET)")
		} else if !listedOnce(vars, gh.TokenVar) {
			failures = append(failures, "[github].token_var")
		}
		if gh.SSHKey != "" {
			checkKey("[github].ssh_key", gh.SSHKey)
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf(".zv.toml validation failed; missing or duplicate names: %s", strings.Join(failures, ", "))
	}
	return nil
}

func checkInitTarget(cwd string, force bool) error {
	parent, err := os.Lstat(cwd)
	current, statErr := os.Stat(".")
	if err != nil || statErr != nil || !parent.IsDir() || !os.SameFile(parent, current) {
		return errors.New("parent directory of .zv.toml is invalid or changed")
	}
	info, err := os.Lstat(projectConfigName)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return errors.New(".zv.toml must be a regular file, not a symlink")
	case !force:
		return errors.New(".zv.toml already exists; pass --force to overwrite")
	}
	return nil
}

// Use the process working directory so renaming a parent cannot redirect a write.
func writeProject(cwd string, data []byte, force bool) error {
	f, err := os.CreateTemp(".", ".zv.toml-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := checkInitTarget(cwd, force); err != nil {
		return err
	}
	if force {
		return os.Rename(f.Name(), projectConfigName)
	}
	// Darwin's exclusive rename closes the race between Lstat and publishing a new file.
	src, dst := C.CString(f.Name()), C.CString(projectConfigName)
	defer C.free(unsafe.Pointer(src))
	defer C.free(unsafe.Pointer(dst))
	if result, err := C.renamex_np(src, dst, C.RENAME_EXCL); result != 0 {
		return fmt.Errorf("failed to create .zv.toml: %w", err)
	}
	return nil
}

type initWizard struct {
	in  *bufio.Scanner
	out io.Writer
}

func (w initWizard) ask(format string, args ...any) (string, error) {
	if _, err := fmt.Fprintf(w.out, format, args...); err != nil {
		return "", err
	}
	if !w.in.Scan() {
		return "", errors.New("input interrupted; .zv.toml was not written")
	}
	return w.in.Text(), nil
}

func confirmed(answer string) bool {
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

func (w initWizard) choose(label string, names []string) (string, error) {
	if len(names) == 0 {
		return "", nil
	}
	for {
		answer, err := w.ask("%s (%s, Enter to skip): ", label, strings.Join(names, ", "))
		if err != nil || answer == "" || slices.Contains(names, answer) {
			return answer, err
		}
		label = "choose a name from the list"
	}
}

func (w initWizard) guide(decl *initDeclaration, cwd string, b nameBroker) (*capabilities, error) {
	vault := os.Getenv("ZV_VAULT")
	if vault == "" {
		var err error
		vault, err = w.ask("Vault name: ")
		if err != nil {
			return nil, err
		}
	}
	decl.Vault = vault
	caps, err := describeInit(b, cwd, vault)
	if err != nil {
		return nil, err
	}
	var sets, keys []string
	for _, set := range caps.Sets {
		sets = append(sets, set.Name)
	}
	for _, key := range caps.SSHKeys {
		keys = append(keys, key.Name)
	}
	if decl.Set, err = w.choose("Variable set", sets); err != nil {
		return nil, err
	}
	if decl.Set != "" {
		names, err := setVariables(caps, decl.Set)
		if err != nil {
			return nil, err
		}
		raw, err := w.ask("Variable names (%s, comma-separated, Enter for whole set): ", strings.Join(names, ", "))
		if err != nil {
			return nil, err
		}
		if raw != "" {
			if decl.Vars, err = parseVars(raw); err != nil {
				return nil, err
			}
		}
	}
	if decl.SSHKey, err = w.choose("SSH key", keys); err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return caps, nil
	}
	answer, err := w.ask("Configure [github]? [y/N] ")
	if err != nil || !confirmed(answer) {
		return caps, err
	}
	gh := &githubConfig{}
	if gh.Host, err = w.ask("GitHub hostname (default github.com): "); err != nil {
		return nil, err
	}
	if gh.Set, err = w.choose("GitHub variable set (defaults to top-level set or ZV_GITHUB_SET)", sets); err != nil {
		return nil, err
	}
	names, err := setVariables(caps, gh.setName("", decl.Set))
	if err != nil {
		return nil, err
	}
	if gh.TokenVar, err = w.ask("GitHub token variable name (%s): ", strings.Join(names, ", ")); err != nil {
		return nil, err
	}
	if decl.SSHKey != "" {
		keys = []string{decl.SSHKey}
	}
	if gh.SSHKey, err = w.choose("GitHub SSH key", keys); err != nil {
		return nil, err
	}
	decl.GitHub = gh
	return caps, nil
}
