//go:build darwin

package main

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const projectConfigName = ".zv.toml"
const projectConfigLimit = 64 * 1024

// projectConfig is a repo-level declaration containing names only, never secret values.
type projectConfig struct {
	Path        string
	Vault       string
	Set         string
	Vars        []string
	Map         [][2]string
	SSHKeys     []string
	GitHub      *githubConfig
	Credentials map[string][]string
}

type githubConfig struct {
	Host     string `toml:"host,omitempty"`
	Set      string `toml:"set,omitempty"`
	TokenVar string `toml:"token_var"`
	SSHKey   string `toml:"ssh_key,omitempty"`
}

var githubHostLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func normalizeGitHubHost(host string) (string, error) {
	for label := range strings.SplitSeq(host, ".") {
		if len(host) > 253 || !githubHostLabel.MatchString(label) {
			return "", errors.New(".zv.toml [github].host must be an ASCII hostname")
		}
	}
	return strings.ToLower(host), nil
}

func parseMCPCredentials(value any) (map[string][]string, error) {
	table, ok := value.(map[string]any)
	sets, valid := table["credentials"].(map[string]any)
	if !ok || !valid || len(table) != 1 || len(sets) > 32 {
		return nil, errors.New(".zv.toml [mcp] may declare only a credentials table")
	}
	credentials := make(map[string][]string, len(sets))
	for name, raw := range sets {
		names, ok := raw.([]any)
		if !validScopeName(name) || name == "*" || len(name) > 128 || !ok || len(names) == 0 || len(names) > 256 {
			return nil, errors.New(".zv.toml [mcp.credentials] must map each set name to a non-empty array of variable names")
		}
		seen := map[string]bool{}
		for _, entry := range names {
			variable, ok := entry.(string)
			if !ok || len(variable) > 256 || !varName.MatchString(variable) || reservedDestination(variable) || seen[variable] {
				return nil, errors.New(".zv.toml [mcp.credentials] contains an invalid, reserved, or duplicate variable name")
			}
			seen[variable] = true
			credentials[name] = append(credentials[name], variable)
		}
	}
	return credentials, nil
}

func parseGitHubConfig(value any) (*githubConfig, error) {
	table, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New(".zv.toml github must be a table")
	}
	gh := &githubConfig{Host: "github.com"}
	for _, key := range slices.Sorted(maps.Keys(table)) {
		switch key {
		case "host":
			host, _ := table[key].(string)
			name, err := normalizeGitHubHost(host)
			if err != nil {
				return nil, err
			}
			gh.Host = name
		case "token_var":
			gh.TokenVar, _ = table[key].(string)
		case "set", "ssh_key":
			name, ok := projectName(table[key])
			if !ok {
				return nil, fmt.Errorf(".zv.toml [github].%s has an invalid name", key)
			}
			if key == "set" {
				gh.Set = name
			} else {
				gh.SSHKey = name
			}
		default:
			return nil, errors.New(".zv.toml [github] contains unknown fields; only names may be declared")
		}
	}
	if !varName.MatchString(gh.TokenVar) {
		return nil, errors.New(".zv.toml [github].token_var must be a valid variable name")
	}
	return gh, nil
}

// Resolve links before cleaning ".." so the declaration matches the actual directory.
func absoluteDir(path string) (string, error) {
	if path == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = cwd
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("cwd must be an absolute path")
	}
	return filepath.EvalSymlinks(path)
}

func directoryID(path string) string {
	var stat syscall.Stat_t
	if syscall.Stat(path, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return ""
	}
	// Include creation time and generation to distinguish recycled file numbers.
	identity := fmt.Sprintf("%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Gen, stat.Birthtimespec.Sec, stat.Birthtimespec.Nsec)
	digest := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("%x", digest[:16])
}

// Include the file path and directory identity. Explicit empty lists restrict
// access, so comparison must distinguish them from omitted lists.
type projectSnapshot struct {
	projectConfig
	directory string
}

func readProject(cwd string) (projectSnapshot, error) {
	project := projectSnapshot{directory: directoryID(cwd)}
	if project.directory == "" || !utf8.ValidString(cwd) {
		return projectSnapshot{}, errors.New("working directory is unavailable")
	}
	cfg, err := findProjectConfig(cwd)
	if err != nil {
		return projectSnapshot{}, err
	}
	if cfg != nil {
		project.projectConfig = *cfg
	}
	return project, nil
}

func (project projectSnapshot) verify(cwd string) error {
	current, err := readProject(cwd)
	if err != nil || !reflect.DeepEqual(current, project) {
		return errors.New("working directory or project declaration changed; delivery aborted. Check config and retry")
	}
	return nil
}

// TOML owns syntax and escaping. Validate the decoded schema with exact key
// matching, and never include untrusted names or decoder excerpts in errors.
func parseProjectConfig(text string) (*projectConfig, error) {
	if len(text) > projectConfigLimit {
		return nil, errors.New(".zv.toml is too large")
	}
	if !utf8.ValidString(text) {
		return nil, errors.New(".zv.toml must be valid UTF-8")
	}
	var fields map[string]any
	if err := toml.Unmarshal([]byte(text), &fields); err != nil {
		var syntax *toml.DecodeError
		if errors.As(err, &syntax) {
			row, col := syntax.Position()
			return nil, fmt.Errorf(".zv.toml syntax error at line %d, column %d", row, col)
		}
		return nil, errors.New("invalid .zv.toml format")
	}

	cfg := &projectConfig{}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		value := fields[key]
		switch key {
		case "vault", "set":
			name, ok := projectName(value)
			if !ok {
				return nil, fmt.Errorf(".zv.toml %s has an invalid name", key)
			}
			if key == "vault" {
				cfg.Vault = name
			} else {
				cfg.Set = name
			}
		case "vars", "ssh_key":
			items, ok := value.([]any)
			if !ok {
				items = []any{value}
			}
			// Explicit [] denies access. Keep it distinct from an absent field.
			names := make([]string, len(items))
			for i, item := range items {
				name, ok := projectName(item)
				if !ok || (key == "vars" && !varName.MatchString(name)) {
					return nil, fmt.Errorf(".zv.toml %s item %d is invalid", key, i+1)
				}
				names[i] = name
			}
			switch key {
			case "vars":
				cfg.Vars = names
			case "ssh_key":
				cfg.SSHKeys = names
			}
		case "mcp":
			credentials, err := parseMCPCredentials(value)
			if err != nil {
				return nil, err
			}
			cfg.Credentials = credentials
		case "github":
			gh, err := parseGitHubConfig(value)
			if err != nil {
				return nil, err
			}
			cfg.GitHub = gh
		case "map":
			table, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New(".zv.toml map must be a table of variable name mappings")
			}
			// Project snapshots must compare equal across independent reads.
			for i, src := range slices.Sorted(maps.Keys(table)) {
				dst, ok := table[src].(string)
				if !ok || !varName.MatchString(src) || !varName.MatchString(dst) {
					return nil, fmt.Errorf(".zv.toml [map] item %d must map variable names", i+1)
				}
				cfg.Map = append(cfg.Map, [2]string{src, dst})
			}
		default:
			return nil, errors.New(".zv.toml contains unknown fields; only names may be declared")
		}
	}
	if gh := cfg.GitHub; gh != nil && gh.SSHKey != "" && cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, gh.SSHKey) {
		return nil, errors.New(".zv.toml [github].ssh_key is not listed in top-level ssh_key")
	}
	for i, pair := range cfg.Map {
		if cfg.Vars != nil && !slices.Contains(cfg.Vars, pair[0]) {
			return nil, fmt.Errorf(".zv.toml [map] item %d source is not listed in vars", i+1)
		}
	}
	return cfg, nil
}

func validScopeText(text string) bool {
	return utf8.ValidString(text) && strings.TrimSpace(text) != "" && strings.IndexFunc(text, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

func validScopeName(name string) bool {
	return len(name) <= 256 && validScopeText(name)
}

var errScope = errors.New("check vault, variable set, and SSH key names: non-empty single-line text up to 256 bytes with no control or format characters")

// Validate the effective scope after flags, project settings and environment defaults.
func validScope(vault, set, key string) bool {
	return validScopeName(vault) && (set == "" || validScopeName(set)) && (key == "" || validScopeName(key))
}

func (cfg projectConfig) permitsVault(vault string) bool {
	return validScopeName(vault) && (cfg.Vault == "" || vault == cfg.Vault)
}

// Command flags may narrow a declaration. GitHub has its own named credential.
func (cfg projectConfig) checkPlan(p runPlan) error {
	refused := errors.New("specify a target vault and stay within the credential scope declared in .zv.toml")
	if !cfg.permitsVault(p.Vault) || p.SSHKey != "" && cfg.SSHKeys != nil && !slices.Contains(cfg.SSHKeys, p.SSHKey) {
		return refused
	}
	if p.Set == "" {
		return nil
	}
	if p.github && cfg.GitHub != nil {
		if set := cmp.Or(cfg.GitHub.Set, cfg.Set); set != "" && set != p.Set {
			return refused
		}
		if len(p.Vars) != 1 || p.Vars[0] != cfg.GitHub.TokenVar || len(p.FileVars) != 0 {
			return refused
		}
		if p.SSHKey != "" && cfg.SSHKeys == nil && cfg.GitHub.SSHKey != "" && p.SSHKey != cfg.GitHub.SSHKey {
			return refused
		}
		return nil
	}
	if cfg.Set != "" && p.Set != cfg.Set {
		return refused
	}
	if cfg.Vars != nil {
		if p.Vars == nil && len(p.FileVars) == 0 {
			return refused
		}
		for _, name := range p.Vars {
			if !slices.Contains(cfg.Vars, name) {
				return refused
			}
		}
		for _, pair := range p.FileVars {
			if !slices.Contains(cfg.Vars, pair[1]) {
				return refused
			}
		}
	}
	return nil
}

func (cfg projectConfig) vaultName(explicit string) string {
	return cmp.Or(explicit, cfg.Vault, os.Getenv("ZV_VAULT"))
}

func (cfg projectConfig) setName(explicit string) string {
	return cmp.Or(explicit, cfg.Set, os.Getenv("ZV_SET"))
}

func projectName(value any) (string, bool) {
	name, ok := value.(string)
	return name, ok && validScopeName(name)
}

// findProjectConfig walks up from dir searching for .zv.toml, stopping at home or root.
func findProjectConfig(dir string) (*projectConfig, error) {
	home, _ := os.UserHomeDir()
	homeInfo, _ := os.Stat(home)
	for {
		path := filepath.Join(dir, projectConfigName)
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return nil, errors.New(path + " must be a regular file")
			}
			file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return nil, err
			}
			defer file.Close()
			opened, err := file.Stat()
			if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
				return nil, errors.New(path + " changed; retry")
			}
			data, err := io.ReadAll(io.LimitReader(file, projectConfigLimit+1))
			if err != nil {
				return nil, err
			}
			cfg, err := parseProjectConfig(string(data))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			cfg.Path = path
			return cfg, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		parent := filepath.Dir(dir)
		if parent == dir || dir == home {
			return nil, nil
		}
		if homeInfo != nil {
			current, err := os.Stat(dir)
			if err != nil {
				return nil, err
			}
			if os.SameFile(current, homeInfo) {
				return nil, nil
			}
		}
		dir = parent
	}
}
