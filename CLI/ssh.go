//go:build darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const systemSSH = "/usr/bin/ssh"
const systemSSHKeygen = "/usr/bin/ssh-keygen"

func gitConfigCount(raw string) uint64 {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return uint64(n)
}

func appendGitConfigEnv(env []string, key, value string) []string {
	var count uint64
	for _, pair := range env {
		if raw, ok := strings.CutPrefix(pair, "GIT_CONFIG_COUNT="); ok {
			count = gitConfigCount(raw)
		}
	}
	index := strconv.FormatUint(count, 10)
	env = setEnv(env, "GIT_CONFIG_COUNT", strconv.FormatUint(count+1, 10))
	env = setEnv(env, "GIT_CONFIG_KEY_"+index, key)
	return setEnv(env, "GIT_CONFIG_VALUE_"+index, value)
}

// OpenSSH takes the first value. Avoid a previous agent's multiplexed connection
// and allow the scoped agent to offer its key even with a global IdentitiesOnly.
func agentOptions() []string {
	return []string{"-o", "IdentityAgent=SSH_AUTH_SOCK", "-o", "IdentitiesOnly=no", "-o", "ControlPath=none", "-o", "IdentityFile=none"}
}

// Keep the project key allowlist, approval and socket lifetime in the run path.
func sshRunArgs(args []string) ([]string, error) {
	flags := newCommandFlags("ssh")
	vault := flags.scope("vault", "目标保险箱")
	key := flags.scope("key", "SSH 密钥名")
	if err := flags.parse(args); err != nil {
		return nil, fmt.Errorf("%w。请将 SSH 选项放在 -- 后", err)
	}
	if flags.NArg() == 0 {
		return nil, errors.New("用法：zv ssh [--vault 箱名] [--key 密钥名] [--] [SSH 选项] 目标 [命令]")
	}
	if *key == "" {
		cwd, err := absoluteDir("")
		if err != nil {
			return nil, err
		}
		cfg, err := readProject(cwd)
		if err != nil {
			return nil, err
		}
		switch len(cfg.SSHKeys) {
		case 0:
			return nil, errors.New("未找到项目 SSH 密钥，请用 --key 指定或在 .zv.toml 声明 ssh_key")
		case 1:
			*key = cfg.SSHKeys[0]
		default:
			return nil, errors.New(".zv.toml 声明了多把 SSH 密钥，请用 --key 指定其中一把")
		}
	}
	out := []string{"run", "--ssh-key", *key}
	if *vault != "" {
		out = append(out, "--vault", *vault)
	}
	return append(append(out, "--", systemSSH), flags.Args()...), nil
}

func socketStatus(path string) (string, os.FileInfo) {
	if path == "" {
		return "未设置", nil
	}
	info, err := os.Stat(path)
	switch {
	case os.IsNotExist(err):
		return "未找到", nil
	case err != nil:
		return "无法检查", nil
	case info.Mode()&os.ModeSocket == 0:
		return "路径不是套接字", nil
	default:
		return "检测到套接字", info
	}
}

func doctor(w io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	endpoint, err := hostEndpoint()
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "ZeroVault", hostBundleIdentifier)
	sock := os.Getenv("SSH_AUTH_SOCK")
	status, selected := socketStatus(sock)
	cliState, cli := socketStatus(endpoint)
	fmt.Fprintf(w, "ZeroVault CLI  %s\n", cliState)
	var matches []string
	for _, check := range []struct{ name, path string }{
		{"ZeroVault SSH", filepath.Join(filepath.Dir(endpoint), "agent.sock")},
		{"Secretive", filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")},
		{"1Password", filepath.Join(home, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")},
		{"1Password (~/.1password)", filepath.Join(home, ".1password/agent.sock")},
		{"Bitwarden", filepath.Join(home, "Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock")},
		{"Bitwarden (~)", filepath.Join(home, ".bitwarden-ssh-agent.sock")},
	} {
		state, socket := socketStatus(check.path)
		fmt.Fprintf(w, "%s  %s\n", check.name, state)
		// Compare file identities, not path spellings. Agent paths are often symlinks.
		if socket == nil {
			continue
		}
		if cli != nil && os.SameFile(cli, socket) {
			fmt.Fprintf(w, "ZV_SOCKET 与 %s 指向同一套接字，请检查 ZV_SOCKET 是否指向 cli.sock。\n", check.name)
		}
		if selected != nil && os.SameFile(selected, socket) {
			matches = append(matches, check.name)
		}
	}
	fmt.Fprintf(w, "SSH_AUTH_SOCK  %s\n", status)
	launchd := strings.HasPrefix(sock, "/private/tmp/com.apple.launchd.") || strings.HasPrefix(sock, "/tmp/com.apple.launchd.")
	if launchd {
		fmt.Fprintln(w, "SSH_AUTH_SOCK 使用 macOS 系统 launchd 代理路径。")
	}
	switch {
	case len(matches) > 0:
		fmt.Fprintf(w, "SSH_AUTH_SOCK 与 %s 指向同一套接字。\n", strings.Join(matches, "、"))
	case selected != nil:
		// Also check the conventional CLI endpoint if the two variables were swapped.
		_, sibling := socketStatus(filepath.Join(filepath.Dir(endpoint), "cli.sock"))
		if os.SameFile(selected, cli) || os.SameFile(selected, sibling) {
			fmt.Fprintln(w, "SSH_AUTH_SOCK 指向 CLI 端点。使用 ZeroVault 时请将 SSH_AUTH_SOCK 指向 agent.sock。")
		} else if !launchd {
			fmt.Fprintln(w, "SSH_AUTH_SOCK 未匹配上述代理路径。")
		}
	}
	inspectProject(w)
	inspectGitSigning(w, home)
	fmt.Fprintln(w, "仅做只读检查，不连接代理，不执行 SSH Match。")
	path := filepath.Join(home, ".ssh", "config")
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("无法检查 ~/.ssh/config")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("无法打开 ~/.ssh/config")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return errors.New("~/.ssh/config 已变化，请重试")
	}
	if err := inspectSSHConfig(w, f); err != nil {
		return errors.New("未能完整读取 ~/.ssh/config")
	}
	return nil
}

// Project names can themselves be paths. Keep only masked labels in shareable output.
func maskedProjectName(name string) string {
	if name == "" {
		return "未设置"
	}
	runes := []rune(name)
	if len(runes) < 3 || strings.ContainsAny(name, "/\\") || !validScopeName(name) {
		return "已隐藏"
	}
	masked := string(runes[0]) + "…" + string(runes[len(runes)-1])
	if masked == name {
		return "已隐藏"
	}
	return masked
}

func inspectProject(w io.Writer) {
	cwd, err := absoluteDir("")
	if err != nil {
		fmt.Fprintln(w, ".zv.toml  无法检查工作目录")
		return
	}
	cfg, err := readProject(cwd)
	if err != nil {
		fmt.Fprintln(w, ".zv.toml  配置无效或无法读取")
		return
	}
	if cfg.Path == "" {
		fmt.Fprintln(w, ".zv.toml  未找到")
		return
	}
	var names []string
	for _, name := range cfg.SSHKeys {
		names = append(names, maskedProjectName(name))
	}
	fmt.Fprintf(w, ".zv.toml  有效（名称已脱敏） vault=%s set=%s vars=%d ssh_key=%d %s\n",
		maskedProjectName(cfg.vaultName("")), maskedProjectName(cfg.setName("")), len(cfg.Vars), len(names), strings.Join(names, "、"))
	if cfg.Credentials != nil || len(cfg.SSHKeys) > 0 {
		var count int
		for _, variables := range cfg.Credentials {
			count += len(variables)
		}
		fmt.Fprintf(w, "MCP 声明  环境变量集=%d 变量=%d SSH 密钥=%d\n", len(cfg.Credentials), count, len(cfg.SSHKeys))
		if err := cfg.checkMCPScope(); err != nil {
			fmt.Fprintf(w, "MCP 无法配对  %s\n", err)
		}
	}
	if gh := cfg.GitHub; gh != nil {
		fmt.Fprintf(w, "[github]  host=%s set=%s token_var=%s ssh_key=%s\n",
			maskedProjectName(gh.Host), maskedProjectName(gh.Set), maskedProjectName(gh.TokenVar), maskedProjectName(gh.SSHKey))
	}
}

func gitFileStatus(home, path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		path = filepath.Join(home, rest)
	}
	// Check access without opening the file, which may be a private key.
	const readAccess = 4 // R_OK
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || syscall.Access(path, readAccess) != nil {
		return "文件不可读"
	}
	return "文件可读"
}

func inspectGitSigning(w io.Writer, home string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, key := range []string{"gpg.format", "user.signingkey", "gpg.ssh.program", "gpg.ssh.allowedSignersFile"} {
		out, err := exec.CommandContext(ctx, "git", "config", "--get", key).Output()
		var exit *exec.ExitError
		if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
			fmt.Fprintf(w, "Git %s  无法检查\n", key)
			continue
		}
		value := strings.TrimSuffix(string(out), "\n")
		fmt.Fprintf(w, "Git %s  %s\n", key, gitSigningStatus(home, key, value))
	}
}

func gitSigningStatus(home, key, value string) string {
	if value == "" {
		if key == "gpg.ssh.program" {
			return "未设置，可能使用 Homebrew OpenSSH"
		}
		return "未设置"
	}
	switch key {
	case "gpg.format":
		if value == "ssh" {
			return "使用 SSH 签名"
		}
		return "未使用 SSH 签名"
	case "gpg.ssh.program":
		if value == systemSSHKeygen {
			return "使用系统 ssh-keygen"
		}
		return "未使用系统 ssh-keygen"
	case "user.signingkey":
		if strings.HasPrefix(value, "key::") || strings.HasPrefix(value, "ssh-") || strings.HasPrefix(value, "sk-ssh-") {
			return "已设置内联公钥"
		}
	}
	return gitFileStatus(home, value)
}

func inspectSSHConfig(w io.Writer, r io.Reader) error {
	scan := bufio.NewScanner(r)
	indirect := false
	var wildcard, wildcardAgent, githubConflict bool
	limited := 0
	for n := 1; scan.Scan(); n++ {
		fields := strings.FieldsFunc(scan.Text(), func(c rune) bool { return c == ' ' || c == '\t' || c == '=' })
		if len(fields) < 2 {
			continue
		}
		value := strings.Trim(fields[1], "\"")
		switch strings.ToLower(fields[0]) {
		case "host":
			wildcard = false
			for _, field := range fields[1:] {
				if strings.HasPrefix(field, "#") {
					break
				}
				host := strings.ToLower(strings.Trim(field, "\""))
				if host == "*" {
					wildcard = true
				}
				if wildcardAgent && (host == "github.com" || strings.HasPrefix(host, "github.com-") || strings.HasSuffix(host, ".github.com")) {
					githubConflict = true
				}
			}
		case "match":
			wildcard = false
			indirect = true
		case "include":
			indirect = true
		case "identityagent":
			wildcardAgent = wildcardAgent || wildcard
			if strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "第 %d 行 IdentityAgent none 匹配时会禁用 SSH 代理。\n", n)
			} else if value != "SSH_AUTH_SOCK" && value != "$SSH_AUTH_SOCK" && value != "${SSH_AUTH_SOCK}" {
				fmt.Fprintf(w, "第 %d 行 IdentityAgent 匹配时会覆盖 SSH_AUTH_SOCK。可用 zv ssh --key 密钥名 目标。\n", n)
			}
		case "controlpath":
			if !strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "第 %d 行 ControlPath 匹配时可能复用已有连接，无需再次签名。\n", n)
			}
		case "identityfile":
			if !strings.EqualFold(value, "none") {
				fmt.Fprintf(w, "第 %d 行 IdentityFile 匹配时还可能使用指定的身份文件。\n", n)
			}
		case "identitiesonly":
			if strings.EqualFold(value, "yes") {
				limited++
			}
		}
	}
	if githubConflict {
		fmt.Fprintln(w, "前置 Host * 的 IdentityAgent 可能覆盖 GitHub 配置，请将 GitHub 主机段移到 Host * 之前。")
	}
	if limited > 0 {
		fmt.Fprintf(w, "有 %d 处 IdentitiesOnly yes，匹配时仅使用配置的身份。\n", limited)
	}
	if indirect {
		fmt.Fprintln(w, "存在 Include 或 Match，未展开。实际配置取决于目标主机。")
	}
	return scan.Err()
}
