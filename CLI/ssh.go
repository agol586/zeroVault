//go:build darwin

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const systemSSH = "/usr/bin/ssh"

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
	if *key == "" || flags.NArg() == 0 {
		return nil, errors.New("用法：zv ssh [--vault 箱名] --key 密钥名 [--] [SSH 选项] 目标 [命令]")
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
	status, selected := socketStatus(os.Getenv("SSH_AUTH_SOCK"))
	cliState, cli := socketStatus(endpoint)
	fmt.Fprintf(w, "ZeroVault CLI  %s\n", cliState)
	var matches []string
	for _, check := range []struct{ name, path string }{
		{"ZeroVault SSH", filepath.Join(filepath.Dir(endpoint), "agent.sock")},
		{"Secretive", filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")},
		{"1Password", filepath.Join(home, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")},
		{"1Password (~/.1password)", filepath.Join(home, ".1password/agent.sock")},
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
	switch {
	case len(matches) > 0:
		fmt.Fprintf(w, "SSH_AUTH_SOCK 与 %s 指向同一套接字。\n", strings.Join(matches, "、"))
	case selected != nil:
		// Also check the conventional CLI endpoint if the two variables were swapped.
		_, sibling := socketStatus(filepath.Join(filepath.Dir(endpoint), "cli.sock"))
		if os.SameFile(selected, cli) || os.SameFile(selected, sibling) {
			fmt.Fprintln(w, "SSH_AUTH_SOCK 指向 CLI 端点。使用 ZeroVault 时请将 SSH_AUTH_SOCK 指向 agent.sock。")
		} else {
			fmt.Fprintln(w, "SSH_AUTH_SOCK 未匹配上述代理路径。")
		}
	}
	fmt.Fprintln(w, "仅检查套接字路径和 ~/.ssh/config 指令，不连接代理或执行 Match。")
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

func inspectSSHConfig(w io.Writer, r io.Reader) error {
	scan := bufio.NewScanner(r)
	indirect := false
	limited := 0
	for n := 1; scan.Scan(); n++ {
		fields := strings.FieldsFunc(scan.Text(), func(c rune) bool { return c == ' ' || c == '\t' || c == '=' })
		if len(fields) < 2 {
			continue
		}
		value := strings.Trim(fields[1], "\"")
		switch strings.ToLower(fields[0]) {
		case "include", "match":
			indirect = true
		case "identityagent":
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
	if limited > 0 {
		fmt.Fprintf(w, "有 %d 处 IdentitiesOnly yes，匹配时仅使用配置的身份。\n", limited)
	}
	if indirect {
		fmt.Fprintln(w, "存在 Include 或 Match，未展开。实际配置取决于目标主机。")
	}
	return scan.Err()
}
