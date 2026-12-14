//go:build darwin

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const systemSSH = "/usr/bin/ssh"

// OpenSSH takes the first value. Avoid a previous agent's multiplexed connection
// and allow the scoped agent to offer its key even with a global IdentitiesOnly.
func agentOptions() []string {
	return []string{"-o", "IdentityAgent=SSH_AUTH_SOCK", "-o", "IdentitiesOnly=no", "-o", "ControlPath=none", "-o", "IdentityFile=none"}
}

// Keep the project key allowlist, approval and socket lifetime in the run path.
func sshRunArgs(args []string) ([]string, error) {
	flags := flag.NewFlagSet("ssh", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	vault := flags.String("vault", "", "")
	key := flags.String("key", "", "")
	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("%w；SSH 选项请放在 -- 后", err)
	}
	if strings.TrimSpace(*key) == "" || flags.NArg() == 0 {
		return nil, errors.New("用法：zv ssh [--vault 箱名] --key 密钥名 [--] [SSH 选项] 目标 [命令]")
	}
	out := []string{"run", "--ssh-key", *key}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "vault" {
			out = append(out, "--vault", *vault)
		}
	})
	return append(append(out, "--", systemSSH), flags.Args()...), nil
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
	for _, check := range []struct{ name, path string }{
		{"ZeroVault CLI", endpoint},
		{"ZeroVault SSH", filepath.Join(filepath.Dir(endpoint), "agent.sock")},
		{"Secretive", filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")},
		{"1Password", filepath.Join(home, "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")},
		{"1Password (~/.1password)", filepath.Join(home, ".1password/agent.sock")},
		{"SSH_AUTH_SOCK", os.Getenv("SSH_AUTH_SOCK")},
	} {
		status := "未找到"
		if check.path == "" {
			status = "未设置"
		} else if info, e := os.Stat(check.path); e == nil {
			status = "路径不是套接字"
			if info.Mode()&os.ModeSocket != 0 {
				status = "检测到套接字"
			}
		} else if !os.IsNotExist(e) {
			status = "无法检查"
		}
		fmt.Fprintf(w, "%s  %s\n", check.name, status)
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
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return inspectSSHConfig(w, f)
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
			if value != "SSH_AUTH_SOCK" && value != "$SSH_AUTH_SOCK" && value != "${SSH_AUTH_SOCK}" {
				fmt.Fprintf(w, "第 %d 行 IdentityAgent 匹配时会覆盖 SSH_AUTH_SOCK。可用 zv ssh --key 密钥名 目标。\n", n)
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
