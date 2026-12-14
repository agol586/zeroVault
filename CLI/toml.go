//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const projectConfigName = ".zv.toml"

// projectConfig 是仓库级零明文声明：只含名称，不含任何密钥值。
type projectConfig struct {
	Path     string
	Vault    string
	Set      string
	Vars     []string
	Map      [][2]string
	Services []string
	SSHKeys  []string
}

// parseProjectConfig 解析 .zv.toml 的受限子集：字符串、字符串数组与 [map] 表。未知键一律拒绝。
func parseProjectConfig(text string) (*projectConfig, error) {
	if len(text) > 64*1024 {
		return nil, errors.New(".zv.toml 过大")
	}
	cfg := &projectConfig{}
	inMap := false
	seen := map[string]bool{}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for n := 0; n < len(lines); n++ {
		line := strings.TrimSpace(stripComment(lines[n]))
		if line == "" {
			continue
		}
		fail := func(reason string) error { return fmt.Errorf(".zv.toml 第 %d 行：%s", n+1, reason) }
		if line == "[map]" {
			if inMap {
				return nil, fail("重复的 [map] 表")
			}
			inMap = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			return nil, fail("不支持的表")
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" {
			return nil, fail("应为 键 = 值")
		}
		if strings.HasPrefix(value, "[") {
			for !strings.HasSuffix(value, "]") {
				if n+1 >= len(lines) {
					return nil, fail("数组未闭合")
				}
				n++
				value += " " + strings.TrimSpace(stripComment(lines[n]))
			}
		}
		if inMap {
			dst, err := parseString(value)
			if err != nil || !varName.MatchString(key) || !varName.MatchString(dst) {
				return nil, fail("[map] 应为 SRC = \"DST\"，且均为变量名")
			}
			cfg.Map = append(cfg.Map, [2]string{key, dst})
			continue
		}
		if seen[key] {
			return nil, fail("重复的键 " + key)
		}
		seen[key] = true
		switch key {
		case "vault", "set":
			s, err := parseString(value)
			if err != nil || s == "" {
				return nil, fail(key + " 应为非空字符串")
			}
			if key == "vault" {
				cfg.Vault = s
			} else {
				cfg.Set = s
			}
		case "vars", "services", "ssh_key":
			list, err := parseStringList(value)
			if err != nil {
				return nil, fail(key + " 应为字符串或字符串数组")
			}
			for _, item := range list {
				if item == "" || len(item) > 256 || strings.ContainsAny(item, "\x00\n") || (key == "vars" && !varName.MatchString(item)) {
					return nil, fail(key + " 含无效的值")
				}
			}
			switch key {
			case "vars":
				cfg.Vars = list
			case "services":
				cfg.Services = list
			default:
				cfg.SSHKeys = list
			}
		default:
			return nil, fail("未知的键 " + key + "（.zv.toml 只能声明名称，不能含密钥值）")
		}
	}
	for _, pair := range cfg.Map {
		if cfg.Vars != nil && !containsString(cfg.Vars, pair[0]) {
			return nil, fmt.Errorf(".zv.toml 的 [map] 来源变量 %s 不在 vars 中", pair[0])
		}
	}
	return cfg, nil
}

func stripComment(line string) string {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return line[:i]
		}
	}
	return line
}

func parseString(value string) (string, error) {
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return value[1 : len(value)-1], nil
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return strconv.Unquote(value)
	}
	return "", errors.New("不是字符串")
}

func parseStringList(value string) ([]string, error) {
	if !strings.HasPrefix(value, "[") {
		s, err := parseString(value)
		return []string{s}, err
	}
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(value, "["), "]"))
	list := []string{}
	for inner != "" {
		if inner[0] != '"' && inner[0] != '\'' {
			return nil, errors.New("数组元素应为字符串")
		}
		end := -1
		for i := 1; i < len(inner); i++ {
			if inner[0] == '"' && inner[i] == '\\' {
				i++
			} else if inner[i] == inner[0] {
				end = i
				break
			}
		}
		if end < 0 {
			return nil, errors.New("字符串未闭合")
		}
		s, err := parseString(inner[:end+1])
		if err != nil {
			return nil, err
		}
		list = append(list, s)
		inner = strings.TrimSpace(inner[end+1:])
		if inner == "" {
			break
		}
		if inner[0] != ',' {
			return nil, errors.New("缺少逗号")
		}
		inner = strings.TrimSpace(inner[1:])
	}
	return list, nil
}

// findProjectConfig 自 dir 向上查找 .zv.toml，止于主目录或根目录；未找到返回 nil。
func findProjectConfig(dir string) (*projectConfig, error) {
	home, _ := os.UserHomeDir()
	for {
		path := filepath.Join(dir, projectConfigName)
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return nil, errors.New(path + " 必须是普通文件")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			cfg, err := parseProjectConfig(string(data))
			if err != nil {
				return nil, fmt.Errorf("%s：%w", path, err)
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
		dir = parent
	}
}
