//go:build darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Keep completion entirely static, including the options for the gh wrapper.
var completionCommands = []struct {
	name, options string
}{
	{"run", "--vault --set --vars --map --file-var --ssh-key --clean-env --redact"},
	{"vars", "--vault --set --json --names-only"},
	{"ssh", "--vault --key"},
	{"doctor", ""},
	{"init", "--vault --set --vars --ssh-key --github-host --github-set --github-token-var --github-ssh-key --check --force"},
	{"gh", "--vault --set --token-var --host --ssh-key --no-ssh --clean-env --redact --timeout"},
	{"mcp", "--clean-env"},
	{"completion", "zsh bash fish"},
}

func runCompletion(args []string, output io.Writer) error {
	flags := newCommandFlags("completion")
	if err := flags.parse(args); err != nil {
		return err
	}
	const usage = "usage: zv completion zsh|bash|fish"
	if flags.NArg() != 1 {
		return errors.New(usage)
	}
	var names []string
	for _, cmd := range completionCommands {
		names = append(names, cmd.name)
	}
	commands := strings.Join(names, " ")
	var script strings.Builder
	switch flags.Arg(0) {
	case "bash":
		fmt.Fprintf(&script, `_zv() {
    local choices='%s --help --licenses'
    if (( COMP_CWORD > 1 )); then
        case "${COMP_WORDS[1]}" in
`, commands)
		for _, cmd := range completionCommands {
			fmt.Fprintf(&script, "            %s) choices='%s --help' ;;\n", cmd.name, cmd.options)
		}
		script.WriteString(`        esac
    fi
    COMPREPLY=( $(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -F _zv zv
`)
	case "zsh":
		fmt.Fprintf(&script, `#compdef zv
_zv() {
    if (( CURRENT == 2 )); then
        compadd -- %s --help --licenses
        return
    fi
    case "$words[2]" in
`, commands)
		for _, cmd := range completionCommands {
			fmt.Fprintf(&script, "        %s) compadd -- %s --help ;;\n", cmd.name, cmd.options)
		}
		script.WriteString(`    esac
}
if [[ $funcstack[1] == _zv ]]; then
    _zv
else
    compdef _zv zv
fi
`)
	case "fish":
		fmt.Fprintf(&script, "complete -c zv -f -n __fish_use_subcommand -a '%s'\n", commands)
		script.WriteString("complete -c zv -f -n __fish_use_subcommand -l licenses\ncomplete -c zv -f -l help\n")
		for _, cmd := range completionCommands {
			for option := range strings.FieldsSeq(cmd.options) {
				if name, ok := strings.CutPrefix(option, "--"); ok {
					fmt.Fprintf(&script, "complete -c zv -f -n '__fish_seen_subcommand_from %s' -l %s\n", cmd.name, name)
				} else {
					fmt.Fprintf(&script, "complete -c zv -f -n '__fish_seen_subcommand_from %s' -a %s\n", cmd.name, option)
				}
			}
		}
	default:
		return errors.New(usage)
	}
	_, err := io.WriteString(output, script.String())
	return err
}
