package cli

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
)

// completionCommand prints a shell completion script. It is built from the
// command table, so a new command or flag shows up without anyone remembering
// to edit a script.
func completionCommand() command {
	return command{
		name:    "completion",
		args:    "bash | zsh | fish",
		summary: "print a shell completion script (source it from your shell profile)",
		local: func(env Env, _ *globals, args []string) error {
			if len(args) != 1 {
				return fmt.Errorf("%w: completion takes one of bash, zsh, fish", ErrUsage)
			}
			return writeCompletion(env.Out, args[0], commands())
		},
	}
}

// flagNames lists a command's flags, global ones included, as -x or --xyz.
func flagNames(cmd *command) []string {
	fs := flag.NewFlagSet(cmd.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	(&globals{}).register(fs)
	if cmd.register != nil {
		cmd.register(fs)
	}

	var names []string
	fs.VisitAll(func(f *flag.Flag) {
		if len(f.Name) == 1 {
			names = append(names, "-"+f.Name)
		} else {
			names = append(names, "--"+f.Name)
		}
	})
	sort.Strings(names)
	return names
}

func writeCompletion(w io.Writer, shell string, cmds []command) error {
	sorted := append([]command(nil), cmds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	switch shell {
	case "bash":
		_, err := io.WriteString(w, bashCompletion(sorted))
		return err
	case "zsh":
		// zsh runs bash completion functions through bashcompinit.
		_, err := io.WriteString(w, "autoload -U +X bashcompinit && bashcompinit\n"+bashCompletion(sorted))
		return err
	case "fish":
		_, err := io.WriteString(w, fishCompletion(sorted))
		return err
	default:
		return fmt.Errorf("%w: unknown shell %q (want bash, zsh or fish)", ErrUsage, shell)
	}
}

func bashCompletion(cmds []command) string {
	names := make([]string, 0, len(cmds)+2)
	var cases strings.Builder
	for i := range cmds {
		cmd := &cmds[i]
		names = append(names, cmd.name)
		fmt.Fprintf(&cases, "\t\t%s) COMPREPLY=( $(compgen -W %q -- \"$cur\") ) ;;\n",
			cmd.name, strings.Join(flagNames(cmd), " "))
	}
	names = append(names, "help", "version")

	return fmt.Sprintf(`# censys_go bash completion
_censys_go() {
	local cur="${COMP_WORDS[COMP_CWORD]}" cmd="" i
	for ((i = 1; i < COMP_CWORD; i++)); do
		case "${COMP_WORDS[i]}" in
			-*) ;;
			*) cmd="${COMP_WORDS[i]}"; break ;;
		esac
	done
	case "${COMP_WORDS[COMP_CWORD-1]}" in
		--field|--fields)
			# A list is completed after its last comma.
			local chosen=""
			[[ "$cur" == *,* ]] && chosen="${cur%%,*},"
			COMPREPLY=( $(compgen -P "$chosen" -W "$(censys_go fields 2>/dev/null)" -- "${cur##*,}") )
			return ;;
		-f|--output)
			COMPREPLY=( $(compgen -f -- "$cur") )
			return ;;
	esac
	if [[ -z "$cmd" && "$cur" != -* ]]; then
		COMPREPLY=( $(compgen -W %q -- "$cur") )
		return
	fi
	case "$cmd" in
%s		*) COMPREPLY=( $(compgen -W "--help" -- "$cur") ) ;;
	esac
}
complete -F _censys_go censys_go
`, strings.Join(names, " "), cases.String())
}

func fishCompletion(cmds []command) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `\'`) + "'" }

	var b strings.Builder
	b.WriteString(`# censys_go fish completion
complete -c censys_go -f

# Field names, completed after the last comma of a list.
function __censys_go_fields
	set -l token (commandline -ct | string replace -r -- '^--fields?=' '')
	set -l chosen (string match -r -- '^.*,' "$token")
	censys_go fields 2>/dev/null | string replace -r -- '^' "$chosen"
end

`)
	for i := range cmds {
		cmd := &cmds[i]
		fmt.Fprintf(&b, "complete -c censys_go -n __fish_use_subcommand -a %s -d %s\n", cmd.name, quote(cmd.summary))
		for _, name := range flagNames(cmd) {
			long := strings.TrimLeft(name, "-")
			flagKind := "-l"
			if len(long) == 1 {
				flagKind = "-s"
			}
			values := ""
			switch long {
			case "f", "output":
				values = " -r -F" // a file
			case "field", "fields":
				values = " -x -a '(__censys_go_fields)'"
			}
			fmt.Fprintf(&b, "complete -c censys_go -n '__fish_seen_subcommand_from %s' %s %s%s\n", cmd.name, flagKind, long, values)
		}
	}
	return b.String()
}
