package policy

import "strings"

// THE OBSERVER COMMAND AS TEXT ANOTHER PROGRAM RUNS (ledger V1492-GUARD-21,
// v1.49.2 lane GUARD lane-3).
//
// Three readers, each a table of the forms it knows:
//
//   - A shell reading its commands from standard input, fed by a producer
//     whose text the line spells out (`echo 'observer guard approve x' | sh`,
//     `printf 'rm -rf ~\n' | bash -s`, `'...' | pwsh -Command -`, `cat <<EOF |
//     sh`): the text is parsed as a line in that shell's dialect, one level
//     down (pipedShellUnits).
//   - npm's `npx -c LINE` and `npm exec -c LINE` (`--call`): the line runs
//     in npm's script shell (npmCallLine).
//   - An interpreter one-liner whose code names an Observer guard, grant or
//     consent verb as words (`subprocess.run(['observer','guard','approve',
//     'x'])`, `execSync('observer guard approve x')`): an ask, the guard
//     cannot tell whether the code runs it (matchObserverVerbInInlineCode).
//
// A script file and a package.json script are not read: the evaluator has
// no file seam, so their text is not in the event (an accepted residual,
// the row's status says why).

// pipedShellUnits returns the units of the text a pipe producer feeds the
// shell cmd reads its commands from (u's separator is the pipe), parsed in
// that shell's dialect; nil for any other unit.
func pipedShellUnits(cmd *Command, u unit, prior []Command, st parseState) []Command {
	if u.sep != sepPipe {
		return nil
	}
	d, ok := stdinShellDialect(cmd)
	if !ok {
		return nil
	}
	prod := pipedShellProducer(cmd, prior)
	if prod == nil {
		return nil
	}
	var out []Command
	for _, text := range producedText(prod) {
		if strings.TrimSpace(text) != "" {
			out = append(out, unwrapPayload(cmd, text, d, "shell", st)...)
		}
	}
	return out
}

// pipedShellProducer returns the unit just before cmd in its pipeline among the
// units already built (the first one built for that step: its own
// reading, not a runner's other reading).
func pipedShellProducer(cmd *Command, prior []Command) *Command {
	if cmd.seq == nil {
		return nil
	}
	for i := range prior {
		c := &prior[i]
		if c.seq == cmd.seq && c.seqPos == cmd.seqPos-1 && c.Depth == cmd.Depth {
			return c
		}
	}
	return nil
}

// stdinShellDialect reports a shell unit that reads its commands from
// standard input, and the dialect it reads them in: a POSIX shell with no
// -c and no script operand (or with -s, or `-`), PowerShell with
// `-Command -`, `-File -` or no command at all, cmd.exe with no /c or /k.
func stdinShellDialect(cmd *Command) (Dialect, bool) {
	args := cmd.Args()
	switch {
	case posixShellBases[cmd.Base]:
		return DialectPosix, posixShellReadsStdin(args)
	case cmd.Base == "pwsh" || cmd.Base == "powershell":
		return DialectPowerShell, psReadsStdin(args)
	case cmd.Base == "cmd":
		for _, a := range args {
			if l := strings.ToLower(a); strings.HasPrefix(l, "/c") || strings.HasPrefix(l, "/k") {
				return DialectCmd, false
			}
		}
		return DialectCmd, true
	}
	return DialectPosix, false
}

// posixShellReadsStdin reads a POSIX shell's options: -c runs a string
// (read elsewhere), an operand is a script file unless -s came first, and
// `-o NAME`, `--rcfile FILE` take a value.
func posixShellReadsStdin(args []string) bool {
	sawS := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-":
			return true
		case a == "--":
			return sawS || i+1 >= len(args)
		case a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if strings.ContainsRune(a[1:], 'c') {
				return false
			}
			if strings.ContainsRune(a[1:], 's') {
				sawS = true
			}
		default:
			return sawS
		}
	}
	return true
}

// psValueParams are PowerShell's command-line parameters that take a
// value, by a prefix of their name.
var psValueParams = []string{
	"executionpolicy", "ep", "ex", "workingdirectory", "wd", "configurationname", "outputformat", "of",
	"inputformat", "if", "windowstyle", "settingsfile", "version", "psconsolefile", "custompipename",
}

// psReadsStdin reads PowerShell's command line: -Command, -File and
// -EncodedCommand (any prefix, -c, -f, -e, -ec) with the value `-` read
// standard input, with any other value they run it; a first operand is
// the script file (-File's default); with neither it reads standard input
// when it is not a terminal.
func psReadsStdin(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-" {
			return true
		}
		if len(a) < 2 || (a[0] != '-' && a[0] != '/') {
			return false
		}
		name := strings.ToLower(strings.TrimLeft(a, "-/"))
		name, _, _ = strings.Cut(name, ":")
		if name == "ec" || abbreviates(name, "command", 0) || abbreviates(name, "file", 0) || abbreviates(name, "encodedcommand", 0) {
			return i+1 < len(args) && args[i+1] == "-"
		}
		for _, p := range psValueParams {
			if strings.HasPrefix(p, name) {
				i++
				break
			}
		}
	}
	return true
}

// producedText returns the text a pipe producer writes, each reading the
// guard keeps (the stricter verdict wins): echo's operands (its -n, -e and
// -E passed over, `\n` read as a line break), printf's format with its
// %s filled and its operands, Write-Output's values one a line, a
// PowerShell string, and cat's heredoc or here-string.
func producedText(p *Command) []string {
	args := p.Args()
	switch {
	case p.Dialect == DialectPowerShell && p.Base == "write-output":
		return []string{psEscapes(strings.Join(args, "\n"))}
	case p.Dialect == DialectPowerShell && len(p.Argv) == 1 && strings.ContainsAny(p.Argv[0], " \t\n;"):
		return []string{psEscapes(p.Argv[0])}
	case p.Base == "echo":
		if p.Dialect != DialectCmd {
			for len(args) > 0 && echoFlag(args[0]) {
				args = args[1:]
			}
		}
		return []string{shEscapes(strings.Join(args, " "))}
	case p.Base == "printf" && len(args) > 0:
		f := args[0]
		for _, a := range args[1:] {
			f = strings.Replace(f, "%s", a, 1)
		}
		out := []string{shEscapes(f)}
		if len(args) > 1 {
			out = append(out, shEscapes(strings.Join(args[1:], "\n")))
		}
		return out
	case p.Base == "cat":
		out := append([]string(nil), p.hereStrings...)
		if p.stdinHeredoc != "" {
			out = append(out, p.stdinHeredoc)
		}
		return out
	}
	return nil
}

// echoFlag reports one of POSIX echo's options: a word of n, e and E.
func echoFlag(a string) bool {
	if len(a) < 2 || a[0] != '-' {
		return false
	}
	return strings.Trim(a[1:], "neE") == ""
}

// shEscapes reads the escapes echo -e and printf write as a line break or
// a tab.
func shEscapes(s string) string {
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\n").Replace(s)
}

// psEscapes reads PowerShell's backtick line break and tab.
func psEscapes(s string) string {
	return strings.NewReplacer("`n", "\n", "`t", "\t", "`r", "\n").Replace(s)
}

// npmValueFlags are the npm and npx options that take the next word as
// their value.
var npmValueFlags = setOf("-p", "--package", "-w", "--workspace", "--prefix", "--userconfig", "--cache", "--registry", "--loglevel")

// npmCallLine returns the line `npx -c LINE`, `npm exec -c LINE` and `npm
// x --call=LINE` run in npm's script shell; an option after the package
// (the first operand) is the package's own.
func npmCallLine(cmd *Command) (string, bool) {
	args := cmd.Args()
	switch cmd.Base {
	case "npx":
	case "npm":
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			i++
		}
		if i >= len(args) || (args[i] != "exec" && args[i] != "x") {
			return "", false
		}
		args = args[i+1:]
	default:
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			return "", false
		}
		name, val, hasEq := strings.Cut(a, "=")
		switch {
		case name == "-c" || name == "--call":
			if hasEq {
				return val, true
			}
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case npmValueFlags[name] && !hasEq:
			i++
		}
	}
	return "", false
}

// unwrapNpmCallLine parses npm's call line one level down: as a POSIX line
// (sh, npm's script shell there) and, outside a POSIX shell, as a cmd line
// too (cmd.exe, npm's script shell on Windows), the stricter kept.
func unwrapNpmCallLine(cmd *Command, line string, st parseState) []Command {
	nested := unwrapPayload(cmd, line, DialectPosix, "shell", st)
	if cmd.Dialect != DialectPosix {
		nested = append(nested, unwrapPayload(cmd, line, DialectCmd, "cmd", st)...)
	}
	for i := range nested {
		nested[i].Wrappers = append([]string{cmd.Base}, nested[i].Wrappers...)
	}
	return nested
}

// inlineCodeKinds are the payload kinds of a shell line, which is parsed
// into units of its own, not read as code.
var inlineCodeShellKinds = setOf("shell", "powershell", "cmd")

// matchObserverVerbInInlineCode is R-165's ask row for an interpreter
// one-liner (Command.Payload, inlineCode) whose code spells an Observer
// guard, grant or consent verb as words: each word that can start
// Observer's CLI (observerStartBase) is read with the words after it as a
// command, judged by R-165's deny and ask shell rows.
func matchObserverVerbInInlineCode(ctx *MatchContext, cmd *Command) (bool, string) {
	if cmd.Payload == "" || inlineCodeShellKinds[cmd.PayloadKind] {
		return false, ""
	}
	words := inlineCodeWords(cmd.Payload)
	for k, w := range words {
		base := canonicalBase(w, DialectPosix)
		if !observerStartBase(base) {
			continue
		}
		sub := Command{Base: base, Argv: words[k:], Raw: strings.Join(words[k:], " "), Dialect: DialectPosix, Depth: cmd.Depth + 1}
		if hit, why := matchObserverGrantRows(ctx, &sub); hit {
			return true, "an inline " + cmd.PayloadKind + " script names an Observer guard, grant or consent verb (" + why + ")"
		}
	}
	return false, ""
}

// inlineCodeWords splits code into the words a command spelled in it
// would have: quotes, brackets, commas, semicolons and spaces separate
// them.
func inlineCodeWords(code string) []string {
	return strings.FieldsFunc(code, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return false
		}
		return !strings.ContainsRune("-_./@=:+~\\", r)
	})
}
