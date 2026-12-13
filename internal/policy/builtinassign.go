package policy

import "strings"

// builtinassign.go: the bash builtins that assign to a variable a name
// they are given, read for the rules that ask whether a line sets a
// variable (R-116's orgConsoleEnvSet). An assignment word (NAME=value,
// export, declare) is read elsewhere (unitEnv, exportAssignments); these
// builtins take the name as an operand or an option value and the value
// from input, so the value is never known, only the name. A variable that
// is already exported (HOME always is) keeps its export, so the command
// after the builtin on the same line sees the new value (v1.49.1 node e2e
// F4, v1.49.2 lane GUARD).

// builtinAssignRow is how one builtin names the variables it assigns.
type builtinAssignRow struct {
	// valueFlags are its short options that take a value (the rest of
	// their cluster, or the next word).
	valueFlags string
	// nameFlags are its short options whose value is a variable name
	// (read -a NAME, printf -v NAME).
	nameFlags string
	// operands: its operands after the options are names, from the
	// operand at index skip on, at most only of them when only > 0.
	operands bool
	skip     int
	only     int
	// assignWords: its operands are assignment words, NAME=expr or
	// NAME+=expr (let).
	assignWords bool
}

// builtinAssignRows is the table of bash builtins that assign to a name
// they are given, one test row each (TestBuiltinAssignedNames). Options
// are read the way bash's builtins read them: short options, clusters,
// a value attached or in the next word, `--` ending them, and the first
// operand ending them.
var builtinAssignRows = map[string]builtinAssignRow{
	// read [-ers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars]
	// [-p prompt] [-t timeout] [-u fd] [name ...]
	"read": {valueFlags: "dinNptu", nameFlags: "a", operands: true},
	// printf [-v var] format [arguments]
	"printf": {nameFlags: "v"},
	// mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd]
	// [-C callback] [-c quantum] [array]; readarray is the same builtin.
	"mapfile":   {valueFlags: "dnOsuCc", operands: true},
	"readarray": {valueFlags: "dnOsuCc", operands: true},
	// getopts optstring name [arg ...]
	"getopts": {operands: true, skip: 1, only: 1},
	// let expression ...
	"let": {assignWords: true},
}

// builtinAssignedNames returns the names a POSIX-dialect unit assigns
// through builtinAssignRows and a nameref's target (declare/typeset/local
// -n ref=NAME: every later assignment to ref sets NAME). unknown, when not
// empty, says how the unit assigns variables whose names the line does not
// show: it runs a file in the current shell (source FILE, . FILE), evals
// text the line does not hold (eval "$(cmd)", eval $X), or exports or
// declares a word whose name comes from a substitution or a variable
// (export $(cat f), export "$X").
func builtinAssignedNames(cmd *Command) (names []string, unknown string) {
	if cmd == nil || (cmd.Dialect != "" && cmd.Dialect != DialectPosix) {
		return nil, ""
	}
	if read, ok := builtinUnitReaders[cmd.Base]; ok {
		return read(cmd)
	}
	row, ok := builtinAssignRows[cmd.Base]
	if !ok {
		return nil, ""
	}
	return row.names(cmd.Args()), ""
}

// builtinUnitReaders read the units that run text, or take names, the
// operand table does not describe: a sourced file, eval, and the
// declaration builtins (whose plain assignment words unitEnv and
// exportAssignments read; only a nameref, and a name the line does not
// show, are read here).
var builtinUnitReaders = map[string]func(cmd *Command) ([]string, string){
	"source":   sourcedUnit,
	".":        sourcedUnit,
	"eval":     evalUnit,
	"export":   declarationUnit,
	"declare":  declarationUnit,
	"typeset":  declarationUnit,
	"readonly": declarationUnit,
	"local":    declarationUnit,
}

// sourcedUnit: source FILE and . FILE run a file in the current shell.
func sourcedUnit(cmd *Command) ([]string, string) {
	if len(cmd.Argv) > 1 {
		return nil, "the file it sources (" + cmd.Argv[0] + " " + cmd.Argv[1] + ")"
	}
	return nil, ""
}

// evalUnit: eval of text the line does not hold (a substitution or a
// variable).
func evalUnit(cmd *Command) ([]string, string) {
	for _, a := range cmd.Args() {
		if cmd.hadSub || strings.ContainsAny(a, "$`") {
			return nil, "text eval reads from a substitution or a variable"
		}
	}
	return nil, ""
}

// declarationUnit: a declaration word whose name comes from a substitution
// or a variable, and a nameref's target (declare/typeset/local -n
// ref=NAME: every later assignment to ref sets NAME).
func declarationUnit(cmd *Command) (names []string, unknown string) {
	for _, a := range cmd.Args() {
		name, _, _ := strings.Cut(a, "=")
		if (a == "" && cmd.hadSub) || strings.ContainsAny(name, "$`") {
			return nil, "a name " + cmd.Base + " takes from a substitution or a variable"
		}
	}
	if cmd.Base == "export" || cmd.Base == "readonly" || !cmd.HasShortFlag('n') {
		return nil, ""
	}
	for _, w := range cmd.Args() {
		if _, v, _, ok := splitEnvAssign(w); ok && isShellName(v) {
			names = append(names, v)
		}
	}
	return names, ""
}

// names returns the variable names a builtin of the row assigns, given its
// arguments: the values of its name options, then its name operands (or
// the names of its assignment words), keeping only shell names.
func (row builtinAssignRow) names(args []string) []string {
	names, operands := row.options(args)
	switch {
	case row.assignWords:
		for _, w := range operands {
			if n, _, _, ok := splitEnvAssign(w); ok {
				names = append(names, n)
			}
		}
	case row.operands && len(operands) > row.skip:
		ops := operands[row.skip:]
		if row.only > 0 && len(ops) > row.only {
			ops = ops[:row.only]
		}
		names = append(names, ops...)
	}
	out := names[:0]
	for _, n := range names {
		if isShellName(n) {
			out = append(out, n)
		}
	}
	return out
}

// options reads the row's short options the way bash's builtins read
// them (clusters, a value attached or in the next word, `--` and the first
// operand ending them), returning the values of its name options and the
// operands after the options.
func (row builtinAssignRow) options(args []string) (names, operands []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return names, args[i+1:]
		}
		if row.assignWords || len(a) < 2 || a[0] != '-' {
			return names, args[i:]
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if !strings.ContainsRune(row.valueFlags+row.nameFlags, rune(c)) {
				continue
			}
			value := a[j+1:]
			if value == "" && i+1 < len(args) {
				i++
				value = args[i]
			}
			if strings.IndexByte(row.nameFlags, c) >= 0 {
				names = append(names, value)
			}
			break
		}
	}
	return names, nil
}
