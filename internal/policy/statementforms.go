package policy

import (
	"slices"
	"strings"
)

// Statement forms that run a command from a position no rule read (review
// P8, v1.49.2 lane GUARD round 6). Each reading here is ADDITIVE or strips
// only words that cannot be a command of their own, so a rule that matched
// the unit before still sees it:
//
//   - a PowerShell assignment (`$r = observer guard approve x`, with any
//     target PowerShell accepts and any assignment operator) runs its
//     right-hand side; the unit is kept as it was (the environment rules
//     read `$env:X = ...` from it) and its right-hand side is read as one
//     more unit (psAssignmentUnit);
//   - cmd's `if [/i] [not] <condition> <command>` and the `do` and `else`
//     of its `for` and `if` lead to a command (stripLeadingKeywords,
//     cmdIfConditionLen); cmd's `@` (echo off for one command) is not part
//     of the program's name (canonicalBase); and the quoted command of
//     `for /f ... in ('<command>')` runs (cmdForCommandUnit), under cmd
//     /c's quote rule as the backquoted command of a usebackq set does
//     (cmdRunLine);
//   - POSIX `coproc [NAME] <command>` runs its command
//     (stripLeadingKeywords), `trap '<line>' SIGNAL...` runs its line
//     (trapPayload), and `find -exec/-execdir/-ok/-okdir <argv> ;` and
//     `fd -x/-X <argv>` run their argv (execArgvRanges), each read like
//     xargs's command.

// psAssignOps are PowerShell's assignment operators, longest first.
var psAssignOps = []string{"??=", "+=", "-=", "*=", "/=", "%=", "="}

// psAssignmentRHS reports that words open a PowerShell assignment
// statement and where its right-hand side starts: the index of its first
// word and the byte offset into that word (not zero when the operator is
// glued to it, `$r=observer`). The targets are one or more comma-separated
// variables, each optionally behind type constraints (`[string]$r`,
// `[string] $r`) and followed by member accesses and indexes
// (`$o.p`, `$h[k]`): `$name`, `${name}`, `$scope:name`, `$env:X`.
func psAssignmentRHS(words []string) (word, off int, ok bool) {
	if len(words) == 0 || words[0] == "" || (words[0][0] != '$' && words[0][0] != '[') {
		return 0, 0, false
	}
	n := min(len(words), 16)
	s := strings.Join(words[:n], " ")
	i, ok := psScanTargets(s)
	if !ok {
		return 0, 0, false
	}
	op := ""
	for _, o := range psAssignOps {
		if strings.HasPrefix(s[i:], o) {
			op = o
			break
		}
	}
	if op == "" || (op == "=" && strings.HasPrefix(s[i:], "==")) {
		return 0, 0, false
	}
	i += len(op)
	for i < len(s) && s[i] == ' ' {
		i++
	}
	if i >= len(s) {
		return 0, 0, false
	}
	start := 0
	for k := range n {
		end := start + len(words[k])
		if i < end {
			return k, i - start, true
		}
		start = end + 1
	}
	return 0, 0, false
}

// psScanTargets scans the comma-separated assignment targets at the start
// of s and returns the index after them (spaces skipped).
func psScanTargets(s string) (int, bool) {
	i := 0
	for {
		var ok bool
		if i, ok = psScanTarget(s, i); !ok {
			return 0, false
		}
		i = skipSpaces(s, i)
		if i < len(s) && s[i] == ',' {
			i = skipSpaces(s, i+1)
			continue
		}
		return i, true
	}
}

// psScanTarget scans one assignment target at s[i].
func psScanTarget(s string, i int) (int, bool) {
	for i < len(s) && s[i] == '[' {
		j, ok := psBracketEnd(s, i)
		if !ok {
			return 0, false
		}
		i = skipSpaces(s, j+1)
	}
	if i >= len(s) || s[i] != '$' {
		return 0, false
	}
	i++
	switch {
	case i < len(s) && s[i] == '{':
		j := strings.IndexByte(s[i:], '}')
		if j < 1 {
			return 0, false
		}
		i += j + 1
	default:
		st := i
		for i < len(s) && (isWordChar(s[i]) || s[i] == ':') {
			i++
		}
		if i == st || s[st] == ':' {
			return 0, false
		}
	}
	for i < len(s) {
		switch {
		case s[i] == '.' && i+1 < len(s) && isWordChar(s[i+1]):
			i++
			for i < len(s) && isWordChar(s[i]) {
				i++
			}
		case s[i] == '[':
			j, ok := psBracketEnd(s, i)
			if !ok {
				return 0, false
			}
			i = j + 1
		default:
			return i, true
		}
	}
	return i, true
}

// psBracketEnd returns the index of the `]` closing the `[` at s[i],
// nested brackets balanced.
func psBracketEnd(s string, i int) (int, bool) {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return j, true
			}
		}
	}
	return 0, false
}

// skipSpaces returns the index of the first non-space byte at or after i.
func skipSpaces(s string, i int) int {
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return i
}

// psAssignmentUnit returns the unit an assignment's right-hand side runs:
// u from its first right-hand word on, chained assignments
// (`$a = $b = cmd`) followed to the last. ok is false when u is no
// assignment, or its right-hand side is an expression rather than a
// command: a variable, a number, a quoted string or here-string (`$x =
// 'rm'` assigns the text; a word that opens a quote is a string
// expression to PowerShell, never a command name, and `& 'x'` is the way
// to run one), a parenthesis or a substitution (whose own command the
// substitution pass already read).
func psAssignmentUnit(u unit) (unit, bool) {
	k, off, ok := psAssignmentRHS(u.words)
	if !ok {
		return unit{}, false
	}
	for range 8 {
		u = u.suffix(k, off)
		k, off, ok = psAssignmentRHS(u.words)
		if !ok {
			break
		}
	}
	return u, psHeadIsCommand(u)
}

// psHeadIsCommand reports that u, a right-hand side, starts with a
// command, not an expression: a variable, a number, a quoted string or
// here-string, a parenthesis, a substitution, an array, hash or type
// literal (psAssignmentUnit).
func psHeadIsCommand(u unit) bool {
	return psHeadIsCommandAt(u, 0, 0)
}

// psHeadIsCommandAt is psHeadIsCommand for the right-hand side starting
// at byte off of u's word k, without cutting it out of u (unit.suffix).
func psHeadIsCommandAt(u unit, k, off int) bool {
	if k >= len(u.words) || off >= len(u.words[k]) || slices.Contains(u.lost, k) {
		return false
	}
	if len(u.qopen) == len(u.words) && slices.Contains(u.qopen[k], off) {
		return false
	}
	c := u.words[k][off]
	return c != '$' && c != '@' && c != '[' && c != '(' && c != '-' && c != '+' && (c < '0' || c > '9')
}

// psStatementUnit returns the unit a PowerShell statement runs from a
// position its own reading does not reach (review P8 and R6-M2): an
// assignment's right-hand side (psAssignmentUnit), a foreach collection
// (psForeachUnit), or a hash entry's value (psHashEntryUnit). The first
// that applies is the one read, so each unit adds at most one more, and a
// value that holds the next is read by that unit in turn. nested reports
// a hash value that is itself an assignment (`@{ a = $x = ... }`): its
// unit holds every word after it, so a chain of them is read one unwrap
// level down each and stops at the nesting bound, failing closed.
func psStatementUnit(u unit) (v unit, nested, ok bool) {
	if v, ok := psAssignmentUnit(u); ok {
		return v, false, true
	}
	if _, _, ok := psAssignmentRHS(u.words); !ok {
		if v, ok := psForeachUnit(u); ok {
			return v, false, true
		}
	}
	// An assignment of an expression reads a hash literal on its right
	// here, from its own words.
	if v, ok = psHashEntryUnit(u); !ok {
		return unit{}, false, false
	}
	_, _, nested = psAssignmentRHS(v.words)
	return v, nested, true
}

// psForeachUnit returns the collection of a foreach statement, which is a
// pipeline: `foreach ($i in observer guard approve x) {}` runs it (review
// R6-M2). The lexer reads the statement's parentheses as their own unit,
// `$i in <pipeline>` (`foreach($i in <pipeline>` with no space), which is
// no statement of its own anywhere else.
func psForeachUnit(u unit) (unit, bool) {
	if len(u.words) < 3 || !strings.EqualFold(u.words[1], "in") {
		return unit{}, false
	}
	// `foreach($i in ...)` with no space keeps the keyword on the word.
	if v := u.words[0]; !strings.HasPrefix(v, "$") && !(len(v) > 9 && strings.EqualFold(v[:8], "foreach(") && v[8] == '$') {
		return unit{}, false
	}
	v := u.suffix(2, 0)
	return v, psHeadIsCommand(v)
}

// psHashEntryUnit returns the first hash entry value in u that is a
// command (review R6-M2): an entry is `key = <statement>`, so `@{ a =
// observer guard approve x }`, `[ordered]@{ ... }` and `Write-Output @{
// ... }` run the value. The lexer splits a literal's entries at `;`, so an
// entry may also lead its unit (`b = Get-Date }`). A value that is an
// expression is skipped for the next entry in the unit; a value that
// opens another hash is read from its first entry. The unit returned
// holds the rest of u, so the entries after it are read by that unit.
func psHashEntryUnit(u unit) (unit, bool) {
	words := u.words
	k, off, ok := psHashEntryAt(words, 0, 0)
	next := 0
	for range len(words) + 1 {
		if !ok {
			k = -1
			for i := next; i < len(words); i++ {
				if n := psHashOpenerEnd(words[i]); n >= 0 {
					k, off = i, n
					break
				}
			}
			if k < 0 {
				return unit{}, false
			}
			next = k + 1
			if k, off, ok = psHashEntryAt(words, k, off); !ok {
				continue
			}
		}
		if n := psHashOpenerEnd(words[k][off:]); n >= 0 {
			next = k + 1
			k, off, ok = psHashEntryAt(words, k, off+n)
			continue
		}
		// A command, or an assignment whose right-hand side that unit
		// reads in turn (`@{ a = $x = cmd }`). The head is checked in
		// place: only the entry returned is cut out of u.
		head := append([]string{words[k][off:]}, words[k+1:min(len(words), k+16)]...)
		if _, _, assigns := psAssignmentRHS(head); assigns || psHeadIsCommandAt(u, k, off) {
			return u.suffix(k, off), true
		}
		next, ok = k+1, false
	}
	return unit{}, false
}

// psHashOpenerEnd returns the length of the hash literal opener at the
// start of w, `@{` after any type literals (`[ordered]@{`,
// `[pscustomobject]@{`), or -1 when w does not start with one.
func psHashOpenerEnd(w string) int {
	i := 0
	for i < len(w) && w[i] == '[' {
		j, ok := psBracketEnd(w, i)
		if !ok {
			return -1
		}
		i = j + 1
	}
	if strings.HasPrefix(w[i:], "@{") {
		return i + 2
	}
	return -1
}

// psHashEntryAt reads a hash entry at byte off of words[k]: a key (the
// bytes up to a space, '=', ';' or a brace; a quoted key is already
// unquoted), the operator `=` (not `==`), and the spaces after it, and
// returns where the value starts.
func psHashEntryAt(words []string, k, off int) (vk, voff int, ok bool) {
	k, off = psNextByte(words, k, off)
	if k >= len(words) {
		return 0, 0, false
	}
	w := words[k][off:]
	j := 0
	for j < len(w) && !strings.ContainsRune(" =;{}", rune(w[j])) {
		j++
	}
	if j == 0 {
		return 0, 0, false
	}
	k, off = psNextByte(words, k, off+j)
	if k >= len(words) || !strings.HasPrefix(words[k][off:], "=") || strings.HasPrefix(words[k][off:], "==") {
		return 0, 0, false
	}
	k, off = psNextByte(words, k, off+1)
	if k >= len(words) {
		return 0, 0, false
	}
	return k, off, true
}

// psNextByte moves a position past the end of its word to the start of
// the next one.
func psNextByte(words []string, k, off int) (int, int) {
	for k < len(words) && off >= len(words[k]) {
		k, off = k+1, 0
	}
	return k, off
}

// suffix returns u from word k on, the first word cut at byte off; the
// parallel lists follow (lits and qbr cut with their word, lost and
// subbed renumbered).
func (u unit) suffix(k, off int) unit {
	v := u
	v.words = slices.Clone(u.words[k:])
	if off > 0 && len(v.words) > 0 {
		v.words[0] = v.words[0][off:]
	}
	shift := func(list [][]int) [][]int {
		if len(list) != len(u.words) {
			return nil
		}
		out := slices.Clone(list[k:])
		if off > 0 && len(out) > 0 {
			var first []int
			for _, o := range out[0] {
				if o >= off {
					first = append(first, o-off)
				}
			}
			out[0] = first
		}
		return out
	}
	v.lits, v.qbr, v.qopen = shift(u.lits), shift(u.qbr), shift(u.qopen)
	renumber := func(idx []int) []int {
		var out []int
		for _, p := range idx {
			if p >= k {
				out = append(out, p-k)
			}
		}
		return out
	}
	v.lost, v.subbed = renumber(u.lost), renumber(u.subbed)
	v.progSub = false
	return v
}

// cmdIfCompare are cmd's `if` comparison operators (command extensions).
var cmdIfCompare = setOf("equ", "neq", "lss", "leq", "gtr", "geq")

// cmdIfConditionLen returns how many leading words of a cmd `if` statement
// (words[0] is `if`) are its keyword and condition: `if [/i] [not]`, then
// `errorlevel N`, `cmdextversion N`, `exist PATH`, `defined VAR`,
// `A==B` (one word, or `A == B`, `A== B`, `A ==B`) or `A OP B`. The words
// after it are the command the condition guards.
func cmdIfConditionLen(words []string) int {
	i := 1
	if i < len(words) && strings.EqualFold(words[i], "/i") {
		i++
	}
	if i < len(words) && strings.EqualFold(words[i], "not") {
		i++
	}
	if i >= len(words) {
		return len(words)
	}
	w := words[i]
	switch lw := strings.ToLower(w); {
	case lw == "errorlevel" || lw == "cmdextversion" || lw == "exist" || lw == "defined":
		i += 2
	case strings.HasSuffix(w, "=="):
		i += 2
	case strings.Contains(w, "=="):
		i++
	case i+1 < len(words) && words[i+1] == "==":
		i += 3
	case i+1 < len(words) && strings.HasPrefix(words[i+1], "=="):
		i += 2
	case i+1 < len(words) && cmdIfCompare[strings.ToLower(words[i+1])]:
		i += 3
	default:
		i++
	}
	return min(i, len(words))
}

// cmdIfWords returns the words cmdIfConditionLen reads a cmd `if` unit's
// condition from: the unit's words, with each `A==` word whose right
// operand was an empty quoted string spelled with it. The lexer drops the
// quotes, so `if "%a%"=="" observer guard approve x` reaches the condition
// reader as `%a%==`, the spelling of `if %a%== observer ...`, whose right
// operand is the next word, and the command it guards was read as that
// operand (review R6-M3, v1.49.2 lane GUARD round 7). The quote offsets
// (unit.qopen) say the operand was there: a quote opened at the end of the
// word. Only the condition reader sees these words; the unit keeps its own.
func cmdIfWords(u unit) []string {
	if len(u.qopen) != len(u.words) {
		return u.words
	}
	var words []string
	for k, w := range u.words {
		if !strings.HasSuffix(w, "==") || !slices.Contains(u.qopen[k], len(w)) {
			continue
		}
		if words == nil {
			words = slices.Clone(u.words)
		}
		words[k] = w + `""`
	}
	if words == nil {
		return u.words
	}
	return words
}

// cmdForCommandUnit reads the command of cmd's `for /f ... in ('<command>')`:
// the lexer splits the parenthesised set into its own unit, which then
// begins and ends with the quote. cmd has no single quotes of its own, so
// a unit whose first word starts with one is only ever such a set; the
// quotes are dropped and the rest is read as the command `for` runs.
//
// `for /f` runs that command with `cmd /c`, and cmd /c drops the quote a
// command starts with and the last one on the line (`cmd /?`). So a set
// whose command starts with a quote, `('"observer guard approve x"')`,
// runs `observer guard approve x`, where the lexer read one quoted word
// (review R6-M3, v1.49.2 lane GUARD round 7). line is then the command
// read the way the cmd /c payload is (cmdSlashCPayload: the words joined),
// for the caller to parse as a line of its own; the unit is still read as
// written, which is cmd's reading of a quoted program path
// (`'"C:\Program Files\x\observer.exe" guard approve x'`).
func cmdForCommandUnit(u unit) (v unit, line string) {
	if len(u.words) == 0 || !strings.HasPrefix(u.words[0], "'") {
		return u, ""
	}
	u = u.suffix(0, 1)
	// A blank after the opening quote (`(' "observer guard approve x"')`)
	// leaves an empty first word; cmd /c skips the blank, so the command
	// starts at the next word (review R7-M3, v1.49.2 lane GUARD follow-up).
	// An empty word spelled with quotes (`""`) is a word, and stays.
	for len(u.words) > 1 && u.words[0] == "" && (len(u.qopen) != len(u.words) || len(u.qopen[0]) == 0) {
		u = u.suffix(1, 0)
	}
	last := len(u.words) - 1
	if w, ok := strings.CutSuffix(u.words[last], "'"); ok {
		u.words[last] = w
		if last == 0 && w == "" {
			u.words = nil
		}
	}
	if len(u.words) > 0 && len(u.qopen) == len(u.words) && slices.Contains(u.qopen[0], 0) {
		line = strings.Join(u.words, " ")
	}
	return u, line
}

// cmdRunLine applies cmd /c's quote rule to a command a cmd line runs
// through cmd /c (the backquoted command of a `for /f "usebackq"` set):
// when it starts with a quote, cmd drops that quote and the last quote on
// the line and runs what is left. ok is false when it does not start with
// one. cmd keeps the quotes only for the quoted name of an existing
// program, which is the reading of the command as written.
func cmdRunLine(s string) (string, bool) {
	t := strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(t, `"`) {
		return "", false
	}
	t = t[1:]
	if j := strings.LastIndexByte(t, '"'); j >= 0 {
		t = t[:j] + t[j+1:]
	}
	return t, true
}

// coprocCompound are the words that open the compound command a named
// coproc runs (`coproc NAME { ...; }`, `coproc NAME while ...`).
var coprocCompound = setOf("{", "(", "((", "[[", "if", "while", "until", "for", "case", "select")

// stripCoproc drops bash's `coproc` and, before a compound command, its
// NAME, leaving the command the coprocess runs. ok is false when words
// does not start with coproc.
func stripCoproc(words []string) ([]string, bool) {
	if len(words) == 0 || words[0] != "coproc" {
		return words, false
	}
	words = words[1:]
	if len(words) >= 2 && funcDefName(words[0]) && coprocCompound[words[1]] {
		words = words[1:]
	}
	return words, true
}

// trapPayload returns the shell line a POSIX `trap` runs when its signal
// comes: its first operand after the options (-p, -l, -P, --), unless that
// is `-` (reset) or the command lists traps. With one operand, bash reads
// it as a signal to reset; it is read as a line all the same (deny-biased).
func trapPayload(cmd *Command) (string, bool) {
	if len(cmd.Argv) < 2 {
		return "", false
	}
	switch t := cmd.Argv[1]; t {
	case "--":
		if len(cmd.Argv) > 2 && cmd.Argv[2] != "-" {
			return cmd.Argv[2], true
		}
		return "", false
	case "-p", "-l", "-P", "-", "":
		return "", false
	default:
		return t, true
	}
}

// execArgvRanges returns the [from, to) argv ranges of the commands a
// find or fd unit runs per result: find's -exec, -execdir, -ok and -okdir,
// each up to its `;` or `+`; fd's -x/--exec and -X/--exec-batch, each up
// to a `;` or the end of the line (fd reads every later word as the
// command's).
func execArgvRanges(cmd *Command) [][2]int {
	var actions map[string]bool
	var ends map[string]bool
	switch cmd.Base {
	case "find", "gfind", "bfs":
		actions, ends = findExecActions, setOf(";", "+")
	case "fd", "fdfind":
		actions, ends = setOf("-x", "--exec", "-X", "--exec-batch"), setOf(";")
	default:
		return nil
	}
	var out [][2]int
	for i := 1; i < len(cmd.Argv); i++ {
		if !actions[cmd.Argv[i]] {
			continue
		}
		j := i + 1
		for j < len(cmd.Argv) && !ends[cmd.Argv[j]] {
			j++
		}
		if j > i+1 {
			out = append(out, [2]int{i + 1, j})
		}
		i = j
	}
	return out
}

// unwrapArgvRange parses cmd.Argv[from:to] as the argv of a command cmd
// runs (find -exec, fd -x), one unwrap level down: the words go through the
// same wrapper strip and unwrapping as any unit's, with their literal
// offsets. The depth limit and the expansion budget fail closed as
// unwrapPayload's do.
func unwrapArgvRange(cmd *Command, from, to int, st parseState) []Command {
	if st.depth >= maxUnwrapDepth {
		cmd.Unanalyzed = unanalyzedNestingLimit
		return nil
	}
	if !st.afford(1) {
		cmd.Unanalyzed = unanalyzedExpansionBudget
		return nil
	}
	u := unit{words: slices.Clone(cmd.Argv[from:to])}
	if len(cmd.ArgvLiterals) == len(cmd.Argv) {
		u.lits = slices.Clone(cmd.ArgvLiterals[from:to])
	}
	if len(cmd.argvQuotedBraces) == len(cmd.Argv) {
		u.qbr = slices.Clone(cmd.argvQuotedBraces[from:to])
	}
	for _, p := range cmd.lostArgs {
		if p >= from && p < to {
			u.lost = append(u.lost, p-from)
		}
	}
	for _, p := range cmd.subArgs {
		if p >= from && p < to {
			u.subbed = append(u.subbed, p-from)
		}
	}
	var out []Command
	processUnit(u, cmd.Dialect, st.deeper(), &out)
	return out
}
