package policy

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// maxUnwrapDepth bounds recursive unwrapping of nested shell payloads
// (`bash -c "bash -c ..."`), command substitutions and dialect
// switches (spec §4.3: ≤5 levels). A payload at the limit is NOT
// analysed, and that fact is recorded on Command.Unanalyzed so R-157
// fails CLOSED on it — see the Unanalyzed field comment for why the
// old "recorded on Payload rather than dropped" wording was a
// fail-OPEN dressed up as preservation.
const maxUnwrapDepth = 5

// maxExpansionUnits bounds how many times one top-level parse may
// EXPAND a wrapper — a `-c` payload unwrapped, a launcher candidate
// re-parsed. It is NOT a cap on the total number of Commands a parse
// can produce, and the name and comment say so because the previous
// pair claimed exactly that and an independent review measured the
// claim false (docs/security.md H5 round 4): `sh -c "true; true"`
// yields two units for one charge, and top-level units and command
// substitutions are not charged at all.
//
// WHAT IT ACTUALLY BOUNDS, AND WHY THAT IS THE PART THAT MATTERS.
// Unwrapping is MULTIPLICATIVE, not linear: a launcher unit resolves
// to several candidate readings (launcher.go deliberately emits every
// reading rather than guessing), and each of those may itself be a
// launcher. Depth alone bounds the tree's HEIGHT, so the leaf count is
// fan-out^depth — a crafted line can turn a few kilobytes into
// millions of units, and the guard hook that would evaluate them must
// not be relied on to time out safely: under enforcement a gate hook
// that times out fails CLOSED (docs/guard.md "Hook failure semantics"),
// so a line that cannot be analysed in time is BLOCKED, not waved
// through — and only with enforcement off does it fail open. Either way
// the parser must produce a verdict rather than hang, so charging per
// expansion SITE bounds that product, and exhausting the budget is
// recorded on Unanalyzed (fail CLOSED), never silently dropped.
//
// The uncharged paths are uncharged because they are already bounded
// by the INPUT LENGTH rather than multiplied by it: a line of N bytes
// holds at most N separator-split units, at most N substitutions, and
// a payload of M bytes at most M units. None of them compounds with
// depth, and a substitution has no wrapper unit to record an
// Unanalyzed reason on.
const maxExpansionUnits = 4096

// maxLauncherCandidates bounds how many candidate readings ONE
// launcher unit may expand into. The shipped resolvers emit at most
// eighteen: the cross-product of the FOUR Start-Process binding
// ambiguities (2^4, and only over the ones a given argv actually
// contains) plus the two cmd-START operand positions — see
// launcher.go's psBindModes. Truncating drops a reading, which is
// exactly the defect docs/security.md H5 round 2 records, so a
// truncated unit is marked Unanalyzed and R-157 denies rather than
// analysing part of a line and calling it clean.
const maxLauncherCandidates = 18

// Unanalyzed reasons. Each names the specific fail-CLOSED path so the
// R-157 verdict tells the operator which limit was hit.
const (
	unanalyzedNestingLimit    = "nesting exceeded the analysis limit"
	unanalyzedLauncherTarget  = "launcher target not statically recoverable"
	unanalyzedLauncherFanOut  = "launcher readings exceeded the fan-out bound"
	unanalyzedExpansionBudget = "nested expansion exceeded the unit budget"
	unanalyzedRunnerReadings  = "an environment runner's options gave too many readings"
)

// parseState carries the per-parse recursion state: the unwrap depth
// and the expansion budget SHARED by the whole tree.
type parseState struct {
	depth  int
	budget *int
	// cur and curPos name the unit sequence (cwdtrack.go) and the step
	// position the unit being processed occupies, so a Command can later
	// ask which working directories it may run in. A nested payload's
	// sequence starts from its wrapper's position; curPos -1 means
	// "anywhere in cur" (a command substitution). nil outside parseDepth
	// (ParseArgv): such a unit keeps the event's own working directory.
	cur    *unitSeq
	curPos int
	// psTicks marks the PowerShell tick reading of one line (parseDepth):
	// backticks are escapes there, never substitution spans. deeper() does
	// not carry it: a nested payload is a new line with its own readings.
	psTicks bool
}

// newParseState starts a fresh top-level parse.
func newParseState() parseState {
	b := maxExpansionUnits
	return parseState{budget: &b}
}

// deeper returns the state one unwrap level down, sharing the budget.
func (s parseState) deeper() parseState {
	return parseState{depth: s.depth + 1, budget: s.budget, cur: s.cur, curPos: s.curPos}
}

// afford charges n nested units against the shared budget, reporting
// whether they fit. A false result is a fail-CLOSED signal: the
// caller records unanalyzedExpansionBudget rather than expanding
// fewer units and reporting nothing.
func (s parseState) afford(n int) bool {
	if s.budget == nil {
		return true // a zero-value state (tests) is unbounded
	}
	if *s.budget < n {
		return false
	}
	*s.budget -= n
	return true
}

// Command is one parsed command unit — the shape every rule matcher
// consumes, identical across dialects so rules express facts
// ("recursive delete") rather than syntax. A single Event commonly
// yields several Commands: separator-split units, pipeline segments,
// recursively unwrapped `-c` payloads and command substitutions all
// flatten into one list.
type Command struct {
	// Base is the canonical command name: directory prefix stripped
	// (both separator flavors), lowercased, known executable
	// extensions (.exe/.com/.bat/.cmd) stripped, and — in the
	// PowerShell dialect — aliases resolved to canonical cmdlet
	// names ("rm" → "remove-item"). Lowercasing is deliberately
	// conservative: a case-sensitive-FS binary named "RM" matches
	// the rm rules, which errs toward flagging.
	Base string
	// Argv is the unit's argument vector after wrapper stripping;
	// Argv[0] is the original (pre-canonicalization) command word.
	//
	// INVARIANT: non-empty for every unit this package emits.
	// processUnit gets this for free (it returns early on no words);
	// every other construction site must too, which is why
	// markSubstitutionLimit's synthetic unit carries a placeholder
	// word. Pinned by TestParsedCommandsAlwaysHaveArgv, and read
	// through Args() so that a future construction site breaking the
	// invariant costs a missed match rather than a panicking guard —
	// seven matchers used to slice Argv[1:] raw, and the synthetic
	// unit reached them.
	Argv []string
	// Raw is the unit's text, reconstructed by joining its words —
	// original quoting is not preserved (lexer strips it).
	Raw string
	// ArgvLiterals runs parallel to Argv: for each word, the byte
	// offsets of the '$', '%' and '`' characters the lexer read from a
	// single-quoted or escaped region, i.e. literal text the shell
	// does not expand (`rm -rf '$x'` names a directory called $x).
	// The quoting itself is gone from Argv; this is the part of it the
	// destructive rules need (Sol A2-04). nil, or a length that differs
	// from Argv (ParseArgv, a synthetic unit), means unknown: every such
	// character is then treated as a possible expansion.
	ArgvLiterals [][]int
	// Dialect the unit was parsed under (payload units inherit the
	// dialect of their wrapper, e.g. `powershell -Command` payloads
	// are DialectPowerShell).
	Dialect Dialect
	// Depth is the unwrap depth the unit was found at (0 = the
	// event's own command line).
	Depth int
	// Sudo records that a sudo/doas wrapper was stripped — the
	// privilege escalation fact survives even though matching runs
	// against the inner command.
	Sudo bool
	// Wrappers lists every stripped wrapper in order ("sudo",
	// "xargs", ...) so rules can match chain shapes (R-103's
	// `xargs rm`).
	Wrappers []string
	// Pipeline is true when the unit is a segment of a multi-stage
	// pipeline (`a | b`).
	Pipeline bool
	// RedirectTargets are the output-redirection targets (`> file`,
	// `>> file`) — write-classified path candidates for the
	// boundary rules. Input redirections are on InputRedirects.
	RedirectTargets []string
	// InputRedirects are the standard-input redirection sources (`<
	// file`, `0< file`, `0<file`): the file the unit reads as its input,
	// which R-126 judges as SQL for a database CLI (`mysql < x.sql`).
	// Heredocs (`<<`, `<<-`), here-strings (`<<<`) and an input redirect
	// of another descriptor (`3< file`) are not on it; a heredoc's body is
	// on Heredoc, a here-string's word on hereStrings, and the other
	// descriptor's word is consumed and dropped as before.
	InputRedirects []string
	// hereStrings are the words of the unit's here-strings (`<<< word`),
	// as the lexer left them (quotes removed, nothing expanded): standard
	// input the HTTP body reader reads (HTTPie and xh take it as the
	// request body; SELFAPPR-BODY-1). An unquoted command substitution is
	// recorded as "". No other rule reads it.
	hereStrings []string
	// Heredoc is the concatenated heredoc body attached to the unit
	// (`psql <<EOF ... EOF`), scanned by R-120.
	Heredoc string
	// stdinHeredoc is the part of Heredoc whose heredocs feed standard
	// input (no descriptor written in front of `<<`, or 0): what HTTPie
	// and xh read as the body. A heredoc on another descriptor (`3<<EOF`)
	// is on Heredoc only.
	stdinHeredoc string
	// stdinHeredocs counts the heredocs on standard input: bash feeds the
	// command the last of several, so more than one leaves the body
	// unknown (SELFAPPR-BODY-1).
	stdinHeredocs int
	// stdinDup records that a redirect opens the unit's standard input
	// from a descriptor (`<&3`, `<&-`, `0<&3`) or for reading and writing
	// (`<>file`): input the guard cannot read. A lexer fact; only the HTTP
	// body reader reads it (SELFAPPR-BODY-1).
	stdinDup bool
	// Env lists the NAME=value environment assignments that apply to
	// this unit's command: POSIX prefix assignments (`HUSKY=0 git
	// commit`) and the assignment operands of a stripped wrapper (`env
	// SKIP=x git commit`). Values are as the lexer left them: quotes
	// removed, expansions not expanded. nil when there are none. The
	// git hook-bypass rules read it (R-112, R-113).
	Env []string
	// Payload is a nested code payload that was NOT unwrapped into
	// further Commands: interpreter one-liners (`python -c '...'`,
	// always opaque) and shell payloads at maxUnwrapDepth.
	//
	// HONEST STATUS (corrected 2026-07-27, docs/security.md H5 round
	// 2). NO built-in rule, matcher or compiled user rule reads this
	// field today — gap F1's "rules scan it with regexes" is not
	// implemented, and the previous comment claiming it was made the
	// depth limit look like preservation when it was a silent
	// fail-OPEN (`wsl -- ` ×6 ALLOWED while ×5 denied). The field is
	// kept because it carries the un-analysed text into the verdict
	// record; ENFORCEMENT is Unanalyzed's job, not Payload's.
	Payload string
	// PayloadKind labels Payload: "python" | "node" | "perl" |
	// "ruby" | "shell" | "powershell" | "cmd".
	PayloadKind string
	// Unanalyzed names the reason a nested command this unit WRAPS
	// was not analysed — "" when everything nested was. It is the
	// fail-CLOSED signal R-157 enforces, and it exists because every
	// limit in this parser used to fail OPEN: exceeding
	// maxUnwrapDepth, a launcher that named a target no reading
	// could recover, a truncated candidate set and an exhausted
	// expansion budget all ended with "return nil" and nothing
	// recorded, so the wrapper analysed as an ordinary command that
	// matched no rule.
	//
	// It is deliberately NOT a bool: the reason is carried into the
	// verdict so an operator can tell a depth limit from an
	// unparsable wrapper.
	Unanalyzed string

	// seq and seqPos place the unit in its command line's step sequence
	// (cwdtrack.go): the directory changes and link creations that run
	// before it decide where its relative operands point (pass-2 review
	// M2-01: `cd ~ && rm -rf ./*`). nil for a unit built outside
	// parseDepth, which keeps the event's own working directory.
	seq    *unitSeq
	seqPos int
	// chdir lists the directories stripped wrappers run this unit in
	// (`env -C DIR`, `sudo -D DIR`), outermost first; nil when none.
	chdir []operand
	// scriptBlock records that a PowerShell script-block argument of this
	// unit was parsed into nested units (psblock.go). A block runs in the
	// caller's runspace, so cwdtrack.go treats such a unit like an
	// evaluator.
	scriptBlock bool
	// argvQuotedBraces runs parallel to Argv like ArgvLiterals: the
	// offsets of the braces the lexer read from a quoted or escaped
	// region (ptoken.qbr). psblock.go reads it so a brace inside a string
	// literal never opens or closes a script block (T-525, D-338). nil, or
	// a length that differs from Argv, means none are known to be quoted.
	argvQuotedBraces [][]int
	// inScriptBlock records that the unit was parsed directly from the
	// body of a PowerShell script block (psblock.go), where `$_` is the
	// pipeline item the block is handed rather than a variable of the
	// line (R-101's pipeline-item row).
	inScriptBlock bool
	// defIn names every PowerShell function this unit sits in the body of
	// (innermost first, canonical names); nil outside any definition.
	defIn []string
	// uncalledDef is the function whose definition this unit sits in and
	// which nothing in the command line calls, so the unit only runs if a
	// later command calls it: every verdict a rule draws from the unit is
	// capped at ASK (engine.go, D-338). "" when the unit can run.
	uncalledDef string
	// hadSub records that a command substitution ("$(...)", backticks) was
	// stripped out of this unit's own text (unit.hadSub). fromSubst marks a
	// unit that IS the top level of such a substitution: its output became
	// part of some other unit's words. R-170 reads the pair so a fetch whose
	// output is substituted into an interpreter's -c payload is told apart
	// from a fetch the payload merely runs (demo finding #22).
	hadSub, fromSubst bool
	// lostArgs lists the argv indices (>= 1) of the words that were
	// nothing but a command substitution: an empty word whose value the
	// guard cannot know (unit.lost; NF-2, R-102).
	lostArgs []int
	// del is deletionOf's reading of this unit, kept for the Argv it was
	// read from (V1492-GUARD-57: every token of a long find line asked
	// for it again).
	del *deletionMemo
	// dest is destOperand's reading of this unit (V1492-GUARD-58).
	dest *destOperandMemo
	// subArgs lists the argv indices (>= 1) of the words a command
	// substitution was stripped out of, whole or in part (unit.subbed):
	// part of such a word's value is unknown (`-w "%output{$(x)}"`; v1.49.2
	// lane GUARD round 5).
	subArgs []int
	// lostProgram marks a unit whose program word was nothing but a command
	// substitution (`$(which observer) guard approve x`): the parser drops
	// that empty word, so Argv[0] is the first argument of a program whose
	// name the guard cannot know (argvLostProgram; review P3, v1.49.2 lane
	// GUARD round 3).
	lostProgram bool
	// viaRunner marks a unit whose environment runner was stripped
	// (`uv run cd x`, runnerwrappers.go): the runner runs the command in a
	// child process, so a directory change there does not move the
	// shell's (unitSeq.add).
	viaRunner bool
	// procSubIn marks a unit that reads a process substitution as its input
	// or an operand (`bash <(curl ...)`, `bash < <(curl ...)`), and
	// procSubSrc the first unit of that substitution. Both are lexer facts;
	// no other rule reads them.
	procSubIn, procSubSrc bool
	// altReading marks a unit from the event's second reading
	// (Event.AltDialect). A unit rule's reason comes from that reading
	// first (engine.go applyRuleCeiling); whether the rule hits never
	// depends on it.
	altReading bool
}

// Args returns the unit's argument tokens — everything after the
// command word — and nil for a unit that has none.
//
// It exists so no matcher writes `cmd.Argv[1:]`, which panics on a
// zero-length Argv. Command.Argv's invariant says that cannot happen
// and a test pins it, but an invariant plus seven unguarded slice
// expressions is one construction-site mistake away from a panicking
// guard, and a panicking guard is a worse failure than any verdict.
func (c *Command) Args() []string {
	if len(c.Argv) <= 1 {
		return nil
	}
	return c.Argv[1:]
}

// HasLongFlag reports whether any argv token equals one of the given
// long flags exactly or carries it with an embedded value
// ("--signal=KILL"). Matching is exact per name — "--force" does NOT
// match "--force-with-lease".
func (c *Command) HasLongFlag(names ...string) bool {
	for _, t := range c.flagTokens() {
		for _, n := range names {
			if t == n || strings.HasPrefix(t, n+"=") {
				return true
			}
		}
	}
	return false
}

// HasShortFlag reports whether any single-dash cluster token contains
// one of the given flag letters (`-rf` has 'r' and 'f'). Letters are
// case-sensitive (`chmod -R` vs `rm -r` differ).
func (c *Command) HasShortFlag(letters ...byte) bool {
	for _, t := range c.flagTokens() {
		if len(t) < 2 || t[0] != '-' || t[1] == '-' {
			continue
		}
		for _, l := range letters {
			if strings.IndexByte(t[1:], l) >= 0 {
				return true
			}
		}
	}
	return false
}

// flagTokens returns the argv tokens in flag position: everything
// after Argv[0] up to a literal "--" terminator.
func (c *Command) flagTokens() []string {
	for i := 1; i < len(c.Argv); i++ {
		if c.Argv[i] == "--" {
			return c.Argv[1:i]
		}
	}
	if len(c.Argv) <= 1 {
		return nil
	}
	return c.Argv[1:]
}

// valueFlags lists, per canonical base, the flags known to consume a
// following value, so Positionals doesn't mistake the value for an
// operand ("git -C /x push" — /x is -C's value, not a subcommand).
// The table is best-effort: an unlisted value-flag makes its value
// appear as a positional, which errs toward analyzing MORE (a
// documented approximation, pinned by tests).
var valueFlags = map[string]map[string]bool{
	"git":     setOf("-C", "-c", "--work-tree", "--git-dir", "--namespace"),
	"aws":     setOf("--profile", "--region", "--output", "--endpoint-url"),
	"kubectl": setOf("-n", "--namespace", "--context", "--kubeconfig", "-l", "--selector", "-f", "--filename", "-o"),
	"helm":    setOf("-n", "--namespace", "--kube-context", "-f", "--values"),
	"psql":    setOf("-h", "-p", "-U", "-d", "--host", "--port", "--username", "--dbname"),
	"mysql":   setOf("-h", "-P", "-u", "-D", "--host", "--port", "--user", "--database"),
	"mariadb": setOf("-h", "-P", "-u", "-D", "--host", "--port", "--user", "--database"),
	"find":    setOf("-name", "-iname", "-path", "-ipath", "-type", "-maxdepth", "-mindepth", "-newer", "-mtime", "-mmin", "-size", "-perm", "-user", "-group"),
	"chown":   setOf("--reference", "--from"),
}

// setOf builds a string set from its arguments.
func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// Positionals returns the unit's non-flag operands (subcommands,
// targets), honoring "--" termination, dialect flag prefixes ("-" and
// additionally "/" for cmd) and the per-base valueFlags table. In the
// PowerShell dialect parameter VALUES are intentionally kept ("-Path
// C:\x" — the value IS the target of interest).
//
// A leading operand that was nothing but a command substitution (lostArgs,
// NF-2) is left out: its value is unknown and it may be an option, so it
// does not take the subcommand's place (`git $(x) push` reads push, as it
// did before NF-2 kept the word). The rules that judge such a word read
// lostArgs (R-102) or positionalOperands, which keep it.
func (c *Command) Positionals() []string {
	idx := c.positionalIndexes()
	for len(idx) > 0 && c.lostArg(idx[0]) {
		idx = idx[1:]
	}
	if len(idx) == 0 {
		return nil
	}
	out := make([]string, len(idx))
	for k, i := range idx {
		out[k] = c.Argv[i]
	}
	return out
}

// positionalIndexes is Positionals as Argv indexes.
func (c *Command) positionalIndexes() []int {
	vf := valueFlags[c.Base]
	var out []int
	rest := false
	for i := 1; i < len(c.Argv); i++ {
		t := c.Argv[i]
		if rest {
			out = append(out, i)
			continue
		}
		if t == "--" {
			rest = true
			continue
		}
		if c.isFlagToken(t) {
			// An "=" form ("--name=value") embeds its value; only
			// the separate form consumes the next token.
			if !strings.ContainsRune(t, '=') && vf[t] && i+1 < len(c.Argv) {
				i++ // skip the flag's value
			}
			continue
		}
		out = append(out, i)
	}
	return out
}

// operand is one positional word with its literal-character offsets
// (Command.ArgvLiterals; nil when unknown).
type operand struct {
	text string
	lit  []int
	// item marks the bare pipeline variable of a script block (`$_`,
	// `$PSItem`) as an operand of a unit inside that block (psblock.go).
	item bool
	// arg is the argv index of the word the operand came from (>= 1), or 0
	// for an operand the command implies (find's default ".").
	arg int
}

// word returns the argv word the operand came from: text itself for a
// whole word, the word it is part of for a value cut from one (`-Path:~`,
// `-Cdir`) or a path joined from two (tar's -C DIR and an input).
func (o operand) word(c *Command) string {
	if o.arg > 0 && o.arg < len(c.Argv) {
		return c.Argv[o.arg]
	}
	return o.text
}

// operandAt builds the operand for text, which starts at byte off of
// Argv[i] (0 for the whole word).
func (c *Command) operandAt(i int, text string, off int) operand {
	op := operand{text: text, arg: i}
	if len(c.ArgvLiterals) == len(c.Argv) && i < len(c.ArgvLiterals) {
		for _, o := range c.ArgvLiterals[i] {
			if o >= off && o-off < len(text) {
				op.lit = append(op.lit, o-off)
			}
		}
	}
	op.item = c.inScriptBlock && isPipelineItem(op.text, op.lit)
	return op
}

// operandsAt builds the operands for whole argv words.
func (c *Command) operandsAt(idx []int) []operand {
	out := make([]operand, 0, len(idx))
	for _, i := range idx {
		out = append(out, c.operandAt(i, c.Argv[i], 0))
	}
	return out
}

// positionalOperands is Positionals with each word's literal offsets,
// plus, for a PowerShell cmdlet with a psColonPathParams row, the value of
// each colon-bound path parameter (`-Path:~` names `~` exactly as `-Path
// ~` does).
func (c *Command) positionalOperands() []operand {
	out := c.operandsAt(c.positionalIndexes())
	if params := psColonPathParams[c.Base]; c.Dialect == DialectPowerShell && params != nil {
		for i := 1; i < len(c.Argv); i++ {
			if name, v, ok := psColonParam(c.Argv[i]); ok && v != "" && psParamIn(name, params) {
				out = append(out, c.operandAt(i, v, len(c.Argv[i])-len(v)))
			}
		}
	}
	return out
}

// psColonPathParams are, per PowerShell cmdlet, the parameters whose
// colon-bound value (`-Path:~`) names a path the cmdlet acts on, with the
// shortest prefix PowerShell binds (guard-parser lane, 2026-11-22: the
// colon form was read as one flag word, so `Remove-Item -Path:~ -Recurse
// -Force` had no target and was allowed). Only path parameters are read: a
// switch's colon value (`-Recurse:$true`) is not a target.
var psColonPathParams = map[string][]psHostParam{
	"remove-item": {
		{name: "path", minLen: 1},
		{name: "literalpath", minLen: 1, aliases: []string{"pspath", "lp"}},
	},
}

// psColonParam splits a PowerShell colon-bound parameter token
// (`-Path:~`, `-LiteralPath:`) into its lowercased name and its value; ok
// is false for any other word.
func psColonParam(t string) (name, value string, ok bool) {
	if len(t) < 3 || t[0] != '-' {
		return "", "", false
	}
	n, v, found := strings.Cut(t[1:], ":")
	if !found || n == "" {
		return "", "", false
	}
	for k := 0; k < len(n); k++ {
		if !isASCIILetter(n[k]) && (n[k] < '0' || n[k] > '9') && n[k] != '_' {
			return "", "", false
		}
	}
	return strings.ToLower(n), v, true
}

// psParamIn reports whether a lowercased parameter name binds to one of
// the rows (an alias, or a prefix at the row's minimum length).
func psParamIn(name string, rows []psHostParam) bool {
	for _, r := range rows {
		if slices.Contains(r.aliases, name) || psParamMatches("-"+name, r.name, r.minLen) {
			return true
		}
	}
	return false
}

// isFlagToken reports whether t is flag-shaped in the unit's dialect.
func (c *Command) isFlagToken(t string) bool {
	if len(t) < 2 {
		return false
	}
	if t[0] == '-' {
		return true
	}
	return c.Dialect == DialectCmd && t[0] == '/'
}

// Sub returns the unit's first positional operand — the subcommand
// for multi-command CLIs ("push" in `git push -f origin main`, and in
// `git $(x) push`: see Positionals).
func (c *Command) Sub() string {
	p := c.Positionals()
	if len(p) == 0 {
		return ""
	}
	return p[0]
}

// lostArg reports whether argv index i was nothing but a command
// substitution (lostArgs).
func (c *Command) lostArg(i int) bool {
	for _, j := range c.lostArgs {
		if j == i {
			return true
		}
	}
	return false
}

// FlagValue returns the value of the first matching flag, supporting
// both the separate form ("-c VALUE") and the embedded form
// ("--command=VALUE").
func (c *Command) FlagValue(names ...string) (string, bool) {
	for i := 1; i < len(c.Argv); i++ {
		t := c.Argv[i]
		for _, n := range names {
			if t == n && i+1 < len(c.Argv) {
				return c.Argv[i+1], true
			}
			if strings.HasPrefix(t, n+"=") {
				return t[len(n)+1:], true
			}
		}
	}
	return "", false
}

// ParseCommand parses a raw command line in the given dialect into
// the flattened, recursively-unwrapped command-unit list. An empty
// dialect means DialectPosix. Parsing is pure analysis: nothing is
// expanded against an environment or executed.
func ParseCommand(raw string, dialect Dialect) []Command {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return settleDefinitions(parseDepth(raw, dialect, newParseState()))
}

// parseForRules is ParseCommand as the guard's rules read a line: the same
// units, plus each unit once more with the variables the line itself
// assigns filled in (appendLineFills, V1492-GUARD-55). Readers that count or
// classify units (the git write classifiers) keep ParseCommand.
func parseForRules(raw string, dialect Dialect) []Command {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	st := newParseState()
	return settleDefinitions(appendLineFills(parseDepth(raw, dialect, st), st))
}

// ParseArgv parses a pre-split argument vector (boundaries that
// receive argv rather than a command string) through the same
// wrapper-strip / unwrap pipeline as ParseCommand. Command
// substitutions embedded in argv words are stripped and parsed as
// additional units, mirroring parseDepth.
func ParseArgv(argv []string, dialect Dialect) []Command {
	if len(argv) == 0 {
		return nil
	}
	var subs []string
	var lost []int
	words := make([]string, 0, len(argv))
	for _, w := range argv {
		// Every dialect, for the reason parseDepth documents: a
		// cmd-tagged line routinely carries a command for another
		// shell, and skipping the strip there lost the substitution
		// entirely.
		cw, s := stripSubstitutions(w)
		subs = append(subs, s...)
		w = cw
		if strings.TrimSpace(w) != "" || len(words) > 0 {
			if w == "" && len(s) > 0 {
				lost = append(lost, len(words)) // the whole word was a substitution (NF-2)
			}
			words = append(words, w)
		}
	}
	var out []Command
	st := newParseState()
	processUnit(unit{words: words, hadSub: len(subs) > 0, lost: lost}, dialect, st, &out)
	for _, sub := range subs {
		out = appendSubstitutionUnits(out, parseDepth(sub, dialect, st.deeper()), st.depth+1)
	}
	return settleDefinitions(out)
}

// unit is one separator-delimited command segment as produced by the
// lexers, before wrapper stripping and unwrapping.
type unit struct {
	words []string
	// pathRun: the unit is another reading of an environment runner's
	// command, which the runner starts from PATH (runnerwrappers.go).
	pathRun bool
	// lits, qbr and qopen run parallel to words (ptoken.lit, ptoken.qbr,
	// ptoken.qopen).
	lits      [][]int
	qbr       [][]int
	qopen     [][]int
	redirects []string
	// inputs are the standard-input redirect sources (Command.InputRedirects).
	inputs []string
	// herestrings are the words of the unit's here-strings (Command.hereStrings).
	herestrings []string
	heredoc     string
	// stdinHeredoc is the part of heredoc that feeds standard input
	// (Command.stdinHeredoc); stdinHeredocs counts those heredocs.
	stdinHeredoc  string
	stdinHeredocs int
	// stdinDup: see Command.stdinDup.
	stdinDup bool
	// groupStdin records a redirect written after the group this unit
	// ends (`(a; b) < file`): the lexer emits no unit for it, so it is
	// recorded here for the step model (seqStep.stdin).
	groupStdin bool
	pipeline   bool
	// sep is the list operator in front of the unit (`;` or start of
	// line, `&&`, `||`, `|`); opens and closes count the subshell
	// parentheses between the previous unit and this one. cwdtrack.go
	// reads them to decide which earlier directory changes this unit
	// can see.
	sep           seqSep
	opens, closes int
	// hadSub records that a command substitution was stripped out of
	// this unit's text (stripSubstitutions leaves subMarker in its
	// place), so a directory change or link it named cannot be resolved.
	hadSub bool
	// lost lists the indices in words of the words that were nothing but
	// a command substitution (ptoken.subWord).
	lost []int
	// subbed lists the indices in words of the words a command
	// substitution was stripped out of, whole or in part (ptoken.partSub).
	subbed []int
	// progSub records that buildUnits dropped an unquoted substitution
	// standing as the unit's command word (see Command.lostProgram).
	progSub bool
	// procSubIn / procSubSrc: see Command.procSubIn.
	procSubIn, procSubSrc bool
}

// readsStdin reports whether the unit's own redirects give it a standard
// input: an input redirect, a here-string, a heredoc on standard input, a
// descriptor duplication or a process substitution.
func (u *unit) readsStdin() bool {
	return len(u.inputs) > 0 || len(u.herestrings) > 0 || u.stdinHeredocs > 0 || u.stdinDup || u.procSubIn
}

// parseDepth lexes raw under the dialect's rules and processes each
// unit, recursing (bounded by maxUnwrapDepth) through nested
// payloads. Command substitutions ("$(...)", backticks) are stripped
// from the line BEFORE lexing — a substitution can span word
// boundaries, so per-word handling would corrupt unit splitting —
// and their contents parse as additional units. The substituted-away
// value is unknowable statically, so a target like `rm -rf $(pwd)`
// analyzes as a target-less rm plus a separate pwd unit (documented
// approximation).
//
// SUBSTITUTIONS ARE STRIPPED IN EVERY DIALECT, AND THE DEPTH LIMIT
// FAILS CLOSED ON THEM. Both halves of that sentence are round-4 fixes
// (docs/security.md H5 round 4) to the same fail-OPEN family, found
// from one measured line:
//
//	cmd /c cmd /c cmd /c cmd /c sh -c echo$(crontab)
//
// which ALLOWED under the CMD dialect while denying under posix and
// powershell. Understanding the dialect split is what found the rest:
//
//   - posix and powershell strip at depth 0, so the nested `crontab`
//     is lifted out of the WHOLE line before any unwrapping.
//   - cmd.exe has no `$( )` of its own, so the old code never stripped
//     under that dialect AT ALL. But a cmd-tagged line routinely
//     carries a command for another shell — that is why cmdWrappers
//     and the dialect-agnostic launcher rows exist — and the payload
//     re-join (`strings.Join(argv[i+1:], " ")`) does not preserve
//     quoting, so a substitution containing a SPACE was torn into
//     `$(crontab` + `-e` and lost at ANY depth: `cmd /c sh -c
//     "$(crontab -e)"` ALLOWED under cmd while denying under the other
//     two (measured 2026-07-27 while fixing the line above).
//     Stripping in every dialect closes that whole class. The cost is
//     over-analysis of a LITERAL `$(…)` in a genuine cmd line, which
//     is the direction this package errs in everywhere else
//     (unconditional lowercasing, launchers matched under every
//     dialect).
//   - AT maxUnwrapDepth the substitution's contents are not parsed —
//     but they are still stripped, and the line they came out of is
//     marked Unanalyzed so R-157 denies. Suppressing the strip instead
//     (the old `st.depth < maxUnwrapDepth` guard) left `echo$(crontab)`
//     as one literal word with Base `echo$(crontab)`, matching nothing.
//     This is unwrapPayload's fail-OPEN one layer out, closed the same
//     way.
//
// The dialects can still differ in WHICH rule fires (R-155 where the
// substitution is seen below the cap, R-157 where it is only reached at
// it); the DECISION no longer does.
//
// TWO POWERSHELL ESCAPE FACTS, AND ONLY TWO (T-534). The strip above
// stays dialect-agnostic on purpose (a backtick span is still a
// substitution under PowerShell, so the line cmd /c ... sh -c
// echo`crontab -e` keeps its fail-closed DENY even though PowerShell would read those
// backticks as escapes), with two PowerShell-only readings that can only
// ADD analysis or remove a brace's code reading (stripSubstitutionsFor,
// psEscape): an escaped brace ("`{", "`}") is a literal brace, copied
// through so the lexer marks it quoted and never opens a block on it
// (`Write-Output `{ rm -r ~ `}` is text, like its quoted twin); and a
// backslash does not escape a dollar, so `"C:\x\$(crontab -e)"` has its
// subexpression stripped and analysed as PowerShell runs it.
func parseDepth(raw string, dialect Dialect, st parseState) []Command {
	orig := raw
	ps := dialect == DialectPowerShell
	// HEREDOC BODIES ARE DATA. A quoted-delimiter body is never expanded by
	// the POSIX shell, so it is shielded from the substitution pass; and a
	// PowerShell reading of a line PowerShell refuses to parse (an unquoted
	// `<` heredoc operator) treats the body the same way. cmd has no heredoc.
	psInert := ps && psRejectsHeredocLine(raw)
	restore := func(t string) string { return t }
	if dialect != DialectCmd && (!ps || psInert) {
		raw, restore = shieldQuotedHeredocBodies(raw)
	}
	var calls []string
	if ps && !psInert {
		raw, calls = psCallExpressions(raw)
	}
	raw, subs, tickSpan := stripSubstitutionsOpts(raw, stripOpts{mark: true, psEscape: ps, psTicks: ps && st.psTicks, psParens: ps})
	raw = restore(raw)
	for k := range subs {
		subs[k] = restore(subs[k])
	}
	subs = append(subs, calls...)
	atLimit := st.depth >= maxUnwrapDepth && len(subs) > 0
	if atLimit {
		subs = nil
	}
	var units []unit
	switch dialect {
	case DialectPowerShell:
		text, bodies := raw, []heredocBody(nil)
		if psInert {
			// PowerShell would run none of this line; its body lines are
			// heredoc data, attached to their unit as under POSIX.
			text, bodies = extractHeredocBodies(raw)
		}
		units = buildUnits(lexLine(blankPSDefinitionParams(text), psLexSpec), bodies)
	case DialectCmd:
		units = buildUnits(lexLine(raw, cmdLexSpec), nil)
	default:
		clean, bodies := extractHeredocBodies(raw)
		units = buildUnits(lexLine(clean, posixLexSpec), bodies)
	}
	seq := &unitSeq{parent: st.cur, parentPos: st.curPos, dialect: dialect}
	var out []Command
	for _, u := range units {
		ust := st
		ust.cur, ust.curPos = seq, len(seq.steps)
		before := len(out)
		processUnit(u, dialect, ust, &out)
		seq.add(u, out[before:])
	}
	if atLimit {
		markSubstitutionLimit(orig, dialect, st, &out)
	}
	// A substitution runs in a subshell at an unknown point of this
	// line, so it may see any working directory the line passes through.
	sst := st.deeper()
	sst.cur, sst.curPos = seq, -1
	for _, sub := range subs {
		out = appendSubstitutionUnits(out, parseDepth(sub, dialect, sst), sst.depth)
		// cmd has no substitution of its own: a backquoted span is the
		// command of a `for /f "usebackq"` set, which cmd runs through
		// cmd /c and so under its quote rule (cmdRunLine, review R6-M3).
		if line, ok := cmdRunLine(sub); ok && dialect == DialectCmd {
			lst := st
			lst.cur, lst.curPos = seq, -1
			var alt []Command
			appendNestedLine(line, dialect, lst, &alt)
			out = appendSubstitutionUnits(out, alt, sst.depth)
		}
	}
	if ps && tickSpan && !st.psTicks {
		out = appendPSTickReading(orig, st, out)
	}
	return out
}

// appendPSTickReading adds the PowerShell tick reading of a PowerShell line
// whose backticks the substitution pass took as POSIX spans: the line as
// PowerShell itself reads it, every backtick an escape (PSRULES lane).
//
// Both readings are kept. The span reading is the conservative one T-534
// pinned (a PowerShell-tagged line can carry a POSIX payload, so sh -c
// with a backtick span around crontab -e keeps its deny); the tick reading
// is what PowerShell
// runs, and without it two backticks on one line hid everything between
// them: `git commit `<nl>--no-verify `<nl>-m x` (line continuations) and
// `git commit --no`-verify -m "a`tb"` both lost their --no-verify into a
// "substitution". The reading is charged against the expansion budget like
// any other; an exhausted budget marks the line Unanalyzed (fail CLOSED).
func appendPSTickReading(raw string, st parseState, out []Command) []Command {
	if !st.afford(1) {
		marked := false
		for i := range out {
			if out[i].Depth == st.depth && out[i].Unanalyzed == "" {
				out[i].Unanalyzed = unanalyzedExpansionBudget
				marked = true
			}
		}
		if !marked {
			text := strings.TrimSpace(raw)
			out = append(out, Command{Argv: []string{text}, Raw: text, Dialect: DialectPowerShell, Depth: st.depth, Unanalyzed: unanalyzedExpansionBudget})
		}
		return out
	}
	alt := st
	alt.psTicks = true
	return append(out, parseDepth(raw, DialectPowerShell, alt)...)
}

// markSubstitutionLimit records that a command substitution on this
// line was stripped but never analysed, so R-157 denies.
//
// The reason goes on the units the line produced — they are the
// commands the substitution's value would have flowed into. A line
// that is NOTHING but a substitution (`$(crontab -e)`) produces no
// unit at all, so a synthetic one carries the reason instead; without
// it the fail-closed signal would have nowhere to live and the drop
// would be silent again.
//
// The synthetic unit gets a ONE-WORD Argv, never an empty one:
// Command.Argv is non-empty for every unit this parser emits, and the
// first version of this path broke that invariant — seven matchers
// sliced Argv[1:] raw and the whole evaluation PANICKED (measured
// while adding this path; the raw slices are Args() now). Base stays
// empty on purpose: the text is not a command word and must not
// canonicalize into one.
func markSubstitutionLimit(raw string, dialect Dialect, st parseState, out *[]Command) {
	if len(*out) == 0 {
		text := strings.TrimSpace(raw)
		if text == "" {
			text = "$()"
		}
		*out = append(*out, Command{
			Argv:       []string{text},
			Raw:        text,
			Dialect:    dialect,
			Depth:      st.depth,
			Unanalyzed: unanalyzedNestingLimit,
		})
		return
	}
	for i := range *out {
		if (*out)[i].Depth == st.depth && (*out)[i].Unanalyzed == "" {
			(*out)[i].Unanalyzed = unanalyzedNestingLimit
		}
	}
}

// appendSubstitutionUnits appends the units one command substitution parsed
// into, marking the substitution's own top level (the units at depth) as
// fromSubst. Deeper units (a payload the substitution unwrapped) are not
// marked: their output is not what was substituted.
func appendSubstitutionUnits(out, sub []Command, depth int) []Command {
	for i := range sub {
		if sub[i].Depth == depth {
			sub[i].fromSubst = true
		}
	}
	return append(out, sub...)
}

// processUnit turns one lexed unit into a Command (plus any nested
// Commands its payloads unwrap into) and appends them to out.
func processUnit(u unit, dialect Dialect, st parseState, out *[]Command) {
	kwWords := u.words
	if dialect == DialectCmd {
		var line string
		if u, line = cmdForCommandUnit(u); line != "" {
			appendNestedLine(line, dialect, st, out)
		}
		kwWords = cmdIfWords(u)
	}
	rest, defines := stripLeadingKeywords(kwWords, dialect)
	words := u.words[len(u.words)-len(rest):]
	if defines && st.cur != nil {
		st.cur.definesFunc = true
	}
	if len(words) == 0 {
		if len(u.redirects) == 0 && len(u.inputs) == 0 {
			return
		}
		// A redirection with no command (`> path`, `>> path`, `X=1 >
		// path`, `< path`): the shell opens the file all the same (`>`
		// creates or truncates it), as it does for the null command `:`.
		// The unit was dropped, so no rule over a redirect target saw it
		// (S-FMR2 deferred 3, v1.49.2 lane GUARD); it is read as `:` with
		// the unit's redirections.
		u.words = append(slices.Clone(u.words), ":")
		words = []string{":"}
	}
	processWords(u, words, dialect, st, out, true)
}

// processWords builds the Command of a unit whose leading keywords are
// stripped (words, a suffix of u.words) and its nested, script-block and
// other units. runners: environment runners are stripped as wrappers
// (runnerwrappers.go); when one is, the unit is read once more with them
// kept, as it read before (the runner's own command: `uv run --with x`
// installs x, secfeed's install reader reads it), so every reader sees
// both and the stricter verdict wins. That reading is one level down, as
// the runner's other readings are: a reader of the unit before a pipe
// stage at the same depth (pipedScript, the fetch-into-interpreter shape)
// still finds the command the runner runs.
func processWords(u unit, words []string, dialect Dialect, st parseState, out *[]Command, runners bool) {
	chdir := wrapperChdir(words, dialect)
	readings := stripWrapperReadings(words, dialect, runners)
	stripped, wrappers, sudo := readings.rest, readings.wrappers, readings.sudo
	readings.pathRun = readings.pathRun || u.pathRun
	if len(stripped) == 0 {
		// A bare wrapper ("sudo" with nothing after it) — keep the
		// original words so the unit is still visible.
		stripped, wrappers, sudo = words, nil, false
		readings.alts, readings.overflow, readings.runner = nil, false, false
	}
	raw := strings.Join(u.words, " ")
	// stripAssignments and stripWrappers only drop leading words, so the
	// argv is a suffix of the unit's words and its literal offsets are
	// the same suffix of u.lits.
	var argvLits, argvQB [][]int
	if len(u.lits) == len(u.words) && len(stripped) <= len(u.lits) {
		argvLits = u.lits[len(u.lits)-len(stripped):]
	}
	if len(u.qbr) == len(u.words) && len(stripped) <= len(u.qbr) {
		argvQB = u.qbr[len(u.qbr)-len(stripped):]
	}
	cmd := Command{
		Base:             canonicalBase(stripped[0], dialect),
		Argv:             stripped,
		ArgvLiterals:     argvLits,
		argvQuotedBraces: argvQB,
		Raw:              raw,
		Dialect:          dialect,
		Depth:            st.depth,
		Sudo:             sudo,
		Wrappers:         wrappers,
		Pipeline:         u.pipeline,
		RedirectTargets:  u.redirects,
		InputRedirects:   u.inputs,
		hereStrings:      u.herestrings,
		Heredoc:          u.heredoc,
		stdinHeredoc:     u.stdinHeredoc,
		stdinHeredocs:    u.stdinHeredocs,
		stdinDup:         u.stdinDup,
		Env:              unitEnv(u.words, len(stripped), dialect),
		seq:              st.cur,
		seqPos:           st.curPos,
		chdir:            chdir,
		hadSub:           u.hadSub,
		lostArgs:         argvLost(u.lost, len(u.words), len(stripped)),
		subArgs:          argvLost(u.subbed, len(u.words), len(stripped)),
		lostProgram:      u.progSub || argvLostProgram(u.lost, len(u.words), len(stripped)),
		procSubIn:        u.procSubIn,
		procSubSrc:       u.procSubSrc,
		viaRunner:        readings.runner,
	}
	nested := analyzeNested(&cmd, st)
	if runners {
		// A shell reading its commands from a pipe producer whose text the
		// line spells out (pipedshell.go, V1492-GUARD-21).
		nested = append(nested, pipedShellUnits(&cmd, u, *out, st)...)
	}
	// PowerShell script blocks passed as arguments are code too
	// (psblock.go, T-388); additive to whatever analyzeNested unwrapped.
	nested = append(nested, unwrapScriptBlocks(&cmd, st)...)
	alts := runnerAltUnits(&cmd, u, readings, st)
	*out = append(*out, cmd)
	// An environment runner starts its command from PATH, where a
	// PowerShell alias does not apply: `uv run rm -rf $HOME` runs rm.exe,
	// not Remove-Item. The runner may itself hand the command back to the
	// shell (gsudo), so both readings are kept and the stricter wins.
	if readings.pathRun && dialect == DialectPowerShell {
		if prog := canonicalProgram(stripped[0], dialect); prog != cmd.Base {
			path := cmd
			path.Base = prog
			*out = append(*out, path)
		}
	}
	if readings.runner {
		processWords(u, words, dialect, st.deeper(), out, false)
	}
	*out = append(*out, nested...)
	// An environment runner whose options the guard cannot read may start
	// its command elsewhere: each other reading is one more unit, one
	// level down (runnerwrappers.go).
	for _, a := range alts {
		processUnit(a, dialect, st.deeper(), out)
	}
	// A PowerShell assignment runs its right-hand side, a foreach its
	// collection and a hash entry its value: the unit is kept (the
	// environment rules read `$env:X = ...` from it) and the command is
	// read as one more unit (statementforms.go, P8 and R6-M2), charged
	// against the expansion budget (a value holding the next is read in
	// turn, so an exhausted budget fails CLOSED). The runner-kept reading
	// (runners false) is the same unit again and does not read it twice.
	if dialect == DialectPowerShell && runners {
		// The unit as written first: a hash entry glued to its key
		// (`b=cmd`) reads as an environment assignment to the keyword
		// strip. Then from its first command word (`{ $r = cmd`).
		v, nested, ok := psStatementUnit(u)
		if !ok && len(words) < len(u.words) {
			v, nested, ok = psStatementUnit(u.suffix(len(u.words)-len(words), 0))
		}
		if ok {
			vst := st
			if nested {
				vst = st.deeper()
			}
			why := ""
			switch {
			case vst.depth > maxUnwrapDepth:
				why = unanalyzedNestingLimit
			case !vst.afford(1):
				why = unanalyzedExpansionBudget
			}
			if why != "" {
				text := strings.Join(v.words, " ")
				*out = append(*out, Command{Argv: []string{text}, Raw: text, Dialect: dialect, Depth: st.depth, Unanalyzed: why})
				return
			}
			processUnit(v, dialect, vst, out)
		}
	}
}

// argLostSub reports that a command substitution was stripped out of argv
// word i, whole or in part (Command.subArgs).
func (c *Command) argLostSub(i int) bool {
	return slices.Contains(c.subArgs, i)
}

// argvLostProgram reports that the word just before argv (stripped with
// the unit's leading assignments and wrappers) was nothing but a command
// substitution: the program word the shell runs.
func argvLostProgram(lost []int, words, n int) bool {
	for _, p := range lost {
		if p-(words-n) == -1 {
			return true
		}
	}
	return false
}

// argvLost maps a unit's lost-word indices (unit.lost) onto its argv, the
// last n of its words (stripAssignments and stripWrappers only drop
// leading words). A lost word among the dropped words or in the command
// position is not an argument and is left out.
func argvLost(lost []int, words, n int) []int {
	var out []int
	for _, p := range lost {
		if i := p - (words - n); i >= 1 && i < n {
			out = append(out, i)
		}
	}
	return out
}

// leadingKeywords are the reserved words that may stand in COMMAND
// position in front of the command they introduce, per dialect. Before
// this table a unit beginning with one of them took the keyword as its
// Base, so `{ rm -rf /; }`, `if x; then rm -rf /; fi`, `while x; do rm
// -rf /; done` and `! rm -rf /` matched no rule at all (found while
// building the pass-2 M2-01 corpus). Only words that are followed by a
// COMMAND are listed: `for`, `case`, `select` and `function` introduce a
// name or a word list, and terminators (`fi`, `done`, `esac`, `}`) end a
// unit without starting one, so neither kind is stripped (a POSIX function
// header is dropped whole instead, posixFuncDefHeader). The cmd dialect
// lists only `do` and `else`: its `if` takes a condition before the
// command (cmdIfConditionLen strips it), its `for` a variable and a set
// (the lexer splits the parenthesised set into its own unit, so `do` then
// leads the unit of the command it runs), and its parenthesised blocks
// already split into units at the lexer. PowerShell's `return` runs the
// pipeline after it (review P8, v1.49.2 lane GUARD round 6), and so do
// `throw` and `exit`, the same grammar (review R6-M2, round 7).
var leadingKeywords = map[Dialect]map[string]bool{
	DialectPosix: setOf("{", "!", "if", "then", "elif", "else", "while", "until", "do"),
	DialectPowerShell: setOf("{", "if", "elseif", "else", "while", "do", "until", "try",
		"finally", "begin", "process", "end", "return", "throw", "exit"),
	DialectCmd: setOf("do", "else"),
}

// stripLeadingKeywords drops leading environment assignments, leading
// reserved words (leadingKeywords) and, in the POSIX dialect, function
// definition headers (posixFuncDefHeader) until the unit's real command
// word is first, in any order (`if FOO=1 rm ...`, `! { rm ...`, `f() { rm
// ...`, `function f { g() { rm ...`). defines reports that a header was
// dropped: the words left are the first command of the function's body,
// read as if it ran, because the line can call the function. A POSIX
// `coproc [NAME]` (stripCoproc) and a cmd `if` with its condition
// (cmdIfConditionLen) lead to a command the same way; a cmd keyword may
// carry the `@` that turns echo off for one command (`@if`, `@do`).
func stripLeadingKeywords(words []string, dialect Dialect) (rest []string, defines bool) {
	kw := leadingKeywords[dialect]
	posix := dialect == "" || dialect == DialectPosix
	if dialect == "" {
		kw = leadingKeywords[DialectPosix]
	}
	for {
		words = stripAssignments(words)
		if len(words) == 0 {
			return words, defines
		}
		if n := posixFuncDefHeader(words); posix && n > 0 {
			words, defines = words[n:], true
			continue
		}
		if posix {
			var ok bool
			if words, ok = stripCoproc(words); ok {
				continue
			}
		}
		w := strings.ToLower(words[0])
		if dialect == DialectCmd {
			w = strings.TrimLeft(w, "@")
			if w == "if" {
				words = words[cmdIfConditionLen(words):]
				continue
			}
		}
		if !kw[w] {
			return words, defines
		}
		words = words[1:]
	}
}

// posixFuncDefHeader returns how many leading words of argv are a POSIX
// function definition's header (the name with its `()`, the `function`
// keyword, and an opening `{` or `(`), 0 when argv does not open one. The
// words after it are the body's first command. The lexer makes the header
// one word where bash spaces it (`f ( )` lexes as `f()`) and splits a
// subshell body off it (`f()(cmd)` lexes as `f()`, `(`, `cmd`).
func posixFuncDefHeader(argv []string) int {
	if len(argv) == 0 {
		return 0
	}
	i := 0
	if argv[0] == "function" {
		if len(argv) < 2 || !funcDefName(strings.TrimRight(strings.SplitN(argv[1], "(", 2)[0], "{")) {
			return 0
		}
		i = 2
		if i < len(argv) && (argv[i] == "()" || argv[i] == "(){") {
			i++
		}
	} else {
		name, rest, ok := strings.Cut(argv[0], "()")
		if !ok || !funcDefName(name) || (rest != "" && rest != "{" && rest != "(") {
			return 0
		}
		i = 1
	}
	if i < len(argv) && (argv[i] == "{" || argv[i] == "(") {
		i++
	}
	return i
}

// funcDefName reports a name a function definition header can carry:
// anything non-empty without a parenthesis. Bash defines and calls
// functions named `a@b`, `a+b` or `a/b`; a name it refuses (`$x`, a quoted
// name) only makes the guard read a body bash would not define, the safe
// side.
func funcDefName(s string) bool {
	return s != "" && !strings.ContainsAny(s, "()")
}

// isFuncHeaderWord reports a word that is a whole function header, a name
// and its `()` (posixFuncDefHeader's bare form, nothing glued after it).
func isFuncHeaderWord(w string) bool {
	name, ok := strings.CutSuffix(w, "()")
	return ok && funcDefName(name)
}

// stripAssignments drops leading VAR=value environment assignments
// (`FOO=1 cmd ...` — POSIX prefix assignments).
func stripAssignments(words []string) []string {
	i := 0
	for i < len(words) && isEnvAssign(words[i]) {
		i++
	}
	return words[i:]
}

// unitEnv returns the environment assignments among the words in front of
// a unit's command word: the unit's words minus its argv, which is always a
// suffix of them (argvLen words long). Leading keywords and wrapper words
// are not assignments and are skipped, so prefix assignments and `env`
// wrapper operands are both kept, in order, each spelled NAME=value
// (canonicalAssign).
//
// The two are read by their own rules. A word the shell reads (the prefix
// in front of the first other word, or a word after a wrapper that takes no
// assignments, read deny-biased as the shell's) follows bash: NAME+=value
// appends, NAME[sub]=value names NAME. An operand of a wrapper that takes
// assignments (wrapperSpec.assignments: env(1), sudo) is the variable the
// text before its `=` names: `env HOME+=/x cmd` sets one named `HOME+` and
// `env HOME[0]=/x cmd` one named `HOME[0]`, and HOME is left as it was, so
// only a plain NAME=value operand names NAME (NODE-F12 follow-up 4, v1.49.2
// lane GUARD: such a word read as HOME made R-116 deny a line that changes
// no org-console variable).
func unitEnv(words []string, argvLen int, dialect Dialect) []string {
	if argvLen > len(words) {
		return nil
	}
	var env []string
	prefix := true
	var operands *wrapperSpec // the assignment-taking wrapper whose operands follow
	takesValue := false
	for _, w := range words[:len(words)-argvLen] {
		if prefix && isEnvAssign(w) {
			env = append(env, canonicalAssign(w))
			continue
		}
		prefix = false
		switch {
		case takesValue:
			takesValue = false
		case operands != nil && len(w) > 1 && w[0] == '-':
			takesValue = operands.argFlags[w]
		case operands != nil && strings.IndexByte(w, '=') >= 0:
			if name, _, appends, ok := splitEnvAssign(w); ok && !appends && w[len(name)] == '=' {
				env = append(env, w)
			}
		case isEnvAssign(w):
			env = append(env, canonicalAssign(w))
		default:
			operands = nil
			if spec, ok := posixWrappers[canonicalBase(w, dialect)]; ok && spec.assignments {
				operands = &spec
			}
		}
	}
	return env
}

// isEnvAssign reports whether w is an environment-assignment word:
// NAME=value, NAME+=value or NAME[subscript]=value, with a valid
// identifier name (splitEnvAssign).
func isEnvAssign(w string) bool {
	_, _, _, ok := splitEnvAssign(w)
	return ok
}

// splitEnvAssign splits an assignment word into its name and value, the
// way bash reads an assignment word: an identifier, an optional subscript
// in balanced brackets, an optional `+`, then `=`. NAME+=value (appends
// true) appends value to NAME's current value. Before this the `+` of `+=`
// failed the name check, so `X+=1 cmd` took the word `X+=1` as its command
// and no command-keyed rule saw cmd, which bash runs with X in its
// environment (v1.49.1 node e2e F1). A subscripted word (`X[0]=1`,
// `X[a[1]]+=1`) is no valid prefix assignment to bash, which says so and
// still runs the command after it, so it is an assignment here too and is
// named by its bare NAME (an over-read: bash leaves NAME as it was). ok is
// false for a word that is not an assignment: `X[a]b=1`, `X[0=1`, `1X=1`,
// `a+b=1`.
func splitEnvAssign(w string) (name, value string, appends, ok bool) {
	i := 0
	for i < len(w) && (w[i] == '_' || isASCIILetter(w[i]) || (i > 0 && w[i] >= '0' && w[i] <= '9')) {
		i++
	}
	if i == 0 {
		return "", "", false, false
	}
	name = w[:i]
	if i < len(w) && w[i] == '[' {
		end := subscriptEnd(w, i)
		if end < 0 {
			return "", "", false, false
		}
		i = end + 1
	}
	if i < len(w) && w[i] == '+' {
		appends = true
		i++
	}
	if i >= len(w) || w[i] != '=' {
		return "", "", false, false
	}
	return name, w[i+1:], appends, true
}

// subscriptEnd returns the index of the `]` that closes the `[` at
// w[open], counting nested brackets as bash's subscript scan does
// (`X[a[1]]=1`), or -1 when it is never closed.
func subscriptEnd(w string, open int) int {
	depth := 0
	for j := open; j < len(w); j++ {
		switch w[j] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// canonicalAssign spells an assignment word NAME=value, the shape every
// reader of an assignment cuts at its first `=`: an append (NAME+=value)
// becomes NAME=${NAME}value, the value the shell gives NAME, and a
// subscripted word drops its subscript, so a reader sees the name NAME
// (never `NAME+` or `NAME[0]`) and a value that reads the earlier one. Any
// other word is returned as it is.
func canonicalAssign(w string) string {
	name, value, appends, ok := splitEnvAssign(w)
	switch {
	case !ok:
		return w
	case appends:
		return name + "=${" + name + "}" + value
	}
	return name + "=" + value
}

// isWrapperAssign reports whether w is a VAR=value operand of a wrapper
// that takes them (wrapperSpec.assignments): any word with an `=`. env(1)
// puts every such word before the command into the environment, whatever
// its name (`env 1X=2 cmd`, `env A-B=1 cmd`, even `env =x cmd` runs cmd),
// so each is skipped to find the command. A bare prefix assignment still
// needs a valid name (isEnvAssign): bash runs `1X=2` as the command.
func isWrapperAssign(w string) bool {
	return strings.IndexByte(w, '=') >= 0
}

// wrapperSpec describes how one wrapper command consumes its own
// arguments before the wrapped command begins.
type wrapperSpec struct {
	// argFlags are wrapper flags that consume a following value
	// ("sudo -u root"). A short flag also takes its value from the rest
	// of a getopt cluster ("-uroot") or, when it ends the cluster, from
	// the next word ("sudo -nu root").
	argFlags map[string]bool
	// leadingOperand marks wrappers whose first positional is their
	// own operand, not the wrapped command ("timeout 5 cmd").
	leadingOperand bool
	// operandIf, when set, limits leadingOperand to a word it accepts.
	// chrt's priority is optional for the policies that have none
	// (`chrt -o cmd`), so only a number is read as the operand there.
	operandIf func(string) bool
	// noOperandFlags are flags after which there is no leading operand:
	// `runuser -u USER CMD` names its user with -u and runs the argv,
	// where `runuser USER -c LINE` takes the user as an operand.
	noOperandFlags map[string]bool
	// loginDash marks wrappers that read a lone "-" as an option (su's
	// and runuser's login shell, env's -i), not as their leading operand
	// or their command.
	loginDash bool
	// assignments marks wrappers that consume VAR=value operands
	// ("env FOO=1 cmd"): every word with an `=` before the command,
	// whatever its name (isWrapperAssign).
	assignments bool
	// prefixAssignments marks a wrapper that is also a shell reserved word
	// in front of a pipeline (bash's `time [-p] [--]`): the pipeline's
	// command may carry its own prefix assignments, which the shell applies
	// to it (`time X=1 cmd` runs cmd with X set), so a word that is one
	// (isEnvAssign) is skipped to find the command. Before this `time
	// X=1 observer guard disable` took `X=1` as the command and was allowed
	// (found by lane GUARD, v1.49.2). GNU time would try to run `X=1`; the
	// keyword reading is the deny-biased one.
	prefixAssignments bool
	// lineFlags are flags whose value is a SHELL LINE the wrapper runs
	// (`flock FILE -c LINE`, `su -c LINE`, `script -c LINE`). A wrapper
	// that meets one is not stripped: it stays the unit's command and
	// analyzeNested parses the line one level deeper, like `bash -c`.
	lineFlags map[string]bool
	// lineTakesTail marks a lineFlags value that the remaining words are
	// appended to before it runs (`env -S 'rm -rf' ~` runs `rm -rf ~`).
	lineTakesTail bool
	// lineTail marks wrappers that join every word after their own
	// options into one shell line (`watch` hands its arguments to
	// `sh -c`, so `watch 'rm -rf ~; x'` is two commands).
	lineTail bool
	// lineTailFlags are flags that make the wrapper behave like lineTail
	// for the rest of its words: `sudo -s` and `sudo -i` join the command
	// and its arguments and run them with the shell's -c, so `sudo -i
	// 'rm -rf ~'` runs `rm -rf ~` (FR-SEC-7). A getopt cluster carrying one
	// of the letters (`sudo -iu root`) counts.
	lineTailFlags map[string]bool
}

// posixWrappers is the table of wrappers stripped before matching
// (spec §4.3). The privilege wrappers (privilegeWrappers) additionally
// set Command.Sudo. eval/exec are handled separately: exec strips like a
// wrapper; eval re-parses its arguments as a command line (see
// analyzeNested).
//
// Every exec-prefix command that runs its argv as a command belongs here
// with its value-taking flags and leading operands, or every rule that
// switches on Command.Base is blind behind it: before the rows from
// ionice down, `ionice -c3 rm -rf ~` had Base "ionice" and R-101 allowed
// it in enforce mode (NEW-02 / NEW-F-01, 2026-11-22; the H5 / H5b class).
// A wrapper with no command left (`flock /tmp/l`, `su - root`) keeps its
// own words, so it is still visible as itself.
var posixWrappers = map[string]wrapperSpec{
	// sudo accepts VAR=value operands before the command and passes them
	// in the command's environment (`sudo DEBIAN_FRONTEND=noninteractive
	// cmd`); without `assignments` the first one was the unit's Base
	// (FR-SEC-4, review 2026-11-22).
	// sudo -s / -i hand the command words to the shell's -c (FR-SEC-7).
	"sudo": {
		assignments: true,
		argFlags: setOf("-u", "-g", "-p", "-C", "-D", "-R", "-T", "-h", "-r", "-t", "-U", "-c",
			"--user", "--group", "--prompt", "--close-from", "--chdir", "--chroot", "--command-timeout",
			"--host", "--role", "--type", "--other-user", "--login-class"),
		lineTailFlags: setOf("-s", "-i", "--shell", "--login"),
	},
	"doas": {argFlags: setOf("-u", "-C")},
	// gsudo is the widely-installed third-party sudo for Windows and
	// wraps its command exactly like sudo does. It is listed in BOTH
	// dialect tables for the reason cmdWrappers documents: a Windows
	// command line can arrive tagged with any dialect, and a wrapper
	// that strips under one dialect and not another is the asymmetry
	// H5 was.
	"gsudo": {argFlags: setOf("-u", "--user", "-i", "--integrity")},
	// env -S splits its value into words and runs them with the rest of
	// the argv appended, so the value is a command line, not an operand.
	// A lone `-` is GNU env's -i (FR-SEC-4).
	"env": {
		assignments: true, loginDash: true, argFlags: setOf("-u", "-C", "-P", "-a", "--unset", "--chdir", "--argv0"),
		lineFlags: setOf("-S", "--split-string"), lineTakesTail: true,
	},
	"timeout": {leadingOperand: true, argFlags: setOf("-k", "-s", "--kill-after", "--signal")},
	"nice":    {argFlags: setOf("-n", "--adjustment")},
	"nohup":   {},
	// setsid and systemd-run start their argv detached from the caller
	// (lane cli-2 fixes-1, low): a launch behind either is still judged
	// as the command it runs. tmux and screen take the command as their
	// own shell string and are not unwrapped (security ledger LAUNCH-2).
	"setsid": {},
	"systemd-run": {argFlags: setOf("-u", "--unit", "-p", "--property", "-E", "--setenv", "-M", "--machine", "-H", "--host",
		"--uid", "--gid", "--nice", "--working-directory", "--slice", "--description", "--service-type",
		"--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive", "--on-calendar",
		"--timer-property", "--path-property", "--socket-property", "--expand-environment")},
	// GNU time (/usr/bin/time) takes a format and an output file; the
	// bash keyword takes only -p, and its pipeline's prefix assignments.
	"time":    {argFlags: setOf("-f", "-o", "--format", "--output"), prefixAssignments: true},
	"stdbuf":  {argFlags: setOf("-i", "-o", "-e", "--input", "--output", "--error")},
	"command": {},
	"builtin": {},
	// exec -a NAME sets argv[0] (bash).
	"exec": {argFlags: setOf("-a")},
	// busybox / toybox are multi-call binaries: `busybox APPLET [args…]` runs
	// the applet as if it were the command (NET-5). Stripping the leading
	// busybox/toybox makes the applet the Base every rule family sees, so
	// `busybox rm -rf /` is R-101 and `busybox sh -c '…'` unwraps like any
	// shell. They take no value-consuming options of their own (`--list`,
	// `--help` and `--install` are value-less), so a plain wrapper row with
	// no argFlags is correct; an applet begins at the first non-dashed word.
	"busybox": {},
	"toybox":  {},
	// xargs -i and --replace take an OPTIONAL value that must be attached
	// (`-i{}`, `--replace={}`); listing them as value flags ate the
	// command (`xargs -i rm -rf {}` had Base "{}"). -I takes a value.
	"xargs": {argFlags: setOf("-I", "-n", "-P", "-d", "-a", "-E", "-s", "-L",
		"--max-args", "--max-procs", "--delimiter", "--arg-file", "--max-chars", "--max-lines", "--process-slot-var")},

	// --- NEW-02: scheduling, locking, namespace and tracing prefixes ---
	"ionice": {argFlags: setOf("-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid")},
	// taskset's mask (or, with -c, its CPU list) is a leading operand;
	// -c itself takes no value, it changes how the mask is read.
	"taskset": {leadingOperand: true},
	"chrt": {
		leadingOperand: true, operandIf: isDecimal,
		argFlags: setOf("-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"),
	},
	// flock FILE CMD... runs an argv; flock FILE -c LINE runs a shell line.
	"flock": {
		leadingOperand: true, argFlags: setOf("-w", "-E", "--wait", "--timeout", "--conflict-exit-code"),
		lineFlags: setOf("-c", "--command"),
	},
	"pkexec": {argFlags: setOf("-u", "--user")},
	// runuser -u USER [--] CMD... runs an argv; the su-compatible form
	// runuser [-l|-] USER -c LINE runs a shell line. su is the same shape.
	"runuser": {
		leadingOperand: true, loginDash: true, noOperandFlags: setOf("-u", "--user"),
		argFlags: setOf("-u", "-g", "-G", "-s", "-w", "--user", "--group", "--supp-group", "--shell",
			"--whitelist-environment"),
		lineFlags: setOf("-c", "--command", "--session-command"),
	},
	"su": {
		leadingOperand: true, loginDash: true,
		argFlags:  setOf("-g", "-G", "-s", "-w", "--group", "--supp-group", "--shell", "--whitelist-environment"),
		lineFlags: setOf("-c", "--command", "--session-command"),
	},
	"chroot": {leadingOperand: true, argFlags: setOf("--userspec", "--groups")},
	"unshare": {argFlags: setOf("-S", "-G", "-R", "-w", "--setuid", "--setgid", "--root", "--wd", "--propagation",
		"--setgroups", "--map-user", "--map-group", "--map-users", "--map-groups", "--monotonic", "--boottime",
		"--load-interp", "--owner")},
	"nsenter": {argFlags: setOf("-t", "-S", "-G", "-W", "-N", "--target", "--setuid", "--setgid", "--wdns", "--net-socket")},
	"strace": {argFlags: setOf("-a", "-b", "-e", "-E", "-I", "-o", "-O", "-p", "-P", "-s", "-S", "-u", "-U", "-X",
		"--columns", "--detach-on", "--env", "--interruptible", "--output", "--overhead", "--attach",
		"--trace-path", "--string-limit", "--summary-sort-by", "--user", "--summary-columns",
		"--const-print-style", "--trace", "--signal", "--status", "--inject", "--fault", "--trace-fds", "--argv0")},
	"ltrace": {argFlags: setOf("-a", "-A", "-D", "-e", "-F", "-l", "-n", "-o", "-p", "-s", "-u", "-w", "-x",
		"--align", "--output", "--library", "--indent")},
	"fakeroot": {argFlags: setOf("-l", "-i", "-s", "-b", "--lib", "--faked", "--fd-base")},
	// watch joins its arguments and runs them with sh -c.
	"watch":      {lineTail: true, argFlags: setOf("-n", "-q", "--interval", "--equexit")},
	"caffeinate": {argFlags: setOf("-t", "-w")},
	// script -c LINE runs the line in a shell; the typescript file is its
	// optional operand. With no -c it starts an interactive shell.
	"script": {
		leadingOperand: true, argFlags: setOf("-E", "-I", "-O", "-B", "-T", "-m", "-o",
			"--echo", "--log-in", "--log-out", "--log-io", "--log-timing", "--logging-format", "--output-limit"),
		lineFlags: setOf("-c", "--command"),
	},

	// --- FR-SEC-7 (review 2026-11-22): the measured prefixes that were
	// still missing, with the value flags and operands from their man
	// pages. ---
	"setpriv": {argFlags: setOf("--inh-caps", "--ambient-caps", "--bounding-set", "--groups", "--egid", "--euid",
		"--rgid", "--ruid", "--regid", "--reuid", "--securebits", "--pdeathsig", "--selinux-label",
		"--apparmor-profile", "--landlock-access", "--landlock-rule")},
	// prlimit's resource options take an OPTIONAL value that must be
	// attached (`--nofile=1024`, `-n1024`), so only -p and -o take the
	// next word.
	"prlimit": {argFlags: setOf("-p", "-o", "--pid", "--output")},
	"numactl": {argFlags: setOf("-i", "-p", "-m", "-N", "-C", "-P", "-w", "-c", "-S", "-f", "-L", "-o", "-M", "-I",
		"--interleave", "--preferred", "--membind", "--cpunodebind", "--physcpubind", "--preferred-many",
		"--weighted-interleave", "--cpubind", "--shm", "--file", "--length", "--offset", "--shmmode", "--shmid")},
	"cgexec":          {argFlags: setOf("-g")},
	"systemd-inhibit": {argFlags: setOf("--what", "--who", "--why", "--mode")},
	"unbuffer":        {},
	"chronic":         {},
	// firejail takes every option value attached (`--private=DIR`).
	"firejail":     {},
	"proxychains":  {argFlags: setOf("-f")},
	"proxychains4": {argFlags: setOf("-f")},
	"torsocks":     {argFlags: setOf("-u", "-p", "-a", "-P", "--user", "--pass", "--address", "--port")},
	// setarch ARCH [options] CMD: the architecture is optional since
	// util-linux 2.33 (`setarch -R cmd`), so only a known one is read as
	// the operand. linux32 / linux64 imply theirs.
	"setarch": {leadingOperand: true, operandIf: isSetarchArch},
	"linux32": {},
	"linux64": {},
	// sg [-] GROUP [-c] LINE runs LINE with /bin/sh -c, with or without
	// -c.
	"sg":               {leadingOperand: true, loginDash: true, lineFlags: setOf("-c"), lineTail: true},
	"dbus-run-session": {argFlags: setOf("--config-file", "--dbus-daemon")},
	"xvfb-run": {argFlags: setOf("-e", "-f", "-n", "-p", "-s", "-w",
		"--error-file", "--auth-file", "--server-num", "--xauth-protocol", "--server-args", "--wait")},
	"ssh-agent": {argFlags: setOf("-a", "-E", "-P", "-t", "-O")},
	// GNU parallel joins its command words and runs them with the shell,
	// so the command is a shell line (`parallel 'cmd {}' ::: x`); the
	// argument lists after `:::` are read as more operands, which can only
	// make a match more likely.
	"parallel": {lineTail: true, argFlags: setOf("-a", "-C", "-d", "-E", "-I", "-j", "-L", "-n", "-N", "-P", "-s", "-S",
		"--arg-file", "--arg-file-sep", "--arg-sep", "--basefile", "--bf", "--block", "--block-size", "--bs",
		"--colsep", "--compress-program", "--decompress-program", "--delay", "--delimiter", "--env", "--group-by",
		"--halt", "--halt-on-error", "--header", "--id", "--joblog", "--jobs", "--limit", "--load", "--max-args",
		"--max-chars", "--max-lines", "--max-procs", "--memfree", "--memsuspend", "--nice", "--recend", "--recstart",
		"--res", "--results", "--retries", "--return", "--semaphorename", "--semaphoretimeout", "--slf", "--ssh",
		"--sshdelay", "--sshlogin", "--sshloginfile", "--st", "--tag-string", "--tagstring", "--termseq", "--tf",
		"--timeout", "--tmpdir", "--transferfile", "--wd", "--workdir", "--sql", "--sqlmaster", "--sqlworker")},
}

// setarchArchs are the architecture names setarch accepts as its first
// operand (util-linux setarch.c's transition table).
var setarchArchs = setOf("uname26", "linux32", "linux64", "i386", "i486", "i586", "i686", "athlon", "x86_64",
	"ia64", "parisc", "parisc32", "parisc64", "ppc", "ppc32", "ppc64", "ppcle", "ppc64le", "s390", "s390x",
	"sparc", "sparc32", "sparc32bash", "sparc64", "mips", "mips32", "mips64", "alpha", "alphaev5", "alphaev56",
	"alphaev6", "alphaev67", "arm", "armv7l", "armh", "armv8l", "armv8b", "aarch64", "riscv32", "riscv64",
	"loongarch", "loongarch32", "loongarch64", "m68k", "sh", "e2k", "e2k-32", "e2k-64")

// isSetarchArch reports whether w names a setarch architecture.
func isSetarchArch(w string) bool { return setarchArchs[strings.ToLower(w)] }

// cmdWrappers is the cmd-dialect wrapper table. cmd.exe has no
// wrapper convention of its own, but Windows 11 (24H2) ships
// `sudo.exe`, and a Windows client can deliver `sudo systemctl enable
// …` (or a WSL-bound line) tagged with the cmd dialect. Before this
// table existed, that command's base was `sudo` and R-155's
// systemctl arm never saw it — it denied under posix and PowerShell
// and ALLOWED under cmd, a dialect asymmetry with no defensible
// reading (measured 2026-07-27; docs/security.md H5).
//
// Only the privilege wrappers and `call` are listed. posixWrappers must
// NOT be reused wholesale here: cmd's `timeout` is a SLEEP, not a wrapper,
// and `start` is a launcher with its own syntax (launcher.go). `call` runs
// the command it names (a batch file, a program, a builtin) and returns
// (v1.49.2 lane GUARD round 4, review R3-S3: `call observer guard approve
// x` was read as a command named call).
var cmdWrappers = map[string]wrapperSpec{
	"sudo":  {assignments: true, argFlags: setOf("-u", "--user")},
	"doas":  {argFlags: setOf("-u")},
	"gsudo": {argFlags: setOf("-u", "--user", "-i", "--integrity")},
	"call":  {},
}

// cmdPosixWrappers are the POSIX wrappers a cmd line can run as
// programs: Git for Windows, MSYS2 and Cygwin put coreutils' and
// util-linux's on PATH (ledger V1492-GUARD-56, v1.49.2 lane GUARD lane-3).
// `timeout` is left out: System32's timeout.exe, a sleep, comes first on
// Windows' PATH. The shells' builtins (time, command, builtin, exec) are
// not programs there.
var cmdPosixWrappers = setOf("env", "nice", "nohup", "flock", "setsid", "stdbuf")

// cmdWrapperTable is the wrapper table of the cmd dialect: cmdWrappers,
// then cmdPosixWrappers' POSIX rows.
var cmdWrapperTable = func() map[string]wrapperSpec {
	out := maps.Clone(cmdWrappers)
	for name := range cmdPosixWrappers {
		if _, ok := out[name]; !ok {
			out[name] = posixWrappers[name]
		}
	}
	return out
}()

// wrapperTable returns the wrapper table of dialect.
func wrapperTable(dialect Dialect) map[string]wrapperSpec {
	if dialect == DialectCmd {
		return cmdWrapperTable
	}
	return posixWrappers
}

// privilegeWrappers are the wrappers that set Command.Sudo — the
// privilege-escalation fact that survives wrapper stripping. Derived
// from one place so the two dialect tables cannot disagree about
// which of their rows escalate.
var privilegeWrappers = map[string]bool{
	"sudo": true, "doas": true, "gsudo": true, "pkexec": true, "runuser": true, "su": true,
}

// stripWrappers iteratively removes leading wrapper commands,
// returning the remaining argv, the stripped wrapper names in order,
// and whether a privilege-escalation wrapper (privilegeWrappers) was
// present. A wrapper that runs a SHELL LINE (wrapperSpec.lineFlags,
// lineTail) is not stripped: it stays the command, and analyzeNested
// parses its line.
func stripWrappers(words []string, dialect Dialect) (rest, wrappers []string, sudo bool) {
	r := stripWrapperReadings(words, dialect, true)
	return r.rest, r.wrappers, r.sudo
}

// wrapperReadings is what stripWrapperReadings read off a unit's leading
// wrappers: the command's argv (rest), the wrappers stripped, whether one
// escalates, and the other places an environment runner's command may
// begin (runnerwrappers.go; overflow when there were too many).
type wrapperReadings struct {
	rest, wrappers []string
	sudo           bool
	alts           []runnerReading
	overflow       bool
	// pathRun: an environment runner starts the command from PATH.
	pathRun bool
	// runner: an environment runner was stripped.
	runner bool
}

// stripWrapperReadings strips a unit's leading wrappers (stripWrappers)
// and, when runners is set, its environment runners (runnerWrappers, every
// dialect), keeping the runners' other readings. With runners unset it
// stops at the first runner, as it did before they were read.
func stripWrapperReadings(words []string, dialect Dialect, runners bool) wrapperReadings {
	table := wrapperTable(dialect)
	var r wrapperReadings
	for len(words) > 0 {
		base := canonicalBase(words[0], dialect)
		spec, ok := table[base]
		if !ok {
			rs, isRunner := runnerSpecFor(base)
			if !isRunner || !runners {
				break
			}
			ra := readRunnerArgs(words[1:], rs)
			if !ra.ok || ra.hasLine || ra.tail == nil {
				break
			}
			r.wrappers = append(r.wrappers, base+" "+ra.verb)
			r.pathRun, r.runner = true, true
			r.alts = append(r.alts, ra.alts...)
			r.overflow = r.overflow || ra.overflow
			words = ra.tail
			continue
		}
		args := readWrapperArgs(words[1:], spec)
		if args.hasLine {
			break
		}
		r.wrappers = append(r.wrappers, base)
		if privilegeWrappers[base] {
			r.sudo = true
		}
		words = args.tail
	}
	r.rest = words
	return r
}

// consumeWrapperArgs skips a wrapper's own flags/operands and returns
// the argv tail where the wrapped command begins. A wrapper that runs a
// shell line has no argv tail (nil).
func consumeWrapperArgs(rest []string, spec wrapperSpec) []string {
	return readWrapperArgs(rest, spec).tail
}

// wrapperArgs is what readWrapperArgs read off a wrapper's arguments:
// either the argv tail the wrapped command begins at, or the shell line
// the wrapper runs.
type wrapperArgs struct {
	tail    []string
	line    string
	hasLine bool
}

// readWrapperArgs walks a wrapper's own options and operands (spec) and
// returns where its command begins. Options are read after the leading
// operand too, because su, runuser and script let getopt permute them
// (`su root -c LINE`).
func readWrapperArgs(rest []string, spec wrapperSpec) wrapperArgs {
	tookOperand, joinTail := false, false
	for len(rest) > 0 {
		w := rest[0]
		switch {
		case w == "-" && spec.loginDash:
			rest = rest[1:]
		case len(w) > 1 && w[0] == '-':
			f := spec.readFlag(w)
			if f.noOperand {
				tookOperand = true
			}
			joinTail = joinTail || f.joinTail
			switch {
			case f.line && f.attached:
				return spec.lineResult(f.value, rest[1:])
			case f.line && len(rest) > 1:
				return spec.lineResult(rest[1], rest[2:])
			case f.takesNext && len(rest) > 1:
				rest = rest[2:]
			default:
				rest = rest[1:]
			}
		case spec.assignments && isWrapperAssign(w), spec.prefixAssignments && isEnvAssign(w):
			rest = rest[1:]
		case spec.leadingOperand && !tookOperand && (spec.operandIf == nil || spec.operandIf(w)):
			tookOperand = true
			rest = rest[1:]
		case spec.lineTail || joinTail:
			return wrapperArgs{line: strings.Join(rest, " "), hasLine: true}
		default:
			return wrapperArgs{tail: rest}
		}
	}
	return wrapperArgs{tail: rest}
}

// lineResult builds the shell-line result for a lineFlags value; after
// is the words following the value.
func (spec wrapperSpec) lineResult(value string, after []string) wrapperArgs {
	if spec.lineTakesTail && len(after) > 0 {
		value += " " + strings.Join(after, " ")
	}
	return wrapperArgs{line: value, hasLine: true}
}

// wrapperFlag is how one option word of a wrapper reads.
type wrapperFlag struct {
	// takesNext: the option's value is the next word.
	takesNext bool
	// line: the option's value is a shell line; attached when the value
	// is in the same word (`--command=LINE`, `-cLINE`).
	line, attached bool
	value          string
	// noOperand: the option rules out the wrapper's leading operand.
	noOperand bool
	// joinTail: the option makes the rest of the words a shell line
	// (wrapperSpec.lineTailFlags).
	joinTail bool
}

// readFlag reads one option word against the spec: an exact flag, a
// `--long=value` word, or a getopt cluster of short flags where the
// first value-taking letter takes the rest of the word or, when it ends
// the word, the next word.
func (spec wrapperSpec) readFlag(w string) wrapperFlag {
	name, val, hasEq := strings.Cut(w, "=")
	if strings.HasPrefix(w, "--") || len(w) == 2 {
		f := wrapperFlag{noOperand: spec.noOperandFlags[name], joinTail: spec.lineTailFlags[name]}
		switch {
		case spec.lineFlags[name]:
			f.line, f.attached, f.value = true, hasEq, val
		case spec.argFlags[name]:
			f.takesNext = !hasEq
		}
		return f
	}
	var f wrapperFlag
	for i := 1; i < len(w); i++ {
		short := "-" + w[i:i+1]
		f.noOperand = f.noOperand || spec.noOperandFlags[short]
		f.joinTail = f.joinTail || spec.lineTailFlags[short]
		if spec.lineFlags[short] {
			f.line = true
			if i+1 < len(w) {
				f.attached, f.value = true, w[i+1:]
			}
			return f
		}
		if spec.argFlags[short] {
			f.takesNext = i == len(w)-1
			return f
		}
	}
	return f
}

// isDecimal reports whether s is a non-empty run of ASCII digits.
func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// wrapperShellLine returns the shell line a wrapper unit runs
// (`flock FILE -c LINE`, `su -c LINE`, `watch LINE`), when it runs one.
func wrapperShellLine(cmd *Command) (string, bool) {
	if len(cmd.Argv) < 2 {
		return "", false
	}
	spec, ok := wrapperTable(cmd.Dialect)[cmd.Base]
	if !ok {
		// An environment runner's line option (`mise exec -c LINE`).
		if rs, isRunner := runnerSpecFor(cmd.Base); isRunner {
			ra := readRunnerArgs(cmd.Argv[1:], rs)
			return ra.line, ra.ok && ra.hasLine
		}
		return "", false
	}
	args := readWrapperArgs(cmd.Argv[1:], spec)
	return args.line, args.hasLine
}

// unwrapWrapperLine parses a wrapper's shell line one level deeper, the
// way unwrapPayload parses `bash -c`, and marks every inner unit with
// the wrapper (and with Sudo when the wrapper escalates), the way
// unwrapLauncher marks a launched command.
func unwrapWrapperLine(cmd *Command, line string, st parseState) []Command {
	nested := unwrapPayload(cmd, line, DialectPosix, "shell", st)
	if cmd.Dialect == DialectCmd {
		// A cmd line's wrapper is a POSIX program (Git for Windows, MSYS2)
		// whose line its own shell runs, but a runner may hand it to
		// cmd.exe: read it both ways, the stricter kept (V1492-GUARD-56).
		nested = append(nested, unwrapPayload(cmd, line, DialectCmd, "cmd", st)...)
	}
	sudo := cmd.Sudo || privilegeWrappers[cmd.Base]
	for i := range nested {
		nested[i].Wrappers = append([]string{cmd.Base}, nested[i].Wrappers...)
		nested[i].Sudo = nested[i].Sudo || sudo
	}
	return nested
}

// canonicalBase derives Command.Base from a command word: directory
// prefix and drive letter stripped, lowercased, known executable
// extensions stripped, PowerShell aliases resolved within that dialect.
func canonicalBase(word string, dialect Dialect) string {
	return canonicalName(word, dialect, true)
}

// canonicalProgram is canonicalBase for a word started from PATH by
// another program (an environment runner, runnerwrappers.go): the
// program's name, never a PowerShell alias.
func canonicalProgram(word string, dialect Dialect) string {
	return canonicalName(word, dialect, false)
}

// canonicalName is canonicalBase, with PowerShell aliases resolved only
// when aliases is set.
func canonicalName(word string, dialect Dialect, aliases bool) string {
	b := word
	if i := strings.LastIndexAny(b, `/\`); i >= 0 {
		b = b[i+1:]
	}
	// A drive-relative path names the program after its drive letter:
	// `C:observer.exe` runs observer.exe from drive C's current directory
	// on Windows, and POSIX unquoting makes `C:\observer.exe` that word.
	if len(b) > 2 && b[1] == ':' && (b[0] >= 'a' && b[0] <= 'z' || b[0] >= 'A' && b[0] <= 'Z') {
		b = b[2:]
	}
	b = strings.ToLower(b)
	if dialect == DialectCmd {
		// cmd's `@` turns echo off for the one command; it is not part
		// of the program's name (`@observer ...`, `do @rm ...`).
		b = strings.TrimLeft(b, "@")
	}
	hadExt := false
	for _, ext := range [...]string{".exe", ".com", ".bat", ".cmd"} {
		if t, ok := strings.CutSuffix(b, ext); ok {
			b, hadExt = t, true
		}
	}
	// A word naming an executable file is never a PowerShell alias:
	// PowerShell resolves aliases for bare names only, and `curl.exe` is
	// the real curl, not Invoke-WebRequest (FR-SEC-10, review 2026-11-22).
	if dialect == DialectPowerShell && !hadExt && aliases {
		if canon, ok := psAliases[b]; ok {
			return canon
		}
	}
	return b
}

// posixShellBases are the shells whose `-c` payloads unwrap
// recursively as POSIX command lines.
var posixShellBases = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "fish": true,
}

// interpreterSpec describes an interpreter whose one-liner payload is
// extracted opaquely (never parsed as shell — gap F1: we expose the
// payload, we do not pretend to understand it). Since T-317 the
// inline-script operand extractor (inlinescript.go) reads the same
// table, so this is the ONE owner of "how does this interpreter take
// a program on its command line".
type interpreterSpec struct {
	// flags are the exact one-liner flags whose value (the next token,
	// or the "--flag=VALUE" embedded form) is program text.
	flags []string
	// cluster lists the short-flag letters that may END a combined
	// cluster and still take the next token as the program
	// (`perl -lne`, `ruby -ne`, `python -Ic`).
	cluster string
	// sub is a subcommand whose first operand is program text
	// (`deno eval CODE`).
	sub string
	// stdin reports the interpreter runs a program read from standard
	// input (`python3 - <<EOF`, `echo CODE | node`).
	stdin bool
	kind  string
}

// interpreters maps interpreter bases to their one-liner flags. A
// versioned base (python3.12, php8.2) resolves through
// interpreterFor.
var interpreters = map[string]interpreterSpec{
	"python":    {flags: []string{"-c"}, cluster: "c", stdin: true, kind: "python"},
	"python2":   {flags: []string{"-c"}, cluster: "c", stdin: true, kind: "python"},
	"python3":   {flags: []string{"-c"}, cluster: "c", stdin: true, kind: "python"},
	"py":        {flags: []string{"-c"}, cluster: "c", stdin: true, kind: "python"},
	"node":      {flags: []string{"-e", "--eval", "-p", "--print"}, stdin: true, kind: "node"},
	"nodejs":    {flags: []string{"-e", "--eval", "-p", "--print"}, stdin: true, kind: "node"},
	"perl":      {flags: []string{"-e", "-E"}, cluster: "eE", stdin: true, kind: "perl"},
	"ruby":      {flags: []string{"-e"}, cluster: "e", stdin: true, kind: "ruby"},
	"php":       {flags: []string{"-r"}, stdin: true, kind: "php"},
	"deno":      {sub: "eval", kind: "deno"},
	"bun":       {flags: []string{"-e", "--eval", "-p", "--print"}, kind: "bun"},
	"osascript": {flags: []string{"-e"}, stdin: true, kind: "applescript"},
}

// analyzeNested inspects a freshly-built Command for nested code:
// LAUNCHER wrappers (Start-Process / wsl / cmd's START — see
// launcher.go), shell `-c` payloads (recursively parsed up to
// maxUnwrapDepth), PowerShell -Command/-EncodedCommand and `cmd /c`
// payloads (parsed under their own dialect), eval re-parsing, and
// interpreter one-liners (kept opaque on Payload). It may set
// Payload/PayloadKind on cmd and returns the unwrapped nested
// Commands.
func analyzeNested(cmd *Command, st parseState) []Command {
	// Launchers are checked first; no launcher base collides with a
	// shell, interpreter or `-c`-carrying base below.
	if spec, ok := launcherFor(cmd); ok {
		return unwrapLauncher(cmd, spec, st)
	}
	switch {
	case posixShellBases[cmd.Base]:
		payload, ok := dashCPayload(cmd.Argv)
		if !ok {
			program := shellStdinProgram(cmd)
			if program == "" {
				return nil
			}
			return unwrapPayload(cmd, program, DialectPosix, "shell", st)
		}
		return unwrapPayload(cmd, payload, DialectPosix, "shell", st)
	case cmd.Base == "eval":
		if len(cmd.Argv) < 2 {
			return nil
		}
		return unwrapPayload(cmd, strings.Join(cmd.Argv[1:], " "), cmd.Dialect, "shell", st)
	case cmd.Base == "trap" && cmd.Dialect != DialectPowerShell && cmd.Dialect != DialectCmd:
		// The trap's action is a shell line run when the signal comes
		// (statementforms.go, P8).
		payload, ok := trapPayload(cmd)
		if !ok {
			return nil
		}
		return unwrapPayload(cmd, payload, cmd.Dialect, "shell", st)
	case len(execArgvRanges(cmd)) > 0:
		// find -exec / fd -x run their argv per result, like xargs.
		var out []Command
		for _, r := range execArgvRanges(cmd) {
			out = append(out, unwrapArgvRange(cmd, r[0], r[1], st)...)
		}
		return out
	case cmd.Base == "invoke-expression" || cmd.Base == "iex":
		// PowerShell's eval. `iex` canonicalizes to
		// `invoke-expression` only in the PowerShell dialect, so the
		// raw alias is matched too — the same dialect-agnostic
		// reasoning launcher.go applies to `start` (a Windows command
		// line can arrive tagged with any dialect).
		payload, ok := psExpressionPayload(cmd.Argv)
		if !ok {
			return nil
		}
		return unwrapPayload(cmd, payload, DialectPowerShell, "powershell", st)
	case cmd.Base == "powershell" || cmd.Base == "pwsh":
		var out []Command
		for _, payload := range psCommandPayloads(cmd.Argv, cmd.Base) {
			out = append(out, unwrapPayload(cmd, payload, DialectPowerShell, "powershell", st)...)
		}
		return out
	case cmd.Base == "cmd":
		payload, ok := cmdSlashCPayload(cmd.Argv)
		if !ok {
			return nil
		}
		return unwrapPayload(cmd, payload, DialectCmd, "cmd", st)
	default:
		if line, ok := npmCallLine(cmd); ok {
			return unwrapNpmCallLine(cmd, line, st)
		}
		if line, ok := wrapperShellLine(cmd); ok {
			return unwrapWrapperLine(cmd, line, st)
		}
		if spec, ok := interpreterFor(cmd.Base); ok {
			if code := inlineCode(cmd, spec); len(code) > 0 {
				cmd.Payload, cmd.PayloadKind = strings.Join(code, "\n"), spec.kind
			}
		}
		return nil
	}
}

// appendNestedLine parses line, a command line another reading of the unit
// or line at st runs, one level down (as unwrapPayload does a payload) and
// appends its units to out. The depth limit and the expansion budget fail
// closed: a unit carrying the text and the reason is appended instead.
func appendNestedLine(line string, dialect Dialect, st parseState, out *[]Command) {
	why := ""
	switch {
	case st.depth >= maxUnwrapDepth:
		why = unanalyzedNestingLimit
	case !st.afford(1):
		why = unanalyzedExpansionBudget
	}
	if why != "" {
		text := strings.TrimSpace(line)
		if text == "" {
			text = line
		}
		*out = append(*out, Command{Argv: []string{text}, Raw: text, Dialect: dialect, Depth: st.depth, Unanalyzed: why})
		return
	}
	*out = append(*out, parseDepth(line, dialect, st.deeper())...)
}

// unwrapPayload either recursively parses a nested payload under the
// given dialect or — at the depth limit — records it opaquely on the
// wrapper Command.
func unwrapPayload(cmd *Command, payload string, dialect Dialect, kind string, st parseState) []Command {
	if st.depth >= maxUnwrapDepth {
		// FAIL CLOSED. Recording the text on Payload is a RECORD, not
		// a defence — no rule reads Payload (see its field comment),
		// so before Unanalyzed existed a wrapper chain one level past
		// the limit simply ALLOWED. Both are set: the text for the
		// operator, the reason for R-157.
		cmd.Payload, cmd.PayloadKind = payload, kind
		cmd.Unanalyzed = unanalyzedNestingLimit
		return nil
	}
	if !st.afford(1) {
		cmd.Unanalyzed = unanalyzedExpansionBudget
		cmd.Payload, cmd.PayloadKind = payload, kind
		return nil
	}
	return parseDepth(payload, dialect, st.deeper())
}

// dashCPayload finds a POSIX shell's -c payload, accepting combined
// flag clusters ("-lc", "-xec"). It stops at the first operand (a
// script file we cannot read — pure package) or a "--" terminator.
func dashCPayload(argv []string) (string, bool) {
	for i := 1; i < len(argv); i++ {
		t := argv[i]
		if t == "--" || !strings.HasPrefix(t, "-") {
			return "", false
		}
		if strings.HasPrefix(t, "--") {
			continue
		}
		if strings.ContainsRune(t[1:], 'c') && i+1 < len(argv) {
			return argv[i+1], true
		}
	}
	return "", false
}

// shellStdinProgram returns the program a POSIX shell with no -c program
// and no script operand (shellReadsStdin) reads from standard input: the
// body of a heredoc there (`sh <<EOF`, `bash << 'EOF'`, `sh <<\EOF`) or a
// here-string's word (`bash <<< 'cmd'`), which are commands, not data. With
// several, the shell reads the last; all are read (an over-read). "" when
// the shell names a script or has neither.
func shellStdinProgram(cmd *Command) string {
	if (cmd.stdinHeredocs == 0 && len(cmd.hereStrings) == 0) || !shellReadsStdin(cmd.Argv) {
		return ""
	}
	program := cmd.stdinHeredoc
	for _, h := range cmd.hereStrings {
		program += "\n" + h
	}
	if strings.TrimSpace(program) == "" {
		return ""
	}
	return program
}

// shellReadsStdin reports a POSIX shell's arguments that name no script
// file, so the shell reads its program from standard input and runs it:
// only options before the first operand, an -s option (the operands after
// it are the script's arguments), or a lone - or -- with nothing after it.
// The option arguments of -o, -O, --rcfile and --init-file are skipped.
// A shell told not to run what it reads (-n, -o noexec: a syntax check;
// +n and +o noexec turn it back off) runs no program.
func shellReadsStdin(argv []string) bool {
	stdin, noexec := false, false
	for i := 1; i < len(argv); i++ {
		t := argv[i]
		switch {
		case t == "--" || t == "-":
			return (stdin || i+1 == len(argv)) && !noexec
		case t == "--rcfile" || t == "--init-file":
			i++
		case strings.HasPrefix(t, "--"):
		case len(t) > 1 && (t[0] == '-' || t[0] == '+'):
			on := t[0] == '-'
			if strings.ContainsRune(t[1:], 'n') {
				noexec = on
			}
			if strings.ContainsRune(t[1:], 's') {
				stdin = true
			}
			for n := strings.Count(t[1:], "o") + strings.Count(t[1:], "O"); n > 0 && i+1 < len(argv); n-- {
				i++
				if argv[i] == "noexec" {
					noexec = on
				}
			}
		default:
			return stdin && !noexec
		}
	}
	return !noexec
}

// extractHeredocs scans a POSIX command line for heredoc
// redirections (<<DELIM, <<-DELIM, quoted delimiters), removes each
// body and its terminator line from the returned string, and replaces
// the redirection with an internal marker word that buildUnits maps
// back to the body. Quoted regions are respected. Limitations
// (documented, pinned by tests): one heredoc per line; an
// unterminated heredoc consumes the rest of the input as its body.
func extractHeredocs(s string) (string, []string) {
	clean, bodies, _ := scanHeredocs(s)
	return clean, bodies
}

// heredocBody is one heredoc buildUnits attaches to its unit: the body text
// and whether it feeds standard input (no descriptor, or 0) rather than
// another descriptor (`3<<EOF`), which the unit's program does not read as
// its input.
type heredocBody struct {
	text  string
	stdin bool
}

// extractHeredocBodies is extractHeredocs with each body's descriptor: the
// form parseDepth hands buildUnits.
func extractHeredocBodies(s string) (string, []heredocBody) {
	clean, bodies, infos := scanHeredocs(s)
	var out []heredocBody
	for k, b := range bodies {
		out = append(out, heredocBody{text: b, stdin: k < len(infos) && (infos[k].fd == "" || infos[k].fd == "0")})
	}
	return clean, out
}

// heredocInfo is one heredoc scanHeredocs found: where its `<<` operator
// sits in the scanned text, the descriptor written in front of it ("" for
// none, `3<<EOF` is "3"), whether its delimiter was quoted, and its body's
// byte span (empty when the input carries no body).
type heredocInfo struct {
	op                 int
	fd                 string
	quoted             bool
	bodyStart, bodyEnd int
}

// scanHeredocs is extractHeredocs that also reports each heredoc it removed
// (heredocInfo), so the substitution pass can leave a QUOTED body alone and
// the PowerShell reading can recognise a POSIX heredoc line.
func scanHeredocs(s string) (string, []string, []heredocInfo) {
	if !strings.Contains(s, "<<") {
		return s, nil, nil
	}
	var out strings.Builder
	var bodies []string
	var infos []heredocInfo
	skips := map[int]int{} // newline index → resume index past the body
	var arith map[int]int  // arithCloses, built at the first `((`
	inS, inD, inA := false, false, false
	i := 0
	for i < len(s) {
		c := s[i]
		if to, ok := skips[i]; ok && c == '\n' {
			out.WriteByte('\n')
			i = to
			continue
		}
		switch {
		case inS:
			out.WriteByte(c)
			if c == '\'' {
				inS = false
			}
			i++
		case inA:
			i, inA = ansiCQuoteStep(&out, s, i)
		case inD:
			if c == '\\' && i+1 < len(s) {
				out.WriteByte(c)
				out.WriteByte(s[i+1])
				i += 2
				continue
			}
			out.WriteByte(c)
			if c == '"' {
				inD = false
			}
			i++
		case c == '$' && dollarQuoteOpens(s, i):
			i, inA = copyDollarQuote(&out, s, i)
		case c == '\'':
			inS = true
			out.WriteByte(c)
			i++
		case c == '"':
			inD = true
			out.WriteByte(c)
			i++
		case c == '\\':
			out.WriteByte(c)
			if i+1 < len(s) {
				out.WriteByte(s[i+1])
				i += 2
			} else {
				i++
			}
		case c == '(' && i+1 < len(s) && s[i+1] == '(' && arithAt(&arith, s, i) > 0:
			// Arithmetic (`((x <<= 1))`; `$((1<<2))` is gone before this
			// pass): its `<<` is a shift, not a heredoc whose body would
			// hide the lines after it.
			e := arith[i]
			out.WriteString(s[i:e])
			i = e
		case strings.HasPrefix(s[i:], "<<<"):
			// A here-string, spaced or not (`<<<word`), is not a heredoc:
			// copy the whole operator through so the lexer reads it as
			// one. Reading on from its second '<' took `<<<EOF` for a
			// heredoc and hid the lines after it, which the shell runs.
			j := i
			for j < len(s) && s[j] == '<' {
				j++
			}
			out.WriteString(s[i:j])
			i = j
		case c == '<' && i+1 < len(s) && s[i+1] == '<':
			adv, ok := scanHeredoc(s, i, &bodies, &infos, skips, &out)
			if !ok {
				out.WriteString("<<")
				i += 2
				continue
			}
			i = adv
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String(), bodies, infos
}

// scanHeredoc parses one heredoc redirection starting at s[i] ("<<"),
// records its body and skip range, writes the marker word, and
// returns the index to resume lexing at. ok is false when the text
// after "<<" is not a valid heredoc introducer.
func scanHeredoc(s string, i int, bodies *[]string, infos *[]heredocInfo, skips map[int]int, out *strings.Builder) (int, bool) {
	j := i + 2
	if j < len(s) && s[j] == '-' {
		j++
	}
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	delim, j, quoted, ok := heredocWord(s, j)
	if !ok {
		return 0, false
	}
	marker := " \x00hd" + strconv.Itoa(len(*bodies)) + "\x00 "
	fd := heredocFD(s, i)
	nl := strings.IndexByte(s[j:], '\n')
	if nl < 0 {
		// Declared but no body present in this input.
		*bodies = append(*bodies, "")
		*infos = append(*infos, heredocInfo{op: i, fd: fd, quoted: quoted})
		dropHeredocFD(out, fd)
		out.WriteString(marker)
		return j, true
	}
	newlineAt := j + nl
	bodyStart := newlineAt + 1
	if to, exists := skips[newlineAt]; exists {
		// A later heredoc on the same line: its body follows the
		// previous one's, as in bash. Each is recorded, so a unit with
		// two on standard input (which reads the last) has an unknown
		// body (Command.stdinHeredocs).
		bodyStart = to
	}
	bodyLen, total := findHeredocEnd(s[bodyStart:], delim)
	*bodies = append(*bodies, s[bodyStart:bodyStart+bodyLen])
	*infos = append(*infos, heredocInfo{op: i, fd: fd, quoted: quoted, bodyStart: bodyStart, bodyEnd: bodyStart + bodyLen})
	skips[newlineAt] = bodyStart + total
	dropHeredocFD(out, fd)
	out.WriteString(marker)
	return j, true
}

// arithAt returns the index past the `))` that closes the arithmetic `((`
// at s[i], or -1 (arithCloses), building *closes on its first call.
func arithAt(closes *map[int]int, s string, i int) int {
	if *closes == nil {
		*closes = arithCloses(s)
	}
	if e, ok := (*closes)[i]; ok {
		return e
	}
	return -1
}

// arithCloses maps the index of each `((` in s that bash reads as
// arithmetic to the index past the `))` that closes it. Bash
// (parse_arith_cmd) reads the text after `((` up to the `)` that closes
// the second `(` and takes the `((` as arithmetic only when the next
// character is the `)` that closes the first: the two close together as
// `))`. Otherwise it is two subshells, as in `((a); b)` and
// `((cat <<A);(true))`, where the `)` before the last one closes `(true)`.
// The parentheses must close on the same line with no quote, backquote or
// backslash first. Bash reads a quoted `))` as text
// (`(( ")) <<A " ))`), so a quote before the close leaves the `((` out:
// the pass then reads the line the way it did before arithmetic was
// recognised. One pass with a stack, so a long run of unclosed `((`
// costs linear time.
func arithCloses(s string) map[int]int {
	out := map[int]int{}
	var open []int
	// lastOpen is the `(` the last `)` closed, and lastAt where that `)`
	// is.
	lastOpen, lastAt := -1, -1
	for k := 0; k < len(s); k++ {
		switch s[k] {
		case '\n', '\'', '"', '`', '\\':
			open = open[:0]
		case '(':
			open = append(open, k)
		case ')':
			if len(open) == 0 {
				continue
			}
			i := open[len(open)-1]
			open = open[:len(open)-1]
			if lastAt == k-1 && lastOpen == i+1 {
				out[i] = k + 1
			}
			lastOpen, lastAt = i, k
		}
	}
	return out
}

// heredocWord reads the delimiter word of a heredoc at s[j] the way bash
// does: the word runs to the first unquoted blank or metacharacter, and
// quote removal over the whole word (single quotes, double quotes, a
// backslash) gives the delimiter, so `<<EOF-1`, `<<'EOF'x` and `<<E"O"F`
// end at the lines EOF-1, EOFx and EOF. Any quoting makes the heredoc
// quoted (its body is not expanded). It returns the index past the word.
// ok is false for an empty word, an unterminated quote and a word the
// shell reads in a way the guard does not follow ($'...', $"...", $(...),
// ${...}, a backtick, a line continuation): the caller then leaves the
// `<<` to the lexer, which parses the lines after it and marks the unit's
// input unknown. Ending the word at its first non-word character instead
// took a delimiter bash never sees, and the body then ran to the end of
// the input, hiding every later command from the guard.
func heredocWord(s string, j int) (delim string, end int, quoted, ok bool) {
	var b strings.Builder
	for j < len(s) {
		c := s[j]
		switch {
		case strings.IndexByte(" \t\n;&|()<>", c) >= 0:
			if b.Len() == 0 {
				return "", 0, false, false
			}
			return b.String(), j, quoted, true
		case c == '`', c == '$' && j+1 < len(s) && strings.IndexByte("'\"({", s[j+1]) >= 0:
			return "", 0, false, false
		case c == '\'':
			k := strings.IndexByte(s[j+1:], '\'')
			if k < 0 || strings.IndexByte(s[j+1:j+1+k], '\n') >= 0 {
				return "", 0, false, false
			}
			b.WriteString(s[j+1 : j+1+k])
			j += k + 2
			quoted = true
		case c == '"':
			k, closed := dquoteWordPart(s, j+1, &b)
			if !closed {
				return "", 0, false, false
			}
			j = k
			quoted = true
		case c == '\\':
			if j+1 >= len(s) || s[j+1] == '\n' {
				return "", 0, false, false
			}
			b.WriteByte(s[j+1])
			j += 2
			quoted = true
		default:
			b.WriteByte(c)
			j++
		}
	}
	if b.Len() == 0 {
		return "", 0, false, false
	}
	return b.String(), j, quoted, true
}

// dquoteWordPart copies the double-quoted part of a heredoc delimiter word
// that starts at s[j] (just past the opening quote) into b, with bash's
// quote removal (a backslash before `"`, `\`, `$` or a backtick is dropped),
// and returns the index past the closing quote. It reports false for an
// unterminated quote, a newline, or an expansion the guard does not
// follow (heredocWord).
func dquoteWordPart(s string, j int, b *strings.Builder) (int, bool) {
	for j < len(s) {
		c := s[j]
		switch {
		case c == '"':
			return j + 1, true
		case c == '\n', c == '`', c == '$' && j+1 < len(s) && strings.IndexByte("({", s[j+1]) >= 0:
			return 0, false
		case c == '\\' && j+1 < len(s) && strings.IndexByte("\"\\$`", s[j+1]) >= 0:
			b.WriteByte(s[j+1])
			j += 2
		default:
			b.WriteByte(c)
			j++
		}
	}
	return 0, false
}

// heredocFD returns the descriptor written directly in front of the `<<` at
// s[i]: digits (`3<<EOF`) or a bash variable name in braces (`{fd}<<EOF`,
// a descriptor the shell allocates), each starting a word. "" when there is
// none: the heredoc then feeds standard input.
func heredocFD(s string, i int) string {
	j := i
	for j > 0 && s[j-1] >= '0' && s[j-1] <= '9' {
		j--
	}
	if j == i && j > 0 && s[j-1] == '}' {
		k := strings.LastIndexByte(s[:j-1], '{')
		if k >= 0 && k < j-2 && isShellName(s[k+1:j-1]) {
			j = k
		}
	}
	if j == i || (j > 0 && !strings.ContainsRune(" \t\n;&|()<>", rune(s[j-1]))) {
		return ""
	}
	return s[j:i]
}

// isShellName reports whether w is a shell variable name.
func isShellName(w string) bool {
	if w == "" || (w[0] >= '0' && w[0] <= '9') {
		return false
	}
	for k := 0; k < len(w); k++ {
		if !isWordChar(w[k]) {
			return false
		}
	}
	return true
}

// dropHeredocFD removes a heredoc's descriptor (heredocFD), which the
// scanner has already copied through, from the end of out: it is part of
// the redirect, not a word of the command.
func dropHeredocFD(out *strings.Builder, fd string) {
	if fd == "" {
		return
	}
	t := out.String()
	if !strings.HasSuffix(t, fd) {
		return
	}
	out.Reset()
	out.WriteString(t[:len(t)-len(fd)])
}

// heredocShieldByte delimits the placeholder shieldQuotedHeredocBodies puts
// where a quoted body was. No real command line carries it; a line that
// already does is left unshielded (no change, the conservative direction).
const heredocShieldByte = '\x02'

// shieldQuotedHeredocBodies replaces every QUOTED heredoc body (`<<'EOF'`,
// `<<"EOF"`) with an inert placeholder for the substitution pass, and returns
// the function that puts the bodies back. A quoted delimiter tells the shell
// to expand NOTHING in the body, so a `$(…)` or backtick span there is text,
// not a command: lifting it out (as the pass does everywhere else) read data
// as code — a Go test appended via `cat >> x_test.go <<'EOF'` with a backtick
// raw string naming ~/.bashrc denied R-154. An UNQUOTED body is untouched: the
// shell does run its substitutions, so they stay analysed.
func shieldQuotedHeredocBodies(s string) (string, func(string) string) {
	noop := func(t string) string { return t }
	if !strings.Contains(s, "<<") || strings.IndexByte(s, heredocShieldByte) >= 0 {
		return s, noop
	}
	_, _, infos := scanHeredocs(s)
	var b strings.Builder
	var saved []string
	prev := 0
	for _, h := range infos {
		if !h.quoted || h.bodyEnd <= h.bodyStart || h.bodyStart < prev {
			continue
		}
		b.WriteString(s[prev:h.bodyStart])
		b.WriteByte(heredocShieldByte)
		b.WriteString(strconv.Itoa(len(saved)))
		b.WriteByte(heredocShieldByte)
		saved = append(saved, s[h.bodyStart:h.bodyEnd])
		prev = h.bodyEnd
	}
	if len(saved) == 0 {
		return s, noop
	}
	b.WriteString(s[prev:])
	restore := func(t string) string {
		for k := len(saved) - 1; k >= 0; k-- {
			ph := string(heredocShieldByte) + strconv.Itoa(k) + string(heredocShieldByte)
			t = strings.ReplaceAll(t, ph, saved[k])
		}
		return t
	}
	return b.String(), restore
}

// psRejectsHeredocLine reports that PowerShell would refuse to parse the
// line at all because one of its POSIX heredoc operators is an unquoted `<`
// in PowerShell's own terms (the `<` operator is reserved, a parse error that
// stops the whole script). Under PowerShell nothing in such a line runs, so
// its PowerShell reading may treat the heredoc body as the data it is under
// the POSIX shell instead of lexing body lines as commands. It is
// deliberately conservative: when the PowerShell quote state before the
// operator is uncertain (psOperatorUnquoted), it answers false and the
// reading is unchanged.
func psRejectsHeredocLine(s string) bool {
	_, _, infos := scanHeredocs(s)
	for _, h := range infos {
		if psOperatorUnquoted(s, h.op) {
			return true
		}
	}
	return false
}

// psOperatorUnquoted reports whether the `<` at s[pos] sits outside every
// PowerShell string, scanning from the start with PowerShell's quoting:
// single quotes (a doubled apostrophe is a literal one), double quotes
// (backtick escapes, a doubled quote is a literal one), and the backtick
// escape outside strings. Anything
// it does not model before pos — a comment, a here-string, a subexpression
// inside a double-quoted string, a non-ASCII byte (PowerShell also accepts
// typographic quotes) — makes it answer false, so the caller changes nothing.
func psOperatorUnquoted(s string, pos int) bool {
	if pos < 0 || pos+1 >= len(s) || s[pos] != '<' || s[pos+1] == '#' {
		return false
	}
	inS, inD := false, false
	for i := 0; i < pos; i++ {
		c := s[i]
		if c >= 0x80 {
			return false
		}
		switch {
		case inS:
			if c == '\'' {
				if i+1 < pos && s[i+1] == '\'' {
					i++
					continue
				}
				inS = false
			}
		case inD:
			switch {
			case c == '`':
				i++
			case c == '$' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '{'):
				return false
			case c == '"':
				if i+1 < pos && s[i+1] == '"' {
					i++
					continue
				}
				inD = false
			}
		case c == '`':
			if i+1 == pos {
				return false // the operator character itself is escaped
			}
			i++
		case c == '\'':
			inS = true
		case c == '"':
			inD = true
		case c == '#', c == '@' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"'):
			return false
		}
	}
	return !inS && !inD
}

// findHeredocEnd locates the terminator line within body text,
// returning the body length (up to the terminator line) and the total
// length consumed (past the terminator line). Leading tabs on the
// terminator are tolerated (<<- semantics). An unterminated heredoc
// returns the whole text as body.
func findHeredocEnd(text, delim string) (bodyLen, total int) {
	off := 0
	for off <= len(text) {
		end := strings.IndexByte(text[off:], '\n')
		var line string
		var next int
		if end < 0 {
			line, next = text[off:], len(text)
		} else {
			line, next = text[off:off+end], off+end+1
		}
		if line == delim || strings.TrimLeft(line, "\t") == delim {
			return off, next
		}
		if end < 0 {
			break
		}
		off = next
	}
	return len(text), len(text)
}

// isWordChar reports whether c is a heredoc-delimiter word character.
func isWordChar(c byte) bool {
	return c == '_' || isASCIILetter(c) || (c >= '0' && c <= '9')
}

// heredocIndex recognizes the internal heredoc marker words emitted
// by scanHeredoc.
func heredocIndex(w string) (int, bool) {
	if !strings.HasPrefix(w, "\x00hd") || !strings.HasSuffix(w, "\x00") || len(w) < 5 {
		return 0, false
	}
	n, err := strconv.Atoi(w[3 : len(w)-1])
	if err != nil {
		return 0, false
	}
	return n, true
}

// ptoken is one lexer output token: a word, or a separator/redirect
// operator.
type ptoken struct {
	text string
	op   bool
	// lit lists the byte offsets in text of the '$', '%' and '`'
	// characters read from a single-quoted or escaped region (literal,
	// not an expansion). Command.ArgvLiterals carries it.
	lit []int
	// qbr lists the byte offsets in text of the '{' and '}' characters
	// read from a quoted (single or double) or escaped region: string
	// text, never a script-block delimiter (psblock.go, T-525). It is a
	// separate list from lit because a double-quoted '$' still expands
	// while a double-quoted brace is plain text.
	qbr []int
	// qopen lists the byte offsets in text where a quoted string (single,
	// double or a PowerShell here-string) opened: a PowerShell right-hand
	// side that starts at one is a string expression, not a command
	// (psAssignmentUnit).
	qopen []int
	// subWord marks a word that was nothing but command substitutions
	// (`$(x)`, `"$(x)"`): its text is empty and its value unknown (NF-2).
	// synth marks the empty word the lexer made for an UNQUOTED one, which
	// used to leave no word at all (NF-6); buildUnits keeps it only in
	// argument position. partSub marks a word a substitution was stripped
	// out of, whole or in part (`x$(y)z`): its text holds the rest.
	subWord, synth, partSub bool
}

// lexSpec parametrizes lexLine per dialect.
type lexSpec struct {
	// escape is the dialect's escape character (POSIX '\\',
	// PowerShell '`', cmd '^'); 0 disables escaping.
	escape byte
	// singleQuote enables '...'-style literal quoting.
	singleQuote bool
	// semiSep treats ';' as a command separator (POSIX,
	// PowerShell; cmd uses '&').
	semiSep bool
	// stopParse honors PowerShell's --% stop-parsing token.
	stopParse bool
	// dquoteEscapeSet, when non-empty, restricts which characters
	// the escape char escapes INSIDE double quotes (POSIX: only
	// \" \\ \$ \` — otherwise the backslash is literal).
	dquoteEscapeSet string
	// ansiC reads bash's `$'...'` (ANSI-C quoting, decoded) and `$"..."`
	// (a double-quoted string) (ansic.go).
	ansiC bool
	// psSyntax enables three PowerShell token rules (PSRULES lane): a
	// here-string (@'...'@, @"..."@) is one quoted word, a comment (# to
	// the end of the line, <# ... #>) at the start of a token is not
	// lexed, and an escape before a newline is a line continuation
	// (whitespace), not an escaped newline character.
	psSyntax bool
	// funcHeaders lexes a POSIX function definition header as one word
	// (posixFuncDefHeader): an empty `( )` after a word joins it (`f ( )`
	// is `f()`), and a `(` right after a whole header word opens the
	// subshell body instead of gluing it on (`f()(cmd)`).
	funcHeaders bool
}

// Per-dialect lexer parameters.
var (
	posixLexSpec = lexSpec{escape: '\\', singleQuote: true, semiSep: true, dquoteEscapeSet: "\"\\$`", ansiC: true, funcHeaders: true}
	psLexSpec    = lexSpec{escape: '`', singleQuote: true, semiSep: true, stopParse: true, psSyntax: true}
	cmdLexSpec   = lexSpec{escape: '^', singleQuote: false, semiSep: false}
)

// lexLine tokenizes one command line under the dialect spec into
// words and operator tokens. Operators emitted: ";" (unit separator —
// also used for newlines and "&"), "&&" and "||" (unit separators that
// carry their list semantics), "(" and ")" (unquoted parens, unit
// separators), "|" (pipe), ">" (output redirect whose target is the
// next word), ">fd" (fd-duplication redirect, no target word), "<"
// (standard-input redirect whose source is the next word), "<herestr"
// (a here-string, "<<<", whose word is the unit's standard input),
// "<drop" (a "<<" or "<<-" the heredoc pre-pass did not take, an input
// redirect of another descriptor, or the "<" of "<>": the next word is
// dropped by buildUnits), and the zero-width opSubMark.
func lexLine(s string, spec lexSpec) []ptoken {
	lx := &lexer{src: s, spec: spec}
	lx.run()
	return lx.toks
}

// lexer carries lexLine's scanning state.
type lexer struct {
	src   string
	spec  lexSpec
	toks  []ptoken
	cur   strings.Builder
	has   bool
	inS   bool
	inD   bool
	digit bool // current word is all digits so far (fd-prefix detection)
	i     int
	// lits collects the current word's literal-character offsets
	// (ptoken.lit).
	lits []int
	// qbr collects the current word's quoted-brace offsets (ptoken.qbr).
	qbr []int
	// qopen collects the current word's quote-open offsets (ptoken.qopen).
	qopen []int
	// sub records a substitution marker read into the current word
	// (ptoken.subWord).
	sub bool
}

// flush emits the current word (if any) as a token, honoring the
// PowerShell stop-parsing token.
func (lx *lexer) flush() {
	sub := lx.sub
	lx.sub = false
	if !lx.has && lx.cur.Len() == 0 {
		if sub {
			// A whole unquoted word that was a command substitution: it
			// keeps its place as an empty word, as the quoted `"$(x)"`
			// always did (NF-2, NF-6).
			lx.toks = append(lx.toks, ptoken{subWord: true, synth: true, partSub: true})
		}
		return
	}
	w := lx.cur.String()
	lits, qbr, qopen := lx.lits, lx.qbr, lx.qopen
	lx.cur.Reset()
	lx.lits, lx.qbr, lx.qopen = nil, nil, nil
	lx.has = false
	lx.digit = false
	if lx.spec.stopParse && w == "--%" {
		// Everything after --% is literal words.
		rest := lx.src[lx.i:]
		if strings.IndexByte(rest, subMarker) >= 0 {
			lx.toks = append(lx.toks, ptoken{text: opSubMark, op: true})
			rest = strings.ReplaceAll(rest, string(rune(subMarker)), "")
		}
		for _, f := range strings.Fields(rest) {
			lx.toks = append(lx.toks, ptoken{text: f})
		}
		lx.i = len(lx.src)
		return
	}
	lx.toks = append(lx.toks, ptoken{text: w, lit: lits, qbr: qbr, qopen: qopen, subWord: sub && lx.lostValue(w), partSub: sub})
}

// lostValue reports whether a word that read a substitution marker is
// nothing but that substitution: an empty word, or under PowerShell a
// colon-bound parameter whose whole value was one (`-Path:$(x)`, `-Path:(x)`
// after psArgScan). The word keeps its text; its value is unknown.
func (lx *lexer) lostValue(w string) bool {
	if w == "" {
		return true
	}
	if !lx.spec.psSyntax {
		return false
	}
	_, v, ok := psColonParam(w)
	return ok && v == ""
}

// opSubMark is the zero-width operator token the lexer emits for a
// subMarker byte. It does NOT flush the current word: buildUnits only
// sets the current unit's hadSub flag.
const opSubMark = "\x01sub"

// writeLit appends one byte read from a single-quoted or escaped region,
// recording an expansion-capable character as literal (ptoken.lit).
func (lx *lexer) writeLit(c byte) {
	if c == subMarker {
		lx.toks = append(lx.toks, ptoken{text: opSubMark, op: true})
		lx.sub = true
		return
	}
	if c == '$' || c == '%' || c == '`' {
		lx.lits = append(lx.lits, lx.cur.Len())
	}
	lx.writeQuoted(c)
}

// writeQuoted appends one byte read from any quoted or escaped region,
// recording a brace as string text (ptoken.qbr).
func (lx *lexer) writeQuoted(c byte) {
	if c == '{' || c == '}' {
		lx.qbr = append(lx.qbr, lx.cur.Len())
	}
	lx.write(c)
}

// write appends one byte to the current word (a subMarker becomes the
// zero-width opSubMark token instead, see writeLit).
func (lx *lexer) write(c byte) {
	if c == subMarker {
		lx.toks = append(lx.toks, ptoken{text: opSubMark, op: true})
		lx.sub = true
		return
	}
	if lx.cur.Len() == 0 {
		lx.digit = c >= '0' && c <= '9'
	} else if lx.digit {
		lx.digit = c >= '0' && c <= '9'
	}
	lx.cur.WriteByte(c)
	lx.has = true
}

// op flushes the current word and emits an operator token.
func (lx *lexer) op(text string) {
	lx.flush()
	lx.toks = append(lx.toks, ptoken{text: text, op: true})
}

// run is the scanning loop.
func (lx *lexer) run() {
	s, spec := lx.src, lx.spec
	for lx.i < len(s) {
		c := s[lx.i]
		switch {
		case lx.inS:
			if c == '\'' {
				lx.inS = false
			} else {
				lx.writeLit(c)
			}
			lx.i++
		case lx.inD:
			lx.scanDouble(c)
		case lx.dialectToken(c):
			// consumed: a PowerShell here-string (one quoted word) or
			// comment, or a POSIX `$'...'` / `$"`
		case spec.singleQuote && c == '\'':
			lx.qopen = append(lx.qopen, lx.cur.Len())
			lx.inS, lx.has = true, true
			lx.i++
		case c == '"':
			lx.qopen = append(lx.qopen, lx.cur.Len())
			lx.inD, lx.has = true, true
			lx.i++
		case spec.escape != 0 && c == spec.escape:
			lx.scanEscape()
		case c == ' ' || c == '\t' || c == '\r':
			lx.flush()
			lx.i++
		case c == '\n' || (spec.semiSep && c == ';'):
			lx.op(";")
			lx.i++
		case c == '&':
			lx.scanAmp()
		case c == '|':
			switch {
			case lx.i+1 < len(s) && s[lx.i+1] == '|':
				lx.op("||")
				lx.i += 2
			case lx.i+1 < len(s) && s[lx.i+1] == '&':
				// bash `|&` is `2>&1 |`: a pipe. Reading its '&' as a
				// separator made the next command no later pipeline stage.
				lx.op("|")
				lx.i += 2
			default:
				lx.op("|")
				lx.i++
			}
		case c == '>':
			lx.scanRedirect()
		case c == '<':
			lx.scanInput()
		case c == '(' && lx.parenOpens():
			// A subshell/group opener at word start acts as a unit
			// separator; inside a word ("$(...)"), it is literal
			// and handled by extractSubstitutions. It is its own
			// operator so cwdtrack.go can scope a POSIX subshell's
			// directory changes; buildUnits treats it as a separator.
			// Function headers (funcHeaders) are read by scanOpenParen.
			lx.scanOpenParen()
		case c == ')' && !strings.Contains(lx.cur.String(), "("):
			// A closer is a separator unless it closes a
			// substitution opened within the current word
			// ("$(pwd)") — then it is literal.
			lx.op(")")
			lx.i++
		default:
			lx.write(c)
			lx.i++
		}
	}
	lx.flush()
}

// parenOpens reports a '(' at lx.i that opens a subshell or group rather
// than being part of a word: one at word start, or one right after a whole
// function header word (funcHeaders): `f()(cmd)` opens the body as it does
// after a blank, instead of gluing the body's first word onto the header.
func (lx *lexer) parenOpens() bool {
	if lx.cur.Len() == 0 {
		return true
	}
	return lx.spec.funcHeaders && !lx.sub && isFuncHeaderWord(lx.cur.String())
}

// scanOpenParen handles a '(' parenOpens accepted. An empty `( )` right
// after a word is that word's function header (bash reads a word and an
// empty pair only as one), so the pair joins the word and `f ( )` lexes as
// `f()` (funcHeaders, posixFuncDefHeader); any other '(' is the "("
// operator.
func (lx *lexer) scanOpenParen() {
	if end := lx.headerParensEnd(); end > 0 {
		lx.toks[len(lx.toks)-1].text += "()"
		lx.i = end
		return
	}
	lx.op("(")
	lx.i++
}

// headerParensEnd returns the offset just past an empty `( )` pair that
// opens at lx.i, right after a word (funcHeaders), and 0 when there is
// none: the previous token is a non-empty word, nothing is pending, and
// only blanks stand between the parentheses.
func (lx *lexer) headerParensEnd() int {
	if !lx.spec.funcHeaders || lx.has || len(lx.toks) == 0 {
		return 0
	}
	if prev := lx.toks[len(lx.toks)-1]; prev.op || prev.text == "" {
		return 0
	}
	j := lx.i + 1
	for j < len(lx.src) && (lx.src[j] == ' ' || lx.src[j] == '\t') {
		j++
	}
	if j >= len(lx.src) || lx.src[j] != ')' {
		return 0
	}
	return j + 1
}

// dialectToken consumes a token only one dialect reads, at lx.i (byte c),
// and reports whether it did: under psSyntax a here-string or a comment
// (psToken), under ansiC a `$` run a quote follows (scanDollarQuote). When
// it reports false nothing was consumed.
func (lx *lexer) dialectToken(c byte) bool {
	switch {
	case lx.spec.psSyntax:
		return lx.psToken(c)
	case lx.spec.ansiC && c == '$' && dollarQuoteOpens(lx.src, lx.i):
		lx.scanDollarQuote()
		return true
	}
	return false
}

// scanDollarQuote reads a run of `$` that a quote follows (dollarQuote):
// the `$` bytes that are text, then a `$'...'` string decoded into the
// word or a `$"` that opens a double-quoted string.
func (lx *lexer) scanDollarQuote() {
	s := lx.src
	n, kind, _ := dollarQuote(s, lx.i)
	for k := 0; k < n; k++ {
		lx.write('$')
	}
	lx.i += n
	switch kind {
	case '\'':
		lx.has = true
		lx.i = ansiCDecode(s, lx.i+2, lx.writeDecoded)
	case '"':
		lx.inD, lx.has = true, true
		lx.i += 2
	}
}

// writeDecoded appends one byte of a decoded `$'...'` string: literal
// text, and a byte equal to subMarker is that byte, not a marker.
func (lx *lexer) writeDecoded(c byte) {
	if c != subMarker {
		lx.writeLit(c)
		return
	}
	lx.digit = false
	lx.cur.WriteByte(c)
	lx.has = true
}

// scanEscape handles the dialect's escape character outside quotes: the
// next byte is literal, except that under psSyntax an escape before the end
// of the line is a line continuation, which joins the next line to this
// one and separates words like any whitespace.
func (lx *lexer) scanEscape() {
	s := lx.src
	if n := psLineContinuation(s, lx.i); lx.spec.psSyntax && n > 0 {
		lx.flush()
		lx.i += n
		return
	}
	if lx.i+1 < len(s) {
		lx.writeLit(s[lx.i+1])
		lx.i += 2
		return
	}
	lx.i++
}

// scanDouble handles one byte inside double quotes.
func (lx *lexer) scanDouble(c byte) {
	s, spec := lx.src, lx.spec
	if c == '"' {
		lx.inD = false
		lx.i++
		return
	}
	if spec.escape != 0 && c == spec.escape && lx.i+1 < len(s) {
		n := s[lx.i+1]
		if spec.dquoteEscapeSet == "" || strings.IndexByte(spec.dquoteEscapeSet, n) >= 0 {
			lx.writeLit(n)
			lx.i += 2
			return
		}
	}
	lx.writeQuoted(c)
	lx.i++
}

// scanAmp handles '&': "&&" separator, "&>" redirect, bare "&"
// separator (background / cmd separator / PS call operator — all
// reduce to a unit boundary; a leading PS call operator simply
// flushes an empty unit, which is a no-op).
func (lx *lexer) scanAmp() {
	s := lx.src
	switch {
	case lx.i+1 < len(s) && s[lx.i+1] == '&':
		lx.op("&&")
		lx.i += 2
	case lx.i+1 < len(s) && s[lx.i+1] == '>':
		lx.i += 2
		lx.op(">")
	default:
		lx.flush()
		if n := len(lx.toks); lx.spec.psSyntax && n > 0 && lx.toks[n-1].op && lx.toks[n-1].text == "|" {
			// `| & Remove-Item`: the call operator after a pipe starts the
			// piped stage; it does not end the pipeline (V1492-GUARD-61).
			lx.i++
			return
		}
		lx.op(";")
		lx.i++
	}
}

// redirFD takes a redirect's descriptor prefix off the pending word and
// returns it: digits ("2>") or, in the POSIX dialect, a bash descriptor
// variable in unquoted braces ("{fd}<&3", a descriptor the shell
// allocates). Neither is a word of the command. "" when there is none.
func (lx *lexer) redirFD() string {
	w := lx.cur.String()
	switch {
	case w == "" || lx.sub:
		return ""
	case lx.digit:
	case !lx.spec.psSyntax && lx.spec.singleQuote && len(w) > 2 && w[0] == '{' &&
		w[len(w)-1] == '}' && len(lx.qbr) == 0 && isShellName(w[1:len(w)-1]):
	default:
		return ""
	}
	lx.cur.Reset()
	lx.lits, lx.qbr, lx.qopen = nil, nil, nil
	lx.has = false
	lx.digit = false
	return w
}

// scanRedirect handles '>': ">>", ">", ">|" and fd-duplication forms
// (">&2"), dropping a descriptor prefix ("2>", "{fd}>", redirFD) from the
// pending word.
func (lx *lexer) scanRedirect() {
	s := lx.src
	lx.redirFD()
	lx.i++
	if lx.i < len(s) && (s[lx.i] == '>' || s[lx.i] == '|') {
		// ">>" appends; ">|" truncates even under noclobber. Before ">|"
		// was read, its "|" was a pipe and the file the command after it
		// (S-FMR2 deferred 3, v1.49.2 lane GUARD).
		lx.i++
	}
	if lx.i < len(s) && s[lx.i] == '&' {
		lx.i++
		for lx.i < len(s) && s[lx.i] >= '0' && s[lx.i] <= '9' {
			lx.i++
		}
		lx.op(">fd")
		return
	}
	lx.op(">")
}

// scanInput handles '<'. A standard-input redirect ("<", "0<", "0<file")
// becomes "<", whose source buildUnits records on Command.InputRedirects; a
// descriptor prefix (redirFD) is not a word, as for '>'. Everything else
// that starts with '<' becomes "<drop", whose next word is dropped exactly
// as every '<' was before InputRedirects existed: "<<" and "<<-" (a heredoc
// introducer the POSIX pre-pass did not take), an input redirect of
// another descriptor ("3< file"), and the "<" of "<>", whose '>' is still
// scanned as the output redirect it always was. A here-string ("<<<")
// becomes "<herestr", whose word buildUnits records on Command.hereStrings.
// An untaken heredoc on standard input also marks the unit's input
// unknown (opStdinDup): bash reads the last of several, and the pre-pass
// takes only the first heredoc of a line.
//
// A descriptor duplication ("<&3", "<&-", "<& 3") keeps its '&': it is part
// of the operator, not a list separator (reading it as one split
// `cmd <&3` into `cmd` and a command named `3`). Its operand is no word.
// When a duplication or a "<>" opens standard input, the zero-width
// opStdinDup token marks the unit: its input comes from a descriptor the
// guard cannot follow (Command.stdinDup). Neither is on InputRedirects,
// which R-126 reads as file paths.
func (lx *lexer) scanInput() {
	s := lx.src
	fd := lx.redirFD()
	lx.i++
	switch {
	case lx.i < len(s) && s[lx.i] == '<':
		n := 1
		for lx.i < len(s) && s[lx.i] == '<' {
			lx.i++
			n++
		}
		if n == 3 && (fd == "" || fd == "0") {
			// A here-string: its word is the unit's standard input
			// (Command.hereStrings, SELFAPPR-BODY-1).
			lx.op("<herestr")
			return
		}
		if fd == "" || fd == "0" {
			// A heredoc on standard input the pre-pass did not take (a
			// second heredoc on the line, `<<''`, `<<\EOF`): bash feeds
			// the command the LAST stdin redirect, whose body the reader
			// does not have. The unit's input is unknown (stdinDup).
			lx.op(opStdinDup)
		}
		lx.op("<drop")
	case lx.i < len(s) && s[lx.i] == '&':
		lx.i++
		if fd == "" || fd == "0" {
			lx.op(opStdinDup)
		}
		start := lx.i
		for lx.i < len(s) && s[lx.i] >= '0' && s[lx.i] <= '9' {
			lx.i++
		}
		if lx.i < len(s) && s[lx.i] == '-' {
			lx.i++
		}
		if lx.i == start {
			// `<& word`: the descriptor is the next word.
			lx.op("<drop")
		}
	case lx.i < len(s) && s[lx.i] == '>':
		if fd == "" || fd == "0" {
			lx.op(opStdinDup)
		}
		lx.op("<drop")
	case fd != "" && fd != "0":
		lx.op("<drop")
	default:
		lx.op("<")
	}
}

// opStdinDup is the zero-width operator token scanInput emits for a
// redirect that opens standard input from a descriptor ("<&3") or for
// reading and writing ("<>file"). buildUnits sets unit.stdinDup on it.
const opStdinDup = "\x01stdin"

// addHeredoc appends a heredoc body to the unit (a substitution marker in
// it sets hadSub and is dropped); a body on standard input (fd none or 0)
// is also the unit's stdin heredoc.
func (u *unit) addHeredoc(b heredocBody) {
	body := b.text
	if strings.IndexByte(body, subMarker) >= 0 {
		u.hadSub = true
		body = strings.ReplaceAll(body, string(rune(subMarker)), "")
	}
	u.heredoc += body
	if b.stdin {
		u.stdinHeredoc += body
		u.stdinHeredocs++
	}
}

// buildUnits groups lexer tokens into units, wiring redirect targets,
// heredoc bodies and pipeline membership.
func buildUnits(toks []ptoken, bodies []heredocBody) []unit {
	var units []unit
	var cur unit
	pipeNext := false
	// pend is the redirect operand the next word fills.
	var pend pendingOperands
	// The list operator and parens seen since the last emitted unit
	// belong to the NEXT unit; a flush that emits nothing keeps them.
	nextSep, nextOpens, nextCloses := sepSeq, 0, 0
	// nextProcSub marks the next emitted unit as the first command of a
	// process substitution (`<(` : a "<" operator directly followed by a
	// "(" opener).
	nextProcSub := false
	flush := func() {
		if len(cur.words) > 0 || cur.heredoc != "" || len(cur.redirects) > 0 {
			cur.pipeline = cur.pipeline || pipeNext
			cur.sep, cur.opens, cur.closes = nextSep, nextOpens, nextCloses
			if nextProcSub {
				cur.procSubSrc = true
				nextProcSub = false
			}
			units = append(units, cur)
			nextSep, nextOpens, nextCloses = sepSeq, 0, 0
		} else if len(units) > 0 && cur.readsStdin() {
			// A redirect with no command, after a group's `)` (`(cmd) <
			// file`): it feeds the group, which ends with the unit
			// before (unit.groupStdin).
			units[len(units)-1].groupStdin = true
		}
		cur = unit{}
		pend = pendingOperands{}
	}
	for _, t := range toks {
		if t.op {
			switch t.text {
			case opSubMark:
				cur.hadSub = true
			case opStdinDup:
				cur.stdinDup = true
			case ";", "&&", "||":
				flush()
				pipeNext = false
				nextSep = listSep(t.text)
			case "(":
				procSub := pend.in
				if procSub {
					// `cmd <(...)` / `cmd < <(...)`: cmd reads the
					// process substitution that starts here.
					cur.procSubIn = true
				}
				flush()
				nextProcSub = procSub
				pipeNext = false
				nextOpens++
			case ")":
				flush()
				pipeNext = false
				nextCloses++
			case "|":
				cur.pipeline = true
				flush()
				pipeNext = true
				nextSep = sepPipe
			case ">":
				pend.redir = true
			case ">fd":
				// fd duplication — no target word follows.
			case "<":
				pend.in = true
			case "<drop":
				pend.drop = true
			case "<herestr":
				pend.here = true
			}
			continue
		}
		if n, ok := heredocIndex(t.text); ok {
			if n < len(bodies) {
				cur.addHeredoc(bodies[n])
			}
			continue
		}
		if t.synth && (len(cur.words) == 0 || pend.any()) {
			// An unquoted substitution standing as the command word or
			// as a redirect operand keeps its old reading: no word. A
			// here-string that is one is recorded as an empty word (its
			// text is unknown: no JSON value). One standing as the
			// command word is recorded (unit.progSub): the next word is
			// then an argument of a program the guard cannot name.
			pend.takeSubstitution(&cur)
			continue
		}
		if pend.take(&cur, t.text) {
			continue
		}
		if t.subWord {
			cur.lost = append(cur.lost, len(cur.words))
		}
		if t.partSub {
			cur.subbed = append(cur.subbed, len(cur.words))
		}
		cur.words = append(cur.words, t.text)
		cur.lits = append(cur.lits, t.lit)
		cur.qbr = append(cur.qbr, t.qbr)
		cur.qopen = append(cur.qopen, t.qopen)
	}
	flush()
	return units
}

// pendingOperands are the redirect operators buildUnits has seen whose
// operand word has not come yet.
type pendingOperands struct {
	// redir is an output redirect (">"): its word is a target.
	redir bool
	// drop is a heredoc introducer the pre-pass did not take or another
	// descriptor's input ("<drop"): its word is dropped.
	drop bool
	// in is a standard-input redirect ("<"): its word is a source.
	in bool
	// here is a here-string ("<herestr"): its word is standard input.
	here bool
}

// any reports whether an operand is pending.
func (p *pendingOperands) any() bool {
	return p.redir || p.drop || p.in || p.here
}

// take files word as the operand of the first pending operator (output
// target, dropped word, input source, here-string, in that order) and
// reports whether one was pending.
func (p *pendingOperands) take(u *unit, word string) bool {
	switch {
	case p.redir:
		u.redirects = append(u.redirects, word)
		p.redir = false
	case p.drop:
		p.drop = false // heredoc word, other-fd input source: dropped
	case p.in:
		u.inputs = append(u.inputs, word)
		p.in = false
	case p.here:
		u.herestrings = append(u.herestrings, word)
		p.here = false
	default:
		return false
	}
	return true
}

// takeSubstitution handles an unquoted command substitution that
// buildUnits gives no word: a pending here-string records it as an empty
// word; any other pending operator keeps waiting for the next word, as
// before; with none pending it stood as the command word, which the unit
// records (unit.progSub).
func (p *pendingOperands) takeSubstitution(u *unit) {
	switch {
	case p.here:
		u.herestrings = append(u.herestrings, "")
		p.here = false
	case !p.any():
		u.progSub = true
	}
}

// stripSubstitutions removes command substitutions — "$( ... )"
// (nesting-aware) and backtick spans — outside single-quoted regions
// and returns the cleaned line plus the extracted inner texts. POSIX
// expands substitutions inside double quotes, so those are included.
// The caller parses each extracted text as additional command units;
// the substituted-away value itself is statically unknowable, so the
// cleaned line simply omits it.
func stripSubstitutions(s string) (string, []string) {
	return stripSubstitutionsMarked(s, false)
}

// subMarker is the byte stripSubstitutionsMarked leaves where a
// substitution was. The lexer never writes it into a word: it becomes a
// zero-width token that sets unit.hadSub, so every rule sees exactly the
// words it saw before the marker existed. A 0x01 byte in the input is
// read the same way (no real command line carries one). It is not NUL,
// which extractHeredocs already uses for its own marker words.
const subMarker = '\x01'

// stripSubstitutionsMarked is stripSubstitutions, optionally leaving
// subMarker in place of each removed substitution so the lexer can tell
// which unit lost one.
func stripSubstitutionsMarked(s string, mark bool) (string, []string) {
	return stripSubstitutionsFor(s, mark, false)
}

// stripSubstitutionsFor is stripSubstitutionsMarked with the two
// PowerShell escape facts parseDepth documents when psEscape is set
// (T-534): a backtick before a brace escapes it (both bytes copied
// through, never a span delimiter), and a backslash before a dollar is an
// ordinary character (the dollar is read next, so a `$( )` after it is
// stripped). Every other byte is read exactly as without psEscape.
func stripSubstitutionsFor(s string, mark, psEscape bool) (string, []string) {
	out, subs, _ := stripSubstitutionsOpts(s, stripOpts{mark: mark, psEscape: psEscape})
	return out, subs
}

// stripSubstitutionsOpts is the substitution pass under explicit options
// (stripOpts). tickSpan reports that a backtick span was removed as a
// substitution, which PowerShell would have read as escapes instead
// (parseDepth then adds the PowerShell tick reading).
//
// TWO QUOTE FACTS ADDED IN THE PSRULES LANE, both of which can only make
// the pass strip MORE: an apostrophe inside double quotes is text, not the
// start of a single-quoted region (`"it's $(crontab -e)"` used to hide its
// substitution from every dialect), and under psEscape a here-string body
// (psHereStringAt) is read with apostrophes as text (psHereBody).
func stripSubstitutionsOpts(s string, o stripOpts) (string, []string, bool) {
	o.psParens = o.psParens && strings.IndexByte(s, '(') >= 0
	if !o.psParens && !strings.ContainsAny(s, "`$") {
		return s, nil, false
	}
	st := &stripScan{s: s, o: o}
	var args *psArgScan
	if o.psParens {
		args = &psArgScan{}
	}
	inS, inD, inA := false, false, false
	for i := 0; i < len(s); {
		c := s[i]
		// argParen: the byte opens a PowerShell argument (NF-1, psArgScan).
		argParen := args != nil && !inS && !inD && args.step(s, i)
		// `@(...)`, `[void](...)`: the text is kept and the pipeline
		// inside is read as one more line (psExprOpener).
		st.takeExpr(args, i)
		switch {
		case inS:
			st.out.WriteByte(c)
			inS = c != '\''
			i++
		case inA:
			// Nothing in a `$'...'` string is a substitution.
			i, inA = ansiCQuoteStep(&st.out, s, i)
		case o.psEscape && !inD && c == '@':
			i = st.hereString(i)
		case st.opensDollarQuote(i, inD):
			i, inA = copyDollarQuote(&st.out, s, i)
		case c == '\'' && !inD && !o.noSingle:
			inS = true
			st.out.WriteByte(c)
			i++
		case c == '"':
			inD = !inD
			st.out.WriteByte(c)
			i++
		case o.psEscape && c == '\\' && i+1 < len(s) && s[i+1] == '$':
			st.out.WriteByte(c)
			i++
		case st.escapesNext(i):
			i = st.copyEscape(i)
		case c == '`':
			i = st.tickSpanAt(i)
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			i = st.dollarParen(i)
		case argParen:
			next, ok := st.parenArg(i)
			if !ok {
				// Never closed: the lexer reads it as before (a group).
				args.open(false)
			}
			i = next
		default:
			st.out.WriteByte(c)
			i++
		}
	}
	return st.out.String(), st.subs, st.tickSpan
}

// stripScan is the output side of one substitution pass
// (stripSubstitutionsOpts): each method consumes one construct starting at
// s[i] and returns the index after it.
type stripScan struct {
	s        string
	o        stripOpts
	out      strings.Builder
	subs     []string
	tickSpan bool
	// taken is the end of the outermost expression parenthesis taken so
	// far (takeExprSub). Its text stays on the line, so the scan goes on
	// through it, but what it holds is read when its pipeline is read as
	// its own line (keep).
	taken int
}

// keep appends sub, found at s[i], to the substitutions to read, unless it
// lies inside an expression parenthesis already taken: that one's own
// line holds it and reads it there. Reading it here too made each nested
// level read every level inside it again, which is exponential in the
// nesting depth (`@(@(@(...)))`, review R6-M6, v1.49.2 lane GUARD round
// 7); now each substitution is read once.
func (st *stripScan) keep(i int, sub ...string) {
	if i < st.taken {
		return
	}
	st.subs = append(st.subs, sub...)
}

// takeExpr keeps the pipeline of an expression parenthesis that opens at
// s[i] (psArgScan.takeExprSub) as one more line, and records its end.
func (st *stripScan) takeExpr(args *psArgScan, i int) {
	if j, ok := args.takeExprSub(st.s, i); ok {
		st.keep(i, st.s[i+1:j])
		st.taken = max(st.taken, j)
	}
}

// opensDollarQuote reports a POSIX `$` run at s[i] that a quote follows
// (dollarQuoteOpens), outside double quotes; the dialects without
// single-quoted strings or with PowerShell escapes have no `$'...'`.
func (st *stripScan) opensDollarQuote(i int, inD bool) bool {
	return !inD && !st.o.psEscape && !st.o.noSingle && st.s[i] == '$' && dollarQuoteOpens(st.s, i)
}

// mark leaves subMarker where a substitution was removed (stripOpts.mark).
func (st *stripScan) mark() {
	if st.o.mark {
		st.out.WriteByte(subMarker)
	}
}

// hereString copies a PowerShell here-string, its body run through
// psHereBody; a '@' that does not open one is copied as text.
func (st *stripScan) hereString(i int) int {
	s := st.s
	_, bs, be, next, ok := psHereStringAt(s, i)
	if !ok {
		st.out.WriteByte(s[i])
		return i + 1
	}
	body, bsubs, bt := psHereBody(s[bs:be], st.o)
	st.out.WriteString(s[i:bs])
	st.out.WriteString(body)
	st.out.WriteString(s[be:next])
	st.keep(i, bsubs...)
	st.tickSpan = st.tickSpan || bt
	return next
}

// escapesNext reports an escape at s[i] whose next byte is copied as is: a
// backslash, or under psEscape a backtick before a brace, or any backtick
// in the PowerShell tick reading (stripOpts.psTicks).
func (st *stripScan) escapesNext(i int) bool {
	s := st.s
	if s[i] == '\\' {
		return true
	}
	if !st.o.psEscape || s[i] != '`' {
		return false
	}
	return st.o.psTicks || (i+1 < len(s) && (s[i+1] == '{' || s[i+1] == '}'))
}

// copyEscape copies an escape and the byte after it.
func (st *stripScan) copyEscape(i int) int {
	st.out.WriteByte(st.s[i])
	if i+1 < len(st.s) {
		st.out.WriteByte(st.s[i+1])
		return i + 2
	}
	return i + 1
}

// tickSpanAt removes a POSIX backtick substitution; an unclosed backtick
// is copied as text.
func (st *stripScan) tickSpanAt(i int) int {
	s := st.s
	j := strings.IndexByte(s[i+1:], '`')
	if j < 0 {
		st.out.WriteByte(s[i])
		return i + 1
	}
	st.keep(i, s[i+1:i+1+j])
	st.tickSpan = true
	st.mark()
	return i + 1 + j + 1
}

// parenArg removes a parenthesised PowerShell argument (stripOpts.psParens,
// NF-1) as a substitution: the expression is parsed as a nested unit and
// the unit it sat in records that it lost a value. ok is false, nothing
// consumed but the `(` (copied as text), when the parenthesis is never
// closed.
func (st *stripScan) parenArg(i int) (next int, ok bool) {
	j, ok := psParenEnd(st.s, i)
	if !ok {
		st.out.WriteByte(st.s[i])
		return i + 1, false
	}
	st.keep(i, st.s[i+1:j])
	st.mark()
	return j + 1, true
}

// dollarParen removes a $( ) substitution (nested parentheses balanced); an
// unbalanced one is copied as text from its '$'.
func (st *stripScan) dollarParen(i int) int {
	s := st.s
	depth := 1
	j := i + 2
	for j < len(s) && depth > 0 {
		switch s[j] {
		case '(':
			depth++
		case ')':
			depth--
		}
		j++
	}
	if depth != 0 {
		st.out.WriteByte(s[i])
		return i + 1
	}
	st.keep(i, s[i+2:j-1])
	st.mark()
	return j
}
