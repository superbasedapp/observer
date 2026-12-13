package policy

import "strings"

// maxLineFillViews bounds the filled readings of one unit (appendLineFills):
// a name the line assigns in several places is read as each of its values,
// up to this many readings of the unit.
const maxLineFillViews = 4

// appendLineFills adds, for each unit of a fully parsed line whose words
// reference a variable the line itself assigns (`P=~/.claude/settings.json;
// rm "$P"`, `T='observer guard approve x'; eval "$T"`), the unit once more
// with those references filled by the values the line gives them
// (lineVarsFor), so every rule over an operand, a redirect target or a
// command string reads what the shell runs (v1.49.2 lane GUARD, V1492-GUARD-55).
// A name assigned more than once is read as each of its values (up to
// maxLineFillViews readings; last-assignment-wins is one of them). A unit
// whose program word is filled is read as the line its filled words spell
// (`eval "$T"`, `trap "$T" EXIT` and `mise exec -c "$CMD"` run their string
// as a line; field splitting reads an unquoted one the same way). The
// readings are charged against the parse's expansion budget; past it the
// unit is unanalyzed (fail closed). The original unit is kept: the stricter
// verdict wins.
func appendLineFills(out []Command, st parseState) []Command {
	n := len(out)
	for i := 0; i < n; i++ {
		cmd := &out[i]
		if cmd.seq == nil || cmd.Unanalyzed != "" || cmd.Dialect == DialectCmd || !lineFillCandidate(cmd) {
			continue
		}
		views := lineFilledViews(cmd)
		for _, v := range views {
			if !st.afford(1) {
				out[i].Unanalyzed = unanalyzedExpansionBudget
				break
			}
			if v.program {
				ust := st
				ust.depth, ust.cur, ust.curPos = out[i].Depth, out[i].seq, out[i].seqPos
				out = append(out, unwrapPayload(&out[i], strings.Join(v.argv, " "), out[i].Dialect, "line variable", ust)...)
				continue
			}
			c := out[i]
			c.Argv, c.ArgvLiterals, c.argvQuotedBraces = v.argv, nil, nil
			c.RedirectTargets = v.targets
			c.Raw = strings.Join(v.argv, " ")
			c.Base = canonicalBase(v.argv[0], c.Dialect)
			out = append(out, c)
		}
	}
	return out
}

// lineFillCandidate reports a unit with a variable reference in a word or a
// redirect target: a cheap test before the line's variables are read.
func lineFillCandidate(cmd *Command) bool {
	for _, w := range cmd.Argv {
		if strings.Contains(w, "$") {
			return true
		}
	}
	for _, w := range cmd.RedirectTargets {
		if strings.Contains(w, "$") {
			return true
		}
	}
	return false
}

// lineFillView is one filled reading of a unit: its words and redirect
// targets, and whether its program word was filled.
type lineFillView struct {
	argv, targets []string
	program       bool
}

// lineFilledViews returns cmd's filled readings (appendLineFills), none
// when no word references a name the line assigns.
func lineFilledViews(cmd *Command) []lineFillView {
	lv := lineVarsFor(cmd)
	argvVals := make([][]string, len(cmd.Argv))
	targetVals := make([][]string, len(cmd.RedirectTargets))
	views := 0
	for i, w := range cmd.Argv {
		if i == 0 && cmd.Dialect == DialectPowerShell {
			// A PowerShell variable at the program position is an
			// assignment or an expression (`$x = 'rm'`), never a call:
			// the call operator's operand is read by lineAssignsProgram.
			continue
		}
		argvVals[i] = lineFillValues(lv, w)
		views = max(views, len(argvVals[i]))
	}
	for i, w := range cmd.RedirectTargets {
		targetVals[i] = lineFillValues(lv, w)
		views = max(views, len(targetVals[i]))
	}
	views = min(views, maxLineFillViews)
	out := make([]lineFillView, 0, views)
	for k := 0; k < views; k++ {
		v := lineFillView{argv: lineFillPick(cmd.Argv, argvVals, k), targets: lineFillPick(cmd.RedirectTargets, targetVals, k)}
		v.program = len(argvVals) > 0 && len(argvVals[0]) > 0
		out = append(out, v)
	}
	return out
}

// lineFillPick is the k-th reading of words: each filled word's k-th value
// (its last when it has fewer), each other word as written.
func lineFillPick(words []string, vals [][]string, k int) []string {
	out := make([]string, len(words))
	for i, w := range words {
		if vs := vals[i]; len(vs) > 0 {
			out[i] = vs[min(k, len(vs)-1)]
			continue
		}
		out[i] = w
	}
	return out
}

// lineFillValues returns the values word may take with the line's own
// assignments filled in, none when it references no name the line assigns
// or the expansion ran out (the word is then read as written only).
func lineFillValues(lv *lineVars, word string) []string {
	if !strings.Contains(word, "$") || !referencesAssigned(lv, word) {
		return nil
	}
	x := newVarExpansion(lv, word)
	x.expandFrom(word, 0, false)
	x.done()
	if x.exhausted {
		return nil
	}
	var vals []string
	for _, v := range x.out {
		if v != word && !strings.Contains(homeTail(v), "$") {
			vals = append(vals, v)
		}
	}
	return vals
}

// referencesAssigned reports a variable reference in word to a name the
// line (or an enclosing one) assigns a value.
func referencesAssigned(lv *lineVars, word string) bool {
	for off := 0; ; {
		ref, ok := nextVarRef(word, off)
		if !ok {
			return false
		}
		if len(lv.get(lv.key(ref.name))) > 0 {
			return true
		}
		off = ref.start + 1
	}
}

// homeTail is v past a leading home spelling (homePrefixes), which the
// path readers resolve: `$HOME/.claude/x` is a readable value.
func homeTail(v string) string {
	if rest, ok := splitHomePrefix(v); ok {
		return rest
	}
	return v
}
