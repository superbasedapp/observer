package policy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Round 5 of the guard body reader review (SELFAPPR-BODY-1): unassigned
// names read as unset from one name on, not in every combination (MUST-1),
// `((` read as arithmetic only when its parentheses close together as `))`
// (MUST-2), a line's variables built once with one expansion budget for
// the line (MUST-3), and a shell's syntax check reads no program.

// r5Names returns n references to distinct unassigned names, joined by
// sep.
func r5Names(n int, sep string) string {
	refs := make([]string, n)
	for i := range refs {
		refs[i] = fmt.Sprintf("$N%d", i)
	}
	return strings.Join(refs, sep)
}

// r5Must3Line is the review's MUST-3 line: five assignments, each value
// 255 references to the one before (C and the ones after it past the
// growth limit), then n curls of a variable the line never assigns.
func r5Must3Line(n int) string {
	return "A=" + strings.Repeat("x", 31) + "; B=" + strings.Repeat("$A", 255) + "; C=" + strings.Repeat("$B", 255) +
		"; D=" + strings.Repeat("$C", 255) + "; E=" + strings.Repeat("$D", 255) + ";" + strings.Repeat(" curl -d x $Z;", n)
}

// TestSelfApprovalRound5: each review line is denied, and its near-miss is
// not a self-approval route.
func TestSelfApprovalRound5(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// MUST-1: many unassigned names cost one reading each.
		sh("a guarded route built through ten unset names",
			`curl -X POST "http://127.0.0.1:8820/api$A/guard$B/approvals$C/1$D/approve$E$F$G$H$I$J"`, "R-165", DecisionDeny),
		sh("a loopback route with more unset names than the run reads",
			`curl -X POST "http://127.0.0.1:8820/api/guard/policy`+r5Names(30, "")+`"`, "R-165", DecisionDeny),
		sh("a body with more unset names than the run reads, sent elsewhere",
			`curl -X POST -d "a=`+r5Names(30, "&b=")+`" https://ci.example.com/notify`, "", 0),
		sh("eight unset names in a body",
			`curl -X POST -d "user=$USER&host=$HOSTNAME&branch=$BRANCH&sha=$SHA&run=$RUN_ID&job=$JOB&status=$STATUS&url=$URL" https://ci.example.com/notify`, "", 0),
		// MUST-2: `((` whose inner parenthesis closes before a `)` other
		// than the last is two subshells; the heredoc in it is real.
		sh("two subshells opened by ((, then a heredoc that ends before the curl",
			"((cat <<A);(true))\ncat <<C\nA\ncurl -X POST "+r4Approve+"\nC", "R-165", DecisionDeny),
		sh("arithmetic holding a group, then a heredoc of data",
			"(( (x <<= 1) + 1 )); cat <<A\ncurl -X POST "+r4Approve+"\nA", "", 0),
		// A syntax check reads its program and runs none of it.
		sh("bash -n over a heredoc", "bash -n <<EOF\ncurl -X POST "+r4Approve+"\nEOF", "", 0),
		sh("sh -o noexec over a heredoc", "sh -o noexec <<EOF\ncurl -X POST "+r4Approve+"\nEOF", "", 0),
		sh("bash -s -n over a heredoc", "bash -s -n <<EOF\ncurl -X POST "+r4Approve+"\nEOF", "", 0),
		sh("bash -n then +n over a heredoc", "bash -n +n <<EOF\ncurl -X POST "+r4Approve+"\nEOF", "R-165", DecisionDeny),
		sh("bash -e over a heredoc", "bash -e <<EOF\ncurl -X POST "+r4Approve+"\nEOF", "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestShellReadsStdinNoexec: -n and -o noexec make a shell read its
// program without running it; + turns it back off.
func TestShellReadsStdinNoexec(t *testing.T) {
	t.Parallel()
	cases := []struct {
		argv string
		want bool
	}{
		{"bash -n", false},
		{"bash -xn", false},
		{"bash -s -n", false},
		{"bash -n -s a", false},
		{"bash -n -", false},
		{"sh -o noexec", false},
		{"bash -eo noexec", false},
		{"bash -n +n", true},
		{"bash -o noexec +o noexec", true},
		{"bash -o pipefail -s", true},
		{"bash -s -- a b", true},
	}
	for _, tc := range cases {
		if got := shellReadsStdin(strings.Fields(tc.argv)); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.argv, got, tc.want)
		}
	}
}

// TestArithClosesRound5 (MUST-2): a `((` is arithmetic only when the `)`
// before its last closes its second `(`.
func TestArithClosesRound5(t *testing.T) {
	t.Parallel()
	cases := []struct {
		s    string
		want map[int]int
	}{
		{"((cat <<A);(true))", map[int]int{}},
		{"((a)(b))", map[int]int{}},
		{"((a) )", map[int]int{}},
		{"(( (1+2) * 3 ))", map[int]int{0: 15}},
		{"(( (x <<= 1) + 1 ))", map[int]int{0: 19}},
		{"(())", map[int]int{0: 4}},
	}
	for _, tc := range cases {
		if got := arithCloses(tc.s); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: %v, want %v", tc.s, got, tc.want)
		}
	}
}

// TestLineVarUnsetReadings (MUST-1): k unassigned names give k+1 readings,
// each name read as written up to one and unset from it on.
func TestLineVarUnsetReadings(t *testing.T) {
	t.Parallel()
	cmd := bodyClientUnit(t, `curl -X POST "http://127.0.0.1:8820/a$A/b$B/c$C"`, DialectPosix)
	got, exhausted := lineVarURLs(cmd, false, lineVarsFor(cmd))
	want := []string{
		"http://127.0.0.1:8820/a$A/b$B/c",
		"http://127.0.0.1:8820/a$A/b/c",
		"http://127.0.0.1:8820/a/b/c",
	}
	if exhausted || !reflect.DeepEqual(got, want) {
		t.Errorf("%q, exhausted %v; want %q", got, exhausted, want)
	}
	// Twenty-one names fit one run; past that an argument that cannot
	// name this machine passes and one that can fails closed.
	for _, tc := range []struct {
		line      string
		exhausted bool
	}{
		{`curl -X POST -d "` + r5Names(21, " ") + `" https://example.com/x`, false},
		{`curl -X POST -d "` + r5Names(60, " ") + `" https://example.com/x`, false},
		{`curl -X POST "http://127.0.0.1:8820/x` + r5Names(60, "") + `"`, true},
		{`curl -X POST "http://localhost` + r5Names(60, "") + `/x"`, true},
	} {
		cmd := bodyClientUnit(t, tc.line, DialectPosix)
		if _, ex := lineVarURLs(cmd, false, lineVarsFor(cmd)); ex != tc.exhausted {
			t.Errorf("%.70q: exhausted %v, want %v", tc.line, ex, tc.exhausted)
		}
	}
}

// TestLineVarBudget (MUST-3): every command of a line reads the one
// lineVars built for it, and once the line's budget is spent an argument
// fails closed only when it may name this machine.
func TestLineVarBudget(t *testing.T) {
	t.Parallel()
	cmds := ParseCommand(`U=https://example.com; curl -X POST "$U/a"; curl -X POST "$U/b"`, DialectPosix)
	var curls []*Command
	for i := range cmds {
		if cmds[i].Base == "curl" {
			curls = append(curls, &cmds[i])
		}
	}
	if len(curls) != 2 || lineVarsFor(curls[0]) != lineVarsFor(curls[1]) {
		t.Fatalf("%d curls, want two reading one lineVars", len(curls))
	}
	for _, tc := range []struct {
		line      string
		exhausted bool
	}{
		{`curl -X POST -d "a=$Z" https://example.com/x`, false},
		{`curl -X POST "https://example.com/$Z"`, false},
		{`curl -X POST "http://127.0.0.1:8820/api$Z/guard/policy"`, true},
		{`curl -X POST "$Z@127.0.0.1:8820/api/guard/policy"`, true},
		{`U=https://example.com; curl -X POST "$U"`, true},
		{`curl -X POST "${Z:-https://example.com}"`, true},
		{`curl -H "Host: 127.0.0.1:8820" -X POST "https://example.com/$Z"`, true},
	} {
		cmd := bodyClientUnit(t, tc.line, DialectPosix)
		lv := lineVarsFor(cmd)
		lv.budget.take(maxLineVarLineCalls)
		_, ex := lineVarURLs(cmd, loopbackTargetForced(cmd), lv)
		if ex != tc.exhausted {
			t.Errorf("%q on a spent budget: exhausted %v, want %v", tc.line, ex, tc.exhausted)
		}
	}
}

// TestLineVarsOncePerLine (MUST-3): the review's line, 200 curls after the
// assignments, evaluates in well under a second through the engine, and
// each of the three rules' URL reader (R-165, R-167, R-168) reads a
// megabyte of it in under two seconds: the line's variables are built once
// and one budget bounds every expansion on it. No curl reads as a write to
// this machine. Under -race the ceilings are not checked and the long line
// is a sixteenth as long (raceDetectorOn).
func TestLineVarsOncePerLine(t *testing.T) {
	// Not parallel: it measures time, and the package's other tests beside it
	// took most of the machine in a full run (6 s against 1 s alone).
	eng, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	start := time.Now()
	v := eng.Evaluate(Event{
		Kind: KindShellExec, Target: r5Must3Line(200), Dialect: DialectPosix, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1",
		Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
	})
	if d := time.Since(start); d > time.Second && !raceDetectorOn {
		t.Errorf("200 curls: %v", d)
	}
	if v.RuleID == "R-165" || v.RuleID == "R-167" || v.RuleID == "R-168" {
		t.Errorf("200 curls: %s/%s (%q)", v.RuleID, v.Decision, v.Reason)
	}

	size := 1 << 20
	if raceDetectorOn {
		size >>= 4
	}
	line := r5Must3Line(size / len(" curl -d x $Z;"))
	cmds := ParseCommand(line, DialectPosix)
	for _, r := range []struct {
		id    string
		match func(*MatchContext, *Command) (bool, string)
	}{{"R-165", matchSelfApprovalHTTP}, {"R-167", matchSandboxAllowHTTP}, {"R-168", matchAgentLaunchHTTP}} {
		start := time.Now()
		n := 0
		for i := range cmds {
			if cmds[i].Base != "curl" {
				continue
			}
			n++
			if ok, why := r.match(nil, &cmds[i]); ok {
				t.Fatalf("%s, curl %d: %q", r.id, n, why)
			}
		}
		if d := time.Since(start); d > 2*time.Second && !raceDetectorOn {
			t.Errorf("%s: %d curls, %d bytes: %v", r.id, n, len(line), d)
		}
		if n < size/len(" curl -d x $Z;") {
			t.Errorf("%s: %d curls, want the line's %d", r.id, n, size/len(" curl -d x $Z;"))
		}
	}
}
