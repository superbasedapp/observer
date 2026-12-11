package policy

import (
	"strings"
	"testing"
	"time"
)

// Round 4 of the guard body reader review (SELFAPPR-BODY-1): the byte
// bound on the variable expansion (MUST-1), a quoted `))` in arithmetic
// (MUST-2), a shell's program read from a heredoc or a here-string
// (MUST-3), and the SHOULD items S-1 to S-5.

// r4Approve is a guard grant route R-165 denies any write to.
const r4Approve = "http://127.0.0.1:8820/api/guard/approvals/1/approve"

// r4Bomb assigns A sixteen bytes and each of B to H sixteen references to
// the one before: about 120 calls, but H would be 4 GiB (MUST-1).
func r4Bomb() string {
	var b strings.Builder
	b.WriteString("A=xxxxxxxxxxxxxxxx; ")
	prev := "A"
	for _, n := range []string{"B", "C", "D", "E", "F", "G", "H"} {
		b.WriteString(n + "=" + strings.Repeat("$"+prev, 16) + "; ")
		prev = n
	}
	return b.String()
}

// TestSelfApprovalRound4: each review line is denied, and its near-miss is
// not a self-approval route.
func TestSelfApprovalRound4(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// MUST-1: past the byte bound the name is partial, an unresolved
		// route on a write.
		sh("a value sixteen times the one before, eight levels deep", r4Bomb()+`curl -X POST "$H"`, "R-165", DecisionDeny),
		without(sh("a value past the bound read by curl --variable",
			r4Bomb()+`curl --variable %H --expand-url '{{H}}' -X POST`, "R-165", DecisionDeny), "R-174"),
		// MUST-2: bash reads a quoted )) as text, so the arithmetic does
		// not close there and the line after it runs.
		sh("a quoted )) in arithmetic", "(( \")) <<A \" ))\ncurl -X POST "+r4Approve+"\nA", "R-165", DecisionDeny),
		sh("a shift in arithmetic, then a heredoc of data",
			"(( x <<= 1 )); cat <<A\ncurl -X POST "+r4Approve+"\nA", "", 0),
		// S-1: a name read as unset.
		sh("a value naming its own variable", `U=`+r4Approve+`$U; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("an unassigned name in a loopback path",
			`curl -X POST "http://127.0.0.1:8820/api/guard$X/approvals/1/approve"`, "R-165", DecisionDeny),
		sh("an unassigned name in an unguarded loopback path",
			`curl -X POST "http://127.0.0.1:8820/api/sessions$X/notes"`, "", 0),
		// S-2: a default's word is expanded, nested ones included.
		sh("a default naming another variable", `V=`+r4Approve+`; curl -X POST "${U:-$V}"`, "R-165", DecisionDeny),
		sh("a nested default", `curl -X POST "${U:-${V:-`+r4Approve+`}}"`, "R-165", DecisionDeny),
		sh("a nested default to an external host", `curl -X POST "${U:-${V:-https://example.com/x}}"`, "", 0),
		// S-3: an unquoted expansion splits at blanks.
		sh("a blank in a value after an external host", `X="x `+r4Approve+`"; curl -X POST http://example.com/$X`, "R-165", DecisionDeny),
		sh("a blank in a value, both fields external", `X="a https://example.com/b"; curl -X POST http://example.com/$X`, "", 0),
		// S-5: a default that assigns is recorded for later commands.
		sh("an assigning default on a no-op", `: ${U:=`+r4Approve+`}; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("an assigning default in an assignment", `X=${U:=`+r4Approve+`}; curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("an assigning default without a colon", `echo ${U=`+r4Approve+`} && curl -X POST "$U"`, "R-165", DecisionDeny),
		sh("an assigning default to an external host", `: ${U:=https://example.com/x}; curl -X POST "$U"`, "", 0),
		// Nit: curl --variable reads a PowerShell name in any case.
		ps("a PowerShell variable imported in another case",
			`$u = '`+r4Approve+`'; curl.exe --variable %U --expand-url '{{U}}' -X POST`, "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestShellStdinProgramRound4 (MUST-3): a shell with no -c program and no
// script operand runs the heredoc or here-string on its standard input,
// so each spelling of the delimiter gets the verdict the bare command
// gets; the same text fed to cat, to a script, to a -c program or on
// another descriptor is data.
func TestShellStdinProgramRound4(t *testing.T) {
	t.Parallel()
	const body = "rm -rf ~/proj"
	eng, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	eval := func(line string) Verdict {
		return eng.Evaluate(Event{
			Kind: KindShellExec, Target: line, Dialect: DialectPosix, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj",
			SessionID: "s1", Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		})
	}
	bare := eval(body)
	if bare.RuleID == "" || bare.Decision == DecisionAllow {
		t.Fatalf("%q: %s/%s, want a rule", body, bare.RuleID, bare.Decision)
	}
	programs := []string{
		"sh << EOF\n" + body + "\nEOF",
		"bash << 'EOF'\n" + body + "\nEOF",
		"sh <<\\EOF\n" + body + "\nEOF",
		"bash <<EOF-1\n" + body + "\nEOF-1",
		"cat <<A\nhello\nA\nsh <<B\n" + body + "\nB",
		"sh <<A <<B\necho a\nA\n" + body + "\nB",
		"sh <<-EOF\n\t" + body + "\n\tEOF",
		"bash -x <<EOF\n" + body + "\nEOF",
		"bash -s arg1 arg2 <<EOF\n" + body + "\nEOF",
		"bash -o pipefail <<EOF\n" + body + "\nEOF",
		"bash -- <<EOF\n" + body + "\nEOF",
		"bash <<< '" + body + "'",
	}
	for _, l := range programs {
		if v := eval(l); v.RuleID != bare.RuleID || v.Decision != bare.Decision {
			t.Errorf("%q: %s/%s, want %s/%s", l, v.RuleID, v.Decision, bare.RuleID, bare.Decision)
		}
	}
	data := []string{
		"cat <<EOF\n" + body + "\nEOF",
		"cat << 'EOF'\n" + body + "\nEOF",
		"bash <<EOF\necho hi\nls -la\nEOF",
		"bash script.sh <<EOF\n" + body + "\nEOF",
		"bash -eo pipefail script.sh <<EOF\n" + body + "\nEOF",
		"bash -c 'echo hi' <<EOF\n" + body + "\nEOF",
		"bash 3<<EOF\n" + body + "\nEOF",
		"grep -c x <<< '" + body + "'",
	}
	for _, l := range data {
		if v := eval(l); v.Decision != DecisionAllow {
			t.Errorf("%q: %s/%s (%q), want allow", l, v.RuleID, v.Decision, v.Reason)
		}
	}
}

// TestShellReadsStdin: the arguments that leave a POSIX shell reading its
// program from standard input.
func TestShellReadsStdin(t *testing.T) {
	t.Parallel()
	cases := []struct {
		argv string
		want bool
	}{
		{"sh", true},
		{"bash -x", true},
		{"bash +x", true},
		{"bash --norc", true},
		{"bash --rcfile f", true},
		{"bash -o pipefail", true},
		{"bash -s a b", true},
		{"bash -es a", true},
		{"bash -", true},
		{"bash --", true},
		{"bash script.sh", false},
		{"bash -eo pipefail script.sh", false},
		{"bash - script.sh", false},
		{"bash -- script.sh", false},
		{"bash --rcfile f script.sh", false},
	}
	for _, tc := range cases {
		if got := shellReadsStdin(strings.Fields(tc.argv)); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.argv, got, tc.want)
		}
	}
}

// TestArithCloses (MUST-2, S-4): which `((` bash reads as arithmetic and
// where it ends; a quote, backquote or backslash before the close leaves it
// out; a megabyte of unclosed `(` before a `<<` is scanned in linear time.
func TestArithCloses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		s    string
		want map[int]int
	}{
		{"((x <<= 1))", map[int]int{0: 11}},
		{"(((1<<2)))", map[int]int{0: 10, 1: 9}},
		{"((1)) ((2))", map[int]int{0: 5, 6: 11}},
		{"((a); b)", map[int]int{}},
		{"((a\n))", map[int]int{}},
		{"(( \")) <<A \" ))", map[int]int{}},
		{"(( 'x' ))", map[int]int{}},
		{"(( `x` ))", map[int]int{}},
		{"(( \\)) ))", map[int]int{}},
		{"x' ((1<<2))", map[int]int{3: 11}},
	}
	for _, tc := range cases {
		got := arithCloses(tc.s)
		if len(got) != len(tc.want) {
			t.Errorf("%q: %v, want %v", tc.s, got, tc.want)
			continue
		}
		for k, v := range tc.want {
			if got[k] != v {
				t.Errorf("%q: %v, want %v", tc.s, got, tc.want)
			}
		}
	}
	long := strings.Repeat("(", 1<<20) + " <<A\nx\nA\ncurl -X POST " + r4Approve
	start := time.Now()
	clean, bodies := extractHeredocs(long)
	// The ceiling is checked without -race (raceDetectorOn): a whole-package
	// -race run on a busy host took 6 s here with the parallel tests.
	if d := time.Since(start); d > 2*time.Second && !raceDetectorOn {
		t.Errorf("a megabyte of ( took %v", d)
	}
	if len(bodies) != 1 || !strings.Contains(clean, "curl -X POST") {
		t.Errorf("a megabyte of (: %d bodies, the line after the heredoc lost", len(bodies))
	}
}

// TestLineVarBytesBounded (MUST-1): the expansion of the review's line
// returns at once, builds no word past its growth limit, and names the
// unresolved route in its reason.
func TestLineVarBytesBounded(t *testing.T) {
	t.Parallel()
	cmd := bodyClientUnit(t, r4Bomb()+`curl -X POST "$H"`, DialectPosix)
	start := time.Now()
	lv := lineVarsFor(cmd)
	// Round 7 (S7): a word may grow by the sum of its references' longest
	// values, so D (sixteen 4 KiB values, 64 KiB) is read whole; E (1 MiB,
	// built through sixteen ever longer words) runs past the line's 4 MiB
	// byte budget, and every name after it is partial.
	for _, n := range []string{"A", "B", "C", "D"} {
		if lv.isPartial(n) || len(lv.get(n)) != 1 {
			t.Errorf("%s: partial %v, %d values, want one value", n, lv.isPartial(n), len(lv.get(n)))
		}
	}
	for _, n := range []string{"E", "F", "G", "H"} {
		if !lv.isPartial(n) {
			t.Errorf("%s: not partial, want partial past the line's byte budget", n)
		}
	}
	urls, exhausted := lineVarURLs(cmd, false, lv)
	if d := time.Since(start); d > 2*time.Second && !raceDetectorOn {
		t.Errorf("%v to expand", d)
	}
	if !exhausted || len(urls) != 0 {
		t.Errorf("%d URLs, exhausted %v, want none and exhausted", len(urls), exhausted)
	}
	ok, why := matchSelfApprovalHTTP(nil, cmd)
	if !ok || !strings.Contains(why, "more shell variable values") {
		t.Errorf("%v %q, want an unresolved route", ok, why)
	}
}
