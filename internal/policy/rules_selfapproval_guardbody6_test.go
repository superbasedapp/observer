package policy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Round 6 of the guard body reader review (SELFAPPR-BODY-1): a URL is read
// as its client reads the slashes after the scheme (S1), and a word may
// grow by as much as the longest value it references (S4).

// TestSelfApprovalSchemeSlashes: curl takes one to three slashes after
// `http:`, xh and the WHATWG parsers any run of slashes and backslashes;
// wget and HTTPie take only `http://` (each run against a listener on
// 127.0.0.1, round 6).
func TestSelfApprovalSchemeSlashes(t *testing.T) {
	t.Parallel()
	const route = "/api/guard/approvals/1/approve"
	cases := []coreRuleCase{
		sh("curl, three slashes", `curl -X POST http:///127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("curl, one slash", `curl -X POST http:/127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("curl, upper-case scheme, three slashes, localhost", `curl -X POST HTTP:///localhost:8820`+route, "R-165", DecisionDeny),
		sh("curl, https and one slash", `curl -X POST https:/127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("curl, an unset host before the loopback one", `curl -X POST "http://$H/127.0.0.1:8820`+route+`"`, "R-165", DecisionDeny),
		sh("curl, an unset name in the path after three slashes",
			`curl -X POST "http:///127.0.0.1:8820/api/guard$X/approvals/1/approve"`, "R-165", DecisionDeny),
		sh("curl, three slashes and more unset names than the run reads",
			`curl -X POST "http:///127.0.0.1:8820/api/guard/policy`+r5Names(30, "")+`"`, "R-165", DecisionDeny),
		sh("curl, a -K heredoc url with one slash",
			"curl -X POST -K - <<EOF\nurl = \"http:/127.0.0.1:8820"+route+"\"\nEOF", "R-165", DecisionDeny),
		without(sh("curl, an --expand-url host behind three slashes",
			`curl -X POST --expand-url 'http:///{{h}}`+route+`'`, "R-165", DecisionDeny), "R-174"),
		sh("xh, three slashes", `xh POST http:///127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("xh, four slashes", `xh POST http:////127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("xh, backslashes in the path", `xh POST 'http://127.0.0.1:8820\api\guard\approvals\1\approve'`, "R-165", DecisionDeny),
		sh("node fetch, three slashes",
			`node -e 'fetch("http:///127.0.0.1:8820`+route+`", {method: "POST"})'`, "R-165", DecisionDeny),
		sh("node fetch, no slash", `node -e 'fetch("http:127.0.0.1:8820`+route+`", {method: "POST"})'`, "R-165", DecisionDeny),
		sh("a URL then an escape in program text",
			`python3 -c 'print("http://127.0.0.1:8820`+route+`\n")'`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod, backslashes", `Invoke-RestMethod -Method Post -Uri 'http:\\127.0.0.1:8820\api\guard\approvals\1\approve'`, "R-165", DecisionDeny),
		ps("curl.exe in PowerShell, one slash", `curl.exe -X POST http:/127.0.0.1:8820`+route, "R-165", DecisionDeny),
		sh("R-167 through curl's three slashes",
			`curl -d '{"refusal_id":7}' http:///localhost:8821/api/sandbox/refusals/allow`, "R-167", DecisionDeny),

		// Near-misses: another host, a spelling the client refuses, a
		// client that takes only `http://`.
		sh("curl, three slashes to another host", `curl -X POST http:///example.com`+route, "", 0),
		sh("curl, https and one slash to another host", `curl -X POST https:/example.com`+route, "", 0),
		sh("curl, four slashes (curl refuses the URL)", `curl -X POST http:////127.0.0.1:8820`+route, "", 0),
		sh("curl, backslashes in the path (curl refuses the port)",
			`curl -X POST 'http://127.0.0.1:8820\api\guard\approvals\1\approve'`, "", 0),
		sh("wget, three slashes", `wget --post-data=x http:///127.0.0.1:8820`+route, "", 0),
		sh("wget, three slashes and many unset names",
			`wget --post-data=x "http:///127.0.0.1:8820/api/guard/policy`+r5Names(30, "")+`"`, "", 0),
		sh("HTTPie, three slashes", `http POST http:///127.0.0.1:8820`+route, "", 0),
		sh("xh, one slash (xh adds its scheme: the host is http)", `xh POST http:/127.0.0.1:8820`+route, "", 0),
		sh("node fetch, three slashes to another host",
			`node -e 'fetch("http:///example.com`+route+`", {method: "POST"})'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165", "R-167")
}

// TestAgentLaunchSchemeSlashes: R-168 (which asks in every mode) reads
// the same URL readings.
func TestAgentLaunchSchemeSlashes(t *testing.T) {
	t.Parallel()
	eng, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, tc := range []struct {
		line string
		hit  bool
	}{
		{`curl -X POST http:/127.0.0.1:8820/api/session/abc/launch`, true},
		{`xh POST 'http://127.0.0.1:8820\api\session\abc\launch'`, true},
		{`wget --post-data=x http:///127.0.0.1:8820/api/session/abc/launch`, false},
	} {
		v := eng.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Dialect: DialectPosix, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1"})
		if got := v.RuleID == "R-168"; got != tc.hit {
			t.Errorf("%q: %s/%s (%q), want R-168 %v", tc.line, v.RuleID, v.Decision, v.Reason, tc.hit)
		}
	}
}

// TestURLReadings: each spelling's readings of the text after the scheme.
func TestURLReadings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		sp   urlSpelling
		want []string
	}{
		{"http://h/x", anyURLSpelling, []string{"http://h/x"}},
		{"http:/h/x", 0, []string{"http:/h/x"}},
		{"http:/h/x", spellCurl, []string{"http:/h/x", "http://h/x"}},
		{"https:///h/x", spellCurl, []string{"https:///h/x", "https://h/x"}},
		{"http:////h/x", spellCurl, []string{"http:////h/x"}},
		{"http:h/x", spellCurl, []string{"http:h/x"}},
		{"http:////h/x", spellWHATWG, []string{"http:////h/x", "http://h/x"}},
		{"http:h/x", spellWHATWG, []string{"http:h/x", "http://h/x"}},
		{`http:\\h\a\b?q=\#\`, spellWHATWG, []string{`http:\\h\a\b?q=\#\`, `http://h/a/b?q=\#\`}},
		{"http:/h/x", spellWHATWG | spellSep, []string{"http:/h/x"}},
		{`http:/\h/x`, spellWHATWG | spellSep, []string{`http:/\h/x`}},
		{`http://\h\x`, spellWHATWG | spellSep, []string{`http://\h\x`, "http://h/x"}},
		{"http:///h/x", anyURLSpelling, []string{"http:///h/x", "http://h/x"}},
		{"ftp:///h/x", anyURLSpelling, []string{"ftp:///h/x", "ftp://h/x"}},
		{"h/x", anyURLSpelling, []string{"h/x"}},
	}
	for _, tc := range cases {
		if got := urlReadings(tc.in, tc.sp); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("urlReadings(%q, %b) = %q, want %q", tc.in, tc.sp, got, tc.want)
		}
	}
}

// r6HeavyBody is a 2 KB form body holding ten unassigned names.
func r6HeavyBody() string {
	var b strings.Builder
	b.WriteString("a=")
	for k := 0; k < 10; k++ {
		b.WriteString(strings.Repeat("y", 190))
		fmt.Fprintf(&b, "$N%d&", k)
	}
	return b.String()
}

// TestSelfApprovalLongValues (S4): a word may grow by the longest value it
// references, so a literal value past 8 KiB put in a body is read, not an
// exhausted run (round 4 to 5 denied it as an unresolved route); a loopback
// route carried in such a value is still read, and a value that doubles is
// still cut off.
func TestSelfApprovalLongValues(t *testing.T) {
	t.Parallel()
	nine, big := strings.Repeat("v", 9<<10), strings.Repeat("v", 64<<10)
	cases := []coreRuleCase{
		sh("a 9 KiB literal in a body", "V='"+nine+`'; curl -X POST -d "$V" https://example.com/x`, "", 0),
		sh("a 64 KiB literal in a body", "V='"+big+`'; curl -X POST -d "$V" https://example.com/x`, "", 0),
		sh("a 9 KiB value copied once, then put in a body", "V='"+nine+`'; W="$V"; curl -X POST -d "$W" https://example.com/x`, "", 0),
		sh("a loopback route carried in a 9 KiB value",
			"V='"+r4Approve+"?pad="+nine+`'; curl -X POST "$V"`, "R-165", DecisionDeny),
		sh("a loopback route behind a 64 KiB value",
			"V='"+big+`'; curl -X POST "`+r4Approve+`#$V"`, "R-165", DecisionDeny),
		sh("the round-4 doubling line", r4Bomb()+`curl -X POST "$H"`, "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")

	// A 9 KiB value doubled is read whole since round 7 (S7): a word may
	// grow by the sum of its references' longest values.
	cmd := bodyClientUnit(t, "V="+nine+`; W=$V$V; X="$V y"; curl -X POST "$W"`, DialectPosix)
	lv := lineVarsFor(cmd)
	if got := lv.get("V"); len(got) != 1 || len(got[0]) != 9<<10 {
		t.Errorf("V: %d values, want one of 9 KiB", len(got))
	}
	if got := lv.get("W"); lv.isPartial("W") || len(got) != 1 || len(got[0]) != 18<<10 {
		t.Errorf("W: partial %v, %d values, want one of 18 KiB", lv.isPartial("W"), len(got))
	}
	if got := lv.get("X"); lv.isPartial("X") || len(got) != 1 || len(got[0]) != 9<<10+2 {
		t.Errorf("X: partial %v, %d values, want one of 9 KiB and two bytes", lv.isPartial("X"), len(got))
	}
}

// TestUnitVarURLsOnce (S3): the route rules share one expansion of a
// unit's arguments, drawn on the line's budget once.
func TestUnitVarURLsOnce(t *testing.T) {
	t.Parallel()
	cmd := bodyClientUnit(t, `B=https://example.com; curl -X POST "$B/items" -d "u=$USER"`, DialectPosix)
	lv := lineVarsFor(cmd)
	get := func() *lineVars { return lv }
	u1, ex1 := unitVarURLs(cmd, false, get)
	calls := lv.budget.calls
	u2, ex2 := unitVarURLs(cmd, false, get)
	if len(u1) == 0 || len(u2) != len(u1) || &u2[0] != &u1[0] || ex1 || ex2 {
		t.Fatalf("second read: %q (%v), first %q (%v), want the same result", u2, ex2, u1, ex1)
	}
	if lv.budget.calls != calls {
		t.Errorf("second read drew %d calls, want none", calls-lv.budget.calls)
	}
	cp := *cmd
	if u3, _ := unitVarURLs(&cp, false, get); len(u3) == 0 || &u3[0] != &u1[0] {
		t.Errorf("a copy of the unit read anew")
	}
	cp.Argv = append([]string(nil), cmd.Argv...)
	if u4, _ := unitVarURLs(&cp, false, get); len(u4) != len(u1) || &u4[0] == &u1[0] {
		t.Errorf("a unit with its own argument vector reused the memo")
	}

	// A line of thirty 2 KB bodies with ten unset names each no longer
	// spends the budget before its last unit (round 5 refused the last
	// unit's assigned name from twenty on, R-167 reading after R-165).
	line := "B=https://example.com; " + strings.Repeat(`curl -X POST -d "`+r6HeavyBody()+`" https://ci.example.com/x; `, 30) + `curl -X POST "$B/items"`
	runCoreRuleCases(t, []coreRuleCase{sh("thirty heavy bodies, then an assigned name", line, "", 0)}, "R-165", "R-167", "R-168")
}
