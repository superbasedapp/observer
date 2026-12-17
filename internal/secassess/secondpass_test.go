package secassess

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestSecondPassWordsEveryReasonHasASentence: every reason a second pass can be
// not run for has a sentence, and no sentence has a dash character or an empty
// text (so a page never shows a bare code).
func TestSecondPassWordsEveryReasonHasASentence(t *testing.T) {
	reasons := []string{
		GateWhyCovered, GateWhyBudgetSpent, GateWhyTimeUp, GateWhyLittleRoom, GateWhyNotStarted, GateWhyNoLog,
		SecondPassWhyOff, SecondPassWhyCouldNotType, SecondPassWhyTerminalClosed, SecondPassWhyStopped, SecondPassWhyNoReport,
	}
	if len(reasons) != len(secondPassNotRunWords) {
		t.Errorf("%d reasons, %d sentences", len(reasons), len(secondPassNotRunWords))
	}
	for _, why := range reasons {
		rec := &SecondPass{State: SecondPassNotRun, Why: why, Categories: []string{"SESS", "BUSL", "INFO"}, RequestsLeft: 572, MinutesLeft: 31}
		s := SecondPassWords(SecondPassView{Mode: SecondPassModeOn, Record: rec}, false)
		if len(s) < 20 || strings.ContainsAny(s, "\u2013\u2014") || (strings.Contains(why, "_") && strings.Contains(s, why)) {
			t.Errorf("%s: %q", why, s)
		}
	}
	if s := SecondPassWords(SecondPassView{Record: &SecondPass{State: SecondPassNotRun, Why: "something new"}}, false); s != "No second pass was started." {
		t.Errorf("an unknown reason: %q", s)
	}
}

// TestSecondPassWordsExamples pins the sentences the run page shows for the
// cases the plan names.
func TestSecondPassWordsExamples(t *testing.T) {
	ran := SecondPassView{Mode: SecondPassModeOn, Record: &SecondPass{State: SecondPassRan, By: SecondPassByObserver, Categories: []string{"SESS", "BUSL", "INFO"}, RequestsLeft: 572, MinutesLeft: 31}}
	want := "The agent stopped early with 572 requests and 31 minutes left. Observer started a second pass in the same box, aimed at Session management (SESS), Business logic (BUSL) and Information gathering (INFO). It runs inside the same time box and request limit, and its findings go into the same assessment."
	if got := SecondPassWords(ran, true); got != want {
		t.Errorf("ran:\n got %q\nwant %q", got, want)
	}
	ran.Record.By = SecondPassByDeveloper
	if got := SecondPassWords(ran, true); !strings.Contains(got, "You started a second pass") {
		t.Errorf("by the developer: %q", got)
	}
	off := SecondPassView{Mode: SecondPassModeOff, Record: &SecondPass{State: SecondPassNotRun, Why: SecondPassWhyOff, Categories: []string{"SESS"}, RequestsLeft: 572, MinutesLeft: 31}}
	if got := SecondPassWords(off, false); !strings.Contains(got, "was off for this run") || !strings.Contains(got, "572 requests and 31 minutes") {
		t.Errorf("off, ended: %q", got)
	}
	cases := []struct {
		name string
		v    SecondPassView
		live bool
		want string
	}{
		{"on, live, nothing yet", SecondPassView{Mode: SecondPassModeOn}, true, "A second pass will start by itself"},
		{"off, live, nothing yet", SecondPassView{Mode: SecondPassModeOff}, true, "The second pass is off for this run."},
		{"ended with no record", SecondPassView{Mode: SecondPassModeOn}, false, "No second pass was started."},
	}
	for _, c := range cases {
		if got := SecondPassWords(c.v, c.live); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	if got := SecondPassWords(SecondPassView{Mode: SecondPassModeOn, Bar: 9}, true); !strings.Contains(got, fmt.Sprintf("%d minutes", GateRoomMinutes)) || !strings.Contains(got, fmt.Sprintf("%d requests", GateRoomRequests)) || !strings.Contains(got, "fewer than 9 logged requests") {
		t.Errorf("the on words name the numbers: %q", got)
	}
	if got := SecondPassWords(SecondPassView{Mode: SecondPassModeOn}, true); strings.Contains(got, "fewer than") || !strings.Contains(got, "under the bar") {
		t.Errorf("with no bar known the words name none: %q", got)
	}
}

func TestSecondPassPrompt(t *testing.T) {
	in := gateBase()
	in.Categories = []string{"INPV", "ATHZ", "SESS", "BUSL"}
	in.Claims = ReadGateClaims([]byte(`{"coverage":[{"category":"SESS","status":"tested"}],"findings":[{"id":"f1","title":"Login bypass","category":"ATHN","rating":{"likelihood":4,"impact":4}}]}`))
	gate := EvaluateGate(in)
	deadline := gateStart.Add(45 * time.Minute)
	p := SecondPassPrompt(SecondPassInput{RunID: "0123456789abcdef", Gate: gate, Claims: in.Claims, Deadline: deadline})
	for _, want := range []string{
		"SECOND PASS for run 0123456789abcdef",
		"about 30 minutes are left of the 45 minute time box (it ends at 10:45 UTC)",
		"500 of 600 requests are left",
		"f1 [ATHN, high] Login bypass",
		"the bar is 25 logged requests for each test category",
		"SESS Session management: 0 of 25 logged requests, so about 25 more requests to go (your coverage row says tested)",
		"BUSL Business logic: 0 of 25 logged requests, so about 25 more requests to go",
		"SELF-CHECK command from your task",
		"DONE or the request budget is spent",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("the task lacks %q:\n%s", want, p)
		}
	}
	for _, not := range []string{"INPV Input validation", "ATHZ Authorization"} {
		if strings.Contains(p, not) {
			t.Errorf("the task lists a covered category %q", not)
		}
	}
	if strings.ContainsAny(p, "\u2013\u2014") {
		t.Error("the task has a dash character")
	}
	for _, r := range p {
		if r < 0x20 && r != '\n' {
			t.Errorf("the task has control character %U", r)
		}
	}
	if len(p) > SecondPassMaxPrompt {
		t.Errorf("%d bytes over the cap", len(p))
	}
}

// TestSecondPassPromptBounds: a hostile finding title and a long list cannot put
// a control character into the terminal or grow the task past its cap.
func TestSecondPassPromptBounds(t *testing.T) {
	claims := GateClaims{Read: true}
	for i := 0; i < 200; i++ {
		claims.Findings = append(claims.Findings, GateFinding{ID: fmt.Sprintf("f%d", i), Title: "T\x1b[201~\x00\r\n" + strings.Repeat("x", 500), Category: "ATHN\x1b"})
	}
	in := gateBase()
	gate := EvaluateGate(in)
	p := SecondPassPrompt(SecondPassInput{RunID: "0123456789abcdef", Gate: gate, Claims: GateClaims{Read: true, Findings: claims.Findings}})
	if len(p) > SecondPassMaxPrompt {
		t.Errorf("%d bytes over the cap", len(p))
	}
	if strings.Contains(p, "\x1b") || strings.Contains(p, "\x00") || strings.Contains(p, "\r") {
		t.Error("a control character reached the task")
	}
	if n := strings.Count(p, "\n  - f"); n != SecondPassMaxFindings {
		t.Errorf("%d findings listed, want %d", n, SecondPassMaxFindings)
	}
	if !strings.Contains(p, "160 more are in the file") {
		t.Errorf("the count of the findings left out is not said")
	}
	// No findings yet.
	if p = SecondPassPrompt(SecondPassInput{RunID: "0123456789abcdef", Gate: gate}); !strings.Contains(p, "no findings written yet") {
		t.Error("an empty first pass is not said")
	}
}

// TestSelfCheckDoneLine: the sentence that says what the check's DONE means is
// in the pen test's task only, only with the self-check on and the request
// helper in the run (the gate reads the helper's log), and in no other kind's.
func TestSelfCheckDoneLine(t *testing.T) {
	target, err := ParseTarget("http://localhost:3000/")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		in   PromptInput
		want bool
	}{
		{"pen test, self-check and helper", PromptInput{Kind: PentestLocal, Target: &target, SelfCheck: true, Helper: true}, true},
		{"pen test, no helper", PromptInput{Kind: PentestLocal, Target: &target, SelfCheck: true}, false},
		{"pen test, no self-check", PromptInput{Kind: PentestLocal, Target: &target, Helper: true}, false},
		{"red team", PromptInput{Kind: RedTeamLocal, Target: &target, SelfCheck: true, Helper: true}, false},
		{"retest", PromptInput{Kind: PentestRetest, Target: &target, SelfCheck: true, Helper: true}, false},
		{"threat model", PromptInput{Kind: ThreatModel, SelfCheck: true}, false},
	}
	for _, c := range cases {
		c.in.RunID = testRun
		p, err := BuildPrompt(c.in)
		if err != nil {
			t.Logf("%s: %v (not built)", c.name, err)
			continue
		}
		if got := strings.Contains(p, strings.TrimSpace(SelfCheckDoneLine)); got != c.want {
			t.Errorf("%s: the done sentence is present %v, want %v", c.name, got, c.want)
		}
	}
}

// TestSecondPassTypedLine: what is typed into the terminal is one plain line, the
// same for every run but its id, and names the task file.
func TestSecondPassTypedLine(t *testing.T) {
	l := SecondPassTypedLine("0123456789abcdef")
	if strings.ContainsAny(l, "\r\n\t\x1b") || strings.ContainsAny(l, "\u2013\u2014") {
		t.Errorf("not a plain line: %q", l)
	}
	for _, want := range []string{"second pass", "0123456789abcdef", ".observer/assessments/0123456789abcdef/second-pass.md", "same time box and request budget"} {
		if !strings.Contains(l, want) {
			t.Errorf("the line lacks %q: %q", want, l)
		}
	}
	for _, r := range l {
		if r > 0x7e || r < 0x20 {
			t.Errorf("a non plain character %U", r)
		}
	}
}
