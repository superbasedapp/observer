package secassess

import (
	"regexp"
	"strings"
	"testing"
)

// TestBoxReasonAdviceIsItsOwnSentence: the advice for a step a smaller folder cures is one short
// sentence apart from the reason's words, given only to a step with no answer (BX-5): a surface
// prints the reason, then the advice, and puts its "Plan another run" button beside the advice.
func TestBoxReasonAdviceIsItsOwnSentence(t *testing.T) {
	const want = "Plan a run on a smaller folder."
	for _, tc := range []struct {
		name   string
		status BoxStatus
		reason string
		want   string
	}{
		{"output bound", BoxStatusUnknown, BoxReasonOutputCap, want},
		{"timeout", BoxStatusUnknown, "timeout", want},
		{"budget", BoxStatusUnknown, "budget_exceeded", want},
		{"not run for time", BoxStatusNotRun, "timeout", want},
		{"a result never gets advice", BoxStatusFound, BoxReasonOutputCap, ""},
		{"none reported never gets advice", BoxStatusNoneReported, "timeout", ""},
		{"a self-test that did not come back", BoxStatusUnknown, "engine_canary_missing", ""},
		{"no reason", BoxStatusUnknown, "", ""},
	} {
		if got := BoxStatusAdvice(tc.status, tc.reason); got != tc.want {
			t.Errorf("%s: advice = %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, code := range []string{BoxReasonOutputCap, "timeout", "budget_exceeded"} {
		if strings.Contains(BoxReasonWords(code), "smaller folder") {
			t.Errorf("%s: the reason's words carry the advice: it is a sentence of its own", code)
		}
	}
	if m := rdBannedPattern(t).FindString(want); m != "" {
		t.Errorf("the advice reads as a clearance (%q)", m)
	}
}

// TestBoxReportPutsTheLimitsBeforeTheFindings: a report with a long list of findings keeps the words
// on what a scan does not show above them, where the reader starts (BX-11), and the step that
// stopped for a smaller folder says so in its row.
func TestBoxReportPutsTheLimitsBeforeTheFindings(t *testing.T) {
	steps := []BoxStepResult{
		{Step: BoxSAST, Status: BoxStatusFound, Findings: []BoxFinding{boxTestFinding(1), boxTestFinding(2)}},
		{Step: BoxSecrets, Status: BoxStatusUnknown, Reason: BoxReasonOutputCap},
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Project: "demo", Files: 3, Bytes: 1024, BoxesDeleted: true, Steps: steps}, nil)
	limits := strings.Index(md, "## What this does not show")
	findings := strings.Index(md, "## Findings")
	table := strings.Index(md, "## Result by step")
	where := strings.Index(md, "## Where it ran")
	if limits < 0 || findings < 0 || table < 0 {
		t.Fatalf("a section is missing (limits %d, findings %d, table %d):\n%s", limits, findings, table, md)
	}
	if !(table < limits && limits < findings) {
		t.Errorf("the order is result table %d, limits %d, findings %d; want table, limits, findings", table, limits, findings)
	}
	if where >= 0 && where < findings {
		t.Errorf("the posture section (%d) comes before the findings (%d)", where, findings)
	}
	if !strings.Contains(md, "Plan a run on a smaller folder. |") {
		t.Errorf("the table row of the output-bound step does not carry the advice:\n%s", md)
	}
	// The limits section ends before the findings begin: its last bullet is the last sentence
	// of BoxScanLimits.
	section := md[limits:findings]
	if !strings.Contains(section, "- "+BoxScanLimits[len(BoxScanLimits)-1]+"\n") {
		t.Errorf("the limits section does not hold every sentence:\n%s", section)
	}
}

// TestBoxIsolationWordsMatchTheSetting pins the words of an isolation tier in report.md and on the
// run row to the option labels of the setting that chooses the floor (BX-7): "Hardware virtual
// machine" is what a person reads in Settings, never the stored value.
func TestBoxIsolationWordsMatchTheSetting(t *testing.T) {
	src := webSource(t, "src", "lib", "codeSecuritySettings.ts")
	m := regexp.MustCompile(`key: "security\.assessments\.box_min_isolation",[^}]*?optionLabels: \{([^}]*)\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("the web has no option labels for the weakest isolation a box may have")
	}
	for _, tier := range []string{"container", "userspace_kernel", "hw_vm"} {
		lm := regexp.MustCompile(tier + `: "([^"]+)"`).FindStringSubmatch(m[1])
		if lm == nil {
			t.Fatalf("the web has no label for %s", tier)
		}
		if got := BoxIsolationWords(tier); got != lm[1] {
			t.Errorf("%s: the web label is %q, BoxIsolationWords says %q", tier, lm[1], got)
		}
	}
	if got := BoxIsolationWords("vault"); got != "vault" {
		t.Errorf("a tier the table does not hold reads as the row said it, got %q", got)
	}
}

// TestBoxReportPostureUsesIsolationWords: report.md says "Hardware virtual machine", never "hw_vm".
func TestBoxReportPostureUsesIsolationWords(t *testing.T) {
	md := BoxReportMarkdown(BoxDoc{
		RunID: "run", Project: "demo", Files: 3, Bytes: 1024, BoxesDeleted: true,
		Posture: &BoxPostureRecord{Network: "none", Isolation: "hw_vm", Accepted: true},
		Steps:   []BoxStepResult{{Step: BoxSecrets, Status: BoxStatusNoneReported}},
	}, nil)
	if strings.Contains(md, "hw_vm") {
		t.Errorf("the report prints the stored isolation value:\n%s", md)
	}
	if !strings.Contains(md, "isolation Hardware virtual machine") {
		t.Errorf("the report does not say the isolation in the setting's words:\n%s", md)
	}
}
