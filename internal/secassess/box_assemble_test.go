package secassess

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testNonce = "0123456789abcdef"

func sastRaw(findings ...BoxFinding) BoxStepRaw {
	spec, _ := BoxCanaryFor(BoxSAST, testNonce)
	findings = append(findings, BoxFinding{RuleID: spec.RuleIDs[0], Path: spec.File, Level: "error", Line: 5})
	return BoxStepRaw{Step: BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "Opengrep", Findings: findings}
}

func boxTestFinding(i int) BoxFinding {
	return BoxFinding{RuleID: fmt.Sprintf("rule.%d", i%7), Path: fmt.Sprintf("src/f%d.py", i), Level: "warning", Line: i + 1, Message: "m"}
}

func TestBoxAssembleKeepsEveryFinding(t *testing.T) {
	var fs []BoxFinding
	for i := 0; i < 7000; i++ { // far over the fork's old cap of 2000
		fs = append(fs, boxTestFinding(i))
	}
	res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{sastRaw(fs...)}, Nonce: testNonce})
	r := res[0]
	if r.Status != BoxStatusFound || len(r.Findings) != 7000 || len(r.Dropped) != 0 {
		t.Fatalf("status=%s kept=%d dropped=%v", r.Status, len(r.Findings), r.Dropped)
	}
	doc := BoxDoc{RunID: "run", Steps: res}
	md := BoxReportMarkdown(doc, nil)
	for _, i := range []int{0, 1999, 2000, 6999} {
		if !strings.Contains(md, fmt.Sprintf("`src/f%d.py:%d`", i, i+1)) {
			t.Fatalf("finding %d missing from report.md", i)
		}
	}
	data, total, bad := BoxSARIF(res, nil)
	if total != 7000 || bad != 0 {
		t.Fatalf("sarif total=%d unwritable=%d", total, bad)
	}
	var log boxSarifLog
	if err := json.Unmarshal(data, &log); err != nil || len(log.Runs) != 1 || len(log.Runs[0].Results) != 7000 {
		t.Fatalf("sarif runs=%d err=%v", len(log.Runs), err)
	}
}

func TestBoxAssembleNeverClean(t *testing.T) {
	base := sastRaw(boxTestFinding(1))
	cases := []struct {
		name   string
		edit   func(*BoxStepRaw)
		status BoxStatus
		reason string
	}{
		{"counts", func(*BoxStepRaw) {}, BoxStatusFound, ""},
		{"engine self-test missing", func(r *BoxStepRaw) { r.EngineCanary = false }, BoxStatusUnknown, "engine_canary_missing"},
		{"daemon sample missing", func(r *BoxStepRaw) {
			spec, _ := BoxCanaryFor(BoxSAST, testNonce)
			out, _ := spec.Strip(r.Findings)
			r.Findings = out
		}, BoxStatusUnknown, "daemon_canary_missing"},
		{"engine failed", func(r *BoxStepRaw) { r.EngineOutcome, r.EngineReason = "failed", "engine_failed" }, BoxStatusUnknown, "engine_failed"},
		{"not run", func(r *BoxStepRaw) { r.Ran, r.NotRunReason = false, "upload_failed" }, BoxStatusNotRun, "upload_failed"},
		{"engine says clean but no sample came back", func(r *BoxStepRaw) {
			r.EngineOutcome = "clean"
			r.Findings = nil
		}, BoxStatusUnknown, "daemon_canary_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := base
			raw.Findings = append([]BoxFinding(nil), base.Findings...)
			tc.edit(&raw)
			r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
			if r.Status != tc.status || r.Reason != tc.reason {
				t.Fatalf("got %s/%s want %s/%s", r.Status, r.Reason, tc.status, tc.reason)
			}
			if r.Status != BoxStatusFound && len(r.Findings) != 0 {
				t.Fatal("a step that does not count keeps none of its findings")
			}
		})
	}
	t.Run("none reported only when both self-tests came back", func(t *testing.T) {
		raw := sastRaw()
		raw.EngineOutcome = "clean"
		r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
		if r.Status != BoxStatusNoneReported {
			t.Fatalf("got %s", r.Status)
		}
	})
}

// TestBoxAssembleOutputCapReadsAsItsOwnWords: a program stopped for printing more than its
// output bound reads "unknown" with its own sentence (not "it did not finish in time"), and
// lists no finding: whatever the step handed over is not used, and the report says so.
func TestBoxAssembleOutputCapReadsAsItsOwnWords(t *testing.T) {
	raw := sastRaw(boxTestFinding(1), boxTestFinding(2), boxTestFinding(3))
	raw.EngineOutcome, raw.EngineReason = "failed", BoxReasonOutputCap
	r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
	if r.Status != BoxStatusUnknown || r.Reason != BoxReasonOutputCap {
		t.Fatalf("got %s/%s, want unknown/output_cap", r.Status, r.Reason)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("a step stopped by the output bound lists %d findings, want none", len(r.Findings))
	}
	if r.Ignored == 0 {
		t.Errorf("the findings that were handed over are not counted as unused (Ignored = %d)", r.Ignored)
	}
	want := "unknown: the program printed more than 32 MiB, so none of its findings are listed here"
	if got := BoxStatusWords(r); got != want {
		t.Errorf("words = %q, want %q", got, want)
	}
	if strings.Contains(BoxStatusWords(r), "in time") {
		t.Error("the output bound reads as a time limit")
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: []BoxStepResult{r}}, nil)
	if !strings.Contains(md, "| "+want+". Plan a run on a smaller folder. |") {
		t.Errorf("the report's row does not carry the words and the advice:\n%s", md)
	}
	if adv := BoxStatusAdvice(r.Status, r.Reason); adv != "Plan a run on a smaller folder." {
		t.Errorf("advice = %q, want the smaller-folder sentence", adv)
	}
	if strings.Contains(BoxReasonWords(BoxReasonOutputCap), "smaller folder") {
		t.Error("the reason's words carry the advice: it is a sentence of its own")
	}
	data, total, _ := BoxSARIF([]BoxStepResult{r}, nil)
	if total != 0 {
		t.Errorf("findings.sarif holds %d results of a step that listed none (%d bytes)", total, len(data))
	}
	if m := rdBannedPattern(t).FindString(BoxReasonWords(BoxReasonOutputCap)); m != "" {
		t.Errorf("the output-bound sentence reads as a clearance (%q)", m)
	}
}

func TestBoxAssembleRefusesWhatTheFilesDoNotHave(t *testing.T) {
	raw := sastRaw(boxTestFinding(1), boxTestFinding(2), BoxFinding{RuleID: "", Path: "x.py"}, BoxFinding{RuleID: "r", Path: "/etc/passwd"}, BoxFinding{RuleID: "r", Path: "a/../b"})
	check := func(f BoxFinding) bool { return f.Path == "src/f1.py" }
	r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce, Check: check})[0]
	if len(r.Findings) != 1 || r.Dropped["reference_missing"] != 1 || r.Dropped["malformed"] != 3 {
		t.Fatalf("kept=%d dropped=%v", len(r.Findings), r.Dropped)
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: []BoxStepResult{r}}, nil)
	if !strings.Contains(md, "4 reported findings were not used") || !strings.Contains(md, "cited places the uploaded files do not have") {
		t.Fatalf("the report says what it refused:\n%s", md)
	}
}

func TestBoxAssembleCutMessageIsReported(t *testing.T) {
	long := boxTestFinding(1)
	long.Message = strings.Repeat("x", BoxMaxMessage+50)
	r := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{sastRaw(long, boxTestFinding(2))}, Nonce: testNonce})[0]
	if len(r.Findings) != 2 || r.CutMessages != 1 {
		t.Fatalf("kept=%d cut=%d", len(r.Findings), r.CutMessages)
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: []BoxStepResult{r}}, nil)
	if !strings.Contains(md, "1 finding messages were longer") {
		t.Fatalf("the report says a message was cut:\n%s", md)
	}
}

func TestBoxReportNamesTheProviderAndTheDelete(t *testing.T) {
	d := BoxDoc{
		RunID: "run", Project: "p", Provider: "Fake sandbox", Files: 3, Bytes: 2048, BoxesDeleted: true,
		Posture: &BoxPostureRecord{Network: "none", Isolation: "vault", Accepted: true},
	}
	md := BoxReportMarkdown(d, nil)
	for _, want := range []string{"a box on Fake sandbox", "network none and isolation vault", "only then were files copied", "Every box this run made was deleted"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
	d.BoxesDeleted, d.BoxLeftover = false, true
	if md := BoxReportMarkdown(d, nil); !strings.Contains(md, "was not reported deleted by the sandbox") || strings.Contains(md, "Every box this run made was deleted") {
		t.Fatalf("a leftover box is said plainly:\n%s", md)
	}
	d.Posture = &BoxPostureRecord{Network: "open", Code: BoxRefusalPostureNetwork, Reason: "wider than asked"}
	if md := BoxReportMarkdown(d, nil); !strings.Contains(md, "no file was copied into it") {
		t.Fatalf("a refused box says no file went in:\n%s", md)
	}
}

func TestBoxSARIFReportsAnUnwritableFindingInsteadOfSkippingIt(t *testing.T) {
	res := []BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Findings: []BoxFinding{boxTestFinding(1), {RuleID: "", Path: ""}}}}
	_, total, bad := BoxSARIF(res, nil)
	if total != 1 || bad != 1 {
		t.Fatalf("total=%d unwritable=%d", total, bad)
	}
}

func TestBoxCanaryOnlyForTheBoxStep(t *testing.T) {
	if _, ok := BoxCanaryFor(BoxSecrets, testNonce); ok {
		t.Fatal("the secrets step has no sample in a box")
	}
	if _, ok := BoxCanaryFor(BoxSAST, "short"); ok {
		t.Fatal("a short nonce gives no sample")
	}
}

// TestBoxCanaryHitIsTheOneTestForTheSampleComingBack: Hit (the test Flagged and the cmd layer's
// finding type share) is true for a finding in the sample's file from one of its rules, or any rule
// when the spec says "*", and for nothing else.
func TestBoxCanaryHitIsTheOneTestForTheSampleComingBack(t *testing.T) {
	spec, _ := BoxCanaryFor(BoxSAST, testNonce)
	wild := BoxCanarySpec{File: spec.File, RuleIDs: []string{"*"}}
	cases := []struct {
		name         string
		spec         BoxCanarySpec
		path, ruleID string
		want         bool
	}{
		{"the sample's file from its rule", spec, spec.File, "python.eval-request-input", true},
		{"the sample's file from another rule", spec, spec.File, "python.sql-string-concat", false},
		{"another file from the sample's rule", spec, "app/other.py", "python.eval-request-input", false},
		{"the sample's file from any rule under a wildcard", wild, spec.File, "python.sql-string-concat", true},
		{"another file under a wildcard", wild, "app/other.py", "python.sql-string-concat", false},
		{"a spec with no rules never matches", BoxCanarySpec{File: spec.File}, spec.File, "python.eval-request-input", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.spec.Hit(tc.path, tc.ruleID); got != tc.want {
				t.Fatalf("Hit(%q, %q) = %v, want %v", tc.path, tc.ruleID, got, tc.want)
			}
			if got := tc.spec.Flagged([]BoxFinding{{Path: tc.path, RuleID: tc.ruleID}}); got != tc.want {
				t.Fatalf("Flagged of the same finding = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBoxReasonWordsEveryEmittedCodeHasASentence: each closed code the cmd layer's
// run can put on a step has its own sentence, never the fallback of the code with
// its underscores taken out.
func TestBoxReasonWordsEveryEmittedCodeHasASentence(t *testing.T) {
	codes := []string{
		"engine_canary_missing", "daemon_canary_missing", "engine_failed", "engine_unknown", "not_installed",
		"driver_unverified", BoxReasonPartial, BoxReasonOutputCap, "output_missing", "timeout", "budget_exceeded", "cancelled",
		"daemon_stopped", "box_failed", "upload_failed", "scope_changed", "not_selected", "scan_incomplete",
		"posture_refused", BoxRefusalPostureNetwork, BoxRefusalPostureHosts, BoxRefusalPostureIso, BoxRefusalPostureUnknown,
	}
	for _, c := range codes {
		if got := BoxReasonWords(c); got == "" || got == strings.ReplaceAll(c, "_", " ") {
			t.Errorf("BoxReasonWords(%q) = %q, want a sentence of its own", c, got)
		}
	}
}
