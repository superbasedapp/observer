package secassess

import (
	"strings"
	"testing"
	"time"
)

// TestBoxWordsReadAsNoClearance: no sentence the box assessment builds reads as a
// clearance (the shared list of testdata/clearance_words.json, depth plan section
// 13, limit 3). A scan that reports nothing is not a result with nothing in it, so
// the words never say clean, safe, passed or confirmed, for a step, a box or a run.
func TestBoxWordsReadAsNoClearance(t *testing.T) {
	banned := rdBannedPattern(t)
	var texts []string
	add := func(s ...string) { texts = append(texts, s...) }

	row := fitRow("zz-fake")
	facts := boxFacts()
	facts.Rows = []BoxRowFacts{row}
	req := BoxRequest{Steps: []string{string(BoxSAST), string(BoxSecrets)}, Consent: true, Confirm: "scope-1"}
	gate := BoxEligible(facts, req, true)
	if !gate.OK {
		t.Fatalf("the sample plan was refused: %+v", gate)
	}
	add(BoxConsentLines(gate, facts, "demo")...)
	add(BoxOffWords())
	for _, why := range []string{"", StopCancelled, StopDaemonStopped, BoxStopBoxFailed, BoxStopPostureRefused} {
		add(BoxStopWords(why))
	}
	for _, c := range []string{
		"engine_canary_missing", "daemon_canary_missing", "engine_failed", "engine_unknown", "not_installed", "driver_unverified",
		BoxReasonPartial, BoxReasonOutputCap, "output_missing", "timeout", "budget_exceeded", "cancelled", "daemon_stopped", "box_failed", "upload_failed",
		"scope_changed", "not_selected", "scan_incomplete", "posture_refused", BoxRefusalPostureNetwork, BoxRefusalPostureHosts,
		BoxRefusalPostureIso, BoxRefusalPostureUnknown,
	} {
		add(BoxReasonWords(c))
	}
	for _, st := range []BoxStatus{BoxStatusFound, BoxStatusNoneReported, BoxStatusUnknown, BoxStatusNotRun} {
		add(BoxStatusWordsCount(st, "timeout", 3))
		add(BoxStatusWordsCover(st, "scan_incomplete", 3, 9, 12))
	}
	add(BoxScanLimits...)
	if k, ok := KindByID(string(BoxAssessment)); ok {
		add(k.Title, k.Summary, k.Mode, k.Note)
		add(k.Boundary...)
	}
	for _, s := range BoxSteps() {
		add(s.Title, s.Words)
	}
	for _, card := range []BoxHeld{BoxHeldCard(BoxHeldInput{Gate: gate, Facts: facts, Project: "demo"})} {
		add(card.What)
		for _, r := range card.Rows {
			add(r.Label, r.Value)
		}
	}
	// A refused plan's sentences.
	for _, edit := range []func(*BoxRowFacts){
		func(f *BoxRowFacts) { f.Remote = false }, func(f *BoxRowFacts) { f.Exec = false }, func(f *BoxRowFacts) { f.Upload = false },
		func(f *BoxRowFacts) { f.NetNone = false }, func(f *BoxRowFacts) { f.NetReadBack = false },
		func(f *BoxRowFacts) { f.IsoReadBack = false }, func(f *BoxRowFacts) { f.Connected = false },
	} {
		r := fitRow("zz-fake")
		edit(&r)
		_, _, why := BoxEligibleRow(r)
		add(why)
	}
	// The report, for a run that found, one that reported nothing, one that was
	// refused and one that left a box.
	now := time.Now()
	base := BoxDoc{
		RunID: "run", Project: "demo", Provider: "Fake sandbox", Files: 3, Bytes: 2048, Started: now, Ended: now, BoxesDeleted: true,
		Posture: &BoxPostureRecord{Network: "none", Isolation: "vault", Accepted: true},
	}
	found := BoxStepResult{Step: BoxSAST, Status: BoxStatusFound, Findings: []BoxFinding{boxTestFinding(1)}}
	none := BoxStepResult{Step: BoxSecrets, Status: BoxStatusNoneReported, Files: 2, FilesGiven: 3, Skipped: map[string]int{BoxSkipBinary: 1}}
	unk := BoxStepResult{Step: BoxSAST, Status: BoxStatusUnknown, Reason: "engine_canary_missing"}
	d1, d2, d3, d4 := base, base, base, base
	d1.Steps = []BoxStepResult{found, none}
	d2.Steps = []BoxStepResult{none, unk}
	d3.StopWhy, d3.Posture = BoxStopPostureRefused, &BoxPostureRecord{Network: "open", Code: BoxRefusalPostureNetwork, Reason: "wider than asked"}
	d3.Steps = []BoxStepResult{{Step: BoxSAST, Status: BoxStatusNotRun, Reason: "posture_refused"}}
	d4.BoxesDeleted, d4.BoxLeftover, d4.Interrupted, d4.Steps = false, true, true, []BoxStepResult{none}
	// A run whose repository had files that were not unpacked: the report, and every
	// sentence of that part, read as no clearance either.
	d5 := base
	u := NewBoxUnscanned(900, []BoxUnscannedFile{{Name: "a\\b", Why: BoxUnscannedBackslash}})
	d5.Unscanned, d5.Steps = &u, []BoxStepResult{found, none}
	BoxNoteUnscanned(d5.Steps, d5.Unscanned)
	for _, why := range []string{BoxUnscannedControl, BoxUnscannedBackslash, BoxUnscannedTooLong, BoxUnscannedUnsafe, "future_reason"} {
		add(BoxUnscannedWhy(why))
	}
	add(BoxUnscannedWords(u), BoxUnscannedWords(BoxUnscanned{Total: 1}), BoxUnscannedListNote(u), BoxUnscannedStepNote(1), BoxUnscannedStepNote(5))
	add(BoxUnscannedSARIFText(u), BoxUnscannedSARIFText(BoxUnscanned{Total: 1}), BoxUnscannedSARIFText(threeUnscanned()), BoxUnscannedListNote(BoxUnscanned{Total: 5}))
	for _, d := range []BoxDoc{d1, d2, d3, d4, d5} {
		md := BoxReportMarkdown(d, nil)
		// The finding's own text is the scanner's, not ours: screen the report with the
		// finding lines removed.
		var keep []string
		for _, l := range strings.Split(md, "\n") {
			if strings.Contains(l, "src/f1.py") {
				continue
			}
			keep = append(keep, l)
		}
		add(strings.Join(keep, "\n"))
	}
	if len(texts) < 40 {
		t.Fatalf("screened only %d strings: the pin has drifted from the box's words", len(texts))
	}
	for _, s := range texts {
		if m := banned.FindString(s); m != "" {
			t.Errorf("%q reads as a clearance (%q)", s, m)
		}
	}
}
