package secassess

import (
	"strings"
	"testing"
)

// closeGood is the facts of a close that is offered: the finding has an open
// row, the latest replay ran and checks out, the attack did not hold and was
// answered, the control answered as logged, nothing is hidden, and the audit
// was clean.
func closeGood() CloseFacts {
	return CloseFacts{
		Audit: AuditNoChange, Tracked: true, Status: "open", ReplayAfterSighting: true,
		Latest: &ReplayView{
			ID: "rp-1", Finding: "PT-01", State: ReplayStateReplayed, Chain: ReplayChainView{Intact: true},
			Verdict: &ReplayVerdict{AttackAnswered: true, ControlWorks: true},
		},
	}
}

// TestCloseRules is one case per row of the table: each case spoils exactly
// one condition of a close that would be offered, so a row that stopped
// firing, or fired out of order, fails by name. A case that spoils two says
// which row wins.
func TestCloseRules(t *testing.T) {
	cases := []struct {
		name  string
		spoil func(*CloseFacts)
		want  string
	}{
		{"run is not a pen test an agent did", func(f *CloseFacts) { f.RunRefusal = &ReplayRefusal{Code: ReplayRunNotReplayable} }, CloseRunNotReplayable},
		{"finding has no row", func(f *CloseFacts) { f.Tracked = false }, CloseNotTracked},
		{"stored request hides a credential", func(f *CloseFacts) { f.HiddenCredential = true }, CloseHiddenCredential},
		{"audit found a change", func(f *CloseFacts) { f.Audit = AuditChanged }, CloseAuditNotClean},
		{"audit was off", func(f *CloseFacts) { f.Audit = AuditOff }, CloseAuditNotClean},
		{"audit was partly done", func(f *CloseFacts) { f.Audit = AuditPartial }, CloseAuditNotClean},
		{"audit could not be done", func(f *CloseFacts) { f.Audit = AuditUnchecked }, CloseAuditNotClean},
		{"audit never ran", func(f *CloseFacts) { f.Audit = "" }, CloseAuditNotClean},
		{"no replay", func(f *CloseFacts) { f.Latest = nil }, CloseNoReplay},
		{"record state is tampered", func(f *CloseFacts) { f.Latest.State = ReplayStateTampered }, CloseRecordTampered},
		{"chain is not intact", func(f *CloseFacts) { f.Latest.Chain.Intact = false }, CloseRecordTampered},
		{"replay did not run", func(f *CloseFacts) { f.Latest.State = ReplayStateNotReplayed }, CloseReplayNotDone},
		{"replay is still running", func(f *CloseFacts) { f.Latest.State = ReplayStateRunning }, CloseReplayNotDone},
		{"replay has no verdict", func(f *CloseFacts) { f.Latest.Verdict = nil }, CloseReplayNotDone},
		{"a later test found the finding after the replay", func(f *CloseFacts) { f.ReplayAfterSighting = false }, CloseReplayStale},
		{"attack still works", func(f *CloseFacts) { f.Latest.Verdict.AttackHeld = true }, CloseAttackStillWorks},
		{"a setup step did not answer as logged", func(f *CloseFacts) { f.Latest.SetupCount, f.Latest.Verdict.SetupWorks = 1, false }, CloseSetupFailed},
		{"attack was not answered", func(f *CloseFacts) { f.Latest.Verdict.AttackAnswered = false }, CloseAttackNoAnswer},
		{"control does not answer as logged", func(f *CloseFacts) { f.Latest.Verdict.ControlWorks = false }, CloseControlFails},
		{"row is already closed", func(f *CloseFacts) { f.Status = "not_reproduced" }, CloseNotOpen},
		{"row is accepted", func(f *CloseFacts) { f.Status = "accepted_risk" }, CloseNotOpen},
		// Two spoiled conditions: the earlier row decides.
		{"no row and no replay", func(f *CloseFacts) { f.Tracked, f.Latest = false, nil }, CloseNotTracked},
		{"hidden credential and attack holds", func(f *CloseFacts) { f.HiddenCredential, f.Latest.Verdict.AttackHeld = true, true }, CloseHiddenCredential},
		{"attack holds and control fails", func(f *CloseFacts) { f.Latest.Verdict.AttackHeld, f.Latest.Verdict.ControlWorks = true, false }, CloseAttackStillWorks},
		{"setup failed and the attack was not answered", func(f *CloseFacts) {
			f.Latest.SetupCount, f.Latest.Verdict.SetupWorks, f.Latest.Verdict.AttackAnswered = 1, false, false
		}, CloseSetupFailed},
		{"attack holds and setup failed", func(f *CloseFacts) {
			f.Latest.SetupCount, f.Latest.Verdict.SetupWorks, f.Latest.Verdict.AttackHeld = 1, false, true
		}, CloseAttackStillWorks},
		{"tampered and attack holds", func(f *CloseFacts) { f.Latest.State, f.Latest.Verdict.AttackHeld = ReplayStateTampered, true }, CloseRecordTampered},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := closeGood()
			c.spoil(&f)
			d := DecideClose(f)
			if d.Allowed || d.Code != c.want || d.Words == "" {
				t.Fatalf("decision %+v, want refusal %q with words", d, c.want)
			}
			low := strings.ToLower(d.Words)
			for _, bad := range []string{"verified", "confirmed", "fixed"} {
				if strings.Contains(low, bad) {
					t.Errorf("the words use %q: %q", bad, d.Words)
				}
			}
		})
	}
	if d := DecideClose(closeGood()); !d.Allowed || d.Code != "" || d.Words != "" {
		t.Fatalf("good facts: %+v, want allowed", d)
	}
	// A replay that sent setup steps is offered a close once each answered as
	// logged; one with no setup step never reads the field.
	withSetup := closeGood()
	withSetup.Latest.SetupCount, withSetup.Latest.Verdict.SetupWorks = 2, true
	if d := DecideClose(withSetup); !d.Allowed {
		t.Fatalf("a replay whose setup steps answered as logged: %+v, want allowed", d)
	}
	if m := rdBannedPattern(t).FindString(DecideClose(func() CloseFacts {
		f := closeGood()
		f.Latest.SetupCount, f.Latest.Verdict.SetupWorks = 1, false
		return f
	}()).Words); m != "" {
		t.Errorf("the setup refusal uses the banned word %q", m)
	}
	// Facts that were not read refuse: the zero value is never offered.
	if d := DecideClose(CloseFacts{}); d.Allowed {
		t.Fatalf("the zero facts were offered: %+v", d)
	}
}

// TestCloseRulesCoverEveryCode: every code the table can answer is in a case
// above, and no two rows share one.
func TestCloseRulesCoverEveryCode(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range closeRules {
		if r.code == "" || seen[r.code] {
			t.Errorf("row code %q is empty or repeated", r.code)
		}
		seen[r.code] = true
	}
	if len(closeRules) != 23 {
		t.Errorf("%d rows: a new row needs a case in TestCloseRules or TestCloseRerunRules", len(closeRules))
	}
}

func TestLatestReplay(t *testing.T) {
	views := []ReplayView{{ID: "r1", Finding: "PT-01"}, {ID: "r2", Finding: "PT-02"}, {ID: "r3", Finding: "PT-01"}}
	if got := LatestReplay(views, "PT-01"); got == nil || got.ID != "r3" {
		t.Fatalf("latest of PT-01 = %+v, want r3", got)
	}
	if got := LatestReplay(views, "PT-09"); got != nil {
		t.Fatalf("latest of PT-09 = %+v, want none", got)
	}
}

// closeRerunGood is the facts of a close from a newer test that is offered: the
// finding has an open row, the run that found it kept which check found it, a
// newer test of the same file and address finished after it was last seen, made
// the check with every account and the same record, and it came out clear.
func closeRerunGood() CloseFacts {
	return CloseFacts{
		Basis: CloseBasisRerun, Tracked: true, Status: "open",
		Rerun: &RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: "2026-12-16T09:00:00Z", State: RerunClear, SameRecord: true},
	}
}

// TestCloseRerunRules is one case per row of the close from a newer test, the
// way TestCloseRules is for a replay: each spoils exactly one condition, and a
// case that spoils two says which row wins. A check that was not made, was
// skipped, does not apply, or whose operation is missing never closes anything.
func TestCloseRerunRules(t *testing.T) {
	cases := []struct {
		name  string
		spoil func(*CloseFacts)
		want  string
	}{
		{"finding has no row", func(f *CloseFacts) { f.Tracked = false }, CloseNotTracked},
		{"the run is refused", func(f *CloseFacts) { f.RunRefusal = &ReplayRefusal{Code: ReplayRunNotReplayable} }, CloseRunNotReplayable},
		{"the run did not keep which check found it", func(f *CloseFacts) { f.Rerun.Known = false }, CloseRerunCheckUnknown},
		{"no facts about a newer test at all", func(f *CloseFacts) { f.Rerun = nil }, CloseRerunCheckUnknown},
		{"no newer test", func(f *CloseFacts) { f.Rerun.Newer = false }, CloseRerunNoNewer},
		{"the newer test has no row for the operation", func(f *CloseFacts) { f.Rerun.Missing, f.Rerun.State = true, "" }, CloseRerunCheckMissing},
		{"the newer test lacked an account", func(f *CloseFacts) { f.Rerun.Lacking = "account b" }, CloseRerunNeedsAccount},
		{"the newer test used another record", func(f *CloseFacts) { f.Rerun.SameRecord = false }, CloseRerunRecordChanged},
		{"the newer test found it again", func(f *CloseFacts) { f.Rerun.State = RerunFound }, CloseRerunFound},
		{"the newer test could not make the check", func(f *CloseFacts) { f.Rerun.State, f.Rerun.Words = RerunNotChecked, "Add account b." }, CloseRerunNotChecked},
		{"the newer test skipped the call", func(f *CloseFacts) { f.Rerun.State = RerunSkipped }, CloseRerunSkipped},
		{"the newer test says the check does not apply", func(f *CloseFacts) { f.Rerun.State = RerunNotApplicable }, CloseRerunNotApplicable},
		{"a state nobody knows", func(f *CloseFacts) { f.Rerun.State = "who knows" }, CloseRerunNotClear},
		{"no state", func(f *CloseFacts) { f.Rerun.State = "" }, CloseRerunNotClear},
		{"row is already closed", func(f *CloseFacts) { f.Status = "not_reproduced" }, CloseNotOpen},
		{"row is accepted", func(f *CloseFacts) { f.Status = "accepted_risk" }, CloseNotOpen},
		// Two spoiled conditions: the earlier row decides.
		{"unknown check and no newer test", func(f *CloseFacts) { f.Rerun.Known, f.Rerun.Newer = false, false }, CloseRerunCheckUnknown},
		{"no newer test and a closed row", func(f *CloseFacts) { f.Rerun.Newer, f.Status = false, "not_reproduced" }, CloseRerunNoNewer},
		{"missing row and a lacking account", func(f *CloseFacts) { f.Rerun.Missing, f.Rerun.Lacking = true, "account a" }, CloseRerunCheckMissing},
		{"lacking account and another record", func(f *CloseFacts) { f.Rerun.Lacking, f.Rerun.SameRecord = "account a", false }, CloseRerunNeedsAccount},
		{"another record and found", func(f *CloseFacts) { f.Rerun.SameRecord, f.Rerun.State = false, RerunFound }, CloseRerunRecordChanged},
		{"found and a row not open", func(f *CloseFacts) { f.Rerun.State, f.Status = RerunFound, "accepted_risk" }, CloseRerunFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := closeRerunGood()
			c.spoil(&f)
			d := DecideClose(f)
			if d.Allowed || d.Code != c.want || d.Words == "" {
				t.Fatalf("decision %+v, want refusal %q with words", d, c.want)
			}
			low := strings.ToLower(d.Words)
			for _, bad := range []string{"verified", "confirmed", "fixed", "agent", "replay "} {
				if strings.Contains(low, bad) {
					t.Errorf("the words use %q: %q", bad, d.Words)
				}
			}
		})
	}
	if d := DecideClose(closeRerunGood()); !d.Allowed || d.Code != "" || d.Words != "" {
		t.Fatalf("good facts: %+v, want allowed", d)
	}
	// The replay rows do not read a close from a newer test: no audit verdict and no
	// replay are needed, and the rerun rows do not read a close from a replay.
	f := closeRerunGood()
	f.Audit, f.Latest, f.HiddenCredential, f.ReplayAfterSighting = AuditChanged, nil, true, false
	if d := DecideClose(f); !d.Allowed {
		t.Errorf("a replay's conditions refused a close from a newer test: %+v", d)
	}
	g := closeGood()
	g.Rerun = &RerunFacts{}
	if d := DecideClose(g); !d.Allowed {
		t.Errorf("a newer test's conditions refused a close from a replay: %+v", d)
	}
	if d := DecideClose(CloseFacts{Basis: CloseBasisRerun}); d.Allowed {
		t.Errorf("the zero facts of a newer test were offered: %+v", d)
	}
}

// TestCloseRerunStatesAreTheCheckStates: the states this table reads are the five
// a check can end in, written the same.
func TestCloseRerunStatesAreTheCheckStates(t *testing.T) {
	got := []string{RerunFound, RerunClear, RerunNotChecked, RerunSkipped, RerunNotApplicable}
	want := []string{"found", "clear", "not_checked", "skipped", "not_applicable"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("state %d is %q, want %q", i, got[i], want[i])
		}
	}
}
