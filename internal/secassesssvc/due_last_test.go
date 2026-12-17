package secassesssvc

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestLastPentests is the table of which run is "the last pen test" for the
// Due reminder: only a started, non-retest local pen test whose result was
// checked and kept counts, and when the newest run is not one of those the
// answer carries it beside the one that counts.
func TestLastPentests(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC).AddDate(0, 0, n) }
	pt := func(id string, at time.Time, mod func(*Run)) Run {
		r := Run{ID: id, Kind: string(secassess.PentestLocal), ProjectRootHash: "p1", Phase: PhaseStarted, CreatedAt: at, ConfirmedAt: at}
		if mod != nil {
			mod(&r)
		}
		return r
	}
	valid := func(r *Run) { r.Validation = &ValidationRecord{State: string(secassess.ValidationValid)} }
	partial := func(r *Run) { r.Validation = &ValidationRecord{State: string(secassess.ValidationPartial)} }
	invalid := func(r *Run) { r.Validation = &ValidationRecord{State: string(secassess.ValidationInvalid)} }
	retest := func(r *Run) { valid(r); r.RetestOf = "old" }
	imported := func(r *Run) { r.Import = &ImportRecord{Outcome: string(secassess.ImportDone)} }
	nofind := func(r *Run) { r.Import = &ImportRecord{Outcome: string(secassess.ImportNoFindings)} }
	importFailed := func(r *Run) { r.Import = &ImportRecord{Outcome: "failed"} }
	held := func(r *Run) { valid(r); r.Phase = PhaseHeld }
	other := func(r *Run) { valid(r); r.ProjectRootHash = "p2" }
	threat := func(r *Run) { valid(r); r.Kind = string(secassess.ThreatModel) }

	cases := []struct {
		name       string
		runs       []Run
		wantID     string // the run that counts ("" none)
		wantNewer  string // the newest run that does not count, when newer ("" none)
		wantPlanID string
	}{
		{"no runs", nil, "", "", ""},
		{"one checked run counts", []Run{pt("a", day(0), valid)}, "a", "", "a"},
		{"a partial result counts", []Run{pt("a", day(0), partial)}, "a", "", "a"},
		{"a run stopped after seconds (no result) does not count", []Run{pt("a", day(0), nil)}, "", "a", "a"},
		{"a refused result does not count", []Run{pt("a", day(0), invalid)}, "", "a", "a"},
		{"an older checked run stays the last when the newest has no result", []Run{pt("old", day(0), valid), pt("new", day(30), nil)}, "old", "new", "old"},
		{"an older checked run stays the last when the newest was refused", []Run{pt("old", day(0), valid), pt("new", day(30), invalid)}, "old", "new", "old"},
		{"a newer checked run is the last and says nothing", []Run{pt("old", day(0), nil), pt("new", day(30), valid)}, "new", "", "new"},
		{"an unusable run older than the counted one says nothing", []Run{pt("early", day(0), nil), pt("good", day(30), valid)}, "good", "", "good"},
		{"a retest is not a pen test, newer or not", []Run{pt("a", day(0), valid), pt("r", day(30), retest)}, "a", "", "a"},
		{"a retest alone is nothing", []Run{pt("r", day(30), retest)}, "", "", ""},
		{"an imported record from before the model contracts counts", []Run{pt("a", day(0), imported)}, "a", "", "a"},
		{"an import that found nothing counts", []Run{pt("a", day(0), nofind)}, "a", "", "a"},
		{"a failed import does not count", []Run{pt("a", day(0), importFailed)}, "", "a", "a"},
		{"a held run never started", []Run{pt("h", day(0), held)}, "", "", ""},
		{"another project's run is not this one's", []Run{pt("o", day(0), other)}, "", "", ""},
		{"a threat model is not a pen test", []Run{pt("t", day(0), threat)}, "", "", ""},
		{"the latest of several counted runs", []Run{pt("a", day(0), valid), pt("c", day(20), valid), pt("b", day(10), valid)}, "c", "", "c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := LastPentests(tc.runs, "p1")
			if (got.Run.ID != tc.wantID) || got.Has != (tc.wantID != "") {
				t.Fatalf("counted = %q (has %v), want %q", got.Run.ID, got.Has, tc.wantID)
			}
			if got.Newer.ID != tc.wantNewer || got.HasNewer != (tc.wantNewer != "") {
				t.Fatalf("newer = %q (has %v), want %q", got.Newer.ID, got.HasNewer, tc.wantNewer)
			}
			if plan, ok := got.PlanRun(); plan.ID != tc.wantPlanID || ok != (tc.wantPlanID != "") {
				t.Fatalf("plan run = %q (%v), want %q", plan.ID, ok, tc.wantPlanID)
			}
			if got.Has && !got.At.Equal(RunStart(got.Run)) {
				t.Errorf("at = %v, want the run's start %v", got.At, RunStart(got.Run))
			}
		})
	}
	// The projects listed are the ones with a pen test of any outcome, not retests.
	list := ProjectsWithPentest([]Run{pt("a", day(0), nil), pt("r", day(1), retest), pt("o", day(2), other), threat0(pt("t", day(3), nil))})
	if len(list) != 2 || list[0] != "p1" || list[1] != "p2" {
		t.Errorf("projects = %v, want [p1 p2]", list)
	}
}

func threat0(r Run) Run { r.Kind = string(secassess.ThreatModel); r.ProjectRootHash = "p3"; return r }
