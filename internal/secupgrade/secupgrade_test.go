package secupgrade

import "testing"

func ran(phase, kind string, exit int) Outcome {
	return Outcome{Phase: phase, Kind: kind, Ran: true, ExitCode: exit}
}

// TestClassify walks the result rows on the outcomes that decide them: a
// test that fails once and passes when rerun is not "broke", a failure that
// was there before is not blamed on the upgrade, and a project with no test
// step proves nothing.
func TestClassify(t *testing.T) {
	ok := []Outcome{
		ran(PhaseBefore, KindInstall, 0), ran(PhaseBefore, KindBuild, 0), ran(PhaseBefore, KindTest, 0),
		ran(PhaseApply, KindReset, 0), ran(PhaseApply, KindApply, 0),
		ran(PhaseAfter, KindInstall, 0), ran(PhaseAfter, KindBuild, 0), ran(PhaseAfter, KindTest, 0),
	}
	with := func(i int, o Outcome) []Outcome {
		s := append([]Outcome(nil), ok...)
		s[i] = o
		return s
	}
	flaky := ran(PhaseAfter, KindTest, 1)
	flaky.Rerun, flaky.RerunPassed = true, true
	broke := ran(PhaseAfter, KindTest, 1)
	broke.Rerun = true
	cases := []struct {
		name     string
		setupErr string
		steps    []Outcome
		want     string
		kind     string
	}{
		{"same", "", ok, ResultSame, ""},
		{"flaky test rerun passes", "", with(7, flaky), ResultSame, ""},
		{"test broke after", "", with(7, broke), ResultBroke, KindTest},
		{"build failing before", "", with(1, ran(PhaseBefore, KindBuild, 2)), ResultAlreadyFailing, KindBuild},
		{"apply failed", "", with(4, ran(PhaseApply, KindApply, 1)), ResultCouldNotRun, KindApply},
		{"install failed before", "", with(0, ran(PhaseBefore, KindInstall, 1)), ResultCouldNotRun, KindInstall},
		{"no tests", "", append(append([]Outcome(nil), ok[:2]...), ok[3:7]...), ResultNoTests, ""},
		{"sandbox did not start", "bwrap is not installed", nil, ResultCouldNotRun, ""},
		{"commit failed: the change left the files as they were", "", append(append([]Outcome(nil), ok...), ran(PhaseCommit, KindCommit, 1)), ResultCouldNotRun, KindCommit},
	}
	for _, c := range cases {
		v := Classify(c.setupErr, c.steps)
		if v.Code != c.want || v.FailedKind != c.kind {
			t.Errorf("%s: got %s (%s, failed %q), want %s (failed %q)", c.name, v.Code, v.Reason, v.FailedKind, c.want, c.kind)
		}
		if v.Words != ResultWords[c.want] {
			t.Errorf("%s: words %q", c.name, v.Words)
		}
	}
}

// TestOffer: a package pulled in by others is offered as indirect for npm,
// and its plan holds no version change until a choice; poetry is not
// offered yet. A direct one gets the plan's manager and folder.
func TestOffer(t *testing.T) {
	f := Finding{Ecosystem: "npm", Name: "minimist", Version: "1.2.5", Suggested: "1.2.6", Relationship: "transitive", IntroducedBy: []string{"mkdirp"}, RelPath: "web/package-lock.json"}
	o := OfferFor(f, Facts{})
	if !o.Offered || !o.Indirect {
		t.Fatalf("a transitive npm package: %+v", o)
	}
	p, err := PlanFor(f, Facts{}, o)
	if err != nil || p.Apply != "" {
		t.Fatalf("an indirect plan holds a version change before a choice: %+v %v", p, err)
	}
	py := Finding{Ecosystem: "PyPI", Name: "idna", Version: "2.0", Suggested: "3.7", Relationship: "transitive", RelPath: "poetry.lock"}
	if o := OfferFor(py, Facts{}); o.Offered {
		t.Fatalf("a transitive poetry package was offered: %+v", o)
	}
	f.Relationship = "direct"
	o = OfferFor(f, Facts{})
	if !o.Offered || o.Indirect || o.Manager != ManagerNPM || o.Subdir != "web" {
		t.Fatalf("direct npm package: %+v", o)
	}
}
