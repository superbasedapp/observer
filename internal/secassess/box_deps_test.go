package secassess

import (
	"slices"
	"strings"
	"testing"
)

// The dependency and infrastructure steps sit in the step table in the order a run
// reads them, are not default steps, and need the box.
func TestBoxStepTableHasTheDependencyAndInfrastructureSteps(t *testing.T) {
	var ids []string
	for _, r := range BoxSteps() {
		ids = append(ids, string(r.ID))
	}
	if want := []string{"sast", "sca", "iac", "secrets"}; !slices.Equal(ids[:4], want) {
		t.Fatalf("the first steps are %v, want %v", ids, want)
	}
	for _, id := range []string{"sca", "iac"} {
		r, ok := BoxStepByID(id)
		if !ok || r.Default || !r.NeedsBox || r.Where != BoxInScanBox || r.Engine == "" || r.Words == "" {
			t.Errorf("step %s = %+v", id, r)
		}
	}
	if d := BoxDefaultSteps(); !slices.Equal(d, []string{"sast", "secrets"}) {
		t.Errorf("a run that names no steps runs %v, want sast and secrets", d)
	}
}

// Every in-box step has a per-run sample the box must flag, in its own file, so a program
// that returned nothing is never read as one that found nothing.
func TestBoxCanaryForTheDependencyAndInfrastructureSteps(t *testing.T) {
	const nonce = "0123456789abcdef"
	for _, tc := range []struct {
		step BoxStep
		file string
		rule string
	}{
		{BoxSCA, "requirements.txt", "GHSA-anything"},
		{BoxIaC, "Dockerfile", "DS-0002"},
		{BoxSAST, "probe.py", "python.eval-request-input"},
	} {
		c, ok := BoxCanaryFor(tc.step, nonce)
		if !ok || !strings.HasSuffix(c.File, "/"+tc.file) || !strings.Contains(c.File, nonce) || len(c.Content) == 0 {
			t.Fatalf("%s canary = %+v ok=%v", tc.step, c, ok)
		}
		if !c.Hit(c.File, tc.rule) || c.Hit(c.File+"x", tc.rule) {
			t.Errorf("%s: the sample must be flagged by %q in its own file only", tc.step, tc.rule)
		}
	}
	if _, ok := BoxCanaryFor(BoxSecrets, nonce); ok {
		t.Error("the secrets step runs on this machine and plants no sample in a box")
	}
	if _, ok := BoxCanaryFor(BoxSCA, "xyz"); ok {
		t.Error("a nonce that is not lowercase hex gives no sample")
	}
}

// A dependency step whose vulnerability data is missing says so by its closed code, and a
// run that selected only it is refused with that reason; with another step it is skipped.
func TestBoxEligibleSkipsADependencyStepWithNoData(t *testing.T) {
	f := boxFacts()
	f.Engines[BoxSCA] = BoxEngineFact{Code: "database_missing", Reason: "The vulnerability data is not installed on this machine."}
	g := BoxEligible(f, BoxRequest{Steps: []string{"sast", "sca"}}, false)
	if !g.OK || !slices.Equal(g.Run, []BoxStep{BoxSAST}) || len(g.Skipped) != 1 || g.Skipped[0].Step != BoxSCA || g.Skipped[0].Code != "database_missing" {
		t.Fatalf("gate = %+v", g)
	}
	g = BoxEligible(f, BoxRequest{Steps: []string{"sca"}}, false)
	if g.OK || g.Rule != "B6" || g.Code != BoxRefusalNoSteps || !strings.Contains(g.Reason, "vulnerability data") {
		t.Fatalf("a run of only the dependency step: %+v", g)
	}
	if w := BoxReasonWords("database_missing"); !strings.Contains(w, "vulnerability data") {
		t.Errorf("the reason words = %q", w)
	}
}

// With the dependency step the consent says the program and the public data go to the box too;
// without it the line is absent.
func TestBoxConsentNamesTheDependencyData(t *testing.T) {
	f := boxFacts()
	f.Engines[BoxSCA] = BoxEngineFact{Available: true}
	f.ManifestCount, f.ManifestBytes = 4, 2048
	with := BoxEligible(f, BoxRequest{Steps: []string{"sast", "sca"}}, false)
	without := BoxEligible(f, BoxRequest{Steps: []string{"sast"}}, false)
	if !with.OK || !without.OK {
		t.Fatalf("gates: %+v %+v", with, without)
	}
	join := func(g BoxGate) string { return strings.Join(BoxConsentLines(g, f, "demo"), "\n") }
	if !strings.Contains(join(with), "vulnerability data") || strings.Contains(join(without), "vulnerability data") {
		t.Errorf("consent with the dependency step:\n%s\nwithout:\n%s", join(with), join(without))
	}
}

// The sentence about what is not part of the run names only the steps the run lacks.
func TestBoxLimitsForNamesOnlyWhatTheRunLacks(t *testing.T) {
	notPart := func(l []string) string {
		for _, s := range l {
			if strings.HasSuffix(s, "not part of this run.") {
				return s
			}
		}
		return ""
	}
	if s := notPart(BoxLimitsFor(nil)); !strings.HasPrefix(s, "Dependencies, infrastructure code, tests, a scan of the running app and a model review are") {
		t.Errorf("a default run: %q", s)
	}
	s := notPart(BoxLimitsFor([]BoxStep{BoxSAST, BoxSCA, BoxIaC}))
	if strings.Contains(s, "ependencies") || strings.Contains(s, "infrastructure") || !strings.Contains(s, "Tests, a scan of the running app and a model review are") {
		t.Errorf("a run with both scans: %q", s)
	}
	if !slices.Equal(BoxLimitsFor(nil), BoxScanLimits) {
		t.Error("BoxScanLimits is the limits of a run with no optional step")
	}
	if len(BoxLimitsFor(nil)) != 7 {
		t.Errorf("a default run has %d limits, want 7", len(BoxLimitsFor(nil)))
	}
}
