package secreach

import (
	"strings"
	"testing"
)

// TestAffectedNeverLowers: a function-list answer only ever raises a
// finding. Whatever the base tier and whatever the matcher answered, the
// result ranks at least as high as the base, is never "not called", and
// "imported, no call found" never reads as not affected. A run carries no
// status, so it cannot close or hide a finding either: the tier is all it
// changes.
func TestAffectedNeverLowers(t *testing.T) {
	q := SymbolQuery{Module: "tar", Version: "6.1.0", IDs: []string{"GHSA-x"}, Paths: []string{"package-lock.json"}, PathsKnown: true}
	rec := func(v SymbolVerdict, tests bool, reason Reason) SymbolRecord {
		return SymbolRecord{
			ID: "GHSA-x", Module: "tar", Version: "6.1.0", Verdict: v, Symbol: "tar.extract",
			At: "app.js:2", In: "main", TestsOnly: tests, Reason: reason, Looked: []string{"extract", "x"},
			Credit: "GitHub Advisory Database (CC-BY-4.0)",
		}
	}
	answers := []struct {
		name  string
		rec   SymbolRecord
		label string
	}{
		{"called", rec(VerdictCalled, false, ""), "your app calls this: tar.extract at app.js:2, in main"},
		{"called from tests", rec(VerdictCalled, true, ""), "tar.extract at app.js:2"},
		{"no call found", rec(VerdictNoCallFound, false, ""), "no call found"},
		{"no call found, tests", rec(VerdictNoCallFound, true, ""), "no call found"},
		{"stale", rec(VerdictUnknown, false, ReasonListStale), "function list not checked: the advisory changed"},
		{"no useful list", rec(VerdictUnknown, false, ReasonNoUsefulList), "function list not checked"},
		{"could not tell", rec(VerdictUnknown, false, ReasonCouldNotTell), "function list not checked"},
		{"not imported", rec(VerdictUnknown, false, ReasonPackageNotImported), "function list not checked"},
	}
	bases := []Tier{
		{Level: Called, Source: SourceCodeIntel},
		{Level: Imported, Source: SourceCodeIntel},
		{Level: Imported, Source: SourceCodeIntel, TestsOnly: true},
		{Level: NotImportedDirectly, Source: SourceCodeIntel},
		UnknownTier(ReasonNoCodeIntel),
		{Level: NotCalled, Source: SourceGovulncheckBinary, Target: "package-lock.json"},
	}
	for _, a := range answers {
		for _, base := range bases {
			run := SymbolRun{Source: SourceAffectedFunctions, Target: "package-lock.json", Records: []SymbolRecord{a.rec}}
			got := ApplySymbol(base, q, []SymbolRun{run})
			if got.SortRank() < base.SortRank() {
				t.Errorf("%s over %s: rank %d below base %d (%s)", a.name, base.Label(), got.SortRank(), base.SortRank(), got.Label())
			}
			if got.Level == NotCalled && base.Level != NotCalled {
				t.Errorf("%s over %s: became not called", a.name, base.Label())
			}
			if strings.Contains(got.Label(), "not affected") {
				t.Errorf("%s over %s: label %q", a.name, base.Label(), got.Label())
			}
			if !strings.Contains(got.Label(), a.label) {
				t.Errorf("%s over %s: label %q, want it to say %q", a.name, base.Label(), got.Label(), a.label)
			}
			if (a.rec.Verdict == VerdictCalled || a.rec.Verdict == VerdictNoCallFound) && !strings.Contains(got.Label(), "CC-BY-4.0") {
				t.Errorf("%s over %s: no credit in %q", a.name, base.Label(), got.Label())
			}
		}
	}
	// A run of another path, advisory or version answers nothing.
	base := Tier{Level: Imported, Source: SourceCodeIntel}
	for _, r := range []SymbolRecord{
		{ID: "GHSA-y", Module: "tar", Verdict: VerdictCalled},
		{ID: "GHSA-x", Module: "tar", Version: "7.0.0", Verdict: VerdictCalled},
	} {
		got := ApplySymbol(base, q, []SymbolRun{{Source: SourceAffectedFunctions, Target: "package-lock.json", Records: []SymbolRecord{r}}})
		if got != base {
			t.Errorf("record %+v changed the tier: %s", r, got.Label())
		}
	}
	got := ApplySymbol(base, q, []SymbolRun{{Source: SourceAffectedFunctions, Target: "web/package-lock.json", Records: []SymbolRecord{rec(VerdictCalled, false, "")}}})
	if got != base {
		t.Errorf("a run of another lockfile changed the tier: %s", got.Label())
	}
}
