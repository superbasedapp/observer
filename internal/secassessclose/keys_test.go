package secassessclose_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessclose"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan/sarifimport"
)

// TestLocalKeyForIsTheImportsKey runs a derived document through the real SARIF
// import and checks that LocalKeyFor names, for each result, the key the import
// gave the finding: a run's finding and its stored row tie by one key, built
// from the import's own inputs and not from a second copy of its rules.
func TestLocalKeyForIsTheImportsKey(t *testing.T) {
	root := t.TempDir()
	src := "def a():\n    return 1\n\n\ndef route_notes(h):\n    q = validate_query(h.query(\"q\"))\n    sql = f\"SELECT id FROM notes WHERE title LIKE '%{q}%'\"\n    h.json(200, db_all(sql))\n"
	if err := os.WriteFile(filepath.Join(root, "server.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	hash := secposture.ProjectRootHash(root)
	res := secassess.Result{PT: &secassess.PentestDoc{Findings: []secassess.PTFinding{
		{
			ID: "PT-01", Category: "INPV", CWE: []string{"CWE-89"}, Rating: secassess.Rating{Likelihood: 4, Impact: 5}, Band: secassess.BandHigh, Score: 20,
			Where: secassess.PTWhere{Refs: []secassess.Ref{{Path: "server.py", Line: 7, State: secassess.RefExists}}},
		},
		{
			ID: "PT-02", Category: "CONF", Rating: secassess.Rating{Likelihood: 3, Impact: 3}, Band: secassess.BandMedium, Score: 9,
			Where: secassess.PTWhere{Refs: []secassess.Ref{{Path: "server.py", Line: 5, Needle: "def route_notes(h):", State: secassess.RefFound, MatchLine: 5}}},
		},
		// The same place as PT-01: one result stands for both.
		{
			ID: "PT-03", Category: "INPV", CWE: []string{"CWE-89"}, Rating: secassess.Rating{Likelihood: 1, Impact: 1}, Band: secassess.BandLow, Score: 1,
			Where: secassess.PTWhere{Refs: []secassess.Ref{{Path: "server.py", Line: 7, State: secassess.RefExists}}},
		},
	}}}
	for _, dedup := range []bool{true, false} {
		d := secassess.DeriveSARIF(res, secassess.DeriveOptions{Tag: "pt", RunID: "run1", Dedup: dedup})
		if d.Kept == 0 || d.Doc == nil {
			t.Fatalf("dedup=%v: nothing derived: %+v", dedup, d)
		}
		imp, err := sarifimport.Import(sarifimport.Input{Data: d.Doc, Tool: secassessclose.ImportTool, ProjectRoot: root, ProjectRootHash: hash})
		if err != nil {
			t.Fatalf("dedup=%v: import: %v", dedup, err)
		}
		places := secassessclose.PlacesBySource(hash, d.Results)
		if len(places) != len(d.Results) || len(imp.Findings) != len(d.Results) {
			t.Fatalf("dedup=%v: %d places, %d imported, %d derived", dedup, len(places), len(imp.Findings), len(d.Results))
		}
		held := map[string]string{}
		for _, f := range imp.Findings {
			held[f.LocalKey] = f.Rule.ID
		}
		for src, p := range places {
			rule, ok := held[p.Key]
			if !ok {
				t.Errorf("dedup=%v: %s: LocalKeyFor %q is not the key of any imported finding %v", dedup, src, p.Key, held)
			}
			if rule != p.RuleID {
				t.Errorf("dedup=%v: %s: the import records rule %q, the place says %q", dedup, src, rule, p.RuleID)
			}
		}
		if dedup {
			if _, ok := places["PT-03"]; ok {
				t.Error("PT-03 shares PT-01's place and has a key of its own")
			}
		}
	}
	t.Run("no fingerprint, no key", func(t *testing.T) {
		if k := secassessclose.LocalKeyFor(hash, secassess.DerivedResult{RuleID: "assess.pt.cwe-89"}); k != "" {
			t.Fatalf("key %q for a result with no fingerprint", k)
		}
		if k := secassessclose.LocalKeyFor("", secassess.DerivedResult{RuleID: "r", Fingerprint: "f", FingerprintName: "n"}); k != "" {
			t.Fatalf("key %q with no project", k)
		}
	})
}

// TestFileContextReadsOnlyInsideTheProject: the flagged file is read through the
// project folder only; a path outside it, a missing file and a file of text too
// thin to say anything give no second identity.
func TestFileContextReadsOnlyInsideTheProject(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte(strings.Repeat("a long enough line of text\n", 10)), 0o644); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("a long enough line of text here\n", 10)
	if err := os.WriteFile(filepath.Join(root, "in.py"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.py")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	fc := secassessclose.FileContext(root)
	if k := fc("in.py", 5, 5); k == "" {
		t.Error("a file inside the project has no context key")
	}
	for _, rel := range []string{"../" + filepath.Base(outside), "missing.py", "link.py", "/etc/hostname", ""} {
		if k := fc(rel, 5, 5); k != "" {
			t.Errorf("%q gave context key %q", rel, k)
		}
	}
}
