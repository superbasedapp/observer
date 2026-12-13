package secassess

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// boxFindings are n distinct findings of one rule: every one at its own file and line,
// so none is a duplicate of another.
func boxFindings(n int) []BoxFinding {
	fs := make([]BoxFinding, 0, n)
	for i := 0; i < n; i++ {
		fs = append(fs, BoxFinding{Step: BoxSAST, RuleID: "python.eval-request-input", Level: "error", Path: fmt.Sprintf("src/m%d.py", i%97), Line: i + 1, Message: "eval of a request value"})
	}
	return fs
}

// TestPrepareSARIFBoxKeepsEveryResult: the file the box's own daemon wrote is taken in
// whole. 1500 findings (more than the 1000 any other kind keeps) go through BoxSARIF
// and PrepareSARIF and come out as 1500 prepared results, none truncated, none refused,
// none dropped.
func TestPrepareSARIFBoxKeepsEveryResult(t *testing.T) {
	for _, n := range []int{1, 1000, 1001, 1500, 12000} {
		t.Run(fmt.Sprintf("%d findings", n), func(t *testing.T) {
			data, total, unwritable := BoxSARIF([]BoxStepResult{{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: boxFindings(n)}}, nil)
			if total != n || unwritable != 0 {
				t.Fatalf("BoxSARIF wrote %d (unwritable %d), want %d", total, unwritable, n)
			}
			p, err := PrepareSARIF(data, BoxAssessment, testRun)
			if err != nil {
				t.Fatal(err)
			}
			if p.Kept != n || p.Truncated || p.Dropped != 0 || len(p.Refused) != 0 {
				t.Fatalf("prepared = kept %d, truncated %v, dropped %d, refused %v; want %d kept and nothing left out", p.Kept, p.Truncated, p.Dropped, p.Refused, n)
			}
			if got := len(decodePrepared(t, p.Data)); got != n {
				t.Fatalf("the prepared document holds %d results, want %d", got, n)
			}
		})
	}
}

// TestPrepareSARIFBoxHasNoRunOrRunResultCap: the run and per-run result limits of the
// agent-written kinds do not apply to a file the daemon wrote itself.
func TestPrepareSARIFBoxHasNoRunOrRunResultCap(t *testing.T) {
	t.Run("more results in one run than a run may hold", func(t *testing.T) {
		var rs []string
		for i := 0; i < maxRunResults+500; i++ {
			rs = append(rs, result("r", "warning", "a.go", i+1))
		}
		p, err := PrepareSARIF([]byte(sarifDoc(rs...)), BoxAssessment, testRun)
		if err != nil || p.Kept != maxRunResults+500 || p.Dropped != 0 || p.Truncated {
			t.Fatalf("kept %d, dropped %d, truncated %v, err %v", p.Kept, p.Dropped, p.Truncated, err)
		}
	})
	t.Run("more runs than the file may hold", func(t *testing.T) {
		var runs []string
		for i := 0; i < maxSARIFRuns+4; i++ {
			runs = append(runs, `{"tool":{"driver":{"name":"x"}},"results":[`+result(fmt.Sprintf("r%d", i), "error", "a.go", i+1)+`]}`)
		}
		doc := `{"version":"2.1.0","runs":[` + strings.Join(runs, ",") + `]}`
		p, err := PrepareSARIF([]byte(doc), BoxAssessment, testRun)
		if err != nil || p.Kept != maxSARIFRuns+4 {
			t.Fatalf("kept %d (want %d), err %v", p.Kept, maxSARIFRuns+4, err)
		}
	})
}

// TestPrepareSARIFOtherKindsKeepAtMostAThousand: every kind that is not the box kind
// keeps exactly the limits it always had: at most MaxKeptResults results, a run read to
// maxRunResults results, and maxSARIFRuns runs.
func TestPrepareSARIFOtherKindsKeepAtMostAThousand(t *testing.T) {
	for _, k := range Kinds() {
		if k.SARIFSource == SARIFNone || k.KeepAllResults {
			continue
		}
		t.Run(string(k.ID), func(t *testing.T) {
			var rs []string
			for i := 0; i < 1500; i++ {
				rs = append(rs, result(fmt.Sprintf("r%d", i), "error", "a.go", 1))
			}
			p, err := PrepareSARIF([]byte(sarifDoc(rs...)), k.ID, testRun)
			if err != nil || p.Kept != MaxKeptResults || !p.Truncated {
				t.Fatalf("1500 results: kept %d, truncated %v, err %v; want %d kept and truncated", p.Kept, p.Truncated, err, MaxKeptResults)
			}
			rs = rs[:0]
			for i := 0; i < maxRunResults+7; i++ {
				rs = append(rs, result("r", "error", "a.go", i+1))
			}
			p, err = PrepareSARIF([]byte(sarifDoc(rs...)), k.ID, testRun)
			if err != nil || p.Kept != MaxKeptResults || p.Dropped != 7 {
				t.Fatalf("%d results in a run: kept %d, dropped %d, err %v; want %d kept, 7 dropped", maxRunResults+7, p.Kept, p.Dropped, err, MaxKeptResults)
			}
			var runs []string
			for i := 0; i < maxSARIFRuns+4; i++ {
				runs = append(runs, `{"tool":{"driver":{"name":"x"}},"results":[`+result(fmt.Sprintf("r%d", i), "error", "a.go", i+1)+`]}`)
			}
			p, err = PrepareSARIF([]byte(`{"version":"2.1.0","runs":[`+strings.Join(runs, ",")+`]}`), k.ID, testRun)
			if err != nil || p.Kept != maxSARIFRuns {
				t.Fatalf("%d runs: kept %d (want %d), err %v", maxSARIFRuns+4, p.Kept, maxSARIFRuns, err)
			}
		})
	}
}

// TestPrepareSARIFBoxStillCountsWhatItLeavesOut: a keep-all kind has no cap, but it
// still counts, by closed reason, what it cannot use: a repeat of an earlier result's
// rule, file and line, a result with no place, and a result with no rule id. None is
// kept and none is silent.
func TestPrepareSARIFBoxStillCountsWhatItLeavesOut(t *testing.T) {
	noPlace := `{"ruleId":"r","level":"error","message":{"text":"x"}}`
	noRule := `{"level":"error","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3}}}]}`
	p, err := PrepareSARIF([]byte(sarifDoc(
		result("r", "error", "a.go", 1),
		result("r", "error", "a.go", 1), // a repeat
		result("r", "error", "a.go", 2),
		noPlace,
		noRule,
	)), BoxAssessment, testRun)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kept != 2 || p.Truncated || p.Refused["duplicate"] != 1 || p.Refused["no_location"] != 1 || p.Refused["no_rule_id"] != 1 {
		t.Fatalf("kept %d, truncated %v, refused %v", p.Kept, p.Truncated, p.Refused)
	}
}

// TestPrepareSARIFBoxRefusesAPreparedFileOverTheSizeCap: with no result cap the one
// bound left is the file size. The prepared document is larger than the file it was
// made from (every rule id gains the run's prefix and every result its fingerprint), so
// a file under the cap can still make a document over it. That document is refused
// whole with the size error, never cut to a part of it.
func TestPrepareSARIFBoxRefusesAPreparedFileOverTheSizeCap(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 30 MiB file")
	}
	// The smallest result the preparation keeps.
	tiny := `{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":%d}}}]}`
	var b strings.Builder
	b.WriteString(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[`)
	for i := 1; b.Len() < MaxSARIFBytes-200; i++ {
		if i > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, tiny, i)
	}
	b.WriteString(`]}]}`)
	if b.Len() > MaxSARIFBytes {
		t.Fatalf("the test file is %d bytes, over the cap", b.Len())
	}
	_, err := PrepareSARIF([]byte(b.String()), BoxAssessment, testRun)
	if !errors.Is(err, ErrSARIFTooLarge) {
		t.Fatalf("err = %v, want the size error", err)
	}
}

// TestKeepAllResultsIsOnlyForADaemonFile: the capability is declared on the kind row,
// and only a kind whose importable file the daemon wrote itself may declare it. The
// agent-written kinds keep the caps they always had.
func TestKeepAllResultsIsOnlyForADaemonFile(t *testing.T) {
	var keepers []ID
	for _, k := range Kinds() {
		if !k.KeepAllResults {
			continue
		}
		keepers = append(keepers, k.ID)
		if k.SARIFSource != SARIFDaemonFile {
			t.Errorf("%s keeps every result but its file is not one the daemon wrote (SARIFSource %v)", k.ID, k.SARIFSource)
		}
	}
	if len(keepers) != 1 || keepers[0] != BoxAssessment {
		t.Errorf("kinds that keep every result = %v, want only the box assessment", keepers)
	}
}
