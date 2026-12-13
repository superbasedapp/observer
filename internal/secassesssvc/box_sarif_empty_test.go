package secassesssvc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// scanClean is one scan that ran and reported nothing.
func scanClean(t *testing.T, in BoxExecIn, h BoxHooks) {
	t.Helper()
	h.Upload(2, 16, 0)
	h.Start(secassess.BoxSAST)
	h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "opengrep", Findings: []secassess.BoxFinding{boxCanaryRaw(t, in.Nonce)}})
}

// An incomplete run that kept no finding writes findings.sarif all the same (one run with an
// empty results array, the marker and the warning), because a consumer that finds no file
// reads "nothing found"; the import takes it as an import of nothing: it hands nothing on and
// does not fail. A complete run that kept none writes no file, and the import says there is
// none, as before.
func TestBoxJobIncompleteWithNoFindingWritesTheFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report func(h BoxHooks)
		file   bool
	}{
		{"files not scanned", func(h BoxHooks) { h.Unscanned(rawUnscanned()) }, true},
		{"none", func(BoxHooks) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
				tc.report(h)
				scanClean(t, in, h)
				return BoxExecOut{BoxesGone: true}
			})
			if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
				t.Fatal(err)
			}
			r := waitEnded(t, e)
			if r.Box.Findings != 0 {
				t.Fatalf("the run kept %d findings", r.Box.Findings)
			}
			calls := 0
			seam := func(context.Context, string, []byte) (Counts, error) { calls++; return Counts{}, nil }
			in := ImportInput{ProjectRoot: e.root, Run: r, Selected: true, Seam: seam, SeamUncapped: seam, Now: time.Now()}
			raw, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).SARIF, 1<<20)
			if !tc.file {
				if !errors.Is(err, ErrAbsent) {
					t.Fatalf("a complete run with none wrote findings.sarif (err %v):\n%s", err, raw)
				}
				if _, err := RunImport(context.Background(), in); !errors.Is(err, ErrNoFindingsFile) {
					t.Fatalf("the import of a run with no file: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("an incomplete run with none wrote no findings.sarif: %v", err)
			}
			s := string(raw)
			for _, want := range []string{`"results":[]`, `"executionSuccessful":false`, `"level":"warning"`, "3 files of the repository were not scanned"} {
				if !strings.Contains(s, want) {
					t.Errorf("the file lacks %q:\n%s", want, s)
				}
			}
			rec, err := RunImport(context.Background(), in)
			if err != nil || rec.Outcome != "imported" || rec.Reason != "" || rec.Findings != 0 || rec.Prepared != 0 || calls != 0 {
				t.Fatalf("the import of the written file: %+v, %v (seam called %d times)", rec, err, calls)
			}
		})
	}
}

// Only Observer's own empty file, of a kind whose file Observer wrote itself, over a run record
// that says the run kept no finding and had files that were not scanned, is an import of
// nothing. Every neighbour of it is still a failed import: another tool's empty file, a file
// with no results key, one that says it succeeded, two runs, an empty file over a run that kept
// findings or was complete or has no box record, a file whose results were all refused, one that
// is not SARIF, and an empty file of a kind an agent writes.
func TestRunImportOfAnEmptyFileIsNarrow(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	un := secassess.NewBoxUnscanned(3, []secassess.BoxUnscannedFile{{Name: "a<U+005C>b", Why: secassess.BoxUnscannedBackslash}})
	own, _, _ := secassess.BoxSARIF(nil, &un)
	incomplete := &BoxRecord{Findings: 0, Unscanned: &un}
	const head = `{"version":"2.1.0","runs":[`
	const ownRun = `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":false}],"results":[]}`
	boxKind := string(secassess.BoxAssessment)
	for _, tc := range []struct {
		name, kind, sarif string
		box               *BoxRecord
		outcome, reason   string
	}{
		{"the file BoxSARIF writes, over an incomplete run with no finding", boxKind, string(own), incomplete, "imported", ""},
		{"the same file over a run that kept findings", boxKind, string(own), &BoxRecord{Findings: 3, Unscanned: &un}, "failed", ReasonNoUsableResult},
		{"the same file over a complete run", boxKind, string(own), &BoxRecord{}, "failed", ReasonNoUsableResult},
		{"the same file over a run with no box record", boxKind, string(own), nil, "failed", ReasonNoUsableResult},
		{"no run at all", boxKind, `{"version":"2.1.0"}`, incomplete, "failed", ReasonNoUsableResult},
		{"an empty runs array", boxKind, head + `]}`, incomplete, "failed", ReasonNoUsableResult},
		{"another tool's empty file", boxKind, head + `{"tool":{"driver":{"name":"semgrep"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`, incomplete, "failed", ReasonNoUsableResult},
		{"another tool with no results key", boxKind, head + `{"tool":{"driver":{"name":"semgrep"}}}]}`, incomplete, "failed", ReasonNoUsableResult},
		{"our tool, a run that says it succeeded", boxKind, head + `{"tool":{"driver":{"name":"observer-assessment"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`, incomplete, "failed", ReasonNoUsableResult},
		{"our tool, no invocation", boxKind, head + `{"tool":{"driver":{"name":"observer-assessment"}},"results":[]}]}`, incomplete, "failed", ReasonNoUsableResult},
		{"two runs", boxKind, head + ownRun + "," + ownRun + "]}", incomplete, "failed", ReasonNoUsableResult},
		{"every result refused", boxKind, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"}}]}]}`, incomplete, "failed", ReasonNoUsableResult},
		{"not SARIF", boxKind, "{nope", incomplete, "failed", ReasonNotSARIF},
		{"an agent's kind", "pentest_local", string(own), incomplete, "failed", ReasonNoUsableResult},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeResult(t, root, "findings.sarif", tc.sarif)
			calls := 0
			seam := func(context.Context, string, []byte) (Counts, error) { calls++; return Counts{}, nil }
			run := Run{ID: rid, Kind: tc.kind, Box: tc.box}
			rec, err := RunImport(context.Background(), ImportInput{ProjectRoot: root, Run: run, Selected: true, Seam: seam, SeamUncapped: seam, Now: now})
			if err != nil || rec.Outcome != tc.outcome || rec.Reason != tc.reason || calls != 0 {
				t.Fatalf("record = %+v, %v (seam called %d times)", rec, err, calls)
			}
		})
	}
}
