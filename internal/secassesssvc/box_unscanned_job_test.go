package secassesssvc

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// rawUnscanned is what an executor that did not spell the names out would hand over: raw
// names with a backslash and a control character.
func rawUnscanned() secassess.BoxUnscanned {
	return secassess.BoxUnscanned{Total: 3, Files: []secassess.BoxUnscannedFile{
		{Name: "src/a\\b.py", Why: secassess.BoxUnscannedBackslash},
		{Name: "src/c\x01d.py", Why: secassess.BoxUnscannedControl},
	}}
}

func scanOnce(t *testing.T, in BoxExecIn, h BoxHooks) {
	t.Helper()
	h.Upload(2, 16, 0)
	h.Start(secassess.BoxSAST)
	h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Version: "1.30.1", Findings: []secassess.BoxFinding{
		{Path: "app.py", RuleID: "python.eval-request-input", Level: "error", Line: 3, Message: "eval of request input"},
		boxCanaryRaw(t, in.Nonce),
	}})
}

// A repository file the fetch unpack did not write makes the run say its assessment is
// incomplete: the record holds the count and the spelled-out names, the report names each
// file and says it was not scanned, and the step that answered carries the note.
func TestBoxJobWithUnscannedFilesIsIncomplete(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Unscanned(rawUnscanned())
		scanOnce(t, in, h)
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	u := r.Box.Unscanned
	if !u.Any() || u.Total != 3 || len(u.Files) != 2 {
		t.Fatalf("the record does not hold the files: %+v", u)
	}
	for _, f := range u.Files {
		if strings.ContainsAny(f.Name, "\\\x01") {
			t.Errorf("a raw character is kept in %q", f.Name)
		}
	}
	rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	md := string(rep)
	for _, want := range []string{
		"**The assessment is incomplete: 3 files of the repository were not scanned.",
		"## Files not scanned",
		"- `src/a<U+005C>b.py`: its name holds a backslash.",
		"- `src/c<U+0001>d.py`: its name holds a control character or DEL.",
		"Only the first 2 are listed by name; the other 1 are counted and not named.",
		"3 files of the repository were not scanned, so this result does not cover them",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
	if strings.ContainsAny(md, "\\\x01") {
		t.Errorf("a raw character reached the report:\n%q", md)
	}
}

// A run with none shows nothing new: no record field, no word in the report. An executor
// that reports no file at all changes nothing either.
func TestBoxJobWithNoUnscannedFilesShowsNothingNew(t *testing.T) {
	for name, report := range map[string]func(h BoxHooks){
		"never called": func(BoxHooks) {},
		"called empty": func(h BoxHooks) { h.Unscanned(secassess.BoxUnscanned{}) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
				report(h)
				scanOnce(t, in, h)
				return BoxExecOut{BoxesGone: true}
			})
			if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
				t.Fatal(err)
			}
			r := waitEnded(t, e)
			if r.Box.Unscanned != nil {
				t.Fatalf("a record with no unpacked-file problem holds %+v", r.Box.Unscanned)
			}
			rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			for _, not := range []string{"incomplete", "Files not scanned", "were not scanned", "was not scanned"} {
				if strings.Contains(string(rep), not) {
					t.Errorf("the report says %q:\n%s", not, rep)
				}
			}
		})
	}
}

// A run cut off still says its assessment is incomplete: the record holds the files from
// the moment the tree was unpacked, so the restart pass reports them.
func TestRestartBoxKeepsTheUnscannedFilesOfACutOffRun(t *testing.T) {
	e := newBoxEnv(t, nil)
	procs := &processes{tokens: map[int]string{100: "boot1:100"}}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if _, err := PrepareRunDir(e.root, boxRunID); err != nil {
		t.Fatal(err)
	}
	u := secassess.NewBoxUnscanned(2, rawUnscanned().Files)
	run := Run{ID: boxRunID, Kind: string(secassess.BoxAssessment), ProjectRootHash: "h", ProjectName: "demo", ConfirmedAt: now, Box: &BoxRecord{
		Phase: string(secassess.RunnerRunning), Planned: []string{"sast"}, Nonce: "0123456789abcdef", StartedAt: now, Source: "repository",
		Owner: &RunnerOwner{PID: 100, Start: "boot1:100"}, Unscanned: &u,
	}}
	if _, err := e.runs.Record(run, now); err != nil {
		t.Fatal(err)
	}
	d := e.deps
	d.PID, d.StartToken = func() int { return 200 }, procs.token
	procs.set(100, "")
	if n := RestartBox(context.Background(), d, func(Run) string { return e.root }, now); n != 1 {
		t.Fatalf("finished %d", n)
	}
	r, _ := e.runs.Get(boxRunID)
	if !r.Box.Unscanned.Any() || r.Box.Unscanned.Total != 2 {
		t.Fatalf("the interrupted run lost the files: %+v", r.Box.Unscanned)
	}
	rep, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).Report, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rep), "## Files not scanned") || !strings.Contains(string(rep), "`src/a<U+005C>b.py`") {
		t.Errorf("the interrupted run's report lacks the files:\n%s", rep)
	}
}

// The record is bounded: the count stays whole, the names are cut to the bound and
// spelled out, and a record with no file holds none.
func TestBoxRecordBoundsTheUnscannedFiles(t *testing.T) {
	files := make([]secassess.BoxUnscannedFile, 0, secassess.BoxUnscannedKeep+50)
	for range secassess.BoxUnscannedKeep + 50 {
		files = append(files, secassess.BoxUnscannedFile{Name: "x\\y", Why: secassess.BoxUnscannedBackslash})
	}
	b := capBox(&BoxRecord{Unscanned: &secassess.BoxUnscanned{Total: 9000, Files: files}})
	if b.Unscanned.Total != 9000 || len(b.Unscanned.Files) != secassess.BoxUnscannedKeep || b.Unscanned.Files[0].Name != "x<U+005C>y" {
		t.Fatalf("%d %d %q", b.Unscanned.Total, len(b.Unscanned.Files), b.Unscanned.Files[0].Name)
	}
	if got := capBox(&BoxRecord{Unscanned: &secassess.BoxUnscanned{}}); got.Unscanned != nil {
		t.Errorf("an empty value was kept: %+v", got.Unscanned)
	}
}

// The findings file the run writes says the run is incomplete when files were not
// scanned (invocations[0].executionSuccessful false and one warning), and says nothing
// of the kind otherwise; the import takes either file and imports the finding.
func TestBoxJobFindingsFileSaysIncompleteAndStillImports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report func(h BoxHooks)
		marked bool
	}{
		{"files not scanned", func(h BoxHooks) { h.Unscanned(rawUnscanned()) }, true},
		{"none", func(BoxHooks) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
				tc.report(h)
				scanOnce(t, in, h)
				return BoxExecOut{BoxesGone: true}
			})
			if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
				t.Fatal(err)
			}
			r := waitEnded(t, e)
			raw, err := ReadResult(e.root, secassess.ResultPaths(boxRunID).SARIF, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Runs []struct {
					Invocations []struct {
						ExecutionSuccessful *bool `json:"executionSuccessful"`
						Notifications       []struct {
							Level   string `json:"level"`
							Message struct {
								Text string `json:"text"`
							} `json:"message"`
						} `json:"toolExecutionNotifications"`
					} `json:"invocations"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Runs) != 1 {
				t.Fatalf("findings.sarif: %v, %d runs\n%s", err, len(doc.Runs), raw)
			}
			inv := doc.Runs[0].Invocations
			switch {
			case tc.marked:
				if len(inv) != 1 || inv[0].ExecutionSuccessful == nil || *inv[0].ExecutionSuccessful || len(inv[0].Notifications) != 1 || inv[0].Notifications[0].Level != "warning" {
					t.Fatalf("the findings file does not say the run is incomplete: %+v\n%s", inv, raw)
				}
				text := inv[0].Notifications[0].Message.Text
				for _, want := range []string{"3 files of the repository were not scanned", "- src/a<U+005C>b.py: its name holds a backslash.", "- src/c<U+0001>d.py: its name holds a control character or DEL."} {
					if !strings.Contains(text, want) {
						t.Errorf("the warning lacks %q:\n%s", want, text)
					}
				}
			case len(inv) != 0:
				t.Fatalf("a run with none carries %+v", inv)
			}
			seam := func(_ context.Context, _ string, data []byte) (Counts, error) {
				return Counts{Findings: strings.Count(string(data), `"ruleId"`), New: 1}, nil
			}
			rec, err := RunImport(context.Background(), ImportInput{ProjectRoot: e.root, Run: r, Selected: true, Seam: seam, SeamUncapped: seam, Now: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			if rec.Outcome != "imported" || rec.Findings != 1 || rec.Reason != "" || rec.Prepared != 1 {
				t.Fatalf("the import of the written file: %+v", rec)
			}
		})
	}
}
