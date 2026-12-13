package secassesssvc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// hostileUnscanned is what the fetch unpack hands over for a repository of 500 files whose
// names hold 256 control characters each: each name cut at 256 characters and spelled out
// (the review's probe; the list spells out to well over the run record's 1 MiB).
func hostileUnscanned() secassess.BoxUnscanned {
	files := make([]secassess.BoxUnscannedFile, 0, 500)
	for i := range 500 {
		files = append(files, secassess.BoxUnscannedFile{Name: secassess.BoxUnscannedName(fmt.Sprintf("d%03d/", i) + strings.Repeat("\x01", 256)), Why: secassess.BoxUnscannedControl})
	}
	return secassess.BoxUnscanned{Total: 500, Files: files}
}

// logCatcher collects the messages a job logs.
type logCatcher struct {
	mu   sync.Mutex
	msgs []string
}

func (c *logCatcher) logf(msg string, _ ...any) {
	c.mu.Lock()
	c.msgs = append(c.msgs, msg)
	c.mu.Unlock()
}

func (c *logCatcher) has(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.msgs {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

// readBoxFile reads a result file of the run the harness started.
func readBoxFile(t *testing.T, e *boxEnv, rel string) string {
	t.Helper()
	data, err := ReadResult(e.root, rel, 1<<20)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return string(data)
}

// A hostile repository cannot hide its unscanned files by making the list too big to record:
// the review's probe (500 names of 256 control characters) leaves the banner and the list in
// report.md, executionSuccessful false in findings.sarif, the note on the step and the mark
// on the run record, all inside the bound.
func TestBoxJobKeepsTheMarkOfAHugeHostileList(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Unscanned(hostileUnscanned())
		scanOnce(t, in, h)
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	u := r.Box.Unscanned
	if !u.Any() || u.Total != 500 || len(u.Files) == 0 || len(u.Files) >= 500 {
		t.Fatalf("the record does not hold the mark: %+v", u)
	}
	if data, _ := json.Marshal(u); len(data) > secassess.BoxUnscannedBytes+64 {
		t.Errorf("the record's list is %d bytes", len(data))
	}
	md := readBoxFile(t, e, secassess.ResultPaths(boxRunID).Report)
	for _, want := range []string{
		"**The assessment is incomplete: 500 files of the repository were not scanned.",
		"## Files not scanned",
		fmt.Sprintf("Only the first %d are listed by name; the other %d are counted and not named.", len(u.Files), 500-len(u.Files)),
		"500 files of the repository were not scanned, so this result does not cover them",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if len(md) > 200<<10 {
		t.Errorf("the report is %d bytes", len(md))
	}
	sarif := readBoxFile(t, e, secassess.ResultPaths(boxRunID).SARIF)
	if !strings.Contains(sarif, `"executionSuccessful":false`) || !strings.Contains(sarif, "500 files of the repository were not scanned") {
		t.Errorf("the findings file does not say the run is incomplete")
	}
}

// fillTheRunRecord adds runs that cannot be forgotten (held) until less than free bytes of the
// record are left, so a list of the size the run keeps will not fit and a count will.
func fillTheRunRecord(t *testing.T, e *boxEnv, free int64) {
	t.Helper()
	filler := secassess.NewBoxUnscanned(5, hostileUnscanned().Files[:5])
	for i := 1; ; i++ {
		if fi, err := os.Stat(e.runs.path); err == nil && maxBytes-fi.Size() < free {
			return
		}
		if i > 90 {
			t.Fatal("the record never filled")
		}
		run := Run{ID: fmt.Sprintf("%016x", i), Kind: string(secassess.BoxAssessment), Phase: PhaseHeld, Box: &BoxRecord{Unscanned: &filler}}
		if _, err := e.runs.Record(run, time.Now()); err != nil {
			t.Fatalf("filler %d: %v", i, err)
		}
	}
}

// A record with no room for the list takes the count instead (while the job runs, so a
// restart pass still says the run is incomplete), says so in the log, and the result files
// still list the names from the job's own copy.
func TestBoxJobFallsBackToTheCountWhenTheListDoesNotFit(t *testing.T) {
	var e *boxEnv
	logs := &logCatcher{}
	e = newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Unscanned(hostileUnscanned())
		cur, ok := e.runs.Get(boxRunID)
		if !ok || cur.Box == nil || !cur.Box.Unscanned.Any() || cur.Box.Unscanned.Total != 500 || len(cur.Box.Unscanned.Files) != 0 {
			t.Errorf("the record does not hold the count while the job runs: %+v", cur.Box)
		}
		scanOnce(t, in, h)
		return BoxExecOut{BoxesGone: true}
	})
	e.deps.Logf = logs.logf
	fillTheRunRecord(t, e, 45<<10)
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if u := r.Box.Unscanned; !u.Any() || u.Total != 500 {
		t.Fatalf("the ended record does not say the run is incomplete: %+v", u)
	}
	if !logs.has("were not recorded with their names") {
		t.Errorf("the failed write was not logged: %v", logs.msgs)
	}
	md := readBoxFile(t, e, secassess.ResultPaths(boxRunID).Report)
	if !strings.Contains(md, "**The assessment is incomplete: 500 files") || !strings.Contains(md, "- `d000/") {
		t.Errorf("the report lacks the banner or the names from the job's own copy")
	}
	if sarif := readBoxFile(t, e, secassess.ResultPaths(boxRunID).SARIF); !strings.Contains(sarif, `"executionSuccessful":false`) {
		t.Errorf("the findings file does not say the run is incomplete")
	}
}

// A record that cannot be written at all while the hook runs (here, unreadable) still leaves
// the run reading incomplete in every result file, because the job keeps its own copy; the
// failures are logged, and the end of the run puts the count on the record.
func TestBoxJobMarksTheRunWhenTheRecordCannotBeWritten(t *testing.T) {
	var e *boxEnv
	logs := &logCatcher{}
	e = newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		snap, err := os.ReadFile(e.runs.path)
		if err != nil {
			t.Errorf("snapshot: %v", err)
		}
		if err := os.WriteFile(e.runs.path, []byte("{not json"), 0o600); err != nil {
			t.Errorf("break: %v", err)
		}
		h.Unscanned(hostileUnscanned())
		if err := os.WriteFile(e.runs.path, snap, 0o600); err != nil {
			t.Errorf("restore: %v", err)
		}
		scanOnce(t, in, h)
		return BoxExecOut{BoxesGone: true}
	})
	e.deps.Logf = logs.logf
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	if !logs.has("were not recorded with their names") || !logs.has("count of files that were not scanned was not recorded") {
		t.Errorf("a failed write was not logged: %v", logs.msgs)
	}
	md := readBoxFile(t, e, secassess.ResultPaths(boxRunID).Report)
	if !strings.Contains(md, "**The assessment is incomplete: 500 files") || !strings.Contains(md, "- `d000/") || !strings.Contains(md, "500 files of the repository were not scanned, so this result does not cover them") {
		t.Errorf("the report does not say the run is incomplete")
	}
	if sarif := readBoxFile(t, e, secassess.ResultPaths(boxRunID).SARIF); !strings.Contains(sarif, `"executionSuccessful":false`) {
		t.Errorf("the findings file does not say the run is incomplete")
	}
	if u := r.Box.Unscanned; !u.Any() || u.Total != 500 {
		t.Errorf("the end of the run did not put the count on the record: %+v", u)
	}
}

// The restart pass of a run whose record holds only the count says the assessment is
// incomplete and that no names are listed.
func TestRestartBoxSaysIncompleteForACountOnlyRecord(t *testing.T) {
	e := newBoxEnv(t, nil)
	procs := &processes{tokens: map[int]string{100: "boot1:100"}}
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	if _, err := PrepareRunDir(e.root, boxRunID); err != nil {
		t.Fatal(err)
	}
	run := Run{ID: boxRunID, Kind: string(secassess.BoxAssessment), ProjectRootHash: "h", ProjectName: "demo", ConfirmedAt: now, Box: &BoxRecord{
		Phase: string(secassess.RunnerRunning), Planned: []string{"sast"}, Nonce: "0123456789abcdef", StartedAt: now, Source: "repository",
		Owner: &RunnerOwner{PID: 100, Start: "boot1:100"}, Unscanned: &secassess.BoxUnscanned{Total: 7},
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
	md := readBoxFile(t, e, secassess.ResultPaths(boxRunID).Report)
	for _, want := range []string{"**The assessment is incomplete: 7 files", "No names are listed; the count is all this run keeps of them."} {
		if !strings.Contains(md, want) {
			t.Errorf("the interrupted run's report lacks %q", want)
		}
	}
}
