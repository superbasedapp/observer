package secassesssvc

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestBoxStepRecordCarriesTheFileCounts: how many files a step read of the files it was
// given, and how many it did not read by closed reason, reach the run record as data (not
// only as a note in the report), so the run view can word the step "no findings reported in
// N of M files". A reason outside the closed table does not reach the record.
func TestBoxStepRecordCarriesTheFileCounts(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Done(secassess.BoxStepRaw{
			Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "opengrep",
			Findings: []secassess.BoxFinding{boxCanaryRaw(t, in.Nonce)},
			Files:    9, FilesGiven: 12, Skipped: map[string]int{secassess.BoxSkipPartial: 3, "made_up": 5},
			Notes: []string{"3 files were not read in full by the program"},
		})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	r := waitEnded(t, e)
	s := r.Box.Results[0]
	if s.Files != 9 || s.FilesGiven != 12 {
		t.Fatalf("step = %+v, want 9 of 12 files", s)
	}
	if want := map[string]int{secassess.BoxSkipPartial: 3}; !reflect.DeepEqual(s.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", s.Skipped, want)
	}
	if s.Status != string(secassess.BoxStatusNoneReported) {
		t.Fatalf("status = %q (%q), want none_reported", s.Status, s.Reason)
	}
	if w := secassess.BoxStatusWordsCover(secassess.BoxStatus(s.Status), s.Reason, s.Findings, s.Files, s.FilesGiven); w != "no findings reported in 9 of 12 files" {
		t.Fatalf("words = %q", w)
	}
}

// TestBoxStepRecordWithEveryFileReadKeepsNoSkippedCount: a step that read every file it
// was given leaves no skipped map on the record (omitted from its JSON).
func TestBoxStepRecordWithEveryFileReadKeepsNoSkippedCount(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Done(secassess.BoxStepRaw{Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "opengrep", Findings: []secassess.BoxFinding{boxCanaryRaw(t, in.Nonce)}, Files: 12, FilesGiven: 12})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	s := waitEnded(t, e).Box.Results[0]
	if s.Skipped != nil || s.Files != 12 || s.FilesGiven != 12 {
		t.Fatalf("step = %+v, want 12 of 12 and no skipped count", s)
	}
	if w := secassess.BoxStatusWordsCover(secassess.BoxStatus(s.Status), s.Reason, s.Findings, s.Files, s.FilesGiven); w != "no findings reported" {
		t.Fatalf("words = %q, want the plain status when every file was read", w)
	}
}

// TestBoxStepRecordCarriesTheCopiedCount: how many of the project's files were copied into the box for
// a step reaches the run record as data, beside the files the program read, and the run view's words say
// both. A step that did not say leaves it out of the record's JSON and reads as before.
func TestBoxStepRecordCarriesTheCopiedCount(t *testing.T) {
	e := newBoxEnv(t, func(ctx context.Context, in BoxExecIn, h BoxHooks) BoxExecOut {
		h.Done(secassess.BoxStepRaw{
			Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "opengrep",
			Findings: []secassess.BoxFinding{boxCanaryRaw(t, in.Nonce)}, Files: 41, Copied: 120,
		})
		return BoxExecOut{BoxesGone: true}
	})
	if _, err := StartBox(context.Background(), e.launch(secassess.BoxSAST), e.deps); err != nil {
		t.Fatal(err)
	}
	s := waitEnded(t, e).Box.Results[0]
	if s.Files != 41 || s.Copied != 120 || s.FilesGiven != 0 {
		t.Fatalf("step = %+v, want 41 files read and 120 copied", s)
	}
	if w := secassess.BoxStatusWordsCopied(secassess.BoxStatus(s.Status), s.Reason, s.Findings, s.Files, s.FilesGiven, s.Copied); w != "no findings reported; the program read 41 files, 120 were copied" {
		t.Fatalf("words = %q", w)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m["copied"] != float64(120) {
		t.Fatalf("json copied = %v (%v), want 120", m["copied"], err)
	}
	none := BoxStepRec{Step: "secrets", Status: "none_reported", Files: 3}
	raw, _ = json.Marshal(none)
	if strings.Contains(string(raw), "copied") {
		t.Errorf("a step that did not say how many were copied has a copied member: %s", raw)
	}
}
