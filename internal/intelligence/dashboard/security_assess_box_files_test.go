//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// TestBoxStepRawOfCarriesTheFileCounts: what a step reports of the files it read crosses the
// dashapi seam to the secassess type as data, and the map is a copy.
func TestBoxStepRawOfCarriesTheFileCounts(t *testing.T) {
	skipped := map[string]int{secassess.BoxSkipBinary: 2, secassess.BoxSkipTooLarge: 1}
	got := boxStepRawOf(dashapi.BoxStepRaw{Step: "secrets", Ran: true, Files: 9, FilesGiven: 12, Skipped: skipped, Copied: 120})
	if got.Files != 9 || got.FilesGiven != 12 || !reflect.DeepEqual(got.Skipped, skipped) {
		t.Fatalf("raw = files %d of %d, skipped %v; want 9 of 12 and %v", got.Files, got.FilesGiven, got.Skipped, skipped)
	}
	if got.Copied != 120 {
		t.Fatalf("raw copied = %d, want 120", got.Copied)
	}
	skipped[secassess.BoxSkipBinary] = 99
	if got.Skipped[secassess.BoxSkipBinary] != 2 {
		t.Fatal("the skipped map is shared with the caller's")
	}
}

// TestBoxResultsViewWordsTheFilesRead: the run list's step sentence says "no findings reported
// in 9 of 12 files" when the step read fewer files than it was given, and the counts reach the
// page as data (files, files_given, skipped) beside it.
func TestBoxResultsViewWordsTheFilesRead(t *testing.T) {
	in := []secassesssvc.BoxStepRec{
		{Step: "secrets", Status: "none_reported", Files: 9, FilesGiven: 12, Skipped: map[string]int{"binary": 2, "too_large": 1}},
		{Step: "sast", Status: "found", Findings: 3, Files: 40, FilesGiven: 40},
		{Step: "secrets", Status: "unknown", Reason: "scan_incomplete", Files: 4, FilesGiven: 6, Skipped: map[string]int{"unreadable": 2}},
		{Step: "sast", Status: "none_reported", Files: 41, Copied: 120},
		{Step: "sast", Status: "found", Findings: 3, Files: 38, FilesGiven: 40, Copied: 120, Skipped: map[string]int{"partially_parsed": 2}},
		{Step: "sast", Status: "unknown", Reason: "output_cap", Copied: 120},
	}
	out := boxResultsView(in, false, "")
	wantWords := []string{
		"no findings reported in 9 of 12 files",
		"3 reported",
		"unknown: part of the files could not be read in full, so the result is not counted (4 of 6 files read)",
		"no findings reported; the program read 41 files, 120 were copied",
		"3 reported in 38 of 40 files; 120 files were copied",
		"unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied",
	}
	for i, w := range wantWords {
		if out[i].Words != w {
			t.Errorf("step %d words = %q, want %q", i, out[i].Words, w)
		}
	}
	raw, err := json.Marshal(out[0])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["files"] != float64(9) || m["files_given"] != float64(12) {
		t.Errorf("json files = %v of %v, want 9 of 12", m["files"], m["files_given"])
	}
	if sk, _ := m["skipped"].(map[string]any); sk["binary"] != float64(2) || sk["too_large"] != float64(1) {
		t.Errorf("json skipped = %v", m["skipped"])
	}
	// A step that read every file puts no skipped member on the page.
	raw, err = json.Marshal(out[1])
	if err != nil {
		t.Fatal(err)
	}
	var fresh map[string]any
	if err := json.Unmarshal(raw, &fresh); err != nil {
		t.Fatal(err)
	}
	if _, has := fresh["skipped"]; has {
		t.Errorf("a step with every file read carries skipped: %s", raw)
	}
}
