package secassess

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestBoxStatusWordsCoverNamesTheFilesRead: a step that read fewer files than it was
// given says so beside its status ("no findings reported in 9 of 12 files"), whatever
// the status, and a step that read every file (or did not say how many it was given)
// reads exactly as it did before. One row per rule.
func TestBoxStatusWordsCoverNamesTheFilesRead(t *testing.T) {
	cases := []struct {
		name        string
		status      BoxStatus
		reason      string
		findings    int
		read, given int
		want        string
	}{
		{"none reported, files skipped", BoxStatusNoneReported, "", 0, 9, 12, "no findings reported in 9 of 12 files"},
		{"found, files skipped", BoxStatusFound, "", 3, 9, 12, "3 reported in 9 of 12 files"},
		{"none reported, nothing read at all", BoxStatusNoneReported, "", 0, 0, 5, "no findings reported in 0 of 5 files"},
		{"one file given and not read", BoxStatusNoneReported, "", 0, 0, 1, "no findings reported in 0 of 1 files"},
		{"unknown names the count too", BoxStatusUnknown, "scan_incomplete", 0, 9, 12, "unknown: part of the files could not be read in full, so the result is not counted (9 of 12 files read)"},
		{"every file read", BoxStatusNoneReported, "", 0, 12, 12, "no findings reported"},
		{"every file read, found", BoxStatusFound, "", 2, 12, 12, "2 reported"},
		{"the step did not say how many it was given", BoxStatusNoneReported, "", 0, 9, 0, "no findings reported"},
		{"read more than given is not a count", BoxStatusNoneReported, "", 0, 13, 12, "no findings reported"},
		{"unknown with every file read", BoxStatusUnknown, "timeout", 0, 12, 12, "unknown: it did not finish in time"},
		{"not run has no count", BoxStatusNotRun, "not_selected", 0, 0, 12, "not run: it was not selected"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := BoxStatusWordsCover(c.status, c.reason, c.findings, c.read, c.given); got != c.want {
				t.Errorf("BoxStatusWordsCover = %q, want %q", got, c.want)
			}
		})
	}
	// With no counts the cover words are the count words, so the older entry point
	// is the same sentence.
	for _, st := range []BoxStatus{BoxStatusFound, BoxStatusNoneReported, BoxStatusUnknown, BoxStatusNotRun} {
		if a, b := BoxStatusWordsCount(st, "timeout", 3), BoxStatusWordsCover(st, "timeout", 3, 0, 0); a != b {
			t.Errorf("status %s: count words %q differ from cover words with no counts %q", st, a, b)
		}
	}
}

// TestBoxStatusWordsCopiedNamesTheFilesCopied: the code-rules step's status carries the files the
// program read and the files copied as two facts, in the shapes below, and a step that does not say
// how many were copied reads exactly as it did.
func TestBoxStatusWordsCopiedNamesTheFilesCopied(t *testing.T) {
	cases := []struct {
		name                string
		status              BoxStatus
		reason              string
		findings            int
		read, given, copied int
		want                string
	}{
		{"none reported, every file read", BoxStatusNoneReported, "", 0, 41, 0, 120, "no findings reported; the program read 41 files, 120 were copied"},
		{"none reported, every file read and given", BoxStatusNoneReported, "", 0, 41, 41, 120, "no findings reported; the program read 41 files, 120 were copied"},
		{"found, every file read", BoxStatusFound, "", 3, 41, 0, 120, "3 reported; the program read 41 files, 120 were copied"},
		{"none reported, the program read nothing", BoxStatusNoneReported, "", 0, 0, 0, 120, "no findings reported; the program read 0 files, 120 were copied"},
		{"one file read, one copied", BoxStatusNoneReported, "", 0, 1, 0, 1, "no findings reported; the program read 1 file, 1 was copied"},
		{"one file read of many copied", BoxStatusFound, "", 1, 1, 0, 2, "1 reported; the program read 1 file, 2 were copied"},
		{"some files not read in full", BoxStatusNoneReported, "", 0, 38, 40, 120, "no findings reported in 38 of 40 files; 120 files were copied"},
		{"found, some files not read in full", BoxStatusFound, "", 3, 38, 40, 120, "3 reported in 38 of 40 files; 120 files were copied"},
		{"nothing read, files given", BoxStatusNoneReported, "", 0, 0, 5, 120, "no findings reported in 0 of 5 files; 120 files were copied"},
		{"some not read in full, one copied", BoxStatusNoneReported, "", 0, 0, 1, 1, "no findings reported in 0 of 1 files; 1 file was copied"},
		{"unknown says only the copied count", BoxStatusUnknown, "output_cap", 0, 0, 0, 120, "unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied"},
		{"unknown with a read count keeps it", BoxStatusUnknown, "scan_incomplete", 0, 9, 12, 120, "unknown: part of the files could not be read in full, so the result is not counted (9 of 12 files read); 120 files were copied"},
		{"unknown, one file copied", BoxStatusUnknown, "timeout", 0, 0, 0, 1, "unknown: it did not finish in time; 1 file was copied"},
		{"not run is unchanged", BoxStatusNotRun, "not_selected", 0, 0, 0, 120, "not run: it was not selected"},
		{"a step that did not say how many were copied", BoxStatusNoneReported, "", 0, 41, 0, 0, "no findings reported"},
		{"found, copied not said, files not read in full", BoxStatusFound, "", 3, 9, 12, 0, "3 reported in 9 of 12 files"},
		{"unknown, copied not said", BoxStatusUnknown, "timeout", 0, 0, 0, 0, "unknown: it did not finish in time"},
		{"a negative read count is no count", BoxStatusNoneReported, "", 0, -3, 0, 120, "no findings reported; the program read 0 files, 120 were copied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := BoxStatusWordsCopied(c.status, c.reason, c.findings, c.read, c.given, c.copied); got != c.want {
				t.Errorf("BoxStatusWordsCopied = %q, want %q", got, c.want)
			}
		})
	}
	// Whatever else is said, a status with no copied count is the cover words.
	for _, st := range []BoxStatus{BoxStatusFound, BoxStatusNoneReported, BoxStatusUnknown, BoxStatusNotRun} {
		for _, c := range [][2]int{{9, 12}, {12, 12}, {0, 0}, {13, 12}} {
			if a, b := BoxStatusWordsCover(st, "timeout", 3, c[0], c[1]), BoxStatusWordsCopied(st, "timeout", 3, c[0], c[1], 0); a != b {
				t.Errorf("status %s, read %d of %d: cover words %q differ from copied words with no count %q", st, c[0], c[1], a, b)
			}
		}
	}
}

// TestBoxStepWordsCarryTheCopiedCount: the count rides the step result, so the report's table row and
// the run row (BoxStatusWords) say it, and a step with no count reads as before.
func TestBoxStepWordsCarryTheCopiedCount(t *testing.T) {
	r := BoxAssemble(BoxAssembleIn{
		Raw: []BoxStepRaw{{
			Step: BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Files: 41, Copied: 120,
			Findings: []BoxFinding{{Step: BoxSAST, RuleID: "python.eval-request-input", Path: "observer-canary-" + testNonce + "/probe.py", Level: "warning", Line: 6}},
		}, {Step: BoxSecrets, Ran: true, EngineOutcome: "clean", EngineCanary: true, Files: 3, Copied: -4}},
		Nonce: testNonce,
	})
	if r[0].Copied != 120 || r[1].Copied != 0 {
		t.Fatalf("copied = %d and %d, want 120 and 0 (a negative count is none)", r[0].Copied, r[1].Copied)
	}
	if got, want := BoxStatusWords(r[0]), "no findings reported; the program read 41 files, 120 were copied"; got != want {
		t.Errorf("words = %q (status %s, %s), want %q", got, r[0].Status, r[0].Reason, want)
	}
	d := BoxDoc{RunID: "run", Project: "demo", Files: 120, Bytes: 2048, Started: time.Now(), Ended: time.Now(), BoxesDeleted: true, Steps: r[:1]}
	if md := BoxReportMarkdown(d, nil); !strings.Contains(md, "| no findings reported; the program read 41 files, 120 were copied |") {
		t.Errorf("the report's step row does not carry the counts:\n%s", md)
	}
}

// TestBoxAssembleCarriesTheFileCounts: the counts a step hands over come out on its
// result as data, with the closed reasons only, and the step's words say them.
func TestBoxAssembleCarriesTheFileCounts(t *testing.T) {
	raw := BoxStepRaw{
		Step: BoxSecrets, Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "Observer detectors",
		Files: 9, FilesGiven: 12,
		Skipped: map[string]int{BoxSkipTooLarge: 1, BoxSkipBinary: 2, BoxSkipUnreadable: 0, "made_up_by_a_box": 4, BoxSkipPartial: -3},
	}
	got := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: "abcdef012345"})
	if len(got) != 1 {
		t.Fatalf("results = %d, want 1", len(got))
	}
	r := got[0]
	if r.Status != BoxStatusNoneReported {
		t.Fatalf("status = %q (%q), want none_reported", r.Status, r.Reason)
	}
	if r.Files != 9 || r.FilesGiven != 12 {
		t.Errorf("files = %d of %d, want 9 of 12", r.Files, r.FilesGiven)
	}
	if want := map[string]int{BoxSkipTooLarge: 1, BoxSkipBinary: 2}; !reflect.DeepEqual(r.Skipped, want) {
		t.Errorf("skipped = %v, want %v (closed reasons with a positive count only)", r.Skipped, want)
	}
	if w := BoxStatusWords(r); w != "no findings reported in 9 of 12 files" {
		t.Errorf("status words = %q", w)
	}
	if n := BoxSkippedTotal(r.Skipped); n != 3 {
		t.Errorf("skipped total = %d, want 3", n)
	}

	// A step that did not count (its self-test did not come back) keeps the counts
	// and still says how much it read; it never reads as a result.
	raw.EngineCanary = false
	r = BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: "abcdef012345"})[0]
	if r.Status != BoxStatusUnknown || r.FilesGiven != 12 {
		t.Fatalf("a step with a failed self-test = %q with %d given, want unknown with 12", r.Status, r.FilesGiven)
	}
	if w := BoxStatusWords(r); !strings.HasPrefix(w, "unknown: ") || !strings.HasSuffix(w, "(9 of 12 files read)") {
		t.Errorf("status words = %q", w)
	}
}

// TestBoxReportSaysTheFilesRead: report.md's table row carries the same words.
func TestBoxReportSaysTheFilesRead(t *testing.T) {
	now := time.Now()
	d := BoxDoc{
		RunID: "run", Project: "demo", Files: 12, Bytes: 2048, Started: now, Ended: now, BoxesDeleted: true,
		Steps: []BoxStepResult{{Step: BoxSecrets, Status: BoxStatusNoneReported, Files: 9, FilesGiven: 12, Skipped: map[string]int{BoxSkipBinary: 3}}},
	}
	md := BoxReportMarkdown(d, nil)
	if !strings.Contains(md, "| no findings reported in 9 of 12 files |") {
		t.Errorf("the report's step row does not carry the files read:\n%s", md)
	}
}

// TestBoxCoverageWordsReadAsNoClearance: the sentences the counts add never read as a
// clearance (the shared list of testdata/clearance_words.json).
func TestBoxCoverageWordsReadAsNoClearance(t *testing.T) {
	banned := rdBannedPattern(t)
	for _, st := range []BoxStatus{BoxStatusFound, BoxStatusNoneReported, BoxStatusUnknown, BoxStatusNotRun} {
		for _, c := range [][2]int{{9, 12}, {0, 5}, {1, 2}} {
			s := BoxStatusWordsCover(st, "scan_incomplete", 3, c[0], c[1])
			if m := banned.FindString(s); m != "" {
				t.Errorf("%q reads as a clearance (%q)", s, m)
			}
		}
	}
	// The copied-count shapes: every status, with and without an "N of M", with the program
	// reading nothing, one file and many, and with one file copied and many.
	for _, st := range []BoxStatus{BoxStatusFound, BoxStatusNoneReported, BoxStatusUnknown, BoxStatusNotRun} {
		for _, reason := range []string{"", BoxReasonOutputCap, BoxReasonPartial, "scan_incomplete", "timeout"} {
			for _, c := range [][2]int{{9, 12}, {0, 5}, {1, 2}, {41, 0}, {41, 41}, {0, 0}, {1, 0}} {
				for _, copied := range []int{0, 1, 120} {
					s := BoxStatusWordsCopied(st, reason, 3, c[0], c[1], copied)
					if m := banned.FindString(s); m != "" {
						t.Errorf("%q reads as a clearance (%q)", s, m)
					}
				}
			}
		}
	}
}

// TestBoxSkipReasonsAreTheClosedTable: BoxCleanSkipped keeps exactly the table's
// reasons, in no order that depends on the input map.
func TestBoxSkipReasonsAreTheClosedTable(t *testing.T) {
	if got, want := BoxSkipReasons(), []string{"too_large", "binary", "unreadable", "partially_parsed"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons = %v, want %v", got, want)
	}
	if BoxCleanSkipped(nil) != nil || BoxCleanSkipped(map[string]int{"too_large": 0}) != nil {
		t.Error("a map with no positive count of a closed reason must clean to nil")
	}
	in := map[string]int{"binary": 1 << 40}
	if got := BoxCleanSkipped(in); got["binary"] != 1<<30 {
		t.Errorf("a count is bounded: got %d", got["binary"])
	}
	// The returned list is a copy.
	r := BoxSkipReasons()
	r[0] = "changed"
	if BoxSkipReasons()[0] != "too_large" {
		t.Error("BoxSkipReasons returned its own table")
	}
}
