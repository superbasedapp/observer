package secassess

import (
	"fmt"
	"strings"
	"testing"
)

func TestBoxUnscannedNameSpellsOutAndCuts(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"src/a.py", "src/a.py"},
		{"a\\b.py", "a<U+005C>b.py"},
		{"c\x01d", "c<U+0001>d"},
		{"e\x7ff", "e<U+007F>f"},
		{"x\u202ey.py", "x<U+202E>y.py"},
		{"bad\xffbyte", "bad<0xFF>byte"},
		{strings.Repeat("a", 256), strings.Repeat("a", 256)},
		{strings.Repeat("a", 257), strings.Repeat("a", 256) + "..."},
		{strings.Repeat("é", 300), strings.Repeat("é", 256) + "..."},
	} {
		if got := BoxUnscannedName(c.raw); got != c.want {
			t.Errorf("BoxUnscannedName(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestNewBoxUnscannedKeepsTheCountAndBoundsTheNames(t *testing.T) {
	// The names come in raw and out spelled out, in name order, and spelling out a second
	// time changes nothing.
	u := NewBoxUnscanned(3, []BoxUnscannedFile{
		{Name: "z\x01", Why: BoxUnscannedControl},
		{Name: "a\\b", Why: BoxUnscannedBackslash},
	})
	if u.Total != 3 || len(u.Files) != 2 || u.Files[0].Name != "a<U+005C>b" || u.Files[1].Name != "z<U+0001>" {
		t.Fatalf("%+v", u)
	}
	again := NewBoxUnscanned(u.Total, u.Files)
	if fmt.Sprint(again) != fmt.Sprint(u) {
		t.Errorf("a second pass changed it: %+v", again)
	}
	// A count below the names kept is never reported: the total is at least the names.
	if v := NewBoxUnscanned(0, []BoxUnscannedFile{{Name: "a", Why: BoxUnscannedUnsafe}}); v.Total != 1 {
		t.Errorf("total %d", v.Total)
	}
	// More names than the bound: the count stays whole, the list is cut, and says so.
	many := make([]BoxUnscannedFile, 0, BoxUnscannedKeep+7)
	for i := range BoxUnscannedKeep + 7 {
		many = append(many, BoxUnscannedFile{Name: fmt.Sprintf("f%04d\\x", i), Why: BoxUnscannedBackslash})
	}
	v := NewBoxUnscanned(2000, many)
	if v.Total != 2000 || len(v.Files) != BoxUnscannedKeep {
		t.Fatalf("total %d names %d", v.Total, len(v.Files))
	}
	if note := BoxUnscannedListNote(v); !strings.Contains(note, "first 500 are listed") || !strings.Contains(note, "other 1500 are counted") {
		t.Errorf("note %q", note)
	}
	if note := BoxUnscannedListNote(NewBoxUnscanned(2, u.Files)); note != "" {
		t.Errorf("a list that holds every name has a note: %q", note)
	}
}

func TestBoxUnscannedWords(t *testing.T) {
	if BoxUnscannedWords(BoxUnscanned{}) != "" {
		t.Error("a run with none has words")
	}
	one := BoxUnscannedWords(BoxUnscanned{Total: 1})
	many := BoxUnscannedWords(BoxUnscanned{Total: 12})
	for _, c := range []struct{ got, want string }{
		{one, "The assessment is incomplete: 1 file of the repository was not scanned."},
		{one, "no step read it"},
		{many, "The assessment is incomplete: 12 files of the repository were not scanned."},
		{many, "no step read them"},
		{many, "a result of no findings says nothing about them"},
	} {
		if !strings.Contains(c.got, c.want) {
			t.Errorf("%q lacks %q", c.got, c.want)
		}
	}
	// Every closed reason has words of its own; one it does not know reads as the general one.
	seen := map[string]string{}
	for _, code := range []string{BoxUnscannedControl, BoxUnscannedBackslash, BoxUnscannedTooLong, BoxUnscannedUnsafe, "future_reason"} {
		w := BoxUnscannedWhy(code)
		if w == "" || seen[w] != "" {
			t.Errorf("%s: %q (already %q)", code, w, seen[w])
		}
		seen[w] = code
	}
}

// docWithSteps is a doc whose steps answered: one that found something, one that did not,
// one that never ran.
func docWithSteps() BoxDoc {
	return BoxDoc{
		RunID: "run", Project: "demo", Source: "repository", Repo: "https://github.com/acme/app", Commit: strings.Repeat("a", 40), Files: 4, Bytes: 100, BoxesDeleted: true,
		Steps: []BoxStepResult{
			{Step: BoxSAST, Status: BoxStatusFound, Engine: "opengrep", Findings: []BoxFinding{{Path: "app.py", RuleID: "python.eval", Level: "error", Line: 1}}},
			{Step: BoxSecrets, Status: BoxStatusNoneReported},
			{Step: BoxSCA, Status: BoxStatusNotRun, Reason: "not_run"},
		},
	}
}

// The report lists every file that was not unpacked under its spelled-out name with the
// reason and says the assessment is incomplete, at the top, in its own section and on each
// step that answered. A raw name handed to the writer is spelled out by the writer.
func TestBoxReportListsTheFilesThatWereNotScanned(t *testing.T) {
	d := docWithSteps()
	d.Unscanned = &BoxUnscanned{Total: 3, Files: []BoxUnscannedFile{
		{Name: "src/a\\b.py", Why: BoxUnscannedBackslash},
		{Name: "src/c\x01d.py", Why: BoxUnscannedControl},
		{Name: "src/e\x7ff.py", Why: BoxUnscannedControl},
	}}
	BoxNoteUnscanned(d.Steps, d.Unscanned)
	md := BoxReportMarkdown(d, nil)
	for _, want := range []string{
		"**The assessment is incomplete: 3 files of the repository were not scanned.",
		"## Files not scanned",
		"- `src/a<U+005C>b.py`: its name holds a backslash.",
		"- `src/c<U+0001>d.py`: its name holds a control character or DEL.",
		"- `src/e<U+007F>f.py`: its name holds a control character or DEL.",
		"Review them yourself, or rename them in a copy of the repository",
		"3 files of the repository were not scanned, so this result does not cover them",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
	// The banner comes before the first section, so it is read first.
	if i, j := strings.Index(md, "The assessment is incomplete"), strings.Index(md, "## What this is"); i < 0 || j < 0 || i > j {
		t.Errorf("the incomplete banner is not at the top (%d, %d)", i, j)
	}
	// No raw backslash, control character or DEL reaches the file.
	if strings.ContainsAny(md, "\\\x01\x7f") {
		t.Errorf("a raw character reached the report:\n%q", md)
	}
	// The step that found something and the one that found nothing carry the note; the one
	// that never ran does not (it already says it is not a result).
	if n := strings.Count(md, "so this result does not cover them"); n != 2 {
		t.Errorf("the note is on %d steps, want 2:\n%s", n, md)
	}
	if got := d.Steps[2].Notes; len(got) != 0 {
		t.Errorf("a step that did not run has a note: %v", got)
	}
}

// A list that holds fewer names than the count says so, and still counts every file.
func TestBoxReportSaysWhenTheListIsShorterThanTheCount(t *testing.T) {
	d := docWithSteps()
	u := NewBoxUnscanned(900, []BoxUnscannedFile{{Name: "a\\b", Why: BoxUnscannedBackslash}})
	d.Unscanned = &u
	md := BoxReportMarkdown(d, nil)
	for _, want := range []string{"900 files of the repository were not scanned", "Only the first 1 are listed by name; the other 899 are counted and not named."} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
}

// A run with none shows nothing new: the report is byte for byte the one it was, whether the
// value is absent or empty, and it carries none of the new words.
func TestBoxReportWithNoUnscannedFilesShowsNothingNew(t *testing.T) {
	base := BoxReportMarkdown(docWithSteps(), nil)
	for name, u := range map[string]*BoxUnscanned{"nil": nil, "empty": {}, "zero total": {Total: 0}} {
		d := docWithSteps()
		d.Unscanned = u
		BoxNoteUnscanned(d.Steps, d.Unscanned)
		if md := BoxReportMarkdown(d, nil); md != base {
			t.Errorf("%s: the report changed:\n%s", name, md)
		}
	}
	for _, not := range []string{"incomplete", "Files not scanned", "were not scanned", "was not scanned"} {
		if strings.Contains(base, not) {
			t.Errorf("a run with none says %q", not)
		}
	}
}

func TestBoxNoteUnscannedOnlyNotesTheStepsThatAnswered(t *testing.T) {
	steps := []BoxStepResult{
		{Step: BoxSAST, Status: BoxStatusFound},
		{Step: BoxSecrets, Status: BoxStatusNoneReported},
		{Step: BoxSCA, Status: BoxStatusUnknown},
		{Step: BoxIaC, Status: BoxStatusNotRun},
		{Step: BoxTests, Status: BoxStatusObserved},
		{Step: BoxReview, Status: BoxStatusReviewed},
	}
	BoxNoteUnscanned(steps, &BoxUnscanned{Total: 1})
	for i, want := range []int{1, 1, 0, 0, 0, 1} {
		if len(steps[i].Notes) != want {
			t.Errorf("%s has %d notes, want %d", steps[i].Step, len(steps[i].Notes), want)
		}
	}
	if !strings.Contains(steps[0].Notes[0], "1 file of the repository was not scanned, so this result does not cover it") {
		t.Errorf("%q", steps[0].Notes[0])
	}
}
