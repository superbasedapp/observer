package secassess

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// hostileUnscannedFiles are the names the fetch unpack keeps for a repository of n files
// whose names hold 256 control characters each (cut at 256 characters and spelled out).
func hostileUnscannedFiles(n int) []BoxUnscannedFile {
	files := make([]BoxUnscannedFile, 0, n)
	for i := range n {
		files = append(files, BoxUnscannedFile{Name: BoxUnscannedName(fmt.Sprintf("d%03d/", i) + strings.Repeat("\x01", 256)), Why: BoxUnscannedControl})
	}
	return files
}

// The list a run keeps is bounded by size as well as by count: 500 names that spell out to
// a megabyte are cut to what the run record can hold, the count stays whole and the list
// says it is shorter. Cutting again changes nothing.
func TestNewBoxUnscannedIsBoundedBySize(t *testing.T) {
	files := hostileUnscannedFiles(BoxUnscannedKeep)
	u := NewBoxUnscanned(500, files)
	data, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	if u.Total != 500 || len(u.Files) == 0 || len(u.Files) >= 500 || len(data) > BoxUnscannedBytes+64 {
		t.Fatalf("total %d, %d names, %d bytes (bound %d)", u.Total, len(u.Files), len(data), BoxUnscannedBytes)
	}
	if u.Files[0].Name != files[0].Name {
		t.Errorf("the names kept are not the first in name order: %q", u.Files[0].Name)
	}
	want := fmt.Sprintf("Only the first %d are listed by name; the other %d are counted and not named.", len(u.Files), 500-len(u.Files))
	if got := BoxUnscannedListNote(u); got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
	if again := NewBoxUnscanned(u.Total, u.Files); !reflect.DeepEqual(again, u) {
		t.Errorf("a second pass changed the value: %d names, then %d", len(u.Files), len(again.Files))
	}
}

// What the bound leaves alone, and the edge where it removes every name.
func TestNewBoxUnscannedBoundCases(t *testing.T) {
	short := func(n int) []BoxUnscannedFile {
		fs := make([]BoxUnscannedFile, 0, n)
		for i := range n {
			fs = append(fs, BoxUnscannedFile{Name: fmt.Sprintf("a/f%04d\\x", i), Why: BoxUnscannedBackslash})
		}
		return fs
	}
	for _, tc := range []struct {
		name   string
		total  int
		files  []BoxUnscannedFile
		names  int
		wantTo int
		note   string
	}{
		{"500 short names fit", 500, short(500), 500, 500, ""},
		{"600 short names are cut by count", 700, short(600), 500, 700, "Only the first 500 are listed by name; the other 200 are counted and not named."},
		{"a total below the names handed in", 10, short(600), 500, 600, "Only the first 500 are listed by name; the other 100 are counted and not named."},
		{"a name too big for the bound", 1, []BoxUnscannedFile{{Name: strings.Repeat("a", 1<<20), Why: BoxUnscannedUnsafe}}, 0, 1, "No names are listed; the count is all this run keeps of them."},
		{"a count alone", 7, nil, 0, 7, "No names are listed; the count is all this run keeps of them."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := NewBoxUnscanned(tc.total, tc.files)
			if len(u.Files) != tc.names || u.Total != tc.wantTo || BoxUnscannedListNote(u) != tc.note {
				t.Fatalf("%d names, total %d, note %q", len(u.Files), u.Total, BoxUnscannedListNote(u))
			}
			if tc.names == 0 && u.Files != nil {
				t.Errorf("an empty list is not nil: %#v", u.Files)
			}
		})
	}
}

// The bounded list keeps the report and the findings file small: the hostile repository
// no longer makes either one a megabyte.
func TestBoxUnscannedProbeKeepsTheWritersSmall(t *testing.T) {
	u := NewBoxUnscanned(500, hostileUnscannedFiles(500))
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Unscanned: &u}, nil)
	if len(md) > 100<<10 || !strings.Contains(md, "The assessment is incomplete: 500 files of the repository were not scanned.") || !strings.Contains(md, "## Files not scanned") {
		t.Errorf("the report is %d bytes or lacks the banner", len(md))
	}
	data, total, _ := BoxSARIF(incompleteSteps()[:1], &u)
	if len(data) > 100<<10 || total != 2 {
		t.Errorf("the findings file is %d bytes (%d results)", len(data), total)
	}
	d := decodeUnscannedSarif(t, data)
	if inv := d.Runs[0].Invocations; len(inv) != 1 || inv[0].ExecutionSuccessful == nil || *inv[0].ExecutionSuccessful {
		t.Errorf("the findings file lost the marker: %+v", inv)
	}
}

// A run record that holds the count and no names (the fallback when the list will not fit)
// still says the assessment is incomplete, and says why no names follow.
func TestBoxReportOfACountOnlyRecordSaysNoNamesAreListed(t *testing.T) {
	u := BoxUnscanned{Total: 7}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Unscanned: &u}, nil)
	for _, want := range []string{"The assessment is incomplete: 7 files of the repository were not scanned.", "## Files not scanned", "No names are listed; the count is all this run keeps of them."} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "\n- `") {
		t.Errorf("the report lists a name:\n%s", md)
	}
	s := BoxUnscannedSARIFText(u)
	if !strings.Contains(s, "7 files of the repository were not scanned") || strings.Contains(s, "Files not scanned:") || !strings.Contains(s, "No names are listed") {
		t.Errorf("the findings file's warning: %q", s)
	}
}

// The name the prompt shows needs no escape of its own: for every character, strconv.Quote
// of the shown name is the name in quotes, so a model that repeats what it was shown writes
// JSON a parser reads. A private-use or unassigned character outside the BMP used to be
// shown raw and quoted as \U000f0000, which JSON does not know.
func TestBoxFencePathNeedsNoEscapeWhenQuoted(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r == '"' || (r >= 0xD800 && r <= 0xDFFF) {
			continue
		}
		shown := boxFencePath("src/" + string(r) + "x.py")
		if q := strconv.Quote(shown); q != `"`+shown+`"` {
			t.Fatalf("U+%04X is shown as %q and quoted as %s", r, shown, q)
		}
	}
	for _, raw := range []string{"src/\xffx.py", "src/\xed\xa0\x80x.py", "src/a\xc3"} {
		shown := boxFencePath(raw)
		if q := strconv.Quote(shown); q != `"`+shown+`"` {
			t.Errorf("%q is shown as %q and quoted as %s", raw, shown, q)
		}
	}
}

// The characters that were shown raw before are spelled out and flagged; names made of
// printable characters are untouched.
func TestBoxEscapePathSpellsOutPrivateUseAndUnassigned(t *testing.T) {
	for in, want := range map[string]string{
		"src/\U000f0000icon.py": "src/<U+F0000>icon.py",
		"src/\ue000a.py":        "src/<U+E000>a.py",
		"src/\U0010ffffz":       "src/<U+10FFFF>z",
		"src/\u0378z":           "src/<U+0378>z",
	} {
		shown, susp := BoxEscapePath(in)
		if shown != want || !susp {
			t.Errorf("%q: shown %q (suspicious %v), want %q", in, shown, susp, want)
		}
	}
	for _, in := range []string{"src/h\u00e9llo/\u65e5\u672c\u8a9e.py", "src/emoji\U0001F600.py", "a b/c-d_e.py"} {
		if shown, susp := BoxEscapePath(in); shown != in || susp {
			t.Errorf("%q changed to %q (suspicious %v)", in, shown, susp)
		}
	}
}

// The prompt of a review shows a plane-15 name with no escape in it.
func TestBoxReviewPromptShowsAPlaneFifteenNameWithNoEscape(t *testing.T) {
	_, user := BoxReviewPrompt(BoxReviewPromptIn{Source: "folder", Nonce: "f00dfeed", Files: []BoxReviewFile{{Path: "src/\U000f0000icon.py", Text: "x = 1\n"}}})
	var line string
	for _, l := range strings.Split(user, "\n") {
		if strings.HasPrefix(l, "<<< file ") {
			line = l
		}
	}
	if !strings.Contains(line, `"src/<U+F0000>icon.py"`) || strings.Contains(line, `\`) {
		t.Errorf("the name line is %q", line)
	}
}

// The names are inside the review's byte budget: sixty files with tiny bodies and names that
// spell out to almost 9 KB each no longer make a half-megabyte prompt. The files left out
// are counted as over the budget, and the prompt says how many.
func TestBoxReviewSelectCountsTheNamesInTheBudget(t *testing.T) {
	var cands []BoxReviewCand
	for i := range 60 {
		cands = append(cands, BoxReviewCand{Path: "d/" + strings.Repeat("\u202e", 1100) + fmt.Sprintf("%02d.py", i), Size: 600})
	}
	sel := BoxReviewSelect(cands, nil, nil, BoxReviewMaxFiles, BoxReviewMaxBytes, BoxReviewMaxFileBytes)
	var files []BoxReviewFile
	total := int64(0)
	for _, p := range sel.Picked {
		files = append(files, BoxReviewFile{Path: p.Path, Text: strings.Repeat("x", 600)})
		total += 600 + BoxReviewNameBytes(p.Path)
	}
	if len(sel.Picked) < 10 || len(sel.Picked) >= 30 || total > BoxReviewMaxBytes {
		t.Fatalf("%d files picked, %d bytes counted (budget %d)", len(sel.Picked), total, BoxReviewMaxBytes)
	}
	if left := sel.Skipped[SkipOverBudget]; left != 60-len(sel.Picked) {
		t.Errorf("%d left out as over the budget, want %d", left, 60-len(sel.Picked))
	}
	_, user := BoxReviewPrompt(BoxReviewPromptIn{Source: "folder", Files: files, Nonce: "f00dfeed", Skipped: sel.Skipped})
	if len(user) > BoxReviewMaxBytes+4096 {
		t.Errorf("the prompt is %d bytes, the budget is %d", len(user), BoxReviewMaxBytes)
	}
	if want := fmt.Sprintf("; %d others were left out", 60-len(sel.Picked)); !strings.Contains(user, want) {
		t.Errorf("the prompt does not say what was left out (%q)", want)
	}
}

// The cmd layer's running total uses the same rule: a file whose name does not fit is left out
// even when its text would.
func TestBoxReviewChargeCountsTheName(t *testing.T) {
	long := "d/" + strings.Repeat("\u202e", 1100) + ".py"
	if cost, fits := BoxReviewCharge(BoxReviewMaxBytes-1000, 50, "a.py"); !fits || cost != 50+BoxReviewNameBytes("a.py") {
		t.Errorf("a short name: cost %d, fits %v", cost, fits)
	}
	if cost, fits := BoxReviewCharge(BoxReviewMaxBytes-1000, 50, long); fits || cost < 8800 {
		t.Errorf("a long name: cost %d, fits %v", cost, fits)
	}
}
