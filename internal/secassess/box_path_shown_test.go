package secassess

import (
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// sarifURIs returns every artifact URI of a SARIF document, in order.
func sarifURIs(t *testing.T, data []byte) []string {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("the SARIF does not parse: %v", err)
	}
	var out []string
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			for _, l := range r.Locations {
				out = append(out, l.Physical.Artifact.URI)
			}
		}
	}
	return out
}

// TestCleanBoxPathBackslash: a backslash is a letter of a file's name on a machine where
// it does not separate path elements, so a hostile repository can use one to hide a
// finding unless the path is kept; where it does separate (a Windows daemon) the name
// cannot be told from another file's and is refused. The other structural faults do not
// depend on the machine.
func TestCleanBoxPathBackslash(t *testing.T) {
	names := []string{`a\b.py`, `src\a.py`, `..\..\x.py`, `C:\x.py`, `src/a\b.py`, `\a.py`, `a.py\`}
	for _, p := range names {
		if got := cleanBoxPathOn(p, false); got != p {
			t.Errorf("cleanBoxPathOn(%q, false) = %q, want it kept", p, got)
		}
		if got := cleanBoxPathOn(p, true); got != "" {
			t.Errorf("cleanBoxPathOn(%q, true) = %q, want it refused", p, got)
		}
		want := p
		if runtime.GOOS == "windows" {
			want = ""
		}
		if got := cleanBoxPath(p); got != want {
			t.Errorf("cleanBoxPath(%q) = %q on %s, want %q", p, got, runtime.GOOS, want)
		}
	}
	for _, p := range []string{"", "/a.py", "a/../b.py", `a\b/../c.py`, "a//b.py", "a/", "a\x00b.py"} {
		for _, sep := range []bool{false, true} {
			if got := cleanBoxPathOn(p, sep); got != "" {
				t.Errorf("cleanBoxPathOn(%.30q, %v) = %q, want it refused", p, sep, got)
			}
		}
	}
}

// TestBoxAssembleKeepsAFindingWithABackslashInItsName: on a machine where a backslash is
// a letter of a name, the finding is kept, the name is shown spelled out (so that nothing
// reads it as a separator), and the step counts it. The reference check still sees the
// raw name. The report, the SARIF and the SARIF import all keep it as one place.
func TestBoxAssembleKeepsAFindingWithABackslashInItsName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a backslash separates path elements here, so such a name is refused")
	}
	shownOf := map[string]string{
		`src\a.py`:   "src<U+005C>a.py",
		`..\..\x.py`: "..<U+005C>..<U+005C>x.py",
		`a/b\c.py`:   "a/b<U+005C>c.py",
	}
	var fs []BoxFinding
	i := 0
	for raw := range shownOf {
		f := boxTestFinding(i)
		f.Path = raw
		fs = append(fs, f)
		i++
	}
	for _, step := range []BoxStep{BoxSAST, BoxTests, BoxDAST} {
		var asked []string
		check := func(f BoxFinding) bool { asked = append(asked, f.Path); return true }
		var raw BoxStepRaw
		switch step {
		case BoxSAST:
			raw = sastRaw(fs...)
		case BoxTests:
			raw = BoxStepRaw{Step: BoxTests, Ran: true, HasExit: true, Findings: fs}
		default:
			raw = BoxStepRaw{Step: BoxDAST, Ran: true, Findings: fs}
		}
		res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce, Check: check})[0]
		if len(res.Findings) != len(shownOf) || len(res.Dropped) != 0 {
			t.Fatalf("%s: kept %d of %d, dropped %v", step, len(res.Findings), len(shownOf), res.Dropped)
		}
		for _, k := range res.Findings {
			ok := false
			for _, shown := range shownOf {
				ok = ok || k.Path == shown
			}
			if !ok || !k.SuspiciousPath || strings.Contains(k.Path, `\`) {
				t.Errorf("%s: kept %q (SuspiciousPath %v)", step, k.Path, k.SuspiciousPath)
			}
		}
		if res.SuspiciousPaths != len(shownOf) || !strings.Contains(strings.Join(res.Notes, "\n"), "spelled out") {
			t.Errorf("%s: SuspiciousPaths %d, notes %q", step, res.SuspiciousPaths, res.Notes)
		}
		if step == BoxSAST {
			saw := 0
			for _, p := range asked {
				if _, ok := shownOf[p]; ok {
					saw++
				}
			}
			if saw != len(shownOf) {
				t.Errorf("the reference check saw %d raw names of %d: %q", saw, len(shownOf), asked)
			}
		}
	}

	res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{sastRaw(fs...)}, Nonce: testNonce})
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: res}, nil)
	n := 0
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "- `rule.") {
			continue
		}
		n++
		if strings.Contains(line, `\`) || !strings.Contains(line, "(suspicious file name)") {
			t.Errorf("a finding line shows a backslash or no flag: %q", line)
		}
	}
	if n != len(fs) {
		t.Errorf("%d finding lines for %d findings", n, len(fs))
	}
	for _, shown := range shownOf {
		if !strings.Contains(md, "`"+shown+":") {
			t.Errorf("report.md does not show %q", shown)
		}
	}
	sarif, total, unwritable := BoxSARIF(res, nil)
	if total != len(fs) || unwritable != 0 {
		t.Fatalf("the SARIF holds %d of %d, %d unwritable", total, len(fs), unwritable)
	}
	for _, uri := range sarifURIs(t, sarif) {
		if strings.Contains(uri, `\`) {
			t.Errorf("the SARIF holds a backslash in a place: %q", uri)
		}
	}
	// The import reads a backslash as a separator; the shown form has none, so each name
	// stays the one place it was and every result is kept.
	prep, err := PrepareSARIF(sarif, BoxAssessment, testRun)
	if err != nil || prep.Kept != len(fs) || len(prep.Refused) != 0 {
		t.Fatalf("the import kept %d of %d, refused %v, err %v", prep.Kept, len(fs), prep.Refused, err)
	}
	got := map[string]bool{}
	for _, uri := range sarifURIs(t, prep.Data) {
		got[uri] = true
	}
	for _, shown := range shownOf {
		if !got[shown] {
			t.Errorf("the imported SARIF holds no place %q (has %v)", shown, got)
		}
	}
	for _, shown := range shownOf {
		if FixPathOK(shown) {
			t.Errorf("a fix prompt would take %q", shown)
		}
	}
}

// TestBoxReviewPromptShowsTheNameTheRunKeeps: the model repeats the file name it was
// shown. The prompt therefore shows the name as the run keeps it (spelled out), so a
// comment on a file whose name holds a hidden character, a run of dashes or two spaces
// finds that file; it used to be matched against a name with the characters deleted, and
// dropped as "file_not_shown".
func TestBoxReviewPromptShowsTheNameTheRunKeeps(t *testing.T) {
	names := []string{
		"src/evil\u202etxt.py", // a direction override
		"src/a\x07b.py",
		"src/a  b-----c.py", // two spaces and a run of dashes, folded by a text cleaner
		"src/\xffbad.py",
		"src/\"quoted\".py",
		"src/plain.py",
	}
	if runtime.GOOS != "windows" {
		names = append(names, `src\a.py`)
	}
	const nonce = "f00dfeed"
	var files []BoxReviewFile
	var seen []BoxReviewSeen
	for _, n := range names {
		files = append(files, BoxReviewFile{Path: n, Text: "x = 1\ny = 2\n"})
		seen = append(seen, BoxReviewSeen{Path: n, Lines: 2})
	}
	_, user := BoxReviewPrompt(BoxReviewPromptIn{Source: "folder", Files: files, Nonce: nonce})
	for _, r := range []rune{0x202E, 0x07, 0xFFFD} {
		if strings.ContainsRune(user, r) {
			t.Errorf("the prompt holds the raw U+%04X", r)
		}
	}
	// Read the names back out of the prompt the way the model reads them.
	var cited []string
	for _, line := range strings.Split(user, "\n") {
		if !strings.HasPrefix(line, "<<< file ") {
			continue
		}
		q := strings.TrimSuffix(strings.TrimPrefix(line, "<<< file "), " ["+nonce+"]")
		name, err := strconv.Unquote(q)
		if err != nil {
			t.Fatalf("the name on %q does not unquote: %v", line, err)
		}
		cited = append(cited, name)
	}
	if len(cited) != len(names) {
		t.Fatalf("the prompt names %d files, want %d:\n%s", len(cited), len(names), user)
	}
	raw := reviewRaw()
	raw.Review.Seen = seen
	raw.Review.Comments = nil
	wantSusp := 0
	for i, n := range names {
		shown, susp := BoxEscapePath(n)
		if cited[i] != shown {
			t.Errorf("file %d: the prompt names %q, the run keeps %q", i, cited[i], shown)
		}
		if susp {
			wantSusp++
		}
		raw.Review.Comments = append(raw.Review.Comments, BoxReviewComment{Path: cited[i], Line: 1 + i%2, Severity: "low", Text: "comment " + strconv.Itoa(i)})
	}
	res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
	if res.Status != BoxStatusReviewed || res.Review == nil || len(res.Review.Comments) != len(names) || len(res.Review.Dropped) != 0 {
		t.Fatalf("every comment the model made on a name it was shown must be kept: %+v", res.Review)
	}
	if res.SuspiciousPaths != wantSusp {
		t.Errorf("SuspiciousPaths = %d, want %d", res.SuspiciousPaths, wantSusp)
	}
}

// TestBoxWritersSpellOutARawPathThemselves: report.md and findings.sarif spell a path out
// themselves, so a result that carries a raw name (a caller that skipped the assembly)
// still writes no hidden character and no other file's name. Every other test hands the
// writers a result assembly has already escaped.
func TestBoxWritersSpellOutARawPathThemselves(t *testing.T) {
	raw, shown := "src/evil\u202etxt.py", "src/evil<U+202E>txt.py"
	steps := []BoxStepResult{{
		Step: BoxSAST, Status: BoxStatusFound, Engine: "Opengrep",
		Findings: []BoxFinding{{RuleID: "rule.1", Path: raw, Level: "warning", Line: 3, Message: "m"}},
	}}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: steps}, nil)
	if strings.ContainsRune(md, 0x202E) || !strings.Contains(md, "`"+shown+":3`") || !strings.Contains(md, "(suspicious file name)") {
		t.Errorf("report.md does not show the raw name spelled out and flagged:\n%s", md)
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(line, "eviltxt.py") {
			t.Errorf("a line shows the name with the character deleted: %q", line)
		}
	}
	data, total, unwritable := BoxSARIF(steps, nil)
	if total != 1 || unwritable != 0 {
		t.Fatalf("the SARIF holds %d, %d unwritable", total, unwritable)
	}
	if uris := sarifURIs(t, data); len(uris) != 1 || uris[0] != shown {
		t.Errorf("the SARIF place is %q, want %q", uris, shown)
	}
}

// TestBoxEscapeCoversEveryRuneTheSARIFImportRefuses: the import refuses a place that
// holds one of its hidden runes, so the shown form must hold none of them, or the
// finding would be kept in the report and refused when it is imported. Pinned over every
// code point so that a change to either set shows here.
func TestBoxEscapeCoversEveryRuneTheSARIFImportRefuses(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // a surrogate is not a rune a string can hold
		}
		if hiddenPathRune(r) && !boxEscapeRune(r) {
			t.Errorf("U+%04X is refused by the SARIF import but is not spelled out", r)
		}
	}
}
