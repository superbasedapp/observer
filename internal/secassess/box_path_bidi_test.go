package secassess

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

var boxBidiRunes = []rune{0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}

// TestCleanBoxPathRefusesOnlyWhatIsNotAProjectPath: a control, a DEL, a bidirectional
// control or an invisible character is NOT a reason to refuse a path (a hostile repository
// could hide findings that way); what stays refused is what names no file in the project.
func TestCleanBoxPathRefusesOnlyWhatIsNotAProjectPath(t *testing.T) {
	var kept []string
	for _, r := range boxBidiRunes {
		kept = append(kept, "src/a"+string(r)+"b.py", string(r)+"a.py", "a.py"+string(r), "dir"+string(r)+"/a.py")
	}
	kept = append(kept,
		"src/a\nb.py", "src/\x1b[31mred.py", "src/a\tb.py", "src/a\x07b.py", "src/a\x7fb.py", "src/a\u0085b.py",
		"src/a\u200bb.py", "src/a\u2028b.py", "src/\xffbad.py",
		"src/a.py", "src/été.py", "源/文.py", "src/ .py", "src/\u2065.py", "src/\u206a.py")
	for _, p := range kept {
		if got := cleanBoxPath(p); got != p {
			t.Errorf("cleanBoxPath(%+q) = %q, want it kept exactly", p, got)
		}
	}
	refused := []string{"", "/abs/a.py", "a/../b.py", "..", "a//b.py", "a/", "a\x00b.py", strings.Repeat("a", BoxMaxPath+1)}
	for _, p := range refused {
		if got := cleanBoxPath(p); got != "" {
			t.Errorf("cleanBoxPath(%.40q) = %q, want it refused", p, got)
		}
	}
	if got := cleanBoxPath(strings.Repeat("a", BoxMaxPath)); got == "" {
		t.Error("a path of exactly the longest length was refused")
	}
}

func TestBoxEscapePath(t *testing.T) {
	cases := []struct {
		name, in, want string
		susp           bool
	}{
		{"plain", "src/a.py", "src/a.py", false},
		{"accent and script", "src/été/文.py", "src/été/文.py", false},
		{"plain space", "src/a b.py", "src/a b.py", false},
		{"bidi override", "src/evil\u202etxt.py", "src/evil<U+202E>txt.py", true},
		{"newline", "src/a\nb.py", "src/a<U+000A>b.py", true},
		{"escape", "src/\x1b[31mred.py", "src/<U+001B>[31mred.py", true},
		{"bell", "src/a\x07b.py", "src/a<U+0007>b.py", true},
		{"tab", "src/a\tb.py", "src/a<U+0009>b.py", true},
		{"delete", "src/a\x7fb.py", "src/a<U+007F>b.py", true},
		{"c1", "src/a\u0085b.py", "src/a<U+0085>b.py", true},
		{"zero width space", "src/a\u200bb.py", "src/a<U+200B>b.py", true},
		{"soft hyphen", "src/a\u00adb.py", "src/a<U+00AD>b.py", true},
		{"byte order mark", "\ufeffsrc/a.py", "<U+FEFF>src/a.py", true},
		{"line separator", "src/a\u2028b.py", "src/a<U+2028>b.py", true},
		{"paragraph separator", "src/a\u2029b.py", "src/a<U+2029>b.py", true},
		{"no-break space", "src/a\u00a0b.py", "src/a<U+00A0>b.py", true},
		{"backtick", "src/a`b.py", "src/a<U+0060>b.py", true},
		{"backslash", "src/a\\b.py", "src/a<U+005C>b.py", true},
		{"windows style name", "..\\..\\x.py", "..<U+005C>..<U+005C>x.py", true},
		{"invalid byte", "src/\xffbad.py", "src/<0xFF>bad.py", true},
		{"cut rune", "src/\xe2\x80", "src/<0xE2><0x80>", true},
		{"two at once", "a\u202e\x07b", "a<U+202E><U+0007>b", true},
	}
	for _, c := range cases {
		got, susp := BoxEscapePath(c.in)
		if got != c.want || susp != c.susp {
			t.Errorf("%s: BoxEscapePath(%+q) = %q, %v; want %q, %v", c.name, c.in, got, susp, c.want, c.susp)
		}
		// Escaping the shown form again changes nothing, so every writer may apply it.
		if again, s2 := BoxEscapePath(got); again != got || s2 {
			t.Errorf("%s: escaping %q again gave %q, %v", c.name, got, again, s2)
		}
		for _, r := range got {
			if boxEscapeRune(r) {
				t.Errorf("%s: the shown form %q still holds U+%04X", c.name, got, r)
			}
		}
	}
	for _, r := range boxBidiRunes {
		if got, susp := BoxEscapePath("a" + string(r) + "b"); !susp || strings.ContainsRune(got, r) {
			t.Errorf("U+%04X: %q, %v", r, got, susp)
		}
	}
}

// hostilePaths are names a hostile repository can hold; every one must keep its finding.
var hostilePaths = map[string]string{
	"src/evil\u202etxt.py":    "src/evil<U+202E>txt.py",
	"src/a\nb.py":             "src/a<U+000A>b.py",
	"src/\x1b[31mred.py":      "src/<U+001B>[31mred.py",
	"src/a\u0085b.py":         "src/a<U+0085>b.py",
	"src/a\u200bb.py":         "src/a<U+200B>b.py",
	"src/a\x7fb.py":           "src/a<U+007F>b.py",
	"src/\u2066x\u2069.py":    "src/<U+2066>x<U+2069>.py",
	"src/plain.py":            "src/plain.py",
	"src/été.py":              "src/été.py",
	"src/\xff\xfe-not-utf8.c": "src/<0xFF><0xFE>-not-utf8.c",
}

func hostileFindings() []BoxFinding {
	var fs []BoxFinding
	i := 0
	for raw := range hostilePaths {
		f := boxTestFinding(i)
		f.Path = raw
		fs = append(fs, f)
		i++
	}
	return fs
}

// TestBoxAssembleKeepsFindingsWithHiddenPaths: a finding is never dropped because its
// file name holds a control or bidirectional character. The reference check sees the
// RAW name (it opens the file on this machine), what is kept is the spelled-out name,
// the finding says so, and the step counts and notes it.
func TestBoxAssembleKeepsFindingsWithHiddenPaths(t *testing.T) {
	for _, step := range []BoxStep{BoxSAST, BoxTests} {
		var asked []string
		check := func(f BoxFinding) bool { asked = append(asked, f.Path); return true }
		var raw BoxStepRaw
		if step == BoxSAST {
			raw = sastRaw(hostileFindings()...)
		} else {
			raw = BoxStepRaw{Step: BoxTests, Ran: true, HasExit: true, Findings: hostileFindings()}
		}
		res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce, Check: check})[0]
		if len(res.Findings) != len(hostilePaths) || len(res.Dropped) != 0 {
			t.Fatalf("%s: kept %d of %d, dropped %v", step, len(res.Findings), len(hostilePaths), res.Dropped)
		}
		susp := 0
		for _, k := range res.Findings {
			want := false
			for name, shown := range hostilePaths {
				if shown == k.Path {
					want = name != shown
				}
			}
			if k.SuspiciousPath != want {
				t.Errorf("%s: %q SuspiciousPath = %v, want %v", step, k.Path, k.SuspiciousPath, want)
			}
			if k.SuspiciousPath {
				susp++
			}
			for _, r := range k.Path {
				if boxEscapeRune(r) {
					t.Errorf("%s: a kept path still holds U+%04X: %+q", step, r, k.Path)
				}
			}
		}
		if res.SuspiciousPaths != susp || susp != len(hostilePaths)-2 {
			t.Errorf("%s: SuspiciousPaths = %d, flagged %d, want %d", step, res.SuspiciousPaths, susp, len(hostilePaths)-2)
		}
		// The check ran on the raw names, not the spelled-out ones (an escaped name looks
		// like a file the project does not have).
		if step == BoxSAST {
			sawRaw := 0
			for _, p := range asked {
				if _, ok := hostilePaths[p]; ok {
					sawRaw++
				}
			}
			if sawRaw != len(hostilePaths) {
				t.Errorf("the reference check saw %d raw names of %d: %q", sawRaw, len(hostilePaths), asked)
			}
		}
		if !strings.Contains(strings.Join(res.Notes, "\n"), "spelled out") {
			t.Errorf("%s: no note says the names are spelled out: %q", step, res.Notes)
		}
	}
}

// TestBoxAssembleCountsAHiddenPathTheFilesDoNotHave: the reference check still refuses a
// place the files do not have, and counts it, whatever the name holds.
func TestBoxAssembleCountsAHiddenPathTheFilesDoNotHave(t *testing.T) {
	f := boxTestFinding(1)
	f.Path = "src/evil\u202etxt.py"
	res := BoxAssemble(BoxAssembleIn{
		Raw: []BoxStepRaw{sastRaw(f, boxTestFinding(2))}, Nonce: testNonce,
		Check: func(k BoxFinding) bool { return k.Path != f.Path },
	})[0]
	if len(res.Findings) != 1 || res.Dropped["reference_missing"] != 1 || res.SuspiciousPaths != 0 {
		t.Fatalf("kept %d, dropped %v, suspicious %d", len(res.Findings), res.Dropped, res.SuspiciousPaths)
	}
}

// TestBoxAssembleCountsAStructurallyBadPath: what names no project file is dropped, and
// counted for every step that reads findings, the observed ones included (they used to
// vanish with nothing counted).
func TestBoxAssembleCountsAStructurallyBadPath(t *testing.T) {
	bads := []string{"../a.py", "/etc/passwd", "a\x00b.py"}
	if runtime.GOOS == "windows" {
		bads = append(bads, `src\a.py`) // here a backslash separates path elements
	}
	for _, bad := range bads {
		f := boxTestFinding(1)
		f.Path = bad
		scan := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{sastRaw(f, boxTestFinding(2))}, Nonce: testNonce})[0]
		obs := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{{Step: BoxDAST, Ran: true, Findings: []BoxFinding{f, boxTestFinding(2)}}}, Nonce: testNonce})[0]
		for name, res := range map[string]BoxStepResult{"scan": scan, "observed": obs} {
			if len(res.Findings) != 1 || res.Dropped["malformed"] != 1 {
				t.Errorf("%s %q: kept %d, dropped %v", name, bad, len(res.Findings), res.Dropped)
			}
		}
	}
}

// TestBoxReportAndSarifShowHiddenPathsSpelledOut: report.md prints the name spelled out
// with the flag and never the raw characters (nor the name with them deleted), and
// findings.sarif carries the spelled-out form, which the import accepts.
func TestBoxReportAndSarifShowHiddenPathsSpelledOut(t *testing.T) {
	fs := hostileFindings()
	res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{sastRaw(fs...)}, Nonce: testNonce})
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: res}, nil)
	for _, want := range []string{"src/evil<U+202E>txt.py", "src/a<U+000A>b.py", "src/<U+001B>[31mred.py", "src/<0xFF><0xFE>-not-utf8.c", "(suspicious file name)", "spelled out"} {
		if !strings.Contains(md, want) {
			t.Errorf("report.md does not hold %q", want)
		}
	}
	for _, r := range []rune{0x202E, 0x1B, 0x85, 0x200B, 0x7F, 0x2066} {
		if strings.ContainsRune(md, r) {
			t.Errorf("report.md holds the raw U+%04X", r)
		}
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(line, "eviltxt.py") {
			t.Errorf("a line shows the name with the character deleted, a different file: %q", line)
		}
	}
	// A line of the findings list holds one finding: the newline in a name did not split it.
	n := 0
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "- `rule.") {
			n++
		}
	}
	if n != len(fs) {
		t.Errorf("%d finding lines for %d findings", n, len(fs))
	}
	// A plain finding carries no flag.
	if strings.Contains(md, "src/plain.py`") {
		for _, line := range strings.Split(md, "\n") {
			if strings.Contains(line, "src/plain.py`") && strings.Contains(line, "suspicious") {
				t.Errorf("a plain name is flagged: %q", line)
			}
		}
	}

	sarif, total, unwritable := BoxSARIF(res, nil)
	if total != len(fs) || unwritable != 0 {
		t.Fatalf("sarif holds %d of %d, %d unwritable", total, len(fs), unwritable)
	}
	if strings.ContainsRune(string(sarif), 0x202E) {
		t.Error("the SARIF holds a raw bidirectional control")
	}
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
	if err := json.Unmarshal(sarif, &doc); err != nil {
		t.Fatal(err)
	}
	uris := map[string]bool{}
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			for _, l := range r.Locations {
				uris[l.Physical.Artifact.URI] = true
				for _, c := range l.Physical.Artifact.URI {
					if boxEscapeRune(c) {
						t.Errorf("a SARIF place holds U+%04X: %+q", c, l.Physical.Artifact.URI)
					}
				}
			}
		}
	}
	for _, shown := range hostilePaths {
		if !uris[shown] {
			t.Errorf("the SARIF holds no place %q (has %v)", shown, uris)
		}
	}
	prep, err := PrepareSARIF(sarif, BoxAssessment, testRun)
	if err != nil || prep.Kept != len(fs) || len(prep.Refused) != 0 {
		t.Fatalf("the import kept %d of %d, refused %v, err %v", prep.Kept, len(fs), prep.Refused, err)
	}
	// What a run would send to the SARIF with the raw form is refused: the import never
	// accepts a hidden character in a place, which is why the shown form is what is written.
	if _, why := relPath("src/evil\u202etxt.py"); why != "control_character" {
		t.Errorf("relPath accepted the raw form: %q", why)
	}
	// A fix agent is never handed such a place.
	for _, shown := range hostilePaths {
		if shown != "src/plain.py" && shown != "src/été.py" && FixPathOK(shown) {
			t.Errorf("a fix prompt would take %q", shown)
		}
	}
}

// TestBoxReviewKeepsACommentAboutAHiddenName: the model was shown a file whose name holds
// a bidirectional control; a comment about it is kept, not counted as "file_not_shown".
func TestBoxReviewKeepsACommentAboutAHiddenName(t *testing.T) {
	raw := reviewRaw()
	hidden := "src/evil\u202etxt.py"
	raw.Review.Seen = append(raw.Review.Seen, BoxReviewSeen{Path: hidden, Lines: 10})
	raw.Review.Comments = []BoxReviewComment{
		{Path: hidden, Line: 3, Severity: "high", Text: "runs input."},
		{Path: "src/evil<U+202E>txt.py", Line: 4, Severity: "low", Text: "the model wrote the spelled-out name."},
		{Path: "app.py", Line: 7, Severity: "low", Text: "plain."},
	}
	res := BoxAssemble(BoxAssembleIn{Raw: []BoxStepRaw{raw}, Nonce: testNonce})[0]
	if res.Status != BoxStatusReviewed || res.Review == nil || len(res.Review.Comments) != 3 || len(res.Review.Dropped) != 0 {
		t.Fatalf("%+v dropped %v", res.Review, res.Review.Dropped)
	}
	if res.SuspiciousPaths != 2 || !strings.Contains(strings.Join(res.Notes, "\n"), "spelled out") {
		t.Errorf("SuspiciousPaths %d, notes %q", res.SuspiciousPaths, res.Notes)
	}
	var seen []string
	for _, s := range res.Review.Seen {
		seen = append(seen, s.Path)
	}
	if !strings.Contains(strings.Join(seen, "|"), "src/evil<U+202E>txt.py") {
		t.Errorf("the files shown do not hold the spelled-out name: %q", seen)
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "run", Steps: []BoxStepResult{res}}, nil)
	if !strings.Contains(md, "src/evil<U+202E>txt.py:3") || strings.ContainsRune(md, 0x202E) {
		t.Error("the review section does not show the name spelled out")
	}
}
