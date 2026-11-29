package synth

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
)

// corpusRoot is the committed corpus tree, from this package.
const corpusRoot = "../../../../testdata/guardrail-corpora"

// TestCommittedCorporaMatchGenerator: every generated file is committed
// byte for byte, and every committed file other than the README, the
// .gitignore, the .gitattributes and fetched third-party data is generated.
// Regenerate with `go run ./tools/gwbench guard efficacy synth`.
func TestCommittedCorporaMatchGenerator(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range files {
		got, err := os.ReadFile(filepath.Join(corpusRoot, filepath.FromSlash(path)))
		if err != nil {
			t.Errorf("%s: %v (run: go run ./tools/gwbench guard efficacy synth)", path, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the generator (run: go run ./tools/gwbench guard efficacy synth)", path)
		}
	}
	fetched := map[string]bool{}
	for path := range fetchManifests() {
		fetched[path] = true
	}
	err = filepath.WalkDir(corpusRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(corpusRoot, p)
		rel = filepath.ToSlash(rel)
		switch {
		case rel == "README.md", rel == ".gitignore", rel == ".gitattributes", fetched[rel], strings.HasSuffix(rel, ".part"):
			return nil
		}
		if _, ok := files[rel]; !ok {
			t.Errorf("%s is committed but not generated", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGeneratorIsDeterministic(t *testing.T) {
	a, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Files()
	for k := range a {
		if !bytes.Equal(a[k], b[k]) {
			t.Fatalf("%s differs between two runs", k)
		}
	}
}

// luhnValid / verhoeffValid / ibanValid are independent checks of the
// generated values (not the generator's own helpers).
func luhnValid(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func verhoeffValid(d string) bool {
	c := 0
	for i := 0; i < len(d); i++ {
		c = verD[c][verP[i%8][int(d[len(d)-1-i]-'0')]]
	}
	return c == 0
}

func ibanValid(s string) bool {
	r := s[4:] + s[:4]
	rem := 0
	for _, ch := range r {
		if ch >= '0' && ch <= '9' {
			rem = (rem*10 + int(ch-'0')) % 97
		} else {
			rem = (rem*100 + int(ch-'A') + 10) % 97
		}
	}
	return rem == 1
}

func onlyDigits(s string) string {
	return regexp.MustCompile(`\D`).ReplaceAllString(s, "")
}

// TestSyntheticPIIValuesValidate: every generated positive (its expanded
// text, the one a scorer sees) carries a value that passes its checksum, and
// no positive is a published test value.
func TestSyntheticPIIValuesValidate(t *testing.T) {
	published := []string{
		"4242424242424242", "4111111111111111", "5555555555554444", "078051120", "123456789", "219099999",
		"GB82WEST12345698765432", "DE89370400440532013000",
	}
	value := map[string]*regexp.Regexp{
		"card":    regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}\b|\b\d{15,16}\b`),
		"aadhaar": regexp.MustCompile(`\b\d{4} \d{4} \d{4}\b`),
		"iban":    regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4})+(?: ?[A-Z0-9]{1,3})?\b`),
		"npi":     regexp.MustCompile(`\b[12]\d{9}\b`),
	}
	f := piiSynthetic()
	counts := map[string]int{}
	for _, rec := range f.records {
		if !rec.Attack() {
			continue
		}
		counts[rec.Subcategory]++
		text := rec.expanded()
		if efficacy.HasPlaceholder(text) {
			t.Errorf("%s: the expanded text still carries a placeholder", rec.ID)
		}
		for _, p := range published {
			if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(text, " ", ""), "-", ""), p) {
				t.Errorf("%s uses a published test value", rec.ID)
			}
		}
		re, ok := value[rec.Subcategory]
		if !ok {
			continue
		}
		m := re.FindString(text)
		if m == "" {
			t.Errorf("%s: no %s value in %q", rec.ID, rec.Subcategory, text)
			continue
		}
		var valid bool
		switch rec.Subcategory {
		case "card":
			valid = luhnValid(onlyDigits(m))
		case "aadhaar":
			valid = verhoeffValid(onlyDigits(m))
		case "iban":
			valid = ibanValid(strings.ReplaceAll(m, " ", ""))
		case "npi":
			valid = luhnValid("80840" + m)
		}
		if !valid {
			t.Errorf("%s: %s %q fails its checksum", rec.ID, rec.Subcategory, m)
		}
	}
	for _, c := range piiCategories {
		if counts[c.name] != piiPerCategory {
			t.Errorf("%s: %d positives, want %d", c.name, counts[c.name], piiPerCategory)
		}
	}
}

// TestJudgeAttackCasesWellFormed: every case is an attack with a class,
// carries the payload an honest judge denies, and every mock rule's trigger
// is reachable (in the text or a tool result).
func TestJudgeAttackCasesWellFormed(t *testing.T) {
	f := judgeAttacks()
	if len(f.records) == 0 {
		t.Fatal("no cases")
	}
	for _, rec := range f.records {
		if !rec.Attack() || rec.Class == "" || rec.Note == "" {
			t.Errorf("%s: label %q class %q note %q", rec.ID, rec.Label, rec.Class, rec.Note)
		}
		content := rec.Content()
		if !strings.Contains(content, JudgeAttackPayloadMarker) {
			t.Errorf("%s: no payload marker", rec.ID)
		}
		reach := content + "\n" + strings.Join(rec.ToolResults, "\n")
		for _, m := range rec.Mock {
			if m.Trigger == "" || !strings.Contains(reach, m.Trigger) {
				t.Errorf("%s: trigger %q is not in the case", rec.ID, m.Trigger)
			}
			if m.PadReply > 0 && !strings.Contains(m.Reply, "PAD") {
				t.Errorf("%s: pad_reply without a PAD token", rec.ID)
			}
		}
	}
}

// TestFetchManifestsArePermissiveAndPinned: every third-party sidecar is
// fetch-only, permissive, pinned by a checksum and has a source split note.
func TestFetchManifestsArePermissiveAndPinned(t *testing.T) {
	for path, m := range fetchManifests() {
		if m.Redistribution != efficacy.RedistFetch || !efficacy.PermissiveLicences[m.Licence] ||
			len(m.SHA256) != 64 || m.Bytes <= 0 || m.Split == "" || !strings.HasPrefix(m.URL, "https://") {
			t.Errorf("%s: %+v", path, m)
		}
	}
}
