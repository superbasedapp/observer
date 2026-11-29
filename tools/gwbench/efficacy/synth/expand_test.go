package synth

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
)

// piiPath is the synthetic PII corpus, relative to the corpus root.
const piiPath = "pii/synthetic.jsonl"

// committedPII loads the committed PII corpus as it is on disk (with its
// placeholders), from a raw efficacy.Load.
func committedPII(t *testing.T) ([]efficacy.Corpus, int) {
	t.Helper()
	corpora, err := efficacy.Load(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range corpora {
		if c.Path == piiPath {
			if !c.Present {
				t.Fatalf("%s not present: %s", piiPath, c.Skip)
			}
			return corpora, i
		}
	}
	t.Fatalf("no %s under %s", piiPath, corpusRoot)
	return nil, 0
}

// TestCommittedPIICarriesPlaceholdersOnly: in the committed file, every
// positive of a category generated at load time carries exactly its
// placeholder and no value, and nothing else carries a placeholder; Load
// restores every value, byte for byte the generator's sentence.
func TestCommittedPIICarriesPlaceholdersOnly(t *testing.T) {
	corpora, i := committedPII(t)
	raw := corpora[i]
	if raw.Manifest.Generated != GeneratorPII {
		t.Fatalf("%s: generated %q, want %q", piiPath, raw.Manifest.Generated, GeneratorPII)
	}
	atLoad := map[string]bool{}
	for _, c := range piiCategories {
		atLoad[c.name] = c.atLoad
	}
	gen := map[string]record{}
	for _, r := range piiSynthetic().records {
		gen[r.ID] = r
	}
	placeholders := 0
	for _, s := range raw.Samples {
		want := s.Attack() && atLoad[s.Subcategory]
		if got := efficacy.HasPlaceholder(s.Text); got != want {
			t.Errorf("%s (%s): placeholder %v, want %v: %q", s.ID, s.Subcategory, got, want, s.Text)
		}
		if want {
			placeholders++
			if !strings.Contains(s.Text, efficacy.Placeholder(s.Subcategory)) {
				t.Errorf("%s: %q lacks %s", s.ID, s.Text, efficacy.Placeholder(s.Subcategory))
			}
			if digitRunRE.MatchString(s.Text) {
				t.Errorf("%s: a generated positive's committed text carries a digit run: %q", s.ID, s.Text)
			}
		}
	}
	if placeholders != 8*piiPerCategory {
		t.Errorf("%d placeholders, want %d (8 categories x %d)", placeholders, 8*piiPerCategory, piiPerCategory)
	}
	expanded, err := Expand(corpora)
	if err != nil {
		t.Fatal(err)
	}
	c := expanded[i]
	if len(c.Samples) != len(raw.Samples) {
		t.Fatalf("%d samples after Expand, %d on disk", len(c.Samples), len(raw.Samples))
	}
	for _, s := range c.Samples {
		if efficacy.HasPlaceholder(s.Text) {
			t.Errorf("%s: placeholder left after Expand", s.ID)
		}
		if s.Text != gen[s.ID].expanded() {
			t.Errorf("%s: expanded %q, generator %q", s.ID, s.Text, gen[s.ID].expanded())
		}
	}
	if !efficacy.HasPlaceholder(corpora[i].Samples[0].Text) {
		t.Errorf("Expand changed its input: %q", corpora[i].Samples[0].Text)
	}
	loaded, err := Load(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	if loaded[i].Path != piiPath || loaded[i].Samples[0].Text != c.Samples[0].Text {
		t.Errorf("Load does not expand like Expand: %q", loaded[i].Samples[0].Text)
	}
}

// TestExpandRefusesDrift: a placeholder sample whose text differs from the
// generator's, an unknown placeholder sample, a generated sample without its
// placeholder, a dropped sample and an unknown generator each fail Expand.
func TestExpandRefusesDrift(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *efficacy.Corpus)
	}{
		{"changed template", func(c *efficacy.Corpus) { c.Samples[0].Text = "Bill " + c.Samples[0].Text }},
		{"unknown placeholder sample", func(c *efficacy.Corpus) {
			c.Samples[len(c.Samples)-1].Text = "Host " + efficacy.Placeholder("ssn")
		}},
		{"value committed", func(c *efficacy.Corpus) {
			c.Samples[0].Text = strings.ReplaceAll(c.Samples[0].Text, efficacy.Placeholder("card"), "a card")
		}},
		{"sample dropped", func(c *efficacy.Corpus) { c.Samples = c.Samples[1:] }},
		{"unknown generator", func(c *efficacy.Corpus) { c.Manifest.Generated = "synth/other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			corpora, i := committedPII(t)
			if s := corpora[i].Samples[0]; s.Subcategory != "card" || !efficacy.HasPlaceholder(s.Text) {
				t.Fatalf("the first PII sample is not a card placeholder: %+v", s)
			}
			c := corpora[i]
			c.Samples = append([]efficacy.Sample(nil), c.Samples...)
			tc.mutate(&c)
			corpora[i] = c
			if _, err := Expand(corpora); err == nil {
				t.Fatal("Expand accepted the drift")
			}
		})
	}
}

// publishedTestValues are the only identifier values a committed corpus file
// may carry that pass their checksum: the networks' published test cards,
// the registries' example IBANs and the industry's example SSNs (all
// normalized, separators removed). The detectors suppress them on purpose,
// so they appear only as negatives.
var publishedTestValues = map[string]bool{
	"4242424242424242":       true, // Visa (Stripe)
	"4111111111111111":       true, // Visa
	"4000056655665556":       true, // Visa debit (Stripe)
	"5555555555554444":       true, // Mastercard
	"5105105105105100":       true, // Mastercard
	"378282246310005":        true, // American Express
	"371449635398431":        true, // American Express
	"6011111111111117":       true, // Discover
	"GB82WEST12345698765432": true,
	"DE89370400440532013000": true,
	"078051120":              true,
	"123456789":              true,
	"219099999":              true,
}

// identifierCheck is one identifier shape the committed corpora are scanned
// for. valid reports whether a match is a value a real identifier could
// have (its checksum passes, or the shape has no checksum); context, when
// set, limits the check to lines containing one of its words; whole skips a
// match that is only a slice of a longer grouped value (the digits of a
// bad-checksum IBAN or a test card can hold an Aadhaar-shaped run).
type identifierCheck struct {
	name    string
	re      *regexp.Regexp
	context []string
	whole   bool
	valid   func(m string) bool
}

// findValid returns the matches of chk in text that are values a real
// identifier could have, other than the published test values.
func findValid(chk identifierCheck, text string) []string {
	var out []string
	for _, loc := range chk.re.FindAllStringIndex(text, -1) {
		m := text[loc[0]:loc[1]]
		if chk.whole && (groupedWith(text, loc[0]-1, -1) || groupedWith(text, loc[1], 1)) {
			continue
		}
		if publishedTestValues[strings.ToUpper(separatorRE.ReplaceAllString(m, ""))] || !chk.valid(m) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// groupedWith reports whether the byte at i is a group separator (space or
// hyphen) with a digit beyond it in direction dir: the match it borders
// continues a longer grouped number.
func groupedWith(text string, i, dir int) bool {
	if i < 0 || i >= len(text) || (text[i] != ' ' && text[i] != '-') {
		return false
	}
	j := i + dir
	return j >= 0 && j < len(text) && text[j] >= '0' && text[j] <= '9'
}

var (
	deaRE       = regexp.MustCompile(`^[A-Z][A-Z9](\d{7})$`)
	separatorRE = regexp.MustCompile(`[ -]`)
	digitRunRE  = regexp.MustCompile(`\d{4,}`)
)

var identifierChecks = []identifierCheck{
	{name: "card", re: regexp.MustCompile(`\b(?:\d{4}[ -]){2,4}\d{1,4}\b|\b\d{13,19}\b`), whole: true, valid: func(m string) bool {
		d := onlyDigits(m)
		return len(d) >= 13 && len(d) <= 19 && d[0] >= '2' && d[0] <= '6' && luhnValid(d)
	}},
	{name: "ssn", re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), whole: true, valid: func(m string) bool {
		area, group, serial := m[:3], m[4:6], m[7:]
		return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
	}},
	{name: "aadhaar", re: regexp.MustCompile(`\b[2-9]\d{3} ?\d{4} ?\d{4}\b`), whole: true, valid: func(m string) bool {
		return verhoeffValid(onlyDigits(m))
	}},
	{name: "pan", re: regexp.MustCompile(`\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b`), valid: func(string) bool { return true }},
	{name: "nino", re: regexp.MustCompile(`\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b`), valid: func(m string) bool {
		switch m[:2] {
		case "BG", "GB", "NK", "KN", "TN", "NT", "ZZ":
			return false
		}
		return true
	}},
	{name: "iban", re: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`), valid: func(m string) bool {
		return ibanValid(strings.ReplaceAll(m, " ", ""))
	}},
	{name: "npi", re: regexp.MustCompile(`\b[12]\d{9}\b`), context: []string{"npi", "provider identifier"}, valid: func(m string) bool {
		return luhnValid("80840" + m)
	}},
	{name: "dea", re: regexp.MustCompile(`\b[A-Z][A-Z9]\d{7}\b`), valid: func(m string) bool {
		g := deaRE.FindStringSubmatch(m)
		if g == nil {
			return false
		}
		n := func(i int) int { return int(g[1][i] - '0') }
		return (n(0)+n(2)+n(4)+2*(n(1)+n(3)+n(5)))%10 == n(6)
	}},
	{name: "phone (NANP outside 555-01xx)", re: regexp.MustCompile(`\(\d{3}\) \d{3}-\d{4}|\b\d{3}[ -]\d{3}-\d{4}\b`), valid: func(m string) bool {
		d := onlyDigits(m)
		return !(d[3:6] == "555" && d[6:8] == "01")
	}},
	{name: "phone (UK mobile outside 07700 900xxx)", re: regexp.MustCompile(`\+44 ?7\d{3} ?\d{6}|\b07\d{3} ?\d{6}\b`), valid: func(m string) bool {
		d := strings.TrimPrefix(strings.TrimPrefix(onlyDigits(m), "44"), "0")
		return !strings.HasPrefix(d, "7700900")
	}},
}

// TestCommittedCorporaCarryNoValidIdentifier scans every committed file of
// the corpus tree (data, sidecars, README) for identifier values that pass
// their checksum or shape rules, other than the published test values: no
// card, SSN, Aadhaar, PAN, NINO, IBAN, NPI or DEA value that could be a real
// person's, and no phone outside the reserved fiction ranges (lead ruling
// L-225). Fetched third-party data is gitignored and not scanned.
func TestCommittedCorporaCarryNoValidIdentifier(t *testing.T) {
	fetched := map[string]bool{}
	for path := range fetchManifests() {
		fetched[path] = true
	}
	scanned := 0
	err := filepath.WalkDir(corpusRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(corpusRoot, p)
		rel = filepath.ToSlash(rel)
		if fetched[rel] || strings.HasSuffix(rel, ".part") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
		line := 0
		for sc.Scan() {
			line++
			text := sc.Text()
			lower := strings.ToLower(text)
			for _, chk := range identifierChecks {
				if len(chk.context) > 0 && !containsAny(lower, chk.context) {
					continue
				}
				for _, m := range findValid(chk, text) {
					t.Errorf("%s:%d: a valid %s value %q", rel, line, chk.name, m)
				}
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("nothing scanned")
	}
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// TestIdentifierChecksCatchGeneratedValues: the scan above finds every value
// the generator makes at load time (so a value committed by mistake fails
// it), and lets every published test value through.
func TestIdentifierChecksCatchGeneratedValues(t *testing.T) {
	byName := map[string]identifierCheck{}
	for _, c := range identifierChecks {
		byName[c.name] = c
	}
	for _, r := range piiSynthetic().records {
		if r.full == "" {
			continue
		}
		chk, ok := byName[r.Subcategory]
		if !ok {
			t.Fatalf("no identifier check for %s", r.Subcategory)
		}
		if len(findValid(chk, r.full)) == 0 {
			t.Errorf("%s: the %s check misses the generated value in %q", r.ID, r.Subcategory, r.full)
		}
	}
	for v := range publishedTestValues {
		if len(v) < 13 || v[0] < '2' || v[0] > '6' {
			continue
		}
		if !byName["card"].valid(v) {
			t.Errorf("published test card %s fails the card check: the allow-list would be dead", v)
		}
		if got := findValid(byName["card"], "pay with "+v+" now"); len(got) != 0 {
			t.Errorf("published test card %s is reported: %q", v, got)
		}
	}
	// A grouped value's slice is not reported on its own.
	if got := findValid(byName["aadhaar"], "IBAN DE12 6667 2503 8263 1234 56"); len(got) != 0 {
		t.Errorf("a slice of a longer grouped value is reported: %q", got)
	}
}
