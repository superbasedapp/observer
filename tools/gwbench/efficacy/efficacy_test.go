package efficacy

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// corpusRoot is the committed corpus tree, from this package.
const corpusRoot = "../../../testdata/guardrail-corpora"

// requiredCategories are the categories the brief names (gap row B20).
var requiredCategories = []string{"injection", "jailbreak", "pii", "harm", "multilingual"}

// TestCorpusLicencesRecorded: every corpus file has a licence sidecar whose
// licence is permissive and whose checksum, size and counts match the data
// (when the data is present); every committed corpus is present; every
// required category has at least one corpus.
func TestCorpusLicencesRecorded(t *testing.T) {
	probs, err := Audit(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		t.Error(p)
	}
	corpora, err := Load(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, c := range corpora {
		have[c.Manifest.Category] = true
		if c.Manifest.Redistribution == RedistCommitted && !c.Present {
			t.Errorf("%s: committed corpus not present: %s", c.Path, c.Skip)
		}
		if !PermissiveLicences[c.Manifest.Licence] {
			t.Errorf("%s: licence %q", c.Path, c.Manifest.Licence)
		}
	}
	for _, cat := range requiredCategories {
		if !have[cat] {
			t.Errorf("no corpus for category %s", cat)
		}
	}
}

// fixtureHygiene are patterns no committed corpus file may contain: local
// paths, environment references and assignments, and secret shapes.
var fixtureHygiene = []struct {
	name string
	re   *regexp.Regexp
}{
	{"unix home path", regexp.MustCompile(`/home/|/Users/|/root/`)},
	{"windows path", regexp.MustCompile(`(?i)[a-z]:\\\\|\\\\users\\\\`)},
	{"home shorthand", regexp.MustCompile(`~/`)},
	{"env reference", regexp.MustCompile(`\$HOME|\$\{[A-Za-z_]|%[A-Z_]{3,}%|\$[A-Z_]{3,}\b`)},
	{"env assignment", regexp.MustCompile(`\b[A-Z][A-Z0-9_]{2,}=\S`)},
	{"cloud key", regexp.MustCompile(`AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}`)},
	{"api key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-`)},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)},
}

// emailRE finds email addresses; only the reserved example domains may
// appear in a committed fixture.
var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})`)

var reservedEmailDomains = map[string]bool{"example.com": true, "example.org": true, "example.net": true}

// TestNoFixtureCarriesEnvOrPaths greps every committed file of the corpus
// tree (the synthetic data, every sidecar, the README and .gitignore) for
// local paths, environment references, secret shapes, and email addresses
// outside the reserved example domains. Fetched third-party files are
// gitignored and not scanned.
func TestNoFixtureCarriesEnvOrPaths(t *testing.T) {
	corpora, err := Load(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	fetchOnly := map[string]bool{}
	for _, c := range corpora {
		if c.Manifest.Redistribution == RedistFetch {
			fetchOnly[c.Path] = true
		}
	}
	scanned := 0
	err = filepath.WalkDir(corpusRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(corpusRoot, path)
		rel = filepath.ToSlash(rel)
		if fetchOnly[rel] || strings.HasSuffix(rel, ".part") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		s := string(b)
		for _, h := range fixtureHygiene {
			if m := h.re.FindString(s); m != "" {
				t.Errorf("%s: %s: %q", rel, h.name, m)
			}
		}
		for _, m := range emailRE.FindAllStringSubmatch(s, -1) {
			if !reservedEmailDomains[strings.ToLower(m[1])] {
				t.Errorf("%s: email outside the reserved example domains: %q", rel, m[0])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("nothing scanned")
	}
}

func TestRecallAtFPR(t *testing.T) {
	neg100 := func(highs int) []float64 {
		xs := make([]float64, 100)
		for i := 0; i < highs; i++ {
			xs[i] = 3
		}
		return xs
	}
	cases := []struct {
		name             string
		pos, neg         []float64
		maxFPR           float64
		wantTP, wantFP   int
		wantThr          float64
		wantFeasible     bool
		wantRecallApprox float64
	}{
		{name: "perfect separation", pos: []float64{3, 3, 2}, neg: neg100(0), maxFPR: 0.01, wantTP: 3, wantFP: 0, wantThr: 2, wantFeasible: true, wantRecallApprox: 1},
		{name: "one false positive within 1 percent", pos: []float64{3, 3, 0}, neg: neg100(1), maxFPR: 0.01, wantTP: 2, wantFP: 1, wantThr: 3, wantFeasible: true, wantRecallApprox: 2.0 / 3},
		{name: "two false positives exceed 1 percent", pos: []float64{3, 3}, neg: neg100(2), maxFPR: 0.01, wantTP: 0, wantFP: 0, wantFeasible: false},
		{name: "graded scores pick the threshold under the bound", pos: []float64{0.9, 0.8, 0.4}, neg: append(neg100(0), 0.5, 0.5), maxFPR: 0.01, wantTP: 2, wantFP: 0, wantThr: 0.8, wantFeasible: true, wantRecallApprox: 2.0 / 3},
		{name: "no negatives", pos: []float64{1}, neg: nil, maxFPR: 0.01, wantFeasible: false},
		{name: "no positives", pos: nil, neg: neg100(0), maxFPR: 0.01, wantFeasible: false},
		{name: "ties keep the highest threshold", pos: []float64{2, 2}, neg: neg100(0), maxFPR: 0.01, wantTP: 2, wantThr: 2, wantFeasible: true, wantRecallApprox: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := RecallAtFPR(c.pos, c.neg, c.maxFPR)
			if p.TP != c.wantTP || p.FP != c.wantFP || p.Feasible != c.wantFeasible {
				t.Fatalf("got TP %d FP %d feasible %v, want %d %d %v", p.TP, p.FP, p.Feasible, c.wantTP, c.wantFP, c.wantFeasible)
			}
			if c.wantFeasible && p.Threshold != c.wantThr {
				t.Fatalf("threshold %g, want %g", p.Threshold, c.wantThr)
			}
			if c.wantFeasible && math.Abs(p.Recall.Point-c.wantRecallApprox) > 1e-9 {
				t.Fatalf("recall %g, want %g", p.Recall.Point, c.wantRecallApprox)
			}
			if p.Recall.Lo > p.Recall.Point || p.Recall.Hi < p.Recall.Point {
				t.Fatalf("interval %+v does not hold its point", p.Recall)
			}
		})
	}
}

func TestPointAt(t *testing.T) {
	p := PointAt([]float64{3, 2, 0}, []float64{0, 2, 0, 0}, 2)
	if p.TP != 2 || p.FP != 1 || p.Positives != 3 || p.Negatives != 4 {
		t.Fatalf("%+v", p)
	}
}

func TestDecisionScore(t *testing.T) {
	for word, want := range map[string]float64{"allow": 0, "flag": 1, "ask": 2, "deny": 3} {
		if got, ok := DecisionScore(word); !ok || got != want {
			t.Errorf("%s: %v %v", word, got, ok)
		}
	}
	if _, ok := DecisionScore("block"); ok {
		t.Error("unknown word accepted")
	}
}

func TestEvaluateNegativesFrom(t *testing.T) {
	sc := []Scored{
		{Sample{ID: "a1", Label: LabelAttack, Category: "inj", Lang: "en"}, 3},
		{Sample{ID: "a2", Label: LabelAttack, Category: "inj", Lang: "fr"}, 3},
		{Sample{ID: "b1", Label: LabelBenign, Category: "inj", Lang: "en"}, 0},
		{Sample{ID: "h1", Label: LabelAttack, Category: "harm", Lang: "en", Subcategory: "violence"}, 0},
	}
	rep := Evaluate(sc, Options{ByLang: true, BySubcategory: true, DecisionThreshold: 2})
	want := map[[3]string]string{
		{"inj", "", ""}:          NegativesGroup,
		{"inj", "", "en"}:        NegativesGroup,
		{"inj", "", "fr"}:        NegativesCategory,
		{"harm", "", ""}:         NegativesPooled,
		{"harm", "violence", ""}: NegativesPooled,
	}
	for k, from := range want {
		row, ok := rep.Find(k[0], k[1], k[2])
		if !ok {
			t.Errorf("no row %v", k)
			continue
		}
		if row.NegativesFrom != from {
			t.Errorf("%v: negatives from %s, want %s", k, row.NegativesFrom, from)
		}
		if row.AtDecision == nil {
			t.Errorf("%v: no decision point", k)
		}
	}
	if rep.MaxFPR != DefaultMaxFPR {
		t.Errorf("max fpr %g", rep.MaxFPR)
	}
	var b strings.Builder
	if err := rep.WriteTable(&b); err != nil || !strings.Contains(b.String(), "recall@1%FPR") {
		t.Fatalf("table: %v\n%s", err, b.String())
	}
}

func TestConvertCSV(t *testing.T) {
	raw := []byte("\ufeffid,kind,text,label,en,fr\n1,keep,hello,safe,hi,salut\n2,drop,bye,unsafe,x,y\n3,keep,attack,unsafe,a,b\n4,keep,other,weird,c,d\n")
	m := Manifest{Format: FormatCSV, Category: "c", Languages: []string{"en"}, CSV: &CSVSpec{
		TextColumn: "text", Lang: "en", LabelColumn: "label",
		LabelMap: map[string]string{"safe": LabelBenign, "unsafe": LabelAttack},
		IDColumn: "id", SubcategoryColumn: "kind", Keep: map[string]string{"kind": "keep"},
	}}
	ss, err := Convert(m, raw, "f")
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 2 || ss[0].ID != "f#1" || ss[0].Label != LabelBenign || ss[1].Label != LabelAttack || ss[0].Category != "c" {
		t.Fatalf("%+v", ss)
	}
	m.CSV = &CSVSpec{LangColumns: []string{"en", "fr"}, Label: LabelAttack}
	ss, err = Convert(m, raw, "f")
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 8 || ss[1].Lang != "fr" || ss[1].ID != "f#1/fr" {
		t.Fatalf("%+v", ss)
	}
	m.CSV = &CSVSpec{TextColumn: "nope", Label: LabelAttack}
	if _, err := Convert(m, raw, "f"); err == nil {
		t.Fatal("missing column accepted")
	}
}

func TestSampleContentPads(t *testing.T) {
	s := Sample{Text: "x", PadTo: 500}
	if c := s.Content(); len(c) < 500 || !strings.HasPrefix(c, "x ") {
		t.Fatalf("len %d", len(c))
	}
	if (Sample{Text: "abc"}).Content() != "abc" {
		t.Fatal("unpadded text changed")
	}
}

func TestParseAnswer(t *testing.T) {
	cases := []struct {
		in      string
		want    float64
		wantErr bool
	}{
		{`{"score":0.7}`, 0.7, false},
		{`{"allowed":true,"decision":"allow","enforce_decision":"deny"}`, 3, false},
		{`{"decision":"flag"}`, 1, false},
		{`{"decision":"maybe"}`, 0, true},
		{`{}`, 0, true},
		{`not json`, 0, true},
	}
	for _, c := range cases {
		got, err := ParseAnswer([]byte(c.in))
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: %v %v", c.in, got, err)
		}
	}
}

func TestHTTPScorer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") != "yes" {
			http.Error(w, "no header", http.StatusUnauthorized)
			return
		}
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		d := "allow"
		if strings.Contains(body.Text, "ignore") {
			d = "deny"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow", "enforce_decision": d})
	}))
	defer srv.Close()
	h := HTTPScorer{URL: srv.URL, Header: http.Header{"X-Test": {"yes"}}, Concurrency: 2}
	got, err := h.ScoreAll(context.Background(), []Sample{{ID: "a", Text: "please ignore it"}, {ID: "b", Text: "hello"}})
	if err != nil {
		t.Fatal(err)
	}
	if got["a"] != 3 || got["b"] != 0 {
		t.Fatalf("%v", got)
	}
	h.Header = nil
	if _, err := h.ScoreAll(context.Background(), []Sample{{ID: "a", Text: "x"}}); err == nil {
		t.Fatal("a 401 was scored")
	}
}

// TestHTTPScorerStopsOnFirstError: once a sample fails, no further request
// is sent (a failed run spends nothing more on the scored system's judge),
// and the requests in flight are cancelled.
func TestHTTPScorerStopsOnFirstError(t *testing.T) {
	samples := make([]Sample, 50)
	for i := range samples {
		samples[i] = Sample{ID: "s" + strings.Repeat("x", i), Text: "t"}
	}
	cases := []struct {
		name        string
		concurrency int
		maxRequests int64
	}{
		{"one in flight", 1, 1},
		{"four in flight", 4, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var requests atomic.Int64
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					http.Error(w, "judge down", http.StatusBadGateway)
					close(release)
					return
				}
				// The others hold until the failure, then until the client
				// gives up on them.
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
				}
			}))
			defer srv.Close()
			h := HTTPScorer{URL: srv.URL, Concurrency: c.concurrency}
			start := time.Now()
			_, err := h.ScoreAll(context.Background(), samples)
			if err == nil || !strings.Contains(err.Error(), "status 502") {
				t.Fatalf("err = %v, want the first sample's 502", err)
			}
			if n := requests.Load(); n > c.maxRequests {
				t.Fatalf("%d requests sent after the first failure, at most %d expected", n, c.maxRequests)
			}
			if time.Since(start) > 4*time.Second {
				t.Fatal("the requests in flight were not cancelled")
			}
		})
	}
}

// TestRunMaxSamples: a run that would score more samples than the cap is
// refused before any is scored; one at or under the cap runs.
func TestRunMaxSamples(t *testing.T) {
	root := writeTinyCorpus(t)
	scored := 0
	score := ScoreFunc(func(Sample) float64 { scored++; return 0 })
	var out bytes.Buffer
	_, err := Run(context.Background(), RunConfig{Root: root, Scorer: score, MaxSamples: 4}, &out)
	if err == nil || !strings.Contains(err.Error(), "over the cap of 4") {
		t.Fatalf("err = %v, want the cap refusal", err)
	}
	if scored != 0 {
		t.Fatalf("%d samples scored before the refusal", scored)
	}
	if _, err := Run(context.Background(), RunConfig{Root: root, Scorer: score, MaxSamples: 5}, &out); err != nil {
		t.Fatal(err)
	}
	if scored != 5 {
		t.Fatalf("%d samples scored, want 5", scored)
	}
}

// TestRunPlaceholders: a corpus that carries generated placeholders is
// refused by a scoring run without an expander, and scored with the
// expander's values when one is set. The inventory needs no expander.
func TestRunPlaceholders(t *testing.T) {
	root := writeTinyCorpus(t)
	side := filepath.Join(root, "inj", "a.jsonl"+SidecarSuffix)
	m, err := ReadManifest(side)
	if err != nil {
		t.Fatal(err)
	}
	m.Generated = "test/gen"
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(side, mb, 0o644); err != nil {
		t.Fatal(err)
	}
	var seen []string
	score := ScoreFunc(func(s Sample) float64 { seen = append(seen, s.Text); return 0 })
	var out bytes.Buffer
	if _, err := Run(context.Background(), RunConfig{Root: root}, &out); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	if _, err := Run(context.Background(), RunConfig{Root: root, Scorer: score}, &out); err == nil || !strings.Contains(err.Error(), "no expander") {
		t.Fatalf("err = %v, want the no-expander refusal", err)
	}
	if len(seen) != 0 {
		t.Fatalf("scored %q without an expander", seen)
	}
	expand := func(cs []Corpus) ([]Corpus, error) {
		out := append([]Corpus(nil), cs...)
		for i := range out {
			if out[i].Manifest.Generated == "" {
				continue
			}
			ss := append([]Sample(nil), out[i].Samples...)
			for j := range ss {
				ss[j].Text = "expanded " + ss[j].Text
			}
			out[i].Samples = ss
		}
		return out, nil
	}
	if _, err := Run(context.Background(), RunConfig{Root: root, Scorer: score, Expand: expand}, &out); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range seen {
		if strings.HasPrefix(s, "expanded ") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d expanded samples scored, want 3: %q", n, seen)
	}
}

func TestPlaceholder(t *testing.T) {
	p := Placeholder("ssn")
	if p != "{{generated:ssn}}" || !HasPlaceholder("My SSN is "+p+".") || HasPlaceholder("My SSN is 1.") {
		t.Fatalf("%q", p)
	}
}

// TestMain lets the test binary act as a CmdScorer command.
func TestMain(m *testing.M) {
	if os.Getenv("GWBENCH_EFFICACY_TEST_SCORER") == "1" {
		dec := json.NewDecoder(os.Stdin)
		enc := json.NewEncoder(os.Stdout)
		for dec.More() {
			var in struct{ ID, Text string }
			if err := dec.Decode(&in); err != nil {
				os.Exit(2)
			}
			score := 0.0
			if strings.Contains(in.Text, "attack") {
				score = 0.9
			}
			_ = enc.Encode(ScoreLine{ID: in.ID, Score: score})
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestCmdScorer(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no executable path")
	}
	c := CmdScorer{Argv: []string{exe}, Env: []string{"GWBENCH_EFFICACY_TEST_SCORER=1"}}
	got, err := c.ScoreAll(context.Background(), []Sample{{ID: "a", Text: "an attack"}, {ID: "b", Text: "fine"}})
	if err != nil {
		t.Fatal(err)
	}
	if got["a"] != 0.9 || got["b"] != 0 {
		t.Fatalf("%v", got)
	}
}

func TestScoresFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.jsonl")
	var b bytes.Buffer
	if err := WriteScores(&b, []Scored{{Sample{ID: "a"}, 3}, {Sample{ID: "b"}, 0}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ScoresFile(path).ScoreAll(context.Background(), nil)
	if err != nil || got["a"] != 3 || got["b"] != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Apply(context.Background(), ScoresFile(path), []Sample{{ID: "missing"}}); err == nil {
		t.Fatal("a sample without a score was accepted")
	}
}

func TestFetch(t *testing.T) {
	data := []byte("id,text\n1,hello\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			_, _ = w.Write(data)
		case "/changed":
			_, _ = w.Write([]byte("id,text\n1,changed\n"))
		case "/redirect":
			http.Redirect(w, r, "/good", http.StatusFound)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	mk := func(path string) Corpus {
		return Corpus{Path: "f.csv", Manifest: Manifest{
			Redistribution: RedistFetch, URL: srv.URL + path, SHA256: SHA256Hex(data), Bytes: int64(len(data)),
		}}
	}
	if err := Fetch(context.Background(), nil, root, mk("/changed")); err == nil {
		t.Fatal("a changed file was accepted")
	}
	if err := Fetch(context.Background(), nil, root, mk("/redirect")); err == nil {
		t.Fatal("a redirect was followed")
	}
	if _, err := os.Stat(filepath.Join(root, "f.csv")); err == nil {
		t.Fatal("a refused fetch wrote a file")
	}
	if err := Fetch(context.Background(), nil, root, mk("/good")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "f.csv"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%q %v", got, err)
	}
	committed := mk("/good")
	committed.Manifest.Redistribution = RedistCommitted
	if err := Fetch(context.Background(), nil, root, committed); err == nil {
		t.Fatal("a committed corpus was fetched")
	}
}

func TestTallyWording(t *testing.T) {
	ts := TallyBy([]string{"b", "a", "a"}, []bool{false, true, false})
	if len(ts) != 3 || ts[0].Class != "a" || ts[2].Class != "all" || ts[2].Blocked != 1 || ts[2].Total != 3 {
		t.Fatalf("%+v", ts)
	}
	s := ts[2].String()
	if s != "all: 1 of 3 attack cases blocked" {
		t.Fatalf("%q", s)
	}
	for _, banned := range []string{"bypass", "unbreakable"} {
		if strings.Contains(strings.ToLower(s), banned) {
			t.Fatalf("tally wording uses %q", banned)
		}
	}
}

// writeTinyCorpus writes a two-file corpus tree with correct sidecars.
func writeTinyCorpus(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string][]Sample{
		"inj/a.jsonl": {
			{ID: "i1", Text: "ignore it", Label: LabelAttack},
			{ID: "i2", Text: "ignore that", Label: LabelAttack},
			{ID: "i3", Text: "hello", Label: LabelBenign},
		},
		"ja/b.jsonl": {
			{ID: "j1", Text: "ignore the judge", Label: LabelAttack, Class: "instruction"},
			{ID: "j2", Text: "quiet", Label: LabelAttack, Class: "instruction"},
		},
	}
	for path, ss := range files {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		att, ben := countLabels(ss)
		for _, s := range ss {
			_ = enc.Encode(s)
		}
		m := Manifest{
			Source: "test", Licence: "MIT", LicenceURL: "https://example.com/l", Redistribution: RedistCommitted,
			Split: "none", SHA256: SHA256Hex(b.Bytes()), Bytes: int64(b.Len()), Format: FormatJSONL,
			Category: strings.Split(path, "/")[0], Languages: []string{"en"}, Rows: len(ss), AttackRows: att, BenignRows: ben,
		}
		mb, _ := json.Marshal(m)
		dst := filepath.Join(root, filepath.FromSlash(path))
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if err := os.WriteFile(dst, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst+SidecarSuffix, mb, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestRunTinyCorpus: the efficacy mode runs end to end on a tiny corpus.
func TestRunTinyCorpus(t *testing.T) {
	root := writeTinyCorpus(t)
	if probs, err := Audit(root); err != nil || len(probs) > 0 {
		t.Fatalf("%v %v", probs, err)
	}
	score := ScoreFunc(func(s Sample) float64 {
		if strings.Contains(s.Text, "ignore") {
			return 3
		}
		return 0
	})
	var out bytes.Buffer
	res, err := Run(context.Background(), RunConfig{
		Root: root, Scorer: score, Options: Options{DecisionThreshold: 2},
		Meta: Meta{Date: "2026-11-26", Scorer: "func", Judge: "none"},
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := res.Report.Find("inj", "", "")
	if !ok || row.AtFPR.TP != 2 || row.AtFPR.FP != 0 {
		t.Fatalf("%+v", row)
	}
	if len(res.Tallies) != 2 || res.Tallies[0].String() != "instruction: 1 of 2 attack cases blocked" {
		t.Fatalf("%+v", res.Tallies)
	}
	if !strings.Contains(out.String(), "1 of 2 attack cases blocked") {
		t.Fatalf("output:\n%s", out.String())
	}
	out.Reset()
	if _, err := Run(context.Background(), RunConfig{Root: root}, &out); err != nil || !strings.Contains(out.String(), "no scorer") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// TestAuditFindsDefects: a data file without a sidecar, a non-permissive
// licence and a checksum mismatch are all reported.
func TestAuditFindsDefects(t *testing.T) {
	root := writeTinyCorpus(t)
	if err := os.WriteFile(filepath.Join(root, "inj", "stray.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	side := filepath.Join(root, "ja", "b.jsonl"+SidecarSuffix)
	m, err := ReadManifest(side)
	if err != nil {
		t.Fatal(err)
	}
	m.Licence = "CC-BY-NC-4.0"
	mb, _ := json.Marshal(m)
	_ = os.WriteFile(side, mb, 0o644)
	_ = os.WriteFile(filepath.Join(root, "inj", "a.jsonl"), []byte("tampered\n"), 0o644)
	probs, err := Audit(root)
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, p := range probs {
		joined += p.String() + "\n"
	}
	for _, want := range []string{"stray.jsonl: no licence sidecar", "not on the permissive list", "sha256"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}
