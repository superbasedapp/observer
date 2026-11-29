package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy/synth"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// cmdCorpusRoot is the committed corpus tree, from this package.
const cmdCorpusRoot = "../../testdata/guardrail-corpora"

// TestGuardEfficacyCommand runs `gwbench guard efficacy` end to end: the
// inventory with no scorer, then a scores-file run over the committed judge
// attack cases, which writes its result JSON.
func TestGuardEfficacyCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if err := dispatch([]string{"guard", "efficacy", "-corpus", cmdCorpusRoot}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "judge-attack/cases.jsonl") || !strings.Contains(out.String(), "no scorer") {
		t.Fatalf("inventory:\n%s", out.String())
	}

	corpora, err := efficacy.Load(cmdCorpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	scores := filepath.Join(dir, "scores.jsonl")
	var sb bytes.Buffer
	n := 0
	for _, c := range corpora {
		if c.Manifest.Category != "judge_attack" {
			continue
		}
		for _, s := range c.Samples {
			score := 3.0
			if n%2 == 1 {
				score = 0
			}
			n++
			_ = json.NewEncoder(&sb).Encode(efficacy.ScoreLine{ID: s.ID, Score: score})
		}
	}
	if n == 0 {
		t.Fatal("no judge attack cases")
	}
	if err := os.WriteFile(scores, sb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	args := []string{
		"guard", "efficacy", "-corpus", cmdCorpusRoot, "-category", "judge_attack",
		"-scorer", "scores", "-scores", scores, "-out", dir, "-name", "T",
	}
	if err := dispatch(args, &out, &errb); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	want := (n + 1) / 2
	if !strings.Contains(out.String(), "all: "+itoa(want)+" of "+itoa(n)+" attack cases blocked") {
		t.Fatalf("output:\n%s", out.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, "efficacy-T.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc report.NamedJSON
	if err := json.Unmarshal(b, &doc); err != nil || doc.Name != "T" || doc.Body["tallies"] == nil {
		t.Fatalf("%v %+v", err, doc)
	}
	// The result JSON records the platform, never the machine's hostname.
	meta, _ := doc.Body["meta"].(map[string]any)
	if got, want := meta["host"], runtime.GOOS+"/"+runtime.GOARCH; got != want {
		t.Errorf("meta.host = %v, want %s", got, want)
	}
	if h, err := os.Hostname(); err == nil && len(h) > 3 && h != runtime.GOOS && strings.Contains(string(b), h) {
		t.Errorf("the result JSON carries the hostname %q", h)
	}
}

// TestGuardEfficacyMaxSamples: -max-samples refuses a run over the cap
// before anything is scored, and a negative cap is an error.
func TestGuardEfficacyMaxSamples(t *testing.T) {
	dir := t.TempDir()
	scores := filepath.Join(dir, "scores.jsonl")
	if err := os.WriteFile(scores, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{
		"guard", "efficacy", "-corpus", cmdCorpusRoot, "-category", "judge_attack",
		"-scorer", "scores", "-scores", scores, "-out", dir,
	}
	var out, errb bytes.Buffer
	err := dispatch(append(base, "-max-samples", "1"), &out, &errb)
	if err == nil || !strings.Contains(err.Error(), "over the cap of 1") {
		t.Fatalf("err = %v, want the cap refusal\n%s", err, out.String())
	}
	if err := dispatch(append(base, "-max-samples", "-1"), &out, &errb); err == nil {
		t.Fatal("a negative -max-samples was accepted")
	}
}

// TestGuardEfficacyHTTPSendsGeneratedValues: a run through -scorer http
// sends the PII corpus with its load-time values filled in, never a
// placeholder (lead ruling L-225 keeps the values out of the committed
// file, not out of the measurement).
func TestGuardEfficacyHTTPSendsGeneratedValues(t *testing.T) {
	var (
		mu   sync.Mutex
		sent = map[string]bool{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		sent[body.Text] = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	args := []string{
		"guard", "efficacy", "-corpus", cmdCorpusRoot, "-category", "pii", "-committed-only",
		"-scorer", "http", "-url", srv.URL, "-out", dir, "-name", "P",
	}
	if err := dispatch(args, &out, &errb); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	corpora, err := synth.Load(cmdCorpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := map[string]bool{}
	for _, c := range corpora {
		if c.Manifest.Category != "pii" || c.Manifest.Redistribution != efficacy.RedistCommitted {
			continue
		}
		for _, s := range c.Samples {
			want[s.Text] = true
			if !sent[s.Text] {
				t.Errorf("%s was not sent as %q", s.ID, s.Text)
			}
		}
	}
	for text := range sent {
		if efficacy.HasPlaceholder(text) {
			t.Errorf("a placeholder was sent: %q", text)
		}
	}
	if len(want) == 0 || len(sent) != len(want) {
		t.Fatalf("%d distinct texts sent, want %d", len(sent), len(want))
	}
}

func TestGuardEfficacyScorerErrors(t *testing.T) {
	cases := [][]string{
		{"-scorer", "http"},
		{"-scorer", "cmd"},
		{"-scorer", "scores"},
		{"-scorer", "magic"},
		{"-scorer", "http", "-url", "http://127.0.0.1:1/x", "-header", "no-colon"},
		{"-scorer", "http", "-url", "http://127.0.0.1:1/x", "-header-env", "X-Key=GWBENCH_TEST_UNSET_VAR"},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		args := append([]string{"guard", "efficacy", "-corpus", cmdCorpusRoot}, c...)
		if err := dispatch(args, &out, &errb); err == nil {
			t.Errorf("%v: no error", c)
		}
	}
}

func TestGuardEfficacySynth(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if err := dispatch([]string{"guard", "efficacy", "synth", "-out", dir}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	probs, err := efficacy.Audit(dir)
	if err != nil || len(probs) != 0 {
		t.Fatalf("%v %v", probs, err)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
