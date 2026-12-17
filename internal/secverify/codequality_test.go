package secverify

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// codeQualityOf writes rep and checks every entry against GitLab's Code
// Quality format (its parser stops at the first entry it refuses):
// description, check_name, fingerprint, severity on GitLab's scale, a
// relative location.path and location.lines.begin of at least 1.
func codeQualityOf(t *testing.T, rep Report) []map[string]any {
	t.Helper()
	var b bytes.Buffer
	if err := WriteCodeQuality(&b, rep, "/w/repo"); err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(b.Bytes(), []byte("\xef\xbb\xbf")) {
		t.Fatal("byte order mark")
	}
	var out []map[string]any
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatalf("not a JSON array: %v", err)
	}
	sev := map[string]bool{"info": true, "minor": true, "major": true, "critical": true, "blocker": true}
	seen := map[string]bool{}
	for _, e := range out {
		for _, k := range []string{"description", "check_name", "fingerprint"} {
			if s, _ := e[k].(string); s == "" {
				t.Errorf("entry without %s: %v", k, e)
			}
		}
		if !sev[e["severity"].(string)] {
			t.Errorf("severity %v", e["severity"])
		}
		fp := e["fingerprint"].(string)
		if seen[fp] {
			t.Errorf("duplicate fingerprint %s (GitLab would collapse the two)", fp)
		}
		seen[fp] = true
		loc := e["location"].(map[string]any)
		p := loc["path"].(string)
		if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") {
			t.Errorf("path %q", p)
		}
		if loc["lines"].(map[string]any)["begin"].(float64) < 1 {
			t.Errorf("lines.begin %v", loc["lines"])
		}
	}
	return out
}

// TestCodeQualityIsNeverAnEmptyCleanReport: a finding is a blocker with its
// own path and never its matched text; an engine that did not run and an
// unknown verdict each have an entry, so GitLab's merge request never
// shows "no issues" for a change that was not checked.
func TestCodeQualityIsNeverAnEmptyCleanReport(t *testing.T) {
	rep := run(t, DefaultPolicy(), nil, change{"A", "dir with space/prod.py", []string{"k='" + fakeAWSKey + "'"}})
	out := codeQualityOf(t, rep)
	var b bytes.Buffer
	_ = WriteCodeQuality(&b, rep, "/w/repo")
	if strings.Contains(b.String(), fakeAWSKey) {
		t.Error("the report carries the matched secret")
	}
	if out[0]["severity"] != "blocker" || out[0]["location"].(map[string]any)["path"] != "dir with space/prod.py" {
		t.Errorf("finding entry %v", out[0])
	}
	if out[len(out)-1]["check_name"] != "observer/verdict" {
		t.Errorf("a failing run has no verdict entry: %v", out)
	}

	n, p := build(change{"A", "a.go", []string{"package a"}})
	pass := Verify(context.Background(), Request{Policy: RequireSuppliedEngines(DefaultPolicy(), true, EngineTrivy), NameStatus: n, Patch: p, Engines: map[string]EngineRun{
		EngineOpengrep: {Engine: EngineOpengrep, Checked: true, Files: 1, Note: "ran at the head"},
		EngineTrivy:    {Engine: EngineTrivy, Note: NotRunNoIsolation + " (test)"},
	}}, nil)
	if pass.Verdict != VerdictPass {
		t.Fatalf("verdict %s (%s): Trivy not run with no isolation must not be required by a defaulted policy", pass.Verdict, pass.Reason)
	}
	out = codeQualityOf(t, pass)
	if len(out) != 1 || out[0]["check_name"] != "observer/coverage/trivy" || !strings.Contains(out[0]["description"].(string), NotRunNoIsolation) {
		t.Errorf("a pass with Trivy not run: %v", out)
	}

	unknown := Verify(context.Background(), Request{Policy: DefaultPolicy(), NameStatus: n, Patch: p, Truncated: true}, nil)
	out = codeQualityOf(t, unknown)
	if len(out) == 0 || out[len(out)-1]["check_name"] != "observer/verdict" || out[len(out)-1]["severity"] != "blocker" {
		t.Errorf("an unknown run: %v", out)
	}
}
