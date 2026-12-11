package sarif

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

func TestPureImports(t *testing.T) {
	t.Parallel()
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{"os", "os/exec", "net", "net/http", "database/sql", "path/filepath", "github.com/fsnotify/fsnotify"},
		Reason:    "security pillar plan section 4.5.3: a pure decoder",
	})
}

func TestDecodeCaps(t *testing.T) {
	t.Parallel()
	if _, err := Decode([]byte(`{"version":"2.0.0","runs":[]}`)); !errors.Is(err, ErrBadVersion) {
		t.Errorf("version: %v", err)
	}
	deep := `{"version":"2.1.0","runs":[{"x":` + strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth) + `}]}`
	if _, err := Decode([]byte(deep)); !errors.Is(err, ErrTooDeep) {
		t.Errorf("depth: %v", err)
	}
	// Brackets inside strings do not count toward depth.
	quoted := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + strings.Repeat("[", 200) + `"}},"results":[]}]}`
	if _, err := Decode([]byte(quoted)); err != nil {
		t.Errorf("quoted brackets: %v", err)
	}
	if _, err := Decode(make([]byte, MaxBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("size: %v", err)
	}
	var b strings.Builder
	b.WriteString(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[`)
	for i := 0; i < MaxResults+5; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"ruleId":"r","message":{"text":"m"}}`)
	}
	b.WriteString(`]}]}`)
	lg, err := Decode([]byte(b.String()))
	if err != nil || len(lg.Runs[0].Results) != MaxResults || lg.Runs[0].Dropped != 5 {
		t.Fatalf("result cap: %v %d %d", err, len(lg.Runs[0].Results), lg.Runs[0].Dropped)
	}
}

// TestDecodeWithKeepAllResults: the option lifts the run, rule and per-run result caps
// and nothing else. Every result, rule and run is decoded and Dropped counts only a
// result that could not be read at all; the size and depth caps still hold.
func TestDecodeWithKeepAllResults(t *testing.T) {
	t.Parallel()
	results := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"ruleId":"r","message":{"text":"m"}}`)
		}
		return b.String()
	}
	run := func(n int) string {
		return `{"tool":{"driver":{"name":"x"}},"results":[` + results(n) + `]}`
	}
	t.Run("results past the per-run cap", func(t *testing.T) {
		doc := []byte(`{"version":"2.1.0","runs":[` + run(MaxResults+5) + `]}`)
		lg, err := DecodeWith(doc, Options{KeepAllResults: true})
		if err != nil || len(lg.Runs[0].Results) != MaxResults+5 || lg.Runs[0].Dropped != 0 {
			t.Fatalf("kept %d, dropped %d, err %v; want %d kept and none dropped", len(lg.Runs[0].Results), lg.Runs[0].Dropped, err, MaxResults+5)
		}
		// The zero options are Decode: the cap is in force.
		lg, err = DecodeWith(doc, Options{})
		if err != nil || len(lg.Runs[0].Results) != MaxResults || lg.Runs[0].Dropped != 5 {
			t.Fatalf("default options: kept %d, dropped %d, err %v", len(lg.Runs[0].Results), lg.Runs[0].Dropped, err)
		}
	})
	t.Run("runs past the run cap", func(t *testing.T) {
		runs := make([]string, MaxRuns+3)
		for i := range runs {
			runs[i] = run(1)
		}
		doc := []byte(`{"version":"2.1.0","runs":[` + strings.Join(runs, ",") + `]}`)
		lg, err := DecodeWith(doc, Options{KeepAllResults: true})
		if err != nil || len(lg.Runs) != MaxRuns+3 {
			t.Fatalf("runs = %d, err %v; want %d", len(lg.Runs), err, MaxRuns+3)
		}
		if lg, err = Decode(doc); err != nil || len(lg.Runs) != MaxRuns {
			t.Fatalf("Decode kept %d runs, err %v; want %d", len(lg.Runs), err, MaxRuns)
		}
	})
	t.Run("rules past the rule cap", func(t *testing.T) {
		rules := make([]string, MaxRules+4)
		for i := range rules {
			rules[i] = `{"id":"r` + strconv.Itoa(i) + `"}`
		}
		doc := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[` + strings.Join(rules, ",") + `]}},"results":[]}]}`)
		lg, err := DecodeWith(doc, Options{KeepAllResults: true})
		if err != nil || len(lg.Runs[0].Tool.Rules) != MaxRules+4 || lg.Runs[0].RulesDropped != 0 {
			t.Fatalf("rules = %d, dropped %d, err %v", len(lg.Runs[0].Tool.Rules), lg.Runs[0].RulesDropped, err)
		}
	})
	t.Run("the size and depth caps still hold", func(t *testing.T) {
		if _, err := DecodeWith(make([]byte, MaxBytes+1), Options{KeepAllResults: true}); !errors.Is(err, ErrTooLarge) {
			t.Errorf("size: %v", err)
		}
		deep := `{"version":"2.1.0","runs":[{"x":` + strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth) + `}]}`
		if _, err := DecodeWith([]byte(deep), Options{KeepAllResults: true}); !errors.Is(err, ErrTooDeep) {
			t.Errorf("depth: %v", err)
		}
	})
}

func TestSnippetIsNeverDecoded(t *testing.T) {
	t.Parallel()
	lg, err := Decode([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":2,"snippet":{"text":"TOPSECRET"}}}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := lg.Runs[0].Results[0]
	if r.Locations[0].StartLine != 2 || strings.Contains(strings.Join([]string{r.Message, r.Locations[0].URI}, ""), "TOPSECRET") {
		t.Fatalf("snippet decoded: %+v", r)
	}
}

// TestEncodeRoundTrip: an export decodes back with its rule ids,
// locations, levels and lineage, and carries no evidence.
func TestEncodeRoundTrip(t *testing.T) {
	t.Parallel()
	in := []secfinding.Finding{
		{
			Rule: secfinding.Rule{ID: "S-721"}, Category: policy.FindingSecret, Severity: policy.FindingSeverityHigh,
			Location: secfinding.Location{RelPath: "a/b.go", StartLine: 3, EndLine: 3}, Message: "secret in code",
			EvidenceRedacted: "token=[aws]", Lineage: secfinding.Lineage{SessionID: "s1", Tool: "claude-code", Model: "m"},
		},
		{Rule: secfinding.Rule{ID: "S-761"}, Category: policy.FindingCodeVuln, Severity: policy.FindingSeverityLow, Message: "x"},
		{Message: "no rule id is skipped"},
	}
	data, err := Encode(in, ToolInfo{Name: "SuperBased Observer", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "token=") {
		t.Fatal("evidence must never be exported")
	}
	lg, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	run := lg.Runs[0]
	// S-761 names no file: code scanning would drop the whole upload over
	// it, so it is left out (and counted, TestEncodeEveryResultIsLocated).
	if run.Tool.Name != "SuperBased Observer" || len(run.Results) != 1 || len(run.Tool.Rules) != 1 {
		t.Fatalf("run = %+v", run)
	}
	r := run.Results[0]
	if r.RuleID != "S-721" || r.Level != "error" || r.Locations[0].URI != "a/b.go" || r.Locations[0].StartLine != 3 {
		t.Fatalf("result = %+v", r)
	}
	if r.Properties[PropSession] != "s1" || r.Properties[PropTool] != "claude-code" || r.Properties[PropTaint] != "false" {
		t.Fatalf("lineage = %+v", r.Properties)
	}
	if run.Tool.Rules[0].SecuritySeverity != "8.0" {
		t.Fatalf("levels: %+v", run.Tool.Rules[0])
	}
}

// TestEncodeEveryResultIsLocated: every exported result has a physical
// location with a uri and a region (line 1 for a file-level finding), the
// shape GitHub code scanning accepts; a finding with no file is left out
// and counted in the run's PropUnlocated property.
func TestEncodeEveryResultIsLocated(t *testing.T) {
	t.Parallel()
	in := []secfinding.Finding{
		{Rule: secfinding.Rule{ID: "S-721"}, Severity: policy.FindingSeverityHigh, Location: secfinding.Location{RelPath: "a.go", StartLine: 4, EndLine: 5}, Message: "m"},
		{Rule: secfinding.Rule{ID: "S-740"}, Severity: policy.FindingSeverityMedium, Location: secfinding.Location{RelPath: "go.mod"}, Message: "file level"},
		{Rule: secfinding.Rule{ID: "S-761"}, Severity: policy.FindingSeverityLow, Message: "no file"},
	}
	data, err := Encode(in, ToolInfo{Name: "SuperBased Observer"})
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Results) != 2 || run.Properties[PropUnlocated] != float64(1) {
		t.Fatalf("results %+v properties %v", run.Results, run.Properties)
	}
	lines := map[string]int{"S-721": 4, "S-740": 1}
	for _, r := range run.Results {
		if len(r.Locations) != 1 {
			t.Fatalf("%s: locations %+v", r.RuleID, r.Locations)
		}
		pl := r.Locations[0].PhysicalLocation
		if pl == nil || pl.ArtifactLocation.URI == "" || strings.HasPrefix(pl.ArtifactLocation.URI, "/") || pl.Region == nil || pl.Region.StartLine != lines[r.RuleID] {
			t.Fatalf("%s: physical location %+v", r.RuleID, pl)
		}
	}
}
