package availcompose

import (
	"strings"
	"testing"
	"time"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

func sp(s string) *string { return &s }
func bp(b bool) *bool     { return &b }

var hostNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// readyHost reports anthropic and groq usable, pi serving both kinds with
// three efforts, codex not served.
func readyHost(id string) AssistantHost {
	return AssistantHost{
		HostID: id, ReportedAt: hostNow.Add(-time.Hour),
		Report: pc.AssistantReport{
			ConfigEnabled: true,
			Providers: []pc.AssistantProviderStatus{
				{ID: "anthropic", Kind: "anthropic", Usable: true},
				{ID: "groq", Kind: "openai_compatible", Usable: true},
				{ID: "gemini", Kind: "gemini", Usable: true},
				{ID: "mistral", Kind: "openai_compatible", Reason: pc.ReasonNoKey},
			},
			Harnesses: []pc.AssistantHarnessStatus{
				{ID: "pi", Usable: true, ProviderKinds: []string{"anthropic", "openai_compatible"}, Efforts: []string{"low", "medium", "high"}},
				{ID: "codex", Reason: pc.ReasonNotServed},
			},
		},
	}
}

// TestAssistantHostProblems: one row per host rule, plus the hosts that
// never bind a choice (stale, config off) and the kill switch.
func TestAssistantHostProblems(t *testing.T) {
	t.Parallel()
	off := readyHost("h-off")
	off.Report.ConfigEnabled = false
	off.Report.Providers = nil
	cases := []struct {
		name string
		row  *pc.AssistantAvailability
		want string // "" no problem; else a fragment of the one problem
	}{
		{"usable", &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m"), Harness: sp("pi"), Effort: sp("high")}, ""},
		{"names nothing a host checks", &pc.AssistantAvailability{Model: sp("m")}, ""},
		{"no key", &pc.AssistantAvailability{Provider: sp("mistral"), Model: sp("m")}, "holds no key"},
		{"provider unknown to the host", &pc.AssistantAvailability{Provider: sp("xai"), Model: sp("m")}, "no fixed public endpoint"},
		{"harness not served", &pc.AssistantAvailability{Harness: sp("codex")}, "does not serve the harness"},
		{"harness unknown to the host", &pc.AssistantAvailability{Harness: sp("claude-code")}, "does not serve the harness"},
		{"wire mismatch", &pc.AssistantAvailability{Provider: sp("gemini"), Model: sp("m"), Harness: sp("pi")}, "does not speak"},
		{"effort", &pc.AssistantAvailability{Harness: sp("pi"), Effort: sp("max")}, "does not take that effort"},
		{"old default_agent field", &pc.AssistantAvailability{DefaultAgent: sp("codex")}, "does not serve the harness"},
		{"kill switch", &pc.AssistantAvailability{Enabled: bp(false), Harness: sp("codex")}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := AssistantHostProblems(c.row, []AssistantHost{readyHost("h1"), off}, hostNow)
			switch {
			case c.want == "" && len(got) != 0:
				t.Fatalf("problems %q", got)
			case c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want) || !strings.Contains(got[0], "host h1")):
				t.Fatalf("problems %q, want one naming h1 with %q", got, c.want)
			}
		})
	}
}

// TestAssistantHostProblemsNeedsAHost: review item 7. A row naming a choice
// is refused when no host counts, and a host whose last report ran the
// assistant but is stale is a problem of its own; a host whose config leaves
// the assistant off, a caps-only row and the kill switch are not.
func TestAssistantHostProblemsNeedsAHost(t *testing.T) {
	t.Parallel()
	stale := readyHost("h-stale")
	stale.ReportedAt = hostNow.Add(-AssistantReportFresh - time.Minute)
	// Back from a weekend outage: still named (fix-verification 3), never
	// dropped by age; only its removal from the host directory forgets it.
	weekend := readyHost("h-weekend")
	weekend.ReportedAt = hostNow.Add(-60 * time.Hour)
	off := readyHost("h-off")
	off.Report.ConfigEnabled = false
	choice := &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m")}
	cases := []struct {
		name  string
		row   *pc.AssistantAvailability
		hosts []AssistantHost
		want  []string
	}{
		{"no host at all", choice, nil, []string{"no host running the assistant"}},
		{"only a stale host", choice, []AssistantHost{stale}, []string{"no host running the assistant", "host h-stale has not reported"}},
		{"a fresh host and a stale one", choice, []AssistantHost{readyHost("h1"), stale}, []string{"host h-stale has not reported"}},
		{"a host silent for days is still named", choice, []AssistantHost{readyHost("h1"), weekend}, []string{"host h-weekend has not reported"}},
		{"a host with the assistant off counts for nothing", choice, []AssistantHost{readyHost("h1"), off}, nil},
		{"caps only", &pc.AssistantAvailability{MaxRounds: new(int)}, nil, nil},
		{"kill switch", &pc.AssistantAvailability{Enabled: bp(false), Model: sp("m")}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := AssistantHostProblems(c.row, c.hosts, hostNow)
			if len(got) != len(c.want) {
				t.Fatalf("problems %q, want %q", got, c.want)
			}
			for i := range got {
				if !strings.Contains(got[i], c.want[i]) {
					t.Fatalf("problem %q, want %q", got[i], c.want[i])
				}
			}
		})
	}
}

// cliHost runs pi on anthropic and serves codex (Responses-API presets only:
// openrouter and OpenAI, low to xhigh) and claude-code (anthropic only).
func cliHost(id string) AssistantHost {
	h := readyHost(id)
	h.Report.InForce = pc.AssistantChoice{Enabled: true, Provider: "anthropic", Model: "claude-haiku-5-5", Harness: "pi", Effort: "high"}
	h.Report.Providers = append(h.Report.Providers, pc.AssistantProviderStatus{ID: "openrouter", Kind: "openrouter", Usable: true})
	h.Report.Harnesses = []pc.AssistantHarnessStatus{
		{ID: "pi", Usable: true, ProviderKinds: []string{"anthropic", "openai_compatible", "openrouter"}, Efforts: []string{"low", "medium", "high", "xhigh", "max"}},
		{ID: "codex", Usable: true, ProviderKinds: []string{"openrouter", "openai_compatible"}, Efforts: []string{"low", "medium", "high", "xhigh"}, Providers: []string{"openrouter", "openai_compatible"}},
		{ID: "claude-code", Usable: true, ProviderKinds: []string{"anthropic"}, Efforts: []string{"low", "medium", "high", "xhigh", "max"}, Providers: []string{"anthropic"}},
	}
	return h
}

// TestAssistantHostProblemsHarnessPairs: a harness serves only the presets
// it reports, a row naming one half is checked against the host's in-force
// other half, and an effort against the harness the host would run.
func TestAssistantHostProblemsHarnessPairs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		row  *pc.AssistantAvailability
		want string
	}{
		{"codex on openrouter", &pc.AssistantAvailability{Provider: sp("openrouter"), Model: sp("m"), Harness: sp("codex")}, ""},
		{"claude-code on the in-force anthropic", &pc.AssistantAvailability{Harness: sp("claude-code")}, ""},
		{"codex on groq: the kind matches, the API does not", &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m"), Harness: sp("codex")}, "does not speak"},
		{"codex alone, the host runs anthropic", &pc.AssistantAvailability{Harness: sp("codex")}, "does not speak"},
		{"groq on claude-code", &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m"), Harness: sp("claude-code")}, "does not speak"},
		{"max on codex", &pc.AssistantAvailability{Provider: sp("openrouter"), Model: sp("m"), Harness: sp("codex"), Effort: sp("max")}, "does not take that effort"},
		{"max alone on the in-force pi", &pc.AssistantAvailability{Effort: sp("max")}, ""},
		{"kill switch", &pc.AssistantAvailability{Enabled: bp(false), Harness: sp("codex")}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := AssistantHostProblems(c.row, []AssistantHost{cliHost("h1")}, hostNow)
			switch {
			case c.want == "" && len(got) != 0:
				t.Fatalf("problems %q", got)
			case c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)):
				t.Fatalf("problems %q, want one with %q", got, c.want)
			}
		})
	}
	// An effort alone is checked against the harness in force: codex there
	// takes no max.
	h := cliHost("h1")
	h.Report.InForce.Harness, h.Report.InForce.Provider = "codex", "openrouter"
	if got := AssistantHostProblems(&pc.AssistantAvailability{Effort: sp("max")}, []AssistantHost{h}, hostNow); len(got) != 1 || !strings.Contains(got[0], "does not take that effort") {
		t.Fatalf("max alone on the in-force codex: %q", got)
	}
}

// TestAssistantProbeProblems: a staged pair needs every live host's probe
// to have served exactly that pair; no live host at all refuses too.
func TestAssistantProbeProblems(t *testing.T) {
	t.Parallel()
	row := &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("llama-3.3-70b-versatile")}
	served := func(h AssistantHost, p AssistantProbe) AssistantHost { h.Probe = &p; return h }
	ok := AssistantProbe{Provider: "groq", Model: "llama-3.3-70b-versatile", Served: true, At: hostNow}
	cases := []struct {
		name  string
		row   *pc.AssistantAvailability
		hosts []AssistantHost
		want  []string
	}{
		{"served everywhere", row, []AssistantHost{served(readyHost("h1"), ok), served(readyHost("h2"), ok)}, nil},
		{"not yet probed", row, []AssistantHost{served(readyHost("h1"), ok), readyHost("h2")}, []string{"host h2 has not yet checked"}},
		{"probed another pair", row, []AssistantHost{served(readyHost("h1"), AssistantProbe{Provider: "groq", Model: "other", Served: true})}, []string{"host h1 has not yet checked"}},
		{"not served", row, []AssistantHost{served(readyHost("h1"), AssistantProbe{Provider: "groq", Model: "llama-3.3-70b-versatile", Reason: pc.ReasonModelNotServed})}, []string{"does not serve the model"}},
		{"no live host", row, nil, []string{"no host running the assistant"}},
		// Review item 6: a row naming one side is probed against the host's
		// in-force other side.
		{
			"model only, probed with the in-force provider", &pc.AssistantAvailability{Model: sp("claude-opus-5-5")},
			[]AssistantHost{served(cliHost("h1"), AssistantProbe{Provider: "anthropic", Model: "claude-opus-5-5", Served: true})},
			nil,
		},
		{"model only, not yet probed", &pc.AssistantAvailability{Model: sp("claude-opus-5-5")}, []AssistantHost{cliHost("h1")}, []string{"host h1 has not yet checked that anthropic serves claude-opus-5-5"}},
		{
			"provider only, not served", &pc.AssistantAvailability{Provider: sp("openrouter")},
			[]AssistantHost{served(cliHost("h1"), AssistantProbe{Provider: "openrouter", Model: "claude-haiku-5-5", Reason: pc.ReasonModelNotServed})},
			[]string{"openrouter does not serve claude-haiku-5-5"},
		},
		{"a host that reports no in-force pair", &pc.AssistantAvailability{Model: sp("m")}, []AssistantHost{readyHost("h1")}, []string{"does not report the provider and model it runs"}},
		{"neither side named", &pc.AssistantAvailability{Harness: sp("pi")}, nil, nil},
		{"kill switch", &pc.AssistantAvailability{Enabled: bp(false), Provider: sp("groq"), Model: sp("m")}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := AssistantProbeProblems(c.row, c.hosts, hostNow)
			if len(got) != len(c.want) {
				t.Fatalf("problems %q, want %q", got, c.want)
			}
			for i := range got {
				if !strings.Contains(got[i], c.want[i]) {
					t.Fatalf("problem %q, want %q", got[i], c.want[i])
				}
			}
		})
	}
}

// TestAssistantChoiceChanged: only a change of what a host runs (or
// switching on) needs the hosts' checks; caps alone and switching off do not.
func TestAssistantChoiceChanged(t *testing.T) {
	t.Parallel()
	base := &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m"), Harness: sp("pi")}
	capsOnly := *base
	capsOnly.MaxRounds = new(int)
	other := *base
	other.Model = sp("n")
	viaAgent := &pc.AssistantAvailability{Provider: sp("groq"), Model: sp("m"), DefaultAgent: sp("pi")}
	offPrev := *base
	offPrev.Enabled = bp(false)
	for _, c := range []struct {
		name       string
		prev, next *pc.AssistantAvailability
		want       bool
	}{
		{"nothing issued", nil, base, true},
		{"caps only", base, &capsOnly, false},
		{"another model", base, &other, true},
		{"harness via default_agent", base, viaAgent, false},
		{"switched off", base, &pc.AssistantAvailability{Enabled: bp(false)}, false},
		{"switched back on", &offPrev, base, true},
	} {
		if got := AssistantChoiceChanged(c.prev, c.next); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// TestAssistantModels: every price-list model is listed; the default model
// is usable with its worst case; a model over the default cap is listed not
// usable, in words.
func TestAssistantModels(t *testing.T) {
	t.Parallel()
	models := AssistantModels(nil)
	if len(models) == 0 {
		t.Fatal("no models")
	}
	by := map[string]AssistantModel{}
	for _, m := range models {
		by[m.ID] = m
	}
	haiku, ok := by["claude-haiku-5-5"]
	if !ok || !haiku.Usable || haiku.WorstCaseUSD <= 0 || haiku.InPerMTok <= 0 {
		t.Fatalf("haiku %+v", haiku)
	}
	opus, ok := by["claude-opus-5-5"]
	if !ok || opus.Usable || !strings.Contains(opus.Reason, "org daily cap") {
		t.Fatalf("opus %+v", opus)
	}
	raised := AssistantModels(&pc.AssistantAvailability{OrgDailyUSD: func() *float64 { v := 6.0; return &v }()})
	for _, m := range raised {
		if m.ID == "claude-opus-5-5" && !m.Usable {
			t.Fatalf("opus at a $6 cap %+v", m)
		}
	}
}
