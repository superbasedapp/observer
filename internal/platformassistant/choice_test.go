package platformassistant

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

func sp(s string) *string { return &s }

// testCatalog is a provider catalog and price list in the shape the host
// injects: three eligible presets, a local one that never is, and three
// priced models plus one the list prices at zero.
func testCatalog() Catalog {
	providers := map[string]Provider{
		"anthropic":  {ID: "anthropic", Kind: "anthropic", BaseURL: "https://api.anthropic.com", Eligible: true},
		"openrouter": {ID: "openrouter", Kind: "openrouter", BaseURL: "https://openrouter.ai/api/v1", Eligible: true},
		"groq":       {ID: "groq", Kind: "openai_compatible", BaseURL: "https://api.groq.com/openai/v1", Eligible: true},
		"local":      {ID: "local", Kind: "local", BaseURL: "http://127.0.0.1:11434/v1"},
	}
	haiku, _ := PriceFor(DefaultModel)
	prices := map[string]Price{
		DefaultModel:                 haiku,
		"claude-opus-5-5":            {InPerMTok: 4, OutPerMTok: 20, CacheReadPerMTok: 0.2, CacheWritePerMTok: 5},
		"anthropic/claude-haiku-5-5": {InPerMTok: 0.10, OutPerMTok: 0.50, LongContextTokens: 50_000, LongContextFactor: 2},
		"big-pickle":                 {},
		// An open-weight id: the row is one host's price, not every host's.
		"openai/gpt-oss-120b": {InPerMTok: 0.039, OutPerMTok: 0.18},
		"gpt-oss-120b":        {InPerMTok: 0.15, OutPerMTok: 0.60},
	}
	return Catalog{
		Provider: func(id string) (Provider, bool) { p, ok := providers[id]; return p, ok },
		Price:    func(m string) (Price, bool) { p, ok := prices[m]; return p, ok },
	}
}

// TestResolve: one case per resolution rule, and the fields that move
// together.
func TestResolve(t *testing.T) {
	t.Parallel()
	base := enabled()
	cases := []struct {
		name string
		o    *Override
		want pc.AssistantReason
		chk  func(t *testing.T, s Settings)
	}{
		{name: "no row keeps the config", o: nil, chk: func(t *testing.T, s Settings) {
			if s.Provider != DefaultProvider || s.Model != DefaultModel || s.BaseURL != DefaultBaseURL {
				t.Fatalf("%+v", s)
			}
		}},
		{name: "unknown provider", o: &Override{Provider: sp("nope"), Model: sp(DefaultModel)}, want: pc.ReasonNotPlatformEligible},
		{name: "a loopback provider is never eligible", o: &Override{Provider: sp("local"), Model: sp(DefaultModel)}, want: pc.ReasonNotPlatformEligible},
		{name: "an unlisted model", o: &Override{Model: sp("gpt-unknown")}, want: pc.ReasonUnpriced},
		{name: "a model priced at zero", o: &Override{Model: sp("big-pickle")}, want: pc.ReasonUnpriced},
		{name: "model only keeps the provider", o: &Override{Model: sp("claude-opus-5-5")}, chk: func(t *testing.T, s Settings) {
			if s.Provider != DefaultProvider || s.Model != "claude-opus-5-5" || s.PricedFor != s.Model || s.Price.InPerMTok != 4 {
				t.Fatalf("%+v", s)
			}
			// A price with no long-context rule is bounded at the hard cap.
			if s.Price.LongContextTokens != HardMaxPromptTokens || s.Price.LongContextFactor != 1 {
				t.Fatalf("long-context = %+v", s.Price)
			}
		}},
		// Review item 3: a row's price is one provider's; another host of the
		// same id may charge more than the meter reserved.
		{name: "an open-weight model on a host whose price the list lacks", o: &Override{Provider: sp("groq"), Model: sp("gpt-oss-120b")}, want: pc.ReasonUnpriced},
		{name: "an open-weight model routed by openrouter", o: &Override{Provider: sp("openrouter"), Model: sp("openai/gpt-oss-120b")}, want: pc.ReasonUnpriced},
		{name: "a vendor model on another vendor's provider", o: &Override{Provider: sp("openrouter"), Model: sp("claude-opus-5-5")}, want: pc.ReasonUnpriced},
		{name: "a provider change keeps a model it does not own", o: &Override{Provider: sp("groq")}, want: pc.ReasonUnpriced},
		{name: "provider and model move together", o: &Override{Provider: sp("openrouter"), Model: sp("anthropic/claude-haiku-5-5")}, chk: func(t *testing.T, s Settings) {
			if s.Provider != "openrouter" || s.Kind != "openrouter" || s.BaseURL != "https://openrouter.ai/api/v1" || s.Model != "anthropic/claude-haiku-5-5" {
				t.Fatalf("%+v", s)
			}
			// The prompt bound follows the model's long-context threshold.
			if s.MaxPromptTokens != 50_000 {
				t.Fatalf("prompt bound = %d", s.MaxPromptTokens)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := Resolve(base, tc.o, testCatalog())
			if tc.want != "" {
				if ReasonOf(err) != tc.want || !errors.Is(err, ErrChoice) {
					t.Fatalf("Resolve = %v, want %s", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.chk(t, s)
			if err := s.Validate(); err != nil && !errors.Is(err, errOverCap) {
				t.Fatalf("resolved settings do not validate: %v", err)
			}
		})
	}
	if _, err := Resolve(base, &Override{Model: sp(DefaultModel)}, Catalog{}); err == nil {
		t.Fatal("an unwired catalog must not resolve a model")
	}
}

// TestPriceOwnedBy: one case per owner row, plus the open-weight ids no
// preset owns and a preset with no row.
func TestPriceOwnedBy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		preset, model string
		want          bool
	}{
		{"anthropic", "claude-haiku-5-5", true},
		{"anthropic", "anthropic/claude-haiku-5-5", false},
		{"openai_compatible", "gpt-5.6", true},
		{"openai_compatible", "o4-mini", true},
		{"openai_compatible", "gpt-oss-120b", false},
		{"gemini", "gemini-3-pro", true},
		{"xai", "grok-5", true},
		{"deepseek", "deepseek-v4", true},
		{"mistral", "devstral-medium", true},
		{"openrouter", "anthropic/claude-haiku-5-5", true},
		{"openrouter", "openai/gpt-5.6", true},
		{"openrouter", "openai/gpt-oss-120b", false},
		{"openrouter", "meta-llama/llama-4-maverick", false},
		{"groq", "llama-3.3-70b-versatile", false},
		{"together", "gpt-oss-120b", false},
		{"nope", "claude-haiku-5-5", false},
	}
	for _, tc := range cases {
		if got := PriceOwnedBy(tc.preset, tc.model); got != tc.want {
			t.Errorf("PriceOwnedBy(%q, %q) = %v, want %v", tc.preset, tc.model, got, tc.want)
		}
	}
}

// TestCheckRowPricesTheChosenModel: the cost check against the org daily
// cap uses the chosen model's prices, not the default's.
func TestCheckRowPricesTheChosenModel(t *testing.T) {
	t.Parallel()
	opus := &pc.AssistantAvailability{Provider: sp("anthropic"), Model: sp("claude-opus-5-5"), Reason: "r", Author: "staff:x"}
	s, err := CheckRow(opus, testCatalog())
	if !errors.Is(err, errOverCap) {
		t.Fatalf("opus on a $0.50 cap: %v", err)
	}
	if ok, r := SettingsStatus(s, nil); ok || r != pc.ReasonOverCap {
		t.Fatalf("status = %v %s", ok, r)
	}
	// 9 calls at the 100K bound priced at the cache-write rate ($5) plus the
	// 4096-token output cap at $20: $5.2373.
	if got := EstimateUSD(s, s.MaxRounds); math.Abs(got-5.23728) > 1e-4 {
		t.Fatalf("worst case = %v", got)
	}
	capUSD := 6.0
	opus.OrgDailyUSD = &capUSD
	if _, err := CheckRow(opus, testCatalog()); err != nil {
		t.Fatalf("opus under a $6 cap: %v", err)
	}
	if !strings.Contains(WorstCaseWords(s), "claude-opus-5-5") {
		t.Fatal(WorstCaseWords(s))
	}
	if _, err := CheckRow(&pc.AssistantAvailability{Model: sp("big-pickle")}, testCatalog()); ReasonOf(err) != pc.ReasonUnpriced {
		t.Fatalf("unpriced: %v", err)
	}
}

func readyFacts() HostFacts {
	return HostFacts{
		Known: true, TenantRequired: true,
		Harnesses: map[string]HarnessFacts{
			"pi":    {Served: true, TenantSafe: true, PlatformCredential: true, ProviderKinds: []string{"anthropic", "openrouter", "openai_compatible"}, Efforts: KnownEfforts()},
			"codex": {Served: true, ProviderKinds: []string{"openrouter"}},
		},
		Keys: map[string]KeyFacts{"anthropic": {Present: true, Usable: true}},
	}
}

// TestChoiceStatus: one case per choiceRules row, and the harness and
// provider rows' own reasons.
func TestChoiceStatus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		mutS func(*Settings)
		mutF func(*HostFacts)
		want pc.AssistantReason
	}{
		{name: "ready"},
		{name: "no report", mutF: func(f *HostFacts) { f.Known = false }, want: pc.ReasonSidecarUnreachable},
		{name: "harness not served", mutS: func(s *Settings) { s.DefaultAgent = "claude-code" }, want: pc.ReasonNotServed},
		{name: "harness not tenant-safe", mutS: func(s *Settings) { s.DefaultAgent = "codex" }, want: pc.ReasonNotTenantSafe},
		{name: "harness without the platform key", mutF: func(f *HostFacts) {
			h := f.Harnesses["pi"]
			h.PlatformCredential = false
			f.Harnesses["pi"] = h
		}, want: pc.ReasonNoPlatformCredential},
		{name: "no key", mutS: func(s *Settings) { s.Provider, s.Kind = "groq", "openai_compatible" }, want: pc.ReasonNoKey},
		{name: "unusable key", mutF: func(f *HostFacts) { f.Keys["anthropic"] = KeyFacts{Present: true} }, want: pc.ReasonKeyUnusable},
		{name: "wire mismatch", mutS: func(s *Settings) { s.Provider, s.Kind = "azure", "azure_openai" }, mutF: func(f *HostFacts) {
			f.Keys["azure"] = KeyFacts{Present: true, Usable: true}
		}, want: pc.ReasonWireMismatch},
		{name: "a harness whose provider list omits the provider", mutF: func(f *HostFacts) {
			// The kind matches, but the harness reported the presets it calls
			// (codex: only the Responses-API ones), and this one is not there.
			h := f.Harnesses["pi"]
			h.Providers = []string{"openrouter"}
			f.Harnesses["pi"] = h
		}, want: pc.ReasonWireMismatch},
		{name: "a harness whose provider list names the provider", mutF: func(f *HostFacts) {
			h := f.Harnesses["pi"]
			h.Providers = []string{"anthropic"}
			f.Harnesses["pi"] = h
		}},
		{name: "effort the harness does not take", mutF: func(f *HostFacts) {
			h := f.Harnesses["pi"]
			h.Efforts = []string{"low", "medium"}
			f.Harnesses["pi"] = h
		}, want: pc.ReasonEffortUnsupported},
		{name: "an older gateway pins another model", mutF: func(f *HostFacts) { f.PinnedModel = "claude-sonnet-5-5" }, want: pc.ReasonModelNotServed},
		{name: "an older gateway pinning this model", mutF: func(f *HostFacts) { f.PinnedModel = DefaultModel }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, f := enabled(), readyFacts()
			if tc.mutS != nil {
				tc.mutS(&s)
			}
			if tc.mutF != nil {
				tc.mutF(&f)
			}
			ok, r := ChoiceStatus(s, f)
			if ok != (tc.want == "") || r != tc.want {
				t.Fatalf("ChoiceStatus = %v %q, want %q", ok, r, tc.want)
			}
		})
	}
	if ok, r := ProviderStatus(readyFacts(), Provider{ID: "local", Kind: "local"}); ok || r != pc.ReasonNotPlatformEligible {
		t.Fatalf("local = %v %s", ok, r)
	}
	for _, r := range pc.KnownAssistantReasons() {
		if Words(r) == string(r) && r != pc.ReasonProviderUnreachable {
			t.Errorf("reason %s has no sentence", r)
		}
	}
}

// TestMeterAsksTheGatewayWithTheResolvedChoice: Reserve hands the gateway
// check the settings in force, and the hold's terms carry the provider's
// endpoint so the descriptor names it.
func TestMeterAsksTheGatewayWithTheResolvedChoice(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	s, err := Resolve(enabled(), &Override{Provider: sp("openrouter"), Model: sp("anthropic/claude-haiku-5-5")}, testCatalog())
	if err != nil {
		t.Fatal(err)
	}
	m, _, _ := testMeter(s, Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	var asked Settings
	m.GatewayReady = func(_ context.Context, got Settings) (bool, pc.AssistantReason, error) {
		asked = got
		ok, r := ChoiceStatus(got, readyFacts())
		return ok, r, nil
	}
	_, err = m.Reserve(context.Background(), "org-a", WorstCase{})
	if capOf(err) != CapUnavailable || asked.Provider != "openrouter" {
		t.Fatalf("no openrouter key: %v (asked %s)", err, asked.Provider)
	}
	m.GatewayReady = func(context.Context, Settings) (bool, pc.AssistantReason, error) { return true, "", nil }
	h, err := m.Reserve(context.Background(), "org-a", WorstCase{})
	if err != nil {
		t.Fatal(err)
	}
	if h.Terms.Provider != "openrouter" || h.Terms.BaseURL != "https://openrouter.ai/api/v1" || h.Terms.Model != "anthropic/claude-haiku-5-5" {
		t.Fatalf("terms = %+v", h.Terms)
	}
}

// TestBuildReport: every provider and menu harness gets a row with a reason
// exactly when unusable, and the in-force choice's reason follows the
// config, the envelope, the settings and the gateway in that order.
func TestBuildReport(t *testing.T) {
	t.Parallel()
	facts := readyFacts()
	pi := facts.Harnesses["pi"]
	pi.Providers = []string{"anthropic", "groq"}
	facts.Harnesses["pi"] = pi
	in := ReportInput{
		ConfigEnabled: true, Base: enabled(), HasEnvelope: true, EnvelopeVersion: 7,
		Catalog: Catalog{Provider: LookupProvider, Price: testCatalog().Price}, Facts: facts, FeedVersion: 10,
	}
	r := BuildReport(in)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if !r.InForceUsable || r.InForce.Model != DefaultModel || r.InForce.Harness != "pi" || r.EnvelopeVersion != 7 || r.PricingFeedVersion != 10 {
		t.Fatalf("report = %+v", r)
	}
	if len(r.Providers) != len(PlatformProviders()) || len(r.Harnesses) != len(PlatformHarnesses()) {
		t.Fatalf("rows = %d providers, %d harnesses", len(r.Providers), len(r.Harnesses))
	}
	byID := map[string]pc.AssistantHarnessStatus{}
	for _, h := range r.Harnesses {
		byID[h.ID] = h
	}
	if !byID["pi"].Usable || byID["codex"].Reason != pc.ReasonNotTenantSafe || byID["claude-code"].Reason != pc.ReasonNotServed {
		t.Fatalf("harnesses = %+v", r.Harnesses)
	}
	if strings.Join(byID["pi"].Providers, ",") != "anthropic,groq" || byID["codex"].Providers != nil {
		t.Fatalf("each harness carries the presets its gateway reported: %+v", r.Harnesses)
	}
	for _, p := range r.Providers {
		if want := p.ID == "anthropic"; p.Usable != want {
			t.Fatalf("provider %s usable = %v", p.ID, p.Usable)
		}
	}
	steps := []struct {
		name string
		mut  func(*ReportInput)
		want pc.AssistantReason
	}{
		{"config off", func(i *ReportInput) { i.ConfigEnabled = false }, pc.ReasonOffInConfig},
		{"no envelope", func(i *ReportInput) { i.HasEnvelope = false }, pc.ReasonNoEnvelope},
		{"unpriced model", func(i *ReportInput) { i.Override = &Override{Model: sp("big-pickle")} }, pc.ReasonUnpriced},
		{"over the cap", func(i *ReportInput) { i.Override = &Override{Model: sp("claude-opus-5-5")} }, pc.ReasonOverCap},
		{"no key for the provider", func(i *ReportInput) {
			i.Override = &Override{Provider: sp("openrouter"), Model: sp("anthropic/claude-haiku-5-5")}
		}, pc.ReasonNoKey},
		{"a gateway that keeps no tenants", func(i *ReportInput) { i.Facts.TenantRequired = false }, pc.ReasonNotTenantSafe},
		{"no gateway report", func(i *ReportInput) { i.Facts = HostFacts{} }, pc.ReasonSidecarUnreachable},
	}
	for _, st := range steps {
		i := in
		i.Facts = readyFacts()
		st.mut(&i)
		got := BuildReport(i)
		if got.InForceUsable || got.InForceReason != st.want {
			t.Errorf("%s: %v %s, want %s", st.name, got.InForceUsable, got.InForceReason, st.want)
		}
		if err := got.Validate(); err != nil {
			t.Errorf("%s: %v", st.name, err)
		}
	}
}

// TestEveryReasonHasWords: staff read every closed reason as a sentence,
// never as its code.
func TestEveryReasonHasWords(t *testing.T) {
	t.Parallel()
	for _, r := range pc.KnownAssistantReasons() {
		if w := Words(r); w == "" || w == string(r) {
			t.Errorf("reason %s has no words", r)
		}
	}
}

// TestClaudeCodeCarriesTheKeyWarning: operator ruling 2026-11-30 (replacing
// the round-3 default-off). claude-code stays on the menu and in the
// sidecar's default adapters; the staff console warns when it is chosen
// that its CLI runs under the user that can read the provider key file, and
// recommends pi. Only claude-code carries a warning.
func TestClaudeCodeCarriesTheKeyWarning(t *testing.T) {
	t.Parallel()
	for _, h := range PlatformHarnesses() {
		if h.ID != "claude-code" {
			if h.Warning != "" {
				t.Errorf("harness %s carries a warning %q", h.ID, h.Warning)
			}
			continue
		}
		for _, want := range []string{"same user", "key file", "neutralised", "not isolated", "pi"} {
			if !strings.Contains(h.Warning, want) {
				t.Errorf("claude-code warning %q does not say %q", h.Warning, want)
			}
		}
		if strings.Contains(h.Label, "trial") {
			t.Errorf("claude-code label %q: it is a normal choice, with a warning", h.Label)
		}
	}
}
