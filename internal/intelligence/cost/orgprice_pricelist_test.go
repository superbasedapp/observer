package cost

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// LANE L-495: a customer's own price always wins over the price list.
//
// The order is built-in prices, then the price list, then the developer's own
// [intelligence.pricing] rows (flat and dated), then the organization's own
// rows where they are authoritative (a managed node holding enforce.budget).
// A row the org's price-list feed imported is the PRICE LIST, not the
// organization's own price, so it yields to the developer's own row even on a
// managed node; the organization's own rows keep winning there.

// TestOrgYieldRules pins orgYieldRules one case per row, in table order.
func TestOrgYieldRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rule                         string
		authoritative, fromList, own bool
		want                         bool
	}{
		{"the developer has no row of their own for this model", true, true, false, false},
		{"a price-list row always yields to the developer's own", true, true, true, true},
		{"on an individual node the developer's own row wins", false, false, true, true},
		{"on an authoritative node the organization's own row wins", true, false, true, false},
	}
	if len(cases) != len(orgYieldRules) {
		t.Fatalf("%d cases for %d rules: every rule needs its own case", len(cases), len(orgYieldRules))
	}
	for i, tc := range cases {
		if orgYieldRules[i].name != tc.rule {
			t.Errorf("rule %d is %q, want %q (the table order IS the precedence)", i, orgYieldRules[i].name, tc.rule)
		}
		if got := orgRowYields(tc.authoritative, tc.fromList, tc.own); got != tc.want {
			t.Errorf("%s: orgRowYields(auth=%v, list=%v, own=%v) = %v, want %v",
				tc.rule, tc.authoritative, tc.fromList, tc.own, got, tc.want)
		}
	}
}

func priceListRow(model string, in, out float64) OrgPrice {
	r := orgRow(model, in, out)
	r.FromPriceList = true
	return r
}

func localDatedCfg(model string) config.IntelligenceConfig {
	return config.IntelligenceConfig{
		Pricing: config.PricingConfig{
			Dated: map[string][]config.DatedModelPricing{
				model: {
					{EffectiveFrom: "", ModelPricing: config.ModelPricing{Input: 2, Output: 8}},
					{EffectiveFrom: "2026-01-01", ModelPricing: config.ModelPricing{Input: 1, Output: 4}},
				},
			},
		},
	}
}

// TestCustomPricesBeatThePriceList walks every precedence case the lane names:
// standalone, individual enrolled, managed with and without the developer's own
// row, a price-list row and an org-authored one, flat and dated local rows, and
// a document from a server that does not mark price-list rows.
func TestCustomPricesBeatThePriceList(t *testing.T) {
	t.Parallel()
	const model = "acme-l495-model"
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name          string
		authoritative bool
		cfg           config.IntelligenceConfig
		org           []OrgPrice
		wantInput     float64
		wantSource    PricingSource
	}{
		{
			name:       "standalone: the developer's flat row beats the public price list",
			cfg:        localCfg(model, 0.5, 2),
			org:        []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:  0.5,
			wantSource: PricingSourceLocal,
		},
		{
			name:       "standalone: the developer's DATED row beats the public price list",
			cfg:        localDatedCfg(model),
			org:        []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:  1,
			wantSource: PricingSourceLocal,
		},
		{
			name:       "standalone: with no row of their own the price list applies",
			org:        []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:  9,
			wantSource: PricingSourceOrg,
		},
		{
			name:       "individual enrolled: the developer's flat row beats the org's own row",
			cfg:        localCfg(model, 0.5, 2),
			org:        []OrgPrice{orgRow(model, 9, 30)},
			wantInput:  0.5,
			wantSource: PricingSourceLocal,
		},
		{
			name:       "individual enrolled: the developer's DATED row beats the org's own row",
			cfg:        localDatedCfg(model),
			org:        []OrgPrice{orgRow(model, 9, 30)},
			wantInput:  1,
			wantSource: PricingSourceLocal,
		},
		{
			name:          "managed: the org's own row beats the developer's flat row",
			authoritative: true,
			cfg:           localCfg(model, 0.5, 2),
			org:           []OrgPrice{orgRow(model, 9, 30)},
			wantInput:     9,
			wantSource:    PricingSourceOrg,
		},
		{
			name:          "managed: the org's own row beats the developer's dated row",
			authoritative: true,
			cfg:           localDatedCfg(model),
			org:           []OrgPrice{orgRow(model, 9, 30)},
			wantInput:     9,
			wantSource:    PricingSourceOrg,
		},
		{
			name:          "managed: a price-list row the org imported yields to the developer's flat row",
			authoritative: true,
			cfg:           localCfg(model, 0.5, 2),
			org:           []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:     0.5,
			wantSource:    PricingSourceLocal,
		},
		{
			name:          "managed: a price-list row the org imported yields to the developer's dated row",
			authoritative: true,
			cfg:           localDatedCfg(model),
			org:           []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:     1,
			wantSource:    PricingSourceLocal,
		},
		{
			name:          "managed: with no row of their own the org's price-list row applies",
			authoritative: true,
			org:           []OrgPrice{priceListRow(model, 9, 30)},
			wantInput:     9,
			wantSource:    PricingSourceOrg,
		},
		{
			name:          "managed, older server (rows not marked): every row is the org's own, as before",
			authoritative: true,
			cfg:           localCfg(model, 0.5, 2),
			org:           []OrgPrice{orgRow(model, 9, 30)},
			wantInput:     9,
			wantSource:    PricingSourceOrg,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := NewEngine(tc.cfg)
			e.SetOrgRows(tc.org, 4, tc.authoritative)
			p, src, ok := e.LookupWithSourceAt(model, at)
			if !ok {
				t.Fatalf("lookup missed %s", model)
			}
			if p.Input != tc.wantInput {
				t.Errorf("input = %v, want %v", p.Input, tc.wantInput)
			}
			if src != tc.wantSource {
				t.Errorf("source = %q, want %q", src, tc.wantSource)
			}
		})
	}
}

// TestPriceListYieldKeepsTheDevelopersDatedHistory checks that a yielded
// price-list row leaves the developer's whole timeline in force, not only its
// current period: an old session still prices at the developer's older rate.
func TestPriceListYieldKeepsTheDevelopersDatedHistory(t *testing.T) {
	t.Parallel()
	const model = "acme-l495-dated"
	e := NewEngine(localDatedCfg(model))
	e.SetOrgRows([]OrgPrice{priceListRow(model, 9, 30)}, 4, true)
	before := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	p, src, ok := e.LookupWithSourceAt(model, before)
	if !ok || p.Input != 2 || src != PricingSourceLocal {
		t.Fatalf("before the developer's 2026 period: got %v %q %v, want input 2 from the developer's own timeline", p.Input, src, ok)
	}
}

// TestCustomPriceBeatsTheBuiltInHistory checks a developer's own flat price for
// every built-in model that carries a dated price history: it is that model's
// price at every instant, before and after the built-in periods, with no price
// list, with one, and on a managed machine whose organization only imported the
// price list. Made-up models do not have a built-in history, so the precedence
// table above cannot catch this.
func TestCustomPriceBeatsTheBuiltInHistory(t *testing.T) {
	t.Parallel()
	seed := NewTable()
	var models []string
	for m := range seed.dated {
		models = append(models, m)
	}
	if len(models) == 0 {
		t.Skip("the built-in price list carries no dated history")
	}
	own := map[string]config.ModelPricing{}
	var list []OrgPrice
	for _, m := range models {
		own[m] = config.ModelPricing{Input: 0.123, Output: 0.456}
		list = append(list, priceListRow(m, 9, 30))
	}
	cfg := config.IntelligenceConfig{Pricing: config.PricingConfig{Models: own}}
	instants := []time.Time{
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	for _, tc := range []struct {
		name          string
		list          []OrgPrice
		authoritative bool
	}{
		{name: "standalone, built-in prices only"},
		{name: "standalone with the public price list", list: list},
		{name: "managed, the organization imported the price list", list: list, authoritative: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := NewEngine(cfg)
			if tc.list != nil {
				e.SetOrgRows(tc.list, 4, tc.authoritative)
			}
			for _, m := range models {
				for _, at := range instants {
					p, src, ok := e.LookupWithSourceAt(m, at)
					if !ok || p.Input != 0.123 || p.Output != 0.456 || src != PricingSourceLocal {
						t.Errorf("%s at %s = %v / %v (source %q, found %v), want the developer's 0.123 / 0.456", m, at.Format(time.DateOnly), p.Input, p.Output, src, ok)
					}
				}
			}
		})
	}
}

// TestDatedCustomPriceReplacesTheBuiltInHistory checks that a developer's own
// dated rows for a built-in model with a history are the whole history, also
// next to a flat row of their own for the same model.
func TestDatedCustomPriceReplacesTheBuiltInHistory(t *testing.T) {
	t.Parallel()
	seed := NewTable()
	const model = "gpt-5"
	if len(seed.dated[model]) == 0 {
		t.Skip("the built-in price list carries no dated history for " + model)
	}
	cfg := localDatedCfg(model)
	cfg.Pricing.Models = map[string]config.ModelPricing{model: {Input: 1, Output: 4}}
	e := NewEngine(cfg)
	for _, tc := range []struct {
		at   time.Time
		want float64
	}{
		{time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC), 2},
		{time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), 1},
	} {
		if p, ok := e.LookupAt(model, tc.at); !ok || p.Input != tc.want {
			t.Errorf("at %s input = %v (found %v), want %v", tc.at.Format(time.DateOnly), p.Input, ok, tc.want)
		}
	}
}
