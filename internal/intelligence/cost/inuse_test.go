package cost

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestOriginRules pins originRules one case per row, in table order.
func TestOriginRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rule string
		in   Resolution
		want PriceOrigin
	}{
		{"no price at all", Resolution{Source: PricingSourceMiss}, OriginNone},
		{"an estimate from a similar model", Resolution{Source: PricingSourceOrg, Similar: true}, OriginSimilarModel},
		{"the developer's own row", Resolution{Source: PricingSourceLocal}, OriginYours},
		{"a price-list row, held directly or through the organization", Resolution{Source: PricingSourceOrg, FromPriceList: true}, OriginPriceList},
		{"the organization's own row", Resolution{Source: PricingSourceOrg}, OriginOrganization},
		{"the built-in prices", Resolution{Source: PricingSourceDateStripped}, OriginBuiltIn},
	}
	if len(cases) != len(originRules) {
		t.Fatalf("%d cases for %d rules: every rule needs its own case", len(cases), len(originRules))
	}
	for i, tc := range cases {
		if originRules[i].name != tc.rule {
			t.Errorf("rule %d is %q, want %q", i, originRules[i].name, tc.rule)
		}
		if got := OriginOf(tc.in); got != tc.want {
			t.Errorf("%s: OriginOf(%+v) = %q, want %q", tc.rule, tc.in, got, tc.want)
		}
	}
	// The ladder's family rung alone is not an estimate: it also prices the
	// same model behind a router prefix, which resolveIn does not mark Similar.
	if got := OriginOf(Resolution{Source: PricingSourceFamily}); got != OriginBuiltIn {
		t.Errorf("family rung without Similar = %q, want %q", got, OriginBuiltIn)
	}
}

// TestSimilarModel: a family estimate names the row it was priced as; the
// model's own row, the same model behind a router or provider prefix, a
// local runtime's tag and an unknown id are not estimates.
func TestSimilarModel(t *testing.T) {
	t.Parallel()
	e := NewEngine(config.IntelligenceConfig{})
	cases := []struct{ model, want string }{
		{"claude-sonnet-4", ""},
		{"claude-sonnet-4-20250514", ""},
		{"capi:claude-sonnet-4", ""},
		{"sweagent-capi:gpt-5", ""},
		{"grok-9.9", "grok"},
		{"qwen2.5:1.5b-instruct", ""},
		{"zz-never-priced", ""},
	}
	for _, tc := range cases {
		if got := e.SimilarModel(tc.model); got != tc.want {
			t.Errorf("SimilarModel(%q) = %q, want %q", tc.model, got, tc.want)
		}
	}
}

func inUse(rows []PriceInUse, model string) (PriceInUse, bool) {
	for _, r := range rows {
		if r.Model == model {
			return r, true
		}
	}
	return PriceInUse{}, false
}

// TestPricesInUse walks the origin of every kind of row the page shows, and
// what a row of the developer's own replaces, on an individual node and on a
// managed one.
func TestPricesInUse(t *testing.T) {
	t.Parallel()
	const (
		mine    = "acme-inuse-mine"
		listed  = "acme-inuse-listed"
		orgs    = "acme-inuse-orgs"
		both    = "acme-inuse-both"
		family  = "acme-inuse-family"
		unknown = "zz-inuse-never-priced"
	)
	cfg := localCfg(mine, 0.5, 2)
	cfg.Pricing.Models[both] = cfg.Pricing.Models[mine]
	org := []OrgPrice{
		priceListRow(mine, 9, 30),
		priceListRow(listed, 3, 15),
		orgRow(orgs, 1, 5),
		orgRow(both, 7, 21),
		orgRow(family, 2, 6),
	}

	t.Run("individual node", func(t *testing.T) {
		t.Parallel()
		e := NewEngine(cfg)
		e.SetOrgRows(org, 4, false)
		rows := e.PricesInUse(family+"-2026-preview", unknown)
		cases := []struct {
			model      string
			origin     PriceOrigin
			input      float64
			replaces   PriceOrigin
			replacesIn float64
			pricedAs   string
			yoursAside bool
		}{
			{mine, OriginYours, 0.5, OriginPriceList, 9, "", false},
			{listed, OriginPriceList, 3, "", 0, "", false},
			{orgs, OriginOrganization, 1, "", 0, "", false},
			{both, OriginYours, 0.5, OriginOrganization, 7, "", false},
			{family + "-2026-preview", OriginSimilarModel, 2, "", 0, family, false},
			{unknown, OriginNone, 0, "", 0, "", false},
		}
		for _, tc := range cases {
			r, ok := inUse(rows, tc.model)
			if !ok {
				t.Fatalf("%s missing from the prices in use", tc.model)
			}
			if r.Origin != tc.origin || r.Pricing.Input != tc.input || r.PricedAs != tc.pricedAs || r.YoursSetAside != tc.yoursAside {
				t.Errorf("%s = origin %q input %v priced_as %q aside %v, want %q %v %q %v",
					tc.model, r.Origin, r.Pricing.Input, r.PricedAs, r.YoursSetAside, tc.origin, tc.input, tc.pricedAs, tc.yoursAside)
			}
			switch {
			case tc.replaces == "" && r.Replaces != nil:
				t.Errorf("%s replaces %+v, want nothing", tc.model, *r.Replaces)
			case tc.replaces != "" && r.Replaces == nil:
				t.Errorf("%s replaces nothing, want %q", tc.model, tc.replaces)
			case tc.replaces != "" && (r.Replaces.Origin != tc.replaces || r.Replaces.Pricing.Input != tc.replacesIn):
				t.Errorf("%s replaces %q %v, want %q %v", tc.model, r.Replaces.Origin, r.Replaces.Pricing.Input, tc.replaces, tc.replacesIn)
			}
		}
	})

	t.Run("managed node holding enforce.budget", func(t *testing.T) {
		t.Parallel()
		e := NewEngine(cfg)
		e.SetOrgRows(org, 4, true)
		rows := e.PricesInUse()
		// The price list still yields to the developer's own row ...
		if r, _ := inUse(rows, mine); r.Origin != OriginYours || r.Replaces == nil || r.Replaces.Origin != OriginPriceList {
			t.Errorf("%s = %+v, want yours replacing the price list", mine, r)
		}
		// ... the organization's own row wins, and says it set the developer's aside.
		if r, _ := inUse(rows, both); r.Origin != OriginOrganization || r.Pricing.Input != 7 || !r.YoursSetAside {
			t.Errorf("%s = %+v, want the organization's 7 with yours set aside", both, r)
		}
	})

	t.Run("standalone, no rows anywhere but the built-in ones", func(t *testing.T) {
		t.Parallel()
		e := NewEngine(cfg)
		rows := e.PricesInUse()
		if len(rows) < 2 {
			t.Fatalf("only %d rows; the built-in table should be listed", len(rows))
		}
		builtIn := 0
		for _, r := range rows {
			if r.Origin == OriginBuiltIn {
				builtIn++
			}
		}
		if builtIn == 0 {
			t.Errorf("no built-in rows in %d", len(rows))
		}
		if r, _ := inUse(rows, mine); r.Origin != OriginYours || r.Replaces == nil || r.Replaces.Origin != OriginNone {
			t.Errorf("%s = %+v, want yours replacing no price", mine, r)
		}
	})
}

// TestPricesInUseFamilyEstimateOfAnOrgRow: a model priced from the
// organization's row for a similar model is an estimate, even though the
// engine reports the row's owner as its source.
func TestPricesInUseFamilyEstimateOfAnOrgRow(t *testing.T) {
	t.Parallel()
	e := NewEngine(localCfg("unused-inuse", 1, 1))
	e.SetOrgRows([]OrgPrice{orgRow("acme-fam", 2, 6)}, 4, false)
	if _, src, _ := e.Table().LookupWithSource("acme-fam-large"); src != PricingSourceOrg {
		t.Fatalf("premise: the engine reports %q for a family hit on an org row", src)
	}
	r, ok := inUse(e.PricesInUse("acme-fam-large"), "acme-fam-large")
	if !ok || r.Origin != OriginSimilarModel || r.PricedAs != "acme-fam" {
		t.Errorf("acme-fam-large = %+v, want a similar-model estimate from acme-fam", r)
	}
}

// TestEveryOriginHasALabel: a surface never shows a raw origin id.
func TestEveryOriginHasALabel(t *testing.T) {
	t.Parallel()
	for _, r := range originRules {
		if _, ok := originLabels[r.origin]; !ok {
			t.Errorf("origin %q (rule %q) has no label", r.origin, r.name)
		}
	}
}
