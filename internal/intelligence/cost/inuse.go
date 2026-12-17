package cost

import (
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/freemodel"
)

// PriceOrigin is where a price in use came from, in the words a person reads
// (lane L-495 part 8). It is coarser than PricingSource on purpose: the
// difference between an exact and a date-stripped seed hit is how the model id
// was matched, not whose price it is.
type PriceOrigin string

const (
	// OriginYours: the developer's own [intelligence.pricing] row.
	OriginYours PriceOrigin = "yours"
	// OriginOrganization: a price the organization set itself.
	OriginOrganization PriceOrigin = "organization"
	// OriginPriceList: a row of the public price list, whether this machine
	// holds the list itself or its organization's list carries the row.
	OriginPriceList PriceOrigin = "price_list"
	// OriginBuiltIn: the prices compiled into this version.
	OriginBuiltIn PriceOrigin = "built_in"
	// OriginSimilarModel: no row names this model; the price is an estimate
	// from a similar model's row (the family fallback).
	OriginSimilarModel PriceOrigin = "similar_model"
	// OriginNone: no price for this model at all.
	OriginNone PriceOrigin = "none"
)

// originLabels are the words every surface shows for a PriceOrigin: the
// dashboard's Source column and filter, and `observer pricing status`. One
// table, so the page and the CLI cannot name the same origin two ways.
var originLabels = map[PriceOrigin]string{
	OriginYours:        "Yours",
	OriginOrganization: "Your organization",
	OriginPriceList:    "Price list",
	OriginBuiltIn:      "Built in",
	OriginSimilarModel: "Similar model",
	OriginNone:         "No price",
}

// Label is the word a person reads for this origin.
func (o PriceOrigin) Label() string {
	if l, ok := originLabels[o]; ok {
		return l
	}
	return string(o)
}

// PriceInUse is one model's price as this machine applies it now.
type PriceInUse struct {
	Model   string      `json:"model"`
	Pricing Pricing     `json:"pricing"`
	Origin  PriceOrigin `json:"origin"`
	// Label is Origin in the words a person reads (PriceOrigin.Label).
	Label string `json:"label"`
	// PricedAs names the row a similar-model estimate was taken from.
	PricedAs string `json:"priced_as,omitempty"`
	// Replaces is the price the model would have without the developer's own
	// row. Set only when Origin is OriginYours.
	Replaces *PriceInUse `json:"replaces,omitempty"`
	// YoursSetAside is true when the developer set a price for this model but
	// the organization's own price wins (a managed machine holding
	// enforce.budget).
	YoursSetAside bool `json:"yours_set_aside,omitempty"`
}

// Resolution is what the engine did with one model id, reduced to the three
// facts PriceOrigin is decided from.
type Resolution struct {
	// Source is the provenance LookupWithSource reported.
	Source PricingSource
	// FromPriceList says the org-shaped row that priced it came from the
	// public price list (held directly or through the organization).
	FromPriceList bool
	// Similar says no row names this model: the ladder priced it from
	// another model's row (a family prefix). The same model reached through a
	// router or provider prefix, or with a date suffix, is not similar.
	// LookupWithSource reports the OWNER of that row when the row is the
	// organization's or the developer's, and the family rung for a router
	// prefix too, so the rung alone cannot say it.
	Similar bool
}

// originRule maps one resolution onto a PriceOrigin; the first row that
// matches decides.
type originRule struct {
	name   string
	match  func(r Resolution) bool
	origin PriceOrigin
}

var originRules = []originRule{
	{"no price at all", func(r Resolution) bool { return r.Source == PricingSourceMiss }, OriginNone},
	{"an estimate from a similar model", func(r Resolution) bool { return r.Similar }, OriginSimilarModel},
	{"the developer's own row", func(r Resolution) bool { return r.Source == PricingSourceLocal }, OriginYours},
	{"a price-list row, held directly or through the organization", func(r Resolution) bool { return r.Source == PricingSourceOrg && r.FromPriceList }, OriginPriceList},
	{"the organization's own row", func(r Resolution) bool { return r.Source == PricingSourceOrg }, OriginOrganization},
	{"the built-in prices", func(Resolution) bool { return true }, OriginBuiltIn},
}

// OriginOf maps one resolution onto the PriceOrigin vocabulary.
func OriginOf(r Resolution) PriceOrigin {
	for _, rule := range originRules {
		if rule.match(r) {
			return rule.origin
		}
	}
	return OriginBuiltIn
}

// resolveIn is the resolution of model in t: the price, the Resolution and the
// key of the row that priced it ("" when none did). It reuses the engine's own
// ladder (LookupWithSource for the price, ResolveModelKey for the key) rather
// than walking a third copy of it.
func resolveIn(t *Table, model string) (Pricing, Resolution, string) {
	p, src, _ := t.LookupWithSource(model)
	if src == PricingSourceMiss {
		return Pricing{}, Resolution{Source: src}, ""
	}
	if freemodel.Declared(model) {
		if _, ok := t.exact[model]; !ok {
			return p, Resolution{Source: PricingSourceExact}, ""
		}
	}
	key, _ := t.ResolveModelKey(model)
	similar := key != "" && !sameModel(key, model)
	return p, Resolution{Source: src, FromPriceList: t.list[key], Similar: similar}, key
}

// sameModel reports whether the row key names model itself: the id as it is,
// without its date suffix, or without the router or provider prefix the
// ladder strips (capi:claude-sonnet-4, openrouter/anthropic/claude-opus-5).
func sameModel(key, model string) bool {
	forms := []string{model, stripDateSuffix(model)}
	if norm := normalizeUnpricedModel(model); norm != "" {
		forms = append(forms, norm, stripDateSuffix(norm))
	}
	for _, f := range forms {
		if strings.EqualFold(key, f) {
			return true
		}
	}
	return false
}

// SimilarModel returns the key of the row that prices model when that price
// is an estimate from a similar model (a family prefix, or the id with its
// provider path stripped), and "" when the model's own row prices it or
// nothing does. It is the test the prices-in-use table labels "Similar
// model", so a span's stored cost and the table say the same thing.
func (e *Engine) SimilarModel(model string) string {
	t := e.Table()
	if t == nil {
		return ""
	}
	_, res, key := resolveIn(t, model)
	if OriginOf(res) != OriginSimilarModel {
		return ""
	}
	return key
}

// PricesInUse is the ONE resolver of the prices-in-use table: every model the
// engine has a row for, plus extra (model ids seen in use, which may be priced
// only as a similar-model estimate or not at all), each with its price as
// applied now and where it came from. A row of the developer's own carries the
// price it replaces. Sorted by model id.
func (e *Engine) PricesInUse(extra ...string) []PriceInUse {
	t := e.Table()
	if t == nil {
		return nil
	}
	doc := e.orgRows.Load()
	now := t.builtAt
	if now.IsZero() {
		now = e.clock()
	}
	var shadow *Table
	localKeys := map[string]bool{}
	for k := range t.local {
		localKeys[k] = true
	}
	var cfgLocal map[string]bool
	if c := e.cfg.Load(); c != nil {
		cfgLocal = make(map[string]bool, len(c.Pricing.Models)+len(c.Pricing.Dated))
		for k := range c.Pricing.Models {
			cfgLocal[k] = true
		}
		for k := range c.Pricing.Dated {
			cfgLocal[k] = true
		}
	}
	if len(localKeys) > 0 {
		// What each developer row replaces: the same composition with no
		// developer rows at all.
		shadow = newTableAt(now)
		owned, _, _ := composeOrgRows(shadow, doc, nil, now)
		shadow.markOrg(owned)
	}

	models := map[string]bool{}
	for _, m := range t.Known() {
		models[m] = true
	}
	for _, m := range extra {
		if m = strings.TrimSpace(m); m != "" {
			models[m] = true
		}
	}
	ids := make([]string, 0, len(models))
	for m := range models {
		ids = append(ids, m)
	}
	sort.Strings(ids)

	out := make([]PriceInUse, 0, len(ids))
	for _, m := range ids {
		p, res, key := resolveIn(t, m)
		row := PriceInUse{Model: m, Pricing: p, Origin: OriginOf(res)}
		row.Label = row.Origin.Label()
		if row.Origin == OriginSimilarModel {
			row.PricedAs = key
		}
		if row.Origin == OriginYours && shadow != nil {
			rp, rres, rkey := resolveIn(shadow, m)
			r := PriceInUse{Model: m, Pricing: rp, Origin: OriginOf(rres)}
			r.Label = r.Origin.Label()
			if r.Origin == OriginSimilarModel {
				r.PricedAs = rkey
			}
			row.Replaces = &r
		}
		if row.Origin == OriginOrganization && cfgLocal[m] {
			row.YoursSetAside = true
		}
		out = append(out, row)
	}
	return out
}
