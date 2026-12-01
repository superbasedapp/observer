package paprice

import (
	"sync"

	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
	pa "github.com/marmutapp/superbased-observer/internal/platformassistant"
)

var (
	tableOnce sync.Once
	table     *cost.Table
)

func priceTable() *cost.Table {
	tableOnce.Do(func() { table = cost.NewTable() })
	return table
}

// Lookup is the Catalog.Price of the price list: the model's entry, or not
// found for a model the list does not price exactly. A model priced at zero
// is returned as is (Resolve refuses it as unpriced).
func Lookup(model string) (pa.Price, bool) {
	p, src, ok := priceTable().LookupWithSource(model)
	if !ok || (src != cost.PricingSourceExact && src != cost.PricingSourceDateStripped) {
		return pa.Price{}, false
	}
	return FromPricing(p), true
}

// FromPricing converts one price-list entry. The long-context tier becomes
// the meter's threshold and a single factor: the larger of the tier's
// input and output ratios (an over-count, never an under-count; the gateway
// refuses a call above the prompt bound, which never passes the threshold,
// so the tier is rarely reached). An entry with no tier has no threshold.
func FromPricing(p cost.Pricing) pa.Price {
	out := pa.Price{
		InPerMTok: p.Input, OutPerMTok: p.Output,
		CacheReadPerMTok: p.CacheRead, CacheWritePerMTok: p.CacheCreation,
		LongContextFactor: 1,
	}
	if p.LongContextThreshold > 0 {
		out.LongContextTokens = p.LongContextThreshold
		ratio := func(lc, base float64) float64 {
			if lc <= 0 || base <= 0 {
				return 1
			}
			return lc / base
		}
		out.LongContextFactor = max(1, ratio(p.LongContextInput, p.Input), ratio(p.LongContextOutput, p.Output))
	}
	return out
}

// Catalog is the platform's catalog: the eligible provider presets and the
// price list.
func Catalog() pa.Catalog {
	return pa.Catalog{Provider: pa.LookupProvider, Price: Lookup}
}

// Models is the price list's model ids (sorted), the staff console's model
// picker source.
func Models() []string { return cost.SnapshotModels() }

// FeedVersion is the version of the signed feed the snapshot was taken
// from (0: none).
func FeedVersion() int64 { return cost.PricingSnapshot().FeedVersion }
