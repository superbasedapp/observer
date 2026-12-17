package main

import (
	"fmt"
	"io"

	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
)

// printPricesInUse writes the prices-in-use table `observer pricing status`
// shows: the same rows, the same Source words and the same "replaces" note as
// Settings > Pricing, from cost.Engine.PricesInUse (lane L-495). Prices are
// USD per million tokens.
func printPricesInUse(w io.Writer, rows []cost.PriceInUse) {
	fmt.Fprintln(w, "Prices in use (USD per million tokens)")
	fmt.Fprintln(w, "  model\tsource\tinput\toutput\tcache read\tcache write")
	for _, r := range rows {
		fmt.Fprintf(w, "  %s\t%s\t%s\n", r.Model, priceInUseSource(r), priceInUseRates(r))
		if p := r.Pricing; r.Origin != cost.OriginNone && p.LongContextThreshold > 0 {
			fmt.Fprintf(w, "  \t  above %d tokens\t%g\t%g\t%g\t%g\n", p.LongContextThreshold,
				p.LongContextInput, p.LongContextOutput, p.LongContextCacheRead, p.LongContextCacheCreation)
		}
		if pk := r.Pricing.Peak; r.Origin != cost.OriginNone && pk != nil {
			fmt.Fprintf(w, "  \t  at peak times\t%g\t%g\t%g\t%g\n", pk.Input, pk.Output, pk.CacheRead, pk.CacheCreation)
		}
		if r.Replaces != nil {
			fmt.Fprintf(w, "  \t  replaces %s\t%s\n", r.Replaces.Label, priceInUseRates(*r.Replaces))
		}
	}
}

// priceInUseSource is the Source cell: the origin's label, plus the row a
// similar-model estimate came from and a note when the organization's own
// price sets the developer's aside.
func priceInUseSource(r cost.PriceInUse) string {
	switch {
	case r.Origin == cost.OriginSimilarModel && r.PricedAs != "":
		return fmt.Sprintf("%s (estimate from %s)", r.Label, r.PricedAs)
	case r.YoursSetAside:
		return r.Label + " (wins over yours)"
	default:
		return r.Label
	}
}

// priceInUseRates is the four rate cells, or the plain "no price" text.
func priceInUseRates(r cost.PriceInUse) string {
	if r.Origin == cost.OriginNone {
		return "no price for this model; add one with [intelligence.pricing.models] in config.toml"
	}
	p := r.Pricing
	return fmt.Sprintf("%g\t%g\t%g\t%g", p.Input, p.Output, p.CacheRead, p.CacheCreation)
}
