package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
)

// TestPrintPricesInUse: the CLI table names the source in the same words the
// page does, says what the developer's own row replaces, names the row an
// estimate came from, and reads "no price for this model" with how to add one
// rather than a $0 rate.
func TestPrintPricesInUse(t *testing.T) {
	t.Parallel()
	replaced := cost.PriceInUse{
		Model: "m-yours", Origin: cost.OriginPriceList, Label: cost.OriginPriceList.Label(),
		Pricing: cost.Pricing{Input: 9, Output: 30},
	}
	rows := []cost.PriceInUse{
		{
			Model: "m-yours", Origin: cost.OriginYours, Label: cost.OriginYours.Label(),
			Pricing:  cost.Pricing{Input: 0.5, Output: 2, LongContextThreshold: 200000, LongContextInput: 1, LongContextOutput: 4},
			Replaces: &replaced,
		},
		{
			Model: "m-org", Origin: cost.OriginOrganization, Label: cost.OriginOrganization.Label(), YoursSetAside: true,
			Pricing: cost.Pricing{Input: 7, Output: 21},
		},
		{
			Model: "qwen-x", Origin: cost.OriginSimilarModel, Label: cost.OriginSimilarModel.Label(), PricedAs: "qwen",
			Pricing: cost.Pricing{Input: 0.78, Output: 3.9},
		},
		{Model: "zz-none", Origin: cost.OriginNone, Label: cost.OriginNone.Label()},
	}
	var b bytes.Buffer
	printPricesInUse(&b, rows)
	out := b.String()
	for _, want := range []string{
		"m-yours\tYours\t0.5\t2",
		"above 200000 tokens\t1\t4",
		"replaces Price list\t9\t30",
		"m-org\tYour organization (wins over yours)\t7\t21",
		"qwen-x\tSimilar model (estimate from qwen)\t0.78\t3.9",
		"zz-none\tNo price\tno price for this model; add one with [intelligence.pricing.models] in config.toml",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
