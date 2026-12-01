// Package paprice prices the platform setup assistant's models from the
// product's own price list: the compiled snapshot of the signed Tokenomics
// pricing feed (internal/intelligence/cost), the same list every other cost
// in the product is computed from. The cloud composer and every pooled host
// of one release read the same snapshot, so a staff choice the composer
// priced is priced identically on every host (the host report carries the
// feed version, so a host on another release shows). It is the one
// conversion from a cost.Pricing to a platformassistant.Price.
//
// Only an exact or date-stripped match prices a model: a family-prefix
// guess never does, because the meter's worst case must be the model's own
// list price.
//
// The list has one row per model id and no provider column. Whose price a
// row is (the provider a turn of that model may be priced on) is decided
// by platformassistant.PriceOwnedBy, not here: Lookup answers only "what
// does the list say this id costs".
package paprice
