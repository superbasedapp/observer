package platformassistant

import "regexp"

// Whose price is it? The price list (paprice, the compiled signed feed) has
// one row per model id and no provider column, but the same id is sold at
// different prices by different providers: an open-weight model served by
// groq, together, fireworks, cerebras or routed by OpenRouter costs what that
// host charges, not the row's price (the list prices openai/gpt-oss-120b at
// OpenRouter's floor, $0.039 / $0.18 per million, while a host may charge
// several times more). Pricing such a pair from the row would let a staff
// choice spend more than the meter reserved (review item 3, 2026-11-30).
//
// So a row prices a turn only on the provider whose OWN list price it is:
// the model's vendor selling it on its own API, or OpenRouter routing a
// closed-weight vendor model (served only by that vendor, at its list price;
// OpenRouter adds no inference markup). Every other pair is refused as
// unpriced until the feed carries per-provider prices. One row per preset,
// walked by PriceOwnedBy; a preset with no row owns no price.

// priceOwner is one preset's rule: the model ids whose price-list row is
// that preset's own list price.
type priceOwner struct {
	preset string
	models *regexp.Regexp
}

// priceOwners is the table. groq, together, fireworks and cerebras have no
// row: what they charge for an open-weight model is not in the price list.
var priceOwners = []priceOwner{
	{preset: "anthropic", models: regexp.MustCompile(`^claude-`)},
	// OpenAI's own models; gpt-oss is open-weight and sold by many hosts.
	{preset: "openai_compatible", models: regexp.MustCompile(`^(gpt-[0-9]|o[0-9]|chatgpt-|codex-)`)},
	{preset: "gemini", models: regexp.MustCompile(`^gemini-`)},
	{preset: "xai", models: regexp.MustCompile(`^grok-`)},
	{preset: "deepseek", models: regexp.MustCompile(`^deepseek-`)},
	{preset: "mistral", models: regexp.MustCompile(`^(mistral-|magistral-|codestral-|devstral-|ministral-|pixtral-|open-mistral-|open-mixtral-)`)},
	{preset: "openrouter", models: regexp.MustCompile(`^(anthropic/claude-|openai/(gpt-[0-9]|o[0-9])|google/gemini-|x-ai/grok-)`)},
}

// PriceOwnedBy reports whether the price list's row for model is preset's
// own list price, so a turn of that pair may be priced from it.
func PriceOwnedBy(preset, model string) bool {
	for _, o := range priceOwners {
		if o.preset == preset {
			return o.models.MatchString(model)
		}
	}
	return false
}
