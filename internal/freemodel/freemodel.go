package freemodel

import "strings"

// rule is one row of a model-id rule table.
type rule struct {
	name  string
	match func(id string) bool
}

// declaredRules make an id free by provider convention (walked top-down).
var declaredRules = []rule{
	// OpenRouter (and Kilo Gateway) free variants: "<vendor>/<model>:free".
	{"colon_free_suffix", func(id string) bool { return strings.HasSuffix(id, ":free") }},
	// OpenRouter's Free Models Router: routes each request to a free model.
	{"openrouter_free_router", func(id string) bool { return id == "openrouter/free" }},
}

// namedRules make an id name itself free; such an id is free only when its
// table row quotes zero (see the package doc).
var namedRules = []rule{
	{"dash_free_suffix", func(id string) bool { return strings.HasSuffix(id, "-free") }},
	{"slash_free_suffix", func(id string) bool { return strings.HasSuffix(id, "/free") }},
}

// normalize lowercases and trims an id.
func normalize(model string) string { return strings.ToLower(strings.TrimSpace(model)) }

// Declared reports whether model is free by provider convention, whatever
// any price table says.
func Declared(model string) bool {
	id := normalize(model)
	if id == "" {
		return false
	}
	for _, r := range declaredRules {
		if r.match(id) {
			return true
		}
	}
	return false
}

// Named reports whether model names itself free: Declared, or a free-tier
// suffix. A caller prices such a model at zero only when its own row quotes
// zero.
func Named(model string) bool {
	if Declared(model) {
		return true
	}
	id := normalize(model)
	if id == "" {
		return false
	}
	for _, r := range namedRules {
		if r.match(id) {
			return true
		}
	}
	return false
}
