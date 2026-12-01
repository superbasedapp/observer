package platformassistant

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// This file is the staff choice of the platform assistant's provider, model
// and harness (docs/plans/assistant-staff-model-harness-control-2026-11-30.md):
// how a staff row's provider and model resolve against the provider catalog
// and the price list (Resolve), and whether a host can serve a choice
// (ChoiceStatus, over the facts its harness gateway reports). Both are
// tables walked top down; neither names a provider, model or harness.

// Provider is one provider preset as the platform sees it (the org provider
// catalog's entry, resolved by the caller: llmprovider.Catalog on a host and
// in the composer).
type Provider struct {
	// ID is the preset id.
	ID string
	// Kind is the wire kind.
	Kind string
	// BaseURL is the preset's fixed public endpoint ("" when it has none).
	BaseURL string
	// Eligible is true when the platform may call it: a fixed public https
	// endpoint, never a loopback, private or per-resource one.
	Eligible bool
}

// Catalog is the lookups Resolve needs, injected by the composition.
type Catalog struct {
	// Provider returns a preset by id.
	Provider func(id string) (Provider, bool)
	// Price returns a model's price entry from the price list in force.
	Price func(model string) (Price, bool)
}

// ChoiceError is a choice a host or the composer cannot run: a closed
// reason and the plain sentence staff read.
type ChoiceError struct {
	Reason pc.AssistantReason
	Words  string
}

// Error implements error.
func (e *ChoiceError) Error() string { return "platformassistant: " + e.Words }

// ErrChoice marks a ChoiceError (errors.Is).
var ErrChoice = errors.New("platformassistant: the choice cannot run")

// Is reports ErrChoice.
func (e *ChoiceError) Is(target error) bool { return target == ErrChoice }

// ReasonOf returns err's choice reason, or "" when err is not a ChoiceError.
func ReasonOf(err error) pc.AssistantReason {
	var ce *ChoiceError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ""
}

// choiceWords are the sentences staff read for each reason.
var choiceWords = map[pc.AssistantReason]string{
	pc.ReasonNoKey:                "this host holds no key for the provider",
	pc.ReasonKeyUnusable:          "this host's key file for the provider fails its checks (it must be a non-empty 0600 file)",
	pc.ReasonNotPlatformEligible:  "the provider cannot run on the platform: it has no fixed public endpoint",
	pc.ReasonNotServed:            "this host's gateway does not serve the harness",
	pc.ReasonNotTenantSafe:        "the harness keeps state outside one organization's scope, so a shared gateway may not run it",
	pc.ReasonNoPlatformCredential: "the harness cannot take the platform's key",
	pc.ReasonWireMismatch:         "the harness does not speak the provider's API",
	pc.ReasonUnpriced:             "the price list has no price for this model from this provider, so a question's worst case cannot be bounded",
	pc.ReasonEffortUnsupported:    "the harness does not take that effort",
	pc.ReasonOverCap:              "one question's worst case on this model passes the org daily cap",
	pc.ReasonModelNotServed:       "the provider does not serve the model",
	pc.ReasonProviderUnreachable:  "the provider did not answer the check",
	pc.ReasonSidecarUnreachable:   "this host's gateway did not answer",
	pc.ReasonOffInConfig:          "this host's config leaves the assistant off",
	pc.ReasonNoEnvelope:           "this host holds no verified availability envelope",
	pc.ReasonInvalidSettings:      "the settings can never run",
}

// Words returns the plain sentence of a reason.
func Words(r pc.AssistantReason) string {
	if w, ok := choiceWords[r]; ok {
		return w
	}
	return string(r)
}

func choiceErr(r pc.AssistantReason) error { return &ChoiceError{Reason: r, Words: Words(r)} }

// Resolve overlays o on base (Apply) and then resolves the row's provider
// and model through c: the provider must be a platform-eligible preset and
// the model must carry an input and an output price that is the provider's
// own list price (PriceOwnedBy), and the model, its price and the provider's
// kind and endpoint move together. A row that names
// neither keeps the config's provider, model and price. The result still
// needs Validate (the bounds and the cost check at the chosen model's price).
func Resolve(base Settings, o *Override, c Catalog) (Settings, error) {
	s := base.Apply(o)
	if o == nil || (o.Provider == nil && o.Model == nil) {
		return s, nil
	}
	if c.Provider == nil || c.Price == nil {
		return s, errors.New("platformassistant.Resolve: the catalog is not wired")
	}
	if o.Provider != nil {
		p, ok := c.Provider(strings.TrimSpace(*o.Provider))
		if !ok || !p.Eligible || p.Kind == "" || p.BaseURL == "" {
			return s, choiceErr(pc.ReasonNotPlatformEligible)
		}
		s.Provider, s.Kind, s.BaseURL = p.ID, p.Kind, p.BaseURL
	}
	if o.Model != nil {
		model := strings.TrimSpace(*o.Model)
		price, ok := c.Price(model)
		if !ok || price.unpriced() {
			return s, choiceErr(pc.ReasonUnpriced)
		}
		if price.LongContextTokens <= 0 || price.LongContextTokens > HardMaxPromptTokens {
			price.LongContextTokens = HardMaxPromptTokens
		}
		if price.LongContextFactor < 1 {
			price.LongContextFactor = 1
		}
		s.Model, s.PricedFor, s.Price = model, model, price
		s.MaxPromptTokens = min(s.MaxPromptTokens, price.LongContextTokens)
	}
	// The price is the model's row, which is the chosen provider's own list
	// price only for the pairs priceOwners lists: any other pair (a model
	// change, a provider change or both) could spend more than the meter
	// reserved, so it is refused as unpriced.
	if !PriceOwnedBy(s.Provider, s.Model) {
		return s, choiceErr(pc.ReasonUnpriced)
	}
	return s, nil
}

// HarnessFacts is what a host's harness gateway reports of one adapter.
type HarnessFacts struct {
	// Served is true when the gateway serves the adapter (GATEWAY_ADAPTERS).
	Served bool
	// TenantSafe is true when the adapter keeps every piece of live state in
	// one organization's scope.
	TenantSafe bool
	// PlatformCredential is true when the adapter takes the platform key.
	PlatformCredential bool
	// ProviderKinds are the wire kinds it speaks.
	ProviderKinds []string
	// Efforts are the efforts it takes (empty: the gateway did not say,
	// every known effort is taken).
	Efforts []string
	// Providers are the provider presets it can call on the platform key
	// (empty: the gateway did not say, and ProviderKinds decide).
	Providers []string
}

// KeyFacts is what a host's gateway reports of one provider's key file:
// presence and shape only.
type KeyFacts struct {
	Present bool
	Usable  bool
}

// HostFacts is a host's harness gateway report, as the choice rules read it.
type HostFacts struct {
	// Known is false when the gateway did not answer with a report.
	Known bool
	// TenantRequired is the gateway's report that it keeps organizations
	// apart (a shared server needs it).
	TenantRequired bool
	// Harnesses is by adapter id.
	Harnesses map[string]HarnessFacts
	// Keys is by provider preset id.
	Keys map[string]KeyFacts
	// PinnedModel is the one model an older gateway pins every turn to ("":
	// the gateway takes any model the meter priced).
	PinnedModel string
}

// HarnessStatus is whether a host's gateway may run harness h on the
// platform key, or why not.
func HarnessStatus(f HostFacts, h string) (bool, pc.AssistantReason) {
	hf, ok := f.Harnesses[h]
	switch {
	case !f.Known:
		return false, pc.ReasonSidecarUnreachable
	case !ok || !hf.Served:
		return false, pc.ReasonNotServed
	case !hf.TenantSafe:
		return false, pc.ReasonNotTenantSafe
	case !hf.PlatformCredential:
		return false, pc.ReasonNoPlatformCredential
	}
	return true, ""
}

// ProviderStatus is whether a host can call provider p on the platform key,
// or why not.
func ProviderStatus(f HostFacts, p Provider) (bool, pc.AssistantReason) {
	k := f.Keys[p.ID]
	switch {
	case !p.Eligible:
		return false, pc.ReasonNotPlatformEligible
	case !f.Known:
		return false, pc.ReasonSidecarUnreachable
	case !k.Present:
		return false, pc.ReasonNoKey
	case !k.Usable:
		return false, pc.ReasonKeyUnusable
	}
	return true, ""
}

// choiceRule is one row of choiceRules: a reason a host cannot serve s.
type choiceRule struct {
	refuse func(s Settings, f HostFacts) (pc.AssistantReason, bool)
}

// choiceRules is walked top down; the first refusal names the reason.
var choiceRules = []choiceRule{
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		ok, r := HarnessStatus(f, s.DefaultAgent)
		return r, !ok
	}},
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		ok, r := ProviderStatus(f, Provider{ID: s.Provider, Kind: s.Kind, BaseURL: s.BaseURL, Eligible: true})
		return r, !ok
	}},
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		return pc.ReasonWireMismatch, !slices.Contains(f.Harnesses[s.DefaultAgent].ProviderKinds, s.Kind)
	}},
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		// A kind is not enough: codex speaks only the Responses API, which
		// some openai_compatible presets do not answer.
		p := f.Harnesses[s.DefaultAgent].Providers
		return pc.ReasonWireMismatch, len(p) > 0 && !slices.Contains(p, s.Provider)
	}},
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		e := f.Harnesses[s.DefaultAgent].Efforts
		return pc.ReasonEffortUnsupported, len(e) > 0 && !slices.Contains(e, s.Effort)
	}},
	{refuse: func(s Settings, f HostFacts) (pc.AssistantReason, bool) {
		return pc.ReasonModelNotServed, f.PinnedModel != "" && f.PinnedModel != s.Model
	}},
}

// ChoiceStatus is whether a host whose gateway reported f can serve a turn
// under s, or why not.
func ChoiceStatus(s Settings, f HostFacts) (bool, pc.AssistantReason) {
	for _, r := range choiceRules {
		if reason, refused := r.refuse(s, f); refused {
			return false, reason
		}
	}
	return true, ""
}

// SettingsStatus folds the settings' own validity into a reason: an
// unresolvable choice, invalid bounds (over_cap when the cost check refused)
// or an assistant switched off.
func SettingsStatus(s Settings, resolveErr error) (bool, pc.AssistantReason) {
	if resolveErr != nil {
		if r := ReasonOf(resolveErr); r != "" {
			return false, r
		}
		return false, pc.ReasonInvalidSettings
	}
	if err := s.Validate(); err != nil {
		if errors.Is(err, errOverCap) {
			return false, pc.ReasonOverCap
		}
		return false, pc.ReasonInvalidSettings
	}
	return true, ""
}

// WorstCaseWords is the composer's line for a chosen model: one question's
// worst case against the org daily cap.
func WorstCaseWords(s Settings) string {
	// no-bare-usd:allow (the superbased staff console's worst-case line for a platform model choice; staff see dollars)
	return fmt.Sprintf("one question on %s costs at most $%.4f (%d rounds) against an org daily cap of $%.2f",
		s.Model, EstimateUSD(s, s.MaxRounds), s.MaxRounds, s.OrgDailyUSD)
}
