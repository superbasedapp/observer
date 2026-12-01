package platformcontract

import "strings"

// This file is the assistant section of the availability envelope body
// (sbo-availability-v1, wave 4 lane W4-ASSIST-B): the staff's settings of the
// free hosted setup assistant's platform model, one platform-wide row. A
// host overlays it on its [platform.assistant] config field by field
// (platformassistant.Settings.Apply): staff change the effort, the default
// agent and the caps of ruling R-FB-4, and switch the assistant
// off (Enabled false, the kill switch, besides the org_controls inference
// control on route "assistant"). A row may never switch on an assistant the
// host's config left off, and it carries no credential: each provider's key
// is a host file the harness gateway reads.
//
// Since the staff model and harness control (docs/plans/
// assistant-staff-model-harness-control-2026-11-30.md) a row may also name
// the provider (a preset of the org provider catalog), the model (a model of
// the product's price list) and the harness (a harness gateway adapter). This
// package checks only their shape. Whether a host can run them (a
// platform-eligible preset, a key on the host, a priced model, a harness
// that speaks the provider's wire) is platformassistant's decision, made by
// the composer before signing and again by every host. The model still
// moves only with its price: a host prices it from its own signed price list.
//
// The section is optional (omitempty), so a body without it encodes exactly
// as before, and a host built before it decodes the body and ignores the key
// (hosts decode leniently and validate known fields; issuers refuse).

// AssistantAvailability is the assistant row. Every setting is optional:
// nil keeps the host's config value.
type AssistantAvailability struct {
	// Enabled false switches the assistant off on every host.
	Enabled *bool `json:"enabled,omitempty"`
	// Effort is the reasoning effort (AssistantEfforts).
	Effort *string `json:"effort,omitempty"`
	// DefaultAgent is the harness gateway adapter, the field's name before
	// Harness. Still read; the composer writes Harness, so a host built
	// before Harness keeps its config's adapter rather than taking one it
	// cannot check.
	DefaultAgent *string `json:"default_agent,omitempty"`
	// Harness is the harness gateway adapter every platform turn runs on:
	// one harness at a time, platform-wide (operator ruling 2026-11-30).
	Harness *string `json:"harness,omitempty"`
	// Provider is the provider preset id (the org provider catalog's id,
	// llmprovider.Catalog). A row that names it names Model too.
	Provider *string `json:"provider,omitempty"`
	// Model is the provider's model id; a host prices it from its own signed
	// price list.
	Model *string `json:"model,omitempty"`
	// QuestionsPerMonth caps one org's questions per UTC month (the plan's
	// allowance applies too; the lower wins).
	QuestionsPerMonth *int64 `json:"questions_per_month,omitempty"`
	// OrgDailyUSD caps one org's spend per UTC day.
	OrgDailyUSD *float64 `json:"org_daily_usd,omitempty"`
	// GlobalDailyUSD caps the spend per UTC day across every org.
	GlobalDailyUSD *float64 `json:"global_daily_usd,omitempty"`
	// TurnsInFlight is one org's turns at once.
	TurnsInFlight *int64 `json:"turns_in_flight,omitempty"`
	// MaxOutputTokens caps every provider call's output.
	MaxOutputTokens *int64 `json:"max_output_tokens,omitempty"`
	// MaxRounds bounds a turn's tool rounds.
	MaxRounds *int `json:"max_rounds,omitempty"`
	// Reason is why (required).
	Reason string `json:"reason"`
	// Author is who decided (required).
	Author string `json:"author"`
}

// AssistantEfforts lists the efforts a row may name (the bridge's
// vocabulary, harness.KnownEfforts; a test pins the two).
func AssistantEfforts() []string { return []string{"low", "medium", "high", "xhigh", "max"} }

// assistantRule is one row of assistantRules: a setting it refuses.
type assistantRule struct {
	field  string
	refuse func(a AssistantAvailability) bool
	reason string
}

func badText(p *string, maxLen int) bool {
	return p != nil && (blank(*p) || len(*p) > maxLen || strings.ContainsAny(*p, " \t\r\n"))
}

// idShape reports whether s is 1 to maxLen bytes of ASCII letters and
// digits, starting with one, followed by those or the punctuation in extra.
func idShape(s string, maxLen int, lowerOnly bool, extra string) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c >= 'A' && c <= 'Z' && !lowerOnly:
		case i > 0 && strings.IndexByte(extra, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// ValidProviderID reports whether s has the shape of a provider preset id:
// lower-case letters, digits, dash and underscore, 1 to 32 characters.
func ValidProviderID(s string) bool { return idShape(s, 32, true, "_-") }

// ValidModelID reports whether s has the shape of a model id as providers
// spell them: letters, digits and . _ - / : @ + (OpenRouter's
// vendor/model:variant included), 1 to 128 characters, no space.
func ValidModelID(s string) bool { return idShape(s, 128, false, "._-/:@+") }

func badShape(p *string, valid func(string) bool) bool {
	return p != nil && !valid(*p)
}

func nonFinite(p *float64) bool {
	return p != nil && (*p != *p || *p < 0 || *p > 1e9)
}

// assistantRules is walked top down; the first refusal names its field.
var assistantRules = []assistantRule{
	{field: "assistant.effort", refuse: func(a AssistantAvailability) bool {
		return a.Effort != nil && !containsStr(AssistantEfforts(), *a.Effort)
	}, reason: "unknown value"},
	{field: "assistant.default_agent", refuse: func(a AssistantAvailability) bool { return badText(a.DefaultAgent, 32) }, reason: "an agent id: no blank, no space, at most 32 characters"},
	{field: "assistant.harness", refuse: func(a AssistantAvailability) bool { return badText(a.Harness, 32) }, reason: "a harness id: no blank, no space, at most 32 characters"},
	{field: "assistant.harness", refuse: func(a AssistantAvailability) bool {
		return a.Harness != nil && a.DefaultAgent != nil && *a.Harness != *a.DefaultAgent
	}, reason: "names a different harness than default_agent"},
	{field: "assistant.provider", refuse: func(a AssistantAvailability) bool { return badShape(a.Provider, ValidProviderID) }, reason: "a provider id: lower-case letters, digits, dash or underscore, at most 32 characters"},
	{field: "assistant.model", refuse: func(a AssistantAvailability) bool { return badShape(a.Model, ValidModelID) }, reason: "a model id: no space, at most 128 characters"},
	{field: "assistant.model", refuse: func(a AssistantAvailability) bool { return a.Provider != nil && a.Model == nil }, reason: "a row that names the provider names the model too"},
	{field: "assistant.questions_per_month", refuse: func(a AssistantAvailability) bool { return a.QuestionsPerMonth != nil && *a.QuestionsPerMonth < 0 }, reason: "must not be negative"},
	{field: "assistant.org_daily_usd", refuse: func(a AssistantAvailability) bool { return nonFinite(a.OrgDailyUSD) }, reason: "a finite amount, not negative"},
	{field: "assistant.global_daily_usd", refuse: func(a AssistantAvailability) bool { return nonFinite(a.GlobalDailyUSD) }, reason: "a finite amount, not negative"},
	{field: "assistant.org_daily_usd", refuse: func(a AssistantAvailability) bool {
		return a.OrgDailyUSD != nil && a.GlobalDailyUSD != nil && *a.OrgDailyUSD > *a.GlobalDailyUSD
	}, reason: "exceeds global_daily_usd"},
	{field: "assistant.turns_in_flight", refuse: func(a AssistantAvailability) bool { return a.TurnsInFlight != nil && *a.TurnsInFlight < 1 }, reason: "at least 1"},
	{field: "assistant.max_output_tokens", refuse: func(a AssistantAvailability) bool {
		return a.MaxOutputTokens != nil && (*a.MaxOutputTokens < 1 || *a.MaxOutputTokens > 128_000)
	}, reason: "between 1 and 128000"},
	{field: "assistant.max_rounds", refuse: func(a AssistantAvailability) bool {
		return a.MaxRounds != nil && (*a.MaxRounds < 1 || *a.MaxRounds > 64)
	}, reason: "between 1 and 64"},
	{field: "assistant", refuse: func(a AssistantAvailability) bool { return a.empty() }, reason: "carries no setting"},
}

// empty reports whether the row sets nothing.
func (a AssistantAvailability) empty() bool {
	return a.Enabled == nil && a.Effort == nil && a.DefaultAgent == nil && a.Harness == nil &&
		a.Provider == nil && a.Model == nil &&
		a.QuestionsPerMonth == nil && a.OrgDailyUSD == nil && a.GlobalDailyUSD == nil &&
		a.TurnsInFlight == nil && a.MaxOutputTokens == nil && a.MaxRounds == nil
}

// HarnessChoice is the row's harness: Harness, else the older DefaultAgent
// (nil when it sets neither).
func (a AssistantAvailability) HarnessChoice() *string {
	if a.Harness != nil {
		return a.Harness
	}
	return a.DefaultAgent
}

// validate checks the row's settings and its reason and author.
func (a AssistantAvailability) validate() error {
	if err := firstErr(need("assistant.reason", a.Reason), need("assistant.author", a.Author)); err != nil {
		return err
	}
	for _, r := range assistantRules {
		if r.refuse(a) {
			return &ValidationError{Field: r.field, Reason: r.reason}
		}
	}
	return nil
}

func (b AvailabilityBody) validateAssistant() error {
	if b.Assistant == nil {
		return nil
	}
	return b.Assistant.validate()
}
