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
// host's config left off, and it carries no credential: the key is the
// harness gateway's. The model is not a staff setting: it moves only with
// its price entry, in the host's config.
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
	// DefaultAgent is the harness gateway adapter.
	DefaultAgent *string `json:"default_agent,omitempty"`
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

func nonFinite(p *float64) bool {
	return p != nil && (*p != *p || *p < 0 || *p > 1e9)
}

// assistantRules is walked top down; the first refusal names its field.
var assistantRules = []assistantRule{
	{field: "assistant.effort", refuse: func(a AssistantAvailability) bool {
		return a.Effort != nil && !containsStr(AssistantEfforts(), *a.Effort)
	}, reason: "unknown value"},
	{field: "assistant.default_agent", refuse: func(a AssistantAvailability) bool { return badText(a.DefaultAgent, 32) }, reason: "an agent id: no blank, no space, at most 32 characters"},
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
	return a.Enabled == nil && a.Effort == nil && a.DefaultAgent == nil &&
		a.QuestionsPerMonth == nil && a.OrgDailyUSD == nil && a.GlobalDailyUSD == nil &&
		a.TurnsInFlight == nil && a.MaxOutputTokens == nil && a.MaxRounds == nil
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
