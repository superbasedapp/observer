package platformassistant

import pc "github.com/marmutapp/superbased-observer/internal/platformcontract"

// OverrideFrom is the staff override of an availability envelope's
// assistant row (nil when the envelope carries none). The ONE conversion:
// the staff console's composer checks a row through it and every host
// applies a verified envelope through it. The row's harness (or its older
// default_agent) becomes DefaultAgent.
func OverrideFrom(a *pc.AssistantAvailability) *Override {
	if a == nil {
		return nil
	}
	return &Override{
		Enabled: a.Enabled, Effort: a.Effort, DefaultAgent: a.HarnessChoice(),
		Provider: a.Provider, Model: a.Model,
		QuestionsPerMonth: a.QuestionsPerMonth, OrgDailyUSD: a.OrgDailyUSD, GlobalDailyUSD: a.GlobalDailyUSD,
		TurnsInFlight: a.TurnsInFlight, MaxOutputTokens: a.MaxOutputTokens, MaxRounds: a.MaxRounds,
	}
}

// CheckRow refuses a staff row that could never run on the R-FB-4
// defaults: the defaults, enabled, overlaid by the row and resolved through
// c (the provider catalog and the price list), must pass Settings.Validate,
// so the cost check uses the chosen model's prices. It returns the resolved
// settings, which the composer shows staff (the worst case per question). A
// host whose config differs re-checks at its own overlay (Meter.Reserve
// fails closed on settings that do not validate).
func CheckRow(a *pc.AssistantAvailability, c Catalog) (Settings, error) {
	s := Defaults()
	s.Enabled = true
	if a == nil {
		return s, nil
	}
	s, err := Resolve(s, OverrideFrom(a), c)
	if err != nil {
		return s, err
	}
	return s, s.Validate()
}
