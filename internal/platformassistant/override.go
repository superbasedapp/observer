package platformassistant

import pc "github.com/marmutapp/superbased-observer/internal/platformcontract"

// OverrideFrom is the staff override of an availability envelope's
// assistant row (nil when the envelope carries none). The ONE conversion:
// the staff console's composer checks a row through it and every host
// applies a verified envelope through it.
func OverrideFrom(a *pc.AssistantAvailability) *Override {
	if a == nil {
		return nil
	}
	return &Override{
		Enabled: a.Enabled, Effort: a.Effort, DefaultAgent: a.DefaultAgent,
		QuestionsPerMonth: a.QuestionsPerMonth, OrgDailyUSD: a.OrgDailyUSD, GlobalDailyUSD: a.GlobalDailyUSD,
		TurnsInFlight: a.TurnsInFlight, MaxOutputTokens: a.MaxOutputTokens, MaxRounds: a.MaxRounds,
	}
}

// CheckRow refuses a staff row that could never run on the R-FB-4
// defaults: the defaults, enabled, overlaid by the row, must pass
// Settings.Validate. A host whose config differs re-checks at its own
// overlay (Meter.Reserve fails closed on settings that do not validate).
func CheckRow(a *pc.AssistantAvailability) error {
	if a == nil {
		return nil
	}
	s := Defaults()
	s.Enabled = true
	return s.Apply(OverrideFrom(a)).Validate()
}
