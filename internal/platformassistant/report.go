package platformassistant

import pc "github.com/marmutapp/superbased-observer/internal/platformcontract"

// This file builds a pooled host's assistant report (platformcontract.
// AssistantReport, GET /platform/v1/assistant): which providers and harnesses
// the host's sidecar can run on the platform key, and whether the choice in
// force can run, each with a closed reason. The staff console reads it to
// offer only what every host can serve.

// PlatformHarness is one harness the staff console offers (the top harnesses
// the harness gateway supports, operator ruling 2026-11-30). Whether a host
// can run it is its gateway's report (HarnessStatus), never this table.
type PlatformHarness struct {
	ID    string
	Label string
	// Warning is shown when staff choose this harness; it never blocks a
	// save ("" for none).
	Warning string
}

// platformHarnesses is the staff console's harness menu, in its order.
var platformHarnesses = []PlatformHarness{
	{ID: "pi", Label: "pi"},
	// Kept as a choice (operator ruling 2026-11-30), with a warning: its
	// CLI runs under the uid that reads the key files (PLATASSIST-10).
	{ID: "claude-code", Label: "Claude Code", Warning: ClaudeCodeKeyWarning},
	{ID: "codex", Label: "Codex"},
}

// ClaudeCodeKeyWarning is the staff console's warning on the claude-code
// harness (operator ruling 2026-11-30).
const ClaudeCodeKeyWarning = "Claude Code runs under the same user that can read the provider key file. " +
	"Its input is neutralised against file mentions and commands, but it is not isolated from the key " +
	"the way a separate user or container would make it. pi is recommended for production."

// PlatformHarnesses returns the harness menu (a copy).
func PlatformHarnesses() []PlatformHarness {
	return append([]PlatformHarness(nil), platformHarnesses...)
}

// ReportInput is what a host knows when it builds its report.
type ReportInput struct {
	// ConfigEnabled is [platform.assistant] enabled.
	ConfigEnabled bool
	// Base is the config's settings (SettingsFromConfig).
	Base Settings
	// HasEnvelope is true when the host holds a verified envelope.
	HasEnvelope bool
	// EnvelopeVersion is its version.
	EnvelopeVersion int64
	// Override is the envelope's assistant row (nil: none).
	Override *Override
	// Catalog resolves the row's provider and model.
	Catalog Catalog
	// Facts is the sidecar's report; FactsKnown false when it could not be
	// read (or the dial token could not be).
	Facts HostFacts
	// FeedVersion is the price list's feed version.
	FeedVersion int64
}

// BuildReport builds the host's report. Every row carries a reason exactly
// when it is not usable.
func BuildReport(in ReportInput) pc.AssistantReport {
	f := in.Facts
	if f.Known && !f.TenantRequired {
		// A gateway that does not keep organizations apart serves nothing
		// on a shared host: every harness reads not tenant-safe.
		f.Harnesses = withoutTenantSafety(f.Harnesses)
	}
	r := pc.AssistantReport{
		EnvelopeVersion: in.EnvelopeVersion, ConfigEnabled: in.ConfigEnabled, PricingFeedVersion: in.FeedVersion,
	}
	for _, p := range platformProviders {
		ok, reason := ProviderStatus(f, Provider{ID: p.ID, Kind: p.Kind, BaseURL: p.BaseURL, Eligible: true})
		r.Providers = append(r.Providers, pc.AssistantProviderStatus{ID: p.ID, Kind: p.Kind, Usable: ok, Reason: reason})
	}
	for _, h := range platformHarnesses {
		ok, reason := HarnessStatus(f, h.ID)
		hf := f.Harnesses[h.ID]
		r.Harnesses = append(r.Harnesses, pc.AssistantHarnessStatus{
			ID: h.ID, Usable: ok, Reason: reason,
			ProviderKinds: append([]string(nil), hf.ProviderKinds...), Efforts: append([]string(nil), hf.Efforts...),
			Providers: append([]string(nil), hf.Providers...),
		})
	}
	s, err := Resolve(in.Base, in.Override, in.Catalog)
	r.InForce = pc.AssistantChoice{Enabled: s.Enabled, Provider: s.Provider, Model: s.Model, Effort: s.Effort, Harness: s.DefaultAgent}
	r.InForceUsable, r.InForceReason = inForceStatus(in, s, err, f)
	return r
}

// inForceStatus walks the in-force choice's reasons in order: the config,
// the envelope, the settings themselves, then the host's gateway.
func inForceStatus(in ReportInput, s Settings, resolveErr error, f HostFacts) (bool, pc.AssistantReason) {
	switch {
	case !in.ConfigEnabled:
		return false, pc.ReasonOffInConfig
	case !in.HasEnvelope:
		return false, pc.ReasonNoEnvelope
	}
	if ok, r := SettingsStatus(s, resolveErr); !ok {
		return false, r
	}
	return ChoiceStatus(s, f)
}

// withoutTenantSafety marks every harness not tenant-safe.
func withoutTenantSafety(h map[string]HarnessFacts) map[string]HarnessFacts {
	out := make(map[string]HarnessFacts, len(h))
	for id, f := range h {
		f.TenantSafe = false
		out[id] = f
	}
	return out
}
