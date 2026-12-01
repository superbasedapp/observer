package platformcontract

// This file is the setup assistant's host report and probe (staff model and
// harness control, docs/plans/assistant-staff-model-harness-control-
// 2026-11-30.md): what a pooled host tells the control plane about which
// providers and harnesses its platform assistant can run, so the staff
// console offers only choices a host can serve and refuses the rest in plain
// words. Ids and closed reason codes only: never a key, a path or a
// free-text error.

// Host-API paths of the assistant verbs.
const (
	// PathAssistant is GET: the host's assistant report.
	PathAssistant = BasePath + "/assistant"
	// PathAssistantProbe is POST: does a provider serve a model, asked of
	// the provider with the host's own key (AssistantProbeRequest).
	PathAssistantProbe = BasePath + "/assistant/probe"
)

// AssistantReason is why a choice is not usable on a host (a closed set).
type AssistantReason string

// The reasons.
const (
	// ReasonNoKey: the host holds no key for the provider.
	ReasonNoKey AssistantReason = "no_key"
	// ReasonKeyUnusable: the key file fails the gateway's shape checks.
	ReasonKeyUnusable AssistantReason = "key_unusable"
	// ReasonNotPlatformEligible: the provider can never run on the
	// platform (no fixed public endpoint, or a loopback or private one).
	ReasonNotPlatformEligible AssistantReason = "not_platform_eligible"
	// ReasonNotServed: the host's gateway does not serve the harness.
	ReasonNotServed AssistantReason = "not_served"
	// ReasonNotTenantSafe: the harness keeps state outside one
	// organization's scope, so a shared gateway may not run it.
	ReasonNotTenantSafe AssistantReason = "not_tenant_safe"
	// ReasonNoPlatformCredential: the harness cannot take a platform key.
	ReasonNoPlatformCredential AssistantReason = "no_platform_credential"
	// ReasonWireMismatch: the harness does not speak the provider's wire.
	ReasonWireMismatch AssistantReason = "wire_mismatch"
	// ReasonUnpriced: the host's price list has no input and output price
	// for the model, so a turn's worst case cannot be bounded.
	ReasonUnpriced AssistantReason = "unpriced"
	// ReasonEffortUnsupported: the harness does not take the effort.
	ReasonEffortUnsupported AssistantReason = "effort_unsupported"
	// ReasonOverCap: one question's worst case passes the org daily cap.
	ReasonOverCap AssistantReason = "over_cap"
	// ReasonModelNotServed: the provider says it does not serve the model.
	ReasonModelNotServed AssistantReason = "model_not_served"
	// ReasonProviderUnreachable: the provider could not be asked.
	ReasonProviderUnreachable AssistantReason = "provider_unreachable"
	// ReasonSidecarUnreachable: the host's gateway did not answer.
	ReasonSidecarUnreachable AssistantReason = "sidecar_unreachable"
	// ReasonOffInConfig: the host's config leaves the assistant off.
	ReasonOffInConfig AssistantReason = "assistant_off_in_config"
	// ReasonNoEnvelope: the host holds no verified availability envelope.
	ReasonNoEnvelope AssistantReason = "no_envelope"
	// ReasonInvalidSettings: the settings in force can never run.
	ReasonInvalidSettings AssistantReason = "invalid_settings"
)

// KnownAssistantReasons lists every reason.
func KnownAssistantReasons() []AssistantReason {
	return []AssistantReason{
		ReasonNoKey, ReasonKeyUnusable, ReasonNotPlatformEligible, ReasonNotServed, ReasonNotTenantSafe,
		ReasonNoPlatformCredential, ReasonWireMismatch, ReasonUnpriced, ReasonEffortUnsupported, ReasonOverCap,
		ReasonModelNotServed, ReasonProviderUnreachable, ReasonSidecarUnreachable, ReasonOffInConfig,
		ReasonNoEnvelope, ReasonInvalidSettings,
	}
}

// Valid reports whether r is a known reason.
func (r AssistantReason) Valid() bool { return containsStr(KnownAssistantReasons(), r) }

// AssistantChoice is the platform assistant's provider, model, effort and
// harness, and whether it is on.
type AssistantChoice struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Effort   string `json:"effort"`
	Harness  string `json:"harness"`
}

// AssistantProviderStatus is one provider preset on a host.
type AssistantProviderStatus struct {
	// ID is the preset id.
	ID string `json:"id"`
	// Kind is the preset's wire kind.
	Kind string `json:"kind"`
	// Usable is true when the host can call it on the platform key.
	Usable bool `json:"usable"`
	// Reason is why not (empty when usable).
	Reason AssistantReason `json:"reason,omitempty"`
}

// AssistantHarnessStatus is one harness on a host.
type AssistantHarnessStatus struct {
	// ID is the harness gateway adapter id.
	ID string `json:"id"`
	// Usable is true when the host's gateway may run it on the platform key.
	Usable bool `json:"usable"`
	// Reason is why not (empty when usable).
	Reason AssistantReason `json:"reason,omitempty"`
	// ProviderKinds are the wire kinds the harness speaks.
	ProviderKinds []string `json:"provider_kinds,omitempty"`
	// Efforts are the efforts the harness takes.
	Efforts []string `json:"efforts,omitempty"`
	// Providers are the provider presets the harness can call on the
	// platform key, over a wire both speak (empty: not reported, and
	// ProviderKinds decide).
	Providers []string `json:"providers,omitempty"`
}

// AssistantReport is GET /platform/v1/assistant's answer.
type AssistantReport struct {
	// EnvelopeVersion is the availability envelope version the host holds
	// (0: none verified).
	EnvelopeVersion int64 `json:"envelope_version"`
	// ConfigEnabled is the host config's [platform.assistant] enabled.
	ConfigEnabled bool `json:"config_enabled"`
	// InForce is the choice the host runs now (the config overlaid by the
	// envelope's assistant row).
	InForce AssistantChoice `json:"in_force"`
	// InForceUsable is true when the host can serve InForce now.
	InForceUsable bool `json:"in_force_usable"`
	// InForceReason is why not (empty when usable).
	InForceReason AssistantReason `json:"in_force_reason,omitempty"`
	// PricingFeedVersion is the version of the price list the host prices
	// models from (0: the compiled snapshot only).
	PricingFeedVersion int64 `json:"pricing_feed_version"`
	// Providers is every preset of the host's provider catalog.
	Providers []AssistantProviderStatus `json:"providers"`
	// Harnesses is every harness the host's gateway knows.
	Harnesses []AssistantHarnessStatus `json:"harnesses"`
}

// Validate checks the report's shape: known reasons, a reason exactly when
// not usable, ids of the right shape.
func (r AssistantReport) Validate() error {
	if r.EnvelopeVersion < 0 || r.PricingFeedVersion < 0 {
		return &ValidationError{Field: "assistant_report", Reason: "a negative version"}
	}
	if err := reasonFor("assistant_report.in_force_reason", r.InForceUsable, r.InForceReason); err != nil {
		return err
	}
	for _, p := range r.Providers {
		if !ValidProviderID(p.ID) {
			return &ValidationError{Field: "assistant_report.providers.id", Reason: "not a provider id"}
		}
		if err := reasonFor("assistant_report.providers.reason", p.Usable, p.Reason); err != nil {
			return err
		}
	}
	for _, h := range r.Harnesses {
		if badText(&h.ID, 32) {
			return &ValidationError{Field: "assistant_report.harnesses.id", Reason: "not a harness id"}
		}
		if err := reasonFor("assistant_report.harnesses.reason", h.Usable, h.Reason); err != nil {
			return err
		}
	}
	return nil
}

// reasonFor checks a usable flag against its reason: none when usable, a
// known one when not.
func reasonFor(field string, usable bool, r AssistantReason) error {
	switch {
	case usable && r != "":
		return &ValidationError{Field: field, Reason: "a reason on a usable choice"}
	case !usable && !r.Valid():
		return &ValidationError{Field: field, Reason: "unknown value"}
	}
	return nil
}

// AssistantProbeRequest asks a host whether Provider serves Model: the host
// asks the provider's model listing with its own key (no tokens are spent).
type AssistantProbeRequest struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

// Validate checks the request's ids.
func (r AssistantProbeRequest) Validate() error {
	if !ValidProviderID(r.Provider) {
		return &ValidationError{Field: "provider", Reason: "not a provider id"}
	}
	if !ValidModelID(r.Model) {
		return &ValidationError{Field: "model", Reason: "not a model id"}
	}
	return nil
}

// AssistantProbeResponse answers a probe.
type AssistantProbeResponse struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	// Served is true when the provider lists the model.
	Served bool `json:"served"`
	// Reason is why not (empty when served).
	Reason AssistantReason `json:"reason,omitempty"`
}

// Validate checks the answer's shape.
func (r AssistantProbeResponse) Validate() error {
	if err := (AssistantProbeRequest{Provider: r.Provider, Model: r.Model}).Validate(); err != nil {
		return err
	}
	return reasonFor("reason", r.Served, r.Reason)
}
