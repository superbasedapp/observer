package hostapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// assistant.go is the setup assistant's host verbs (staff model and harness
// control, docs/plans/assistant-staff-model-harness-control-2026-11-30.md):
// GET /platform/v1/assistant (the host's report) and POST
// /platform/v1/assistant/probe (does a provider serve a model, asked of the
// provider with the host's own key). Host-wide, so no outbox row: the
// reconciliation pass asks every host once per pass. The pure half: the
// requests and the reading of a verified answer.

// AssistantPull is the report request.
func AssistantPull() Request {
	return Request{Method: methodGet, Path: pc.PathAssistant}
}

// AssistantReport is a verified report and the SHA-256 (hex) of the exact
// signed body it came from.
type AssistantReport struct {
	Report pc.AssistantReport
	Digest string
}

// ReadAssistant returns the report when a is a verified success whose body
// is a well-formed report; ok is false for anything else (an unverified
// answer, a refusal, a host that has not built the verb, a malformed body),
// which is never trusted.
func ReadAssistant(a Answer) (AssistantReport, bool) {
	if a.Kind != AnswerVerified {
		return AssistantReport{}, false
	}
	if ref, err := splitBody(a.Body); err != nil || ref != nil {
		return AssistantReport{}, false
	}
	var r pc.AssistantReport
	if err := json.Unmarshal(a.Body, &r); err != nil || r.Validate() != nil {
		return AssistantReport{}, false
	}
	sum := sha256.Sum256(a.Body)
	return AssistantReport{Report: r, Digest: hex.EncodeToString(sum[:])}, true
}

// AssistantProbe is the probe request for one provider and model.
func AssistantProbe(provider, model string) (Request, error) {
	r := pc.AssistantProbeRequest{Provider: provider, Model: model}
	if err := r.Validate(); err != nil {
		return Request{}, fmt.Errorf("hostapi.AssistantProbe: %w: %w", ErrBadIntent, err)
	}
	body, err := json.Marshal(r)
	if err != nil {
		return Request{}, fmt.Errorf("hostapi.AssistantProbe: %w", err)
	}
	return Request{Method: methodPost, Path: pc.PathAssistantProbe, Body: body}, nil
}

// ReadAssistantProbe returns the probe answer when a is a verified success
// answering exactly provider and model.
func ReadAssistantProbe(a Answer, provider, model string) (pc.AssistantProbeResponse, bool) {
	if a.Kind != AnswerVerified {
		return pc.AssistantProbeResponse{}, false
	}
	if ref, err := splitBody(a.Body); err != nil || ref != nil {
		return pc.AssistantProbeResponse{}, false
	}
	var r pc.AssistantProbeResponse
	if err := json.Unmarshal(a.Body, &r); err != nil || r.Validate() != nil || r.Provider != provider || r.Model != model {
		return pc.AssistantProbeResponse{}, false
	}
	return r, true
}
