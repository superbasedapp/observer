package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// admission_persist.go implements the write-through persistence seam for the
// obs admission policy editor (gap-audit item #11: POST
// /api/obs/admission/policy?persist=1). It is the REVERSE of obs_wire.go's
// admissionPolicyInput ([observability.admission] config → PolicyInput): it
// maps an edited policy back onto the config block and writes it durably so a
// daemon restart keeps the admin's edit instead of silently reverting it.
//
// The seam crosses as raw JSON bytes (httpapi.PolicyPersistFunc) precisely so
// this file needs NO internal/obs import — only cmd/observer/obs_wire.go may
// import internal/obs (the reverse-import separability boundary,
// tests/invariant/obs_boundary_test.go). This file therefore decodes the
// editor wire shape into a LOCAL mirror struct and never references an
// internal/obs type.

// admissionEditorPolicy mirrors internal/obs/httpapi's admissionPolicyDTO JSON
// wire shape (the editor GET/POST body). It carries only the operator-editable
// fields; sizing knobs (judge_chunk_bytes, etc.), the judge, and the budget
// are intentionally NOT part of the editor shape and are preserved untouched
// from the on-disk config by applyAdmissionEditorPolicy.
type admissionEditorPolicy struct {
	Mode              string                     `json:"mode"`
	Strict            bool                       `json:"strict"`
	Scope             string                     `json:"scope"`
	SecretRemoteJudge string                     `json:"secret_remote_judge"`
	Prefilter         admissionEditorPrefilter   `json:"prefilter"`
	Criteria          []admissionEditorCriterion `json:"criteria"`
	Heuristics        string                     `json:"heuristics,omitempty"`
	// The AI gateway wave-1 policy fields the node TOML now carries
	// (L-209 ruling 5).
	Normalize       bool                     `json:"normalize,omitempty"`
	ScanToolResults bool                     `json:"scan_tool_results,omitempty"`
	AppliesTo       *admissionEditorSelector `json:"applies_to,omitempty"`
	// Output is the node's admission.output policy (lane W2-GUARD-WIRE).
	// Absent (an editor that does not send it) keeps the on-disk
	// [observability.admission.output] block untouched.
	Output *nodeOutputBody `json:"output,omitempty"`
}

// admissionEditorSelector mirrors httpapi.admissionSelectorDTO (applies_to).
type admissionEditorSelector struct {
	Services []string `json:"services,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Models   []string `json:"models,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// nodeOutputBody is the node output policy in the org family's wire shape
// (policyfam/admission OutputBodyV1, contract section 2 of lane
// W2-GUARD-WIRE): the editor's "output" object, and the body the node
// compiles with CompileOutputBody. Every field the family added in wave 2 is
// omitempty, so a policy that does not use one compiles on a family build
// that predates it.
type nodeOutputBody struct {
	Mode               string                   `json:"mode"`
	Strict             bool                     `json:"strict,omitempty"`
	AppliesTo          *admissionEditorSelector `json:"applies_to,omitempty"`
	Criteria           []nodeOutputCriterion    `json:"criteria,omitempty"`
	Hold               string                   `json:"hold,omitempty"`
	HoldChars          int                      `json:"hold_chars,omitempty"`
	CheckTimeoutMillis int                      `json:"check_timeout_ms,omitempty"`
	Order              []string                 `json:"order,omitempty"`
	Chain              bool                     `json:"chain,omitempty"`
}

// nodeOutputCriterion is one output criterion (OutputCriterionBodyV1).
type nodeOutputCriterion struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"`
	Name          string   `json:"name,omitempty"`
	Definition    string   `json:"definition,omitempty"`
	Topics        []string `json:"topics,omitempty"`
	Categories    []string `json:"categories,omitempty"`
	Action        string   `json:"action,omitempty"`
	Target        string   `json:"target,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	Decision      string   `json:"decision"`
	Severity      string   `json:"severity,omitempty"`
	FailMode      string   `json:"fail_mode,omitempty"`
	TimeoutMillis int      `json:"timeout_ms,omitempty"`
}

// editorSelector maps an applies_to config block to the editor shape (nil
// when every list is empty: the policy applies to everything).
func editorSelector(s config.AdmissionSelectorConfig) *admissionEditorSelector {
	if s.IsZero() {
		return nil
	}
	return &admissionEditorSelector{Services: s.Services, Keys: s.Keys, Models: s.Models, Tags: s.Tags}
}

// configSelector maps an editor applies_to back to its config block.
func configSelector(s *admissionEditorSelector) config.AdmissionSelectorConfig {
	if s == nil {
		return config.AdmissionSelectorConfig{}
	}
	return config.AdmissionSelectorConfig{Services: s.Services, Keys: s.Keys, Models: s.Models, Tags: s.Tags}
}

// nodeOutputBodyFromConfig renders [observability.admission.output] in the
// family wire shape.
func nodeOutputBodyFromConfig(o config.AdmissionOutputConfig) nodeOutputBody {
	b := nodeOutputBody{
		Mode: o.Mode, Strict: o.Strict, AppliesTo: editorSelector(o.AppliesTo),
		Hold: o.Hold, HoldChars: o.HoldChars, CheckTimeoutMillis: o.CheckTimeoutMillis,
		Order: o.Order, Chain: o.Chain,
	}
	for _, c := range o.Criterion {
		b.Criteria = append(b.Criteria, nodeOutputCriterion{
			ID: c.ID, Type: c.Type, Name: c.Name, Definition: c.Definition, Topics: c.Topics,
			Categories: c.Categories, Action: c.Action, Target: c.Target, Tools: c.Tools,
			Decision: c.Decision, Severity: c.Severity, FailMode: c.FailMode, TimeoutMillis: c.TimeoutMillis,
		})
	}
	return b
}

// nodeOutputConfigFromBody is nodeOutputBodyFromConfig's inverse.
func nodeOutputConfigFromBody(b nodeOutputBody) config.AdmissionOutputConfig {
	o := config.AdmissionOutputConfig{
		Mode: b.Mode, Strict: b.Strict, AppliesTo: configSelector(b.AppliesTo),
		Hold: b.Hold, HoldChars: b.HoldChars, CheckTimeoutMillis: b.CheckTimeoutMillis,
		Order: b.Order, Chain: b.Chain,
	}
	for _, c := range b.Criteria {
		o.Criterion = append(o.Criterion, config.AdmissionOutputCriterionConfig{
			ID: c.ID, Type: c.Type, Name: c.Name, Definition: c.Definition, Topics: c.Topics,
			Categories: c.Categories, Action: c.Action, Target: c.Target, Tools: c.Tools,
			Decision: c.Decision, Severity: c.Severity, FailMode: c.FailMode, TimeoutMillis: c.TimeoutMillis,
		})
	}
	return o
}

// admissionEditorPrefilter mirrors httpapi.admissionPrefilterDTO.
type admissionEditorPrefilter struct {
	Allow           []string `json:"allow"`
	Deny            []string `json:"deny"`
	MaxMessageBytes int      `json:"max_message_bytes"`
}

// admissionEditorCriterion mirrors httpapi.admissionCriterionDTO.
type admissionEditorCriterion struct {
	ID         string   `json:"id"`
	Type       string   `json:"type"`
	Name       string   `json:"name"`
	Definition string   `json:"definition"`
	Topics     []string `json:"topics"`
	Decision   string   `json:"decision"`
	Severity   string   `json:"severity"`
	Categories []string `json:"categories,omitempty"`
	Action     string   `json:"action,omitempty"`
	// FailMode and TimeoutMillis are the criterion's own fail mode and
	// check deadline (AI gateway wave 1, L-209 ruling 5).
	FailMode      string `json:"fail_mode,omitempty"`
	TimeoutMillis int    `json:"timeout_ms,omitempty"`
}

// admissionPolicyPersister returns the httpapi write-through persistence seam
// (typed as func(context.Context, []byte) error — the underlying type of
// httpapi.PolicyPersistFunc, kept plain here to avoid importing internal/obs).
// obs_wire.go adapts it onto httpapi.PolicyPersistFunc at the single wiring
// point. Each call resolves the node's global config path fresh, RELOADS the
// on-disk config (so concurrent unrelated edits are preserved), overlays the
// edited [observability.admission] policy, and writes through config.WriteToml
// — the one config-write owner (atomic temp-file + rename, prior file kept as
// .bak). CLAUDE.md #4: one owner per config write.
func admissionPolicyPersister(configPath string) func(ctx context.Context, policyJSON []byte) error {
	return func(_ context.Context, policyJSON []byte) error {
		var p admissionEditorPolicy
		if err := json.Unmarshal(policyJSON, &p); err != nil {
			return fmt.Errorf("admissionPolicyPersister: decode policy: %w", err)
		}
		// Serialize the WHOLE resolve→load→overlay→write span against every
		// other in-process config writer — critically the dashboard's config
		// handlers, which hold the SAME process-wide mutex via
		// config.WriteLock(). This daemon runs the dashboard and this persister
		// in one process; without the shared lock a section save and a policy
		// persist can each read the same on-disk base and clobber the other's
		// edit (lost update in BOTH directions). config.WithConfigLock is the
		// one seam (CLAUDE.md #4 — one owner per piece of state). Cross-PROCESS
		// CLI writers remain unserialized — an accepted limitation documented on
		// WithConfigLock (flock is the future upgrade).
		return config.WithConfigLock(func() error {
			path, err := resolveAdmissionConfigPath(configPath)
			if err != nil {
				return fmt.Errorf("admissionPolicyPersister: resolve config path: %w", err)
			}
			cfg, err := loadConfigForSetup(path)
			if err != nil {
				return fmt.Errorf("admissionPolicyPersister: load config: %w", err)
			}
			cfg = applyAdmissionEditorPolicy(cfg, p)
			if err := config.WriteToml(path, cfg); err != nil {
				return fmt.Errorf("admissionPolicyPersister: write config: %w", err)
			}
			return nil
		})
	}
}

// applyAdmissionEditorPolicy overlays the editor's policy fields onto cfg's
// [observability.admission] block and returns the result. It is PURE (no I/O)
// so it is unit-testable. It writes ONLY the editor-editable fields (mode,
// strict, scope, secret_remote_judge, the pre-filter, and the criterion
// table), leaving the judge, budget, retention, cache TTL, and chunk-sizing
// config exactly as loaded from disk — those are not part of the editor wire
// shape, so a policy apply must never clobber them. The output policy is
// written only when the editor sent one. Enabled is forced true:
// the editor is only reachable when admission is already running, and applying
// a live policy implies the block stays enabled.
func applyAdmissionEditorPolicy(cfg config.Config, p admissionEditorPolicy) config.Config {
	ac := &cfg.Observability.Admission
	ac.Enabled = true
	ac.Mode = p.Mode
	ac.Strict = p.Strict
	ac.Scope = p.Scope
	ac.SecretRemoteJudge = p.SecretRemoteJudge
	ac.Heuristics = p.Heuristics
	ac.Normalize = p.Normalize
	ac.ScanToolResults = p.ScanToolResults
	ac.AppliesTo = configSelector(p.AppliesTo)
	if p.Output != nil {
		ac.Output = nodeOutputConfigFromBody(*p.Output)
	}
	ac.Prefilter = config.AdmissionPrefilterConfig{
		Allow:           p.Prefilter.Allow,
		Deny:            p.Prefilter.Deny,
		MaxMessageBytes: p.Prefilter.MaxMessageBytes,
	}
	ac.Criterion = make([]config.AdmissionCriterionConfig, 0, len(p.Criteria))
	for _, c := range p.Criteria {
		ac.Criterion = append(ac.Criterion, config.AdmissionCriterionConfig{
			ID:            c.ID,
			Type:          c.Type,
			Name:          c.Name,
			Definition:    c.Definition,
			Topics:        c.Topics,
			Decision:      c.Decision,
			Severity:      c.Severity,
			Categories:    c.Categories,
			Action:        c.Action,
			FailMode:      c.FailMode,
			TimeoutMillis: c.TimeoutMillis,
		})
	}
	return cfg
}
