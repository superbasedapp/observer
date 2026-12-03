package admission

import (
	"sort"
	"strings"
)

// sdkcaps.go is the SDK capability table of the AI Apps governance seam
// (docs/plans/ai-apps-seam-build-contract-2026-12-02.md, section 2.5 and
// contradiction C12). An SDK running an admission.input body in-process
// must advertise every token RequiredSDKCapabilities returns for it. The
// tokens are DERIVED from the body by this one table and never signed:
// adding them to the signed required_capabilities would make every node
// refuse the body (orgclient policyresource.go gate 4). The SDKs' own copy
// is generated from this table (sdk/contract/admission-sdk-capabilities.json,
// tools/sdkverdictgen), so an SDK and the org agree on what a body needs.

// The SDK capability tokens. Each matches the capability grammar
// ^[a-z][a-z0-9_.]{0,63}$ (orgcontract signing.go).
const (
	// SDKCapAdmissionV1 is the base token every body needs; SDK v1
	// advertises exactly this one.
	SDKCapAdmissionV1 = "sdk.admission.v1"
	// SDKCapAllowlistRate covers allow.models, allow.providers and
	// rate.per_instance (decision D1); SDK v1 runs them.
	SDKCapAllowlistRate = "admission.allowlist_rate"
	// SDKCapJudge marks a judged body: an SDK routes the request to the org
	// check rather than refusing it.
	SDKCapJudge = "judge"
	// The tokens SDK v1 refuses.
	SDKCapDeniedTopics   = "sdk.admission.denied_topics"
	SDKCapJailbreak      = "sdk.admission.jailbreak"
	SDKCapPII            = "sdk.admission.pii"
	SDKCapSecrets        = "sdk.admission.secrets" //nolint:gosec // a capability token, not a credential
	SDKCapExternal       = "sdk.admission.external"
	SDKCapPrefilterRegex = "sdk.admission.prefilter_regex"
	SDKCapNormalize      = "sdk.admission.normalize"
	SDKCapToolResults    = "sdk.admission.tool_results"
	SDKCapOrder          = "sdk.admission.order"
	// SDKCapUnknown is required by a criterion type (or a field on a
	// criterion) this table does not know. No SDK ever advertises it, so
	// such a body is always refused (the SDKs' reject code unknown_field).
	SDKCapUnknown = "sdk.admission.unknown"
)

// sdkCapRow is one row of the SDK capability table: the body fields it
// covers (for the coverage test), its token and the predicate that fires.
type sdkCapRow struct {
	name   string
	fields []string
	token  string
	uses   func(BodyV1) bool
}

// criterionTyped reports whether some criterion of b has type typ.
func criterionTyped(b BodyV1, typ CriterionType) bool {
	return anyCriterion(b, func(c CriterionBodyV1) bool { return CriterionType(strings.TrimSpace(c.Type)) == typ })
}

// detectorTyped reports whether c is a pii or secrets criterion.
func detectorTyped(c CriterionBodyV1) bool {
	t := CriterionType(strings.TrimSpace(c.Type))
	return t == TypePII || t == TypeSecrets
}

// sdkCapRows is the SDK capability table, one row per body use. Field names
// are JSON keys: top-level keys bare, "prefilter.<key>", "criterion.<key>",
// and "type:<criterion type>" for each criterion type.
var sdkCapRows = []sdkCapRow{
	{"base", sdkCapBaseFields, SDKCapAdmissionV1, func(BodyV1) bool { return true }},
	{"allowlist_rate", []string{"allow", "rate"}, SDKCapAllowlistRate, usesAllowlistRate},
	{"judged criterion", []string{"type:" + string(TypeValidUseCase), "type:" + string(TypeCustom)}, SDKCapJudge, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return CriterionType(strings.TrimSpace(c.Type)).Judged() })
	}},
	{"secret_remote_judge", []string{"secret_remote_judge"}, SDKCapJudge, func(b BodyV1) bool {
		s := strings.ToLower(strings.TrimSpace(b.SecretRemoteJudge))
		return s != "" && s != "allow" // "" and allow are off
	}},
	{"judge fields", []string{"criterion.fail_mode", "criterion.timeout_ms"}, SDKCapJudge, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return c.FailMode != "" || c.TimeoutMillis != 0 })
	}},
	{"denied_topics", []string{"type:" + string(TypeDeniedTopics), "criterion.topics"}, SDKCapDeniedTopics, func(b BodyV1) bool { return criterionTyped(b, TypeDeniedTopics) }},
	{"jailbreak", []string{"type:" + string(TypeJailbreak)}, SDKCapJailbreak, func(b BodyV1) bool { return criterionTyped(b, TypeJailbreak) }},
	{"heuristics", []string{"heuristics"}, SDKCapJailbreak, func(b BodyV1) bool { return b.Heuristics != "" }},
	{"pii", []string{"type:" + string(TypePII), "criterion.categories", "criterion.action"}, SDKCapPII, func(b BodyV1) bool { return criterionTyped(b, TypePII) }},
	{"secrets", []string{"type:" + string(TypeSecrets)}, SDKCapSecrets, func(b BodyV1) bool { return criterionTyped(b, TypeSecrets) }},
	{"detector fields elsewhere", nil, SDKCapUnknown, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool {
			return !detectorTyped(c) && (len(c.Categories) > 0 || c.Action != "")
		})
	}},
	{"external", []string{"type:" + string(TypeExternal)}, SDKCapExternal, func(b BodyV1) bool { return criterionTyped(b, TypeExternal) }},
	{"prefilter regex", []string{"prefilter.allow", "prefilter.deny"}, SDKCapPrefilterRegex, func(b BodyV1) bool {
		return len(b.Prefilter.Allow) > 0 || len(b.Prefilter.Deny) > 0
	}},
	{"normalize", []string{"normalize"}, SDKCapNormalize, func(b BodyV1) bool { return b.Normalize }},
	{"scan_tool_results", []string{"scan_tool_results"}, SDKCapToolResults, func(b BodyV1) bool { return b.ScanToolResults }},
	{"order", []string{"order", "chain"}, SDKCapOrder, func(b BodyV1) bool { return len(b.Order) > 0 || b.Chain }},
	{"unknown criterion type", nil, SDKCapUnknown, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return !CriterionType(strings.TrimSpace(c.Type)).Known() })
	}},
}

// sdkCapBaseFields are the body fields SDK v1 evaluates (or accepts with no
// effect) under the base token alone (section 2.5).
var sdkCapBaseFields = []string{
	"mode", "strict", "scope", "judge_chunk_bytes", "judge_chunk_overlap_bytes",
	"applies_to", "prefilter", "prefilter.max_message_bytes", "criteria",
	"criterion.id", "criterion.type", "criterion.name", "criterion.definition", "criterion.decision", "criterion.severity",
}

// RequiredSDKCapabilities returns the SDK capability tokens b needs to run
// in-process: sorted, deduplicated, always including SDKCapAdmissionV1.
func RequiredSDKCapabilities(b BodyV1) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range sdkCapRows {
		if r.uses(b) && !seen[r.token] {
			seen[r.token] = true
			out = append(out, r.token)
		}
	}
	sort.Strings(out)
	return out
}

// SDKCapabilityTokens returns every token the table can require, sorted
// (the generator exports it; the SDKs' refusal list is all but the ones
// SDK v1 runs).
func SDKCapabilityTokens() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range sdkCapRows {
		if !seen[r.token] {
			seen[r.token] = true
			out = append(out, r.token)
		}
	}
	sort.Strings(out)
	return out
}
