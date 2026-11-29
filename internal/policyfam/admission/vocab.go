package admission

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// vocab.go is the wave-1 detector vocabulary of the admission family (lane
// W1-DETECT-VOCAB): the pii and secrets criterion types, their categories
// and actions, the heuristics version, the selector limits and the lint
// rules for each. Every addition is opt-in policy content: a policy that
// names none of it compiles, hashes and decides exactly as before.

// The detector criterion types. Both are deterministic (no judge call).
const (
	// TypePII matches personal data by category (scrub.PIICategories).
	TypePII CriterionType = "pii"
	// TypeSecrets matches credentials by typed detector (scrub.SecretTypes).
	TypeSecrets CriterionType = "secrets"
)

// IsDetector reports whether t is a detector type (pii, secrets): the types
// whose criteria carry Categories and Action and are evaluated by the
// detector hook rather than the deterministic topic and jailbreak layer.
func (t CriterionType) IsDetector() bool {
	return t == TypePII || t == TypeSecrets
}

// The detector actions (Criterion.Action). "" leaves the text as it is and
// applies the criterion's decision, exactly like ActionDeny with decision
// deny. Mask and redact rewrite each match (see doc.go for the formats) and
// carry the criterion's decision, which must then be allow or flag.
const (
	ActionDeny   = "deny"
	ActionMask   = "mask"
	ActionRedact = "redact"
)

// ParseAction normalizes an action token; ok reports whether it is one of
// "", deny, mask and redact.
func ParseAction(s string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(s))
	switch a {
	case "", ActionDeny, ActionMask, ActionRedact:
		return a, true
	default:
		return a, false
	}
}

// Rewrites reports whether an action rewrites the matched text.
func Rewrites(action string) bool {
	a, _ := ParseAction(action)
	return a == ActionMask || a == ActionRedact
}

// RedactionApplied reports whether the AI gateway's app path (the app
// admission gate, its redaction stash and the S-8 transformer,
// gwext/redact.go) applies a mask or redact result to the request it
// forwards. It was false in wave 1, when no gateway path applied the
// engine's redaction result, so LintFor refused mask and redact for the
// gateway-enforced families. Lane W2-GUARD-WIRE built that path and flipped
// it for admission.input; the paths that still do not rewrite are named by
// RedactionPathsMessage, and planeb.admission keeps its refusal
// (PlaneBRedactionApplied).
const RedactionApplied = true

// RedactionNotAppliedMessage is the lint message for a mask or redact
// criterion in a family whose enforcement does not apply it yet.
const RedactionNotAppliedMessage = "mask/redact is applied from a later release; use deny or flag"

// PlaneBRedactionApplied reports whether the Plane B admission path (the AI
// gateway's developer keys, internal/orgserver/planebadmit) applies a mask or
// redact result to the request it forwards. It does not: the redaction stash
// and the S-8 transformer of lane W2-GUARD-WIRE serve the app gate only, so
// planeb.admission keeps refusing mask and redact at publish.
const PlaneBRedactionApplied = false

// RedactionPathsMessage is the advisory lint finding on a mask or redact
// criterion of an admission.input policy that is distributed and
// gateway-enforced, or that is a node's own policy: only the AI gateway's
// app path rewrites the request; the other paths that enforce the same
// policy (the SDK admit endpoint, the node's own admission) refuse, under
// enforce, a request the policy would rewrite (CriterionRedactionUnavailable,
// review W2M-65 F4, lead ruling L-237 (3)) rather than admit it unredacted.
const RedactionPathsMessage = "mask/redact rewrites the forwarded request on the AI gateway's app path only; under enforce, the SDK admit endpoint and the node's own admission refuse a request it would rewrite (admission_redaction_unavailable) rather than admit it unredacted"

// CriterionRedactionUnavailable is the criterion of the verdict an admission
// path gives a request its enforced policy decided to rewrite (mask or
// redact) when that path cannot apply the rewrite: the request is refused,
// never admitted unredacted. The AI gateway's app gate gives it when its
// redaction cannot be held or mapped (internal/orgserver/appadmit); the SDK
// admit endpoint and the node's own admission, which never rewrite, give it
// for every such request (review W2M-65 F4, lead ruling L-237 (3)).
const CriterionRedactionUnavailable = "admission_redaction_unavailable"

// RedactionUnavailableReason is the reason of a CriterionRedactionUnavailable
// verdict on a path that never applies a rewrite.
const RedactionUnavailableReason = "the admission policy rewrites this request (mask or redact), and this path does not apply rewrites: only the AI gateway's app path does"

// MaxSelectorEntries caps each applies_to list.
const MaxSelectorEntries = 64

// LintContext is what a caller knows about where a policy will run.
type LintContext struct {
	// GatewayEnforced marks a policy of a family the AI gateway enforces
	// (an org-published admission.input or planeb.admission body). The
	// node's own policy lints with the zero value: mask and redact pass
	// there too, with the RedactionPathsMessage advisory, because the
	// node's admission refuses a request it would rewrite under enforce
	// rather than apply the rewrite (review W2M-65 F4).
	GatewayEnforced bool
	// KnownServices and KnownKeys, when non-nil, are the services and key
	// ids the caller can resolve; an applies_to entry naming none of them is
	// an advisory finding (it may be added later). Nil skips the check.
	KnownServices []string
	KnownKeys     []string
	// Distributed marks a body the org server serves to nodes; the lint
	// then names the agent version it needs (RequiredAgentVersion).
	Distributed bool
}

// detectorCategoryValid reports whether category is valid for a detector
// type.
func detectorCategoryValid(t CriterionType, category string) bool {
	switch t {
	case TypePII:
		return scrub.IsPIICategory(category)
	case TypeSecrets:
		return scrub.IsSecretType(category)
	}
	return false
}

// detectorCategoryList names the valid categories of a detector type, for a
// lint message.
func detectorCategoryList(t CriterionType) string {
	if t == TypePII {
		return strings.Join(scrub.PIICategories(), "|")
	}
	return strings.Join(scrub.SecretTypes(), "|")
}

// compileDetector validates a criterion's detector fields at Compile: an
// unknown category, an unknown action, or detector fields on a type that
// does not take them are hard errors, so a bad policy is caught at load,
// never at request time. Only the new fields are checked here, so every
// policy that does not use them compiles exactly as before.
func compileDetector(ci CriterionInput) (categories []string, action string, err error) {
	t := CriterionType(strings.TrimSpace(ci.Type))
	action, ok := ParseAction(ci.Action)
	if !ok {
		return nil, "", fmt.Errorf("admission.Compile: criterion %q: unknown action %q (want deny|mask|redact)", ci.ID, ci.Action)
	}
	if !t.IsDetector() {
		if len(ci.Categories) > 0 || action != "" {
			return nil, "", fmt.Errorf("admission.Compile: criterion %q: categories and action apply only to pii and secrets criteria", ci.ID)
		}
		return nil, "", nil
	}
	for _, c := range ci.Categories {
		c = strings.ToLower(strings.TrimSpace(c))
		if !detectorCategoryValid(t, c) {
			return nil, "", fmt.Errorf("admission.Compile: criterion %q: unknown %s category %q", ci.ID, t, c)
		}
		categories = append(categories, c)
	}
	return categories, action, nil
}

// ParseHeuristics normalizes the policy's heuristics version; ok reports
// whether it is "", v1 or v2.
func ParseHeuristics(s string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(s))
	switch h {
	case "", HeuristicsV1, HeuristicsV2:
		return h, true
	default:
		return h, false
	}
}

// The jailbreak heuristics versions (PolicySpec.Heuristics). "" is v1, the
// default table; v2 adds the multilingual and structural rows
// (internal/obs/admission/injection_table.go).
const (
	HeuristicsV1 = "v1"
	HeuristicsV2 = "v2"
)

// lintVocab adds the wave-1 vocabulary findings for one policy.
func lintVocab(in PolicyInput, ctx LintContext) []Issue {
	var issues []Issue
	h, ok := ParseHeuristics(in.Heuristics)
	if !ok {
		issues = append(issues, Issue{Message: fmt.Sprintf("unknown heuristics %q (want v1|v2)", in.Heuristics), Fatal: true})
	}
	hasJailbreak := false
	for _, c := range in.Criteria {
		id := strings.TrimSpace(c.ID)
		t := CriterionType(strings.TrimSpace(c.Type))
		if t == TypeJailbreak {
			hasJailbreak = true
		}
		action, ok := ParseAction(c.Action)
		if !ok {
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown action %q (want deny|mask|redact)", c.Action), Fatal: true})
		}
		if !t.IsDetector() {
			if len(c.Categories) > 0 || (ok && action != "") {
				issues = append(issues, Issue{CriterionID: id, Message: "categories and action apply only to pii and secrets criteria", Fatal: true})
			}
			continue
		}
		for _, cat := range c.Categories {
			if !detectorCategoryValid(t, strings.ToLower(strings.TrimSpace(cat))) {
				issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown %s category %q (want %s)", t, cat, detectorCategoryList(t)), Fatal: true})
			}
		}
		dec, _ := ParseDecision(c.Decision)
		switch {
		case action == ActionDeny && dec != DecisionDeny:
			issues = append(issues, Issue{CriterionID: id, Message: "action deny needs decision deny", Fatal: true})
		case Rewrites(action) && (dec == DecisionDeny || dec == DecisionAsk):
			issues = append(issues, Issue{CriterionID: id, Message: "mask and redact rewrite the request rather than refuse it: use decision allow or flag with them, or action deny", Fatal: true})
		}
		if Rewrites(action) && ctx.GatewayEnforced && !RedactionApplied {
			issues = append(issues, Issue{CriterionID: id, Message: RedactionNotAppliedMessage, Fatal: true})
		}
		if Rewrites(action) && RedactionApplied && (ctx.Distributed || !ctx.GatewayEnforced) {
			// A distributed body reaches the SDK admit endpoint and the
			// nodes; a node's own policy (the zero context) is the node's
			// admission itself. Both refuse what they would rewrite.
			issues = append(issues, Issue{CriterionID: id, Message: RedactionPathsMessage})
		}
	}
	if h == HeuristicsV2 && !hasJailbreak {
		issues = append(issues, Issue{Message: "heuristics v2 selects the jailbreak table, but the policy has no jailbreak criterion: it changes nothing"})
	}
	issues = append(issues, lintSelector(in.AppliesTo, ctx)...)
	return issues
}

// lintSelector checks applies_to: each list at most MaxSelectorEntries
// entries, no empty or duplicate entry, and (where the caller can resolve
// them) every service and key known.
func lintSelector(s *Selector, ctx LintContext) []Issue {
	if s == nil {
		return nil
	}
	var issues []Issue
	lists := []struct {
		name  string
		vals  []string
		known []string
	}{
		{"services", s.Services, ctx.KnownServices},
		{"keys", s.Keys, ctx.KnownKeys},
		{"models", s.Models, nil},
		{"tags", s.Tags, nil},
	}
	for _, l := range lists {
		if len(l.vals) > MaxSelectorEntries {
			issues = append(issues, Issue{Message: fmt.Sprintf("applies_to.%s has %d entries, more than the %d allowed", l.name, len(l.vals), MaxSelectorEntries), Fatal: true})
		}
		seen := map[string]bool{}
		for _, v := range l.vals {
			v = strings.TrimSpace(v)
			if v == "" {
				issues = append(issues, Issue{Message: fmt.Sprintf("applies_to.%s has an empty entry", l.name), Fatal: true})
				continue
			}
			if seen[v] {
				issues = append(issues, Issue{Message: fmt.Sprintf("applies_to.%s lists %q twice", l.name, v), Fatal: true})
			}
			seen[v] = true
			if l.known != nil && !containsFold(l.known, v) {
				issues = append(issues, Issue{Message: fmt.Sprintf("applies_to.%s names %q, which this organization does not have yet; the policy will not apply to it until it exists", l.name, v)})
			}
		}
	}
	if len(s.Services)+len(s.Keys)+len(s.Models)+len(s.Tags) == 0 {
		issues = append(issues, Issue{Message: "applies_to is present but empty: it applies to everything, the same as leaving it out"})
	}
	return issues
}

// containsFold reports whether xs holds s, ignoring case.
func containsFold(xs []string, s string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// UsesRewrite reports whether a compiled spec has a mask or redact
// criterion.
func UsesRewrite(spec PolicySpec) bool {
	for _, c := range spec.Criteria {
		if c.Type.IsDetector() && Rewrites(c.Action) {
			return true
		}
	}
	return false
}

// GatewayRedactionProblem is the publish-time form of the RedactionApplied
// lint for a gateway-enforced family: an error naming the first mask or
// redact criterion while RedactionApplied is false, nil otherwise.
func GatewayRedactionProblem(spec PolicySpec) error {
	return redactionProblem(spec, RedactionApplied)
}

// PlaneBRedactionProblem is GatewayRedactionProblem for the inner admission
// policy of planeb.admission, under PlaneBRedactionApplied: an error naming
// the first mask or redact criterion, since that path rewrites nothing.
func PlaneBRedactionProblem(spec PolicySpec) error {
	return redactionProblem(spec, PlaneBRedactionApplied)
}

// RedactionPathWarnings is the publish-time form of RedactionPathsMessage
// for an admission.input policy: one advisory when any criterion masks or
// redacts, none otherwise (so an existing body's lint is unchanged).
func RedactionPathWarnings(spec PolicySpec) []string {
	if !RedactionApplied {
		return nil
	}
	for _, c := range spec.Criteria {
		if c.Type.IsDetector() && Rewrites(c.Action) {
			return []string{RedactionPathsMessage}
		}
	}
	return nil
}

// redactionProblem names the first mask or redact criterion of spec when
// the family's path does not apply redaction (applied false), else nil.
func redactionProblem(spec PolicySpec, applied bool) error {
	if applied {
		return nil
	}
	for _, c := range spec.Criteria {
		if c.Type.IsDetector() && Rewrites(c.Action) {
			return fmt.Errorf("admission: criterion %q: %s", c.ID, RedactionNotAppliedMessage)
		}
	}
	return nil
}
