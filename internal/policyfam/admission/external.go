package admission

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// external.go is the external detector criterion type of the admission
// family (lane W2-EXTDET, gap rows B16, N3, N6): a criterion whose check is
// a detector the organization configured on its AI gateway (a vendor
// guardrail, a custom hook, a semantic check). Its definition names that
// detector by id; decision, severity, fail_mode and timeout_ms mean what
// they mean for every criterion. It takes no categories and no action
// (Compile refuses them on every non-detector type).
//
// An external criterion is GATEWAY-ONLY: the AI gateway holds the detector's
// configuration and credential and makes the call; a node never does. So
// LintFor refuses one in a node's own policy (a LintContext without
// GatewayEnforced), and the agent-version table gates it behind
// ExternalAgentVersion, which no node release satisfies: the org server's
// serve point withholds such a body from every node, which keeps its
// previous verified document.
//
// The detector id shape is replicated from internal/detectors (the config
// rules of the detector table) rather than imported, so this family package
// stays free of the detector packages.

// TypeExternal is the external detector criterion type: its definition names
// a detector configured on the org's AI gateway.
const TypeExternal CriterionType = "external"

// ExternalAgentVersion is the agent version a body with an external
// criterion needs: a version no node release satisfies. The serve point
// (RequiredAgentVersion) therefore withholds the body from every node, which
// keeps its previous verified document; nodes never evaluate an external
// criterion.
const ExternalAgentVersion = "999999.0.0"

// ExtDetAgentVersion is the first agent release that knows the M40 PHI
// categories (mrn, date_of_service): 1.45.0, the release that ships wave 2.
// An older node's Compile refuses an unknown pii category, so a body naming
// one is withheld from it.
const ExtDetAgentVersion = "1.45.0"

// externalDetectorIDRE is the detector id shape (internal/detectors' rule,
// replicated): a lowercase letter or digit, then up to 63 lowercase
// letters, digits, underscores, dots or hyphens.
var externalDetectorIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// ValidExternalDetectorID reports whether id (trimmed) is a well-formed
// detector id an external criterion's definition may name.
func ValidExternalDetectorID(id string) bool {
	return externalDetectorIDRE.MatchString(strings.TrimSpace(id))
}

// ExternalGatewayOnlyMessage is the fatal lint message for an external
// criterion in a policy the AI gateway does not enforce (a node's own).
const ExternalGatewayOnlyMessage = "external criteria are evaluated only by the AI gateway (gateway-only); a node cannot call an external detector"

// ExternalNotServedMessage is the advisory lint message for an external
// criterion in a gateway-enforced body the org server also distributes.
const ExternalNotServedMessage = "nodes are not served a policy with an external criterion and keep their previous one; only the AI gateway evaluates it"

// lintExternal checks one external criterion: a well-formed detector id in
// its definition (fatal otherwise), and where it runs: fatal in a policy
// the AI gateway does not enforce, advisory in a gateway-enforced body that
// is also distributed to nodes.
func lintExternal(c CriterionInput, ctx LintContext) []Issue {
	id := strings.TrimSpace(c.ID)
	var issues []Issue
	def := strings.TrimSpace(c.Definition)
	switch {
	case def == "":
		issues = append(issues, Issue{CriterionID: id, Message: "external criterion has an empty definition: name the detector it runs", Fatal: true})
	case !ValidExternalDetectorID(def):
		issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("external criterion names detector %q, which is not a detector id (lowercase letters, digits, _ . -, up to 64)", def), Fatal: true})
	}
	if !ctx.GatewayEnforced {
		issues = append(issues, Issue{CriterionID: id, Message: ExternalGatewayOnlyMessage, Fatal: true})
	} else if ctx.Distributed {
		issues = append(issues, Issue{CriterionID: id, Message: ExternalNotServedMessage})
	}
	return issues
}

// usesExternal reports whether b has an external criterion (the
// agent-version row type:external).
func usesExternal(b BodyV1) bool {
	return anyCriterion(b, func(c CriterionBodyV1) bool { return strings.TrimSpace(c.Type) == string(TypeExternal) })
}

// usesMRNCategory reports whether b names the pii category mrn (the
// agent-version row category:mrn).
func usesMRNCategory(b BodyV1) bool { return namesCategory(b, scrub.PIICategoryMRN) }

// usesDateOfServiceCategory reports whether b names the pii category
// date_of_service (the agent-version row category:date_of_service).
func usesDateOfServiceCategory(b BodyV1) bool {
	return namesCategory(b, scrub.PIICategoryDateOfService)
}

// namesCategory reports whether some criterion of b names the category cat
// (lowercased, trimmed).
func namesCategory(b BodyV1, cat string) bool {
	return anyCriterion(b, func(c CriterionBodyV1) bool {
		for _, x := range c.Categories {
			if strings.ToLower(strings.TrimSpace(x)) == cat {
				return true
			}
		}
		return false
	})
}
