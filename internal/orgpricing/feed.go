package orgpricing

// FeedNode is what decides whether the public price list applies on this
// machine. Every field is resolved at the daemon/CLI boundary (enrolment from
// store.LoadEnrolment, tenancy from its class, FromOrg from
// [guard.budget].from_org) and arrives here as a value.
type FeedNode struct {
	// Enrolled: the machine is enrolled with an organization.
	Enrolled bool
	// Managed: the enrolment's tenancy is managed (Enterprise-Managed
	// Tenancy). Meaningless when not enrolled.
	Managed bool
	// FromOrg: the machine takes its organization's prices
	// ([guard.budget].from_org, read through [Mode]).
	FromOrg bool
}

// feedRule is one row of the table that decides whether the public price list
// applies.
type feedRule struct {
	name    string
	match   func(FeedNode) bool
	applies bool
}

// feedRules is walked top-down; the first row that matches decides. A machine
// takes its prices from ONE source: the public price list or its
// organization's, never both (§C.3 / D8, two answers to "what does a token
// cost" is the split the org rail exists to prevent). Lane L-495 adds the
// fourth row: an individual machine that declined its organization's prices
// takes the public price list like a standalone one, rather than freezing at
// the prices built into its version.
var feedRules = []feedRule{
	{"a standalone machine takes the public price list", func(n FeedNode) bool { return !n.Enrolled }, true},
	{"a managed machine takes prices from its organization only", func(n FeedNode) bool { return n.Managed }, false},
	{"an individual machine that takes its organization's prices takes those only", func(n FeedNode) bool { return n.FromOrg }, false},
	{"an individual machine that declined its organization's prices takes the public price list", func(FeedNode) bool { return true }, true},
}

// FeedApplies resolves, ONCE for the whole node, whether the PUBLIC pricing
// feed (docs/plans/pricing-sync-tokenomics-to-platform-plan-2026-09-11.md §C.3 /
// D8) is consulted and applied on this machine (feedRules).
//
// It exists for the same reason Mode does: the answer is needed in more than
// one place that must never disagree - the cost-engine loader that composes the
// feed rows at construction, `observer pricing sync`, the daemon's auto-sync,
// `observer pricing status` and the dashboard - and deriving it separately at
// each is how a sync that refused would still end up with feed rows in the
// engine, or vice versa.
//
// It is PURE: the inputs arrive as a value and the output is a boolean.
// Nothing here touches a database, a clock, or a rate.
func FeedApplies(n FeedNode) bool {
	for _, r := range feedRules {
		if r.match(n) {
			return r.applies
		}
	}
	return false
}
