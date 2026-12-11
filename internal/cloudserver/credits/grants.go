package credits

import "time"

// Grant kinds (design section 3).
const (
	GrantStarter  = "starter"
	GrantVerified = "verified"
)

// GrantConfig is the grant table's amounts and windows: the credit in
// total each grant brings the wallet to, and how many days from the grant
// it lasts (0 means no expiry, the default).
type GrantConfig struct {
	StarterCents  int64
	VerifiedCents int64
	StarterDays   int
	VerifiedDays  int
}

// DefaultGrants is the operator's ruling of 2026-12-07: $10 with no card,
// $80 in total once a card is on file, no expiry.
var DefaultGrants = GrantConfig{StarterCents: 1000, VerifiedCents: 8000}

// GrantRule is one row of the grant table.
type GrantRule struct {
	Kind string
	// When is the rule in words (for the operator reference and the
	// portal).
	When string
	// NeedsClaim is set when the grant needs the wallet to own a won
	// verified-card claim.
	NeedsClaim bool
}

// GrantRules is the grant table, in the order a wallet earns them.
var GrantRules = []GrantRule{
	{Kind: GrantStarter, When: "the account is opened, with no card"},
	{Kind: GrantVerified, When: "a card is on file and this account won the card's claim (one per card)", NeedsClaim: true},
}

// rule returns the grant table's row of kind.
func rule(kind string) (GrantRule, bool) {
	for _, r := range GrantRules {
		if r.Kind == kind {
			return r, true
		}
	}
	return GrantRule{}, false
}

// GrantRef is a grant's ledger source_ref: one per kind per wallet.
func GrantRef(kind, wallet string) string { return "grant:" + kind + ":" + wallet }

// StepCents is the ledger amount a grant adds: the Starter's credit, or the
// step from what the wallet already holds in grants up to the Verified
// total (the Verified grant raises the free credit to its amount).
func (c GrantConfig) StepCents(kind string, grantedCents int64) int64 {
	switch kind {
	case GrantStarter:
		return max(c.StarterCents, 0)
	case GrantVerified:
		return max(c.VerifiedCents-max(grantedCents, 0), 0)
	}
	return 0
}

// Days is a grant's window in days (0 = no expiry).
func (c GrantConfig) Days(kind string) int {
	switch kind {
	case GrantStarter:
		return c.StarterDays
	case GrantVerified:
		return c.VerifiedDays
	}
	return 0
}

// WindowEnd is when a grant given at grantedAt ends; ok is false when it
// does not expire.
func (c GrantConfig) WindowEnd(kind string, grantedAt time.Time) (time.Time, bool) {
	d := c.Days(kind)
	if d <= 0 {
		return time.Time{}, false
	}
	return grantedAt.AddDate(0, 0, d), true
}

// GrantEndWriteOff is the unused part of a grant written off when its
// window ends: what is left of the free credit, at most the grant.
func GrantEndWriteOff(balanceCents, grantCents int64) int64 {
	return min(max(balanceCents, 0), max(grantCents, 0))
}

// ReportedGrant decides a grant a client reports: the kind must be in the table, the amount positive,
// a verified grant needs a won claim, and the amount added is capped at the
// rule, so a client cannot mint more credit than the table gives.
// grantedCents is what the wallet already holds in grants.
func ReportedGrant(c GrantConfig, kind string, reportedCents, grantedCents int64, ownsClaim bool) (int64, *Refusal) {
	r, ok := rule(kind)
	if !ok {
		return 0, refuse(statusBadRequest, "bad_grant", "kind %q is not a grant (starter or verified)", kind)
	}
	if reportedCents <= 0 {
		return 0, refuse(statusBadRequest, "bad_grant", "cents must be more than 0")
	}
	if r.NeedsClaim && !ownsClaim {
		return 0, refuse(statusConflict, "no_verified_claim", "a verified grant needs the account to own a verified-card claim")
	}
	return min(reportedCents, c.StepCents(kind, grantedCents)), nil
}

// The Starter ceiling per registered node (open item c): a SandHold node
// gets a Starter credit for each of its unlinked orgs, at most
// DefaultStarterPerNode in any StarterWindow. Past it the Starter grant is
// 0 with StarterCeilingReason, the staff are alerted, and the sign-up
// itself still works.
const (
	DefaultStarterPerNode = 100
	StarterWindow         = 30 * 24 * time.Hour
	StarterCeilingReason  = "this node has given its most Starter credits for now: the org is signed up with no Starter credit"
)
