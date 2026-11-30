package entitlements

// aigwemail.go is the one owner of which orgs reach the hosted AI gateway
// only with a verified owner email (lane AIGW-A, operator ruling L-375,
// "Yes, with email gate"): the sign-up abuse control. The pooled gateway's
// admission (internal/orgserver/aigwpooled) and the staff console
// (internal/cloudserver/api) both read it, so the two never disagree.

// aigwEmailGatedKinds are the org kinds whose FLOOR plan holds the AI
// gateway only with a verified owner email: Personal Free, which anyone can
// sign up for. The team floor never holds the capability; a self-hosted
// org is never on the hosted gateway. Paid plans are not gated.
var aigwEmailGatedKinds = map[Kind]bool{KindPersonal: true}

// AIGatewayNeedsVerifiedEmail reports whether e's org reaches the AI
// gateway only once its owner's email is verified: a gated kind on its
// floor plan.
func AIGatewayNeedsVerifiedEmail(e Effective) bool {
	return aigwEmailGatedKinds[e.Kind()] && e.OnFloorPlan()
}
