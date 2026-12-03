package connectflow

import "time"

// renew.go decides a browser-connected machine's sign-in renewal
// (POST /v1/auth/renew; RELAY-LT-1, docs/security.md CLOUD-RENEW-1).
//
// A machine the connect flow signed in holds an API token and no WorkOS
// material, so nothing could mint it a new token once the first one (one
// hour) expired. Renewal is that path: the machine presents its stored
// token, expired or not, with a fresh proof of possession by the device key
// the token is bound to, and receives a fresh token of the same lifetime.
//
// The proof is checked by the API before this decision runs; this table
// decides, from the stored facts alone, whether the cloud renews. It refuses
// whenever the machine's standing is gone (disconnected in the portal, the
// account suspended or closed), the token is not of a renewable chain (a
// WorkOS or --dev-token sign-in, which has its own path or none), the token
// was revoked (a sign-out), or the machine sat unused past the idle limit.

// DefaultRenewIdle is the idle limit when the operator sets none: a token
// that expired longer ago than this is not renewed, so a machine left off
// (or a copied device key left unused) for a month has to sign in again.
const DefaultRenewIdle = 30 * 24 * time.Hour

// MaxRenewIdle bounds an operator-set idle limit.
const MaxRenewIdle = 90 * 24 * time.Hour

// RenewGrace is how long after a renewal the SAME presented token may be
// renewed again. It covers a lost response (the machine never stored the
// token the first renewal minted) and two Observer processes on one machine
// renewing at once; past it, a renewed token renews nothing.
const RenewGrace = 2 * time.Minute

// RenewFacts are the stored facts about one presented token, read in the
// renewal's own transaction.
type RenewFacts struct {
	// Renewable: the token belongs to a renewable chain (delivered by a
	// connect approval, or minted by a renewal).
	Renewable bool
	// RevokedAt is set when the token was revoked (a sign-out, a device
	// revocation, a superseded connect delivery, or a renewal).
	RevokedAt *time.Time
	// RenewedAt is set when a renewal consumed the token.
	RenewedAt *time.Time
	// Successor is the state of the token the last renewal of this one
	// minted (api_tokens.renewed_to); SuccessorNone when it was never renewed.
	Successor SuccessorState
	ExpiresAt time.Time
	// DeviceRevoked: the machine was disconnected (its device revoked).
	DeviceRevoked bool
	// AccountStatus is accounts.status.
	AccountStatus string
	// IdleLimit is the operator's idle limit (DefaultRenewIdle when zero).
	IdleLimit time.Duration
	Now       time.Time
}

// SuccessorState is the state of a renewed token's successor. A chain keeps
// one live token: a repeat inside the grace supersedes the previous
// successor, and a successor revoked by anything but a renewal (a sign-out,
// a disconnect) ends the chain, so the token before it can never be renewed
// back to life.
type SuccessorState string

// The successor states.
const (
	SuccessorNone    SuccessorState = ""        // never renewed (or no successor recorded)
	SuccessorLive    SuccessorState = "live"    // the successor is unrevoked
	SuccessorRenewed SuccessorState = "renewed" // the successor was itself renewed or superseded
	SuccessorRevoked SuccessorState = "revoked" // revoked by a sign-out, a disconnect or a superseding delivery
)

// RenewVerdict is the renewal's outcome. Every refusal is also the error code
// the API answers, so the node classifies it from the code alone.
type RenewVerdict string

// The verdicts.
const (
	RenewOK               RenewVerdict = "ok"
	RenewRepeat           RenewVerdict = "repeat" // renewed again inside RenewGrace
	RenewAccountClosed    RenewVerdict = "account_closed"
	RenewAccountSuspended RenewVerdict = "account_suspended"
	RenewDeviceRevoked    RenewVerdict = "device_revoked"
	RenewAlreadyRenewed   RenewVerdict = "token_already_renewed"
	RenewSignInRevoked    RenewVerdict = "sign_in_revoked"
	RenewNotOffered       RenewVerdict = "renewal_not_offered"
	RenewIdleExpired      RenewVerdict = "renewal_idle_expired"
)

// Grants reports whether v mints a fresh token.
func (v RenewVerdict) Grants() bool { return v == RenewOK || v == RenewRepeat }

// renewRule is one row of the renewal table.
type renewRule struct {
	verdict RenewVerdict
	when    func(f RenewFacts) bool
}

// idleLimit is the effective idle limit.
func (f RenewFacts) idleLimit() time.Duration {
	if f.IdleLimit <= 0 {
		return DefaultRenewIdle
	}
	return f.IdleLimit
}

// renewRules decide a renewal, top down. One test case per row. The
// machine's standing comes first, so a disconnected machine is told exactly
// that even though its revocation also revoked the token.
var renewRules = []renewRule{
	{RenewAccountClosed, func(f RenewFacts) bool {
		return f.AccountStatus == "closed" || f.AccountStatus == "deleted"
	}},
	{RenewAccountSuspended, func(f RenewFacts) bool { return f.AccountStatus != "active" }},
	{RenewDeviceRevoked, func(f RenewFacts) bool { return f.DeviceRevoked }},
	{RenewNotOffered, func(f RenewFacts) bool { return !f.Renewable }},
	// A renewed token whose successor was signed out or disconnected ends
	// there: a repeat would mint a token the sign-out never saw.
	{RenewSignInRevoked, func(f RenewFacts) bool {
		return f.RenewedAt != nil && f.Successor == SuccessorRevoked
	}},
	// A repeat only while the successor is still the chain's one live token,
	// and only inside the grace; the store then supersedes that successor.
	{RenewRepeat, func(f RenewFacts) bool {
		return f.RenewedAt != nil && f.Successor == SuccessorLive && f.Now.Sub(*f.RenewedAt) <= RenewGrace
	}},
	{RenewAlreadyRenewed, func(f RenewFacts) bool { return f.RenewedAt != nil }},
	{RenewSignInRevoked, func(f RenewFacts) bool { return f.RevokedAt != nil }},
	{RenewIdleExpired, func(f RenewFacts) bool { return !f.Now.Before(f.ExpiresAt.Add(f.idleLimit())) }},
	{RenewOK, func(RenewFacts) bool { return true }},
}

// RenewDecision decides a renewal from the stored facts.
func RenewDecision(f RenewFacts) RenewVerdict {
	for _, r := range renewRules {
		if r.when(f) {
			return r.verdict
		}
	}
	return RenewOK
}
