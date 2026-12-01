package cloudrelay

import "time"

// ConsentVersion names the consent text below. Changing what transits, where,
// or for how long means a new version, and the pull lane stops (reason
// consent_outdated) until the owner accepts the new text. v2 (lane CCP-INT):
// the sender MAC secret, what the relay keeps, the revoked-inbox sweep, and
// what a batch holds by default.
const ConsentVersion = "ccp-relay-consent-v2"

// ConsentTitle and ConsentPoints are the consent screen, served to the node
// dashboard by GET /api/cloud/relay so the page and the record agree on one
// text (operator ruling CCP-Q3: "a consent screen that says plainly what
// transits and for how long").
const ConsentTitle = "Send your Claude Code cloud sessions to this computer through the SuperBased relay"

// ConsentPoints is the consent text, one plain statement per line.
var ConsentPoints = []string{
	"What transits: the capture of each Claude Code cloud session on your account, as batches the superbased plugin makes inside the cloud session. By default a batch holds metadata only: session and tool-call ids and times, tool names, models, token counts and cost, with file paths, commands, the project and the git remote and branch as one-way hashes. If you set SBO_CLOUD_SESSION_SHARE=full_content in the cloud environment, the batch also holds those paths, commands, the project root and the git remote and branch in plain text.",
	"How: each batch is encrypted inside the cloud session to this computer's relay key before it leaves, together with a sender check made with a secret only this computer and your cloud environment hold (SBO_CLOUD_SESSION_RELAY_MAC; it is never sent to the relay). The private key and the secret stay on this computer. This computer refuses a batch whose sender check fails. SuperBased cannot read the batches.",
	"What the relay keeps: your relay key's public half and its id, a hash of the relay token, when the token expires, how many batches arrived and when the last one did, and for each waiting batch only its encrypted bytes, size, arrival time and expiry. The relay service also keeps ordinary request logs (time, address, route, status).",
	"For how long: a batch is deleted from the relay when this computer collects it (about every 2 minutes while Observer runs). Batches this computer never collects are deleted after 7 days. When you turn the relay off or make a new key, every waiting batch is deleted at once, and the old inbox record is deleted once its token has expired (90 days at most).",
	"Who can add to it: anyone holding the relay token you store as a network secret on your cloud environment can add encrypted batches to your inbox until the token expires or you turn the relay off; it cannot read or delete them. Without the sender secret, what they add is refused by this computer.",
	"Needs: a SuperBased account signed in on this computer. Nothing is sent until you turn this on, and turning it off deletes your relay inbox and everything waiting in it.",
}

// Consent is the node's stored opt-in record.
type Consent struct {
	// Version is the consent text the owner accepted ("" = never).
	Version    string
	AcceptedAt time.Time
	// RevokedAt is set when the owner turned the relay off.
	RevokedAt time.Time
}

// PullState is everything the pull-lane gate looks at.
type PullState struct {
	Consent Consent
	// KeyPresent: the node holds its relay private key.
	KeyPresent bool
	// Registered: the relay inbox is registered (a key id is on record).
	Registered bool
	// SignedIn: the node holds a cloud device credential.
	SignedIn bool
	// RegisteredElsewhere: the relay answered that its active inbox is
	// another key (another computer on the account turned the relay on, lane
	// CCP-INT finding D1). The lane stays off until this computer registers
	// again.
	RegisteredElsewhere bool
}

// Gate reasons, in the order the table checks them.
const (
	ReasonOK              = ""
	ReasonNotOptedIn      = "not_opted_in"
	ReasonOptedOut        = "opted_out"
	ReasonConsentOutdated = "consent_outdated"
	ReasonNoKey           = "no_relay_key"
	ReasonNotRegistered   = "not_registered"
	ReasonElsewhere       = "registered_elsewhere"
	ReasonNotSignedIn     = "not_signed_in"
)

// gateRule is one row of the pull gate: when blocked is true, the lane is off
// for reason.
type gateRule struct {
	reason  string
	blocked func(PullState) bool
}

// pullGate is walked top-down; the first blocking row wins.
var pullGate = []gateRule{
	{ReasonNotOptedIn, func(s PullState) bool { return s.Consent.Version == "" || s.Consent.AcceptedAt.IsZero() }},
	{ReasonOptedOut, func(s PullState) bool {
		return !s.Consent.RevokedAt.IsZero() && !s.Consent.RevokedAt.Before(s.Consent.AcceptedAt)
	}},
	{ReasonConsentOutdated, func(s PullState) bool { return s.Consent.Version != ConsentVersion }},
	{ReasonNoKey, func(s PullState) bool { return !s.KeyPresent }},
	{ReasonNotRegistered, func(s PullState) bool { return !s.Registered }},
	{ReasonElsewhere, func(s PullState) bool { return s.RegisteredElsewhere }},
	{ReasonNotSignedIn, func(s PullState) bool { return !s.SignedIn }},
}

// PullAllowed reports whether the node may pull its relay inbox, and the
// reason when it may not. The zero state is off: the lane is off by default.
func PullAllowed(s PullState) (bool, string) {
	for _, r := range pullGate {
		if r.blocked(s) {
			return false, r.reason
		}
	}
	return true, ReasonOK
}

// ConsentLive reports whether the stored consent is the current text and has
// not been revoked: the gate's first three rows.
func ConsentLive(c Consent) bool {
	ok, reason := PullAllowed(PullState{Consent: c, KeyPresent: true, Registered: true, SignedIn: true})
	return ok || (reason != ReasonNotOptedIn && reason != ReasonOptedOut && reason != ReasonConsentOutdated)
}
