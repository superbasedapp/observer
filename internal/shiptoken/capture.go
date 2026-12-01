package shiptoken

import (
	"math"
	"net/mail"
	"strings"
	"time"
	"unicode"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// capture.go is the org cloud capture token (lane CCP-B, plan of record
// docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md
// section 5.2; operator ruling CCP-Q2, L-432, generalized on the lead's
// scope change of 2026-11-30; ledger CCPLUG-2).
//
// A Rail S delivery that reaches every member of an organization through
// ONE shared document (Claude's server-managed settings for the superbased
// Claude Code plugin today; later a CI setup step, a devcontainer feature or
// another cloud agent's setup script) cannot hold a member-bound ship token
// (decision CA-D25: self-minted, one member). So the organization gets its
// own kind, the same whatever the delivery:
//
//   - admin-minted, owned by the organization, never by a member;
//   - ingest-only: it lands cloud-session batches on
//     POST /ingest/cloud-session/v1/batch and nothing else (its prefix
//     differs from every other credential's, so no other parser accepts it);
//   - 30 days by default, 90 at most, and at most two live at once, so a
//     rotation overlaps (mint the new one, paste the new document, revoke the
//     old one);
//   - every session it lands is attributed to the identity the session
//     CLAIMS (ClaimFrom), matched to an active member with an enrolled node
//     (ResolveClaim), and stored and shown as claimed (AttributionClaimed).
//     It is never filed under the admin who minted it.
//
// The ingest rules here have no per-delivery branch: the delivery
// (Delivery*) is only recorded, on the audit rows of a mint and of a batch.
// Everything here is a rule over plain values; the store is
// internal/orgserver/shiptokenstore and the routes are the org server's.

// CapturePrefix starts every cloud capture token. It differs from Prefix
// ("sbocs_") and TelemetryPrefix ("sbotel_"), so a leaked value says which
// rail it opens and no other parser accepts it.
const CapturePrefix = "sbocc_"

// CaptureIDPrefix starts every cloud capture token's public id.
const CaptureIDPrefix = "cct_"

// Cloud capture token lifetime bounds (ruling CCP-Q2): 30 days by default,
// at most 90. The token sits in a document an admin pastes into a vendor
// console, so it is long-lived next to a ship token; the two-token overlap
// makes the monthly rotation a paste, not an outage.
const (
	CaptureDefaultLifetime = 30 * 24 * time.Hour
	CaptureMinLifetime     = 24 * time.Hour
	CaptureMaxLifetime     = 90 * 24 * time.Hour
)

// MaxActiveCaptureTokens bounds an organization's live cloud capture
// tokens: two, the current one and its successor during a rotation.
const MaxActiveCaptureTokens = 2

// Cloud capture token volume cap bounds (CA-D18's rule for an org-wide
// credential). One token carries every member's cloud sessions for a month,
// so its cap is larger than a member's per-environment ship token; it still
// stops a leaked token being replayed without bound. Provisional values,
// one edit each.
const (
	CaptureDefaultRowCap int64 = 5_000_000
	CaptureMinRowCap     int64 = 10_000
	CaptureMaxRowCap     int64 = 50_000_000
)

// ClampCaptureRowCap resolves a requested cloud capture token volume cap
// through the same four rows as ClampRowCap, with the capture bounds.
func ClampCaptureRowCap(requested int64) int64 {
	switch {
	case requested <= 0:
		return CaptureDefaultRowCap
	case requested < CaptureMinRowCap:
		return CaptureMinRowCap
	case requested > CaptureMaxRowCap:
		return CaptureMaxRowCap
	default:
		return requested
	}
}

// CaptureMintAllowed reports whether an organization holding active live
// cloud capture tokens may mint one more (the two-token overlap).
func CaptureMintAllowed(active int) bool { return active < MaxActiveCaptureTokens }

// CaptureDaysLeft is what is left of a cloud capture token's life at now,
// in whole days rounded down (the admin card's "days left"); 0 once expired.
func CaptureDaysLeft(now, expiresAt time.Time) int {
	if !now.Before(expiresAt) {
		return 0
	}
	return int(expiresAt.Sub(now) / (24 * time.Hour))
}

// Deliveries: the closed vocabulary of the ways a cloud capture token
// reaches a machine. It is RECORDED (on the mint's audit row, and on each
// batch's from the flush's header), never branched on by the ingest rules.
const (
	// DeliveryClaudePlugin is the superbased Claude Code plugin's cloud
	// mode, delivered through Claude's server-managed settings.
	DeliveryClaudePlugin = "claude_plugin"
	// DeliveryUnspecified is a batch whose flush named no delivery, or one
	// outside the vocabulary (an older or newer flush). Never minted for.
	DeliveryUnspecified = "unspecified"
)

// deliveries is the vocabulary a token is minted for, in order. A new
// delivery (a CI setup step, a devcontainer feature, another cloud agent)
// is one more value here and one more renderer row
// (internal/cloudcapture).
var deliveries = []string{DeliveryClaudePlugin}

// Deliveries returns the mintable delivery vocabulary, in order.
func Deliveries() []string {
	out := make([]string, len(deliveries))
	copy(out, deliveries)
	return out
}

// ValidDelivery reports whether d is a mintable delivery.
func ValidDelivery(d string) bool {
	for _, v := range deliveries {
		if v == d {
			return true
		}
	}
	return false
}

// NormalizeDelivery maps a written delivery ("claude-plugin",
// " Claude_Plugin ") to its vocabulary value, or "" when it is none.
func NormalizeDelivery(raw string) string {
	d := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "-", "_")
	if ValidDelivery(d) {
		return d
	}
	return ""
}

// DeliveryHeader is the request header a flush names its delivery in. Its
// value is recorded on the batch's audit row (DeliveryFrom), never trusted
// for anything else.
const DeliveryHeader = "X-SBO-Capture-Delivery"

// DeliveryFrom resolves a batch's delivery from DeliveryHeader's value: a
// vocabulary value, else DeliveryUnspecified.
func DeliveryFrom(header string) string {
	if d := NormalizeDelivery(header); d != "" {
		return d
	}
	return DeliveryUnspecified
}

// AttributionClaimed is sessions.attribution for a session a cloud capture
// token landed: the member it is filed under is the one the session
// claimed, which nothing verified. ” (every other path) means the pushing
// credential itself named the member.
const AttributionClaimed = "claimed"

// ClaimedEmailHeader is the request header a flush sends the session's
// claimed account email in (for Claude Code: CLAUDE_CODE_USER_EMAIL, else
// ~/.claude.json oauthAccount.emailAddress; internal/cloudsession claim.go).
// It is a claim, never a credential.
const ClaimedEmailHeader = "X-SBO-Claimed-Email"

// Claim sources (where ClaimFrom found the email).
const (
	ClaimSourceHeader      = "header"
	ClaimSourceToolAccount = "tool_account"
	ClaimSourceNone        = "none"
)

// maxClaimLen bounds a claimed email (RFC 5321's path limit).
const maxClaimLen = 254

// NormalizeClaim trims and lower-cases a claimed email and checks its shape
// (one address, no display name, no control or space characters, at most
// 254 bytes). It returns "" for anything that is not a plain address.
func NormalizeClaim(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > maxClaimLen {
		return ""
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return ""
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || strings.Count(s, "@") != 1 {
		return ""
	}
	return s
}

// claimSource is one row of the claim-source table: where a cloud capture
// batch's claimed identity may come from, tried top-down.
type claimSource struct {
	source string
	pick   func(header string, env orgcontract.PushEnvelope) string
}

// claimSources is THE claim-source table. The flush's header wins; failing
// that, the batch's own tool-account evidence, when it names exactly one
// account email (the account the session ran under). Two different emails
// in one batch are no claim at all: nothing here guesses.
var claimSources = []claimSource{
	{ClaimSourceHeader, func(h string, _ orgcontract.PushEnvelope) string { return NormalizeClaim(h) }},
	{ClaimSourceToolAccount, func(_ string, env orgcontract.PushEnvelope) string {
		one := ""
		for _, a := range env.SessionToolAccounts {
			e := NormalizeClaim(a.Email)
			switch {
			case e == "":
			case one == "":
				one = e
			case one != e:
				return ""
			}
		}
		return one
	}},
}

// ClaimFrom resolves a cloud capture batch's claimed email through the
// claim-source table: the email and where it came from, or ("",
// ClaimSourceNone).
func ClaimFrom(header string, env orgcontract.PushEnvelope) (email, source string) {
	for _, s := range claimSources {
		if e := s.pick(header, env); e != "" {
			return e, s.source
		}
	}
	return "", ClaimSourceNone
}

// ClaimSources lists the claim-source table's sources in order.
func ClaimSources() []string {
	out := make([]string, 0, len(claimSources))
	for _, s := range claimSources {
		out = append(out, s.source)
	}
	return out
}

// Cloud capture refusal codes (403 on the ingest route for a claim, 409 on
// mint for the limit). Each names what was lacking; none says anything
// about another member.
const (
	// CodeCaptureClaimMissing: the batch claims no identity.
	CodeCaptureClaimMissing = "capture_claim_missing"
	// CodeCaptureClaimUnmatched: no member of this organization has the
	// claimed email.
	CodeCaptureClaimUnmatched = "capture_claim_unmatched"
	// CodeCaptureClaimInactive: the claimed member is not active.
	CodeCaptureClaimInactive = "capture_claim_member_inactive"
	// CodeCaptureClaimNoNode: the claimed member has no enrolled node, so
	// the organization has no enrolment to read the member's content
	// posture from (CA-D19).
	CodeCaptureClaimNoNode = "capture_claim_no_enrolled_node"
	// CodeCaptureTokensAtLimit: the organization already holds
	// MaxActiveCaptureTokens live cloud capture tokens (mint and rotate).
	CodeCaptureTokensAtLimit = "capture_tokens_at_limit"
	// CodeCaptureClaimConflict: the header claims one email and the
	// batch's own tool-account evidence names another (audit only).
	CodeCaptureClaimConflict = "capture_claim_conflict"
)

// The answers a cloud capture batch's caller sees (lane CCP-INT, findings C2,
// C3 and C4). A claim refusal is ONE generic answer whatever the reason
// (missing, unmatched, inactive, no enrolled node, conflict): the specific
// code lives only in the audit row, so the route cannot be used to learn who
// is a member, who is active or who has a node.
const (
	// CodeCaptureClaimRefused is the caller's answer to every claim
	// refusal (403).
	CodeCaptureClaimRefused = "capture_claim_refused"
	// CodeCaptureBatchRejected is the caller's answer to a batch whose rows
	// do not all belong to sessions the claim may write (409): a session id
	// already held by another member or by an unclaimed session, or child
	// rows of no session. The specific reason is audited.
	CodeCaptureBatchRejected = "capture_batch_rejected"
	// CodeCaptureClaimQuota is the answer when the claimed member's daily
	// quota (rows, bytes or requests) is spent (429). Only that claim is
	// refused; every other member's batches still land.
	CodeCaptureClaimQuota = "capture_claim_quota_exceeded"
	// CodeCaptureRateLimited is the answer when the token's per-minute
	// request rate is spent (429, with Retry-After).
	CodeCaptureRateLimited = "capture_rate_limited"
)

// Audit-only reasons of a rejected batch (CodeCaptureBatchRejected).
const (
	// CaptureRejectCollision: a session id of the batch is already held by
	// another member, or by a session of the claimed member that no cloud
	// capture token landed (claimed rows never attach to it).
	CaptureRejectCollision = "session_collision"
	// CaptureRejectOrphan: child rows name a session that is neither in the
	// batch nor an earlier claimed session of the same member, or no
	// session at all.
	CaptureRejectOrphan = "orphan_rows"
	// CaptureRejectRowBounds: a token_usage or api_turns row of the batch is
	// outside the per-row sanity bounds (ClaimedRowOutOfBounds).
	CaptureRejectRowBounds = "row_out_of_bounds"
)

// The per-row sanity bounds of a claimed batch (review round 1, finding 9;
// ledger CCPLUG-25). Claimed usage counts toward the member's enforced
// budget (operator ruling L-435) on the say-so of whoever holds the
// organization's cloud capture token, so one forged row must not be able to
// spend a member's whole budget. The bounds are generous: far above any one
// model call (the largest context windows are a few million tokens, and a
// single turn's list price is dollars, not hundreds).
const (
	// MaxClaimedRowTokens bounds the sum of a row's token fields.
	MaxClaimedRowTokens int64 = 50_000_000
	// MaxClaimedRowCostUSD bounds a row's cost.
	MaxClaimedRowCostUSD = 500.0
)

// ClaimedRowOutOfBounds reports whether any token_usage or api_turns row of
// env breaks the per-row sanity bounds: a negative or non-finite value, a
// token sum above MaxClaimedRowTokens, or a cost above MaxClaimedRowCostUSD.
// A claimed batch with such a row is refused whole.
func ClaimedRowOutOfBounds(env orgcontract.PushEnvelope) bool {
	for _, r := range env.TokenUsage {
		if rowOutOfBounds(r.EstimatedCostUSD, r.InputTokens, r.OutputTokens, r.CacheReadTokens,
			r.CacheCreationTokens, r.CacheCreation1hTokens, r.ReasoningTokens) {
			return true
		}
	}
	for _, r := range env.APITurns {
		if rowOutOfBounds(r.CostUSD, r.InputTokens, r.OutputTokens, r.CacheReadTokens,
			r.CacheCreationTokens, r.CacheCreation1hTokens) {
			return true
		}
	}
	return false
}

func rowOutOfBounds(cost float64, tokens ...int64) bool {
	if math.IsNaN(cost) || math.IsInf(cost, 0) || cost < 0 || cost > MaxClaimedRowCostUSD {
		return true
	}
	var sum int64
	for _, n := range tokens {
		if n < 0 || n > MaxClaimedRowTokens {
			return true
		}
		sum += n
	}
	return sum > MaxClaimedRowTokens
}

// CaptureClaimMessage is the one sentence every claim refusal answers.
const CaptureClaimMessage = "the batch's claimed identity was refused; the flush sends the session's account email in " + ClaimedEmailHeader + ", which must name an active member of this organization with an enrolled node"

// CaptureBatchMessage is the one sentence a rejected batch answers.
const CaptureBatchMessage = "the batch's rows must all belong to cloud sessions this claim may write: its own session rows, or sessions an earlier claimed batch of the same member landed"

// ClaimConflict reports whether a header claim and the batch's own
// tool-account evidence disagree: the header names one email and at least one
// tool-account row of the batch names a different one. Evidence that is
// absent (stripped at the node under metadata only) is no conflict.
func ClaimConflict(header string, env orgcontract.PushEnvelope) bool {
	h := NormalizeClaim(header)
	if h == "" {
		return false
	}
	for _, a := range env.SessionToolAccounts {
		if e := NormalizeClaim(a.Email); e != "" && e != h {
			return true
		}
	}
	return false
}

// The cloud capture quotas (lane CCP-INT, finding C4; provisional). The
// request rate is per token (one token serves the whole organization, so it
// is a burst guard); the daily quotas are per CLAIM (the member a batch is
// filed under), so one member's runaway session is refused alone.
const (
	// CaptureRequestsPerMinute and CaptureRequestBurst bound one token's
	// batch rate on one replica.
	CaptureRequestsPerMinute = 240
	CaptureRequestBurst      = 480
	// CaptureClaimDayRows, CaptureClaimDayBytes and CaptureClaimDayRequests
	// bound what one claimed member lands in one UTC day.
	CaptureClaimDayRows     = 500_000
	CaptureClaimDayBytes    = 1 << 30
	CaptureClaimDayRequests = 50_000
)

// CaptureRotateOverlap bounds how long a rotated cloud capture token stays
// live after its successor is minted (lane CCP-INT, finding C6): the
// rotation sets the old token's expiry to the earlier of its own expiry and
// now plus this, so a forgotten old token cannot outlive the rotation by up
// to 90 days.
const CaptureRotateOverlap = 24 * time.Hour

// ClaimDay is one claimed member's use in one UTC day.
type ClaimDay struct {
	Rows, Bytes, Requests int64
}

// ClaimQuotaAllows reports whether a batch of rows and bytes fits the
// claimed member's day after used: every quota must hold with the batch
// added.
func ClaimQuotaAllows(used ClaimDay, rows, bytes int64) bool {
	return used.Requests+1 <= CaptureClaimDayRequests &&
		used.Rows+rows <= CaptureClaimDayRows &&
		used.Bytes+bytes <= CaptureClaimDayBytes
}

// ClaimedMember is what the org server knows about the member a claimed
// email names.
type ClaimedMember struct {
	// Found reports that an org member has the email.
	Found bool
	// UserID is that member.
	UserID string
	// Active and Enrolled are the ship-token rules' member checks.
	Active, Enrolled bool
}

// claimRule is one row of the claim-resolution table.
type claimRule struct {
	name  string
	match func(email string, m ClaimedMember) bool
	code  string
}

// claimRules is THE claim-resolution table, walked top-down; the first
// match refuses with its code. A batch that passes every row is attributed
// to m.UserID, labelled claimed. There is no fallback member: a claim that
// does not resolve is refused, never filed under the token's minter.
var claimRules = []claimRule{
	{"no claim", func(e string, _ ClaimedMember) bool { return e == "" }, CodeCaptureClaimMissing},
	{"no member has the email", func(_ string, m ClaimedMember) bool { return !m.Found || m.UserID == "" }, CodeCaptureClaimUnmatched},
	{"the member is not active", func(_ string, m ClaimedMember) bool { return !m.Active }, CodeCaptureClaimInactive},
	{"the member has no enrolled node", func(_ string, m ClaimedMember) bool { return !m.Enrolled }, CodeCaptureClaimNoNode},
}

// ResolveClaim walks the claim-resolution table: the member the batch is
// attributed to, or a refusal code.
func ResolveClaim(email string, m ClaimedMember) (userID, code string) {
	for _, r := range claimRules {
		if r.match(email, m) {
			return "", r.code
		}
	}
	return m.UserID, ""
}

// ClaimRuleNames lists the claim-resolution table's rows in order (docs and
// tests).
func ClaimRuleNames() []string {
	out := make([]string, 0, len(claimRules))
	for _, r := range claimRules {
		out = append(out, r.name+": "+r.code)
	}
	return out
}
