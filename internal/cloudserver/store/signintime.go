package store

import (
	"encoding/json"
	"fmt"
	"time"
)

// ProviderAuthTimeSkew is how far the provider's clock may disagree with
// ours: a provider auth_time ahead of now by at most this much is clamped to
// now, and one further ahead is not believable (read as absent on an ordinary
// leg, as not re-authenticated on a forced one); a forced leg's auth_time may
// precede the leg's start by at most this much, plus the provider clock's lag
// behind ours (ProviderMaxClockOffset). It equals identity.AuthTimeSkew and
// the org server's stepup.AuthTimeSkew, all pinned by
// api.TestAuthTimeSkewIsOneValue. The provider auth_time this package receives
// is already on our clock: the identity verifier takes off a provider clock
// lead it read from the token's own iat (identity.Identity.ProviderClockOffset,
// v1.49.0 r5 SF1), so a provider clock running fast is not read as
// implausible here.
const ProviderAuthTimeSkew = time.Minute

// ProviderMaxClockOffset bounds the provider clock offset a forced leg's
// before-start check allows for (WithProviderClockOffset,
// ForcedLegReauthenticated): with ProviderAuthTimeSkew it makes five minutes,
// the org server's stepup.MaxAuthTimeSkew. It equals
// identity.MaxProviderClockOffset (pinned with the skews).
const ProviderMaxClockOffset = 4 * time.Minute

// signintime.go: what a portal sign-in may record as signed_in_at (cloud
// migration 0166), the time the platform OIDC issuer signs as auth_time and an
// organization's step-up window counts from (STEPUP-3).
//
// The first source is the provider's own statement: the WorkOS access token's
// `auth_time` claim, the Unix time of the person's most recent ACTIVE
// authentication, which a token refresh or a silent AuthKit reuse does not
// advance (RV2-AU-1). When the token carries it, the sign-in time is
// min(auth_time, now) and nothing else is consulted. A statement further
// ahead of now than ProviderAuthTimeSkew is not believable and reads as
// absent (the identity verifier already drops it; this package does not rely
// on that).
//
// The rest of the table is the fallback for a token without it. An AuthKit
// callback proves that AuthKit answered, not that the person typed anything:
// AuthKit answers an ordinary (unforced) sign-in silently from its own session
// when it still has one. The only other signal the callback carries is
// AuthKit's session id (the access token's `sid`). A session this account
// already brought us before is AuthKit's cached one, and the person last
// authenticated when it was recorded. A session id never seen before proves
// nothing on its own: it may be one AuthKit has just created for a typed
// sign-in, or one opened by another client, before this table existed, or
// before the roll that introduced it, which AuthKit now answers silently. So
// an unseen id on an ordinary leg is unknown (NULL): the organization asks
// once for a forced sign-in, which records the truth (lead decision S4,
// v1.49.0 round 3). The time is decided by an ordered rule table over those
// facts, walked top-down; the first row that matches wins.
//
// A forced leg (prompt=login, max_age=0) records the callback instant as the
// session's authenticated_at, the time that alone satisfies a demand for a
// fresh sign-in, unless the provider's own auth_time says it did not
// re-authenticate: a statement from before the leg started, less the skew and
// the provider clock's lag behind ours, means AuthKit answered from its
// session despite the parameters (forcedLegRules; the org rail's
// forced_auth_time_before_start).

// signInFacts are the inputs to the signed_in_at decision for one sign-in.
type signInFacts struct {
	// providerAuthTime: the provider's statement of the person's most recent
	// active authentication (WorkOS auth_time, WithProviderAuthTime); zero
	// when the token carried none.
	providerAuthTime time.Time
	// forced: the leg sent AuthKit prompt=login and max_age=0 (or it is the
	// dev-auth login), so the person authenticated at this callback.
	forced bool
	// providerSession: AuthKit's session id for the sign-in, "" when the
	// token carried none (or one WithProviderSession refused).
	providerSession string
	// sessionSeen: an earlier browser session of the same account recorded
	// providerSession (revoked sessions included: a portal sign-out that did
	// not reach AuthKit leaves its session alive).
	sessionSeen bool
	// seenSignedIn: the latest signed_in_at among those earlier sessions; nil
	// when none recorded one.
	seenSignedIn *time.Time
	// providerClockOffset: how far the provider's clock read ahead of ours
	// when it minted the token (identity.Identity.ProviderClockOffset;
	// negative: behind). Read only by the forced row: a forced leg's stated
	// auth_time is moved onto our clock by the lag (forcedSignedInAt).
	providerClockOffset time.Duration
	// now: the callback instant.
	now time.Time
}

// signInTimeRule is one row of signInTimeRules.
type signInTimeRule struct {
	name  string
	match func(signInFacts) bool
	// stamp returns the signed_in_at to record; nil records NULL (unknown).
	// No row returns a time after now.
	stamp func(signInFacts) *time.Time
}

// signInTimeRules is the ordered table. Unknown (NULL) is always the safe
// answer: the issuer then signs no auth_time and the organization asks for a
// forced sign-in, which the forced row below records truthfully.
var signInTimeRules = []signInTimeRule{
	{
		// A forced leg that re-authenticated (forced is set only after
		// forcedLegRules passed it) with the provider's statement: the
		// statement is moved onto our clock by the provider clock's lag
		// (forcedSignedInAt, v1.49.0 r6 A-1). Without it a provider clock a
		// few minutes slow records a fresh forced sign-in minutes in the
		// past, the platform issuer signs that as auth_time, and an
		// organization's rail refuses it as from before its step-up started
		// (the org rail's forced_auth_time_before_start).
		name:  "forced_provider_auth_time_on_our_clock",
		match: func(f signInFacts) bool { return f.forced && !f.providerAuthTime.IsZero() },
		stamp: func(f signInFacts) *time.Time {
			return timePtr(forcedSignedInAt(f.providerAuthTime, f.providerClockOffset, f.now))
		},
	},
	{
		// The provider says when the person last authenticated. A value ahead
		// of our clock (within ProviderAuthTimeSkew; boundProviderAuthTime
		// drops one further ahead) is clamped to it: a sign-in time never
		// reads fresher than the callback.
		name:  "provider_auth_time_is_signed_in",
		match: func(f signInFacts) bool { return !f.providerAuthTime.IsZero() },
		stamp: func(f signInFacts) *time.Time { return timePtr(clampToNow(f.providerAuthTime, f.now)) },
	},
	{
		// A forced leg: AuthKit was told not to answer from its own session.
		name:  "forced_authentication_is_now",
		match: func(f signInFacts) bool { return f.forced },
		stamp: func(f signInFacts) *time.Time { return timePtr(f.now) },
	},
	{
		// No AuthKit session id: nothing tells a typed sign-in from a silent
		// one.
		name:  "no_provider_session_is_unknown",
		match: func(f signInFacts) bool { return f.providerSession == "" },
		stamp: func(signInFacts) *time.Time { return nil },
	},
	{
		// AuthKit's session was already seen on this account: a silent reuse.
		// The person last authenticated when that session was recorded, so
		// that time is inherited (NULL stays NULL).
		name:  "seen_provider_session_inherits",
		match: func(f signInFacts) bool { return f.sessionSeen },
		stamp: func(f signInFacts) *time.Time { return copyTime(f.seenSignedIn) },
	},
	{
		// A session id never seen before, on an ordinary leg, with no
		// auth_time: AuthKit may have created it for a typed sign-in, or
		// answered silently from a session another client (or a sign-in
		// before the roll) opened. Unknown: the organization asks once
		// (lead decision S4).
		name:  "unseen_provider_session_is_unknown",
		match: func(signInFacts) bool { return true },
		stamp: func(signInFacts) *time.Time { return nil },
	},
}

// decideSignedInAt walks signInTimeRules and returns the time to record (nil
// for unknown) and the name of the row that decided it. The provider's
// auth_time is bounded first (boundProviderAuthTime).
func decideSignedInAt(f signInFacts) (*time.Time, string) {
	f.providerAuthTime = boundProviderAuthTime(f.providerAuthTime, f.now)
	for _, r := range signInTimeRules {
		if r.match(f) {
			return r.stamp(f), r.name
		}
	}
	return nil, ""
}

// boundProviderAuthTime returns t, or zero when t is further ahead of now
// than ProviderAuthTimeSkew: such a statement is not believable (a clock far
// off, or milliseconds read as seconds), and clamping it would record "just
// authenticated" (S1). Zero stays zero.
func boundProviderAuthTime(t, now time.Time) time.Time {
	if t.IsZero() || t.After(now.Add(ProviderAuthTimeSkew)) {
		return time.Time{}
	}
	return t
}

// forcedLegFacts are the inputs to the forced-leg decision: what the
// provider's token said about auth_time (zero: nothing believable; on our
// clock), how far the provider's clock read ahead of ours, and when the leg
// started (the auth transaction's created_at; zero: unknown).
type forcedLegFacts struct {
	providerAuthTime time.Time
	// implausible: the token carried an auth_time that is not believable
	// (the verifier dropped it, identity.Identity.AuthTimeImplausible, or
	// boundProviderAuthTime drops it here).
	implausible bool
	// providerClockOffset: the provider's clock read ahead of ours by this
	// much when it minted the token (identity.Identity.ProviderClockOffset).
	// Negative, the provider's clock is behind: a fresh authentication is
	// stamped that much earlier on its clock, so the before-start bound
	// widens by it, at most ProviderMaxClockOffset (providerClockLag). A
	// lead is already taken off providerAuthTime by the verifier.
	providerClockOffset time.Duration
	started             time.Time
	now                 time.Time
}

// providerClockLag is how far behind ours the provider's clock read
// (offset negated), bounded to [0, ProviderMaxClockOffset].
func providerClockLag(offset time.Duration) time.Duration {
	return min(max(-offset, 0), ProviderMaxClockOffset)
}

// forcedLegRule is one row of forcedLegRules.
type forcedLegRule struct {
	name  string
	match func(forcedLegFacts) bool
	// reauthenticated: the leg counts as the fresh authentication it asked
	// for (a portal login records authenticated_at, a step-up is granted).
	reauthenticated bool
}

// forcedLegRules is THE table for whether a forced AuthKit leg (prompt=login,
// max_age=0: every portal step-up, and a login the platform issuer demanded
// fresh) re-authenticated the person, walked top-down. It mirrors the org
// rail's oidcAuthTimeRules with one difference: an ABSENT auth_time still
// counts, because whether AuthKit stamps the claim at all is unverified
// (sbci_portal_auth_time_claims_total) and refusing on its absence would
// refuse every step-up if it does not; the leg asked AuthKit not to answer
// from its session, which is the only signal there is then (a residual,
// flipped once the release check shows the claim present on production). A
// PRESENT auth_time that is not believable (far ahead of our clock, or of the
// token's own iat) is not an absent one: the provider made a statement, and
// it does not show a re-authentication (the org rail's
// forced_implausible_auth_time, r4 S3). A PRESENT auth_time from before the
// leg started (less ProviderAuthTimeSkew and the provider clock's lag behind
// ours, providerClockLag; v1.49.0 r5 SF1) is AuthKit's own statement that it
// did not re-authenticate, and it is believed.
var forcedLegRules = []forcedLegRule{
	{
		name:            "forced_implausible_auth_time",
		match:           func(f forcedLegFacts) bool { return f.implausible },
		reauthenticated: false,
	},
	{
		name:            "forced_without_provider_auth_time",
		match:           func(f forcedLegFacts) bool { return f.providerAuthTime.IsZero() },
		reauthenticated: true,
	},
	{
		// A leg with no recorded start proves nothing about the statement's
		// age (every leg records one: created_at is NOT NULL).
		name:            "forced_without_start",
		match:           func(f forcedLegFacts) bool { return f.started.IsZero() },
		reauthenticated: true,
	},
	{
		name: "forced_auth_time_before_start",
		match: func(f forcedLegFacts) bool {
			return f.providerAuthTime.Before(f.started.Add(-ProviderAuthTimeSkew - providerClockLag(f.providerClockOffset)))
		},
		reauthenticated: false,
	},
	{
		name:            "forced_reauthenticated",
		match:           func(forcedLegFacts) bool { return true },
		reauthenticated: true,
	},
}

// decideForcedLeg walks forcedLegRules and returns whether the forced leg
// re-authenticated and the name of the row that decided it. The provider's
// auth_time is bounded first (boundProviderAuthTime).
func decideForcedLeg(f forcedLegFacts) (bool, string) {
	bounded := boundProviderAuthTime(f.providerAuthTime, f.now)
	if !f.providerAuthTime.IsZero() && bounded.IsZero() {
		f.implausible = true
	}
	f.providerAuthTime = bounded
	for _, r := range forcedLegRules {
		if r.match(f) {
			return r.reauthenticated, r.name
		}
	}
	return false, ""
}

// ForcedLegReauthenticated reports whether a forced AuthKit leg that started
// at started and completed at now re-authenticated the person, given the
// provider's auth_time on our clock (zero when the token carried none),
// whether the token carried one that was not believable (implausible,
// identity.Identity.AuthTimeImplausible) and how far the provider's clock
// read ahead of ours (providerClockOffset,
// identity.Identity.ProviderClockOffset): false when the provider's own
// statement predates the leg or is not believable (forcedLegRules). The
// portal refuses a step-up on false, and a forced login then records no
// authenticated_at (WithAuthenticationStarted, WithImplausibleProviderAuthTime,
// WithProviderClockOffset). The second result is the deciding row's name, for
// the audit.
func ForcedLegReauthenticated(providerAuthTime time.Time, implausible bool, providerClockOffset time.Duration, started, now time.Time) (bool, string) {
	return decideForcedLeg(forcedLegFacts{
		providerAuthTime: providerAuthTime, implausible: implausible,
		providerClockOffset: providerClockOffset, started: started, now: now,
	})
}

func timePtr(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}

// clampToNow returns t, or now when t is after it.
func clampToNow(t, now time.Time) time.Time {
	if t.After(now) {
		return now
	}
	return t
}

// stepUpSignedInAt is the signed_in_at a completed portal step-up (a forced
// AuthKit leg that passed forcedLegRules) records: the provider's auth_time
// when the token carried a believable one (boundProviderAuthTime), moved onto
// our clock by the provider clock's lag and clamped to now
// (forcedSignedInAt), else now (RV2-AU-6). RecordStepUpSignIn never moves the stored time backwards.
func stepUpSignedInAt(providerAuthTime time.Time, providerClockOffset time.Duration, now time.Time) time.Time {
	providerAuthTime = boundProviderAuthTime(providerAuthTime, now)
	if providerAuthTime.IsZero() {
		return now.UTC()
	}
	return forcedSignedInAt(providerAuthTime, providerClockOffset, now)
}

// forcedSignedInAt is the sign-in time of a forced leg that passed
// forcedLegRules, given the provider's believable auth_time (already free of
// a provider clock LEAD, which the verifier takes off): min(stated +
// providerClockLag(offset), now), so the time is on our clock (v1.49.0 r6
// A-1). The before-start check already allowed for the lag; recording the
// stated time unmoved put a fresh authentication up to the lag in the past,
// and an organization's rail, comparing the issuer's auth_time with the start
// of its step-up on its own clock, refused it.
//
// The offset is iat - now, which is the provider clock's lag only for a token
// minted moments ago; for an older token it also holds the token's age, and
// adding that would record the sign-in fresher than the provider stated. That
// is bounded twice: by ProviderMaxClockOffset, and because the offset reaches
// this package only from the portal callback's own code exchange (the token
// AuthKit just minted for this leg; STEPUP-3, pinned by
// api.TestProviderClockOffsetComesOnlyFromTheCodeExchange).
func forcedSignedInAt(providerAuthTime time.Time, providerClockOffset time.Duration, now time.Time) time.Time {
	return clampToNow(providerAuthTime.Add(providerClockLag(providerClockOffset)), now).UTC()
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	return timePtr(*t)
}

// earlierProviderSession is one entry of browser_sessions.
// earlier_provider_sessions (cloud 0167): a provider session the browser
// session held before its current one, with the sign-in time recorded with it.
type earlierProviderSession struct {
	SID        string     `json:"sid"`
	SignedInAt *time.Time `json:"signed_in_at"`
}

// maxEarlierProviderSessions bounds earlier_provider_sessions (0167's CHECK).
const maxEarlierProviderSessions = 8

// providerSessionsUpdate is what a step-up writes back: the current provider
// session id (nil: none) and the earlier list as JSON.
type providerSessionsUpdate struct {
	current *string
	earlier string
}

// nextProviderSessions decides a browser session's provider session ids after
// a step-up that brought stepUp (RV2-AU-3: additive, never forgetting the one
// it replaces). current and signedIn are the row's provider_session_id and
// signed_in_at before the step-up; earlierJSON its earlier_provider_sessions.
//
//   - stepUp empty, or equal to current: nothing changes.
//   - otherwise stepUp becomes current, the replaced current (if any) is
//     appended to the earlier list with signedIn, any older entry for either
//     id is dropped (one entry per id), and only the newest
//     maxEarlierProviderSessions are kept.
func nextProviderSessions(current *string, signedIn *time.Time, earlierJSON []byte, stepUp string) (providerSessionsUpdate, error) {
	var earlier []earlierProviderSession
	if len(earlierJSON) > 0 {
		if err := json.Unmarshal(earlierJSON, &earlier); err != nil {
			return providerSessionsUpdate{}, fmt.Errorf("decode earlier provider sessions: %w", err)
		}
	}
	out := providerSessionsUpdate{current: current}
	if stepUp != "" && (current == nil || *current != stepUp) {
		kept := earlier[:0:0]
		for _, e := range earlier {
			if e.SID == stepUp || (current != nil && e.SID == *current) {
				continue
			}
			kept = append(kept, e)
		}
		if current != nil {
			kept = append(kept, earlierProviderSession{SID: *current, SignedInAt: copyTime(signedIn)})
		}
		if len(kept) > maxEarlierProviderSessions {
			kept = kept[len(kept)-maxEarlierProviderSessions:]
		}
		earlier = kept
		sid := stepUp
		out.current = &sid
	}
	if earlier == nil {
		earlier = []earlierProviderSession{}
	}
	b, err := json.Marshal(earlier)
	if err != nil {
		return providerSessionsUpdate{}, fmt.Errorf("encode earlier provider sessions: %w", err)
	}
	out.earlier = string(b)
	return out, nil
}
