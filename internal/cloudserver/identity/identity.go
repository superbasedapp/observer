package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Identity is the validated result of a broker token: a stable provider +
// subject the server links to an account, plus optional display claims.
type Identity struct {
	Provider string
	Subject  string
	Email    string // optional, display-only
	// SessionID is the broker's own session id for this sign-in (the WorkOS
	// access token's `sid` claim), "" when the token carries none. Not an
	// identity input: the portal records it only so its sign-out can end the
	// broker's session too (PORTAL-LOGOUT-1).
	SessionID string
	// AuthTime is the broker's statement of the person's most recent ACTIVE
	// authentication (the WorkOS access token's `auth_time` claim; a token
	// refresh does not advance it), on the verifier's clock: zero when the
	// token carries none or a value that is not a positive Unix time. The
	// broker's clock is judged by the token's own `iat`
	// (ProviderClockOffset): a broker clock running ahead of ours has that
	// lead taken off, and a value still ahead of the verifier's clock is
	// clamped to it (AuthTimeClamped). A value later than `iat` by more than
	// AuthTimeSkew, or ahead of the verifier's clock by more than the lead
	// plus AuthTimeSkew (never more than MaxAuthTimeSkew), is not believable
	// (a clock far off, or a value in milliseconds) and leaves AuthTime zero
	// (AuthTimeImplausible). The portal records it as the session's sign-in
	// time, which the platform OIDC issuer signs as auth_time (STEPUP-3). Not
	// an identity input.
	AuthTime time.Time
	// AuthTimeClamped reports that the token's auth_time was ahead of the
	// verifier's clock and was brought back to it (by the broker's clock
	// lead, then to the clock itself).
	AuthTimeClamped bool
	// AuthTimeImplausible reports that the token carried a positive numeric
	// auth_time that was not believable (see AuthTime), so AuthTime is zero
	// and the sign-in reads as one without the claim.
	AuthTimeImplausible bool
	// ProviderClockOffset is how far the broker's clock read ahead of the
	// verifier's when it minted the token (its `iat` less the verification
	// instant), bounded to plus or minus MaxProviderClockOffset; zero when
	// the token carries no iat. Negative: the broker's clock is behind ours,
	// or the token is that old. AuthTime already has a positive offset taken
	// off; a negative one is not added to it (that would read a sign-in
	// fresher than the broker stated), and only widens a forced leg's
	// before-start bound (store.ForcedLegReauthenticated, v1.49.0 r5 SF1).
	ProviderClockOffset time.Duration
}

// AuthTimeSkew is how far ahead of the verifier's clock, less the broker's
// clock lead (Identity.ProviderClockOffset), and of the token's own `iat`, a
// broker's auth_time may be and still count, clamped to the verifier's clock:
// the clocks disagree by a little. It is the org server's
// stepup.AuthTimeSkew. Further ahead, a clamp would turn a value that is
// wrong (a clock far off, or milliseconds read as seconds) into "just
// authenticated", the freshest time there is.
const AuthTimeSkew = time.Minute

// MaxAuthTimeSkew is the most a broker's auth_time may ever be ahead of the
// verifier's clock, whatever clock lead the token's iat shows: the org
// server's stepup.MaxAuthTimeSkew, the cap on every rail's widening (v1.49.0
// r5).
const MaxAuthTimeSkew = 5 * time.Minute

// MaxProviderClockOffset bounds the broker clock offset read from a token's
// iat (Identity.ProviderClockOffset): with AuthTimeSkew it makes
// MaxAuthTimeSkew.
const MaxProviderClockOffset = MaxAuthTimeSkew - AuthTimeSkew

// AuthTimeClaim is the closed, content-free label of what a verified token
// said about auth_time: "present", "clamped" (present but ahead of the
// verifier's clock and brought back to it), "implausible" (present but not
// believable, so read as absent) or "absent". The portal counts it so an
// operator can see whether production tokens carry the claim without ever
// logging a token.
func (id Identity) AuthTimeClaim() string {
	switch {
	case id.AuthTimeImplausible:
		return AuthTimeImplausible
	case id.AuthTime.IsZero():
		return AuthTimeAbsent
	case id.AuthTimeClamped:
		return AuthTimeClamped
	default:
		return AuthTimePresent
	}
}

// The AuthTimeClaim labels.
const (
	AuthTimePresent     = "present"
	AuthTimeClamped     = "clamped"
	AuthTimeImplausible = "implausible"
	AuthTimeAbsent      = "absent"
)

// ErrInvalidToken indicates the broker token failed validation.
var ErrInvalidToken = errors.New("cloudserver/identity: invalid broker token")

// Verifier validates a broker access token. Implementations must reject
// expired, malformed, wrong-audience, or wrong-issuer tokens.
type Verifier interface {
	// Verify validates the raw broker access token and returns the identity, or
	// ErrInvalidToken. It must not have side effects.
	Verify(ctx context.Context, rawToken string) (Identity, error)
	// Provider is the identity-link provider label these tokens resolve under
	// (e.g. "workos" or "dev"). It namespaces the (provider, subject) key so a
	// dev-auth subject can never collide with a production WorkOS subject.
	Provider() string
}

// DevAuthVerifier is the SBCI_DEV_AUTH=1 stub, mirroring the org server's
// --dev-auth precedent. It accepts a token of the form "dev:<subject>" (or
// "dev:<subject>:<email>") and treats the subject as authenticated. It is
// ENABLED ONLY when the operator sets the flag; production must swap in the
// WorkOS verifier.
type DevAuthVerifier struct{}

// NewDevAuth returns the dev-auth stub verifier.
func NewDevAuth() *DevAuthVerifier { return &DevAuthVerifier{} }

// Provider returns "dev".
func (*DevAuthVerifier) Provider() string { return "dev" }

// Verify accepts "dev:<subject>[:<email>]".
func (*DevAuthVerifier) Verify(_ context.Context, rawToken string) (Identity, error) {
	const prefix = "dev:"
	if !strings.HasPrefix(rawToken, prefix) {
		return Identity{}, fmt.Errorf("%w: dev-auth expects a dev:<subject> token", ErrInvalidToken)
	}
	rest := strings.TrimPrefix(rawToken, prefix)
	parts := strings.SplitN(rest, ":", 2)
	subject := strings.TrimSpace(parts[0])
	if subject == "" {
		return Identity{}, fmt.Errorf("%w: empty dev-auth subject", ErrInvalidToken)
	}
	id := Identity{Provider: "dev", Subject: subject}
	if len(parts) == 2 {
		id.Email = strings.TrimSpace(parts[1])
	}
	return id, nil
}

// workosNotConfigured is the placeholder for the production adapter (plan
// §4(a)/Sol SD7). It fails closed so a misconfigured production deployment can
// never silently accept tokens.
type workosNotConfigured struct{}

// NewWorkOSPlaceholder returns a Verifier that always fails closed until the
// real WorkOS adapter lands after the operator spike.
func NewWorkOSPlaceholder() Verifier { return workosNotConfigured{} }

func (workosNotConfigured) Provider() string { return "workos" }

func (workosNotConfigured) Verify(context.Context, string) (Identity, error) {
	return Identity{}, fmt.Errorf("%w: production WorkOS verifier is blocked on the operator spike (plan §4a)", ErrInvalidToken)
}
