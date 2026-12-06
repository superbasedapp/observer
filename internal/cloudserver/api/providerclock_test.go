package api_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/identity"
)

// providerclock_test.go: v1.49.0 r5 SF1. The WorkOS verifier judged a
// token's auth_time against this server's clock alone, so an AuthKit clock
// more than a minute FAST stamped every forced sign-in "implausible" and every
// forced sign-in and portal step-up was refused (reauth_not_performed), a
// lockout; a clock more than a minute SLOW stamped a fresh authentication
// before the leg started (forced_auth_time_before_start), the same lockout.
// The verifier now reads AuthKit's clock offset from the token's own iat.
// These run the REAL verifier on real RS256 tokens: the fake AuthKit's token
// endpoint answers as always, and skewedWorkOSVerifier re-mints what it
// answered as a signed access token stamped by AuthKit's clock.

const skewedClientID = "client_01SKEWEDCLOCKTEST"

// skewedWorkOSVerifier turns the fake AuthKit's "wtok:<subject>~<sid>" into
// an access token minted by a provider whose clock reads offset ahead of the
// server's (negative: behind): iat and auth_time are both that clock's now,
// the forced (prompt=login) authentication it just performed. The real
// identity.WorkOSVerifier, on the server's clock, then verifies it.
type skewedWorkOSVerifier struct {
	real   *identity.WorkOSVerifier
	priv   *rsa.PrivateKey
	clock  func() time.Time
	offset time.Duration
}

func newSkewedWorkOSVerifier(t *testing.T, clock func() time.Time, offset time.Duration) skewedWorkOSVerifier {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "kid-skew", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
		}}})
	}))
	t.Cleanup(jwks.Close)
	real, err := identity.NewWorkOSVerifier(skewedClientID, identity.WithJWKSURL(jwks.URL), identity.WithClock(clock))
	if err != nil {
		t.Fatalf("NewWorkOSVerifier: %v", err)
	}
	return skewedWorkOSVerifier{real: real, priv: priv, clock: clock, offset: offset}
}

func (skewedWorkOSVerifier) Provider() string { return "workos" }

func (v skewedWorkOSVerifier) Verify(ctx context.Context, raw string) (identity.Identity, error) {
	sub, ok := strings.CutPrefix(raw, "wtok:")
	if !ok {
		return identity.Identity{}, identity.ErrInvalidToken
	}
	sid := ""
	if i := strings.IndexByte(sub, '~'); i >= 0 {
		sub, sid = sub[:i], sub[i+1:]
	}
	theirs := v.clock().Add(v.offset)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":       "https://api.workos.com/user_management/" + skewedClientID,
		"sub":       sub,
		"client_id": skewedClientID,
		"sid":       sid,
		"iat":       theirs.Unix(),
		"auth_time": theirs.Unix(),
		"exp":       theirs.Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "kid-skew"
	signed, err := tok.SignedString(v.priv)
	if err != nil {
		return identity.Identity{}, err
	}
	return v.real.Verify(ctx, signed)
}

// TestAForcedSignInSurvivesAnAuthKitClockOffset: an AuthKit clock three
// minutes fast or slow still re-authenticates: a forced (reauth=1) sign-in
// records a forced time and follows return_to (not the reauth_not_performed
// notice), and a portal step-up 40 minutes later is granted. Before the fix
// both were refused for either offset.
func TestAForcedSignInSurvivesAnAuthKitClockOffset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"fast", 3 * time.Minute},
		{"slow", -3 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &stepClock{t: signInEpoch()}
			v := newSkewedWorkOSVerifier(t, clock.now, tc.offset)
			h := newWorkOSHarnessOpts(t, true, nil, clock.now, func(o *api.Options) { o.Verifier = v })
			ctx := context.Background()

			hc := newBrowser(t)
			state, resp := h.startFlow(t, hc, "?reauth=1")
			if resp.StatusCode != http.StatusFound || state == "" {
				t.Fatalf("start status=%d body=%s", resp.StatusCode, readAll(resp))
			}
			clock.add(15 * time.Second)
			cb := h.callback(t, hc, newCodeWithSession("clock-carla", "session_C1"), state)
			if cb.StatusCode != http.StatusSeeOther {
				t.Fatalf("forced sign-in: status=%d body=%s, want 303", cb.StatusCode, readAll(cb))
			}
			if loc := cb.Header.Get("Location"); strings.Contains(loc, "reauth_not_performed") {
				t.Fatalf("forced sign-in with an AuthKit clock %v off landed on %q", tc.offset, loc)
			}
			bp := sessionOf(t, h, hc, clock.now())
			times, err := h.store.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID)
			if err != nil {
				t.Fatalf("BrowserSessionAuthTimes: %v", err)
			}
			if times.Forced.IsZero() {
				t.Fatalf("forced sign-in with an AuthKit clock %v off recorded no forced time: %+v", tc.offset, times)
			}
			if times.SignedIn.After(clock.now()) {
				t.Fatalf("signed_in_at %v is after the callback %v", times.SignedIn, clock.now())
			}
			if n := securityAuditCount(t, h, "portal_login_forced_not_reauthenticated"); n != 0 {
				t.Fatalf("portal_login_forced_not_reauthenticated audits = %d, want 0", n)
			}

			clock.add(40 * time.Minute)
			state, resp = h.startFlow(t, hc, "?purpose=step_up&action=deletion")
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("step-up start status=%d", resp.StatusCode)
			}
			clock.add(20 * time.Second)
			cb = h.callback(t, hc, newCodeWithSession("clock-carla", "session_C1"), state)
			if cb.StatusCode != http.StatusSeeOther {
				t.Fatalf("step-up with an AuthKit clock %v off: status=%d body=%s, want 303", tc.offset, cb.StatusCode, readAll(cb))
			}
			if n := countStepUpAuthorizations(t, h, bp.AccountID); n != 1 {
				t.Fatalf("step-up with an AuthKit clock %v off: %d authorizations, want 1", tc.offset, n)
			}
			if n := securityAuditCount(t, h, "portal_step_up_not_reauthenticated"); n != 0 {
				t.Fatalf("portal_step_up_not_reauthenticated audits = %d, want 0", n)
			}
		})
	}
}
