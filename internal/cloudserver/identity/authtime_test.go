package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// authtime_test.go: the access token's auth_time claim (RV2-AU-1, STEPUP-3).
// WorkOS stamps the Unix time of the person's most recent ACTIVE
// authentication and does not advance it on a refresh, so it is what the
// portal records as the sign-in time. Each case is a real RS256 token signed
// by a key the verifier fetches from a mock JWKS.
func TestWorkOSVerifierReadsAuthTime(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	js := newJWKSServer(t, map[string]*rsa.PublicKey{"kid-1": &priv.PublicKey})
	now := time.Unix(1_800_000_000, 0).UTC()
	v := newVerifier(t, js.srv.URL, now)

	cases := []struct {
		name        string
		authTime    any // nil: claim absent
		iat         any // nil: baseClaims' iat (a minute ago)
		wantAt      time.Time
		wantClamped bool
		wantClaim   string
		wantOffset  time.Duration // checked when non-zero
	}{
		// AuthKit answered from its own session: the token is minted now, but
		// the person last typed two hours ago.
		{"silent reuse carries the old time", now.Add(-2 * time.Hour).Unix(), nil, now.Add(-2 * time.Hour), false, AuthTimePresent, 0},
		// A forced (prompt=login) sign-in: the person typed just now.
		{"forced sign-in carries a new time", now.Add(-3 * time.Second).Unix(), nil, now.Add(-3 * time.Second), false, AuthTimePresent, 0},
		{"exactly now", now.Unix(), nil, now, false, AuthTimePresent, 0},
		// A clock a little ahead of ours is clamped: never fresher than now.
		{"a little ahead is clamped to now", now.Add(30 * time.Second).Unix(), now.Add(30 * time.Second).Unix(), now, true, AuthTimeClamped, 30 * time.Second},
		{"exactly the skew ahead is clamped", now.Add(AuthTimeSkew).Unix(), now.Add(AuthTimeSkew).Unix(), now, true, AuthTimeClamped, AuthTimeSkew},
		{"ahead of a token with no iat, within the skew", now.Add(AuthTimeSkew).Unix(), "none", now, true, AuthTimeClamped, 0},
		{"ahead of a token with no iat, beyond the skew", now.Add(AuthTimeSkew + time.Second).Unix(), "none", time.Time{}, false, AuthTimeImplausible, 0},
		// v1.49.0 r5 SF1: the provider's clock runs fast. Its token is minted
		// at its iat, ahead of our clock, and a forced sign-in's auth_time
		// is that iat. Judged against the token's own iat the time is
		// believed, and the lead is taken off: the sign-in is now on our
		// clock, never implausible (which locked out every forced sign-in).
		{"a fast provider clock: forced sign-in", now.Add(3 * time.Minute).Unix(), now.Add(3 * time.Minute).Unix(), now, true, AuthTimeClamped, 3 * time.Minute},
		{"a fast provider clock: within the skew of iat", now.Add(3*time.Minute + 30*time.Second).Unix(), now.Add(3 * time.Minute).Unix(), now, true, AuthTimeClamped, 3 * time.Minute},
		{"a fast provider clock: silent reuse an hour ago", now.Add(3*time.Minute - time.Hour).Unix(), now.Add(3 * time.Minute).Unix(), now.Add(-time.Hour), false, AuthTimePresent, 3 * time.Minute},
		{"a fast provider clock at the cap", now.Add(MaxProviderClockOffset).Unix(), now.Add(MaxProviderClockOffset).Unix(), now, true, AuthTimeClamped, MaxProviderClockOffset},
		// The lead is capped: a provider clock more than
		// MaxProviderClockOffset fast is not corrected for, and an auth_time
		// more than MaxAuthTimeSkew ahead of ours is never believed.
		{"a provider clock beyond the cap", now.Add(MaxAuthTimeSkew + time.Second).Unix(), now.Add(MaxAuthTimeSkew + time.Second).Unix(), time.Time{}, false, AuthTimeImplausible, MaxProviderClockOffset},
		{"an iat far ahead does not widen the cap", now.Add(30 * time.Minute).Unix(), now.Add(30 * time.Minute).Unix(), time.Time{}, false, AuthTimeImplausible, MaxProviderClockOffset},
		// A provider clock behind ours is reported, never added to the time.
		{"a slow provider clock", now.Add(-2*time.Minute - 5*time.Second).Unix(), now.Add(-2 * time.Minute).Unix(), now.Add(-2*time.Minute - 5*time.Second), false, AuthTimePresent, -2 * time.Minute},
		// Further ahead than the skew past iat is not believable: a clamp
		// would read it as "just authenticated" (S1).
		{"beyond the skew past iat is implausible", now.Add(AuthTimeSkew + time.Second).Unix(), now.Unix(), time.Time{}, false, AuthTimeImplausible, 0},
		{"ten minutes ahead is implausible", now.Add(10 * time.Minute).Unix(), nil, time.Time{}, false, AuthTimeImplausible, 0},
		// Milliseconds read as seconds land tens of thousands of years ahead.
		{"milliseconds are implausible", int64(1_800_000_000_000), nil, time.Time{}, false, AuthTimeImplausible, 0},
		{"a huge float is implausible", float64(9e18), nil, time.Time{}, false, AuthTimeImplausible, 0},
		// Authenticated after the token was minted: not believable either,
		// even when it is not ahead of our clock.
		{"after iat beyond the skew is implausible", now.Add(-time.Minute).Unix(), now.Add(-time.Hour).Unix(), time.Time{}, false, AuthTimeImplausible, 0},
		{"after iat within the skew counts", now.Add(-time.Hour + 30*time.Second).Unix(), now.Add(-time.Hour).Unix(), now.Add(-time.Hour + 30*time.Second), false, AuthTimePresent, 0},
		{"absent", nil, nil, time.Time{}, false, AuthTimeAbsent, 0},
		{"zero is absent", int64(0), nil, time.Time{}, false, AuthTimeAbsent, 0},
		{"negative is absent", int64(-5), nil, time.Time{}, false, AuthTimeAbsent, 0},
		{"a string is absent", "1799999000", nil, time.Time{}, false, AuthTimeAbsent, 0},
		{"a JSON number", json.Number("1799990000"), nil, time.Unix(1_799_990_000, 0).UTC(), false, AuthTimePresent, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseClaims(now)
			if tc.authTime != nil {
				claims["auth_time"] = tc.authTime
			}
			if tc.iat == "none" {
				delete(claims, "iat")
			} else if tc.iat != nil {
				claims["iat"] = tc.iat
			}
			id, err := v.Verify(context.Background(), mintToken(t, priv, "kid-1", "RS256", claims))
			if err != nil {
				t.Fatalf("Verify: %v (auth_time never fails validation)", err)
			}
			if id.AuthTimeImplausible != (tc.wantClaim == AuthTimeImplausible) {
				t.Fatalf("AuthTimeImplausible = %v, want claim %q", id.AuthTimeImplausible, tc.wantClaim)
			}
			if !id.AuthTime.Equal(tc.wantAt) || id.AuthTimeClamped != tc.wantClamped {
				t.Fatalf("AuthTime = %v clamped=%v, want %v clamped=%v", id.AuthTime, id.AuthTimeClamped, tc.wantAt, tc.wantClamped)
			}
			if got := id.AuthTimeClaim(); got != tc.wantClaim {
				t.Fatalf("AuthTimeClaim = %q, want %q", got, tc.wantClaim)
			}
			if tc.wantOffset != 0 && id.ProviderClockOffset != tc.wantOffset {
				t.Fatalf("ProviderClockOffset = %v, want %v", id.ProviderClockOffset, tc.wantOffset)
			}
		})
	}
}

// The dev-auth stub carries no auth_time (the portal's forced dev login
// stamps its own time).
func TestDevAuthHasNoAuthTime(t *testing.T) {
	id, err := NewDevAuth().Verify(context.Background(), "dev:alice")
	if err != nil || !id.AuthTime.IsZero() || id.AuthTimeClaim() != AuthTimeAbsent {
		t.Fatalf("dev identity = %+v, %v", id, err)
	}
}

// TestWorkOSVerifierNbfLeeway (v1.49.0 r6 nit): nbf had no leeway, so a token
// from an AuthKit clock running a few minutes fast that carries nbf (stamped
// at its iat) was refused as not yet valid before the r5 SF1 lead correction
// could read its auth_time. nbf may now be ahead of our clock by up to
// MaxProviderClockOffset, the lead the auth_time reading allows; further
// ahead is still refused (TestS10_VerifierRejectsFutureNbf).
func TestWorkOSVerifierNbfLeeway(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	js := newJWKSServer(t, map[string]*rsa.PublicKey{"kid-1": &priv.PublicKey})
	now := time.Unix(1_800_000_000, 0).UTC()
	v := newVerifier(t, js.srv.URL, now)
	for _, tc := range []struct {
		name   string
		theirs time.Time // the provider clock's now: iat, nbf and auth_time
		ok     bool
	}{
		{"a provider clock 3m fast", now.Add(3 * time.Minute), true},
		{"a provider clock at the cap", now.Add(MaxProviderClockOffset), true},
		{"a provider clock beyond the cap", now.Add(MaxProviderClockOffset + time.Second), false},
		{"a provider clock 3m slow", now.Add(-3 * time.Minute), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseClaims(now)
			claims["iat"] = tc.theirs.Unix()
			claims["nbf"] = tc.theirs.Unix()
			claims["auth_time"] = tc.theirs.Unix()
			id, err := v.Verify(context.Background(), mintToken(t, priv, "kid-1", "RS256", claims))
			if !tc.ok {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("Verify = %v, want ErrInvalidToken (not yet valid)", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if id.AuthTimeImplausible || id.AuthTime.IsZero() || id.AuthTime.After(now) {
				t.Fatalf("a forced sign-in on a provider clock %v off: AuthTime %v implausible=%v, want a believed time on our clock",
					tc.theirs.Sub(now), id.AuthTime, id.AuthTimeImplausible)
			}
		})
	}
}
