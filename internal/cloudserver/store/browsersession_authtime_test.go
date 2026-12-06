package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// browsersession_authtime_test.go: the portal session's sign-in times (cloud
// 0083 and 0166; the platform OIDC issuer's auth_time). Every interactive
// sign-in records when the person last authenticated (SignedIn; decided from
// AuthKit's session id, signInTimeRules); only a FORCED one also records the
// forced-authentication time (Forced), which alone satisfies a demand for a
// fresh sign-in; nothing that reuses the session moves either.
// Postgres-backed (cloudtestpg; SKIPPED loudly without SBCI_TEST_PG_DSN).

func TestBrowserSessionAuthTime(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name string
		opts []store.PortalLoginOption
		want store.SessionAuthTimes
	}{
		// An ordinary sign-in with no AuthKit session id may have been
		// answered from AuthKit's own session: no time (STEPUP-3).
		{"ordinary sign-in, no provider session: no time", nil, store.SessionAuthTimes{}},
		// One that brings an AuthKit session never seen before, without the
		// provider's auth_time, is unknown too (S4, lead decision): AuthKit
		// may have answered from a session it held before this browser ever
		// reached us, so "now" is not known to be when anyone typed.
		{
			"ordinary sign-in, new provider session, no auth_time: no time",
			[]store.PortalLoginOption{store.WithProviderSession("session_new")},
			store.SessionAuthTimes{},
		},
		// With the provider's auth_time, that time is what is recorded.
		{
			"ordinary sign-in, new provider session, auth_time: that time",
			[]store.PortalLoginOption{store.WithProviderSession("session_new_at"), store.WithProviderAuthTime(now.Add(-5 * time.Minute))},
			store.SessionAuthTimes{SignedIn: now.Add(-5 * time.Minute)},
		},
		{"fresh authentication: both times", []store.PortalLoginOption{store.WithFreshAuthentication()}, store.SessionAuthTimes{SignedIn: now, Forced: now}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub := fmt.Sprintf("authtime-%d", subjCounter.Add(1))
			sess, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, now, tc.opts...)
			if err != nil {
				t.Fatalf("PortalLogin: %v", err)
			}
			bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, now)
			if err != nil || !bp.Valid {
				t.Fatalf("introspect: valid=%v err=%v", bp.Valid, err)
			}
			got, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID)
			if err != nil || !got.SignedIn.Equal(tc.want.SignedIn) || !got.Forced.Equal(tc.want.Forced) {
				t.Fatalf("BrowserSessionAuthTimes = %+v, %v; want %+v", got, err, tc.want)
			}

			// Reusing the session does not move it: a later introspection
			// that rolls the idle boundary, and a CSRF rotation.
			later := now.Add(20 * time.Minute)
			if bp2, err := s.IntrospectBrowserSession(ctx, sess.RawSession, later); err != nil || !bp2.Valid {
				t.Fatalf("later introspect: valid=%v err=%v", bp2.Valid, err)
			}
			if _, err := s.RotateBrowserCSRF(ctx, bp.AccountID, sess.RawSession, later); err != nil {
				t.Fatalf("RotateBrowserCSRF: %v", err)
			}
			if got, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID); err != nil ||
				!got.SignedIn.Equal(tc.want.SignedIn) || !got.Forced.Equal(tc.want.Forced) {
				t.Fatalf("after reuse = %+v, %v; want %+v unchanged", got, err, tc.want)
			}

			// Revoked: not found, whatever it recorded.
			if err := s.RevokeBrowserSession(ctx, bp.AccountID, sess.RawSession, later); err != nil {
				t.Fatalf("RevokeBrowserSession: %v", err)
			}
			if _, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("revoked session err = %v, want ErrNotFound", err)
			}
		})
	}

	// An unknown session id, and another account's session, are not found.
	sess, err := s.PortalLogin(ctx, "dev", fmt.Sprintf("authtime-other-%d", subjCounter.Add(1)), 24*time.Hour, now,
		store.WithFreshAuthentication())
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, now)
	if err != nil || !bp.Valid {
		t.Fatalf("introspect: valid=%v err=%v", bp.Valid, err)
	}
	if _, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown session err = %v, want ErrNotFound", err)
	}
	other, err := s.PortalLogin(ctx, "dev", fmt.Sprintf("authtime-stranger-%d", subjCounter.Add(1)), 24*time.Hour, now)
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	if _, err := s.BrowserSessionAuthTimes(ctx, other.AccountID, bp.SessionID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another account's session err = %v, want ErrNotFound (row-level security)", err)
	}
}

// TestBrowserSessionProviderSession: the identity provider's session id the
// sign-in recorded comes back for sign-out (cloud 0166, PORTAL-LOGOUT-1); a
// malformed one records nothing; another account cannot read it.
func TestBrowserSessionProviderSession(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	cases := []struct {
		name string
		sid  string
		want string
	}{
		{"none recorded", "", ""},
		{"a WorkOS session id", "session_01JABCDEF", "session_01JABCDEF"},
		{"control characters are refused", "bad\nsid", ""},
		{"too long is refused", strings.Repeat("s", 129), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess, err := s.PortalLogin(ctx, "dev", fmt.Sprintf("provsess-%d", subjCounter.Add(1)), 24*time.Hour, now,
				store.WithProviderSession(tc.sid))
			if err != nil {
				t.Fatalf("PortalLogin: %v", err)
			}
			bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, now)
			if err != nil || !bp.Valid {
				t.Fatalf("introspect: valid=%v err=%v", bp.Valid, err)
			}
			got, err := s.BrowserSessionProviderSession(ctx, bp.AccountID, bp.SessionID)
			if err != nil || got != tc.want {
				t.Fatalf("BrowserSessionProviderSession = %q, %v; want %q", got, err, tc.want)
			}
			other, err := s.PortalLogin(ctx, "dev", fmt.Sprintf("provsess-other-%d", subjCounter.Add(1)), 24*time.Hour, now)
			if err != nil {
				t.Fatalf("PortalLogin: %v", err)
			}
			if _, err := s.BrowserSessionProviderSession(ctx, other.AccountID, bp.SessionID); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("another account read the session: err = %v, want ErrNotFound", err)
			}
			if err := s.RevokeBrowserSession(ctx, bp.AccountID, sess.RawSession, now); err != nil {
				t.Fatalf("RevokeBrowserSession: %v", err)
			}
			if _, err := s.BrowserSessionProviderSession(ctx, bp.AccountID, bp.SessionID); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("revoked session err = %v, want ErrNotFound", err)
			}
		})
	}
}

// TestAuthTransactionForceReauthRoundTrip: whether the AuthKit start forced a
// fresh authentication is recorded server-side and comes back at the callback.
func TestAuthTransactionForceReauthRoundTrip(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now()
	for _, force := range []bool{false, true} {
		stateHash := hashOf(fmt.Sprintf("state-force-%v", force))
		in := loginTxn(stateHash, now)
		in.ForceReauth = force
		if _, err := s.CreateAuthTransaction(ctx, in); err != nil {
			t.Fatalf("CreateAuthTransaction(force=%v): %v", force, err)
		}
		txn, err := s.ConsumeAuthTransaction(ctx, stateHash, now)
		if err != nil {
			t.Fatalf("ConsumeAuthTransaction(force=%v): %v", force, err)
		}
		if txn.ForceReauth != force {
			t.Errorf("ForceReauth = %v, want %v", txn.ForceReauth, force)
		}
	}
}

// TestPortalLoginReusedProviderSessionKeepsItsTime (STEPUP-3, the v1.49.0
// review blocker): a sign-in bringing an AuthKit session id an earlier session
// of the same account recorded (revoked or not) is AuthKit answering from its
// own session, so it inherits the earlier time. A portal step-up moves the
// session's sign-in time (RV2-AU-6) and records its session id additively
// (RV2-AU-3): a silent reuse of the step-up's session inherits the step-up's
// time, and of the session it replaced, that session's own time.
func TestPortalLoginReusedProviderSessionKeepsItsTime(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	sub := fmt.Sprintf("reuse-%d", subjCounter.Add(1))
	introspect := func(raw string, at time.Time) store.BrowserPrincipal {
		t.Helper()
		bp, err := s.IntrospectBrowserSession(ctx, raw, at)
		if err != nil || !bp.Valid {
			t.Fatalf("introspect: valid=%v err=%v", bp.Valid, err)
		}
		return bp
	}
	timesOf := func(raw string, at time.Time) store.SessionAuthTimes {
		t.Helper()
		bp := introspect(raw, at)
		got, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID)
		if err != nil {
			t.Fatalf("BrowserSessionAuthTimes: %v", err)
		}
		return got
	}
	login := func(at time.Time, opts ...store.PortalLoginOption) store.PortalSession {
		t.Helper()
		sess, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, at, opts...)
		if err != nil {
			t.Fatalf("PortalLogin: %v", err)
		}
		return sess
	}

	// The first sign-in carries AuthKit's auth_time (an unseen session id
	// alone records no time since S4).
	first := login(t0, store.WithProviderSession("session_A"), store.WithProviderAuthTime(t0))
	if err := s.RevokeBrowserSession(ctx, first.AccountID, first.RawSession, t0); err != nil {
		t.Fatalf("RevokeBrowserSession: %v", err)
	}
	t1 := t0.Add(2 * time.Hour)
	second := login(t1, store.WithProviderSession("session_A"))
	if got := timesOf(second.RawSession, t1); !got.SignedIn.Equal(t0) || !got.Forced.IsZero() {
		t.Fatalf("silent reuse = %+v, want SignedIn %v and not forced", got, t0)
	}

	// A portal step-up on the second session brings session_B: the sign-in
	// time moves to the step-up (RV2-AU-6), the forced time does not.
	bp := introspect(second.RawSession, t1)
	tS := t1.Add(10 * time.Minute)
	if err := s.RecordStepUpSignIn(ctx, bp.AccountID, bp.SessionID, "session_B", tS); err != nil {
		t.Fatalf("RecordStepUpSignIn: %v", err)
	}
	if sid, err := s.BrowserSessionProviderSession(ctx, bp.AccountID, bp.SessionID); err != nil || sid != "session_B" {
		t.Fatalf("provider session after step-up = %q, %v; want session_B", sid, err)
	}
	if got := timesOf(second.RawSession, tS); !got.SignedIn.Equal(tS) || !got.Forced.IsZero() {
		t.Fatalf("after step-up = %+v, want SignedIn %v and not forced", got, tS)
	}
	t2 := tS.Add(time.Hour)
	if got := timesOf(login(t2, store.WithProviderSession("session_B")).RawSession, t2); !got.SignedIn.Equal(tS) {
		t.Fatalf("silent reuse of the step-up's session = %+v, want SignedIn %v", got, tS)
	}
	// The session the step-up replaced keeps its own time, not the step-up's.
	if got := timesOf(login(t2, store.WithProviderSession("session_A")).RawSession, t2); !got.SignedIn.Equal(t0) {
		t.Fatalf("silent reuse of the replaced session = %+v, want SignedIn %v", got, t0)
	}

	// An invalid id leaves the ids alone; the time still moves.
	tS2 := t2.Add(time.Minute)
	if err := s.RecordStepUpSignIn(ctx, bp.AccountID, bp.SessionID, "bad\nsid", tS2); err != nil {
		t.Fatalf("invalid id: %v", err)
	}
	if sid, _ := s.BrowserSessionProviderSession(ctx, bp.AccountID, bp.SessionID); sid != "session_B" {
		t.Fatalf("invalid id replaced the session id: %q", sid)
	}
	if got := timesOf(second.RawSession, tS2); !got.SignedIn.Equal(tS2) {
		t.Fatalf("invalid id: SignedIn = %v, want %v", got.SignedIn, tS2)
	}
	// Another account's session, and a revoked one, are not found.
	other, err := s.PortalLogin(ctx, "dev", fmt.Sprintf("reuse-other-%d", subjCounter.Add(1)), 24*time.Hour, t2)
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	if err := s.RecordStepUpSignIn(ctx, other.AccountID, bp.SessionID, "session_C", t2); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another account's session: err = %v, want ErrNotFound", err)
	}
	if err := s.RevokeBrowserSession(ctx, second.AccountID, second.RawSession, t2); err != nil {
		t.Fatalf("RevokeBrowserSession: %v", err)
	}
	if err := s.RecordStepUpSignIn(ctx, bp.AccountID, bp.SessionID, "session_D", t2); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked session: err = %v, want ErrNotFound", err)
	}
}

// TestStepUpKeepsTheReplacedProviderSession (RV2-AU-3): the only row that
// ever recorded session_X is the one a step-up re-pointed at session_Y. A
// later silent reuse of session_X must still read as seen (its own time), not
// as a brand-new AuthKit session (now). On the 0166 code the step-up
// overwrote the id and this read as now.
func TestStepUpKeepsTheReplacedProviderSession(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	sub := fmt.Sprintf("additive-%d", subjCounter.Add(1))
	sess, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, t0, store.WithProviderSession("session_X"), store.WithProviderAuthTime(t0))
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, t0)
	if err != nil || !bp.Valid {
		t.Fatalf("introspect: %v", err)
	}
	t1 := t0.Add(30 * time.Minute)
	if err := s.RecordStepUpSignIn(ctx, bp.AccountID, bp.SessionID, "session_Y", t1); err != nil {
		t.Fatalf("RecordStepUpSignIn: %v", err)
	}
	t2 := t1.Add(3 * time.Hour)
	later, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, t2, store.WithProviderSession("session_X"))
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	lp, err := s.IntrospectBrowserSession(ctx, later.RawSession, t2)
	if err != nil || !lp.Valid {
		t.Fatalf("introspect: %v", err)
	}
	got, err := s.BrowserSessionAuthTimes(ctx, lp.AccountID, lp.SessionID)
	if err != nil || !got.SignedIn.Equal(t0) {
		t.Fatalf("silent reuse of the replaced session = %+v, %v; want SignedIn %v", got, err, t0)
	}
}

// TestPortalLoginProviderAuthTime (RV2-AU-1): the token's auth_time decides
// the sign-in time over every session id fact, clamped to the sign-in
// instant within store.ProviderAuthTimeSkew and ignored beyond it; the cut-over case (a session id never seen, an old auth_time) does
// not read as fresh.
func TestPortalLoginProviderAuthTime(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-5 * time.Hour)
	cases := []struct {
		name string
		opts []store.PortalLoginOption
		want store.SessionAuthTimes
	}{
		{"cut-over: unseen sid, old auth_time", []store.PortalLoginOption{store.WithProviderSession("cutover_sid"), store.WithProviderAuthTime(old)}, store.SessionAuthTimes{SignedIn: old}},
		{"no sid, auth_time", []store.PortalLoginOption{store.WithProviderAuthTime(old)}, store.SessionAuthTimes{SignedIn: old}},
		// Within the skew a clock a little ahead is clamped to now; beyond it
		// the claim is not believed (S1): the unseen sid then decides, and an
		// unseen sid alone is unknown (S4).
		{"auth_time a little ahead is clamped", []store.PortalLoginOption{store.WithProviderSession("future_sid"), store.WithProviderAuthTime(now.Add(30 * time.Second))}, store.SessionAuthTimes{SignedIn: now}},
		{"auth_time beyond the skew is not believed", []store.PortalLoginOption{store.WithProviderSession("far_future_sid"), store.WithProviderAuthTime(now.Add(time.Hour))}, store.SessionAuthTimes{}},
		{"forced leg with auth_time: forced stays the callback", []store.PortalLoginOption{store.WithFreshAuthentication(), store.WithProviderAuthTime(now.Add(-2 * time.Second))}, store.SessionAuthTimes{SignedIn: now.Add(-2 * time.Second), Forced: now}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub := fmt.Sprintf("providerauth-%d", subjCounter.Add(1))
			sess, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, now, tc.opts...)
			if err != nil {
				t.Fatalf("PortalLogin: %v", err)
			}
			bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, now)
			if err != nil || !bp.Valid {
				t.Fatalf("introspect: %v", err)
			}
			got, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID)
			if err != nil || !got.SignedIn.Equal(tc.want.SignedIn) || !got.Forced.Equal(tc.want.Forced) {
				t.Fatalf("BrowserSessionAuthTimes = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
	// A silent reuse with an old auth_time of a session first recorded as
	// typed now still reads old: auth_time wins over the inherit rule.
	sub := fmt.Sprintf("providerauth-%d", subjCounter.Add(1))
	if _, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, now, store.WithProviderSession("both_sid")); err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	sess, err := s.PortalLogin(ctx, "dev", sub, 24*time.Hour, now, store.WithProviderSession("both_sid"), store.WithProviderAuthTime(old))
	if err != nil {
		t.Fatalf("PortalLogin: %v", err)
	}
	bp, err := s.IntrospectBrowserSession(ctx, sess.RawSession, now)
	if err != nil || !bp.Valid {
		t.Fatalf("introspect: %v", err)
	}
	if got, err := s.BrowserSessionAuthTimes(ctx, bp.AccountID, bp.SessionID); err != nil || !got.SignedIn.Equal(old) {
		t.Fatalf("auth_time over a seen sid = %+v, %v; want %v", got, err, old)
	}
}
