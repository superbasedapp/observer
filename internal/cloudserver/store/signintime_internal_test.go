package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// TestSignInTimeRules pins signInTimeRules one case per row (STEPUP-3): the
// time a portal sign-in records as signed_in_at, the issuer's auth_time.
func TestSignInTimeRules(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	earlier := now.Add(-3 * time.Hour)
	cases := []struct {
		name  string
		facts signInFacts
		want  *time.Time
		rule  string
	}{
		// RV2-AU-1: the provider's auth_time wins over every sid fact.
		{"auth_time, silent reuse of a seen sid", signInFacts{providerAuthTime: earlier, providerSession: "s", sessionSeen: true, seenSignedIn: &now, now: now}, &earlier, "provider_auth_time_is_signed_in"},
		// The cut-over hole: every live AuthKit session at the roll is an
		// unseen sid, which the fallback reads as fresh; an old auth_time
		// must not.
		{"auth_time, cut-over: unseen sid with an old auth_time", signInFacts{providerAuthTime: earlier, providerSession: "s", now: now}, &earlier, "provider_auth_time_is_signed_in"},
		{"auth_time, forced leg", signInFacts{providerAuthTime: now.Add(-2 * time.Second), forced: true, now: now}, ptr(now.Add(-2 * time.Second)), "forced_provider_auth_time_on_our_clock"},
		// v1.49.0 r6 A-1: a forced leg that passed forcedLegRules records
		// the provider's statement on our clock: plus the provider clock's
		// lag, clamped to now, the lag capped at ProviderMaxClockOffset. A
		// slow AuthKit clock used to record a fresh forced sign-in minutes in
		// the past, which an organization's rail refused as before its
		// step-up started.
		{"auth_time, forced leg, provider clock 3m slow", signInFacts{providerAuthTime: now.Add(-3*time.Minute - 2*time.Second), providerClockOffset: -3 * time.Minute, forced: true, now: now}, ptr(now.Add(-2 * time.Second)), "forced_provider_auth_time_on_our_clock"},
		{"auth_time, forced leg, provider clock 3m slow, lag reaches past now: now", signInFacts{providerAuthTime: now.Add(-2 * time.Minute), providerClockOffset: -3 * time.Minute, forced: true, now: now}, &now, "forced_provider_auth_time_on_our_clock"},
		{"auth_time, forced leg, provider clock 10m slow: lag capped", signInFacts{providerAuthTime: now.Add(-6 * time.Minute), providerClockOffset: -10 * time.Minute, forced: true, now: now}, ptr(now.Add(-6*time.Minute + ProviderMaxClockOffset)), "forced_provider_auth_time_on_our_clock"},
		{"auth_time, forced leg, provider clock fast: no lag to add", signInFacts{providerAuthTime: now.Add(-5 * time.Second), providerClockOffset: 3 * time.Minute, forced: true, now: now}, ptr(now.Add(-5 * time.Second)), "forced_provider_auth_time_on_our_clock"},
		// An ordinary leg never moves the statement: its token may be a
		// silent reuse, and iat - now is not only the clock's lag.
		{"auth_time, ordinary leg, provider clock 3m slow: unmoved", signInFacts{providerAuthTime: earlier, providerClockOffset: -3 * time.Minute, providerSession: "s", now: now}, &earlier, "provider_auth_time_is_signed_in"},
		{"auth_time, no sid", signInFacts{providerAuthTime: earlier, now: now}, &earlier, "provider_auth_time_is_signed_in"},
		{"auth_time a little ahead is clamped", signInFacts{providerAuthTime: now.Add(30 * time.Second), providerSession: "s", now: now}, &now, "provider_auth_time_is_signed_in"},
		{"auth_time exactly the skew ahead is clamped", signInFacts{providerAuthTime: now.Add(ProviderAuthTimeSkew), now: now}, &now, "provider_auth_time_is_signed_in"},
		// S1: further ahead than the skew is not believable; it reads as
		// absent and the fallback decides (never "just authenticated").
		{"auth_time an hour ahead is absent: unseen sid", signInFacts{providerAuthTime: now.Add(time.Hour), providerSession: "s", now: now}, nil, "unseen_provider_session_is_unknown"},
		{"auth_time in milliseconds is absent: seen sid inherits", signInFacts{providerAuthTime: time.Unix(1_800_000_000_000, 0), providerSession: "s", sessionSeen: true, seenSignedIn: &earlier, now: now}, &earlier, "seen_provider_session_inherits"},
		{"auth_time far ahead on a forced leg: now", signInFacts{providerAuthTime: now.Add(time.Hour), forced: true, now: now}, &now, "forced_authentication_is_now"},
		{"forced, no sid", signInFacts{forced: true, now: now}, &now, "forced_authentication_is_now"},
		{"forced, seen sid", signInFacts{forced: true, providerSession: "s", sessionSeen: true, seenSignedIn: &earlier, now: now}, &now, "forced_authentication_is_now"},
		{"ordinary, no sid", signInFacts{now: now}, nil, "no_provider_session_is_unknown"},
		{"ordinary, seen sid", signInFacts{providerSession: "s", sessionSeen: true, seenSignedIn: &earlier, now: now}, &earlier, "seen_provider_session_inherits"},
		{"ordinary, seen sid with no time", signInFacts{providerSession: "s", sessionSeen: true, now: now}, nil, "seen_provider_session_inherits"},
		// Lead decision S4: an unseen sid with no auth_time is unknown.
		{"ordinary, unseen sid", signInFacts{providerSession: "s", now: now}, nil, "unseen_provider_session_is_unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rule := decideSignedInAt(tc.facts)
			if rule != tc.rule {
				t.Errorf("rule = %q, want %q", rule, tc.rule)
			}
			switch {
			case tc.want == nil && got != nil:
				t.Errorf("signed_in_at = %v, want unknown", *got)
			case tc.want != nil && (got == nil || !got.Equal(*tc.want)):
				t.Errorf("signed_in_at = %v, want %v", got, *tc.want)
			}
		})
	}
	// No row ever records a time after now.
	for _, tc := range cases {
		if got, _ := decideSignedInAt(tc.facts); got != nil && got.After(tc.facts.now) {
			t.Errorf("%s: signed_in_at %v is after now", tc.name, *got)
		}
	}
	// Every row is reachable.
	if len(cases) < len(signInTimeRules) {
		t.Fatalf("%d rules, fewer cases", len(signInTimeRules))
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		seen[tc.rule] = true
	}
	for _, r := range signInTimeRules {
		if !seen[r.name] {
			t.Errorf("rule %q has no test case", r.name)
		}
	}
}

func ptr(t time.Time) *time.Time { return &t }

// TestStepUpSignedInAt (RV2-AU-6): a completed step-up records the token's
// auth_time (clamped), else now.
func TestStepUpSignedInAt(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		authTime time.Time
		offset   time.Duration
		want     time.Time
	}{
		{"no auth_time: now", time.Time{}, 0, now},
		{"auth_time: it", now.Add(-5 * time.Second), 0, now.Add(-5 * time.Second)},
		{"auth_time a little ahead: now", now.Add(30 * time.Second), 0, now},
		// S1: beyond the skew it is not believable; the step-up's own
		// callback instant is recorded.
		{"auth_time an hour ahead: now", now.Add(time.Hour), 0, now},
		{"auth_time in milliseconds: now", time.Unix(1_800_000_000_000, 0), 0, now},
		// v1.49.0 r6 A-1: on our clock (plus the lag, clamped, capped).
		{"provider clock 3m slow: plus the lag", now.Add(-3*time.Minute - 5*time.Second), -3 * time.Minute, now.Add(-5 * time.Second)},
		{"provider clock 3m slow, past now: now", now.Add(-time.Minute), -3 * time.Minute, now},
		{"provider clock 10m slow: lag capped", now.Add(-6 * time.Minute), -10 * time.Minute, now.Add(-6*time.Minute + ProviderMaxClockOffset)},
		{"provider clock fast: unmoved", now.Add(-5 * time.Second), 3 * time.Minute, now.Add(-5 * time.Second)},
	} {
		if got := stepUpSignedInAt(tc.authTime, tc.offset, now); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestForcedLegRules pins forcedLegRules one case per row (S2a, S2b, r4 S3):
// a forced AuthKit leg re-authenticated unless the provider's own auth_time
// predates the leg's start by more than the skew or is not believable.
func TestForcedLegRules(t *testing.T) {
	started := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := started.Add(20 * time.Second)
	cases := []struct {
		name  string
		facts forcedLegFacts
		want  bool
		rule  string
	}{
		{"no auth_time", forcedLegFacts{started: started, now: now}, true, "forced_without_provider_auth_time"},
		// r4 S3: an implausible statement is not an absent one: the provider
		// said something, and it does not show a re-authentication (the org
		// rail's forced_implausible_auth_time). Whether the verifier dropped
		// it (implausible, zero time) or this package does (bound).
		{"auth_time the verifier dropped", forcedLegFacts{implausible: true, started: started, now: now}, false, "forced_implausible_auth_time"},
		{"auth_time far ahead", forcedLegFacts{providerAuthTime: now.Add(time.Hour), started: started, now: now}, false, "forced_implausible_auth_time"},
		{"auth_time in milliseconds", forcedLegFacts{providerAuthTime: time.Unix(1_800_000_000_000, 0), started: started, now: now}, false, "forced_implausible_auth_time"},
		{"auth_time just inside the skew ahead", forcedLegFacts{providerAuthTime: now.Add(ProviderAuthTimeSkew), started: started, now: now}, true, "forced_reauthenticated"},
		{"no recorded start", forcedLegFacts{providerAuthTime: started.Add(-time.Hour), now: now}, true, "forced_without_start"},
		{"auth_time an hour before the start", forcedLegFacts{providerAuthTime: started.Add(-time.Hour), started: started, now: now}, false, "forced_auth_time_before_start"},
		{"auth_time just outside the skew", forcedLegFacts{providerAuthTime: started.Add(-ProviderAuthTimeSkew - time.Second), started: started, now: now}, false, "forced_auth_time_before_start"},
		{"auth_time exactly the skew before the start", forcedLegFacts{providerAuthTime: started.Add(-ProviderAuthTimeSkew), started: started, now: now}, true, "forced_reauthenticated"},
		{"auth_time after the start", forcedLegFacts{providerAuthTime: started.Add(5 * time.Second), started: started, now: now}, true, "forced_reauthenticated"},
		// v1.49.0 r5 SF1: a provider clock behind ours stamps a fresh
		// authentication that much earlier. Its lag (the token's iat less
		// now, negated) widens the before-start bound, at most
		// ProviderMaxClockOffset; a lead never narrows or widens it (the
		// verifier already took it off the time).
		{"provider clock 3 min slow, fresh authentication", forcedLegFacts{providerAuthTime: started.Add(5*time.Second - 3*time.Minute), providerClockOffset: -3 * time.Minute, started: started, now: now}, true, "forced_reauthenticated"},
		{"provider clock 3 min slow, an old authentication", forcedLegFacts{providerAuthTime: started.Add(-ProviderAuthTimeSkew - 3*time.Minute - time.Second), providerClockOffset: -3 * time.Minute, started: started, now: now}, false, "forced_auth_time_before_start"},
		{"provider clock far slow, lag capped", forcedLegFacts{providerAuthTime: started.Add(-ProviderAuthTimeSkew - ProviderMaxClockOffset - time.Second), providerClockOffset: -time.Hour, started: started, now: now}, false, "forced_auth_time_before_start"},
		{"provider clock fast, bound unchanged", forcedLegFacts{providerAuthTime: started.Add(-ProviderAuthTimeSkew - time.Second), providerClockOffset: 3 * time.Minute, started: started, now: now}, false, "forced_auth_time_before_start"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rule := decideForcedLeg(tc.facts)
			if got != tc.want || rule != tc.rule {
				t.Errorf("= %v %q, want %v %q", got, rule, tc.want, tc.rule)
			}
			if g2, r2 := ForcedLegReauthenticated(tc.facts.providerAuthTime, tc.facts.implausible, tc.facts.providerClockOffset, tc.facts.started, tc.facts.now); g2 != got || r2 != rule {
				t.Errorf("ForcedLegReauthenticated = %v %q, want the table's %v %q", g2, r2, got, rule)
			}
		})
	}
	if len(cases) < len(forcedLegRules) {
		t.Fatalf("%d rules, fewer cases", len(forcedLegRules))
	}
}

// TestNextProviderSessions (RV2-AU-3): a step-up's session id is recorded
// additively, one entry per id, newest maxEarlierProviderSessions kept.
func TestNextProviderSessions(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	str := func(v string) *string { return &v }
	decode := func(t *testing.T, j string) []earlierProviderSession {
		t.Helper()
		var out []earlierProviderSession
		if err := json.Unmarshal([]byte(j), &out); err != nil {
			t.Fatalf("decode %q: %v", j, err)
		}
		return out
	}
	t.Run("first step-up keeps the replaced id with its time", func(t *testing.T) {
		got, err := nextProviderSessions(str("A"), &t0, []byte(`[]`), "B")
		if err != nil || got.current == nil || *got.current != "B" {
			t.Fatalf("got %+v, %v", got, err)
		}
		e := decode(t, got.earlier)
		if len(e) != 1 || e[0].SID != "A" || e[0].SignedInAt == nil || !e[0].SignedInAt.Equal(t0) {
			t.Fatalf("earlier = %+v", e)
		}
	})
	t.Run("same id: nothing changes", func(t *testing.T) {
		got, err := nextProviderSessions(str("A"), &t0, []byte(`[{"sid":"Z","signed_in_at":null}]`), "A")
		if err != nil || *got.current != "A" || len(decode(t, got.earlier)) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("empty step-up id: nothing changes", func(t *testing.T) {
		got, err := nextProviderSessions(nil, nil, nil, "")
		if err != nil || got.current != nil || got.earlier != "[]" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("no current id: the step-up's becomes current, nothing earlier", func(t *testing.T) {
		got, err := nextProviderSessions(nil, &t0, []byte(`[]`), "B")
		if err != nil || *got.current != "B" || got.earlier != "[]" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("back to an earlier id: one entry per id", func(t *testing.T) {
		got, err := nextProviderSessions(str("B"), &t0, []byte(`[{"sid":"A","signed_in_at":null}]`), "A")
		if err != nil || *got.current != "A" {
			t.Fatalf("got %+v, %v", got, err)
		}
		if e := decode(t, got.earlier); len(e) != 1 || e[0].SID != "B" {
			t.Fatalf("earlier = %+v", e)
		}
	})
	t.Run("bounded, newest kept", func(t *testing.T) {
		var list []earlierProviderSession
		for i := 0; i < maxEarlierProviderSessions; i++ {
			list = append(list, earlierProviderSession{SID: fmt.Sprintf("old%d", i)})
		}
		raw, _ := json.Marshal(list)
		got, err := nextProviderSessions(str("cur"), nil, raw, "new")
		if err != nil {
			t.Fatal(err)
		}
		e := decode(t, got.earlier)
		if len(e) != maxEarlierProviderSessions || e[0].SID != "old1" || e[len(e)-1].SID != "cur" || e[len(e)-1].SignedInAt != nil {
			t.Fatalf("earlier = %+v", e)
		}
	})
	t.Run("malformed list is an error", func(t *testing.T) {
		if _, err := nextProviderSessions(str("A"), nil, []byte(`{"x":1}`), "B"); err == nil {
			t.Fatal("want an error")
		}
	})
}
