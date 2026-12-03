package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/connectflow"
)

// TestRenewRefusalsCoverEveryVerdict keeps renewRefusalAnswers in step with
// connectflow's refusing verdicts: each has exactly one answer, a 4xx, and a
// code distinct from the authenticated surface's "unauthorized" (so the
// node's self-heal never mistakes a refused renewal for a token to renew).
func TestRenewRefusalsCoverEveryVerdict(t *testing.T) {
	refusing := []connectflow.RenewVerdict{
		connectflow.RenewAccountClosed, connectflow.RenewAccountSuspended, connectflow.RenewDeviceRevoked,
		connectflow.RenewAlreadyRenewed, connectflow.RenewSignInRevoked, connectflow.RenewNotOffered,
		connectflow.RenewIdleExpired,
	}
	seen := map[connectflow.RenewVerdict]int{}
	for _, a := range renewRefusalAnswers {
		seen[a.verdict]++
		if a.verdict.Grants() {
			t.Errorf("granting verdict %q has a refusal answer", a.verdict)
		}
		if a.status < 400 || a.status >= 500 || a.status == http.StatusUnauthorized {
			t.Errorf("verdict %q answers %d", a.verdict, a.status)
		}
		if string(a.verdict) == "unauthorized" || a.message == "" {
			t.Errorf("verdict %q: code or message", a.verdict)
		}
	}
	for _, v := range refusing {
		if seen[v] != 1 {
			t.Errorf("verdict %q has %d answers, want 1", v, seen[v])
		}
	}
}

// TestRenewIdleLimitIsBounded: zero is the default, and an over-long limit
// is clamped to the ruled maximum.
func TestRenewIdleLimitIsBounded(t *testing.T) {
	for _, c := range []struct{ in, want time.Duration }{
		{0, connectflow.DefaultRenewIdle},
		{-time.Hour, connectflow.DefaultRenewIdle},
		{48 * time.Hour, 48 * time.Hour},
		{connectflow.MaxRenewIdle + time.Hour, connectflow.MaxRenewIdle},
	} {
		s := &Server{renewIdle: c.in}
		if got := s.renewIdleLimit(); got != c.want {
			t.Errorf("renewIdleLimit(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	var r exchangeResponse
	(&Server{renewOff: true}).renewTerms(&r)
	if r.Renewable || r.RenewIdleSeconds != 0 {
		t.Errorf("renewal off still advertises terms: %+v", r)
	}
}
