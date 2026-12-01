package api_test

import (
	"context"
	"strings"
	"testing"
)

// TestRelayUnknownTokenAuditIsRateBounded (review round 1, finding 8): an
// unknown put token is refused before the put rate, so its audit row must be
// rate-bounded per source (auditRowLimits), or a stream of guessed tokens
// writes a row per request.
func TestRelayUnknownTokenAuditIsRateBounded(t *testing.T) {
	h := newRelayHarness(t, nil)
	for i := 0; i < 25; i++ {
		if st, code := putFrame(t, h, "sborl_"+strings.Repeat("A", 43), []byte("x"), ""); st != 401 || code != "relay_token_invalid" {
			t.Fatalf("put %d: %d %q", i, st, code)
		}
	}
	var n int
	if err := h.store.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM security_audit_events WHERE event_type = 'relay_token_invalid'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d relay_token_invalid audit rows for 25 guesses from one source, want 1 per window", n)
	}
}
