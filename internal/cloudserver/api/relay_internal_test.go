package api

import (
	"context"
	"testing"
	"time"
)

// TestRelayPutLimiterFailsClosed (lane CCP-INT finding D8): a server with no
// rate-limit backend never serves a relay put unmetered; the put's limiter is
// the fail-closed sentinel, which refuses (the route answers 503).
func TestRelayPutLimiterFailsClosed(t *testing.T) {
	for _, s := range []*Server{{}, {rl: &rateLimiters{}}, {rl: &rateLimiters{ip: &rateLimitDimension{}}}} {
		ok, _, err := s.relayPutLimiter().AllowRateLimit(context.Background(), relayPutBucket, "inbox", 60, time.Minute)
		if err == nil || ok {
			t.Fatalf("no backend: ok=%v err=%v, want a refusal", ok, err)
		}
	}
}
