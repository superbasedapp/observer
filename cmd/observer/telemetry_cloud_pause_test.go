//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// pausingCloudServer is a SuperBased Cloud telemetry server whose consent
// ceiling (max_tier) the test switches. It counts each kind of request.
type pausingCloudServer struct {
	mu        sync.Mutex
	ceiling   string
	asks      int  // GET /v1/telemetry/config
	authedAsk bool // a GET /v1/telemetry/config carried an Authorization header
	exchanges int
	sends     int
}

func (s *pausingCloudServer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/telemetry/config":
			s.asks++
			if r.Header.Get("Authorization") != "" {
				s.authedAsk = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"contract_version": "1.3.0", "max_tier": s.ceiling})
		case "GET /v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n-1"})
		case "POST /v1/telemetry/exchange":
			s.exchanges++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"install_id": "inst-pause", "tier": "baseline",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "telemetry_token": "tt-pause",
			})
		case "POST /v1/telemetry/consent":
			_ = json.NewEncoder(w).Encode(map[string]any{"tier": "baseline"})
		case "POST /v1/telemetry/ingest":
			s.sends++
			_ = json.NewEncoder(w).Encode(map[string]any{"batch_uuid": "b-1", "accepted": 1, "duplicate": false, "last_seq": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (s *pausingCloudServer) setCeiling(tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceiling = tier
}

func (s *pausingCloudServer) counts() (asks, exchanges, sends int, authedAsk bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asks, s.exchanges, s.sends, s.authedAsk
}

// TestRunTelemetryLoopCloudLaneResumesAfterServerPause is the cloud lane's
// twin of TestRunTelemetryLoopResumesAfterServerPause (node e2e F3, review
// of lane TELEM): while SuperBased Cloud pauses usage telemetry the
// collector's tier is off, and the lane is gated on the consent source
// before every request it makes. That source must be the person's consent
// (telemetryLiveConsent: the local decision re-read from disk), never the
// collector's tier: with the collector's tier the lane would refuse to ask
// GET /v1/telemetry/config again, and a lifted pause would never be seen.
// So while paused the loop keeps asking, without exchanging (no install is
// created) and without sending, and once the ceiling lifts it exchanges and
// sends with no restart.
func TestRunTelemetryLoopCloudLaneResumesAfterServerPause(t *testing.T) {
	t.Cleanup(telemetryServer.reset)
	s := &pausingCloudServer{ceiling: contract.TierOff}
	base := s.start(t)
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\nbatch_interval_seconds = 1\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", base) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if telemetryLoadToken(cfg) != "" {
		t.Fatal("an install token is stored: this test needs the cloud lane")
	}
	recordTelemetryNoticeForTest(t, cfg)
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })

	c := telemetry.NewCollector(telemetryStoreFor(telemetryLoopTestDB(t)), telemetry.CollectorConfig{
		Tier: contract.TierBaseline, ClientVersion: "test",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, cfgPath, logger)
	}()
	t.Cleanup(func() { cancel(); <-done })

	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Paused: the loop asks again and again, creates nothing, sends nothing.
	waitFor("the first ceiling answer", func() bool { f, _ := telemetryServer.get(); return f.Checked })
	firstAsks, _, _, _ := s.counts()
	waitFor("a second ask while paused", func() bool { asks, _, _, _ := s.counts(); return asks > firstAsks })
	if _, exchanges, sends, authed := s.counts(); exchanges != 0 || sends != 0 || authed {
		t.Fatalf("paused: %d exchanges, %d sends, authorized ask %v; want none (no install may be created while paused)", exchanges, sends, authed)
	}
	if got := c.Tier(); got != contract.TierOff {
		t.Errorf("paused: collector tier = %q, want off", got)
	}
	// The pin: the lane's consent source is the person's consent, not the
	// collector's tier, which the pause set to off.
	if got := telemetryLiveConsent(cfgPath, cfg)(); got != contract.TierBaseline {
		t.Errorf("paused: the lane's consent source says %q, want the local consent baseline (not the collector's tier %q)", got, c.Tier())
	}
	paused := telemetrySettingsFor(cfg)
	if paused.Active || !paused.LocalActive || paused.Rule != string(telemetrygate.RulePausedByServer) || !paused.Server.Paused {
		t.Errorf("paused: active %v, local_active %v, rule %q, server %+v; want off, on locally, %q, paused",
			paused.Active, paused.LocalActive, paused.Rule, paused.Server, telemetrygate.RulePausedByServer)
	}
	if telemetryCloudRegistered(cfg) {
		t.Error("paused: the machine is recorded as registered with the server")
	}

	// The server lifts the pause: exchange and send, no restart.
	s.setCeiling(contract.TierBaseline)
	waitFor("a send after the pause was lifted", func() bool { _, _, sends, _ := s.counts(); return sends > 0 })
	if _, exchanges, _, _ := s.counts(); exchanges == 0 {
		t.Error("resumed: sent without an exchange")
	}
	resumed := telemetrySettingsFor(cfg)
	if !resumed.Active || resumed.Server.Paused || resumed.EffectiveTier != contract.TierBaseline {
		t.Errorf("resumed: active %v, server %+v, effective tier %q; want on, not paused, baseline",
			resumed.Active, resumed.Server, resumed.EffectiveTier)
	}
	if got := c.Tier(); got != contract.TierBaseline {
		t.Errorf("resumed: collector tier = %q, want baseline", got)
	}
}
