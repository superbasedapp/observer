package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_notice_gate_test.go pins TEL-S1 and the signed-in rule of the
// v1.49.1 telemetry ruling: no request of any kind leaves, and nothing is
// collected, before the one-time notice is recorded as shown to a person, on
// both send paths; and a machine signed in to SuperBased Cloud sends nothing
// until a consent for the configured tier is recorded.

// countingServer answers like a reporter and counts every request, so a
// request on any route (registration, consent, config, ingest) counts.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var all, ingest atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		all.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/ingest":
			ingest.Add(1)
			_, _ = w.Write([]byte(`{"accepted":1,"last_seq":1,"duplicate":false}`))
		case "/v1/consent":
			_, _ = w.Write([]byte(`{"tier":"baseline"}`))
		case "/v1/consent/config":
			_, _ = w.Write([]byte(`{"max_tier":"deep"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &all, &ingest
}

// gateLoopConfig is a running daemon's config for these tests: baseline,
// on, sending every second to srv.
func gateLoopConfig(t *testing.T, srv *httptest.Server, reporter bool) config.Config {
	t.Helper()
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierBaseline
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	cfg.Telemetry.BatchIntervalSeconds = 1
	if reporter {
		cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	}
	return cfg
}

func waitTelemetry(cond func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond()
}

// TestTelemetryNoBatchLeavesBeforeNoticeRecorded: on a never-signed-in
// install telemetry is on by default, yet the loop sends nothing (and stages
// nothing) until the notice is recorded, on the self-hosted reporter path and
// on the cloud lane; once it is recorded, the reporter path sends.
func TestTelemetryNoBatchLeavesBeforeNoticeRecorded(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })

	for _, tc := range []struct {
		name     string
		reporter bool
	}{
		{"reporter", true},
		{"cloud lane", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := telemetryLoopTestDB(t)
			c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
			srv, all, ingest := countingServer(t)
			cfg := gateLoopConfig(t, srv, tc.reporter)
			cfgPath := telemetryLoopConfigFile(t, contract.TierBaseline)
			if got := telemetryDecision(telemetryRunningView(config.Config{Telemetry: cfg.Telemetry}, cfg)).Rule; got != telemetrygate.RuleNoticePending {
				t.Fatalf("setup: rule %s, want notice_pending", got)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = runTelemetryLoop(ctx, c, cfg, cfgPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}()
			time.Sleep(3 * time.Second) // about three cycles
			if n := all.Load(); n != 0 {
				t.Fatalf("%d requests left before the notice was recorded, want 0", n)
			}
			if n, _ := c.StagedCount(context.Background()); n != 0 {
				t.Fatalf("%d rows staged before the notice was recorded, want 0", n)
			}
			if tc.reporter {
				recordTelemetryNoticeForTest(t, cfg)
				if !waitTelemetry(func() bool { return ingest.Load() > 0 }, 8*time.Second) {
					t.Fatal("no batch after the notice was recorded")
				}
			}
			cancel()
			<-done
		})
	}
}

// TestTelemetrySignedInSendsOnlyWithConsent: a machine signed in to
// SuperBased Cloud follows the consent flow. The default (no recorded
// consent) sends nothing even with the notice recorded; a recorded consent
// for the configured tier turns it on.
func TestTelemetrySignedInSendsOnlyWithConsent(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return true, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })

	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
	srv, all, ingest := countingServer(t)
	cfg := gateLoopConfig(t, srv, true)
	recordTelemetryNoticeForTest(t, cfg)
	cfgPath := telemetryLoopConfigFile(t, contract.TierBaseline)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, cfgPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(3 * time.Second)
	if n := all.Load(); n != 0 {
		t.Fatalf("a signed-in machine without a recorded consent sent %d requests, want 0", n)
	}
	if err := writeTelemetryConsentReceipt(cfg, contract.TierBaseline, telemetryViaConsent, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !waitTelemetry(func() bool { return ingest.Load() > 0 }, 8*time.Second) {
		t.Fatal("no batch after the consent was recorded")
	}
	cancel()
	<-done
}

// TestTelemetryNoticeRoute: the dashboard reads the pending notice, and the
// banner's (or VS Code's) report records it once; a bad via is refused.
func TestTelemetryNoticeRoute(t *testing.T) {
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	routes := telemetryDashboardRoutes(nil)

	code, n := callTelemetryRoute(t, routes, "GET", "/api/telemetry/notice", "", "")
	if code != 200 || n["pending"] != true || n["recorded"] == true || !strings.Contains(n["text"].(string), "not signed in to SuperBased Cloud") {
		t.Fatalf("notice before: %d %v", code, n)
	}
	if code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/notice/shown", "application/json", `{"via":"terminal"}`); code != http.StatusBadRequest {
		t.Fatalf("via terminal over HTTP: %d %v", code, res)
	}
	code, n = callTelemetryRoute(t, routes, "POST", "/api/telemetry/notice/shown", "application/json", `{"via":"vscode"}`)
	if code != 200 || n["pending"] == true || n["recorded"] != true {
		t.Fatalf("notice after: %d %v", code, n)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if !telemetryNoticeRecorded(cfg) {
		t.Fatal("the notice was not recorded")
	}
	if d := telemetryDecision(cfg); !d.On || d.Rule != telemetrygate.RuleOnByDefault {
		t.Fatalf("decision after the notice: %+v", d)
	}
}

// TestOfferTelemetryNotice: the daemon records the notice only when it
// printed it to a terminal; a service log is not a person seeing it.
func TestOfferTelemetryNotice(t *testing.T) {
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	origTerm := telemetryNoticeIsTerminal
	t.Cleanup(func() { telemetryNoticeIsTerminal = origTerm })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, tc := range []struct {
		name     string
		terminal bool
	}{
		{"service log", false},
		{"terminal", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
			telemetryNoticeIsTerminal = func(io.Writer) bool { return tc.terminal }
			var out bytes.Buffer
			offerTelemetryNotice(cfgPath, &out, logger)
			cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
			if err != nil {
				t.Fatal(err)
			}
			if got := telemetryNoticeRecorded(cfg); got != tc.terminal {
				t.Fatalf("recorded %v, want %v", got, tc.terminal)
			}
			if tc.terminal != (out.Len() > 0) {
				t.Fatalf("printed %q", out.String())
			}
		})
	}
}

// TestTelemetryLoopStopsOnStopAnswer (TEL-S4): a 403 or 410 from ingest
// stops the loop, with no retry on a timer, until the person changes the
// consent (here: a new consent recorded); then it sends again.
func TestTelemetryLoopStopsOnStopAnswer(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	origBackoff := telemetryInitialBackoff
	telemetryInitialBackoff = 100 * time.Millisecond
	t.Cleanup(func() { telemetryInitialBackoff = origBackoff })

	for _, status := range []int{http.StatusForbidden, http.StatusGone} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var ingest atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/ingest":
					ingest.Add(1)
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"error":"stop"}`))
				case "/v1/consent":
					_, _ = w.Write([]byte(`{"tier":"baseline"}`))
				case "/v1/consent/config":
					_, _ = w.Write([]byte(`{"max_tier":"deep"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			database := telemetryLoopTestDB(t)
			c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
			cfg := gateLoopConfig(t, srv, true)
			recordTelemetryNoticeForTest(t, cfg)
			cfgPath := telemetryLoopConfigFile(t, contract.TierBaseline)

			ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = runTelemetryLoop(ctx, c, cfg, cfgPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}()
			if !waitTelemetry(func() bool { return ingest.Load() > 0 }, 6*time.Second) {
				t.Fatal("no first batch")
			}
			time.Sleep(3 * time.Second)
			if n := ingest.Load(); n != 1 {
				t.Fatalf("ingest hit %d times after a %d, want 1 (stopped)", n, status)
			}
			if err := writeTelemetryConsentReceipt(cfg, contract.TierBaseline, telemetryViaConsent, time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if !waitTelemetry(func() bool { return ingest.Load() > 1 }, 5*time.Second) {
				t.Fatal("no batch after the consent changed")
			}
			cancel()
			<-done
		})
	}
}
