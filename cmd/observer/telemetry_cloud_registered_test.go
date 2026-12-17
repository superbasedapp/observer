//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// recordingCloudServer is a cloud telemetry server that answers the device
// lane and records every request ("METHOD /path"), for TEL-2's "nothing
// reached the network" checks.
type recordingCloudServer struct {
	mu   sync.Mutex
	reqs []string
}

func (s *recordingCloudServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func (s *recordingCloudServer) saw(req string) bool {
	for _, r := range s.seen() {
		if r == req {
			return true
		}
	}
	return false
}

func (s *recordingCloudServer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/telemetry/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"contract_version": "1.3.0", "max_tier": "baseline", "features": []string{"link"}})
		case "GET /v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n-1", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
		case "POST /v1/telemetry/exchange":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"install_id": "inst-0123456789ab", "tier": "baseline",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "telemetry_token": "tt-1",
			})
		case "POST /v1/telemetry/consent":
			_ = json.NewEncoder(w).Encode(map[string]any{"tier": "off"})
		case "POST /v1/telemetry/revoke":
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write([]byte(`{"install_id":"inst-0123456789ab"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// registeredHome is switchHome on the cloud lane at s, with the notice
// recorded, so the tier alone decides whether telemetry is on.
func registeredHome(t *testing.T, s *recordingCloudServer, tier string) config.Config {
	t.Helper()
	base := s.start(t)
	cfgPath := switchHome(t, "tier = \""+tier+"\"\nenabled = true\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", base) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	recordTelemetryNoticeForTest(t, cfg)
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	return cfg
}

// TestTelemetryConsentOffStaysLocalWhenNothingHeld (TEL-2): withdrawing on a
// machine the server holds no record for, or with the kill switch on, makes
// no request (it would create the record the person refuses); on a machine
// the server holds a record for, it tells the server.
func TestTelemetryConsentOffStaysLocalWhenNothingHeld(t *testing.T) {
	for _, tc := range []struct {
		name       string
		registered bool
		kill       bool
		wantServer bool
		wantWarn   string
	}{
		{name: "never registered", registered: false},
		{name: "never registered, kill switch", registered: false, kill: true},
		{name: "registered", registered: true, wantServer: true},
		{name: "registered, kill switch", registered: true, kill: true, wantWarn: "kill switch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &recordingCloudServer{}
			cfg := registeredHome(t, s, "baseline")
			if tc.registered {
				markTelemetryCloudRegistered(cfg, time.Now())
			}
			if tc.kill {
				t.Setenv(config.KillSwitchEnv, "off")
			}
			res, err := applyTelemetryConsentChange("off", telemetryViaConsent)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.saw("POST /v1/telemetry/consent"); got != tc.wantServer {
				t.Errorf("server told: %v, want %v (requests %v)", got, tc.wantServer, s.seen())
			}
			if !tc.wantServer && len(s.seen()) != 0 {
				t.Errorf("requests with nothing to tell: %v", s.seen())
			}
			warn := strings.Join(res.Warnings, " ")
			if tc.wantWarn == "" && warn != "" || tc.wantWarn != "" && !strings.Contains(warn, tc.wantWarn) {
				t.Errorf("warnings %q, want %q", warn, tc.wantWarn)
			}
			if got := readTelemetryConsentReceipt(cfg).Tier; got != "off" {
				t.Errorf("consent receipt %q, want off", got)
			}
		})
	}
}

// TestTelemetryOwnActionsHonourKillSwitchAndRecord (TEL-2): data, delete
// and leave never create a server record and stop under the kill switch;
// the one exception is deleting a record the server holds.
func TestTelemetryOwnActionsHonourKillSwitchAndRecord(t *testing.T) {
	ctx := context.Background()

	t.Run("off and never registered: nothing held, no request", func(t *testing.T) {
		s := &recordingCloudServer{}
		cfg := registeredHome(t, s, "off")
		if _, err := telemetryOwnData(ctx, false); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("data: %v", err)
		}
		if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("delete: %v", err)
		}
		if _, err := telemetryLinkLeave(ctx, cfg); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("leave: %v", err)
		}
		if got := s.seen(); len(got) != 0 {
			t.Errorf("requests: %v", got)
		}
	})

	t.Run("kill switch: no request except deleting a held record", func(t *testing.T) {
		s := &recordingCloudServer{}
		cfg := registeredHome(t, s, "baseline")
		markTelemetryCloudRegistered(cfg, time.Now())
		t.Setenv(config.KillSwitchEnv, "off")
		if _, err := telemetryOwnData(ctx, false); !errors.Is(err, errTelemetryKillSwitch) {
			t.Errorf("data: %v", err)
		}
		if _, err := telemetryLinkLeave(ctx, cfg); !errors.Is(err, errTelemetryKillSwitch) {
			t.Errorf("leave: %v", err)
		}
		if got := s.seen(); len(got) != 0 {
			t.Fatalf("requests before the delete: %v", got)
		}
		if _, stillOn, err := telemetryOwnDelete(ctx); err != nil || stillOn {
			t.Fatalf("delete: still on %v, %v", stillOn, err)
		}
		if !s.saw("DELETE /v1/telemetry/me") {
			t.Errorf("delete did not reach the server: %v", s.seen())
		}
		if telemetryCloudRegistered(cfg) {
			t.Error("the record is still marked held after the delete")
		}
		// Nothing is held now: a second delete is local.
		n := len(s.seen())
		if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("second delete: %v", err)
		}
		if len(s.seen()) != n {
			t.Errorf("the second delete made a request: %v", s.seen()[n:])
		}
	})

	t.Run("on and never registered: nothing held, no request (M4)", func(t *testing.T) {
		s := &recordingCloudServer{}
		cfg := registeredHome(t, s, "baseline")
		if _, err := telemetryOwnData(ctx, false); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("data: %v", err)
		}
		if _, err := telemetryLinkLeave(ctx, cfg); !errors.Is(err, errTelemetryNothingHeld) {
			t.Errorf("leave: %v", err)
		}
		if got := s.seen(); len(got) != 0 {
			t.Errorf("requests: %v", got)
		}
	})

	t.Run("on and registered: a data read reaches the server", func(t *testing.T) {
		s := &recordingCloudServer{}
		cfg := registeredHome(t, s, "baseline")
		markTelemetryCloudRegistered(cfg, time.Now())
		if _, err := telemetryOwnData(ctx, false); err != nil {
			t.Fatal(err)
		}
		if len(s.seen()) == 0 || !telemetryCloudRegistered(cfg) {
			t.Errorf("requests %v, registered %v", s.seen(), telemetryCloudRegistered(cfg))
		}
	})
}

// TestTelemetryResetIDSkipsRevokeWhenNothingHeld (TEL-2): reset-id revokes
// server-side only a record the server holds, and never under the kill
// switch; the device key is replaced either way.
func TestTelemetryResetIDSkipsRevokeWhenNothingHeld(t *testing.T) {
	for _, tc := range []struct {
		name       string
		registered bool
		kill       bool
		wantRevoke bool
	}{
		{name: "never registered"},
		{name: "registered, kill switch", registered: true, kill: true},
		{name: "registered", registered: true, wantRevoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &recordingCloudServer{}
			cfg := registeredHome(t, s, "baseline")
			if tc.registered {
				markTelemetryCloudRegistered(cfg, time.Now())
			}
			if tc.kill {
				t.Setenv(config.KillSwitchEnv, "off")
			}
			if _, err := telemetryResetID(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			if got := s.saw("POST /v1/telemetry/revoke"); got != tc.wantRevoke {
				t.Errorf("revoke sent %v, want %v (requests %v)", got, tc.wantRevoke, s.seen())
			}
			if !tc.wantRevoke && len(s.seen()) != 0 {
				t.Errorf("requests: %v", s.seen())
			}
			if telemetryCloudRegistered(cfg) {
				t.Error("still marked registered after reset-id")
			}
		})
	}
}

// TestTelemetryCloudSenderMarksRegistered: the sender's first exchange
// creates the server's record, so it records the machine as registered and a
// later `consent off` tells the server.
func TestTelemetryCloudSenderMarksRegistered(t *testing.T) {
	s := &recordingCloudServer{}
	cfg := registeredHome(t, s, "baseline")
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
	sender, err := newCloudSender(cfg, func() string { return contract.TierBaseline }, c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if telemetryCloudRegistered(cfg) {
		t.Fatal("registered before any exchange")
	}
	if err := sender.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !s.saw("POST /v1/telemetry/exchange") || !telemetryCloudRegistered(cfg) {
		t.Errorf("exchange %v, registered %v", s.seen(), telemetryCloudRegistered(cfg))
	}
}

// TestTelemetryConsentRaiseMovesTheWatermark: the consent act itself moves
// the watermark on a raise (error to baseline here, which needs no server
// step), so the higher tier starts from the consent even before the daemon
// sees it (TEL-S10 ruling).
func TestTelemetryConsentRaiseMovesTheWatermark(t *testing.T) {
	s := &recordingCloudServer{}
	cfg := registeredHome(t, s, "error")
	t0 := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	telemetryMarkPermitted(cfg, t0, "error")
	if _, err := applyTelemetryConsentChange("baseline", telemetryViaConsent); err != nil {
		t.Fatal(err)
	}
	if from, permitted, ok := readTelemetryWatermark(cfg); !ok || permitted || !from.After(t0) {
		t.Fatalf("after the raise: record %v permitted %v ok %v; want a not-permitted record after %v", from, permitted, ok, t0)
	}
}
