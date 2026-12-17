//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// TestTelemetrySignInUnreadableFailsClosed pins fork-merge round 2, L2: when
// the cloud credential store does not open, the sign-in is unknown, never
// signed out, so an install with the notice recorded and no consent does not
// run on the default. A recorded consent still runs; a store that opens and
// holds no sign-in is the default as before.
func TestTelemetrySignInUnreadableFailsClosed(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierBaseline
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = "https://telemetry.invalid"
	recordTelemetryNoticeForTest(t, cfg)

	// The store opens and holds no sign-in: on by default (the control).
	if d := telemetryDecision(cfg); !d.On || d.Rule != telemetrygate.RuleOnByDefault {
		t.Fatalf("store opens, no sign-in: %+v, want on by default", d)
	}

	orig := telemetryOpenGateway
	telemetryOpenGateway = func(cloudgateway.Options) (*cloudgateway.Gateway, error) {
		return nil, errors.New("credential store unreadable")
	}
	t.Cleanup(func() { telemetryOpenGateway = orig })

	signedIn, err := telemetryCloudSignedIn(cfg)
	if signedIn || err == nil {
		t.Fatalf("telemetryCloudSignedIn = %v, %v; want false and the open error", signedIn, err)
	}
	d := telemetryDecision(cfg)
	if d.On || d.Rule != telemetrygate.RuleSignInUnknown {
		t.Fatalf("store does not open: %+v, want off by %s", d, telemetrygate.RuleSignInUnknown)
	}
	if telemetryShouldStart(cfg) {
		t.Fatal("telemetry would start with the sign-in unreadable and no consent")
	}
	if f := telemetryDecisionShown(cfg).Facts; !f.SignInUnknown || f.SignedIn {
		t.Fatalf("shown facts %+v, want the sign-in unknown, not signed in", f)
	}

	// A recorded consent for the tier still runs: the person chose it.
	if err := writeTelemetryConsentReceipt(cfg, contract.TierBaseline, telemetryViaConsent, time.Now()); err != nil {
		t.Fatal(err)
	}
	if d := telemetryDecision(cfg); !d.On || d.Rule != telemetrygate.RuleOnByConsent {
		t.Fatalf("store does not open, consent recorded: %+v, want on by consent", d)
	}
}
