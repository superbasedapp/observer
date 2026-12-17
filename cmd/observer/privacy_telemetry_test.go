//go:build !sbo_omit_telemetry

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// privacy_telemetry_test.go holds the usage-telemetry row's tests
// (privacy_telemetry.go); a build without the telemetry component uses the
// stand-in stub in privacy_telemetry_omit_test.go.

// stubPrivacyTelemetryOn makes the usage-telemetry row read the telemetry
// decision as on (the notice recorded, not signed in), so a table test does
// not depend on the records beside a store. TestUsageTelemetryRowFollowsTheDecision
// runs the real decision.
func stubPrivacyTelemetryOn(t *testing.T) {
	t.Helper()
	saved := privacyTelemetryDecision
	t.Cleanup(func() { privacyTelemetryDecision = saved })
	privacyTelemetryDecision = func(config.Config) telemetrygate.Decision {
		return telemetrygate.Decision{On: true, Tier: "baseline", Rule: telemetrygate.RuleOnByDefault}
	}
}

// TestUsageTelemetryRowFollowsTheDecision pins v1.49.2 FMR1-3 and node e2e
// F6: the usage-telemetry row is on only when the telemetry decision is on
// (the notice shown, the kill switch unset, a sign-in's consent), not on the
// two config keys alone, and it names what the Diagnostics tier adds and the
// gate's parts.
func TestUsageTelemetryRowFollowsTheDecision(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	saved := telemetrySignedIn
	t.Cleanup(func() { telemetrySignedIn = saved })
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }

	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "observer.db")
	row := usageTelemetryRow(cfg)
	if row.Active {
		t.Error("row active before the notice was shown")
	}
	if !strings.Contains(row.Detail, "notice") {
		t.Errorf("detail does not say it waits for the notice: %q", row.Detail)
	}
	for _, want := range []string{"one-time notice", "signed-in machine only after you consent", "lower the tier or pause it"} {
		if !strings.Contains(row.Gate, want) {
			t.Errorf("gate %q does not name %q", row.Gate, want)
		}
	}
	for _, want := range []string{"At the baseline tier it never sends", "Diagnostics (deep) tier", "command lines"} {
		if !strings.Contains(row.Detail, want) {
			t.Errorf("detail does not say %q", want)
		}
	}
	if strings.Contains(row.Detail, "compare your linked machines") {
		t.Error("detail still promises comparing linked machines (F5)")
	}

	if err := recordTelemetryNoticeShown(cfg, telemetryViaTerminal, time.Now()); err != nil {
		t.Fatal(err)
	}
	if row := usageTelemetryRow(cfg); !row.Active {
		t.Errorf("row inactive after the notice: %q", row.Detail)
	}
	t.Setenv(config.KillSwitchEnv, "off")
	if row := usageTelemetryRow(cfg); row.Active {
		t.Error("row active with the kill switch set")
	}
	t.Setenv(config.KillSwitchEnv, "")
	telemetrySignedIn = func(config.Config) (bool, error) { return true, nil }
	if row := usageTelemetryRow(cfg); row.Active {
		t.Error("row active on a signed-in machine without a recorded consent")
	}
}

// TestUsageTelemetryRowAdviceFollowsTheDashboard pins headless plan phase 1
// for the usage-telemetry row: in a build with the node dashboard its
// advice names the dashboard's switch and the rule's dashboard step beside
// the CLI step, as before; in a build without it (-tags
// sbo_omit_ui_dashboard) it names the CLI step alone.
func TestUsageTelemetryRowAdviceFollowsTheDashboard(t *testing.T) {
	saved := privacyTelemetryDecision
	t.Cleanup(func() { privacyTelemetryDecision = saved })
	cfg := config.Default()
	for _, tc := range []struct {
		rule telemetrygate.Rule
		// dashboardStep is the rule's own dashboard step ("" when the rule
		// names the switch or no dashboard place).
		dashboardStep string
	}{
		{telemetrygate.RuleNoticePending, "open the dashboard"},
		{telemetrygate.RuleSignedInNoConsent, ""},
		{telemetrygate.RuleSignInUnknown, ""},
		{telemetrygate.RuleAboveDefault, ""},
		{telemetrygate.RuleOnByDefault, ""},
	} {
		t.Run(string(tc.rule), func(t *testing.T) {
			privacyTelemetryDecision = func(config.Config) telemetrygate.Decision {
				return telemetrygate.Decision{Rule: tc.rule, Tier: "off"}
			}
			row := usageTelemetryRow(cfg)
			if want := tc.rule.Text(dashboardInBuild); !strings.Contains(row.Detail, want) {
				t.Errorf("detail does not carry the rule's words %q: %q", want, row.Detail)
			}
			if !strings.Contains(row.Detail, "`observer telemetry consent off`") {
				t.Errorf("detail lost the CLI step: %q", row.Detail)
			}
			if dashboardInBuild {
				if !strings.Contains(row.Detail, "Off with the dashboard switch (Settings, Account), `observer telemetry consent off`") {
					t.Errorf("detail lost the dashboard switch: %q", row.Detail)
				}
				if tc.dashboardStep != "" && !strings.Contains(row.Detail, tc.dashboardStep) {
					t.Errorf("detail lost %q: %q", tc.dashboardStep, row.Detail)
				}
				return
			}
			for _, p := range []string{"dashboard", "Settings, Account"} {
				if strings.Contains(row.Detail, p) {
					t.Errorf("a build without the dashboard names %q: %q", p, row.Detail)
				}
			}
		})
	}
}
