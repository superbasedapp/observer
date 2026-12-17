//go:build !sbo_omit_telemetry

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// noTelemetryDaemon makes resolveDaemonHandoff find no daemon, so a test of
// `telemetry show` never reads the dashboard of a daemon running on the test
// machine.
func noTelemetryDaemon(t *testing.T) {
	t.Helper()
	saved := resolveDaemonHandoff
	t.Cleanup(func() { resolveDaemonHandoff = saved })
	resolveDaemonHandoff = func(context.Context, string) daemonTarget {
		return daemonTarget{Base: "http://127.0.0.1:1"}
	}
}

// TestTelemetryShowReportsTheRunningDaemon is v1.49.1 node e2e F2: `observer
// telemetry show` reports the running daemon's decision, read from its GET
// /api/telemetry/settings through dashCall, and never says nothing is sent
// on the strength of this shell's OBSERVER_TELEMETRY alone. A fake dashboard
// stands in for the daemon; the shell's kill switch is this test process's.
func TestTelemetryShowReportsTheRunningDaemon(t *testing.T) {
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	saved := resolveDaemonHandoff
	t.Cleanup(func() { resolveDaemonHandoff = saved })

	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/telemetry/settings" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	const daemonOn = `{"tier":"baseline","enabled":true,"active":true,"kill_switch":false,"rule":"on_by_default",` +
		`"reason":"on by default (not signed in to SuperBased Cloud); turn it off with observer telemetry consent off",` +
		`"endpoint":"https://telemetry.example.test","endpoint_source":"default","live":true}`
	const daemonKilled = `{"tier":"baseline","enabled":true,"active":false,"kill_switch":true,"rule":"kill_switch",` +
		`"reason":"off: the OBSERVER_TELEMETRY kill switch is set","endpoint":"https://telemetry.example.test",` +
		`"endpoint_source":"default","live":true}`
	const daemonConsentOff = `{"tier":"off","enabled":true,"active":false,"kill_switch":false,"rule":"tier_off",` +
		`"reason":"off: the consent tier is off","endpoint":"https://telemetry.example.test","endpoint_source":"default","live":true}`

	// Node e2e F3: the server paused telemetry; the daemon says so.
	const daemonPaused = `{"tier":"baseline","enabled":true,"active":false,"local_active":true,"effective_tier":"off",` +
		`"kill_switch":false,"rule":"paused_by_server","reason":"paused: the telemetry server is not accepting usage telemetry right now",` +
		`"server":{"checked":true,"checked_at":"2026-12-11T10:00:00Z","max_tier":"off","paused":true},` +
		`"endpoint":"https://telemetry.example.test","endpoint_source":"default","live":true}`
	// The server's ceiling lowers deep to baseline; the endpoint override
	// was refused (NODE-F12 follow-up 8).
	const daemonLimited = `{"tier":"deep","enabled":true,"active":true,"local_active":true,"effective_tier":"baseline",` +
		`"kill_switch":false,"rule":"on_by_consent","reason":"on by your consent",` +
		`"server":{"checked":true,"checked_at":"2026-12-11T10:00:00Z","max_tier":"baseline","limited":true},` +
		`"endpoint":"https://telemetry.example.test","endpoint_source":"default",` +
		`"endpoint_warning":"OBSERVER_TELEMETRY_ENDPOINT is not https; ignored","live":true}`

	cases := []struct {
		name      string
		daemon    bool // a daemon serves this database
		status    int
		body      string
		shellKill bool
		want      []string
		wantNot   []string
	}{
		{
			name: "daemon on, shell kill switch set", daemon: true, status: 200, body: daemonOn, shellKill: true,
			want: []string{
				"state:         on by default",
				"source:        the running daemon\n",
				"endpoint:      https://telemetry.example.test (default)",
				"note:          this shell sets OBSERVER_TELEMETRY, but the running daemon was started without it; restart the daemon with it set to stop sending",
			},
			wantNot: []string{"nothing is emitted or sent", "kill switch:", "Telemetry is off", "could not be read"},
		},
		{
			name: "daemon off by its kill switch, shell unset", daemon: true, status: 200, body: daemonKilled,
			want: []string{
				"state:         off: the OBSERVER_TELEMETRY kill switch is set",
				"source:        the running daemon\n",
				"kill switch:   ENGAGED in the running daemon (it was started with OBSERVER_TELEMETRY set): nothing is emitted or sent",
				"note:          the running daemon was started with OBSERVER_TELEMETRY set, but this shell does not set it",
				"Telemetry is off: OBSERVER_TELEMETRY is set.",
			},
			wantNot: []string{"this shell sets", "could not be read"},
		},
		{
			name: "daemon off by consent, shell kill switch set", daemon: true, status: 200, body: daemonConsentOff, shellKill: true,
			want: []string{
				"consent tier:  off",
				"state:         off: the consent tier is off",
				"note:          this shell sets OBSERVER_TELEMETRY, but the running daemon was started without it; it is not sending for the reason under state",
				"Telemetry is off. `observer telemetry consent baseline`",
			},
			wantNot: []string{"nothing is emitted or sent", "kill switch:", "restart the daemon with it set", "OBSERVER_TELEMETRY is set."},
		},
		{
			name: "daemon on, shell unset", daemon: true, status: 200, body: daemonOn,
			want:    []string{"state:         on by default", "source:        the running daemon\n"},
			wantNot: []string{"note:", "kill switch:", "Telemetry is off", "could not be read"},
		},
		{
			name: "daemon paused by the server", daemon: true, status: 200, body: daemonPaused,
			want: []string{
				"state:         paused: the telemetry server is not accepting usage telemetry right now",
				"server:        paused: not accepting usage telemetry now, highest tier off (asked 2026-12-11T10:00:00Z); asked again every cycle",
			},
			wantNot: []string{"sending at:", "WARN:", "Telemetry is off"},
		},
		{
			name: "daemon limited by the server, endpoint refused", daemon: true, status: 200, body: daemonLimited,
			want: []string{
				"server:        accepts up to baseline (asked 2026-12-11T10:00:00Z)",
				"sending at:    baseline (the server's ceiling)",
				"WARN:          OBSERVER_TELEMETRY_ENDPOINT is not https; ignored",
			},
			wantNot: []string{"paused"},
		},
		{
			name: "no daemon, shell kill switch set", shellKill: true,
			want: []string{
				"state:         off: the OBSERVER_TELEMETRY kill switch is set",
				"source:        this shell (the running daemon's state could not be read)",
				"kill switch:   set in this shell (OBSERVER_TELEMETRY): a daemon started from this shell sends nothing; a running daemon keeps the environment it was started with",
				"The running daemon's telemetry state could not be read (no running Observer daemon serves this database",
				"so this cannot say what is being sent.",
			},
			wantNot: []string{"nothing is emitted or sent", "ENGAGED", "Telemetry is off: OBSERVER_TELEMETRY", "source:        the running daemon\n"},
		},
		{
			name: "a daemon without the route, shell kill switch set", daemon: true, status: 404, body: `{"error":"not found"}`, shellKill: true,
			want: []string{
				"source:        this shell (the running daemon's state could not be read)",
				"could not be read (the daemon answered HTTP 404), so this cannot say what is being sent.",
			},
			wantNot: []string{"nothing is emitted or sent", "Telemetry is off: OBSERVER_TELEMETRY"},
		},
		{
			name: "a daemon answer that is not the route's, shell unset", daemon: true, status: 200, body: `{"tier":"baseline"}`,
			want:    []string{"could not be read (the daemon's answer carries no telemetry state)"},
			wantNot: []string{"source:        the running daemon\n"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body = tc.status, tc.body
			use := tc.daemon
			resolveDaemonHandoff = func(context.Context, string) daemonTarget {
				if !use {
					return daemonTarget{Base: "http://127.0.0.1:1"}
				}
				return daemonTarget{Base: srv.URL, Use: true, Listening: true}
			}
			kill := ""
			if tc.shellKill {
				kill = "off"
			}
			t.Setenv(config.KillSwitchEnv, kill)
			cmd := newTelemetryShowCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs(nil)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("show: %v", err)
			}
			got := out.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(got, w) {
					t.Errorf("output has %q:\n%s", w, got)
				}
			}
		})
	}
}

// TestTelemetryShowFallbackAdviceFollowsTheDashboard pins headless plan
// phase 1 for `telemetry show`'s own answer (the running daemon could not be
// read): its advice names the dashboard only when one serves this machine
// (noLocalDashboardReason), so not in a build without the dashboard and not
// while a daemon started with --no-dashboard runs; with no daemon running
// in a build that has the dashboard it names it, as before.
func TestTelemetryShowFallbackAdviceFollowsTheDashboard(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	saved := telemetrySignedIn
	t.Cleanup(func() { telemetrySignedIn = saved })
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	// The notice was never shown here, so the state is the notice row.
	const dashboardStep = "open the dashboard, "
	for _, tc := range []struct {
		name          string
		headlessPID   int // a daemon without a dashboard runs (0: none runs)
		wantDashboard bool
	}{
		{"no daemon running", 0, dashboardInBuild},
		{"a daemon started with --no-dashboard", 4242, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withHeadlessDaemon(t, tc.headlessPID)
			var out bytes.Buffer
			printTelemetryShow(&out, cfg, telemetrySettingsView{}, errors.New("no daemon"), false)
			got := out.String()
			if !strings.Contains(got, "state:         waiting:") {
				t.Fatalf("state is not the notice row:\n%s", got)
			}
			if !strings.Contains(got, "run observer telemetry consent with the tier you want") {
				t.Errorf("state lost the CLI step:\n%s", got)
			}
			if strings.Contains(got, dashboardStep) != tc.wantDashboard {
				t.Errorf("names the dashboard = %v, want %v:\n%s", !tc.wantDashboard, tc.wantDashboard, got)
			}
		})
	}
}
