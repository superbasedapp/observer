//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// TestHostedConsentRoutePersonOnly (fresh-machine run 2026-12-02): the
// dashboard's Agree is the person's decision, so the consent POST refuses one
// an AI agent's process sent (403 agent_initiated, nothing recorded), keeps
// the confirm-token rule for everyone else, and a recorded change drops the
// cached probe so New Terminal offers the row at once.
func TestHostedConsentRoutePersonOnly(t *testing.T) {
	hostedLeftoverEnv(t)
	hostedActiveForTest(t, true)
	cases := []struct {
		name      string
		initiator string
		token     bool
		wantCode  int
		wantBody  string
		wantDrop  bool
	}{
		{"agent refused", dashapi.InitiatorAgent, true, http.StatusForbidden, "agent_initiated", false},
		{"person without token", "user", false, http.StatusForbidden, "confirm token", false},
		{"person revokes", "user", true, http.StatusOK, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caller := func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) { return tc.initiator, "" }
			var h http.HandlerFunc
			for _, rt := range hostedDashboardRoutes("", caller) {
				if rt.Pattern == "POST /api/terminal/sandbox/hosted/consent" {
					h = rt.Handler
				}
			}
			if h == nil {
				t.Fatal("no consent route")
			}
			req := httptest.NewRequest(http.MethodPost, "/api/terminal/sandbox/hosted/consent", strings.NewReader(`{"provider":"e2b","revoke":true}`))
			req.Header.Set("Content-Type", "application/json")
			if tc.token {
				req.Header.Set(hostedConfirmHeader, "tok")
				req.AddCookie(&http.Cookie{Name: hostedConfirmCookie, Value: "tok"})
			}
			before := sandboxProbeGeneration()
			w := httptest.NewRecorder()
			h(w, req)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), tc.wantBody) {
				t.Fatalf("got %d %q, want %d containing %q", w.Code, w.Body.String(), tc.wantCode, tc.wantBody)
			}
			if dropped := sandboxProbeGeneration() != before; dropped != tc.wantDrop {
				t.Errorf("probe cache dropped = %v, want %v", dropped, tc.wantDrop)
			}
		})
	}
}

// TestHostedConsentCLITellsDaemon: `observer sandbox hosted consent` asks the
// running daemon to read the record again (no minute-long probe delay), and
// says so only when the daemon did not confirm.
func TestHostedConsentCLITellsDaemon(t *testing.T) {
	hostedLeftoverEnv(t)
	hostedActiveForTest(t, true)
	for _, tc := range []struct {
		outcome  string
		wantNote bool
	}{
		{sandboxLiveDaemonApplied, false},
		{sandboxLiveNoDaemon, false},
		{sandboxLiveNoAnswer, true},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			var asked []string
			old := hostedConsentApply
			hostedConsentApply = func(string) func(context.Context, string) string {
				return func(_ context.Context, backend string) string {
					asked = append(asked, backend)
					return tc.outcome
				}
			}
			t.Cleanup(func() { hostedConsentApply = old })
			cmd := newSandboxHostedCmd()
			cmd.SetArgs([]string{"consent", "e2b", "--revoke"})
			var out strings.Builder
			cmd.SetOut(&out)
			cmd.SetErr(&strings.Builder{})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if len(asked) != 1 || asked[0] != "e2b" {
				t.Errorf("daemon asked for %v, want [e2b]", asked)
			}
			if got := strings.Contains(out.String(), "restart"); got != tc.wantNote {
				t.Errorf("restart note = %v, want %v: %q", got, tc.wantNote, out.String())
			}
		})
	}
}
