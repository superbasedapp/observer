//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// The web twins of the other `observer telemetry` verbs (T18.3,
// telemetry_dashboard_ops.go).

func TestTelemetryOpsEnableDisable(t *testing.T) {
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	routes := telemetryDashboardRoutes(nil)
	load := func() config.Config {
		cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/disable", "application/json", `{}`)
	if code != 200 || load().Telemetry.Enabled {
		t.Fatalf("disable: %d %v, enabled %v", code, res, load().Telemetry.Enabled)
	}
	if st, _ := res["settings"].(map[string]any); st["enabled"] != false {
		t.Errorf("disable answer: %v", res)
	}
	if _, permitted, ok := readTelemetryWatermark(load()); !ok || permitted {
		t.Errorf("watermark after disable: ok=%v permitted=%v (the CLI's setTelemetryEnabled records it)", ok, permitted)
	}
	select {
	case <-telemetryWake:
	default:
		t.Error("disable did not poke the daemon's telemetry supervisor")
	}
	if code, res = callTelemetryRoute(t, routes, "POST", "/api/telemetry/enable", "application/json", `{}`); code != 200 || !load().Telemetry.Enabled {
		t.Fatalf("enable: %d %v", code, res)
	}
	if code, _ = callTelemetryRoute(t, routes, "GET", "/api/telemetry/enable", "", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET enable: %d, want 405", code)
	}
}

func TestTelemetryOpsRefuseAgentsAndNeedConfirm(t *testing.T) {
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	agent := func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return dashapi.InitiatorAgent, "s1"
	}
	writes := []string{"/api/telemetry/enable", "/api/telemetry/disable", "/api/telemetry/delete", "/api/telemetry/reset-id", "/api/telemetry/register", "/api/telemetry/nudge-scan"}
	for _, p := range writes {
		code, res := callTelemetryRoute(t, telemetryDashboardRoutes(agent), "POST", p, "application/json", `{"confirm":true,"code":"x"}`)
		if code != http.StatusForbidden || res["code"] != "agent_initiated" {
			t.Errorf("%s from an agent: %d %v", p, code, res)
		}
		if code, _ = callTelemetryRoute(t, telemetryDashboardRoutes(nil), "POST", p, "text/plain", `{}`); code != http.StatusUnsupportedMediaType {
			t.Errorf("%s as text/plain: %d", p, code)
		}
	}
	routes := telemetryDashboardRoutes(nil)
	// delete and reset-id need the confirm (the CLI's --yes); register a code.
	for p, want := range map[string]string{
		"/api/telemetry/delete":   "confirm_required",
		"/api/telemetry/reset-id": "confirm_required",
		"/api/telemetry/register": "code_required",
	} {
		if code, res := callTelemetryRoute(t, routes, "POST", p, "application/json", `{}`); code != 400 || res["code"] != want {
			t.Errorf("%s without confirm: %d %v", p, code, res)
		}
	}
	if code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/nudge-scan", "application/json", `{"days":0}`); code != 400 || res["code"] != "bad_args" {
		t.Errorf("nudge-scan days 0: %d %v", code, res)
	}
}

// TestTelemetryOpsRegisterAndReset drives register (an enrollment code) and
// reset-id against a fake self-hosted reporter: the CLI's own code runs, the
// token is stored and never returned, and neither is the code.
func TestTelemetryOpsRegisterAndReset(t *testing.T) {
	const enrollCode = "enroll-secret-1234"
	const installToken = "tok-very-secret-5678"
	var gotCode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/register" {
			http.NotFound(w, r)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotCode = body["enrollment_code"]
		_, _ = w.Write([]byte(`{"install_id":"inst-server-1","install_token":"` + installToken + `"}`))
	}))
	t.Cleanup(srv.Close)
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", srv.URL) }); err != nil {
		t.Fatal(err)
	}
	routes := telemetryDashboardRoutes(nil)
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.Handle(r.Pattern, r.Handler)
	}
	req := httptest.NewRequest("POST", "/api/telemetry/register", strings.NewReader(`{"code":"  `+enrollCode+` "}`))
	req.Header.Set("Content-Type", "application/json")
	withTelemetryConfirm(req)
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
	}
	if gotCode != enrollCode {
		t.Errorf("the reporter got code %q, want the trimmed code", gotCode)
	}
	if b := rec.Body.String(); strings.Contains(b, enrollCode) || strings.Contains(b, installToken) || !strings.Contains(b, "inst-server-1") {
		t.Errorf("register answer leaks a secret or misses the install id: %s", b)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if telemetryLoadToken(cfg) != installToken {
		t.Fatal("the install token was not stored")
	}
	// A second register is refused by the CLI's own check.
	if code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/register", "application/json", `{"code":"again"}`); code != http.StatusBadGateway || !strings.Contains(res["error"].(string), "already registered") {
		t.Errorf("second register: %d %v", code, res)
	}
	// reset-id on the reporter lane rotates the id and drops the token.
	code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/reset-id", "application/json", `{"confirm":true}`)
	if code != 200 || !strings.Contains(res["message"].(string), "install id rotated") {
		t.Fatalf("reset-id: %d %v", code, res)
	}
	if _, err := os.Stat(telemetryTokenPath(cfg)); !os.IsNotExist(err) {
		t.Errorf("token after reset-id: %v, want removed", err)
	}
	if compiledOut("cloud.intelligence") {
		// A build without cloud intelligence has no cloud lane: data and
		// delete answer that, with no network call, whether or not the
		// server holds a record (telemetry_cloudlane_omit.go, D-535), as
		// 501 not_in_build, never 502 (GATE-FIX-C).
		for _, c := range []struct{ method, path, ctype, body string }{
			{"GET", "/api/telemetry/data", "", ""},
			{"POST", "/api/telemetry/delete", "application/json", `{"confirm":true}`},
		} {
			code, res := callTelemetryRoute(t, routes, c.method, c.path, c.ctype, c.body)
			if msg, _ := res["error"].(string); code != http.StatusNotImplemented || res["code"] != "not_in_build" || !strings.Contains(msg, "no cloud telemetry lane") {
				t.Errorf("%s %s without the cloud lane: %d %v", c.method, c.path, code, res)
			}
		}
		return
	}
	// data/delete on the cloud lane: the server holds no record for this
	// machine yet, so they answer locally with no network call (TEL-2).
	if code, res = callTelemetryRoute(t, routes, "GET", "/api/telemetry/data", "", ""); code != http.StatusConflict || res["code"] != "nothing_held" {
		t.Errorf("data, nothing held: %d %v", code, res)
	}
	if code, res = callTelemetryRoute(t, routes, "POST", "/api/telemetry/delete", "application/json", `{"confirm":true}`); code != http.StatusConflict || res["code"] != "nothing_held" {
		t.Errorf("delete, nothing held: %d %v", code, res)
	}
	// Once the server holds a record, they reach the (here missing) cloud
	// server: a 502 with the CLI's error, never a panic or a 200.
	markTelemetryCloudRegistered(cfg, time.Now())
	if code, res = callTelemetryRoute(t, routes, "GET", "/api/telemetry/data", "", ""); code != http.StatusBadGateway || res["error"] == "" {
		t.Errorf("data: %d %v", code, res)
	}
}

func TestTelemetryOpsNudgeScan(t *testing.T) {
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	routes := telemetryDashboardRoutes(nil)
	code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/nudge-scan", "application/json", `{"days":7}`)
	if code != 200 {
		t.Fatalf("nudge-scan: %d %v", code, res)
	}
	out, _ := res["output"].(string)
	if !strings.Contains(out, "Prompts in the last 7 days") || !strings.Contains(out, "No new suggestions.") || res["applied"] != false {
		t.Errorf("nudge-scan output: %v", res)
	}
}
