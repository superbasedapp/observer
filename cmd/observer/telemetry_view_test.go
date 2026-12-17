//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// fakeViewServer is a telemetry server with the device lane and view tokens
// (it does not check proofs; the reporter's own tests do). It records every
// request URL so a test can prove no token ever went into a query string.
type fakeViewServer struct {
	mu      sync.Mutex
	feature bool
	tokens  []map[string]any
	urls    []string
	n       int
}

func (f *fakeViewServer) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.urls = append(f.urls, r.URL.String())
		w.Header().Set("Content-Type", "application/json")
		features := []string{"link"}
		if f.feature {
			features = append(features, "view")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/telemetry/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"contract_version": "1.3.0", "max_tier": "baseline", "features": features})
		case "GET /v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n-1", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
		case "POST /v1/telemetry/exchange":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"install_id": "inst-0123456789ab", "tier": "baseline",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "telemetry_token": "tt-1",
			})
		case "POST /v1/telemetry/view-tokens":
			var req struct {
				Scope string `json:"scope"`
				TTL   int64  `json:"ttl_seconds"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.n++
			id := strings.Repeat(string(rune('a'+f.n)), 12)
			info := map[string]any{
				"id": id, "install_id": "inst-0123456789ab", "scope": req.Scope, "status": "live",
				"created_at": time.Now().UTC(), "expires_at": time.Now().Add(time.Duration(req.TTL) * time.Second).UTC(),
			}
			f.tokens = append(f.tokens, info)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "sbv-" + strings.Repeat("Q", 51) + string(rune('A'+f.n)), "info": info, "view_path": "/me/telemetry/"})
		case "GET /v1/telemetry/view-tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"install_id": "inst-0123456789ab", "tokens": f.tokens, "view_path": "/me/telemetry/"})
		case "DELETE /v1/telemetry/view-tokens":
			n := 0
			for _, tk := range f.tokens {
				if tk["status"] == "live" {
					tk["status"] = "revoked"
					n++
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": n})
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/telemetry/view-tokens/") && r.Method == http.MethodDelete {
				id := strings.TrimPrefix(r.URL.Path, "/v1/telemetry/view-tokens/")
				for _, tk := range f.tokens {
					if tk["id"] == id {
						tk["status"] = "revoked"
						_ = json.NewEncoder(w).Encode(map[string]any{"revoked": 1})
						return
					}
				}
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "no such token", "code": "not_found"})
				return
			}
			t.Logf("fake: unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func viewHome(t *testing.T, f *fakeViewServer, tier string) (config.Config, string) {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	cfgPath := switchHome(t, "tier = \""+tier+"\"\nenabled = true\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", srv.URL) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if tier != "off" {
		recordTelemetryNoticeForTest(t, cfg)
		// The machine has sent its first batch: view tokens act on a
		// record the server holds (M4).
		markTelemetryCloudRegistered(cfg, time.Now())
	}
	return cfg, srv.URL
}

// TestTelemetryViewCLIAndWebParity: the CLI verbs and the dashboard routes
// make, list and revoke the same tokens through the same code, the page
// URL carries the token in its fragment only, and nothing ever sends a
// token in a query string. View tokens need usage telemetry on (TEL-1;
// TestTelemetryViewOffMakesNoCall).
func TestTelemetryViewCLIAndWebParity(t *testing.T) {
	f := &fakeViewServer{feature: true}
	_, base := viewHome(t, f, "baseline")
	routes := telemetryDashboardRoutes(nil)

	// CLI: create for the linked machines, one day.
	cmd := newTelemetryViewTokenCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"create", "--group", "--ttl", "1d"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	cliOut := out.String()
	if !strings.Contains(cliOut, base+"/me/telemetry/#token=sbv-") || strings.Contains(cliOut, "?token") {
		t.Fatalf("CLI create output: %s", cliOut)
	}
	if !strings.Contains(cliOut, "the machines linked with this one") {
		t.Errorf("CLI create does not say the scope: %s", cliOut)
	}

	// Web: "Open my telemetry" for this machine.
	code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/view-token/create", "application/json", `{"scope":"install"}`)
	if code != 200 {
		t.Fatalf("web create: %d %v", code, res)
	}
	tok, _ := res["token"].(string)
	open, _ := res["open_url"].(string)
	if !strings.HasPrefix(tok, "sbv-") || open != base+"/me/telemetry/#token="+tok {
		t.Fatalf("web create: token %q open_url %q", tok, open)
	}
	info, _ := res["info"].(map[string]any)
	if info["scope"] != "install" {
		t.Errorf("web create scope: %v", info)
	}
	exp, _ := time.Parse(time.RFC3339Nano, info["expires_at"].(string))
	if d := time.Until(exp); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("Open my telemetry lasts %s, want one day", d)
	}

	// Both lists agree: two tokens, the CLI's for the group.
	code, lst := callTelemetryRoute(t, routes, "GET", "/api/telemetry/view-token", "", "")
	toks, _ := lst["tokens"].([]any)
	if code != 200 || lst["supported"] != true || len(toks) != 2 {
		t.Fatalf("web list: %d %v", code, lst)
	}
	out.Reset()
	cmd = newTelemetryViewTokenCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"ls"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, tk := range toks {
		id := tk.(map[string]any)["id"].(string)
		if !strings.Contains(out.String(), id) {
			t.Errorf("CLI ls lacks %s: %s", id, out.String())
		}
	}
	if !strings.Contains(out.String(), "linked machines") || !strings.Contains(out.String(), "this machine") {
		t.Errorf("CLI ls: %s", out.String())
	}

	// Revoke one from the web, the rest from the CLI.
	first := toks[0].(map[string]any)["id"].(string)
	if code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/view-token/revoke", "application/json", `{"id":"`+first+`"}`); code != 200 || res["revoked"] != float64(1) {
		t.Fatalf("web revoke: %d %v", code, res)
	}
	if code, _ := callTelemetryRoute(t, routes, "POST", "/api/telemetry/view-token/revoke", "application/json", `{}`); code != 400 {
		t.Errorf("revoke with neither id nor all: %d", code)
	}
	out.Reset()
	cmd = newTelemetryViewTokenCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"revoke", "--all"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Revoked 1 view token") {
		t.Errorf("CLI revoke --all: %s", out.String())
	}
	cmd = newTelemetryViewTokenCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"revoke", "ffffffffffff"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "no view token") {
		t.Errorf("CLI revoke unknown: %v", err)
	}

	// No request ever put a token in its URL.
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.urls {
		if strings.Contains(u, "sbv-") || strings.Contains(u, "token=") {
			t.Errorf("a request carried a token in its URL: %s", u)
		}
	}
}

// A server without the "view" feature (or a self-hosted reporter
// registration) answers with the reason, not an error, in both twins.
func TestTelemetryViewUnavailable(t *testing.T) {
	f := &fakeViewServer{feature: false}
	cfg, _ := viewHome(t, f, "baseline")
	st, err := telemetryViewList(context.Background(), cfg)
	if !errors.Is(err, errTelemetryViewUnavailable) || !strings.Contains(st.Reason, "does not offer a web view") {
		t.Fatalf("no feature: %v %q", err, st.Reason)
	}
	code, res := callTelemetryRoute(t, telemetryDashboardRoutes(nil), "GET", "/api/telemetry/view-token", "", "")
	if code != 200 || res["supported"] != false {
		t.Fatalf("web, no feature: %d %v", code, res)
	}
	code, res = callTelemetryRoute(t, telemetryDashboardRoutes(nil), "POST", "/api/telemetry/view-token/create", "application/json", `{}`)
	if code != 200 || res["supported"] != false || res["open_url"] != "" && res["open_url"] != nil {
		t.Fatalf("web create, no feature: %d %v", code, res)
	}
}

// TestTelemetryViewOffMakesNoCall (TEL-1): with usage telemetry off, with
// the kill switch on, or before the notice is recorded, listing and making
// view tokens answers with the reason and asks nothing of the server, so
// opening Settings never creates a server record.
func TestTelemetryViewOffMakesNoCall(t *testing.T) {
	for _, tc := range []struct {
		name, tier string
		kill       bool
		noNotice   bool
	}{
		{name: "tier off", tier: "off"},
		{name: "kill switch", tier: "baseline", kill: true},
		{name: "notice not recorded", tier: "baseline", noNotice: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeViewServer{feature: true}
			cfg, _ := viewHome(t, f, tc.tier)
			clearTelemetryCloudRegistered(cfg) // a machine that never sent
			if tc.kill {
				t.Setenv(config.KillSwitchEnv, "off")
			}
			if tc.noNotice {
				if err := os.Remove(filepath.Join(telemetryRecordDir(cfg), telemetryNoticeMarker)); err != nil {
					t.Fatal(err)
				}
			}
			st, err := telemetryViewList(context.Background(), cfg)
			if !errors.Is(err, errTelemetryViewUnavailable) || st.Reason == "" {
				t.Fatalf("list: %v %q", err, st.Reason)
			}
			routes := telemetryDashboardRoutes(nil)
			if code, res := callTelemetryRoute(t, routes, "GET", "/api/telemetry/view-token", "", ""); code != 200 || res["supported"] != false {
				t.Fatalf("web list: %d %v", code, res)
			}
			if code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/view-token/create", "application/json", `{"scope":"install"}`); code != 200 || res["supported"] != false {
				t.Fatalf("web create: %d %v", code, res)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.urls) != 0 {
				t.Errorf("view tokens reached the server with telemetry not on: %v", f.urls)
			}
			if telemetryCloudRegistered(cfg) {
				t.Error("the machine was marked registered")
			}
		})
	}
}

func TestTelemetryViewURLAndTTL(t *testing.T) {
	tok := "sbv-" + strings.Repeat("A", 52)
	for _, in := range []string{"https://r.example:48189/me/telemetry/", "https://r.example:48189/me/telemetry/#overview"} {
		got := telemetryViewOpenURL(in, tok)
		if got != "https://r.example:48189/me/telemetry/#token="+tok {
			t.Errorf("open url from %q: %q", in, got)
		}
	}
	for in, want := range map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90m": 90 * time.Minute} {
		if d, err := parseTelemetryViewTTL(in); err != nil || d != want {
			t.Errorf("ttl %q: %s %v", in, d, err)
		}
	}
	for _, bad := range []string{"31d", "1m", "x", "-1d", ""} {
		if _, err := parseTelemetryViewTTL(bad); err == nil {
			t.Errorf("ttl %q accepted", bad)
		}
	}
	// The web route bounds the lifetime too and checks the scope.
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	routes := telemetryDashboardRoutes(nil)
	for _, body := range []string{`{"scope":"org"}`, `{"ttl_hours":1000}`} {
		if code, _ := callTelemetryRoute(t, routes, "POST", "/api/telemetry/view-token/create", "application/json", body); code != 400 {
			t.Errorf("create %s: %d", body, code)
		}
	}
}
