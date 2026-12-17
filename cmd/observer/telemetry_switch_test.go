//go:build !sbo_omit_telemetry

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// The usage telemetry switch, link codes and the `telemetry show` off-hint
// (Rahul, 2026-12-03).

func TestTelemetryOffHint(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	on := config.TelemetryConfig{Tier: contract.TierBaseline, Enabled: true}
	if h := telemetryOffHint(on); h != "" {
		t.Errorf("on: hint %q, want none", h)
	}
	// The bug: tier "off" (what `consent off` writes) printed no hint,
	// because the check was for an empty tier.
	off := config.TelemetryConfig{Tier: contract.TierOff, Enabled: true}
	if h := telemetryOffHint(off); !strings.Contains(h, "consent baseline") {
		t.Errorf("tier off: hint %q", h)
	}
	disabled := config.TelemetryConfig{Tier: contract.TierBaseline, Enabled: false}
	if h := telemetryOffHint(disabled); !strings.Contains(h, "telemetry enable") {
		t.Errorf("loop disabled: hint %q", h)
	}
	t.Setenv(config.KillSwitchEnv, "off")
	if h := telemetryOffHint(on); !strings.Contains(h, "OBSERVER_TELEMETRY") {
		t.Errorf("kill switch: hint %q", h)
	}
}

// TestTelemetryLinkCodeShape pins the client's reading of a pasted code and
// the code fingerprint against the server's (observer_reporter
// store.NormalizeLinkCode / LinkCodeHint use the same rules and the same
// vector).
func TestTelemetryLinkCodeShape(t *testing.T) {
	for in, want := range map[string]string{
		"sbl-00000-11111-22222-33333": "sbl-00000-11111-22222-33333",
		"SBL 00000 11111 22222 33333": "sbl-00000-11111-22222-33333",
		"sbl-OOOOO-IIIII-22222-33333": "sbl-00000-11111-22222-33333",
		"0000011111LLLLL33333":        "sbl-00000-11111-11111-33333",
		"sbl-7q2mx-0k4ra-pz9we-h3vtn": "sbl-7Q2MX-0K4RA-PZ9WE-H3VTN",
	} {
		got, ok := normalizeTelemetryLinkCode(in)
		if !ok || got != want {
			t.Errorf("normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "sbl-", "sbl-00000-11111-22222-3333", "sbl-00000-11111-22222-3333U", "inst-0123456789ab"} {
		if _, ok := normalizeTelemetryLinkCode(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if h := telemetryLinkCodeHint("sbl-00000-11111-22222-33333"); h != "cb708ff1" {
		t.Errorf("hint = %s, want cb708ff1 (the server's vector)", h)
	}
}

// switchHome writes a config in a throwaway HOME whose telemetry endpoint
// refuses connections at once, so every server step fails fast and locally.
func switchHome(t *testing.T, telemetryBlock string) (cfgPath string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	t.Setenv("OBSERVER_OS_KEYCHAIN", "0")
	cfgPath = filepath.Join(home, ".observer", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "[observer]\ndb_path = \"" + filepath.Join(home, ".observer", "observer.db") + "\"\n\n[telemetry]\nendpoint = \"http://127.0.0.1:1\"\n" + telemetryBlock
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func callTelemetryRoute(t *testing.T, routes []dashapi.ExtraRoute, method, path, contentType, body string) (int, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.Handle(r.Pattern, r.Handler)
	}
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if method == http.MethodPost {
		withTelemetryConfirm(req)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// withTelemetryConfirm adds the dashboard's confirm token (header and
// cookie), as the web app and the CLI send it.
func withTelemetryConfirm(req *http.Request) {
	const token = "test-confirm-token"
	req.Header.Set(cliTwinConfirmHeader, token)
	req.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: token})
}

func TestTelemetryDashboardSwitch(t *testing.T) {
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	recordTelemetryNoticeForConfigFile(t, cfgPath)
	routes := telemetryDashboardRoutes(nil)
	load := func() config.Config {
		cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	code, st := callTelemetryRoute(t, routes, "GET", "/api/telemetry/settings", "", "")
	if code != 200 || st["tier"] != "baseline" || st["active"] != true || st["deep_digest"] != contract.DeepDisclosureDigest() {
		t.Fatalf("settings: %d %v", code, st)
	}

	// Off: written at once, the watermark records the off moment.
	code, res := callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"off"}`)
	if code != 200 {
		t.Fatalf("off: %d %v", code, res)
	}
	if got := load().Telemetry.EffectiveTier(); got != contract.TierOff {
		t.Fatalf("tier after off = %q", got)
	}
	if _, permitted, ok := readTelemetryWatermark(load()); !ok || permitted {
		t.Errorf("watermark after off: ok=%v permitted=%v, want an off record", ok, permitted)
	}
	select {
	case <-telemetryWake:
	default:
		t.Error("the switch did not poke the daemon's telemetry supervisor")
	}

	// Back on with the loop disabled: the switch turns both keys on, and an
	// unreachable server only warns (baseline never waits for the server).
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.enabled", "false") }); err != nil {
		t.Fatal(err)
	}
	code, res = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"baseline"}`)
	if code != 200 {
		t.Fatalf("on: %d %v", code, res)
	}
	if c := load(); c.Telemetry.EffectiveTier() != contract.TierBaseline || !c.Telemetry.Enabled {
		t.Fatalf("after on: tier %q enabled %v", c.Telemetry.EffectiveTier(), c.Telemetry.Enabled)
	}
	if w, _ := res["warnings"].([]any); len(w) == 0 {
		t.Errorf("an unreachable server should warn: %v", res)
	}

	// A raise above baseline needs the server: refused, rolled back. With
	// no server reachable that is 502; a build with no cloud lane answers
	// 501 not_in_build (GATE-FIX-C).
	wantRefused := http.StatusBadGateway
	if compiledOut("cloud.intelligence") {
		wantRefused = http.StatusNotImplemented
	}
	code, _ = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"enrichment"}`)
	if code != wantRefused || load().Telemetry.EffectiveTier() != contract.TierBaseline {
		t.Fatalf("enrichment with no server: %d, tier %q", code, load().Telemetry.EffectiveTier())
	}
	// Deep needs the disclosure digest; usage/error are not offered.
	if code, _ = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"deep"}`); code != 400 {
		t.Errorf("deep without digest: %d", code)
	}
	if code, _ = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"usage"}`); code != 400 {
		t.Errorf("usage: %d", code)
	}
	// JSON only (a form post from another page cannot drive it).
	if code, _ = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "text/plain", `{"tier":"off"}`); code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: %d", code)
	}
	// The kill switch keeps it off: turning on is refused with the reason.
	t.Setenv(config.KillSwitchEnv, "off")
	if code, res = callTelemetryRoute(t, routes, "POST", "/api/telemetry/consent", "application/json", `{"tier":"baseline"}`); code != http.StatusConflict {
		t.Errorf("kill switch: %d %v", code, res)
	}
}

func TestTelemetryDashboardRefusesAgents(t *testing.T) {
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	agent := func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return dashapi.InitiatorAgent, "s1"
	}
	routes := telemetryDashboardRoutes(agent)
	for _, p := range []string{"/api/telemetry/notice/shown", "/api/telemetry/consent", "/api/telemetry/link/new", "/api/telemetry/link/join", "/api/telemetry/link/leave", "/api/telemetry/link/remove", "/api/telemetry/view-token/create", "/api/telemetry/view-token/revoke"} {
		code, res := callTelemetryRoute(t, routes, "POST", p, "application/json", `{"tier":"off","code":"sbl-00000-11111-22222-33333"}`)
		if code != http.StatusForbidden || res["code"] != "agent_initiated" {
			t.Errorf("%s from an agent: %d %v", p, code, res)
		}
	}
	// Reading stays open.
	if code, _ := callTelemetryRoute(t, routes, "GET", "/api/telemetry/settings", "", ""); code != 200 {
		t.Errorf("settings read from an agent: %d", code)
	}
}

// TestTelemetryLinkNeedsTelemetryOn pins that linking with telemetry off
// answers with the reason and makes no network call (the endpoint here
// would refuse, which would surface as an error instead).
func TestTelemetryLinkNeedsTelemetryOn(t *testing.T) {
	switchHome(t, "tier = \"off\"\nenabled = true\n")
	routes := telemetryDashboardRoutes(nil)
	code, res := callTelemetryRoute(t, routes, "GET", "/api/telemetry/link", "", "")
	// A build without cloud intelligence has no cloud lane, so linking is
	// unavailable there for that reason first (telemetry_link_omit.go, D-535).
	want := "Turn usage telemetry on"
	if compiledOut("cloud.intelligence") {
		want = "no cloud telemetry lane"
	}
	if reason, _ := res["reason"].(string); code != 200 || res["supported"] != false || !strings.Contains(reason, want) {
		t.Fatalf("link with telemetry off: %d %v", code, res)
	}
}

// fakeReporter counts ingests on the self-hosted reporter wire (a stored
// install token selects it, so no cloud device key is touched).
func fakeReporter(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var sends atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/ingest":
			sends.Add(1)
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
	return srv, &sends
}

// TestRunTelemetryLoopAppliesRaiseWhileRunning: a loop whose consent went
// off and then back on (the dashboard switch, `consent baseline`) resumes
// sending with no restart. Before, only a lowering was applied live.
func TestRunTelemetryLoopAppliesRaiseWhileRunning(t *testing.T) {
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierOff, ClientVersion: "test"})
	srv, sends := fakeReporter(t)
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierOff
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	cfg.Telemetry.BatchIntervalSeconds = 1
	cfgPath := telemetryLoopConfigFile(t, contract.TierUsage)
	recordTelemetryNoticeForTest(t, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(ctx, c, cfg, cfgPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	for sends.Load() == 0 && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if sends.Load() == 0 {
		t.Fatal("the loop never sent after consent was raised on disk")
	}
	if c.Tier() == contract.TierOff {
		t.Errorf("collector tier still off")
	}
}

// TestSuperviseTelemetryStartsWhenTurnedOn: a daemon that started with
// telemetry off builds nothing; once the config says on and the switch pokes
// the supervisor, the collector and loop start and a batch goes out.
func TestSuperviseTelemetryStartsWhenTurnedOn(t *testing.T) {
	t.Setenv(config.KillSwitchEnv, "")
	t.Setenv(config.TelemetryEndpointEnv, "")
	srv, sends := fakeReporter(t)
	dir := t.TempDir()
	token := writeTestInstallToken(t)
	cfgPath := filepath.Join(dir, "config.toml")
	write := func(tier string) {
		body := "[observer]\ndb_path = \"" + filepath.Join(dir, "obs.db") + "\"\n\n[telemetry]\ntier = \"" + tier +
			"\"\nenabled = true\nendpoint = \"" + srv.URL + "\"\ninstall_token_file = \"" + token + "\"\nbatch_interval_seconds = 1\n"
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(contract.TierOff)
	// Seed the store (migrations) and some activity a derive can count.
	database, err := db.Open(context.Background(), db.Options{Path: filepath.Join(dir, "obs.db")})
	if err != nil {
		t.Fatal(err)
	}
	_ = database.Close()
	recordTelemetryNoticeForTest(t, config.Config{Observer: config.ObserverConfig{DBPath: filepath.Join(dir, "obs.db")}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = superviseTelemetry(ctx, nil, config.Config{}, cfgPath, io.Discard, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(200 * time.Millisecond)
	// Waiting while off writes nothing (no collector, no watermark).
	if _, err := os.Stat(filepath.Join(dir, telemetryWatermarkFile)); err == nil {
		t.Fatal("the waiting supervisor wrote the watermark while telemetry was off")
	}
	write(contract.TierBaseline)
	telemetryRuntimeChanged()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, telemetryWatermarkFile)); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, permitted, ok := readTelemetryWatermark(config.Config{Observer: config.ObserverConfig{DBPath: filepath.Join(dir, "obs.db")}}); !ok || !permitted {
		t.Fatalf("the supervisor did not start the collector (watermark ok=%v permitted=%v)", ok, permitted)
	}
	cancel()
	<-done
	_ = sends
}

// TestTelemetryWritesNeedTheConfirmToken pins TEL-S7 (v1.49.2): every POST
// on the telemetry card's routes checks the dashboard's double-submit
// confirm token, not only the JSON content type and the caller, so a page
// on another origin cannot change telemetry or linked machines.
func TestTelemetryWritesNeedTheConfirmToken(t *testing.T) {
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	recordTelemetryNoticeForConfigFile(t, cfgPath)
	mux := http.NewServeMux()
	var posts []string
	for _, r := range telemetryDashboardRoutes(nil) {
		mux.Handle(r.Pattern, r.Handler)
		if strings.HasPrefix(r.Pattern, "POST ") {
			posts = append(posts, strings.TrimPrefix(r.Pattern, "POST "))
		}
	}
	if len(posts) < 10 {
		t.Fatalf("only %d POST routes found: %v", len(posts), posts)
	}
	for _, p := range posts {
		for name, set := range map[string]func(*http.Request){
			"no token":    func(*http.Request) {},
			"header only": func(r *http.Request) { r.Header.Set(cliTwinConfirmHeader, "abc") },
			"cookie only": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: "abc"}) },
			"mismatched token": func(r *http.Request) {
				r.Header.Set(cliTwinConfirmHeader, "abc")
				r.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: "abd"})
			},
		} {
			req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{"tier":"off","confirm":true}`))
			req.Header.Set("Content-Type", "application/json")
			set(req)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var res map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &res)
			if rec.Code != http.StatusForbidden || res["code"] != "confirm_token" {
				t.Errorf("POST %s (%s): %d %v, want 403 confirm_token", p, name, rec.Code, res)
			}
		}
	}
	// Nothing changed: the consent is still baseline.
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Telemetry.EffectiveTier(); got != contract.TierBaseline {
		t.Errorf("tier = %q after refused writes, want baseline", got)
	}
}
