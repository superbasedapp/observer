//go:build !sbo_omit_capture_proxy

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/applane"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/proxy"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// laneTestSink is a throwaway node store for the proxy's sink.
func laneTestSink(t *testing.T) *store.Store {
	t.Helper()
	conn, err := dbtemplate.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "observer.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return store.New(conn)
}

// laneTestUpstream is a loopback OpenAI-compatible upstream that counts the
// calls that reach it.
func laneTestUpstream(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c1","object":"chat.completion","model":"gpt-5-nano","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// laneCall sends one chat-completions call through the proxy's handler on
// /up/<lane> and returns the status and body.
func laneCall(t *testing.T, h http.Handler, lane, model string) (int, string) {
	t.Helper()
	body := `{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequest(http.MethodPost, "/up/"+lane+"/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestLaneAddTakesEffectWithoutRestart pins the lane hot add and remove
// (W1-UPKEEP): with the daemon's proxy running, `apps lane add` writes the
// config, the config-saved hook (appLaneReloader) installs the lane and its
// model list through the gateway.providers install seam, and the very next
// call on the lane is served under its list - no restart. Remove takes the
// lane away the same way. While an organization's lane table is in force the
// reload takes the restart path and leaves the org's table alone.
func TestLaneAddTakesEffectWithoutRestart(t *testing.T) {
	orig := pokeReload
	pokeReload = func() bool { return false }
	t.Cleanup(func() { pokeReload = orig })

	upstream, hits := laneTestUpstream(t)
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[proxy]\nport = 8820\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(proxy.Options{
		AnthropicUpstream: upstream.URL, OpenAIUpstream: upstream.URL, Sink: laneTestSink(t),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := newGatewayProvidersHandle(p.SetLaneTable, nil, p.LaneTable)
	r := newAppLaneReloader(path, p, gw, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := p.Handler()

	if code, _ := laneCall(t, h, "mylane", "gpt-5-nano"); code == http.StatusOK {
		t.Fatal("a lane that was never added was served")
	}

	// Add the lane (the CLI's writer), then fire the config-saved hook.
	if _, err := addAppLane(path, "mylane", upstream.URL, []string{"gpt-5-nano"}); err != nil {
		t.Fatal(err)
	}
	plan, err := r.Reload()
	if err != nil {
		t.Fatal(err)
	}
	if plan.Action != applane.ReloadApply || len(plan.Added) != 1 || plan.Added[0] != "mylane" {
		t.Fatalf("reload plan = %+v, want the lane applied live", plan)
	}
	if code, body := laneCall(t, h, "mylane", "gpt-5-nano"); code != http.StatusOK {
		t.Fatalf("the added lane was not served without a restart: %d %s", code, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
	// Its model list is live too: a model outside it is refused, never
	// forwarded.
	if code, body := laneCall(t, h, "mylane", "gpt-4o"); code != http.StatusForbidden || !strings.Contains(body, "model_not_allowed") {
		t.Fatalf("a model outside the hot-added list: %d %s", code, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("a refused call reached the upstream (hits = %d)", hits.Load())
	}

	// A second reload with nothing changed installs nothing.
	if plan, _ := r.Reload(); plan.Action != applane.ReloadNone {
		t.Fatalf("an unchanged reload = %+v, want none", plan)
	}

	// Remove takes the lane away without a restart.
	if err := removeAppLane(path, "mylane"); err != nil {
		t.Fatal(err)
	}
	if plan, err := r.Reload(); err != nil || plan.Action != applane.ReloadApply {
		t.Fatalf("remove reload = %+v, %v", plan, err)
	}
	if code, _ := laneCall(t, h, "mylane", "gpt-5-nano"); code == http.StatusOK {
		t.Fatal("a removed lane is still served")
	}
	if lanes, _ := p.LaneTable(); len(lanes) != 0 {
		t.Fatalf("live lanes after remove = %v", lanes)
	}

	// An organization's lane table in force: the local change waits for the
	// next start and the org's table stays.
	orgTable := map[string]string{"org-lane": upstream.URL}
	if err := gw.Apply(orgTable, ""); err != nil {
		t.Fatal(err)
	}
	gw.recordApplied(7, "org-body-hash")
	if _, err := addAppLane(path, "mine", upstream.URL, nil); err != nil {
		t.Fatal(err)
	}
	plan, err = r.Reload()
	if err != nil || plan.Action != applane.ReloadRestart || plan.Reason != applane.ReasonOrgTable {
		t.Fatalf("reload under an org table = %+v, %v; want the restart path", plan, err)
	}
	if lanes, _ := p.LaneTable(); len(lanes) != 1 || lanes["org-lane"] == "" {
		t.Fatalf("the org's lane table was touched: %v", lanes)
	}
}

// TestLaneReloadWithoutInstallSeamTakesRestartPath: a process with no
// gateway.providers install seam (gw nil) has no live table to install into,
// so the reloader reports the restart path and changes nothing.
func TestLaneReloadWithoutInstallSeamTakesRestartPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[proxy]\nport = 8820\n[proxy.upstreams]\nopenai = \"https://api.openai.com\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(proxy.Options{Sink: laneTestSink(t), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := newAppLaneReloader(path, p, nil, nil).Reload()
	if err != nil || plan.Action != applane.ReloadRestart || plan.Reason != applane.ReasonNoLiveTable {
		t.Fatalf("plan = %+v, %v; want the restart path", plan, err)
	}
	if lanes, _ := p.LaneTable(); len(lanes) != 0 {
		t.Fatalf("lanes installed without a seam: %v", lanes)
	}
}

// TestLaneAddCLISaysWhichPathApplies: the CLI names the path it took - live
// when a running daemon answered the reload, the next start when none did.
func TestLaneAddCLISaysWhichPathApplies(t *testing.T) {
	orig := pokeReload
	t.Cleanup(func() { pokeReload = orig })
	for _, tc := range []struct {
		reloaded bool
		want     string
	}{
		{true, "reloaded its lane table and serves the lane now"},
		{false, "after its next start"},
	} {
		pokeReload = func() bool { return tc.reloaded }
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte("[proxy]\nport = 8820\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := newAppsLaneCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"add", "openai", "--config", path})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("reloaded=%v: output lacks %q:\n%s", tc.reloaded, tc.want, out.String())
		}
	}
}

// TestChainConfigReloadRunsEveryHook: the config-saved hook runs the profile
// reload and the lane reload, and stays nil when neither is wired.
func TestChainConfigReloadRunsEveryHook(t *testing.T) {
	if chainConfigReload(nil, nil) != nil {
		t.Fatal("no hooks must stay nil (the dashboard reports reloaded=false)")
	}
	var a, b int
	chainConfigReload(func() { a++ }, nil, func() { b++ })()
	if a != 1 || b != 1 {
		t.Fatalf("hooks ran a=%d b=%d", a, b)
	}
}

// serveLaneRequest runs one prepared request through h.
func serveLaneRequest(h http.Handler, req *http.Request) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestLaneHotAddSurvivesOrgTableClear pins W1-UPKEEP request 2 (merge item
// M24): the gateway.providers clear restores the boot lane table and then
// re-runs the app lane reloader, so a lane hot-added after boot is still
// served once an organization's lane table is withdrawn.
func TestLaneHotAddSurvivesOrgTableClear(t *testing.T) {
	orig := pokeReload
	pokeReload = func() bool { return false }
	t.Cleanup(func() { pokeReload = orig })

	upstream, _ := laneTestUpstream(t)
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[proxy]\nport = 8820\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := proxy.New(proxy.Options{
		AnthropicUpstream: upstream.URL, OpenAIUpstream: upstream.URL, Sink: laneTestSink(t), Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The boot table is empty: no lane was configured when the daemon started.
	restoreBoot := func() { _ = p.SetLaneTable(map[string]string{}, "") }
	var gw *gatewayProvidersHandle
	gw = newGatewayProvidersHandle(p.SetLaneTable, gatewayProvidersClearWithLanes(restoreBoot, path, p, &gw, logger), p.LaneTable)
	h := p.Handler()

	// Hot-add a lane after boot.
	if _, err := addAppLane(path, "mylane", upstream.URL, []string{"gpt-5-nano"}); err != nil {
		t.Fatal(err)
	}
	if plan, err := newAppLaneReloader(path, p, gw, logger).Reload(); err != nil || plan.Action != applane.ReloadApply {
		t.Fatalf("hot add: %+v, %v", plan, err)
	}
	// An organization's lane table takes over, then is withdrawn.
	if err := gw.Apply(map[string]string{"org-lane": upstream.URL}, ""); err != nil {
		t.Fatal(err)
	}
	gw.recordApplied(3, "org-body-hash")
	gw.Clear()

	lanes, _ := p.LaneTable()
	if lanes["mylane"] == "" || lanes["org-lane"] != "" {
		t.Fatalf("live lanes after the clear = %v, want the hot-added lane back and the org's gone", lanes)
	}
	if code, body := laneCall(t, h, "mylane", "gpt-5-nano"); code != http.StatusOK {
		t.Fatalf("the hot-added lane is not served after the clear: %d %s", code, body)
	}
}
