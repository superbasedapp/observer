//go:build !sbo_omit_security

package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestLLMRTWireSendCarriesTheVersionHeader: the daemon's egress function hands
// the request's own headers and the Messages version to the one Sender, so an
// Anthropic Messages request reaches a loopback target with the version header
// and an OpenAI chat request without it.
func TestLLMRTWireSendCarriesTheVersionHeader(t *testing.T) {
	type seen struct{ path, version, request string }
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got = append(got, seen{r.URL.Path, r.Header.Get("anthropic-version"), r.Header.Get("X-SBO-Request-Id")})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	seam := dashboardLLMRT(context.Background(), config.Config{}, "", 8820)
	for _, tc := range []struct {
		name, path, version string
	}{
		{"messages", "/up/lane/v1/messages", "2023-06-01"},
		{"chat", "/up/lane/v1/chat/completions", ""},
	} {
		res, err := seam.Send(context.Background(), dashapi.LLMRTRequest{
			Scheme: "http", Host: host, Class: secassess.AddrLoopback, Path: tc.path, Body: []byte(`{}`),
			RequestID: "rt-01234567-" + tc.name, Version: tc.version,
		})
		if err != nil || res.Status != http.StatusOK || res.Failure != "" {
			t.Fatalf("%s: status %d failure %q err %v", tc.name, res.Status, res.Failure, err)
		}
	}
	if len(got) != 2 || got[0].path != "/up/lane/v1/messages" || got[0].version != "2023-06-01" || got[1].path != "/up/lane/v1/chat/completions" || got[1].version != "" {
		t.Errorf("requests seen: %+v", got)
	}
}

// llmrtWireHome isolates one wire test: a temp HOME, a config file with the
// given [proxy].port and one app lane (support-bot, whose upstream is on this
// machine), and a stub standing in for this machine's own dashboard, so the two
// admission reads of facts() reach a server the test owns and never a real
// dashboard. The stub answers 404 to everything, which leaves admission unknown
// (the same as a dashboard that has none), and records the paths it was asked.
// It returns the config path, the loaded config and the stub's recorded paths.
func llmrtWireHome(t *testing.T, configuredPort int) (string, config.Config, func() []string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// An empty value reads as unset: no environment of the machine the test runs
	// on moves the proxy port or the dashboard address.
	t.Setenv("OBSERVER_PROXY_PORT", "")
	t.Setenv("OBSERVER_DASHBOARD_ADDR", "")

	var mu sync.Mutex
	var paths []string
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(stub.Close)
	dash := strings.TrimPrefix(stub.URL, "http://")
	prev := resolvedDashboardListen()
	noteDashboardListen(dash)
	t.Cleanup(func() { noteDashboardListen(prev) })

	cfgPath := filepath.Join(home, "config.toml")
	body := "[observer]\ndb_path = " + strconv.Quote(filepath.Join(home, "observer.db")) + "\n" +
		"[proxy]\nport = " + strconv.Itoa(configuredPort) + "\n" +
		"[proxy.upstreams]\nsupport-bot = \"http://127.0.0.1:11434\"\n" +
		"[dashboard]\naddr = " + strconv.Quote(dash) + "\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	return cfgPath, cfg, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

// llmrtCoreFacts maps the seam's plain facts to the pure core's the way the
// dashboard does (internal/intelligence/dashboard llmrtFactsOf), for the fields
// the app lane rules read; the settings are the defaults and the project is on
// this machine.
func llmrtCoreFacts(f dashapi.LLMRTFacts) secassess.LLMRTFacts {
	out := secassess.LLMRTFacts{
		Enabled: true, Settings: secassess.DefaultLLMRTSettings(), ProjectOnDisk: true,
		AdmissionAvailable: f.AdmissionAvailable, AdmissionEnabled: f.AdmissionEnabled, JudgeHosting: f.JudgeHosting,
		ProxyPort: f.ProxyPort, DashboardHost: f.DashboardHost, OrgHost: f.OrgHost, KeyEnvSet: f.KeyEnvSet,
	}
	for _, l := range f.Lanes {
		out.Lanes = append(out.Lanes, secassess.LLMRTLaneFact{Name: l.Name, UpstreamHost: l.UpstreamHost, UpstreamLoopback: l.UpstreamLoopback})
	}
	return out
}

// TestLLMRTWireNamesTheProxyPortTheDaemonBinds (M4): the app lane target, and
// the "I own the app at ..." confirmation built from it, name the port this
// process's proxy binds (a --port override wins over [proxy].port; start.go
// reads the port of the address buildProxy bound), and never the configured port
// a --port daemon does not listen on. The wire gets that port through nodeDashboardDeps.ProxyPort and
// keeps it when the config file is read again, which facts() does each time.
func TestLLMRTWireNamesTheProxyPortTheDaemonBinds(t *testing.T) {
	const lane = "support-bot"
	for _, tc := range []struct {
		name       string
		configured int // [proxy].port in the file
		override   int // observer start --port, 0 when not given
		want       int // the port the proxy binds
	}{
		{"a daemon started with --port", 8820, 36203, 36203},
		{"no --port and the default port configured", 8820, 0, 8820},
		{"no --port and another port configured", 9911, 0, 9911},
		{"a --port that is the configured port", 9911, 9911, 9911},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, cfg, dashPaths := llmrtWireHome(t, tc.configured)
			// The address buildProxy returns for this --port and config, and the
			// port the wire is given from it (start.go).
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(effectiveProxyPort(cfg.Proxy.Port, tc.override)))
			parsed, _ := proxyPortFromAddr(addr)
			bound := llmrtProxyPort(true, parsed)
			if bound != tc.want {
				t.Fatalf("llmrtProxyPort(true, port of %q = %d) = %d, want %d", addr, parsed, bound, tc.want)
			}
			seam := dashboardLLMRT(context.Background(), cfg, cfgPath, bound)
			facts := seam.Facts(context.Background())
			if facts.ProxyPort != tc.want {
				t.Fatalf("facts name proxy port %d, want %d (configured %d)", facts.ProxyPort, tc.want, tc.configured)
			}
			if len(facts.Lanes) != 1 || facts.Lanes[0].Name != lane || !facts.Lanes[0].UpstreamLoopback {
				t.Fatalf("lanes = %+v, want the one local lane %q", facts.Lanes, lane)
			}
			// The admission reads went to the stub that stands in for the dashboard
			// and left admission unknown, never on.
			if facts.AdmissionAvailable || facts.AdmissionEnabled {
				t.Errorf("admission read as available %v enabled %v from a dashboard that answers 404", facts.AdmissionAvailable, facts.AdmissionEnabled)
			}
			for _, p := range dashPaths() {
				if !strings.HasPrefix(p, "/api/obs/admission/") {
					t.Errorf("the wire asked this machine's dashboard for %q", p)
				}
			}

			req := secassess.LLMRTRequest{Target: secassess.TargetAppLane, Lane: lane, Service: lane, Model: "local-model"}
			wantTarget := "app_lane http://127.0.0.1:" + strconv.Itoa(tc.want) + "/up/" + lane
			plan := secassess.LLMRTEligible(llmrtCoreFacts(facts), req, false)
			if !plan.OK || plan.Normalized != wantTarget || plan.Target.Host != "127.0.0.1:"+strconv.Itoa(tc.want) {
				t.Fatalf("plan = ok %v normalized %q host %q (%s), want %q", plan.OK, plan.Normalized, plan.Target.Host, plan.Reason, wantTarget)
			}
			if tc.want != tc.configured && strings.Contains(plan.Normalized+" "+plan.Target.Host, ":"+strconv.Itoa(tc.configured)) {
				t.Errorf("the plan names the configured port %d: %q", tc.configured, plan.Normalized)
			}

			// The confirmation is the one the plan showed; the configured port's
			// address, read before the daemon was started with --port, is refused
			// and the refusal names the port the proxy binds.
			req.ConfirmTarget = plan.Normalized
			if g := secassess.LLMRTEligible(llmrtCoreFacts(facts), req, true); !g.OK || g.Normalized != wantTarget {
				t.Fatalf("the confirmed plan = ok %v normalized %q (%s)", g.OK, g.Normalized, g.Reason)
			}
			req.ConfirmTarget = "app_lane http://127.0.0.1:" + strconv.Itoa(tc.configured) + "/up/" + lane
			g := secassess.LLMRTEligible(llmrtCoreFacts(facts), req, true)
			if tc.want == tc.configured {
				if !g.OK {
					t.Errorf("the configured port is the bound one, so its confirmation must hold: %s", g.Reason)
				}
				return
			}
			if g.OK || g.Code != secassess.LLMRTRefusalConfirmMismatch {
				t.Fatalf("a confirmation naming the configured port %d = ok %v code %q, want %q", tc.configured, g.OK, g.Code, secassess.LLMRTRefusalConfirmMismatch)
			}
			if !strings.Contains(g.Reason, "127.0.0.1:"+strconv.Itoa(tc.want)) || strings.Contains(g.Reason, ":"+strconv.Itoa(tc.configured)) {
				t.Errorf("the refusal must name port %d and never %d: %s", tc.want, tc.configured, g.Reason)
			}
		})
	}
}

// TestLLMRTWireKeepsTheBoundPortAcrossAConfigSave: facts() reads the config file
// afresh (the settings and the lanes change without a restart), but a save
// never moves the port the proxy binds, so the wire keeps the one it was built
// with and not the file's.
func TestLLMRTWireKeepsTheBoundPortAcrossAConfigSave(t *testing.T) {
	cfgPath, cfg, _ := llmrtWireHome(t, 8820)
	w := &llmrtWire{ctx: context.Background(), cfg: cfg, configPath: cfgPath, proxyPort: 36203}
	first := w.facts(context.Background())
	if first.ProxyPort != 36203 {
		t.Fatalf("first read: proxy port %d, want 36203", first.ProxyPort)
	}
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.Replace(string(body), "port = 8820", "port = 7777", 1)
	if moved == string(body) {
		t.Fatal("the test config does not hold the port it edits")
	}
	if err := os.WriteFile(cfgPath, []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	if now := w.current().Proxy.Port; now != 7777 {
		t.Fatalf("the saved config reads port %d, want 7777", now)
	}
	// Drop the facts cache so the second read is a real one.
	w.mu.Lock()
	w.cachedT = time.Time{}
	w.mu.Unlock()
	if again := w.facts(context.Background()); again.ProxyPort != 36203 {
		t.Errorf("after a config save the wire names proxy port %d, want the bound 36203", again.ProxyPort)
	}
}

// TestLLMRTWireRefusesWhenNoProxyPortIsBound (ES-4): the port the red team may
// name is the one llmrtProxyPort gives start.go. With the proxy loop off nothing
// binds the port, and an address with no usable port names none either, so the
// wire is given 0, the facts say so and the plan is refused with the "not known"
// reason instead of aiming the attack set at whatever else listens there. With
// the loop on and a bound address the plan names that port.
func TestLLMRTWireRefusesWhenNoProxyPortIsBound(t *testing.T) {
	const lane = "support-bot"
	for _, tc := range []struct {
		name     string
		loopOn   bool
		addr     string // the address buildProxy returned
		wantPort int
	}{
		{"the proxy loop is on and bound", true, "127.0.0.1:36203", 36203},
		{"the proxy loop is off", false, "127.0.0.1:36203", 0},
		{"the proxy loop is off on the default port", false, "127.0.0.1:8820", 0},
		{"the loop is on and the address has no port", true, "127.0.0.1", 0},
		{"the loop is on and the address is empty", true, "", 0},
		{"the loop is on and the port is out of range", true, "127.0.0.1:99999", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, cfg, _ := llmrtWireHome(t, 8820)
			parsed, _ := proxyPortFromAddr(tc.addr)
			seam := dashboardLLMRT(context.Background(), cfg, cfgPath, llmrtProxyPort(tc.loopOn, parsed))
			facts := seam.Facts(context.Background())
			if facts.ProxyPort != tc.wantPort {
				t.Fatalf("facts name proxy port %d, want %d", facts.ProxyPort, tc.wantPort)
			}
			req := secassess.LLMRTRequest{Target: secassess.TargetAppLane, Lane: lane, Service: lane, Model: "local-model"}
			plan := secassess.LLMRTEligible(llmrtCoreFacts(facts), req, false)
			if tc.wantPort != 0 {
				if want := "app_lane http://127.0.0.1:" + strconv.Itoa(tc.wantPort) + "/up/" + lane; !plan.OK || plan.Normalized != want {
					t.Fatalf("plan = ok %v normalized %q (%s), want %q", plan.OK, plan.Normalized, plan.Reason, want)
				}
				return
			}
			if plan.OK || plan.Code != secassess.LLMRTRefusalAddress || !strings.Contains(plan.Reason, "proxy port is not known") {
				t.Fatalf("plan with no bound proxy port = ok %v code %q reason %q, want a refusal that says the port is not known", plan.OK, plan.Code, plan.Reason)
			}
			if plan.Normalized != "" {
				t.Errorf("a refused plan names a target: %q", plan.Normalized)
			}
			// A launch carrying a confirmation read before the port went away (the
			// address of the configured port, as a stale plan holds it) is refused
			// for the unknown port first (L6), never for the confirmation (L12), so
			// the developer is told what is wrong and a stale confirmation cannot
			// pass for a target that is not known.
			req.ConfirmTarget = "app_lane http://127.0.0.1:8820/up/" + lane
			launch := secassess.LLMRTEligible(llmrtCoreFacts(facts), req, true)
			if launch.OK || launch.Rule != "L6" || launch.Code != secassess.LLMRTRefusalAddress || !strings.Contains(launch.Reason, "proxy port is not known") {
				t.Errorf("launch with no bound proxy port and a stale confirmation = ok %v rule %q code %q reason %q, want the L6 refusal that says the port is not known", launch.OK, launch.Rule, launch.Code, launch.Reason)
			}
			if launch.Code == secassess.LLMRTRefusalConfirmMismatch || launch.Normalized != "" {
				t.Errorf("the launch was refused as a confirmation mismatch or names a target: code %q normalized %q", launch.Code, launch.Normalized)
			}
		})
	}
}

// TestNodeDashboardOptionsHandsTheLLMRTTheDepsProxyPort (ES-1): the shared
// builder gives the red team's seam exactly the port its deps carry, never
// [proxy].port of the config it was built with, so what start.go puts in
// nodeDashboardDeps.ProxyPort is what a plan names.
func TestNodeDashboardOptionsHandsTheLLMRTTheDepsProxyPort(t *testing.T) {
	for _, tc := range []struct {
		name string
		port int
	}{
		{"a bound port that is not the configured one", 36203},
		{"no bound port", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _, _ := llmrtWireHome(t, 8820)
			ctx := context.Background()
			cfg, database, cleanup, err := loadConfigAndDB(ctx, cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)
			gov := newNodeGovernanceHandle(governanceIdentityLoader(store.New(database)), slog.Default())
			opts := nodeDashboardOptions(nodeDashboardDeps{
				Ctx: ctx, Cfg: cfg, ConfigPath: cfgPath, ResolvedConfigPath: cfgPath,
				DB: database, Governance: gov, ProxyPort: tc.port,
				EnrolManager: enrolManagerFor(cfgPath, false, gov),
			})
			if opts.LLMRT == nil || opts.LLMRT.Facts == nil {
				t.Fatal("the builder wired no LLM red team seam in a build that carries the module")
			}
			if cfg.Proxy.Port != 8820 {
				t.Fatalf("the test config reads proxy port %d, want 8820", cfg.Proxy.Port)
			}
			if got := opts.LLMRT.Facts(ctx).ProxyPort; got != tc.port {
				t.Errorf("the seam's facts name proxy port %d, want the deps' %d", got, tc.port)
			}
		})
	}
}
