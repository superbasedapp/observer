package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/planechoice"
)

// appsonly_test.go covers app-only edge mode (apps seam build contract
// 2.10, decision D5): what `observer start` keeps from starting, the CLI's
// --app-only / --full and the managed-node refusal.

// TestAppsOnlyStartSkipsHooksProxyWatcher: with app-only in force the hook
// auto-registration, the proxy and the watcher do not start, and nothing
// else is stopped; with it off nothing is.
func TestAppsOnlyStartSkipsHooksProxyWatcher(t *testing.T) {
	for _, tc := range []struct {
		what string
		skip bool
	}{
		{appsOnlyHooks, true},
		{appsOnlyProxy, true},
		{appsOnlyWatcher, true},
		{"retention", false},
		{"db-maintenance", false},
		{"hook-lifecycle", false},
	} {
		if got := appsOnlySkips(true, tc.what); got != tc.skip {
			t.Errorf("appsOnlySkips(true, %q) = %v, want %v", tc.what, got, tc.skip)
		}
		if appsOnlySkips(false, tc.what) {
			t.Errorf("appsOnlySkips(false, %q) = true: off must stop nothing", tc.what)
		}
	}
	// The proxy and the watcher are gatedGroup loop names: the group skips
	// them, says why, and still runs a core loop.
	snap := componentstate.Resolve(config.ComponentsConfig{}, fullNodeIDs())
	var out bytes.Buffer
	g := newGatedGroup(namedGroup{}, snap, &out)
	g.appsOnly = true
	for _, name := range []string{appsOnlyProxy, appsOnlyWatcher} {
		if _, ok := daemonLoopComponents[name]; !ok {
			t.Fatalf("%q is not a daemon loop name", name)
		}
		g.Go(name, func() error {
			t.Errorf("%s ran in app-only mode", name)
			return nil
		})
		if g.allowed(name) {
			t.Errorf("allowed(%q) = true in app-only mode", name)
		}
	}
	if len(g.skipped) != 2 || !strings.Contains(out.String(), "observer apps on --full") {
		t.Fatalf("skipped=%v out=%q", g.skipped, out.String())
	}
	if !g.allowed("retention") {
		t.Error("a core loop must still start in app-only mode")
	}
}

// TestAppsOnlyPostureManagedNeedsOrgPermission: decision D5. An individual
// machine runs app-only when set; a managed one only when its signed
// governance pins observer.apps_only = true; an unreadable posture refuses.
func TestAppsOnlyPostureManagedNeedsOrgPermission(t *testing.T) {
	saved, savedEnr := appsOnlyGovernance, appsOnlyEnrolledManaged
	t.Cleanup(func() { appsOnlyGovernance, appsOnlyEnrolledManaged = saved, savedEnr })
	managed := func(c config.Config) config.Config {
		c.Guard.Lock.TenancyKnown, c.Guard.Lock.Managed = true, true
		return c
	}
	// A tampered lock: it expects an org but no longer verifies, so the
	// loader leaves TenancyKnown false (review H2).
	tampered := func(c config.Config) config.Config {
		c.Guard.Lock.OrgExpected = true
		return c
	}
	set := config.Config{}
	set.Observer.AppsOnly = true
	for _, tc := range []struct {
		name          string
		cfg           config.Config
		enrolled      bool  // the stored enrolment is managed
		enrErr        error // the enrolment cannot be read
		gov           govern.Effective
		govErr        error
		wantOn        bool
		wantRefusedIn string
	}{
		{"unset", config.Config{}, false, nil, govern.Effective{}, nil, false, ""},
		{"individual", set, false, nil, govern.Effective{}, nil, true, ""},
		{"managed without pin", managed(set), false, nil, govern.Effective{Managed: true, OrgName: "Acme"}, nil, false, "Acme requires coding-agent capture"},
		{"managed pinned false", managed(set), false, nil, govern.Effective{Managed: true, OrgName: "Acme", Pinned: map[string]any{govern.AppsOnlyPinKey: false}}, nil, false, "Acme requires"},
		{"managed pinned true", managed(set), false, nil, govern.Effective{Managed: true, OrgName: "Acme", Pinned: map[string]any{govern.AppsOnlyPinKey: true}}, nil, true, ""},
		{"managed unreadable", managed(set), false, nil, govern.Effective{}, errors.New("no db"), false, "your organization requires"},
		// Review H2: a tampered lock still reads managed, and a managed
		// enrolment with no lock is managed; a governance with no grant
		// (Managed false) never reads as the individual default.
		{"tampered lock refused", tampered(set), false, nil, govern.Effective{OrgName: "Acme"}, nil, false, "Acme requires coding-agent capture"},
		{"tampered lock pinned true", tampered(set), false, nil, govern.Effective{Pinned: map[string]any{govern.AppsOnlyPinKey: true}}, nil, true, ""},
		{"managed enrolment, no lock, refused", set, true, nil, govern.Effective{OrgName: "Acme"}, nil, false, "Acme requires coding-agent capture"},
		{"managed enrolment, no lock, pinned true", set, true, nil, govern.Effective{Pinned: map[string]any{govern.AppsOnlyPinKey: true}}, nil, true, ""},
		{"enrolment unreadable refused", set, false, errors.New("db locked"), govern.Effective{}, nil, false, "your organization requires"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appsOnlyGovernance = func(context.Context, string) (govern.Effective, error) { return tc.gov, tc.govErr }
			appsOnlyEnrolledManaged = func(context.Context, string) (bool, error) { return tc.enrolled, tc.enrErr }
			on, refused := appsOnlyPosture(context.Background(), "", tc.cfg)
			if on != tc.wantOn {
				t.Errorf("on = %v, want %v", on, tc.wantOn)
			}
			if (tc.wantRefusedIn == "") != (refused == "") || !strings.Contains(refused, tc.wantRefusedIn) {
				t.Errorf("refused = %q, want containing %q", refused, tc.wantRefusedIn)
			}
		})
	}
	// The refusal carries the next step and a link (D8).
	g := appsOnlyRefusedGuidance(appsOnlyRefusedReason("Acme"))
	for _, want := range []string{"Acme requires coding-agent capture", "admin", "observer apps on --full", "/settings?section=observability"} {
		if !strings.Contains(g, want) {
			t.Errorf("guidance %q lacks %q", g, want)
		}
	}
}

// TestAppsOnCLIAppOnlyFlag: `apps on --app-only` sets [observer] apps_only
// and `--full` clears it (with no daemon, through the key writer), the two
// flags cannot be combined, and status prints the mode.
func TestAppsOnCLIAppOnlyFlag(t *testing.T) {
	skipWithoutObs(t)
	e := newAppsCLIEnv(t)
	appsOnly := func() bool {
		t.Helper()
		cfg, err := config.Load(config.LoadOptions{GlobalPath: e.cfgPath})
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Observer.AppsOnly
	}
	if _, err := e.run(t, "", "on", "--yes", "--app-only", "--full"); err == nil {
		t.Fatal("--app-only with --full must fail")
	}
	out, err := e.run(t, "", "on", "--yes", "--app-only")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !appsOnly() || !e.configOn(t) {
		t.Fatalf("apps_only=%v observability=%v after --app-only", appsOnly(), e.configOn(t))
	}
	for _, want := range []string{"runs AI Apps only on this machine", "Mode: app-only from the next start"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out, err = e.run(t, "", "status")
	if err != nil || !strings.Contains(out, "mode: app-only") {
		t.Fatalf("status: %v\n%s", err, out)
	}
	out, err = e.run(t, "", "on", "--yes", "--full")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if appsOnly() {
		t.Fatal("apps_only still set after --full")
	}
	out, err = e.run(t, "", "status")
	if err != nil || !strings.Contains(out, "mode: full") {
		t.Fatalf("status: %v\n%s", err, out)
	}
}

// TestAppsOnlyWriteRefusedOnManagedNode: the key writer's check refuses
// app-only where the organization does not allow it, with the guidance, and
// allows it on an individual machine.
func TestAppsOnlyWriteRefusedOnManagedNode(t *testing.T) {
	saved, savedEnr := appsOnlyGovernance, appsOnlyEnrolledManaged
	t.Cleanup(func() { appsOnlyGovernance, appsOnlyEnrolledManaged = saved, savedEnr })
	appsOnlyEnrolledManaged = func(context.Context, string) (bool, error) { return false, nil }
	appsOnlyGovernance = func(context.Context, string) (govern.Effective, error) {
		return govern.Effective{Managed: true, OrgName: "Acme"}, nil
	}
	var cfg config.Config
	if why := appsOnlyWriteRefusal(context.Background(), "", cfg); why != "" {
		t.Fatalf("individual machine refused: %q", why)
	}
	cfg.Guard.Lock.TenancyKnown, cfg.Guard.Lock.Managed = true, true
	why := appsOnlyWriteRefusal(context.Background(), "", cfg)
	for _, want := range []string{"Acme requires coding-agent capture", "observer apps on --full", "/settings?section=observability"} {
		if !strings.Contains(why, want) {
			t.Errorf("refusal %q lacks %q", why, want)
		}
	}
	if err := appsOnlyCLIRefusal(errAppsKeyRefused.Error() + ": " + why); !strings.HasPrefix(err.Error(), "AI Apps only was not changed: Acme") {
		t.Errorf("CLI refusal = %v", err)
	}
}

// TestAppsOnCLIAppOnlyWithADaemon: with a daemon the CLI sends apps_only in
// the enable body and leaves the write to the daemon; a daemon that ignores
// the field (older than the seam) gets the key written by the CLI.
func TestAppsOnCLIAppOnlyWithADaemon(t *testing.T) {
	skipWithoutObs(t)
	for _, tc := range []struct {
		name        string
		daemonSets  bool
		wantCLIWrit bool
	}{
		{"daemon sets it", true, false},
		{"older daemon ignores it", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newAppsCLIEnv(t)
			var (
				mu   sync.Mutex
				sent []map[string]any
			)
			mux := http.NewServeMux()
			mux.HandleFunc("/api/apps/status", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"in_build":true,"component":"active","on":true,"configured_on":true,"hot_enable":true,"receiver":{"state":"listening","http_addr":"127.0.0.1:4318"},"consent":{"sentence":"Stays on this machine."},"confirm_token":"tok"}`)
			})
			mux.HandleFunc("/api/apps/enable", func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				sent = append(sent, body)
				mu.Unlock()
				pending := `[]`
				if tc.daemonSets {
					pending = `["` + appsPendingAppsOnly + `"]`
				}
				_, _ = io.WriteString(w, `{"outcome":"on","ok":true,"message":"AI Apps is on.","receiver":{"state":"listening","http_addr":"127.0.0.1:4318"},"pending_next_start":`+pending+`}`)
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			resolveDaemonHandoff = func(context.Context, string) daemonTarget {
				return daemonTarget{Base: srv.URL, Use: true, Listening: true}
			}
			out, err := e.run(t, "", "on", "--yes", "--no-open", "--app-only")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(sent) != 1 || sent[0]["apps_only"] != true || sent[0]["source"] != "cli" {
				t.Fatalf("enable bodies = %v", sent)
			}
			cfg, err := config.Load(config.LoadOptions{GlobalPath: e.cfgPath})
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Observer.AppsOnly != tc.wantCLIWrit {
				t.Errorf("config apps_only = %v, want %v", cfg.Observer.AppsOnly, tc.wantCLIWrit)
			}
			if !strings.Contains(out, "Mode: app-only") {
				t.Errorf("output lacks the mode line:\n%s", out)
			}
		})
	}
}

// TestAppsStatusLinesModeAndServedApps: the mode line in each posture and
// one line per served app, the stale ones naming the published version.
func TestAppsStatusLinesModeAndServedApps(t *testing.T) {
	base := appsStatusBody{InBuild: true, Component: planechoice.ComponentActive, On: true, ConfiguredOn: true}
	st := base
	st.AppsOnly, st.AppsOnlyEffective = true, true
	st.ServedApps = []planechoice.ServedApp{
		{Service: "checkout", Environment: "prod", Route: "in-sdk", RouteSource: "sdk_file", PolicyVersion: 11, OrgPublishedVersion: 12, Stale: true, SDKLang: "python", SDKVersion: "1.48.0", LastSeenAt: "2026-12-02T10:00:00Z"},
		{Service: "search", Route: "edge", RouteSource: "env", PolicyVersion: 0},
	}
	got := strings.Join(appsStatusLines(st, true), "\n")
	for _, want := range []string{"mode: app-only", "Apps served", "checkout (prod)  route in-sdk (sdk_file)  policy v11, the organization published v12  python 1.48.0", "search  route edge (env)  policy v0"} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	refused := base
	refused.AppsOnly, refused.AppsOnlyRefused = true, appsOnlyRefusedReason("Acme")
	if got := strings.Join(appsStatusLines(refused, true), "\n"); !strings.Contains(got, "mode: full (app-only refused: Acme requires") {
		t.Errorf("refused status:\n%s", got)
	}
	if got := strings.Join(appsStatusLines(base, true), "\n"); !strings.Contains(got, "mode: full") || strings.Contains(got, "Apps served") {
		t.Errorf("default status:\n%s", got)
	}
}
