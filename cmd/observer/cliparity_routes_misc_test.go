//go:build !sbo_omit_processobs && !sbo_omit_codeintel && !sbo_omit_archive && !sbo_omit_terminals && !sbo_omit_security && !sbo_omit_security_trust && !sbo_omit_cloud_intelligence && !sbo_omit_proxy_routing

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/service"
)

// miscTwinMux mounts every T18.3 route over the tag fixture, with caller as
// the dashboard's connection-owner check (nil: none).
func miscTwinMux(t *testing.T, cfgPath string, caller func(context.Context, netip.AddrPort, netip.AddrPort) (string, string)) cliTwinFixture {
	t.Helper()
	env := cliTwinEnv{ConfigPath: cfgPath, DB: fixtureDB(t, cfgPath), Caller: caller}
	mux := http.NewServeMux()
	for _, rt := range cliTwinDashboardRoutes(env) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	return cliTwinFixture{cfgPath: cfgPath, mux: mux}
}

// TestCLITwinMiscRoutes covers cloud job, routing import-benchmark, org
// policy repair, org emit-managed-settings and service status/logs.
func TestCLITwinMiscRoutes(t *testing.T) {
	cfgPath := newTagCLIFixture(t)
	// The routes' components are off by default in the developer edition;
	// the fixture node turns them on, as a node using these pages has.
	appendSelectionIfInactive(t, cfgPath, "cloud.intelligence", "proxy.routing", "integration.service")
	f := miscTwinMux(t, cfgPath, nil)
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	recPath := policyFamilyRecordPath(cfg)
	if err := os.WriteFile(recPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	bench := `{"version":"routerbench-2026-05","source":"RouterBench","scores":[{"model":"frontier-x","coding_score":0.9},{"model":"small-z","coding_score":0.3}]}`
	benchBody, _ := json.Marshal(map[string]string{"name": "b.json", "content": bench})

	for _, tc := range []struct {
		name, method, path, body string
		noToken                  bool
		status                   int
		want                     []string
	}{
		// cloud job
		{name: "cloud job local id", method: "GET", path: "/api/cloud/jobs/job_abc", status: 400, want: []string{"LOCAL outbox id"}},
		{name: "cloud job no grant", method: "GET", path: "/api/cloud/jobs/cj-1", status: 409, want: []string{"no live consent grant"}},
		// routing import-benchmark
		{name: "benchmark without token", method: "POST", path: "/api/routing/benchmark/check", body: string(benchBody), noToken: true, status: 403},
		{name: "benchmark empty", method: "POST", path: "/api/routing/benchmark/check", body: `{"name":"x"}`, status: 400},
		{name: "benchmark unknown field", method: "POST", path: "/api/routing/benchmark/check", body: `{"file":"x"}`, status: 400},
		{name: "benchmark invalid", method: "POST", path: "/api/routing/benchmark/check", body: `{"content":"{\"source\":\"X\",\"scores\":[]}"}`, status: 422},
		{name: "benchmark ok", method: "POST", path: "/api/routing/benchmark/check", body: string(benchBody), status: 200, want: []string{"RouterBench@routerbench-2026-05", `"model":"frontier-x"`}},
		// org policy repair
		{name: "repair without token", method: "POST", path: "/api/enrolment/policy-families/repair", body: `{}`, noToken: true, status: 403},
		{name: "repair", method: "POST", path: "/api/enrolment/policy-families/repair", body: `{}`, status: 200, want: []string{`"repaired":true`, ".corrupt-"}},
		{name: "repair again", method: "POST", path: "/api/enrolment/policy-families/repair", body: `{}`, status: 200, want: []string{`"repaired":false`}},
		// org emit-managed-settings
		{name: "emit bad provider", method: "GET", path: "/api/org/managed-settings?provider=vim", status: 400},
		{name: "emit bad url", method: "GET", path: "/api/org/managed-settings?gateway_base_url=ftp://x", status: 400},
		{name: "emit bad switch", method: "GET", path: "/api/org/managed-settings?no_mcp=maybe", status: 400},
		{name: "emit codex", method: "GET", path: "/api/org/managed-settings?provider=codex&target_os=linux", status: 200, want: []string{`"name":"managed_config.toml"`, `"name":"requirements.toml"`}},
		// service logs
		{name: "logs bad lines", method: "GET", path: "/api/service/logs?lines=0", status: 400},
		{name: "status bad system", method: "GET", path: "/api/service/status?system=x", status: 400},
	} {
		code, _, raw := f.do(t, tc.method, tc.path, tc.body, tc.noToken)
		if code != tc.status {
			t.Errorf("%s: status %d, want %d: %s", tc.name, code, tc.status, raw)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(raw, w) {
				t.Errorf("%s: body lacks %q: %s", tc.name, w, raw)
			}
		}
	}

	// The route prints exactly what the verb prints.
	cliOut, err := runCLITwinVerb(t, cfgPath, "org", "emit-managed-settings", "--target-os", "linux")
	if err != nil {
		t.Fatal(err)
	}
	if _, obj, raw := f.do(t, "GET", "/api/org/managed-settings?target_os=linux", "", false); obj["text"] != cliOut {
		t.Fatalf("route text differs from the verb's output:\nverb:\n%s\nroute: %s", cliOut, raw)
	}
}

// TestCLITwinServiceRoutes pins the service routes to the verbs' command
// resolution and the refusal where there is no service manager.
func TestCLITwinServiceRoutes(t *testing.T) {
	origL, origS := launchdAvailable, systemdAvailable
	t.Cleanup(func() { launchdAvailable, systemdAvailable = origL, origS })
	launchdAvailable = func() bool { return false }

	systemdAvailable = func() bool { return false }
	// No service manager is a normal state: the status read answers 200
	// with available=false and the reason (v1.49.2 N5), never a 409 a
	// browser logs as an error; the click-only logs read keeps the 409.
	rr := httptest.NewRecorder()
	serviceStatusHandler(rr, httptest.NewRequest("GET", "/api/service/status", nil))
	var view map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &view); rr.Code != 200 || err != nil {
		t.Fatalf("no systemd: %d %s", rr.Code, rr.Body.String())
	}
	if view["available"] != false || view["code"] != "no_service_manager" || !strings.Contains(fmt.Sprint(view["reason"]), "no supported service manager") {
		t.Fatalf("no systemd: want available=false with the reason, got %s", rr.Body.String())
	}
	// A capture keeps the verb's fields flat beside available=true.
	b, _ := json.Marshal(serviceStatusView{serviceCapture: serviceCapture{Command: "systemctl --user status x", Output: "ok", ExitCode: 3}, Available: true})
	if got := string(b); got != `{"command":"systemctl --user status x","output":"ok","exit_code":3,"available":true}` {
		t.Errorf("status shape: %s", got)
	}
	rr = httptest.NewRecorder()
	serviceLogsHandler(rr, httptest.NewRequest("GET", "/api/service/logs", nil))
	if rr.Code != 409 || !strings.Contains(rr.Body.String(), "no_service_manager") {
		t.Fatalf("no systemd logs: %d %s", rr.Code, rr.Body.String())
	}

	systemdAvailable = func() bool { return true }
	var got []service.Command
	record := func(c service.Command) error { got = append(got, c); return nil }
	if err := runServiceLifecycle("status", false, record); err != nil {
		t.Fatal(err)
	}
	if err := runServiceLogs(false, false, 50, record); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl --user status " + service.UnitName, "journalctl --user -u " + service.UnitName + " -n 50"}
	for i, c := range got {
		if line := c.Name + " " + strings.Join(c.Args, " "); line != want[i] {
			t.Errorf("command %d: %q, want %q", i, line, want[i])
		}
	}
}

// TestCLITwinConfigMigrateRoute: the dry run lists the rename, the POST
// performs it with a backup, and the file is current afterwards.
func TestCLITwinConfigMigrateRoute(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[compression.code_graph]\nenabled = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := cliTwinEnv{ConfigPath: cfgPath}
	mux := http.NewServeMux()
	for _, rt := range miscCLITwinRoutes(env) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	f := cliTwinFixture{cfgPath: cfgPath, mux: mux}

	if code, _, raw := f.do(t, "GET", "/api/config/migrate", "", false); code != 200 || !strings.Contains(raw, `"to":"codeintel.enabled"`) || !strings.Contains(raw, `"dry_run":true`) {
		t.Fatalf("dry run: %d %s", code, raw)
	}
	if code, _, _ := f.do(t, "POST", "/api/config/migrate", `{}`, true); code != 403 {
		t.Fatalf("migrate without token: %d", code)
	}
	if code, _, raw := f.do(t, "POST", "/api/config/migrate", `{}`, false); code != 200 || !strings.Contains(raw, `"migrated":true`) {
		t.Fatalf("migrate: %d %s", code, raw)
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Fatalf("no backup: %v", err)
	}
	if code, _, raw := f.do(t, "GET", "/api/config/migrate", "", false); code != 200 || !strings.Contains(raw, `"changes":[]`) {
		t.Fatalf("after migrate: %d %s", code, raw)
	}
}
