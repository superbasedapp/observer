//go:build !sbo_omit_processobs && !sbo_omit_codeintel && !sbo_omit_archive && !sbo_omit_terminals && !sbo_omit_security && !sbo_omit_security_trust

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/attachsock"
)

// cliTwinFixture is a config + database the T18.3 routes run against: the
// tag fixture's sessions (abc111, abc222, zzz999), the mcp-audit seed rows,
// a temp archive file and a temp managed-workspaces root.
type cliTwinFixture struct {
	cfgPath, wsRoot string
	mux             *http.ServeMux
}

func newCLITwinFixture(t *testing.T) cliTwinFixture {
	t.Helper()
	cfgPath := newTagCLIFixture(t)
	dir := filepath.Dir(cfgPath)
	wsRoot := filepath.Join(dir, "workspaces")
	extra := "\n[archive]\npath = \"" + filepath.ToSlash(filepath.Join(dir, "archive.db")) + "\"\n" +
		"\n[terminal.sandbox]\nworkspaces_dir = \"" + filepath.ToSlash(wsRoot) + "\"\n"
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(extra); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	seedAuditRows(t, filepath.Join(dir, "observer.db"))
	env := cliTwinEnv{ConfigPath: cfgPath, DB: fixtureDB(t, cfgPath)}
	mux := http.NewServeMux()
	for _, rt := range cliTwinDashboardRoutes(env) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	return cliTwinFixture{cfgPath: cfgPath, wsRoot: wsRoot, mux: mux}
}

// do sends one request; a write carries the confirm double-submit unless
// noToken.
func (f cliTwinFixture) do(t *testing.T, method, path, body string, noToken bool) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		if !noToken {
			tok := strings.Repeat("ab", 32)
			req.Header.Set(cliTwinConfirmHeader, tok)
			req.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: tok})
		}
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	raw := rr.Body.String()
	var obj map[string]any
	_ = json.Unmarshal([]byte(raw), &obj)
	return rr.Code, obj, raw
}

// runCLI runs `observer <args> --config cfg` through the real root.
func runCLITwinVerb(t *testing.T, cfgPath string, args ...string) (string, error) {
	t.Helper()
	root := newRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append(args, "--config", cfgPath))
	err := root.Execute()
	return out.String(), err
}

// TestCLITwinRoutes walks every T18.3 route: its answer, its refusals, and
// that a write needs the confirm token.
func TestCLITwinRoutes(t *testing.T) {
	requireComponents(t, "integration.mcp-server", "processobs", "codeintel", "archive", "terminals", "analytics")
	f := newCLITwinFixture(t)
	if err := os.MkdirAll(filepath.Join(f.wsRoot, "w1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.wsRoot, "w1", "meta.json"), []byte(`{"source":"clone-local","origin":"/src/p","run_id":"r1","created_at":"2026-12-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	absMissing := filepath.Join(t.TempDir(), "proj")

	for _, tc := range []struct {
		name, method, path, body string
		noToken                  bool
		status                   int
		want                     []string // substrings of the raw body
		// component, when set, is the one the route's verb belongs to beyond
		// the requireComponents set above: where this build leaves it
		// inactive by default (the no_obs build compiles obs out) the route
		// answers the gate's 404 naming it, not the handler (D-535).
		component string
	}{
		// sessions hold / release / holds
		{name: "holds empty", method: "GET", path: "/api/sessions/holds", status: 200, want: []string{`"holds":[]`, `"scope":"node"`}},
		{name: "hold without token", method: "POST", path: "/api/sessions/holds/hold", body: `{"session_id":"zzz"}`, noToken: true, status: 403},
		{name: "hold unknown field", method: "POST", path: "/api/sessions/holds/hold", body: `{"session":"zzz"}`, status: 400},
		{name: "hold no id", method: "POST", path: "/api/sessions/holds/hold", body: `{}`, status: 400},
		{name: "hold by prefix", method: "POST", path: "/api/sessions/holds/hold", body: `{"session_id":"zzz","note":"audit"}`, status: 200, want: []string{`"session_id":"zzz999"`, `"created":true`}},
		{name: "hold again", method: "POST", path: "/api/sessions/holds/hold", body: `{"session_id":"zzz999"}`, status: 200, want: []string{`"created":false`}},
		{name: "hold ambiguous", method: "POST", path: "/api/sessions/holds/hold", body: `{"session_id":"abc"}`, status: 400, want: []string{"matches 2 sessions"}},
		{name: "hold unknown", method: "POST", path: "/api/sessions/holds/hold", body: `{"session_id":"nope"}`, status: 404},
		{name: "holds lists it", method: "GET", path: "/api/sessions/holds", status: 200, want: []string{`"session_id":"zzz999"`, `"note":"audit"`}},
		{name: "release", method: "POST", path: "/api/sessions/holds/release", body: `{"session_id":"zzz"}`, status: 200, want: []string{`"released":true`}},
		{name: "release again", method: "POST", path: "/api/sessions/holds/release", body: `{"session_id":"zzz999"}`, status: 404, want: []string{"is not held"}},
		// mcp-audit
		{name: "audit list", method: "GET", path: "/api/mcp-audit/list?since=1h", status: 200, want: []string{`"Tool":"get_file"`, `"Tool":"get_symbols"`}},
		{name: "audit list by tool", method: "GET", path: "/api/mcp-audit/list?tool=get_symbols", status: 200, want: []string{`"Tool":"get_symbols"`}},
		{name: "audit list bad since", method: "GET", path: "/api/mcp-audit/list?since=yesterday", status: 400},
		{name: "audit denied", method: "GET", path: "/api/mcp-audit/denied", status: 200, want: []string{`"/secret.env"`, `"ResponseOK":false`}},
		{name: "audit stats", method: "GET", path: "/api/mcp-audit/stats", status: 200, want: []string{`"Total":4`, `"Denied":1`}},
		{name: "audit top paths", method: "GET", path: "/api/mcp-audit/top-paths?limit=1", status: 200, want: []string{`"Path":"/a.go"`, `"Calls":2`}},
		{name: "purge unconfirmed", method: "POST", path: "/api/mcp-audit/purge", body: `{"older_than":"150s"}`, status: 400, want: []string{"--yes"}},
		{name: "purge bad window", method: "POST", path: "/api/mcp-audit/purge", body: `{"older_than":"0s","confirm":true}`, status: 400},
		{name: "purge without token", method: "POST", path: "/api/mcp-audit/purge", body: `{"older_than":"150s","confirm":true}`, noToken: true, status: 403},
		{name: "purge", method: "POST", path: "/api/mcp-audit/purge", body: `{"older_than":"150s","confirm":true}`, status: 200, want: []string{`"deleted":2`}},
		{name: "stats after purge", method: "GET", path: "/api/mcp-audit/stats?since=", status: 200, want: []string{`"Total":2`}},
		// handoff list, eval scorers
		{name: "handoffs", method: "GET", path: "/api/handoffs", status: 200, want: []string{`"handoffs":[]`}},
		{name: "eval scorers", method: "GET", path: "/api/eval/scorers", status: 200, want: []string{`"scorers":[`}, component: "obs"},
		// process
		{name: "process status", method: "GET", path: "/api/process/status", status: 200, want: []string{`"backend"`, `"total":0`}},
		{name: "process stats", method: "GET", path: "/api/process/stats", status: 200, want: []string{`"sessions":[]`, `"budget"`}},
		{name: "process compact bad before", method: "POST", path: "/api/process/compact", body: `{"before":"soon","dry_run":true}`, status: 400},
		// code index
		{name: "index status", method: "GET", path: "/api/codeintel/index/status", status: 200, want: []string{`"projects":[]`, `"archived":[]`}},
		{name: "index delete relative", method: "POST", path: "/api/codeintel/index/delete", body: `{"path":"rel/dir"}`, status: 400},
		{name: "index delete recursive none", method: "POST", path: "/api/codeintel/index/delete", body: `{"path":"` + absMissing + `","recursive":true}`, status: 200, want: []string{`"deleted":[]`}},
		{name: "index ignore", method: "POST", path: "/api/codeintel/index/ignore", body: `{"path":"` + absMissing + `"}`, status: 200, want: []string{`"ignore_line":"ignore_paths = [`, `proj`}},
		// archive
		{name: "archive status", method: "GET", path: "/api/storage/archive/status", status: 200, want: []string{`"enabled":false`, `"codeintel_projects_archived":0`}},
		{name: "rehydrate relative", method: "POST", path: "/api/storage/archive/rehydrate", body: `{"project":"x"}`, status: 400},
		{name: "rehydrate not archived", method: "POST", path: "/api/storage/archive/rehydrate", body: `{"project":"` + absMissing + `"}`, status: 200, want: []string{`"result":"not-archived"`}},
		// managed workspaces
		{name: "workspaces", method: "GET", path: "/api/terminal/workspaces", status: 200, want: []string{`"id":"w1"`, `"origin":"/src/p"`}},
		{name: "workspace rm escape", method: "POST", path: "/api/terminal/workspaces/rm", body: `{"id":"../w1"}`, status: 400},
		{name: "workspace rm", method: "POST", path: "/api/terminal/workspaces/rm", body: `{"id":"w1"}`, status: 200, want: []string{`"removed":"w1"`}},
		{name: "workspace rm again", method: "POST", path: "/api/terminal/workspaces/rm", body: `{"id":"w1"}`, status: 404},
		// trust revoke: input checks (the revoke itself is TestCLITwinTrustRevokeMatchesVerb)
		{name: "revoke relative dir", method: "POST", path: "/api/security/trust/revoke", body: `{"dir":"x","digest":"d"}`, status: 400},
		{name: "revoke no digest", method: "POST", path: "/api/security/trust/revoke", body: `{"dir":"/tmp"}`, status: 400},
		// a write needs a JSON body
		{name: "stop needs run", method: "POST", path: "/api/terminal/runs/stop", body: `{}`, status: 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, raw := f.do(t, tc.method, tc.path, tc.body, tc.noToken)
			if tc.component != "" && !defaultActive(tc.component) {
				if status != http.StatusNotFound || !strings.Contains(raw, `"component_not_installed"`) || !strings.Contains(raw, `"detail":"`+tc.component+`"`) {
					t.Fatalf("%s %s with %s inactive = %d, want the gate's 404 naming it: %s", tc.method, tc.path, tc.component, status, raw)
				}
				return
			}
			if status != tc.status {
				t.Fatalf("%s %s = %d, want %d: %s", tc.method, tc.path, status, tc.status, raw)
			}
			for _, w := range tc.want {
				if !strings.Contains(raw, w) {
					t.Errorf("body %s lacks %q", raw, w)
				}
			}
		})
	}

	t.Run("write needs JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/sessions/holds/hold", strings.NewReader(`{"session_id":"zzz"}`))
		rr := httptest.NewRecorder()
		f.mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("status %d, want 415", rr.Code)
		}
	})
}

// TestCLITwinProcessCompactMatchesVerb: the route answers what `process
// compact --dry-run` prints, from the same runProcessCompact.
func TestCLITwinProcessCompactMatchesVerb(t *testing.T) {
	requireComponents(t, "processobs")
	f := newCLITwinFixture(t)
	cliOut, cliErr := runCLITwinVerb(t, f.cfgPath, "process", "compact", "--dry-run")
	status, obj, raw := f.do(t, "POST", "/api/process/compact", `{"dry_run":true}`, false)
	if cliErr != nil {
		if status == http.StatusOK || !strings.Contains(raw, strings.TrimPrefix(cliErr.Error(), "Error: ")) {
			t.Fatalf("verb failed with %v but the route answered %d %s", cliErr, status, raw)
		}
		return
	}
	if status != http.StatusOK {
		t.Fatalf("route %d %s, verb ok:\n%s", status, raw, cliOut)
	}
	if got, _ := obj["output"].(string); !strings.Contains(cliOut, strings.TrimSpace(got)) {
		t.Fatalf("route output %q is not what the verb printed %q", got, cliOut)
	}
}

// TestCLITwinTrustRevokeMatchesVerb: the route refuses exactly as `security
// trust revoke` does (component state, or no such accept).
func TestCLITwinTrustRevokeMatchesVerb(t *testing.T) {
	f := newCLITwinFixture(t)
	dir := t.TempDir()
	_, cliErr := runCLITwinVerb(t, f.cfgPath, "security", "trust", "revoke", "sha256:none", "--dir", dir)
	status, _, raw := f.do(t, "POST", "/api/security/trust/revoke", `{"dir":"`+dir+`","digest":"sha256:none"}`, false)
	if cliErr == nil {
		t.Fatalf("verb revoked a digest nobody accepted")
	}
	if status == http.StatusOK {
		t.Fatalf("route revoked a digest nobody accepted: %s", raw)
	}
	if status == http.StatusNotFound && strings.Contains(raw, "component_not_installed") {
		return // the verb gate refused too (cliErr above)
	}
	if !strings.Contains(raw, "no accept of sha256:none") && !strings.Contains(raw, "not active") {
		t.Fatalf("route answered %d %s; the verb said %v", status, raw, cliErr)
	}
}

// TestCLITwinTerminalStopUsesControlCall: the stop goes through controlCall
// with op stop and the named run (the seam `terminals stop` dials, whose
// StopRun records cli_stop), and maps the daemon's refusal codes.
func TestCLITwinTerminalStopUsesControlCall(t *testing.T) {
	requireComponents(t, "terminals")
	f := newCLITwinFixture(t)
	old := controlCall
	t.Cleanup(func() { controlCall = old })
	var got []attachsock.ControlRequest
	controlCall = func(_ context.Context, _ string, req attachsock.ControlRequest) (attachsock.ControlResult, error) {
		got = append(got, req)
		switch req.Run {
		case "run-ok":
			return attachsock.ControlResult{Run: &attachsock.RunInfo{RunID: "run-ok", State: "ended"}}, nil
		case "run-foreign":
			return attachsock.ControlResult{}, &attachsock.ControlError{Code: attachsock.CodeNotStoppable, Message: "not a terminal this daemon owns"}
		}
		return attachsock.ControlResult{}, &attachsock.ControlError{Code: attachsock.CodeNotFound, Message: "no run " + req.Run}
	}
	for _, tc := range []struct {
		run    string
		status int
		want   string
	}{
		{"run-ok", 200, `"run_id":"run-ok"`},
		{"run-foreign", 409, `"code":"not_stoppable"`},
		{"nope", 404, `"code":"not_found"`},
	} {
		status, _, raw := f.do(t, "POST", "/api/terminal/runs/stop", `{"run":"`+tc.run+`"}`, false)
		if status != tc.status || !strings.Contains(raw, tc.want) {
			t.Errorf("stop %s = %d %s, want %d %s", tc.run, status, raw, tc.status, tc.want)
		}
	}
	for _, req := range got {
		if req.Op != "stop" {
			t.Errorf("controlCall op = %q, want stop", req.Op)
		}
	}
	if len(got) != 3 {
		t.Fatalf("controlCall called %d times, want 3", len(got))
	}
}
