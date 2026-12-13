package dashboard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// checkUnavailableWords fails when a refusal names a command or does not end
// by naming the dashboard to open.
func checkUnavailableWords(t *testing.T, name, body string) {
	t.Helper()
	body = strings.TrimSpace(body)
	if strings.Contains(body, "`") || strings.Contains(body, "observer start") || strings.Contains(body, "run via") {
		t.Errorf("%s names a command: %q", name, body)
	}
	if !strings.Contains(body, openDaemonDashboard) {
		t.Errorf("%s does not name the dashboard to open: %q", name, body)
	}
}

// confirmedJSON is a POST carrying the JSON content type and the confirm
// token pair requireJSONConfirm asks for.
func confirmedJSON(path string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(remoteConfirmHeader, "tok")
	req.AddCookie(&http.Cookie{Name: remoteConfirmCookie, Value: "tok"})
	return req
}

// TestUnavailableRefusalsNameTheDashboard pins the 503 (and the preflight's
// 501) a dashboard without the daemon's launcher, tool lookup or delivery
// service answers: the same sentence shape as the security module's.
func TestUnavailableRefusalsNameTheDashboard(t *testing.T) {
	s, _ := newTestServer(t)
	cases := []struct {
		name   string
		call   func(w http.ResponseWriter)
		status int
	}{
		{"terminal launch", func(w http.ResponseWriter) {
			s.handleTerminalLaunch(w, httptest.NewRequest(http.MethodPost, "/api/terminal/launch", strings.NewReader(`{}`)))
		}, http.StatusServiceUnavailable},
		{"terminal preflight", func(w http.ResponseWriter) {
			s.handleTerminalPreflight(w, httptest.NewRequest(http.MethodGet, "/api/terminal/launch/preflight?tool=claude-code", nil))
		}, http.StatusNotImplemented},
		{"agent setup launch", func(w http.ResponseWriter) {
			s.handleAssistantSetupLaunch(w, confirmedJSON("/api/setup/agent/launch"))
		}, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		tc.call(rec)
		if rec.Code != tc.status {
			t.Fatalf("%s: status %d, want %d (%s)", tc.name, rec.Code, tc.status, rec.Body.String())
		}
		checkUnavailableWords(t, tc.name, rec.Body.String())
	}
	checkUnavailableWords(t, "delivery", errDeliveryUnavailable.Error())
	checkUnavailableWords(t, "noLauncherWords", s.noLauncherWords("launch"))
}

// TestUnavailableHereRefusalsNameTheDashboard pins the other refusals of the
// same shape (v1.49.2 round 2): each seam left unwired answers with what is
// unavailable and the dashboard to open, never a command.
func TestUnavailableHereRefusalsNameTheDashboard(t *testing.T) {
	s, _ := newTestServer(t)
	cases := []struct {
		name   string
		call   func(w http.ResponseWriter)
		status int
	}{
		{"remote instance verb", func(w http.ResponseWriter) {
			s.handleInstanceVerb(w, httptest.NewRequest(http.MethodPost, "/api/instances/box/connect", nil))
		}, http.StatusNotImplemented},
		{"connect status", func(w http.ResponseWriter) {
			s.handleConnectStatus(w, httptest.NewRequest(http.MethodGet, "/api/connect/status", nil))
		}, http.StatusNotImplemented},
		{"cloud account", func(w http.ResponseWriter) { s.cloudAccountSeams(w) }, http.StatusServiceUnavailable},
		{"components", func(w http.ResponseWriter) { s.componentsOr503(w) }, http.StatusServiceUnavailable},
		{"enrolment", func(w http.ResponseWriter) { s.enrolManagerOr501(w) }, http.StatusNotImplemented},
		{"tool doctor", func(w http.ResponseWriter) {
			s.handleToolDoctor(w, httptest.NewRequest(http.MethodGet, "/api/health/tool?tool=claude-code", nil))
		}, http.StatusNotImplemented},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		tc.call(rec)
		if rec.Code != tc.status {
			t.Fatalf("%s: status %d, want %d (%s)", tc.name, rec.Code, tc.status, rec.Body.String())
		}
		checkUnavailableWords(t, tc.name, rec.Body.String())
	}
	for _, r := range historyRules {
		if r.state == "not_running" {
			checkUnavailableWords(t, "first run: "+r.name, r.reason)
		}
	}
	checkUnavailableWords(t, "MCP access", mcpAccessNotWiredReason)
	checkUnavailableWords(t, "prompt judge", promptJudgeNotWiredReason)
	checkUnavailableWords(t, "AI Apps settings", unavailableHereWords("AI Apps settings", "cannot change AI Apps"))
}

// TestNoStringNamesObserverStart is the ratchet behind the sweep: no string
// literal in this package's code tells a dashboard user to run
// "observer start" (a dashboard sentence names the dashboard to open
// instead). The security module's files are its own (module rule) and are
// not read here.
func TestNoStringNamesObserverStart(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fs := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || strings.HasPrefix(f, "security_assess") {
			continue
		}
		af, err := parser.ParseFile(fs, f, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err == nil && strings.Contains(v, "observer start") {
				t.Errorf("%s: a string names observer start: %q", fs.Position(lit.Pos()), v)
			}
			return true
		})
	}
}

// TestLauncherRefusalsNameWhyTheLauncherIsMissing pins v1.49.2 S2: the
// daemon builds its launcher from the same config and build as a standalone
// dashboard, so when the process reports why the launcher is missing, every
// launcher refusal names that reason and never sends the person to "the
// dashboard the Observer daemon serves", which would refuse the same way.
func TestLauncherRefusalsNameWhyTheLauncherIsMissing(t *testing.T) {
	routes := []struct {
		name   string
		what   string
		call   func(s *Server, w http.ResponseWriter)
		status int
		// mayBeOmitted: a build that omits the route's component answers
		// 404 not_compiled instead (security_fix_omit.go); that row is
		// skipped there.
		mayBeOmitted bool
	}{
		{"terminal launch", "launch", func(s *Server, w http.ResponseWriter) {
			s.handleTerminalLaunch(w, httptest.NewRequest(http.MethodPost, "/api/terminal/launch", strings.NewReader(`{}`)))
		}, http.StatusServiceUnavailable, false},
		{"agent setup launch", "launch", func(s *Server, w http.ResponseWriter) {
			s.handleAssistantSetupLaunch(w, confirmedJSON("/api/setup/agent/launch"))
		}, http.StatusServiceUnavailable, false},
		{"security fix launch", "launch", func(s *Server, w http.ResponseWriter) {
			s.handleSecurityFixLaunch(w, confirmedJSON("/api/security/fix/launch"))
		}, http.StatusServiceUnavailable, true},
		{"remote instance verb", "remote instances", func(s *Server, w http.ResponseWriter) {
			s.handleInstanceVerb(w, httptest.NewRequest(http.MethodPost, "/api/instances/box/connect", nil))
		}, http.StatusNotImplemented, false},
		{"forget an install", "forgetting an install", func(s *Server, w http.ResponseWriter) {
			s.handleTerminalInstallForget(w, confirmedJSON("/api/terminal/installs/forget"))
		}, http.StatusNotImplemented, false},
	}
	reasons := []struct {
		off  dashapi.LaunchOff
		want string
	}{
		{dashapi.LaunchOffSwitch, "dashboard launch is off on this machine. Turn it on in Settings > Session attach"},
		{dashapi.LaunchOffComponent, "it needs the Terminals component, which is off on this machine. Turn it on in Settings > Components"},
		{dashapi.LaunchOffNotBuilt, "this build of Observer does not include terminals"},
		{dashapi.LaunchOffNoPTY, "this machine has no terminal backend the dashboard can use"},
	}
	if len(reasons) != len(launchOffWhy) {
		t.Fatalf("launchOffWhy has %d rows, the test covers %d", len(launchOffWhy), len(reasons))
	}
	s, _ := newTestServer(t)
	for _, rs := range reasons {
		s.opts.LaunchOff = rs.off
		for _, rt := range routes {
			rec := httptest.NewRecorder()
			rt.call(s, rec)
			if rt.mayBeOmitted && rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), `"not_compiled"`) {
				continue
			}
			if rec.Code != rt.status {
				t.Fatalf("%s/%s: status %d, want %d (%s)", rs.off, rt.name, rec.Code, rt.status, rec.Body.String())
			}
			// A JSON body escapes ">"; the words are compared as read.
			body := strings.ReplaceAll(strings.TrimSpace(rec.Body.String()), `\u003e`, ">")
			if !strings.Contains(body, rt.what+" unavailable - "+rs.want) {
				t.Errorf("%s/%s: body %q does not give the reason %q", rs.off, rt.name, body, rs.want)
			}
			if strings.Contains(body, openDaemonDashboard) || strings.Contains(body, "observer start") || strings.Contains(body, "`") {
				t.Errorf("%s/%s: body %q sends the person elsewhere or names a command", rs.off, rt.name, body)
			}
		}
	}
	// A process that did not say why keeps the dashboard-to-open shape.
	s.opts.LaunchOff = dashapi.LaunchOffUnknown
	checkUnavailableWords(t, "unknown reason", s.noLauncherWords("launch"))
}
