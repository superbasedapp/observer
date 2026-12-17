package dashboard

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// eventAttr matches an inline event handler attribute (onclick= and kin).
var eventAttr = regexp.MustCompile(`\son[a-z]+\s*=`)

// webapp_root_test.go pins the dashboard's "/" handler (headless plan phase
// 2, component ui.webapp) in both builds: with the web app it serves the SPA
// shell, without it (-tags sbo_omit_ui_webapp) the plain no-web-app page,
// and an unmounted /api path is JSON 404 either way.

// spaShell reports whether body is the embedded web app's index.html.
func spaShell(body string) bool { return strings.Contains(body, `<div id="root">`) }

// noWebAppPage reports whether a response is the no-web-app page.
func noWebAppPage(rr *httptest.ResponseRecorder) bool {
	return rr.Code == http.StatusOK && rr.Header().Get(webAppHeader) == "absent" &&
		strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") &&
		strings.Contains(rr.Body.String(), "No web app here")
}

// wantRootPage checks a browser path's answer for this build: the SPA shell
// with the web app, the no-web-app page without it.
func wantRootPage(t *testing.T, path string, rr *httptest.ResponseRecorder) {
	t.Helper()
	if compiledOutInTest("ui.webapp") {
		if !noWebAppPage(rr) {
			t.Errorf("GET %s: code=%d header=%q, want the no-web-app page", path, rr.Code, rr.Header().Get(webAppHeader))
		}
		return
	}
	body, _ := io.ReadAll(rr.Body)
	if rr.Code != http.StatusOK || !spaShell(string(body)) {
		t.Errorf("GET %s: code=%d, want the SPA shell", path, rr.Code)
	}
}

// TestRootServesThisBuildsPage walks browser paths and unmounted API paths
// through the real mux and the guarded handler.
func TestRootServesThisBuildsPage(t *testing.T) {
	s, _ := newTestServer(t)
	h := s.guardedHandler("127.0.0.1:8081")
	for _, p := range []string{"/", "/settings", "/settings/components", "/messages", "/apps"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, loopbackRequest(http.MethodGet, p))
		wantRootPage(t, p, rr)
		if rr.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("GET %s: no CSP on the root page", p)
		}
	}
	for _, p := range []string{"/api", "/api/", "/api/no-such-route"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, loopbackRequest(http.MethodGet, p))
		if rr.Code != http.StatusNotFound || rr.Body.String() != `{"error":"not_found"}`+"\n" ||
			rr.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: %d %q, want the JSON 404", p, rr.Code, rr.Body.String())
		}
	}
	// A mounted JSON route is untouched by the web app's absence.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, loopbackRequest(http.MethodGet, "/api/status"))
	if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		t.Errorf("GET /api/status: %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
}

// TestNoWebAppPageIsPlain: the page names the CLI and the online dashboard,
// carries no script or inline style (the CSP needs no change for it), and is
// never cached.
func TestNoWebAppPageIsPlain(t *testing.T) {
	for _, why := range []string{"this build does not include it.", "it is off in this machine's component selection."} {
		rr := httptest.NewRecorder()
		writeNoWebAppPage(rr, why)
		body := rr.Body.String()
		if !noWebAppPage(rr) || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("page: %d %v", rr.Code, rr.Header())
		}
		for _, want := range []string{why, "observer status", "observer --help", "MCP server", "online dashboard", "observer org status"} {
			if !strings.Contains(body, want) {
				t.Errorf("page lacks %q", want)
			}
		}
		for _, bad := range []string{"<script", "<style", " style=", "javascript:"} {
			if strings.Contains(body, bad) {
				t.Errorf("page carries %q", bad)
			}
		}
		if eventAttr.MatchString(body) {
			t.Errorf("page carries an event handler attribute: %s", eventAttr.FindString(body))
		}
	}
}

// TestNoWebAppReasonRows is the reason table: the build first, then the
// selection; an unwired dashboard (no component service) serves the app.
func TestNoWebAppReasonRows(t *testing.T) {
	off, _ := componentsTestService(t, "[components]\nremove = [\"ui.webapp\"]\n")
	on, _ := componentsTestService(t, "")
	cases := []struct {
		name    string
		opts    Options
		inBuild bool
		want    string
	}{
		{"not in build", Options{}, false, "compiled out"},
		{"not in build beats the selection", Options{Components: on}, false, "compiled out"},
		{"unwired", Options{}, true, ""},
		{"selected", Options{Components: on}, true, ""},
		{"removed from the selection", Options{Components: off}, true, "observer components add ui.webapp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newRemoteTestServer(t, tc.opts)
			got := s.noWebAppReason(t.Context(), tc.inBuild)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestWebAppSelectionSwitchesTheRoot is the L3 row end to end: ui.webapp
// removed from the selection serves the page at "/" while the JSON API keeps
// answering.
func TestWebAppSelectionSwitchesTheRoot(t *testing.T) {
	svc, _ := componentsTestService(t, "[components]\nremove = [\"ui.webapp\"]\n")
	s := newRemoteTestServer(t, Options{Components: svc})
	h := s.guardedHandler("127.0.0.1:8081")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, loopbackRequest(http.MethodGet, "/"))
	if !noWebAppPage(rr) {
		t.Fatalf("GET / with ui.webapp removed: %d %q", rr.Code, rr.Header().Get(webAppHeader))
	}
	if !compiledOutInTest("ui.webapp") && !strings.Contains(rr.Body.String(), "component selection") {
		t.Errorf("the page does not name the selection: %s", rr.Body.String())
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, loopbackRequest(http.MethodGet, "/api/components/state"))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/components/state: %d", rr.Code)
	}
}
