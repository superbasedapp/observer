package dashboard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestUnknownAPIPathIsJSON404 pins v1.49.2 N7 through the real mux: an
// /api path no route serves (a retired route, a typo, a method a
// method-split route does not take) answers 404 JSON, while the SPA still
// serves its own routes and a mounted route still answers.
func TestUnknownAPIPathIsJSON404(t *testing.T) {
	s, _ := newTestServer(t)
	s.opts.ExtraRoutes = append(s.opts.ExtraRoutes, ExtraRoute{
		Pattern:    "GET /api/n7-get-only",
		Capability: CapabilityView,
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]bool{"ok": true})
		},
	})
	h := s.Handler()
	do := func(method, path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
		return rr
	}

	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/no-such-route"},
		{http.MethodGet, "/api/me/aggregate-share"},
		{http.MethodPost, "/api/me/aggregate-share"},
		{http.MethodPost, "/api/n7-get-only"},
		{http.MethodGet, "/api/"},
	} {
		rr := do(c.method, c.path)
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s %s: code=%d, want 404", c.method, c.path, rr.Code)
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s %s: content-type=%q, want JSON", c.method, c.path, ct)
		}
		var body map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["error"] != "not_found" {
			t.Errorf("%s %s: body=%q (err %v)", c.method, c.path, rr.Body.String(), err)
		}
	}

	if rr := do(http.MethodGet, "/api/n7-get-only"); rr.Code != http.StatusOK {
		t.Errorf("GET /api/n7-get-only: code=%d, want 200 from the mounted route", rr.Code)
	}
	for _, p := range []string{"/", "/settings", "/sessions/abc", "/apps"} {
		rr := do(http.MethodGet, p)
		body, _ := io.ReadAll(rr.Body)
		if rr.Code != http.StatusOK || !strings.Contains(string(body), `<div id="root">`) {
			t.Errorf("GET %s: code=%d, want the SPA shell", p, rr.Code)
		}
	}
}
