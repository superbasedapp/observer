package webapp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHandler_APIPathAnswersJSON404 pins v1.49.2 N7: a path under /api/ that
// reaches the SPA handler named a route the dashboard did not mount, so it
// answers 404 JSON, never 200 with the page. Client routes and assets keep
// being served.
func TestHandler_APIPathAnswersJSON404(t *testing.T) {
	h := Handler()
	cases := []struct {
		path    string
		wantAPI bool
	}{
		{"/api", true},
		{"/api/", true},
		{"/api/no-such-route", true},
		{"/api/me/aggregate-share", true},
		{"/api/terminal/sandbox/orgshell", true},
		{"/apis", false},
		{"/apps", false},
		{"/settings", false},
		{"/", false},
	}
	for _, c := range cases {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(method, c.path, nil))
			ct := rec.Header().Get("Content-Type")
			if c.wantAPI {
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s %s: code=%d, want 404", method, c.path, rec.Code)
				}
				if !strings.HasPrefix(ct, "application/json") {
					t.Errorf("%s %s: content-type=%q, want JSON", method, c.path, ct)
				}
				var body map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "not_found" {
					t.Errorf("%s %s: body=%q (err %v), want {\"error\":\"not_found\"}", method, c.path, rec.Body.String(), err)
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("%s %s: cache-control=%q, want no-store", method, c.path, got)
				}
				continue
			}
			if rec.Code != http.StatusOK || !strings.HasPrefix(ct, "text/html") {
				t.Errorf("%s %s: code=%d content-type=%q, want the 200 SPA shell", method, c.path, rec.Code, ct)
			}
		}
	}
}

// TestHandler_ServesAssets checks a direct hit on an embedded file is still
// served as that file, not as the shell or the API 404.
func TestHandler_ServesAssets(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.svg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /favicon.svg: code=%d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "svg") {
		t.Errorf("GET /favicon.svg: content-type=%q, want an SVG type", ct)
	}
}
