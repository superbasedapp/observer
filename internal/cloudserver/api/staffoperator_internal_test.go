package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
)

// TestStaffOperatorReads: the operator handler serves the console's read
// screens with the screens' own answers, without a staff session, and serves
// no write and no session route.
func TestStaffOperatorReads(t *testing.T) {
	t.Parallel()
	h, _, sess := consoleHarness(t, staffauth.RoleSupport)
	op := h.srv.StaffOperatorHandler()
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		op.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	for _, path := range []string{
		"/staff/api/orgs", "/staff/api/orgs/" + staffTestOrg, "/staff/api/availability",
		"/staff/api/availability/document", "/staff/api/features", "/staff/api/log", "/staff/api/log?verb=support.signin",
		"/staff/api/team-allowlist", "/staff/api/deletions",
	} {
		rec := get("GET", path)
		console := h.do(staffReq{method: "GET", path: path, cookies: []*http.Cookie{sess}})
		if rec.Code != console.Code {
			t.Errorf("%s: operator %d, console %d (%s)", path, rec.Code, console.Code, rec.Body)
			continue
		}
		if path != "/staff/api/features" && rec.Body.String() != console.Body.String() {
			t.Errorf("%s: operator answer %s differs from the console's %s", path, rec.Body, console.Body)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", path, rec.Header().Get("Cache-Control"))
		}
	}
	// The operator holds no staff role: the features screen lists no permitted capability.
	var f struct {
		Features     map[string]bool        `json:"features"`
		Capabilities []staffauth.Capability `json:"capabilities"`
	}
	if err := json.Unmarshal(get("GET", "/staff/api/features").Body.Bytes(), &f); err != nil {
		t.Fatal(err)
	}
	if !f.Features["orgs"] {
		t.Errorf("features = %v, want orgs served", f.Features)
	}
	for _, c := range f.Capabilities {
		if c.Permitted {
			t.Errorf("operator capability %v permitted", c)
		}
	}
	// No write, no session route, no support sign-in.
	for _, rt := range []struct{ method, path string }{
		{"PUT", "/staff/api/availability/platform/x"},
		{"DELETE", "/staff/api/availability/platform/x"},
		{"POST", "/staff/api/availability/issue"},
		{"POST", "/staff/api/team-allowlist"},
		{"PUT", "/staff/api/orgs/" + staffTestOrg + "/components/org.aigateway"},
		{"GET", "/staff/api/me"},
		{"POST", "/staff/auth/logout"},
	} {
		if rec := get(rt.method, rt.path); rec.Code < 400 || strings.Contains(rec.Body.String(), `"staff_id"`) {
			t.Errorf("%s %s answered %d %s", rt.method, rt.path, rec.Code, rec.Body)
		}
	}
	for _, p := range StaffOperatorReadPatterns() {
		if !strings.HasPrefix(p, "GET ") {
			t.Errorf("operator pattern %q is not a read", p)
		}
	}
}
