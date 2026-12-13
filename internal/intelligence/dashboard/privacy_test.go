package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/netlanes"
)

// TestPrivacyScrubTest pins the P6.5 tester: a secret-bearing string
// comes back redacted with changed=true, a clean string round-trips,
// the enabled flag mirrors config, extra_patterns apply, and the
// method guard holds.
func TestPrivacyScrubTest(t *testing.T) {
	server, _ := wizardTestServer(t)
	post := func(body string) (int, map[string]any) {
		t.Helper()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/privacy/scrub-test", strings.NewReader(body))
		server.Handler().ServeHTTP(rr, req)
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}

	// A GitHub-PAT-shaped token must be redacted.
	code, out := post(`{"text":"token is ghp_abcdefghijklmnopqrstuvwx123456 ok"}`)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if out["changed"] != true {
		t.Errorf("secret not flagged: %+v", out)
	}
	if s, _ := out["scrubbed"].(string); strings.Contains(s, "ghp_abcdefghijklmnopqrstuvwx123456") {
		t.Errorf("secret survived: %q", s)
	}

	// Clean text round-trips unchanged.
	if _, out := post(`{"text":"just a plain sentence"}`); out["changed"] != false {
		t.Errorf("clean text marked changed: %+v", out)
	}

	// enabled mirrors config; extra patterns apply.
	if err := os.WriteFile(server.opts.ConfigPath, []byte(
		"[observer.secrets]\nenable_scrubbing = false\nextra_patterns = [\"MYCO-[0-9]{4}\"]\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out = post(`{"text":"id MYCO-1234 here"}`)
	if out["enabled"] != false {
		t.Errorf("enabled flag: %+v", out)
	}
	if out["changed"] != true {
		t.Errorf("extra pattern not applied: %+v", out)
	}

	// Method guard.
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/privacy/scrub-test", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: got %d want 405", rr.Code)
	}
}

// TestPrivacyLanes pins v1.49.2 node e2e F7: GET /api/privacy/lanes serves
// every network lane from internal/netlanes, in its order (on by default
// first), with the fields the Privacy page renders; it is read-only.
func TestPrivacyLanes(t *testing.T) {
	server, _ := wizardTestServer(t)
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/privacy/lanes", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Lanes []privacyLane `json:"lanes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Lanes) != len(netlanes.Lanes) {
		t.Fatalf("lanes = %d, want %d (every lane in internal/netlanes)", len(out.Lanes), len(netlanes.Lanes))
	}
	for i, l := range netlanes.Lanes {
		got := out.Lanes[i]
		if got.ID != l.ID || got.Name != l.Name || got.Default != string(l.Default) || got.TurnOff != l.TurnOff {
			t.Errorf("lane %d = %+v, want %s %q default %q", i, got, l.ID, l.Name, l.Default)
		}
	}
	var sawTelemetry bool
	for _, l := range out.Lanes {
		if l.ID == "usage-telemetry" && l.Default == string(netlanes.DefaultOn) {
			sawTelemetry = true
		}
	}
	if !sawTelemetry {
		t.Error("usage telemetry is not listed as on by default")
	}

	rr = httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/privacy/lanes", strings.NewReader("{}")))
	if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusForbidden {
		t.Errorf("POST: got %d, want 405 (read-only)", rr.Code)
	}
}
