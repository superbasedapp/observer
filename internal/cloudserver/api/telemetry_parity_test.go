package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
)

// telemetry_parity_test.go covers the telemetry lane's ported reporter
// features over HTTP: the SBCI_TELEMETRY_LANE switch, linked machines, view
// tokens and a person's own pages, and the failed sign-in guard.

// deviceRoutes are the seven device routes the cloud served before the lane
// merged: mounted with the lane on and off.
var deviceRoutes = [][2]string{
	{"GET", "/v1/telemetry/config"},
	{"POST", "/v1/telemetry/exchange"},
	{"POST", "/v1/telemetry/ingest"},
	{"POST", "/v1/telemetry/consent"},
	{"GET", "/v1/telemetry/me"},
	{"DELETE", "/v1/telemetry/me"},
	{"POST", "/v1/telemetry/revoke"},
}

// laneRoutes is every route only the lane mounts (method, path).
var laneRoutes = [][2]string{
	{"GET", "/v1/telemetry/link"},
	{"POST", "/v1/telemetry/link"},
	{"POST", "/v1/telemetry/link/join"},
	{"DELETE", "/v1/telemetry/link"},
	{"DELETE", "/v1/telemetry/link/machines/inst-0123456789ab"},
	{"POST", "/v1/link/view"},
	{"GET", "/v1/telemetry/view-tokens"},
	{"POST", "/v1/telemetry/view-tokens"},
	{"DELETE", "/v1/telemetry/view-tokens"},
	{"DELETE", "/v1/telemetry/view-tokens/0123456789ab"},
	{"GET", "/v1/me/telemetry/scope"},
	{"GET", "/v1/me/telemetry/overview"},
	{"GET", "/v1/me/telemetry/models"},
	{"GET", "/v1/me/telemetry/errors"},
	{"GET", "/v1/me/telemetry/events"},
	{"GET", "/v1/me/telemetry/compare"},
	{"GET", "/v1/me/telemetry/export"},
	{"GET", "/v1/me/telemetry/tokens"},
	{"DELETE", "/v1/me/telemetry/tokens/0123456789ab"},
	{"DELETE", "/v1/me/telemetry/token"},
	{"GET", "/me/telemetry/"},
	{"GET", "/machines/"},
}

// TestTelemetryLaneOffAnswers404: with the lane off every route only the
// lane adds answers 404, and the seven device routes still serve.
func TestTelemetryLaneOffAnswers404(t *testing.T) {
	h := newHarness(t)
	status := func(rt [2]string) int {
		req, _ := http.NewRequest(rt[0], h.srv.URL+rt[1], nil)
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(resp)
		return resp.StatusCode
	}
	for _, rt := range laneRoutes {
		if got := status(rt); got != http.StatusNotFound {
			t.Errorf("lane off: %s %s = %d, want 404", rt[0], rt[1], got)
		}
	}
	for _, rt := range deviceRoutes {
		if got := status(rt); got == http.StatusNotFound || got == http.StatusMethodNotAllowed {
			t.Errorf("lane off: %s %s = %d, want it mounted (it served before the lane merged)", rt[0], rt[1], got)
		}
	}
}

// TestTelemetryLaneOffDeviceRoutesAnswerAsBefore pins the device routes'
// answers with the lane off to what they were before the lane merged: config
// says deep and lists no features, consent takes any contract tier (no
// ceiling), exchange and ingest read the stored tier.
func TestTelemetryLaneOffDeviceRoutesAnswerAsBefore(t *testing.T) {
	h := newTelemetryHarnessLane(t, false, func(o *api.Options) { o.TelemetryMaxTier = "baseline" })
	resp, err := h.srv.Client().Get(h.srv.URL + "/v1/telemetry/config")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	decode(t, resp, &cfg)
	if _, ok := cfg["features"]; ok || cfg["max_tier"] != "deep" || cfg["paused"] != false || cfg["default_tier"] != "baseline" {
		t.Errorf("lane off config = %v, want max_tier deep, not paused, default baseline, no features", cfg)
	}
	c := h.telemetryLogin(t)
	var out map[string]any
	if code := c.jsonCall(http.MethodPost, "/v1/telemetry/consent", map[string]any{"tier": "enrichment"}, &out); code != http.StatusOK {
		t.Fatalf("lane off consent to enrichment = %d, want 200 (no ceiling)", code)
	}
	ex := h.telemetryExchangeRaw(t, c.pub, func(n string) []byte { return ed25519.Sign(c.priv, telemetrySigningInput(n, c.pub)) })
	var exb struct {
		Tier string `json:"tier"`
	}
	decode(t, ex, &exb)
	if exb.Tier != "enrichment" {
		t.Errorf("lane off exchange tier = %q, want the stored enrichment", exb.Tier)
	}
	var del map[string]any
	if code := c.jsonCall(http.MethodDelete, "/v1/telemetry/me", nil, &del); code != http.StatusOK {
		t.Fatalf("lane off delete = %d", code)
	}
	if d, _ := del["deleted"].(map[string]any); d == nil || d["view_tokens"] != nil {
		t.Errorf("lane off delete answer = %v, want no view_tokens field", del)
	}
}

func TestTelemetryLaneOnMountsEveryRoute(t *testing.T) {
	h := newTelemetryHarness(t)
	for _, rt := range append(append([][2]string{}, deviceRoutes...), laneRoutes...) {
		req, _ := http.NewRequest(rt[0], h.srv.URL+rt[1], nil)
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(resp)
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			t.Errorf("lane on: %s %s = %d, want it mounted", rt[0], rt[1], resp.StatusCode)
		}
	}
	resp, _ := h.srv.Client().Get(h.srv.URL + "/v1/telemetry/config")
	var cfg struct {
		Features []string `json:"features"`
	}
	decode(t, resp, &cfg)
	if strings.Join(cfg.Features, ",") != "link,view" {
		t.Errorf("config features = %v, want [link view]", cfg.Features)
	}
	// The pages carry their own strict policy.
	resp, _ = h.srv.Client().Get(h.srv.URL + "/me/telemetry/")
	body := readAll(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<html") {
		t.Fatalf("/me/telemetry/ = %d", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("page CSP = %q", csp)
	}
}

func (c *telemetryClient) jsonCall(method, path string, body any, out any) int {
	c.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	resp := c.do(c.signedReq(method, path, raw))
	if out != nil && resp.StatusCode < 300 {
		decode(c.t, resp, out)
	} else {
		_ = readAll(resp)
	}
	return resp.StatusCode
}

type linkAnswerBody struct {
	Linked   bool   `json:"linked"`
	Self     string `json:"self"`
	Code     string `json:"code"`
	ViewPath string `json:"view_path"`
	Machines []struct {
		InstallID string `json:"install_id"`
	} `json:"machines"`
}

func TestTelemetryLinkFlowOverHTTP(t *testing.T) {
	h := newTelemetryHarness(t)
	a, b := h.telemetryLogin(t), h.telemetryLogin(t)

	var st linkAnswerBody
	if code := a.jsonCall("GET", "/v1/telemetry/link", nil, &st); code != 200 || st.Linked {
		t.Fatalf("state = %d %+v", code, st)
	}
	var issued linkAnswerBody
	if code := a.jsonCall("POST", "/v1/telemetry/link", nil, &issued); code != 200 || !strings.HasPrefix(issued.Code, "sbl-") || issued.ViewPath != "/machines/" {
		t.Fatalf("issue = %d %+v", code, issued)
	}
	if code := b.jsonCall("POST", "/v1/telemetry/link/join", map[string]string{"code": "sbl-AAAAA-AAAAA-AAAAA-AAAAA"}, nil); code != http.StatusNotFound {
		t.Fatalf("join with a wrong code = %d, want 404", code)
	}
	var joined linkAnswerBody
	if code := b.jsonCall("POST", "/v1/telemetry/link/join", map[string]string{"code": issued.Code}, &joined); code != 200 || len(joined.Machines) != 2 || joined.Code != "" {
		t.Fatalf("join = %d %+v", code, joined)
	}
	// The page's read: the code alone, no device key.
	raw, _ := json.Marshal(map[string]string{"code": issued.Code})
	resp, _ := h.srv.Client().Post(h.srv.URL+"/v1/link/view", "application/json", bytes.NewReader(raw))
	var view linkAnswerBody
	if resp.StatusCode != 200 {
		t.Fatalf("view = %d %s", resp.StatusCode, readAll(resp))
	}
	decode(t, resp, &view)
	if len(view.Machines) != 2 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("view = %+v", view)
	}
	if code := a.jsonCall("DELETE", "/v1/telemetry/link/machines/"+a.installID, nil, nil); code != http.StatusBadRequest {
		t.Errorf("removing yourself = %d, want 400", code)
	}
	if code := a.jsonCall("DELETE", "/v1/telemetry/link/machines/"+b.installID, nil, &st); code != 200 || len(st.Machines) != 1 {
		t.Fatalf("remove b = %d %+v", code, st)
	}
	// A removal replaces the code in the same step (review S5): the removed
	// machine cannot come back with the code it held, and the old code no
	// longer opens the page.
	if !strings.HasPrefix(st.Code, "sbl-") || st.Code == issued.Code {
		t.Fatalf("remove b answered code %q; want a new code", st.Code)
	}
	var refused struct {
		Code string `json:"code"`
	}
	if code := b.jsonCall("POST", "/v1/telemetry/link/join", map[string]string{"code": issued.Code}, &refused); code != http.StatusNotFound {
		t.Fatalf("rejoin with the old code = %d, want 404", code)
	}
	resp, _ = h.srv.Client().Post(h.srv.URL+"/v1/link/view", "application/json", bytes.NewReader(raw))
	if body := readAll(resp); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "link_code_invalid") {
		t.Fatalf("view with the old code = %d %s, want 404 link_code_invalid", resp.StatusCode, body)
	}
	raw, _ = json.Marshal(map[string]string{"code": st.Code})
	resp, _ = h.srv.Client().Post(h.srv.URL+"/v1/link/view", "application/json", bytes.NewReader(raw))
	if resp.StatusCode != 200 {
		t.Fatalf("view with the new code = %d %s", resp.StatusCode, readAll(resp))
	}
	decode(t, resp, &view)
	if len(view.Machines) != 1 || view.Machines[0].InstallID != a.installID {
		t.Fatalf("view with the new code = %+v; want a alone", view)
	}
	if code := a.jsonCall("DELETE", "/v1/telemetry/link", nil, nil); code != 200 {
		t.Fatalf("leave = %d", code)
	}
	resp, _ = h.srv.Client().Post(h.srv.URL+"/v1/link/view", "application/json", bytes.NewReader(raw))
	if _ = readAll(resp); resp.StatusCode != http.StatusNotFound {
		t.Errorf("view of a deleted group = %d, want 404", resp.StatusCode)
	}
}

func viewGet(t *testing.T, h *harness, token, path string, out any) int {
	t.Helper()
	req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && resp.StatusCode == 200 {
		decode(t, resp, out)
	} else {
		_ = readAll(resp)
	}
	return resp.StatusCode
}

func TestTelemetryViewTokenFlowAndIsolation(t *testing.T) {
	h := newTelemetryHarness(t)
	a, b := h.telemetryLogin(t), h.telemetryLogin(t)
	for i, c := range []*telemetryClient{a, b} {
		batch := []string{"0b5c3d1e-1111-4222-8333-444455558001", "0b5c3d1e-1111-4222-8333-444455558002"}[i]
		resp := c.ingest(goldenBody(t, c.installID, batch, nil))
		if _ = readAll(resp); resp.StatusCode != 200 {
			t.Fatalf("ingest %d = %d", i, resp.StatusCode)
		}
	}
	var minted struct {
		Token    string `json:"token"`
		ViewPath string `json:"view_path"`
		Info     struct {
			ID    string `json:"id"`
			Scope string `json:"scope"`
		} `json:"info"`
	}
	if code := a.jsonCall("POST", "/v1/telemetry/view-tokens", map[string]any{"scope": "install", "ttl_seconds": 3600}, &minted); code != 200 || !strings.HasPrefix(minted.Token, "sbv-") || minted.ViewPath != "/me/telemetry/" {
		t.Fatalf("mint = %d %+v", code, minted)
	}
	if code := a.jsonCall("POST", "/v1/telemetry/view-tokens", map[string]any{"scope": "org"}, nil); code != http.StatusBadRequest {
		t.Errorf("mint with a bad scope = %d, want 400", code)
	}
	var scope struct {
		Machines []struct {
			InstallID string `json:"install_id"`
		} `json:"machines"`
	}
	if code := viewGet(t, h, minted.Token, "/v1/me/telemetry/scope", &scope); code != 200 || len(scope.Machines) != 1 || scope.Machines[0].InstallID != a.installID {
		t.Fatalf("scope = %d %+v", code, scope)
	}
	if code := viewGet(t, h, minted.Token, "/v1/me/telemetry/overview?from=2026-09-01&to=2026-09-30", nil); code != 200 {
		t.Fatalf("overview = %d", code)
	}
	// Another person's install reads as not found.
	if code := viewGet(t, h, minted.Token, "/v1/me/telemetry/events?from=2026-09-01&to=2026-09-30&install="+b.installID, nil); code != http.StatusNotFound {
		t.Errorf("events of another install = %d, want 404", code)
	}
	// The device-key routes refuse a view token, and the view routes a device token.
	req, _ := http.NewRequest("GET", h.srv.URL+"/v1/telemetry/view-tokens", nil)
	req.Header.Set("Authorization", "Bearer "+minted.Token)
	if resp, _ := h.srv.Client().Do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("device route with a view token = %d, want 401", resp.StatusCode)
	}
	if code := viewGet(t, h, a.token, "/v1/me/telemetry/scope", nil); code != http.StatusUnauthorized {
		t.Errorf("view route with a device token = %d, want 401", code)
	}
	// A bearer sees and revokes only its own token (review S7).
	var other struct {
		Token string `json:"token"`
		Info  struct {
			ID string `json:"id"`
		} `json:"info"`
	}
	if code := a.jsonCall("POST", "/v1/telemetry/view-tokens", map[string]any{"scope": "install", "ttl_seconds": 3600}, &other); code != 200 {
		t.Fatalf("mint a second token = %d", code)
	}
	var listed struct {
		Tokens []struct {
			ID string `json:"id"`
		} `json:"tokens"`
	}
	if code := viewGet(t, h, minted.Token, "/v1/me/telemetry/tokens", &listed); code != 200 || len(listed.Tokens) != 1 || listed.Tokens[0].ID != minted.Info.ID {
		t.Fatalf("bearer's token list = %d %+v; want its own token only", code, listed)
	}
	viewDelete := func(token, path string) int {
		t.Helper()
		req, _ := http.NewRequest("DELETE", h.srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(resp)
		return resp.StatusCode
	}
	if code := viewDelete(minted.Token, "/v1/me/telemetry/tokens/"+other.Info.ID); code != http.StatusForbidden {
		t.Fatalf("bearer revoking a sibling = %d, want 403", code)
	}
	if code := viewGet(t, h, other.Token, "/v1/me/telemetry/scope", nil); code != 200 {
		t.Fatalf("sibling after a refused revoke = %d, want 200", code)
	}
	if code := viewDelete(other.Token, "/v1/me/telemetry/token"); code != 200 {
		t.Fatalf("sign out = %d, want 200", code)
	}
	if code := viewGet(t, h, other.Token, "/v1/me/telemetry/scope", nil); code != http.StatusUnauthorized {
		t.Errorf("signed-out token = %d, want 401", code)
	}
	// Revoke from the device side; the token stops at once.
	if code := a.jsonCall("DELETE", "/v1/telemetry/view-tokens/"+minted.Info.ID, nil, nil); code != 200 {
		t.Fatalf("revoke = %d", code)
	}
	if code := viewGet(t, h, minted.Token, "/v1/me/telemetry/scope", nil); code != http.StatusUnauthorized {
		t.Errorf("revoked token = %d, want 401", code)
	}
}

func TestTelemetryGuardLocksOutAfterFreeFailures(t *testing.T) {
	h := newTelemetryHarness(t)
	bad := "sbv-" + strings.Repeat("0", 52)
	for i := 1; i <= 10; i++ {
		if code := viewGet(t, h, bad, "/v1/me/telemetry/scope", nil); code != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i, code)
		}
	}
	// The 11th failure starts a lockout; the next attempt, even with a
	// good credential, is refused before the credential is read.
	if code := viewGet(t, h, bad, "/v1/me/telemetry/scope", nil); code != http.StatusUnauthorized {
		t.Fatalf("failure 11 = %d, want 401", code)
	}
	req, _ := http.NewRequest("GET", h.srv.URL+"/v1/me/telemetry/scope", nil)
	req.Header.Set("Authorization", "Bearer "+bad)
	resp, _ := h.srv.Client().Do(req)
	_ = readAll(resp)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("locked out = %d (Retry-After %q), want 429", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// The link page shares the guard.
	raw, _ := json.Marshal(map[string]string{"code": "sbl-AAAAA-AAAAA-AAAAA-AAAAA"})
	resp, _ = h.srv.Client().Post(h.srv.URL+"/v1/link/view", "application/json", bytes.NewReader(raw))
	if _ = readAll(resp); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("link view while locked out = %d, want 429", resp.StatusCode)
	}
}

// TestTelemetryTierCeiling: anonymous installs are capped at baseline by
// default (decision 2026-12-11, as observer_reporter); a server set higher
// admits more.
func TestTelemetryTierCeiling(t *testing.T) {
	h := newTelemetryHarness(t)
	resp, _ := h.srv.Client().Get(h.srv.URL + "/v1/telemetry/config")
	var cfg struct {
		MaxTier string `json:"max_tier"`
	}
	decode(t, resp, &cfg)
	if cfg.MaxTier != "baseline" {
		t.Fatalf("default max_tier = %q, want baseline", cfg.MaxTier)
	}
	c := h.telemetryLogin(t)
	if code := c.jsonCall("POST", "/v1/telemetry/consent", map[string]string{"tier": "enrichment"}, nil); code != http.StatusForbidden {
		t.Errorf("consent above the ceiling = %d, want 403", code)
	}
	if code := c.jsonCall("POST", "/v1/telemetry/consent", map[string]string{"tier": "off"}, nil); code != http.StatusOK {
		t.Errorf("consent off = %d, want 200", code)
	}

	// The rail released, as newTelemetryHarness does (F001 seeds it paused).
	hi := newTelemetryHarnessWith(t, func(o *api.Options) { o.TelemetryMaxTier = "enrichment" })
	resp, _ = hi.srv.Client().Get(hi.srv.URL + "/v1/telemetry/config")
	decode(t, resp, &cfg)
	if cfg.MaxTier != "enrichment" {
		t.Fatalf("raised max_tier = %q", cfg.MaxTier)
	}
	c = hi.telemetryLogin(t)
	if code := c.jsonCall("POST", "/v1/telemetry/consent", map[string]string{"tier": "enrichment"}, nil); code != http.StatusOK {
		t.Errorf("consent at a raised ceiling = %d, want 200", code)
	}
}
