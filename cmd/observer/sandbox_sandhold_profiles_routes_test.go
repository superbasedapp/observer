//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// sandbox_sandhold_profiles_routes_test.go pins the Profiles section's
// routes against the fake nodes of the CLI tests, reached with an
// environment key: the key goes only to the node and never back to the
// browser; a secret's value goes only to the node and is never answered;
// profile writes are conditional (If-None-Match on a create, If-Match with
// the ETag on an edit or delete) and a conflict comes back as 409 with
// "reload"; an agent's write is refused before the node is called; nothing
// runs without the confirm token.

// profilesCall calls one Profiles route through a mux (for {name}), with
// the confirm token or none.
func profilesCall(t *testing.T, caller sandholdCaller, method, path, body, token string) (int, string) {
	t.Helper()
	mux := http.NewServeMux()
	for _, rt := range sandholdDashboardRoutes("", caller) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(hostedConfirmHeader, token)
		req.AddCookie(&http.Cookie{Name: hostedConfirmCookie, Value: token})
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	out := w.Body.String()
	for _, leak := range []string{profilesTestKey, secretsTestValue} {
		if strings.Contains(out, leak) {
			t.Fatalf("%s %s answered with a secret: %s", method, path, out)
		}
	}
	return w.Code, out
}

// sandholdAgentCaller names every request an AI agent's.
var sandholdAgentCaller = sandholdCaller(func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
	return dashapi.InitiatorAgent, "s1"
})

func TestSandholdProfilesRoutes(t *testing.T) {
	n := &profilesFakeNode{}
	sandholdTestNodeEnv(t, n.handler(t))
	savedDef := sandholdDefaultProfile
	sandholdDefaultProfile = func(string) string { return "tools" }
	t.Cleanup(func() { sandholdDefaultProfile = savedDef })
	tok := strings.Repeat("cd", 32)
	const base = "/api/terminal/sandbox/sandhold/profiles"

	if code, _ := profilesCall(t, nil, "GET", base, "", ""); code != http.StatusForbidden || len(n.calls) != 0 {
		t.Fatalf("a list without the confirm token: %d, node calls %v", code, n.calls)
	}
	code, body := profilesCall(t, nil, "GET", base, "", tok)
	if code != 200 || !strings.Contains(body, `"profiles":[]`) || !strings.Contains(body, `"default":"tools"`) {
		t.Fatalf("empty list: %d %s", code, body)
	}
	save := `{"setup":{"isolation":"sealed","packages":["jq"],"secrets":["GH_TOKEN"]},"about":"x","etag":""}`
	if code, _ := profilesCall(t, nil, "PUT", base+"/tools", save, ""); code != http.StatusForbidden {
		t.Fatalf("a save without the confirm token: %d", code)
	}
	if code, _ := profilesCall(t, nil, "PUT", base+"/Bad", save, tok); code != http.StatusBadRequest {
		t.Fatalf("a bad name: %d", code)
	}
	if code, _ := profilesCall(t, nil, "PUT", base+"/tools", `{"setup":{},"nonsense":1}`, tok); code != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d", code)
	}
	code, body = profilesCall(t, nil, "PUT", base+"/tools", save, tok)
	if code != http.StatusCreated || !strings.Contains(body, `"version":1`) || !strings.Contains(body, `"secretLinks"`) || !strings.Contains(body, `"fromSecrets"`) {
		t.Fatalf("create: %d %s", code, body)
	}
	// The fake node echoes the key in the profile's about: the answer
	// carries it redacted (profilesCall fails on the key itself).
	if !strings.Contains(body, "echo [redacted]") {
		t.Fatalf("the about was not redacted: %s", body)
	}
	code, body = profilesCall(t, nil, "PUT", base+"/tools", save, tok)
	if code != http.StatusConflict || !strings.Contains(body, `"code":"profile_exists"`) {
		t.Fatalf("a second create: %d %s", code, body)
	}
	edit := `{"setup":{"isolation":"vault"},"etag":"\"1\""}`
	if code, body = profilesCall(t, nil, "PUT", base+"/tools", edit, tok); code != 200 || !strings.Contains(body, `"version":2`) {
		t.Fatalf("edit: %d %s", code, body)
	}
	code, body = profilesCall(t, nil, "PUT", base+"/tools", edit, tok)
	if code != http.StatusConflict || !strings.Contains(body, `"code":"profile_changed"`) || !strings.Contains(body, "reload") {
		t.Fatalf("a stale edit: %d %s", code, body)
	}
	if code, body = profilesCall(t, nil, "GET", base+"/tools", "", tok); code != 200 || !strings.Contains(body, `"etag":"\"2\""`) {
		t.Fatalf("get: %d %s", code, body)
	}
	if code, body = profilesCall(t, nil, "POST", base+"/tools/duplicate", `{"to":"tools-2"}`, tok); code != http.StatusCreated || !strings.Contains(body, `"name":"tools-2"`) {
		t.Fatalf("duplicate: %d %s", code, body)
	}
	if code, _ = profilesCall(t, nil, "POST", base+"/tools/duplicate", `{"to":"Not Ok"}`, tok); code != http.StatusBadRequest {
		t.Fatalf("a bad copy name: %d", code)
	}

	// An agent's write is refused before the node hears of it; its read
	// is not.
	before := len(n.calls)
	for _, c := range []struct{ method, path, body string }{
		{"PUT", base + "/tools", edit}, {"DELETE", base + "/tools", `{"etag":"\"2\""}`}, {"POST", base + "/tools/duplicate", `{"to":"tools-3"}`},
	} {
		code, body := profilesCall(t, sandholdAgentCaller, c.method, c.path, c.body, tok)
		if code != http.StatusForbidden || !strings.Contains(body, `"code":"agent_initiated"`) {
			t.Errorf("an agent's %s %s: %d %s", c.method, c.path, code, body)
		}
	}
	if len(n.calls) != before {
		t.Fatalf("an agent's write reached the node: %v", n.calls[before:])
	}
	if code, _ := profilesCall(t, sandholdAgentCaller, "GET", base+"/tools", "", tok); code != 200 {
		t.Fatalf("an agent's read: %d", code)
	}

	if code, body = profilesCall(t, nil, "DELETE", base+"/tools", `{"etag":"\"1\""}`, tok); code != http.StatusConflict {
		t.Fatalf("a stale delete: %d %s", code, body)
	}
	if code, _ = profilesCall(t, nil, "DELETE", base+"/tools", `{"etag":""}`, tok); code != http.StatusBadRequest {
		t.Fatalf("a delete with no ETag: %d", code)
	}
	if code, body = profilesCall(t, nil, "DELETE", base+"/tools", `{"etag":"\"2\""}`, tok); code != 200 {
		t.Fatalf("delete: %d %s", code, body)
	}
	for _, c := range n.calls {
		if (strings.HasPrefix(c, "PUT ") || strings.HasPrefix(c, "DELETE ")) && !strings.Contains(c, `im="`) && !strings.Contains(c, "inm=*") {
			t.Errorf("an unconditional write went out: %s", c)
		}
	}
}

func TestSandholdSecretsRoutes(t *testing.T) {
	n := secretsTestNode(t)
	tok := strings.Repeat("ef", 32)
	const path = "/api/terminal/sandbox/sandhold/secrets"
	if code, _ := profilesCall(t, nil, "GET", path, "", ""); code != http.StatusForbidden || len(n.calls) != 0 {
		t.Fatalf("without the confirm token: %d, node calls %v", code, n.calls)
	}
	code, body := profilesCall(t, nil, "GET", path, "", tok)
	if code != 200 || !strings.Contains(body, `"name":"GH_TOKEN"`) || !strings.Contains(body, `"bound":true`) {
		t.Fatalf("list: %d %s", code, body)
	}
	bound := `{"value":"` + secretsTestValue + `","hosts":["github.com"]}`
	// Refused before the node hears of it: no token, an agent, neither
	// hosts nor plain, both, an empty value, a bad name, an unknown field.
	before := len(n.calls)
	for _, c := range []struct {
		caller sandholdCaller
		path   string
		body   string
		token  string
		want   int
	}{
		{nil, path + "/GH_TOKEN", bound, "", http.StatusForbidden},
		{sandholdAgentCaller, path + "/GH_TOKEN", bound, tok, http.StatusForbidden},
		{nil, path + "/GH_TOKEN", `{"value":"` + secretsTestValue + `"}`, tok, http.StatusBadRequest},
		{nil, path + "/GH_TOKEN", `{"value":"` + secretsTestValue + `","hosts":["github.com"],"plain":true}`, tok, http.StatusBadRequest},
		{nil, path + "/GH_TOKEN", `{"value":"","hosts":["github.com"]}`, tok, http.StatusBadRequest},
		{nil, path + "/GH_TOKEN", `{"value":"abc","hosts":["github.com"]}`, tok, http.StatusBadRequest},
		{nil, path + "/9BAD", bound, tok, http.StatusBadRequest},
		{nil, path + "/GH_TOKEN", `{"value":"` + secretsTestValue + `","hosts":["github.com"],"echo":1}`, tok, http.StatusBadRequest},
	} {
		if code, body := profilesCall(t, c.caller, "PUT", c.path, c.body, c.token); code != c.want {
			t.Errorf("PUT %s %s: %d %s, want %d", c.path, c.body, code, body, c.want)
		}
	}
	if code, body := profilesCall(t, sandholdAgentCaller, "DELETE", path+"/GH_TOKEN", `{}`, tok); code != http.StatusForbidden || !strings.Contains(body, "agent_initiated") {
		t.Errorf("an agent's delete: %d %s", code, body)
	}
	if len(n.calls) != before {
		t.Fatalf("a refused write reached the node: %v", n.calls[before:])
	}
	code, body = profilesCall(t, nil, "PUT", path+"/GH_TOKEN", bound, tok)
	if code != 200 || !strings.Contains(body, `"bound":true`) {
		t.Fatalf("set: %d %s", code, body)
	}
	if len(n.puts) != 1 || n.puts[0]["value"] != secretsTestValue {
		t.Fatalf("the node got %d saves", len(n.puts))
	}
	// A node that echoes the value in its refusal: the answer is redacted
	// (profilesCall fails on the value itself).
	n.echo = true
	if code, body = profilesCall(t, nil, "PUT", path+"/GH_TOKEN", bound, tok); code != http.StatusUnprocessableEntity || !strings.Contains(body, "[redacted]") {
		t.Fatalf("an echoing refusal: %d %s", code, body)
	}
	n.echo = false
	if code, body = profilesCall(t, nil, "DELETE", path+"/GH_TOKEN", `{}`, tok); code != 200 || !strings.Contains(body, `"deleted":"GH_TOKEN"`) {
		t.Fatalf("delete: %d %s", code, body)
	}
}

// TestSandholdSecretValueRedactedInEveryEscaping: a value holding the
// characters JSON escapes differently with HTML escaping on and off (<, >,
// &, a quote) is kept out of the answer in every form a node's echo can
// take: as written, as json.Marshal escapes it, and as the answer's own
// encoder does.
func TestSandholdSecretValueRedactedInEveryEscaping(t *testing.T) {
	n := secretsTestNode(t)
	n.echo = true
	tok := strings.Repeat("ef", 32)
	const value = `tok<en>&"q1`
	body, _ := json.Marshal(map[string]any{"value": value, "hosts": []string{"github.com"}})
	code, out := profilesCall(t, nil, "PUT", "/api/terminal/sandbox/sandhold/secrets/GH_TOKEN", string(body), tok)
	if code != http.StatusUnprocessableEntity || !strings.Contains(out, "[redacted]") {
		t.Fatalf("an echoing refusal: %d %s", code, out)
	}
	html, _ := json.Marshal(value)
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
	for _, form := range []string{value, strings.Trim(string(html), `"`), strings.Trim(strings.TrimSpace(plain.String()), `"`)} {
		if strings.Contains(out, form) {
			t.Errorf("the answer carries the value as %s: %s", form, out)
		}
	}
	if len(n.puts) != 1 || n.puts[0]["value"] != value {
		t.Fatalf("the node got %v", n.puts)
	}
}

// TestSandholdProfilesRoutesNotConnected: with no connection the routes say
// so, by code, and call nothing.
func TestSandholdProfilesRoutesNotConnected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	saved := sandholdLookupEnv
	sandholdLookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { sandholdLookupEnv = saved })
	code, body := profilesCall(t, nil, "GET", "/api/terminal/sandbox/sandhold/profiles", "", strings.Repeat("ab", 32))
	if code != http.StatusConflict || !strings.Contains(body, `"code":"not_connected"`) {
		t.Fatalf("not connected: %d %s", code, body)
	}
}
