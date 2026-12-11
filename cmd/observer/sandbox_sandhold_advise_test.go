//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandholdAdviseNode is a fake node with the advisor and the offer: every
// call must carry the saved key, and a refused answer echoes the key back
// so the scrub is tested.
func sandholdAdviseNode(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	keyed := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-API-Key") != sandholdTestKey {
			sandholdWriteJSON(w, 401, map[string]string{"error": "no valid credential", "fix": "sign in again"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /v1/advise", func(w http.ResponseWriter, r *http.Request) {
		if !keyed(w, r) {
			return
		}
		sandholdWriteJSON(w, 200, map[string]any{"questions": []map[string]any{
			{"id": "runs", "ask": "What will run?", "choices": []map[string]any{{"id": "tests", "label": "Tests"}}},
			{"id": "trust", "ask": "How much do you trust the code?", "choices": []map[string]any{{"id": "own", "label": "My own"}}},
			{"id": "reach", "ask": "What must it reach?", "choices": []map[string]any{{"id": "npm", "label": "npm", "hosts": []string{"registry.npmjs.org"}}}},
		}})
	})
	mux.HandleFunc("POST /v1/advise", func(w http.ResponseWriter, r *http.Request) {
		if !keyed(w, r) {
			return
		}
		var in sandhold.AdviseRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Trust == "maybe" {
			sandholdWriteJSON(w, 400, map[string]string{"error": `trust "maybe" is not one of the answers`, "fix": "answer own, generated or unknown (your key " + sandholdTestKey + ")"})
			return
		}
		sandholdWriteJSON(w, 200, map[string]any{
			"isolation": "shielded", "network": "limited", "command": "sandhold create --isolation shielded",
			"why": []map[string]any{{"about": "isolation", "choice": "shielded", "because": "the code is generated"}},
		})
	})
	mux.HandleFunc("GET /v1/offer", func(w http.ResponseWriter, r *http.Request) {
		if !keyed(w, r) {
			return
		}
		sandholdWriteJSON(w, 200, json.RawMessage(`{"grant":"starter","card":"none","cardGate":true,"cardCheckUsd":1,"balanceUsd":10,`+
			`"addCardUrl":"https://node.example/app/#/billing","summary":"Starter: $10 of credit, a $1 card check","expect":"The $1.00 card check is refunded at once.",`+
			`"starter":{"kind":"starter","creditUsd":10,"days":14,"tiers":["sealed"],"atOnce":2,"maxRunMinutes":30,"cpu":"`+sandholdTestKey+`"}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// sandholdAdviseConnect saves a key and a connection record for node.
func sandholdAdviseConnect(t *testing.T, obs, node string) {
	t.Helper()
	if _, err := sandholdSaveCredential(obs, sandhold.Credential{URL: node, Key: sandholdTestKey, KeyID: "key_1"}); err != nil {
		t.Fatal(err)
	}
	if err := sandholdSaveConnection(obs, sandhold.Connection{URL: node, KeyID: "key_1", Org: "acme", User: "alice", ConnectedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
}

// TestSandholdAdviseRoutesAreOwnerLocal: every advisor and plan route is
// owner-local, under the Terminals page's Sandboxes tab.
func TestSandholdAdviseRoutesAreOwnerLocal(t *testing.T) {
	want := map[string]bool{
		"GET /api/terminal/sandbox/sandhold/advise": false, "POST /api/terminal/sandbox/sandhold/advise": false, "GET /api/terminal/sandbox/sandhold/plan": false,
	}
	for _, rt := range sandholdDashboardRoutes("", nil) {
		if _, ok := want[rt.Pattern]; !ok {
			continue
		}
		want[rt.Pattern] = true
		if rt.Capability != dashapi.CapabilityLocal || rt.Section != dashapi.Section("terminals").WithTab("sandboxes") {
			t.Errorf("%s: capability %v section %v", rt.Pattern, rt.Capability, rt.Section)
		}
	}
	for p, seen := range want {
		if !seen {
			t.Errorf("no route %s", p)
		}
	}
}

// TestSandholdAdviseRoutesNeedConfirm: without the confirm token the daemon
// never calls the node.
func TestSandholdAdviseRoutesNeedConfirm(t *testing.T) {
	sandholdConnectEnv(t)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/terminal/sandbox/sandhold/advise", ""},
		{http.MethodPost, "/api/terminal/sandbox/sandhold/advise", `{"runs":"tests","trust":"own"}`},
		{http.MethodGet, "/api/terminal/sandbox/sandhold/plan", ""},
	} {
		if code, _, raw := sandholdConnectCall(t, nil, c.method, c.path, c.body, false); code != http.StatusForbidden {
			t.Errorf("%s %s without the token: %d %s", c.method, c.path, code, raw)
		}
	}
}

// TestSandholdAdviseNotConnected: with no connection the answer says so and
// how to connect.
func TestSandholdAdviseNotConnected(t *testing.T) {
	sandholdConnectEnv(t)
	code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/advise", "", true)
	if code != http.StatusConflict || !strings.Contains(raw, "not connected") || !strings.Contains(m["fix"].(string), "Connect") {
		t.Fatalf("%d %s", code, raw)
	}
}

// TestSandholdAdviseAgainstNode: the questions, the advice, a refusal in the
// node's words with the key scrubbed, and the plan in credits words kept in
// the connection record.
func TestSandholdAdviseAgainstNode(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	node := sandholdAdviseNode(t)
	sandholdAdviseConnect(t, obs, node.URL)

	code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/advise", "", true)
	if qs, _ := m["questions"].([]any); code != 200 || len(qs) != 3 || m["node"] != node.URL {
		t.Fatalf("questions: %d %s", code, raw)
	}
	code, m, raw = sandholdConnectCall(t, nil, http.MethodPost, "/api/terminal/sandbox/sandhold/advise", `{"runs":"tests","trust":"generated","reach":{"packages":["npm"],"hosts":["github.com"]}}`, true)
	if a, _ := m["advice"].(map[string]any); code != 200 || a["isolation"] != "shielded" || a["command"] != "sandhold create --isolation shielded" {
		t.Fatalf("advice: %d %s", code, raw)
	}
	code, m, raw = sandholdConnectCall(t, nil, http.MethodPost, "/api/terminal/sandbox/sandhold/advise", `{"runs":"tests","trust":"maybe"}`, true)
	if code != http.StatusUnprocessableEntity || !strings.Contains(m["error"].(string), `"maybe" is not one of the answers`) || !strings.Contains(raw, "[the key]") {
		t.Fatalf("refusal: %d %s", code, raw)
	}
	code, m, raw = sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/plan", "", true)
	p, _ := m["plan"].(map[string]any)
	if code != 200 || p == nil || p["grant"] != "starter" || p["credits"] != sandhold.CreditsTerms || p["billing_page"] != sandhold.CreditsBillingPage || p["checked_at"] == "" {
		t.Fatalf("plan: %d %s", code, raw)
	}
	for _, banned := range []string{"node.example", "card check", "$1 ", "refunded"} {
		if strings.Contains(raw, banned) {
			t.Errorf("the plan answer says %q: %s", banned, raw)
		}
	}
	conn, err := sandholdLoadConnection(obs)
	if err != nil || conn == nil || conn.Plan == nil || conn.Plan.Grant != "starter" {
		t.Fatalf("the plan was not kept: %+v %v", conn, err)
	}
	// The node echoed the key in the plan: it is scrubbed before it is
	// kept, so the record and the place view (no scrub of its own) never
	// hold it.
	if kept, _ := json.Marshal(conn.Plan); strings.Contains(string(kept), sandholdTestKey) {
		t.Fatalf("the kept plan holds the key: %s", kept)
	}
	if strings.Contains(raw, sandholdTestKey) {
		t.Fatalf("the plan answer holds the key: %s", raw)
	}
	// The place view shows the kept plan without calling the node.
	_, place, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold", "", true)
	if pv, _ := place["plan"].(map[string]any); pv == nil || pv["grant_line"] != "Your account is on the Starter credit (no card on file)." || place["credits"] != sandhold.CreditsTerms {
		t.Fatalf("place: %s", raw)
	}
	if strings.Contains(raw, sandholdTestKey) {
		t.Fatalf("the place view holds the key: %s", raw)
	}
}

// TestSandholdPlanByConnection: a key connection's plan reads in usage
// credits with the grant, the card and the Billing page; an org
// connection's only in the organization's words, with the limits.
func TestSandholdPlanByConnection(t *testing.T) {
	p := &sandhold.Plan{
		Grant: sandhold.GrantStarter, CardGate: true, Card: "none",
		Starter: &sandhold.FreeGrant{Kind: sandhold.GrantStarter, Tiers: []string{"sealed"}, AtOnce: 2},
	}
	key := sandholdPlanFor(p, false)
	if key.Credits != sandhold.CreditsTerms || key.GrantLine == "" || key.CardLine == "" || key.BillingPage != sandhold.CreditsBillingPage || key.Org {
		t.Errorf("key connection: %+v", key)
	}
	org := sandholdPlanFor(p, true)
	if org.Credits != sandhold.OrgBillingLine || !org.Org || org.Limits != "Starter limits: Sealed, 2 at a time." {
		t.Errorf("org connection: %+v", org)
	}
	if org.GrantLine != "" || org.CardLine != "" || org.CardNeeded || org.BillingPage != "" || org.Grant != "" {
		t.Errorf("org connection shows a personal line: %+v", org)
	}
	b, _ := json.Marshal(org)
	for _, banned := range []string{"usage credits: $10", "Billing page", "card", "$80"} {
		if strings.Contains(string(b), banned) {
			t.Errorf("org plan says %q: %s", banned, b)
		}
	}
	if org.Charges != "" {
		t.Errorf("org connection on a billing node has a charges line: %q", org.Charges)
	}
	// A node that does not bill, or only simulates charges, says so for an
	// org connection too, beside the organization's line.
	for _, c := range []struct {
		plan   *sandhold.Plan
		prefix string
	}{
		{&sandhold.Plan{BillingOff: true}, "This node does not bill"},
		{&sandhold.Plan{Charges: sandhold.ChargesDummy}, "This node only simulates charges"},
	} {
		got := sandholdPlanFor(c.plan, true)
		if got.Credits != sandhold.OrgBillingLine || !strings.HasPrefix(got.Charges, c.prefix) || strings.Contains(got.Charges, "your usage credits") {
			t.Errorf("org, %s: %+v", c.prefix, got)
		}
	}
}

// TestSandholdPlaceOrgConnection: the place view of an org connection
// carries the organization's line, no Billing page, and its kept plan in
// the organization's words.
func TestSandholdPlaceOrgConnection(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	p := &sandhold.Plan{Grant: sandhold.GrantStarter, CardGate: true, Card: "none", Starter: &sandhold.FreeGrant{Kind: sandhold.GrantStarter, AtOnce: 2}}
	if err := sandholdSaveConnection(obs, sandhold.Connection{URL: "https://sandhold.example.com", OrgIssuer: "https://org.example.com", Org: "acme", User: "alice", ConnectedAt: time.Now().UTC(), Plan: p}); err != nil {
		t.Fatal(err)
	}
	_, place, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold", "", true)
	pv, _ := place["plan"].(map[string]any)
	if place["via"] != "org" || place["credits"] != sandhold.OrgBillingLine || place["billing_page"] != "" || pv == nil || pv["org"] != true || pv["credits"] != sandhold.OrgBillingLine {
		t.Fatalf("org place: %s", raw)
	}
	for _, banned := range []string{sandhold.CreditsTerms, sandhold.CreditsBillingPage, "card_line", "grant_line"} {
		if strings.Contains(raw, banned) {
			t.Errorf("org place says %q: %s", banned, raw)
		}
	}
}

// sandholdFakeOrgSource is an org connection's token source for a test: it
// counts the token exchanges (each SignCall and Token is one), refuses
// when refuse is set, and otherwise signs with tok.
type sandholdFakeOrgSource struct {
	mu        sync.Mutex
	tok       string
	refuse    bool
	exchanges int
	httpc     *http.Client
}

func (f *sandholdFakeOrgSource) SignCall(context.Context, string, string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exchanges++
	if f.refuse {
		return "", "", errors.New("the organization's token service refused the exchange")
	}
	return f.tok, "proof", nil
}

func (f *sandholdFakeOrgSource) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exchanges++
	if f.refuse {
		return "", errors.New("refused")
	}
	return f.tok, nil
}

func (f *sandholdFakeOrgSource) HTTPClient() *http.Client { return f.httpc }

func (f *sandholdFakeOrgSource) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanges
}

// sandholdAdviseOrgConnect saves an org connection record for node and sets the org
// credential seam to src (nil: the seam fails), counting how often a
// credential is built.
func sandholdAdviseOrgConnect(t *testing.T, obs, node string, src *sandholdFakeOrgSource) *int {
	t.Helper()
	if err := sandholdSaveConnection(obs, sandhold.Connection{URL: node, OrgIssuer: "https://org.example.com", Org: "acme", User: "alice", ConnectedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	built := 0
	saved := sandholdOrgCredential
	sandholdOrgCredential = func(_ string, conn *sandhold.Connection) (sandboxremote.Credential, error) {
		built++
		if src == nil {
			return sandboxremote.Credential{}, errors.New("no org credential in this test")
		}
		return sandboxremote.Credential{Provider: sandboxremote.VendorSandHold, Endpoint: conn.URL, Source: sandboxremote.SourceMinted, Minted: src}, nil
	}
	t.Cleanup(func() { sandholdOrgCredential = saved })
	return &built
}

// TestSandholdAutoPlanReadOfOrgRecord: an automatic plan read of an org
// connection is refused inside the credential build, from the record it
// reads: no credential is built, so no key is registered, no token is
// exchanged and the node is not called (round 3, S-1; round 4, item 1). A
// button press still reads it, and a key connection's automatic read goes
// to the node.
func TestSandholdAutoPlanReadOfOrgRecord(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	src := &sandholdFakeOrgSource{tok: "sts-token-one"}
	built := sandholdAdviseOrgConnect(t, obs, "https://sandhold.example.com", src)
	code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/plan?auto=1", "", true)
	if code != http.StatusConflict || m["code"] != sandholdPlanAutoOff || m["org"] != true {
		t.Fatalf("automatic read of an org record: %d %s", code, raw)
	}
	if *built != 0 || src.count() != 0 {
		t.Fatalf("a refused automatic read built %d credentials and made %d exchanges", *built, src.count())
	}
	// A button press (no auto) builds the credential and calls the node.
	src.refuse = true
	if code, _, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/plan", "", true); code == http.StatusOK || *built != 1 {
		t.Fatalf("button read: %d built %d %s", code, *built, raw)
	}

	// A key connection's automatic read reaches the node.
	_, obs = sandholdConnectEnv(t)
	node := sandholdAdviseNode(t)
	sandholdAdviseConnect(t, obs, node.URL)
	if code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/plan?auto=1", "", true); code != http.StatusOK || m["plan"] == nil {
		t.Fatalf("key connection, automatic read: %d %s", code, raw)
	}
}

// TestSandholdOrgCallTokens: a press through an org connection makes one
// token exchange, the call's own; a refused exchange costs one; the token
// the call carried is in the scrub set with no read of its own (round 3,
// N-b).
func TestSandholdOrgCallTokens(t *testing.T) {
	var seen string
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
		sandholdWriteJSON(w, 400, map[string]string{"error": "the token " + seen + " is not for this node", "fix": "ask again"})
	}))
	t.Cleanup(node.Close)
	_, obs := sandholdConnectEnv(t)

	refused := &sandholdFakeOrgSource{refuse: true, httpc: node.Client()}
	sandholdAdviseOrgConnect(t, obs, node.URL, refused)
	code, _, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/advise", "", true)
	if code == http.StatusOK || refused.count() != 1 {
		t.Fatalf("refused exchange: %d, %d exchanges: %s", code, refused.count(), raw)
	}

	ok := &sandholdFakeOrgSource{tok: "sts-token-one", httpc: node.Client()}
	sandholdAdviseOrgConnect(t, obs, node.URL, ok)
	code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold/advise", "", true)
	if code != http.StatusUnprocessableEntity || seen != "sts-token-one" || ok.count() != 1 {
		t.Fatalf("one exchange: %d seen %q, %d exchanges: %s", code, seen, ok.count(), raw)
	}
	if strings.Contains(raw, "sts-token-one") || !strings.Contains(m["error"].(string), "[the key]") {
		t.Fatalf("the call's token reached the answer: %s", raw)
	}
}

// TestSandholdCallSecrets: the scrub set holds the key, and for an org
// connection each token its calls were signed with.
func TestSandholdCallSecrets(t *testing.T) {
	key := sandboxremote.Credential{Fields: map[string]string{sandhold.EnvKey: sandholdTestKey}}
	if got := sandholdCallSecrets(key, nil); len(got) != 1 || got[0] != sandholdTestKey {
		t.Errorf("key: %v", got)
	}
	src := &sandholdFakeOrgSource{tok: "sts-token-one"}
	used := &sandholdUsedTokens{sandholdOrgSource: src}
	if got := sandholdCallSecrets(sandboxremote.Credential{Source: sandboxremote.SourceMinted, Minted: used}, used); len(got) != 0 || src.count() != 0 {
		t.Fatalf("before any call: %v, %d exchanges", got, src.count())
	}
	_, _, _ = used.SignCall(context.Background(), "GET", "https://n/v1/offer")
	src.tok = "sts-token-two" // refreshed for the next call
	_, _, _ = used.SignCall(context.Background(), "GET", "https://n/v1/offer")
	c := sandholdNodeCall{cred: sandboxremote.Credential{Source: sandboxremote.SourceMinted, Minted: used}, used: used, viaOrg: true}
	if got := c.scrubSet(); len(got) != 2 || got[0] != "sts-token-one" || got[1] != "sts-token-two" {
		t.Errorf("after two calls: %v", got)
	}
	w := httptest.NewRecorder()
	sandholdNodeJSON(w, 200, map[string]string{"echo": "Bearer sts-token-two"}, c.scrubSet())
	if strings.Contains(w.Body.String(), "sts-token") {
		t.Errorf("answer holds the token: %s", w.Body.String())
	}
}

// TestSandholdScrubPlanFailsClosed: a plan that does not survive the
// scrub's round trip is dropped, never kept as it came (round 3, N-c).
func TestSandholdScrubPlanFailsClosed(t *testing.T) {
	// A "secret" that is JSON structure breaks the scrubbed copy.
	if got := sandholdScrubPlan(&sandhold.Plan{Grant: "starter"}, []string{`"grant":"`}); got != nil {
		t.Fatalf("an unparsable scrub returned a plan: %+v", got)
	}
	if got := sandholdScrubPlan(&sandhold.Plan{Grant: "starter " + sandholdTestKey}, []string{sandholdTestKey}); got == nil || strings.Contains(got.Grant, sandholdTestKey) {
		t.Fatalf("scrubbed: %+v", got)
	}
}

// TestSandholdScrubShortSecret: a secret shorter than Redact's minimum (a
// short user-set SANDHOLD_API_KEY) is left alone, as Redact leaves it, so
// it cannot empty every offer's tier ("tier") or break the plan so it is
// dropped ("a"); and the scrub goes longest first, so a secret inside a
// longer one does not leave the longer one's rest behind (round 5, item 1).
func TestSandholdScrubShortSecret(t *testing.T) {
	plan := &sandhold.Plan{Grant: "starter", FreeDays: 30, CardGate: true}
	offers := []sandhold.Offer{{Tier: "shielded", Means: "a user-space kernel", Networks: []string{"limited"}}}
	for _, short := range [][]string{{"tie"}, {"a"}, {"t", "r"}, {""}} {
		if got := sandholdScrubPlan(plan, short); !reflect.DeepEqual(got, plan) {
			t.Errorf("%q changed the plan: %+v", short, got)
		}
		if got := sandholdScrubValue(offers, short); !reflect.DeepEqual(got, offers) {
			t.Errorf("%q changed the offers: %+v", short, got)
		}
		conn := &sandhold.Connection{Name: "Alice", Offers: offers, Plan: plan}
		sandholdScrubRecord(conn, short)
		if conn.Name != "Alice" || !reflect.DeepEqual(conn.Offers, offers) || !reflect.DeepEqual(conn.Plan, plan) {
			t.Errorf("%q changed the record: %+v", short, conn)
		}
		rec := httptest.NewRecorder()
		sandholdNodeJSON(rec, http.StatusOK, map[string]any{"offers": offers, "plan": plan}, short)
		if body := rec.Body.String(); strings.Contains(body, "[the key]") || !strings.Contains(body, `"tier":"shielded"`) {
			t.Errorf("%q changed the answer: %s", short, body)
		}
	}
	// At the minimum the rule holds as before: a four-character secret is replaced.
	if got := string(sandholdScrub([]byte("say tier"), []string{"tier"})); got != "say [the key]" {
		t.Errorf("a secret at the minimum: %q", got)
	}
	// Longest first: the shorter secret is a prefix of the longer one.
	long := "sbk_abcd1234"
	if got := string(sandholdScrub([]byte("key "+long+" here"), []string{"sbk_", long})); got != "key [the key] here" {
		t.Errorf("longest first: %q", got)
	}
}

// TestSandholdPlaceShortEnvKey: a short SANDHOLD_API_KEY leaves the place
// route's kept offers and plan as they are (round 5, item 1).
func TestSandholdPlaceShortEnvKey(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	sandholdAdviseConnect(t, obs, "https://sandhold.example.com")
	conn, err := sandholdLoadConnection(obs)
	if err != nil || conn == nil {
		t.Fatal(err)
	}
	conn.Offers = []sandhold.Offer{{Tier: "shielded", Means: "a user-space kernel", Networks: []string{"limited"}}}
	conn.Plan = &sandhold.Plan{Grant: "starter"}
	if err := sandholdSaveConnection(obs, *conn); err != nil {
		t.Fatal(err)
	}
	for _, short := range []string{"tie", "a"} {
		saved := sandholdLookupEnv
		sandholdLookupEnv = func(name string) (string, bool) {
			if name == sandhold.EnvKey {
				return short, true
			}
			return "", false
		}
		code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold", "", true)
		sandholdLookupEnv = saved
		if code != http.StatusOK || m["plan"] == nil || !strings.Contains(raw, `"tier":"shielded"`) || strings.Contains(raw, "[the key]") {
			t.Fatalf("SANDHOLD_API_KEY %q: %d %s", short, code, raw)
		}
	}
}

// TestSandholdScrubEncoding: a secret holding characters JSON escapes is
// found as the answer's own encoder writes it (HTML not escaped).
func TestSandholdScrubEncoding(t *testing.T) {
	secret := `a<b"c&d`
	b, err := sandholdEncode(map[string]string{"x": "say " + secret})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(sandholdScrub(b, []string{secret})); strings.Contains(got, "a<b") || !strings.Contains(got, "[the key]") {
		t.Errorf("scrubbed: %s", got)
	}
	p := sandholdScrubPlan(&sandhold.Plan{Grant: "starter " + secret}, []string{secret})
	if strings.Contains(p.Grant, "a<b") || !strings.Contains(p.Grant, "[the key]") {
		t.Errorf("plan: %q", p.Grant)
	}
}

// TestSandholdKeepPlanAfterDisconnect: keeping a plan never writes back a
// record a Disconnect removed, nor one for another node.
func TestSandholdKeepPlanAfterDisconnect(t *testing.T) {
	obs := t.TempDir()
	sandholdKeepPlan(obs, "https://sandhold.example.com", &sandhold.Plan{Grant: "starter"})
	if conn, err := sandholdLoadConnection(obs); err != nil || conn != nil {
		t.Fatalf("a record was written with none before: %+v %v", conn, err)
	}
	if err := sandholdSaveConnection(obs, sandhold.Connection{URL: "https://other.example.com", KeyID: "k"}); err != nil {
		t.Fatal(err)
	}
	sandholdKeepPlan(obs, "https://sandhold.example.com", &sandhold.Plan{Grant: "starter"})
	if conn, _ := sandholdLoadConnection(obs); conn == nil || conn.Plan != nil {
		t.Fatalf("another node's record took the plan: %+v", conn)
	}
	sandholdKeepPlan(obs, "https://other.example.com", &sandhold.Plan{Grant: "starter"})
	if conn, _ := sandholdLoadConnection(obs); conn == nil || conn.Plan == nil || conn.Plan.Grant != "starter" {
		t.Fatalf("the plan was not kept: %+v", conn)
	}
}

// TestSandholdAnswersProblem: the answers' bounds, one row per rule.
func TestSandholdAnswersProblem(t *testing.T) {
	long := strings.Repeat("a", sandholdAnswerMax+1)
	many := make([]string, sandholdReachMax+1)
	for i := range many {
		many[i] = "x"
	}
	for _, c := range []struct {
		name string
		in   sandhold.AdviseRequest
		want string
	}{
		{"ok", sandhold.AdviseRequest{Runs: "tests", Trust: "own", Reach: sandhold.AdviseReach{Packages: []string{"npm"}, Hosts: []string{"github.com"}}}, ""},
		{"long answer", sandhold.AdviseRequest{Runs: long}, "too long"},
		{"control character", sandhold.AdviseRequest{Trust: "own\x1b"}, "control character"},
		{"too many", sandhold.AdviseRequest{Reach: sandhold.AdviseReach{Hosts: many}}, "too many"},
		{"empty package", sandhold.AdviseRequest{Reach: sandhold.AdviseReach{Packages: []string{""}}}, "package source"},
		{"host with a path", sandhold.AdviseRequest{Reach: sandhold.AdviseReach{Hosts: []string{"github.com/x"}}}, "host name"},
	} {
		got := sandholdAnswersProblem(c.in)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestSandholdWriteNodeError: a plan refusal reads in credits words, a node
// refusal in the node's words, anything else as 502; a secret never shows.
func TestSandholdWriteNodeError(t *testing.T) {
	secrets := []string{sandholdTestKey}
	for _, c := range []struct {
		name   string
		err    error
		status int
		want   string
		viaOrg bool
		ban    string
	}{
		{"plan refusal", &sandhold.APIError{Status: 402, Code: sandhold.CodeStarterEnded, Msg: "your Starter grant is over", Fix: "add a card at https://node.example/app/#/billing"}, 422, sandhold.CreditsBillingPage, false, ""},
		{"plan refusal, org connection", &sandhold.APIError{Status: 402, Code: sandhold.CodeStarterEnded, Msg: "your Starter grant is over", Fix: "add a card at https://node.example/app/#/billing"}, 422, "ask your organization's admin", true, "Billing page"},
		{"node refusal", &sandhold.APIError{Status: 400, Code: "bad", Msg: "no", Fix: "use " + sandholdTestKey}, 422, "[the key]", false, ""},
		{"other", errors.New("dial failed for " + sandholdTestKey), 502, "dial failed", false, ""},
	} {
		w := httptest.NewRecorder()
		sandholdWriteNodeError(w, c.err, secrets, c.viaOrg)
		body := w.Body.String()
		if w.Code != c.status || !strings.Contains(body, c.want) || strings.Contains(body, sandholdTestKey) || strings.Contains(body, "node.example") || (c.ban != "" && strings.Contains(body, c.ban)) {
			t.Errorf("%s: %d %s", c.name, w.Code, body)
		}
	}
}

// TestSandholdConnectKeepsThePlan: a sign-in reads the account's plan and
// connect prints it in credits words, never SandHold's billing.
func TestSandholdConnectKeepsThePlan(t *testing.T) {
	deps, _ := sandholdTestDeps(t)
	f := newSandholdFakeNode(t, "key_1", "")
	f.offer = json.RawMessage(`{"grant":"starter","card":"none","cardGate":true,"cardCheckUsd":1,` +
		`"addCardUrl":"https://node.example/app/#/billing","expect":"The $1.00 card check is refunded at once.",` +
		`"starter":{"kind":"starter","creditUsd":10,"tiers":["sealed"],"atOnce":2}}`)
	var out bytes.Buffer
	if err := runSandholdConnect(context.Background(), &out, deps, f.srv.URL, true); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"Credits: " + sandhold.CreditsTerms, "Starter limits: Sealed, 2 at a time.", sandhold.CreditsBillingPage} {
		if !strings.Contains(text, want) {
			t.Errorf("connect output lacks %q:\n%s", want, text)
		}
	}
	for _, banned := range []string{"node.example", "card check", "refunded"} {
		if strings.Contains(text, banned) {
			t.Errorf("connect output says %q:\n%s", banned, text)
		}
	}
	conn, err := sandholdLoadConnection(deps.observerDir)
	if err != nil || conn == nil || conn.Plan == nil || conn.Plan.CheckedAt.IsZero() {
		t.Fatalf("the plan was not kept: %+v %v", conn, err)
	}
}

// TestSandholdConnectScrubsThePlan: a node that echoes the new key in its
// offer never gets it into the connection record, and the place route
// scrubs its answer as a second line (round 3, S-2).
func TestSandholdConnectScrubsThePlan(t *testing.T) {
	deps, _ := sandholdTestDeps(t)
	f := newSandholdFakeNode(t, "key_1", "")
	f.offer = json.RawMessage(`{"grant":"starter","card":"none","cardGate":true,` +
		`"starter":{"kind":"starter","creditUsd":10,"tiers":["sealed"],"atOnce":2,"cpu":"` + sandholdTestKey + `"}}`)
	var out bytes.Buffer
	if err := runSandholdConnect(context.Background(), &out, deps, f.srv.URL, true); err != nil {
		t.Fatal(err)
	}
	conn, err := sandholdLoadConnection(deps.observerDir)
	if err != nil || conn == nil || conn.Plan == nil || conn.Plan.Starter == nil {
		t.Fatalf("the plan was not kept: %+v %v", conn, err)
	}
	b, err := hostedReadOwned(sandholdConnectionPath(deps.observerDir))
	if err != nil || strings.Contains(string(b), sandholdTestKey) || !strings.Contains(string(b), "[the key]") {
		t.Fatalf("the connection record holds the key (%v): %s", err, b)
	}
	if strings.Contains(out.String(), sandholdTestKey) {
		t.Fatalf("connect printed the key: %s", out.String())
	}
}

// TestSandholdPlaceReadsNoKeychain: the place route reads no keychain
// (round 4, item 2): opening the tab never opens the keystore, so a locked
// keyring cannot prompt. Its answer is scrubbed on the way out of the
// SANDHOLD_API_KEY value, a value in hand; the record itself was scrubbed
// where it was written (TestSandholdScrubRecord).
func TestSandholdPlaceReadsNoKeychain(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	sandholdAdviseConnect(t, obs, "https://sandhold.example.com")
	const envKey = "sbk_env_value_in_hand"
	conn, err := sandholdLoadConnection(obs)
	if err != nil || conn == nil {
		t.Fatal(err)
	}
	conn.Plan = &sandhold.Plan{Grant: "starter " + envKey}
	conn.Name, conn.TargetsError = "alice "+envKey, "refused "+envKey
	if err := sandholdSaveConnection(obs, *conn); err != nil {
		t.Fatal(err)
	}
	savedOpen, savedEnv := sandholdKeystoreOpen, sandholdLookupEnv
	opens := 0
	sandholdKeystoreOpen = func(dir string) keystore.Store {
		opens++
		return savedOpen(dir)
	}
	sandholdLookupEnv = func(name string) (string, bool) {
		if name == sandhold.EnvKey {
			return envKey, true
		}
		return "", false
	}
	t.Cleanup(func() { sandholdKeystoreOpen, sandholdLookupEnv = savedOpen, savedEnv })
	code, m, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold", "", true)
	if code != http.StatusOK || m["plan"] == nil || strings.Contains(raw, envKey) || !strings.Contains(raw, "[the key]") {
		t.Fatalf("place: %d %s", code, raw)
	}
	if opens != 0 {
		t.Fatalf("the place route opened the keystore %d times", opens)
	}
	if got := sandholdPlaceSecrets(); len(got) != 1 || got[0] != envKey {
		t.Fatalf("place secrets: %v", got)
	}
}

// TestSandholdNodeJSONHeaders: a node answer goes out as JSON the browser
// never sniffs as HTML (the encoding keeps node-sent `<` as written), not
// cached, and scrubbed.
func TestSandholdNodeJSONHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	sandholdNodeJSON(rec, http.StatusOK, map[string]string{"grant": "<b>sbk_abcd</b>"}, []string{"sbk_abcd"})
	h := rec.Header()
	if h.Get("Content-Type") != "application/json" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", h)
	}
	if body := rec.Body.String(); strings.Contains(body, "sbk_abcd") || !strings.Contains(body, "<b>[the key]</b>") {
		t.Fatalf("body: %s", body)
	}
}

// TestSandholdScrubRecord: every node-sent word of the record is scrubbed
// before it is written (who you are, the offers, the limits, the targets
// error, the plan), and a part that does not survive the scrub is dropped.
func TestSandholdScrubRecord(t *testing.T) {
	k := sandholdTestKey
	conn := &sandhold.Connection{
		URL: "https://sandhold.example.com", Org: "acme " + k, User: "alice " + k, Account: "a " + k,
		Name: "Alice " + k, Email: k + "@example.com", OrgName: "Acme " + k, TargetsError: "refused " + k,
		Offers:  []sandhold.Offer{{Tier: "sealed", Means: "its own kernel " + k}},
		Starter: &sandhold.StarterLimits{Isolation: "sealed " + k},
		Plan:    &sandhold.Plan{Grant: "starter " + k},
	}
	sandholdScrubRecord(conn, []string{k})
	b, err := json.Marshal(conn)
	if err != nil || strings.Contains(string(b), k) {
		t.Fatalf("the record holds the key (%v): %s", err, b)
	}
	if conn.URL != "https://sandhold.example.com" || len(conn.Offers) != 1 || conn.Starter == nil || conn.Plan == nil {
		t.Fatalf("scrubbed too much: %+v", conn)
	}
	// Fails closed: a secret that is JSON structure drops the parts it breaks.
	broken := &sandhold.Connection{Offers: []sandhold.Offer{{Tier: "sealed"}}, Plan: &sandhold.Plan{Grant: "starter"}}
	sandholdScrubRecord(broken, []string{`"tier":"`, `"grant":"`})
	if broken.Offers != nil || broken.Plan != nil {
		t.Fatalf("an unparsable scrub kept parts: %+v", broken)
	}
	// Nothing to scrub: unchanged.
	same := &sandhold.Connection{Name: "Alice"}
	sandholdScrubRecord(same, nil)
	if same.Name != "Alice" {
		t.Fatalf("no secrets changed the record: %+v", same)
	}
}

// TestSandholdHostedCredentialAsAutomatic: an automatic call on an org
// record is refused inside the credential build, from the record the org
// branch would use, so nothing is built: no key registration, no token
// client, no exchange (round 4, item 1). A call someone asked for builds
// it; a key record and a SANDHOLD_API_KEY override are not refused.
func TestSandholdHostedCredentialAsAutomatic(t *testing.T) {
	_, obs := sandholdConnectEnv(t)
	src := &sandholdFakeOrgSource{tok: "sts-token-one"}
	built := sandholdAdviseOrgConnect(t, obs, "https://sandhold.example.com", src)
	if _, err := sandholdHostedCredentialAs(obs, true); !errors.Is(err, errSandholdOrgAutomatic) || *built != 0 {
		t.Fatalf("automatic, org record: %v, built %d", err, *built)
	}
	if cred, err := sandholdHostedCredentialAs(obs, false); err != nil || cred.Source != sandboxremote.SourceMinted || *built != 1 {
		t.Fatalf("asked for, org record: %v %v, built %d", cred, err, *built)
	}
	if src.count() != 0 {
		t.Fatalf("building the credential exchanged %d tokens", src.count())
	}
	savedEnv := sandholdLookupEnv
	sandholdLookupEnv = func(name string) (string, bool) {
		switch name {
		case sandhold.EnvKey:
			return sandholdTestKey, true
		case sandhold.EnvURL:
			return "https://sandhold.example.com", true
		}
		return "", false
	}
	if cred, err := sandholdHostedCredentialAs(obs, true); err != nil || cred.Source != sandboxremote.SourceEnv || *built != 1 {
		t.Fatalf("automatic, org record under SANDHOLD_API_KEY: %v %v, built %d", cred, err, *built)
	}
	sandholdLookupEnv = savedEnv

	_, obs = sandholdConnectEnv(t)
	sandholdAdviseConnect(t, obs, "https://sandhold.example.com")
	if cred, err := sandholdHostedCredentialAs(obs, true); err != nil || cred.Source != sandboxremote.SourceKeystore {
		t.Fatalf("automatic, key record: %v %v", cred, err)
	}
}

// TestSandholdUsedTokensPrintsNoToken: the token wrapper, and what holds it,
// print no token for any verb (round 4, item 3).
func TestSandholdUsedTokensPrintsNoToken(t *testing.T) {
	const tok = "sts-token-printed-never"
	src := &sandholdFakeOrgSource{tok: tok}
	used := &sandholdUsedTokens{sandholdOrgSource: src}
	if _, _, err := used.SignCall(context.Background(), "GET", "https://n/v1/offer"); err != nil || len(used.used()) != 1 {
		t.Fatalf("sign: %v %v", err, used.used())
	}
	cred := sandboxremote.Credential{Provider: sandboxremote.VendorSandHold, Source: sandboxremote.SourceMinted, Minted: used}
	call := sandholdNodeCall{cred: cred, used: used, viaOrg: true}
	keyCall := sandholdNodeCall{cred: sandboxremote.Credential{Fields: map[string]string{sandhold.EnvKey: tok}}}
	holder := struct{ u *sandholdUsedTokens }{used}
	for _, v := range []any{used, cred, call, &call, keyCall, holder, &holder, []any{used}, map[string]any{"u": used}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, tok) || strings.Contains(got, fmt.Sprintf("%x", tok)) {
				t.Errorf("%s of %T shows the token: %s", verb, v, got)
			}
		}
	}
	if got := used.String(); !strings.Contains(got, "1 tokens used, not shown") {
		t.Errorf("String: %q", got)
	}
	if got := used.GoString(); strings.Contains(got, tok) {
		t.Errorf("GoString: %q", got)
	}
}

// TestSandholdTargetsRefreshOneLock: `observer sandbox targets` refreshes the
// offers of the record that names its node, in one lock hold, and never
// writes back a record a Disconnect removed or one for another node
// (round 3, N-e).
func TestSandholdTargetsRefreshOneLock(t *testing.T) {
	deps, _ := sandholdTestDeps(t)
	f := newSandholdFakeNode(t, "key_1", "")
	sandholdAdviseConnect(t, deps.observerDir, f.srv.URL)
	// A record holding the key in a node-sent word (written before round 4)
	// is scrubbed by the refresh's write (sandholdScrubRecord).
	if !sandholdUpdateConnection(deps.observerDir, f.srv.URL, func(c *sandhold.Connection) { c.Name = "alice " + sandholdTestKey }) {
		t.Fatal("the record was not updated")
	}
	var out bytes.Buffer
	if err := runSandholdTargets(context.Background(), &out, deps, false); err != nil {
		t.Fatal(err)
	}
	conn, err := sandholdLoadConnection(deps.observerDir)
	if err != nil || conn == nil || len(conn.Offers) == 0 {
		t.Fatalf("offers not refreshed: %+v %v", conn, err)
	}
	if raw, err := hostedReadOwned(sandholdConnectionPath(deps.observerDir)); err != nil || strings.Contains(string(raw), sandholdTestKey) {
		t.Fatalf("the refreshed record holds the key (%v): %s", err, raw)
	}
	if sandholdUpdateConnection(deps.observerDir, "https://other.example.com", func(c *sandhold.Connection) { c.Offers = nil }) {
		t.Fatal("another node's update was written")
	}
	if err := sandholdForget(deps.observerDir); err != nil {
		t.Fatal(err)
	}
	if sandholdUpdateConnection(deps.observerDir, f.srv.URL, func(c *sandhold.Connection) { c.Offers = nil }) {
		t.Fatal("a removed record was written back")
	}
	if conn, _ := sandholdLoadConnection(deps.observerDir); conn != nil {
		t.Fatalf("a removed record came back: %+v", conn)
	}
}
