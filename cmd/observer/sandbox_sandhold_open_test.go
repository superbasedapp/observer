//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// sandbox_sandhold_open_test.go pins Open in SandHold against a fake node:
// the daemon asks the node for the portal sign-in link with the key it
// keeps (the key goes to the node, only the link to the browser); a page
// outside the portal, a missing confirm token and an AI agent's request are
// refused; an older node falls back to the portal's plain address with a
// note; a refusal comes back in the node's words without the key; and
// `observer sandbox open` runs the same code.

// "sandbox open" starts no agent. Its notALaunch row is set here, in a
// file built only when the verb is, so a build without SandHold does not
// report the row stale.
func init() {
	notALaunch["sandbox open"] = "opens the SandHold portal in the browser, signed in; starts no agent (R-165's sandbox open verb row denies it to agents)"
}

const sandholdTestHandoff = "sbh_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

// sandholdOpenContractAnswer is the response of one of SandHold's public
// customer contract vectors.
func sandholdOpenContractAnswer(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "sandboxremote", "sandhold", "testdata", "contract", "customer", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v.Response
}

// sandholdOpenNode is a fake node with the portal's handoff route in front
// of the sign-in fake: handoff (nil: an older node, 404) answers
// POST /v1/portal/handoff, and every call to it is recorded.
type sandholdOpenNode struct {
	url     string
	mu      sync.Mutex
	handoff http.HandlerFunc
	calls   []string
	bodies  [][]byte
}

func (n *sandholdOpenNode) record(r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	n.mu.Lock()
	defer n.mu.Unlock()
	key := "no"
	if r.Header.Get("X-API-Key") == sandholdTestKey {
		key = "yes"
	}
	n.calls = append(n.calls, r.Method+" "+r.URL.Path+" key="+key)
	n.bodies = append(n.bodies, b)
}

// sandholdOpenEnv connects this machine (a temporary home, a file
// keystore) to a fake node that also serves the portal's handoff.
func sandholdOpenEnv(t *testing.T) (*sandholdOpenNode, string) {
	t.Helper()
	_, obs := sandholdConnectEnv(t)
	f := newSandholdFakeNode(t, "key_1", "")
	back, _ := url.Parse(f.srv.URL)
	n := &sandholdOpenNode{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/portal/handoff", func(w http.ResponseWriter, r *http.Request) {
		n.record(r)
		n.mu.Lock()
		h := n.handoff
		n.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	})
	mux.Handle("/", httputil.NewSingleHostReverseProxy(back))
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	n.url = front.URL
	deps := sandholdDeps{
		observerDir: obs,
		sleep:       func(context.Context, time.Duration) error { return nil },
		now:         func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
		hostname:    func() (string, error) { return "devbox", nil },
		lookupEnv:   func(string) (string, bool) { return "", false },
	}
	if err := runSandholdConnect(context.Background(), &bytes.Buffer{}, deps, front.URL, true); err != nil {
		t.Fatalf("connect: %v", err)
	}
	return n, obs
}

// answer makes the node answer the handoff with a contract vector's
// response, written as if the node were at its own address.
func (n *sandholdOpenNode) answer(t *testing.T, vector string, status int, extra func(string) string) {
	t.Helper()
	resp := strings.NewReplacer("https://node.example:48000", n.url, "<handoff-code>", sandholdTestHandoff, "<time>", "2026-12-01T12:01:00Z")
	body := resp.Replace(string(sandholdOpenContractAnswer(t, vector)))
	if extra != nil {
		body = extra(body)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.handoff = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func (n *sandholdOpenNode) seen() ([]string, [][]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.calls...), append([][]byte(nil), n.bodies...)
}

const sandholdOpenPath = "/api/terminal/sandbox/sandhold/open"

func TestSandholdOpenSignsIn(t *testing.T) {
	n, _ := sandholdOpenEnv(t)
	n.answer(t, "portal-handoff", http.StatusCreated, nil)
	if code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{}`, false); code != http.StatusForbidden {
		t.Fatalf("open without the confirm token: %d %s", code, raw)
	}
	if code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{"page":"//evil.example"}`, true); code != http.StatusBadRequest {
		t.Fatalf("a page outside the portal: %d %s", code, raw)
	}
	if code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{"page":"/x","more":1}`, true); code != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d %s", code, raw)
	}
	if calls, _ := n.seen(); len(calls) != 0 {
		t.Fatalf("a refused open reached the node: %v", calls)
	}
	code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{"page":"/sandboxes"}`, true)
	if code != http.StatusOK {
		t.Fatalf("open %d %s", code, raw)
	}
	var v sandholdOpenView
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	if !v.SignedIn || v.URL != n.url+"/app/#/handoff?code="+sandholdTestHandoff || v.Via != "key" || v.Node != n.url || v.Note != "" || v.ExpiresAt == "" {
		t.Errorf("open %+v", v)
	}
	// The code rides in the fragment, never in a query string the server
	// sees.
	if u, err := url.Parse(v.URL); err != nil || u.RawQuery != "" || !strings.Contains(u.Fragment, "code=") {
		t.Errorf("the code is not in the fragment: %q", v.URL)
	}
	calls, bodies := n.seen()
	if strings.Join(calls, "\n") != "POST /v1/portal/handoff key=yes" {
		t.Errorf("node calls %v", calls)
	}
	var req map[string]string
	_ = json.Unmarshal(bodies[0], &req)
	if req["next"] != "/sandboxes" || !strings.HasPrefix(req["client"], "Observer") {
		t.Errorf("request %s", bodies[0])
	}
}

func TestSandholdOpenOlderNode(t *testing.T) {
	n, _ := sandholdOpenEnv(t)
	code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{}`, true)
	var v sandholdOpenView
	_ = json.Unmarshal([]byte(raw), &v)
	if code != http.StatusOK || v.SignedIn || v.URL != n.url+"/app/" || !strings.Contains(v.Note, "older") || !strings.Contains(v.Note, "sign in there") {
		t.Fatalf("older node %d %s", code, raw)
	}
	if strings.Contains(sandholdOldNodeNote("org"), "passkey") || !strings.Contains(sandholdOldNodeNote("org"), "org member") {
		t.Errorf("org note %q", sandholdOldNodeNote("org"))
	}
}

// TestSandholdOpenNodeRefusal: the node's refusal comes back in its own
// words, with its code, and a key the node echoes is redacted.
func TestSandholdOpenNodeRefusal(t *testing.T) {
	n, _ := sandholdOpenEnv(t)
	n.answer(t, "portal-handoff-bad-next", http.StatusBadRequest, func(s string) string {
		return strings.Replace(s, "or none for the overview", "or none for the overview (key "+sandholdTestKey+")", 1)
	})
	code, m, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{"page":"/sandboxes"}`, true)
	if code != http.StatusUnprocessableEntity || m["code"] != "bad_next" || !strings.Contains(raw, "portal page") {
		t.Fatalf("refusal %d %s", code, raw)
	}
}

func TestSandholdOpenNotConnected(t *testing.T) {
	sandholdConnectEnv(t)
	code, m, raw := sandholdConnectCall(t, nil, http.MethodPost, sandholdOpenPath, `{}`, true)
	if code != http.StatusConflict || !strings.Contains(raw, "not connected") || !strings.Contains(m["fix"].(string), "Connect") {
		t.Fatalf("not connected %d %s", code, raw)
	}
}

func TestSandholdOpenRefusesAnAgent(t *testing.T) {
	n, _ := sandholdOpenEnv(t)
	n.answer(t, "portal-handoff", http.StatusCreated, nil)
	agent := func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return dashapi.InitiatorAgent, "s1"
	}
	code, m, raw := sandholdConnectCall(t, agent, http.MethodPost, sandholdOpenPath, `{}`, true)
	if code != http.StatusForbidden || m["code"] != "agent_initiated" || strings.Contains(raw, sandholdTestHandoff) {
		t.Fatalf("agent open %d %s", code, raw)
	}
	if calls, _ := n.seen(); len(calls) != 0 {
		t.Fatalf("an agent's open reached the node: %v", calls)
	}
	person := func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) { return "", "" }
	if code, _, raw := sandholdConnectCall(t, person, http.MethodPost, sandholdOpenPath, `{}`, true); code != http.StatusOK {
		t.Fatalf("a person's open %d %s", code, raw)
	}
}

func TestSandboxOpenCommand(t *testing.T) {
	n, obs := sandholdOpenEnv(t)
	n.answer(t, "portal-handoff", http.StatusCreated, nil)
	var opened []string
	deps := sandholdDeps{observerDir: obs, openBrowser: func(u string) { opened = append(opened, u) }}
	var out bytes.Buffer
	if err := runSandholdOpen(context.Background(), &out, deps, "sandboxes"); err != nil {
		t.Fatalf("open: %v\n%s", err, out.String())
	}
	if len(opened) != 1 || opened[0] != n.url+"/app/#/handoff?code="+sandholdTestHandoff || !strings.Contains(out.String(), "signed in") {
		t.Fatalf("opened %v, said %q", opened, out.String())
	}
	if strings.Contains(out.String(), sandholdTestKey) || strings.Contains(out.String(), sandholdTestHandoff) {
		t.Errorf("printed the key or the link with a browser to open it: %q", out.String())
	}
	_, bodies := n.seen()
	if !strings.Contains(string(bodies[0]), `"next":"/sandboxes"`) {
		t.Errorf("the page was not sent as a path: %s", bodies[0])
	}
	deps.openBrowser = nil
	out.Reset()
	if err := runSandholdOpen(context.Background(), &out, deps, ""); err != nil || !strings.Contains(out.String(), "Open this in your browser: "+n.url+"/app/#/handoff?code=") {
		t.Fatalf("--no-browser: %v %q", err, out.String())
	}
	// Not connected: the command says how to connect.
	deps.observerDir = t.TempDir()
	if err := runSandholdOpen(context.Background(), &out, deps, ""); err == nil || !strings.Contains(err.Error(), "observer sandbox connect") {
		t.Errorf("not connected: %v", err)
	}
}
