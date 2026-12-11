//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox_profile_network_test.go pins an SDK app box made from a
// SandHold profile end to end over the real SandHold client: the box gets
// the profile's derived network (its own hosts plus its bound secrets'),
// narrowed by this machine's host list, which can only narrow, with the
// profile's hosts the list left out said in the box's answer (profile_note);
// a profile that shares no host with the list is refused before any create.
// An app box carries no bound credential (the gateway model route is the
// hosted terminal's), so the route's rows are in the SandHold client's own
// tests (TestBoxFromProfileGatewayRoute).

// sdkProfileNode is a fake SandHold node for a box from the profile
// gh-bot: its derived network is files.example (its own) plus github.com
// and api.github.com (GH_TOKEN's).
type sdkProfileNode struct {
	mu      sync.Mutex
	sent    []map[string]any
	allow   []string
	deleted int
	other   []string
	// added is what the node added to the box's live network after its
	// create (GET .../network, read before each extension); extended
	// counts the extensions.
	added    []string
	extended int
}

const sdkLinkedProfile = `{"name":"gh-bot","version":1,"etag":"\"1\"","setup":{"isolation":"shared","network":{"allow":["files.example"]},"secrets":["GH_TOKEN"]},` +
	`"network":{"mode":"limited","allow":["files.example","github.com","api.github.com"],"fromProfile":["files.example"],"fromSecrets":{"GH_TOKEN":["github.com","api.github.com"]}}}`

func (n *sdkProfileNode) serve(t *testing.T) *sandhold.Box {
	t.Helper()
	box, err := sandhold.NewBox(n.start(t), sdkTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// start serves the node and returns its address.
func (n *sdkProfileNode) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/profiles/gh-bot":
			_, _ = io.WriteString(w, sdkLinkedProfile)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			n.sent = append(n.sent, body)
			// No network of its own: the node applies the profile's.
			n.allow = []string{"files.example", "github.com", "api.github.com"}
			if net, ok := body["network"].(map[string]any); ok {
				n.allow = nil
				for _, h := range net["allow"].([]any) {
					n.allow = append(n.allow, h.(string))
				}
			}
			allow, _ := json.Marshal(n.allow)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"sb1","state":"Running","isolation":"shared","network":"limited","allow":`+string(allow)+`}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sb1/report":
			allow, _ := json.Marshal(n.allow)
			_, _ = io.WriteString(w, `{"id":"sb1","network":"limited","allow":`+string(allow)+`}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sb1/network":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": sandhold.NetworkLimited, "defaultAction": "deny", "allow": append(slices.Clone(n.allow), n.added...)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sb1/timeout":
			n.extended++
			_, _ = io.WriteString(w, `{"id":"sb1","expiresAt":"2099-01-01T00:00:00Z"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/sb1":
			n.deleted++
			w.WriteHeader(http.StatusNoContent)
		default:
			n.other = append(n.other, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not here"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestSDKSandboxProfileDerivedNetwork(t *testing.T) {
	const node = "https://node.example.com"
	shared := sandhold.Offer{Tier: "shared", Class: vocab.ClassProcess, Networks: []string{"none", "internet"}}
	for _, tc := range []struct {
		name    string
		local   []string
		network string
		want    []string // the hosts the create asks; nil: refused before it
		refused string
		note    string // the box answer's profile_note
	}{
		{"no list: the profile's derived network", nil, "none", []string{"api.github.com", "files.example", "github.com"}, "", ""},
		{"a list narrows it, and says what it left out", []string{"api.github.com", "pypi.org"}, "", []string{"api.github.com"}, "", "The network policy in force left out the profile gh-bot's hosts files.example, github.com."},
		{"no shared host", []string{"pypi.org"}, "internet", nil, "share no host", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdkNoSandHoldEnv(t)
			e := newSDKTestEnv(t)
			e.cfg.Terminal.Sandbox.EgressAllowHosts = tc.local
			sdkSaveSandHold(t, e, node, "", shared)
			n := &sdkProfileNode{}
			box := n.serve(t)
			e.s.connect = func(tg sdkTarget) (sdkConn, error) {
				e.connects.Add(1)
				v, _ := sandboxremote.VendorFor(tg.Backend)
				return sdkConn{sdkTarget: tg, vendor: v, client: box, secrets: []string{sdkTestSecret}}, nil
			}
			tok, _ := e.mint("gh-app", "gh-bot")
			body := map[string]any{"profile": "gh-bot"}
			if tc.network != "" {
				body["network"] = tc.network
			}
			code, out := e.do("POST", "/api/sdk/sandbox/boxes", tok, body)
			if tc.refused != "" {
				if code < 400 || !strings.Contains(strings.ToLower(out["message"].(string)), tc.refused) {
					t.Fatalf("got %d %v, want a refusal saying %q", code, out, tc.refused)
				}
				if len(n.sent) != 0 {
					t.Fatalf("a refused box was created: %v", n.sent)
				}
				return
			}
			if code != http.StatusCreated {
				t.Fatalf("create: %d %v (other calls %v)", code, out, n.other)
			}
			b := out["box"].(map[string]any)
			if b["network"] != "internet" || b["profile"] != "gh-bot" {
				t.Fatalf("box %v", b)
			}
			if note, _ := b["profile_note"].(string); note != tc.note {
				t.Errorf("profile_note %q, want %q", note, tc.note)
			}
			if len(n.sent) != 1 || n.sent[0]["template"] != "gh-bot" {
				t.Fatalf("the node was asked %v", n.sent)
			}
			got := slices.Clone(n.allow)
			slices.Sort(got)
			// No list in force: the create sends no network of its own; the
			// node applies the profile's, which the box is held to.
			if tc.local == nil && n.sent[0]["network"] != nil {
				t.Fatalf("the create sent a network of its own: %v", n.sent[0]["network"])
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("the create asked %v, want %v", got, tc.want)
			}
			if n.deleted != 0 {
				t.Fatalf("a box within its network was deleted")
			}
		})
	}
}

// TestSDKSandboxProfileBoxExtension: an app box from a profile is rechecked
// at each extension against the list its create asked for after the
// profile's fit, not the row's list, and with no list in force against the
// profile's own hosts, as a terminal's keep-alive is. Each extension opens
// a new SandHold client, as the facility does, so nothing the create's
// client kept can stand in for the list handed to it. A host the node adds
// that the row allows but the create left out ends the box at the next
// extension. The row's list in force is judged against that same list:
// the profile's hosts, not "no host list".
func TestSDKSandboxProfileBoxExtension(t *testing.T) {
	const node = "https://node.example.com"
	shared := sandhold.Offer{Tier: "shared", Class: vocab.ClassProcess, Networks: []string{"none", "internet"}}
	for _, tc := range []struct {
		name    string
		local   []string // the row's list at the create
		added   string   // the host the node adds after the first extension
		later   []string // the row's list at the third extension (nil: as at the create)
		refused string   // the third extension's refusal, "" when it passes
	}{
		{"a list narrowed the profile: a host the row allows ends the box", []string{"api.github.com", "pypi.org"}, "pypi.org", nil, ""},
		{"no list: a host outside the profile ends the box", nil, "pypi.org", nil, ""},
		{"no list: a later list covering the profile's hosts extends it", nil, "", []string{"api.github.com", "files.example", "github.com", "pypi.org"}, ""},
		{"no list: a later list leaving out a profile host refuses it", nil, "", []string{"github.com"}, "does not cover api.github.com, files.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sdkNoSandHoldEnv(t)
			e := newSDKTestEnv(t)
			e.cfg.Terminal.Sandbox.EgressAllowHosts = tc.local
			sdkSaveSandHold(t, e, node, "", shared)
			n := &sdkProfileNode{}
			url := n.start(t)
			e.s.connect = func(tg sdkTarget) (sdkConn, error) {
				e.connects.Add(1)
				box, err := sandhold.NewBox(url, sdkTestSecret)
				if err != nil {
					return sdkConn{}, err
				}
				v, _ := sandboxremote.VendorFor(tg.Backend)
				return sdkConn{sdkTarget: tg, vendor: v, client: box, secrets: []string{sdkTestSecret}}, nil
			}
			tok, _ := e.mint("gh-app", "gh-bot")
			id := e.createBox(tok, map[string]any{"profile": "gh-bot"})
			held := func() bool {
				e.s.mu.Lock()
				defer e.s.mu.Unlock()
				_, ok := e.s.boxes[id]
				return ok
			}
			extend := func() (int, map[string]any) {
				t.Helper()
				return e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/extend", tok, map[string]any{})
			}
			// The box keeps to the list its create asked for: extended.
			if code, out := extend(); code != http.StatusOK {
				t.Fatalf("first extension: %d %v", code, out)
			}
			if n.extended != 1 || n.deleted != 0 {
				t.Fatalf("extended %d (deleted %d), want 1 and kept", n.extended, n.deleted)
			}
			if tc.added != "" {
				n.mu.Lock()
				n.added = []string{tc.added}
				n.mu.Unlock()
				code, out := extend()
				wantRefusal(t, "wider", code, out, 409, sdksandbox.CodeIsolationRefused)
				if msg, _ := out["message"].(string); !strings.HasPrefix(msg, "The box could reach more hosts than its host list, so it was ended") || !strings.Contains(msg, tc.added) {
					t.Errorf("message %q", msg)
				}
				if n.extended != 1 || n.deleted != 1 || held() {
					t.Fatalf("extended %d, deleted %d, held %v: want the box ended", n.extended, n.deleted, held())
				}
				if r := e.onlyRun(); r.EndReason != sdkEndNetwork {
					t.Fatalf("run = %+v", r)
				}
				return
			}
			e.cfg.Terminal.Sandbox.EgressAllowHosts = tc.later
			code, out := extend()
			if tc.refused == "" {
				if code != http.StatusOK || n.extended != 2 {
					t.Fatalf("extension under the later list: %d %v (extended %d)", code, out, n.extended)
				}
				return
			}
			wantRefusal(t, "narrower", code, out, 409, sdksandbox.CodeIsolationRefused)
			if msg, _ := out["message"].(string); !strings.Contains(msg, tc.refused) {
				t.Errorf("message %q, want it to say %q", msg, tc.refused)
			}
			if n.extended != 1 || n.deleted != 0 || !held() {
				t.Fatalf("extended %d, deleted %d, held %v: want refused and kept to its deadline", n.extended, n.deleted, held())
			}
		})
	}
}
