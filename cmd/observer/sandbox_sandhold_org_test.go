//go:build !sbo_omit_agentaccess_relay && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/agentid"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dpop"
	"github.com/marmutapp/superbased-observer/internal/dpop/jose"
	"github.com/marmutapp/superbased-observer/internal/mcprelay"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The org path's end-to-end test (SandHold phase 3): a real
// mcprelay.TokenClient exchanges a fake enrolment bearer at a fake STS for
// a token whose resource is the node, and a fake SandHold node accepts only
// that token with a DPoP proof from this machine's key for the exact
// method and address. No production key and no real enrolment are used.

const orgE2EBearer = "enrolment-bearer-test" //nolint:gosec // G101: a test fixture

type orgE2EKeys struct{ key orgclient.AgentAccessKey }

func (k orgE2EKeys) LoadAgentAccessKey() (orgclient.AgentAccessKey, error) { return k.key, nil }

type orgE2EReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (r *orgE2EReplay) InsertIfAbsent(_ context.Context, org, jti string, _ int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[org+"|"+jti] {
		return false, nil
	}
	r.seen[org+"|"+jti] = true
	return true, nil
}

// orgE2ESTS is a token endpoint that records each exchange's resource and
// mints an opaque token for it, or refuses with an OAuth error.
type orgE2ESTS struct {
	srv       *httptest.Server
	mu        sync.Mutex
	resources []string
	issued    map[string]string // token -> resource
	refuse    string
	expiresIn int64
	// hits counts every request that reached the endpoint, valid or not.
	hits int
}

func newOrgE2ESTS(t *testing.T) *orgE2ESTS {
	s := &orgE2ESTS{issued: map[string]string{}, expiresIn: 300}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hits++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/oauth2/token" || r.ParseForm() != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f := r.PostForm
		if f.Get("grant_type") != agentid.GrantTypeTokenExchange || f.Get("subject_token") != orgE2EBearer || f.Get("actor_token") == "" || r.Header.Get("DPoP") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		s.resources = append(s.resources, f.Get("resource"))
		if s.refuse != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": s.refuse})
			return
		}
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		tok := fmt.Sprintf("tok-%x", b)
		s.issued[tok] = f.Get("resource")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "DPoP", "expires_in": s.expiresIn, "issued_token_type": agentid.TokenTypeAccessToken})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *orgE2ESTS) audienceOf(tok string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issued[tok]
}

// orgE2ENode is a SandHold node that verifies every call's token (issued by
// the STS for this node) and DPoP proof (this machine's key, this method
// and address), then answers whoami, targets, create, report and delete.
type orgE2ENode struct {
	srv      *httptest.Server
	sts      *orgE2ESTS
	jkt      string
	replay   *orgE2EReplay
	mu       sync.Mutex
	created  map[string]any
	allow    []string
	deleted  int
	refusals []string
	// echoTargets makes /v1/targets fail with the call's token in its error.
	echoTargets bool
	// echoWhoami makes /v1/whoami fail with the call's token in its error.
	echoWhoami bool
}

func newOrgE2ENode(t *testing.T, sts *orgE2ESTS, jkt string) *orgE2ENode {
	n := &orgE2ENode{sts: sts, jkt: jkt, replay: &orgE2EReplay{seen: map[string]bool{}}}
	n.srv = httptest.NewServer(http.HandlerFunc(n.serve))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *orgE2ENode) serve(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
	why := ""
	switch {
	case !ok || tok == "":
		why = "no DPoP token"
	case n.sts.audienceOf(tok) != n.srv.URL:
		why = "token not issued for this node"
	case r.URL.RawQuery != "" && strings.Contains(r.URL.RawQuery, tok):
		why = "token in the address"
	default:
		if _, err := dpop.Verify(r.Context(), r.Header.Get("DPoP"), dpop.Expect{HTM: r.Method, HTU: n.srv.URL + r.URL.Path, ATH: dpop.ATH(tok), JKT: n.jkt, Org: "node"}, n.replay, time.Now()); err != nil {
			why = "proof: " + err.Error()
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if why != "" {
		n.refusals = append(n.refusals, why)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": why})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/whoami" && n.echoWhoami:
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "whoami failed for token " + tok})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/whoami":
		_ = json.NewEncoder(w).Encode(map[string]any{"org": "org_acme", "user": "alice", "via": "sts"})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/targets" && n.echoTargets:
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "targets failed for token " + tok})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/targets":
		_ = json.NewEncoder(w).Encode(map[string]any{"targets": []map[string]any{{"id": "t1", "name": "gvisor", "tier": "shielded", "state": "active", "default": true, "capabilities": map[string]any{"isolation": "user-kernel"}}}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &n.created)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "state": "Running", "isolation": "shielded", "network": sandhold.NetworkLimited})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sb1/report":
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "allow": n.allow, "network": sandhold.NetworkLimited, "isolation": "shielded"})
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/sb1":
		n.deleted++
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not found"}`)
	}
}

// orgE2EWorld is the signed body and the enrolment in force, which a test
// changes between calls (an org switch, a withdrawn body), and what the
// real sandholdOrgTokens decided for each node client.
type orgE2EWorld struct {
	mu        sync.Mutex
	pub       config.TerminalSandboxSandHoldPublished
	enr       *store.Enrolment
	published []bool
	minted    int
}

func (w *orgE2EWorld) set(pub config.TerminalSandboxSandHoldPublished, enr *store.Enrolment) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pub, w.enr = pub, enr
}

// orgE2ESetup wires the org path's lowest seams to the fakes: the body and
// enrolment in force (sandholdOrgEnv), the token client's parts (a test
// key, a fixed registration and bearer, the fake STS's client) and the
// node client (a plain one, since the fake node is on loopback). The
// issuer rule runs in the real sandholdOrgTokens, and the real
// sandholdOrgTokenClient builds the client with the per-exchange gate.
func orgE2ESetup(t *testing.T, pub config.TerminalSandboxSandHoldPublished, orgServer string, sts *orgE2ESTS) (sandholdDeps, string, *orgE2EWorld) {
	t.Helper()
	deps, _ := sandholdTestDeps(t)
	signer, err := jose.GenerateKey(rand.Reader, "ES256")
	if err != nil {
		t.Fatal(err)
	}
	key := orgclient.AgentAccessKey{Alg: "ES256", Signer: signer}
	jwk, err := jose.PublicJWK(signer.Public(), "ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	w := &orgE2EWorld{pub: pub, enr: &store.Enrolment{OrgID: "org-acme", OrgServerURL: orgServer, UserID: "member-1"}}
	savedEnv, savedParts, savedEgress := sandholdOrgEnv, sandholdOrgTokenPartsFor, sandholdNodeEgress
	sandholdOrgEnv = func(context.Context, string) (config.TerminalSandboxSandHoldPublished, *store.Enrolment, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.pub, w.enr, nil
	}
	sandholdOrgTokenPartsFor = func(context.Context, *sandhold.Connection, *store.Enrolment) (sandholdOrgTokenParts, error) {
		w.mu.Lock()
		w.minted++
		w.mu.Unlock()
		reg := orgclient.AgentAccessRegistration{CredentialID: "cred-1", MachineFP: "fp-1", CredGen: 1}
		return sandholdOrgTokenParts{reg: reg, keys: orgE2EKeys{key}, bearer: orgE2EBearer, httpc: sts.srv.Client()}, nil
	}
	sandholdNodeEgress = func(_ string, published bool, _ *store.Enrolment) *http.Client {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.published = append(w.published, published)
		return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	t.Cleanup(func() {
		sandholdOrgEnv, sandholdOrgTokenPartsFor, sandholdNodeEgress = savedEnv, savedParts, savedEgress
	})
	return deps, jkt, w
}

func TestSandholdOrgEndToEnd(t *testing.T) {
	sts := newOrgE2ESTS(t)
	// The node's address is known only after the fake starts; the key's
	// thumbprint only after setup: build the node with a late-bound jkt.
	node := newOrgE2ENode(t, sts, "")
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: sts.srv.URL, NetworkAllow: []string{"pypi.org"}, NetworkAllowSet: true}
	deps, jkt, world := orgE2ESetup(t, pub, "https://org.example.com", sts)
	node.jkt = jkt

	// connect --org: the published node and issuer, no key kept.
	var out bytes.Buffer
	if err := runSandholdConnectOrg(context.Background(), &out, deps, "", ""); err != nil {
		t.Fatalf("connect --org: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "through your Observer org") || strings.Contains(out.String(), "tok-") {
		t.Fatalf("connect said: %s", out.String())
	}
	conn, err := sandholdLoadConnection(deps.observerDir)
	if err != nil || !conn.ViaOrg() || conn.URL != node.srv.URL || conn.ObserverOrgID != "org-acme" || conn.ObserverOrgServer != "https://org.example.com" || conn.User != "alice" {
		t.Fatalf("connection %+v %v", conn, err)
	}
	if saved, _ := sandholdLoadCredential(deps.observerDir); saved != nil {
		t.Fatal("an org connection kept a key")
	}
	if n := len(world.published); n == 0 || !world.published[n-1] {
		t.Fatalf("the published node was not treated as published: %v", world.published)
	}
	if got := sandholdHostedCredentialSource(deps.observerDir); got != sandboxremote.SourceMinted {
		t.Fatalf("credential source %q", got)
	}

	// A run: the minted credential, bound to the node, creates a box with
	// the host list; the node reports what the box got.
	cred, err := sandholdHostedCredential(deps.observerDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sandboxremote.CheckBindingPinned(cred, sandholdVendor(t), node.srv.URL, ""); err != nil {
		t.Fatalf("binding: %v", err)
	}
	if cred.Secrets() != nil && len(cred.Secrets()) != 0 {
		t.Fatalf("a minted credential carries secrets: %d", len(cred.Secrets()))
	}
	box, err := sandholdNewBox(cred, node.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	spec := sandboxremote.BoxSpec{Tier: vocab.TierInternet, TimeoutSeconds: 60, AllowHosts: []string{"pypi.org"}, AllowHostsSet: true}
	node.allow = []string{"pypi.org"}
	if _, err := box.Create(context.Background(), spec); err != nil {
		t.Fatalf("create within the list: %v (node refusals %v)", err, node.refusals)
	}
	if asked, _ := node.created["network"].(map[string]any); len(asked["allow"].([]any)) != 1 {
		t.Fatalf("create asked %v", node.created["network"])
	}
	// More hosts than asked: deleted and refused.
	node.allow = []string{"pypi.org", "evil.example.com"}
	if _, err := box.Create(context.Background(), spec); !errors.Is(err, sandboxremote.ErrRefused) || node.deleted != 1 {
		t.Fatalf("a box with more hosts: %v (deleted %d)", err, node.deleted)
	}
	if len(node.refusals) != 0 {
		t.Fatalf("the node refused calls: %v", node.refusals)
	}
	for _, r := range sts.resources {
		if r != node.srv.URL {
			t.Fatalf("a token was asked for %q, not the node", r)
		}
	}

	// use:sandbox revoked: the STS refuses the next exchange, which the run
	// sees at its next token, in plain words.
	sts.mu.Lock()
	sts.refuse = "invalid_target"
	sts.mu.Unlock()
	fresh, err := sandholdHostedCredential(deps.observerDir)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := sandholdNewBox(fresh, node.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b2.Create(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "use:sandbox") {
		t.Fatalf("after revocation: %v", err)
	}
	// connect --org again: refused, and status and the card say why.
	if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err == nil {
		t.Fatal("connect --org after revocation succeeded")
	}
	if last := sandholdLoadOrgCheck(deps.observerDir); !last.is(sandholdOrgNoUseSandbox) {
		t.Fatalf("last check %+v", last)
	}
	if h := sandholdOrgHint(deps.observerDir, pub); !strings.Contains(h, "use:sandbox") {
		t.Fatalf("status hint %q", h)
	}
	// Access back: a connect clears the failed check.
	sts.mu.Lock()
	sts.refuse = ""
	sts.mu.Unlock()
	if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err != nil {
		t.Fatal(err)
	}
	if last := sandholdLoadOrgCheck(deps.observerDir); last != nil {
		t.Fatalf("a connect left the failed check %+v", last)
	}
	// whoami on an org connection names the token, not a kept key (N2).
	var who bytes.Buffer
	if err := runSandholdWhoami(context.Background(), &who, deps); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(who.String(), "Agent Access") || strings.Contains(who.String(), "keychain") {
		t.Fatalf("whoami said: %s", who.String())
	}

	// Every refusal the status can name is recorded as the last check (N3):
	// Agent Access off, no node published or named, not enrolled.
	enr := world.enr
	for _, c := range []struct {
		name   string
		pub    config.TerminalSandboxSandHoldPublished
		enr    *store.Enrolment
		reason string
	}{
		{"agent access off", config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL}, enr, sandholdOrgAgentAccessOff},
		{"no node published", config.TerminalSandboxSandHoldPublished{}, enr, sandholdOrgNoPublishedNode},
		{"not enrolled", pub, nil, sandholdOrgNotEnrolled},
	} {
		world.set(c.pub, c.enr)
		if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err == nil {
			t.Fatalf("%s: connect --org succeeded", c.name)
		}
		if last := sandholdLoadOrgCheck(deps.observerDir); !last.is(c.reason) {
			t.Fatalf("%s: last check %+v, want %s", c.name, last, c.reason)
		}
	}
}

// TestSandholdOrgConnectRedactsTargetsError: a node whose /v1/targets
// error carries the org token does not get it kept in the connection
// record or printed: connect --org redacts the targets error, and scrubs
// the record, of the tokens its calls carried (round 4, item 5).
func TestSandholdOrgConnectRedactsTargetsError(t *testing.T) {
	sts := newOrgE2ESTS(t)
	node := newOrgE2ENode(t, sts, "")
	node.echoTargets = true
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: sts.srv.URL}
	deps, jkt, _ := orgE2ESetup(t, pub, "https://org.example.com", sts)
	node.jkt = jkt
	var out bytes.Buffer
	if err := runSandholdConnectOrg(context.Background(), &out, deps, "", ""); err != nil {
		t.Fatalf("connect --org: %v\n%s", err, out.String())
	}
	sts.mu.Lock()
	var issued []string
	for tok := range sts.issued {
		issued = append(issued, tok)
	}
	sts.mu.Unlock()
	if len(issued) == 0 {
		t.Fatal("no token was issued")
	}
	conn, err := sandholdLoadConnection(deps.observerDir)
	if err != nil || conn == nil || !strings.Contains(conn.TargetsError, "targets failed for token [redacted]") {
		t.Fatalf("targets error: %+v %v", conn, err)
	}
	raw, err := hostedReadOwned(sandholdConnectionPath(deps.observerDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range issued {
		if strings.Contains(string(raw), tok) || strings.Contains(out.String(), tok) {
			t.Fatalf("the org token was kept or printed:\n%s\n%s", raw, out.String())
		}
	}
	if !strings.Contains(out.String(), "could not be read: ") {
		t.Fatalf("connect did not say the targets failed: %s", out.String())
	}
}

// TestSandholdOrgWhoamiErrorsRedactTheToken: a node whose /v1/whoami error
// carries the org token gets it printed by neither `connect --org` (its
// whoami step) nor `observer sandbox whoami`: both redact the error of the
// tokens the call carried (round 5, item 2).
func TestSandholdOrgWhoamiErrorsRedactTheToken(t *testing.T) {
	sts := newOrgE2ESTS(t)
	node := newOrgE2ENode(t, sts, "")
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: sts.srv.URL}
	deps, jkt, _ := orgE2ESetup(t, pub, "https://org.example.com", sts)
	node.jkt = jkt
	echo := func(on bool) {
		node.mu.Lock()
		node.echoWhoami = on
		node.mu.Unlock()
	}
	issued := func() []string {
		sts.mu.Lock()
		defer sts.mu.Unlock()
		var out []string
		for tok := range sts.issued {
			out = append(out, tok)
		}
		return out
	}
	noToken := func(what, text string) {
		t.Helper()
		toks := issued()
		if len(toks) == 0 {
			t.Fatalf("%s: no token was issued", what)
		}
		for _, tok := range toks {
			if strings.Contains(text, tok) {
				t.Fatalf("%s printed the org token: %s", what, text)
			}
		}
		if !strings.Contains(text, "whoami failed for token [redacted]") {
			t.Fatalf("%s: %s", what, text)
		}
	}

	// connect --org whose whoami step fails.
	echo(true)
	var out bytes.Buffer
	err := runSandholdConnectOrg(context.Background(), &out, deps, "", "")
	if err == nil {
		t.Fatal("connect --org passed a failing whoami")
	}
	noToken("connect --org", err.Error()+"\n"+out.String())
	if last := sandholdLoadOrgCheck(deps.observerDir); !last.is(sandholdOrgNodeUnreachable) {
		t.Fatalf("the reason is still read from the error: %+v", last)
	}

	// Connected, then `observer sandbox whoami` on a failing node.
	echo(false)
	if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err != nil {
		t.Fatal(err)
	}
	echo(true)
	var who bytes.Buffer
	err = runSandholdWhoami(context.Background(), &who, deps)
	if err == nil {
		t.Fatal("whoami passed a failing node")
	}
	noToken("sandbox whoami", err.Error()+"\n"+who.String())
}

func TestSandholdOrgReasonOf(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{fmt.Errorf("x: %w", &mcprelay.ExchangeError{Code: "invalid_target"}), sandholdOrgNoUseSandbox},
		{fmt.Errorf("x: %w", mcprelay.ErrSTSUnavailable), sandholdOrgSTSUnreachable},
		{&sandhold.APIError{Status: http.StatusForbidden}, sandholdOrgNodeRefused},
		{&sandhold.APIError{Status: http.StatusUnauthorized}, sandholdOrgNodeRefused},
		{&sandhold.APIError{Status: http.StatusBadGateway}, sandholdOrgNodeUnreachable},
		{errors.New("dial tcp: refused"), sandholdOrgNodeUnreachable},
		// Failures before any token was asked for name their own reason.
		{fmt.Errorf("x: %w", sandholdOrgSetupFailed(fmt.Errorf("open: %w", orgclient.ErrAgentAccessKeychainUnavailable))), sandholdOrgKeyStore},
		{sandholdOrgSetupFailed(orgclient.ErrAgentAccessDeviceRevoked), sandholdOrgRegistration},
		{sandholdOrgSetupFailed(orgclient.ErrAuthFailed), sandholdOrgRegistration},
		{sandholdOrgSetupFailed(errors.New("dial tcp: no route")), sandholdOrgServerUnreach},
		{&sandholdOrgSetupError{code: sandholdOrgKeyStore, reason: "bearer"}, sandholdOrgKeyStore},
	} {
		if got := sandholdOrgReasonOf(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

// TestSandholdOrgTokenGoesOnlyToItsNode: a token minted for the org's node
// is refused by another node (its audience), and the issuer rule keeps the
// enrolment bearer from an issuer neither published nor the org server.
func TestSandholdOrgTokenGoesOnlyToItsNode(t *testing.T) {
	sts := newOrgE2ESTS(t)
	node := newOrgE2ENode(t, sts, "")
	other := newOrgE2ENode(t, sts, "")
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: sts.srv.URL}
	deps, jkt, _ := orgE2ESetup(t, pub, "https://org.example.com", sts)
	node.jkt, other.jkt = jkt, jkt
	if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err != nil {
		t.Fatal(err)
	}
	cred, err := sandholdHostedCredential(deps.observerDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sandboxremote.CheckBindingPinned(cred, sandholdVendor(t), other.srv.URL, ""); err == nil {
		t.Fatal("the org credential bound to another node")
	}
	// Even a client pointed at the other node signs for the connected node
	// only: the other node refuses the token.
	s := cred.Minted.(*orgSigner)
	c := sandhold.NewClientAuth(other.srv.URL, sandhold.DPoP(s), s.HTTPClient())
	if _, err := c.Whoami(context.Background()); err == nil {
		t.Fatal("another node accepted the token")
	}
}

// TestSandholdOrgIssuerFollowsTheBodyInForce: the issuer rule is decided
// at every use, through the real sandholdOrgTokens, from the body and the
// enrolment in force then. After an org switch, a withdrawn body, a body
// naming another node or a leave, no token client is built and nothing
// reaches the STS.
func TestSandholdOrgIssuerFollowsTheBodyInForce(t *testing.T) {
	sts := newOrgE2ESTS(t)
	node := newOrgE2ENode(t, sts, "")
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: sts.srv.URL}
	deps, jkt, world := orgE2ESetup(t, pub, "https://org.example.com", sts)
	node.jkt = jkt
	if err := runSandholdConnectOrg(context.Background(), io.Discard, deps, "", ""); err != nil {
		t.Fatal(err)
	}
	enrolled := *world.enr
	switched := enrolled
	switched.OrgID = "org-other"
	moved := enrolled
	moved.OrgServerURL = "https://other-org.example.com"
	otherNode := pub
	otherNode.NodeURL = "https://sandhold.other.example.com"
	for _, c := range []struct {
		name    string
		pub     config.TerminalSandboxSandHoldPublished
		enr     *store.Enrolment
		refused string
	}{
		{"switched organization", pub, &switched, "another Observer organization"},
		{"another org server", pub, &moved, "another Observer organization"},
		{"body withdrawn", config.TerminalSandboxSandHoldPublished{}, &enrolled, "neither the one your organization publishes now"},
		{"body names another node", otherNode, &enrolled, "your organization's SandHold node is https://sandhold.other.example.com"},
		{"issuer changed in the body", config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node.srv.URL, Issuer: "https://sts.elsewhere.example"}, &enrolled, "neither the one your organization publishes now"},
		{"left the organization", pub, nil, "no longer enrolled"},
	} {
		t.Run(c.name, func(t *testing.T) {
			world.set(c.pub, c.enr)
			minted := world.minted
			sts.mu.Lock()
			asked := len(sts.resources)
			sts.mu.Unlock()
			_, err := sandholdHostedCredential(deps.observerDir)
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Fatalf("err %v, want %q", err, c.refused)
			}
			sts.mu.Lock()
			defer sts.mu.Unlock()
			if world.minted != minted || len(sts.resources) != asked {
				t.Fatalf("a refused use built a token client (%d to %d) or reached the STS (%d to %d)", minted, world.minted, asked, len(sts.resources))
			}
		})
	}
	// The body and enrolment as at connect: the use goes ahead, published.
	world.set(pub, &enrolled)
	if _, err := sandholdHostedCredential(deps.observerDir); err != nil {
		t.Fatal(err)
	}
	if n := len(world.published); !world.published[n-1] {
		t.Fatal("not published with the body in force")
	}
}

// TestSandholdOrgUse: one case per row of sandholdOrgUseRules, then the
// two ways a use goes ahead.
func TestSandholdOrgUse(t *testing.T) {
	enr := &store.Enrolment{OrgID: "o1", OrgServerURL: "https://org.example.com"}
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://sh.example.com", Issuer: "https://sts.example.net"}
	conn := func(issuer string) *sandhold.Connection {
		return &sandhold.Connection{URL: "https://sh.example.com", OrgIssuer: issuer, ObserverOrgID: "o1", ObserverOrgServer: "https://org.example.com"}
	}
	noOrg := conn("https://sts.example.net")
	noOrg.ObserverOrgServer = ""
	otherNode := pub
	otherNode.NodeURL = "https://other.example.com"
	for _, c := range []struct {
		name      string
		f         sandholdOrgUseFacts
		published bool
		refused   string
	}{
		{"not enrolled", sandholdOrgUseFacts{conn: conn("https://org.example.com"), pub: pub}, false, "no longer enrolled"},
		{"no org recorded", sandholdOrgUseFacts{conn: noOrg, pub: pub, enr: enr}, false, "another Observer organization"},
		{"another org id", sandholdOrgUseFacts{conn: conn("https://org.example.com"), pub: pub, enr: &store.Enrolment{OrgID: "o2", OrgServerURL: "https://org.example.com"}}, false, "another Observer organization"},
		{"org node changed", sandholdOrgUseFacts{conn: conn("https://sts.example.net"), pub: otherNode, enr: enr}, false, "your organization's SandHold node is https://other.example.com"},
		{"org node changed, the issuer is the org server's origin", sandholdOrgUseFacts{conn: conn("https://org.example.com"), pub: otherNode, enr: enr}, false, "connect again"},
		{"no issuer", sandholdOrgUseFacts{conn: conn(""), pub: pub, enr: enr}, false, "no token issuer"},
		{"issuer neither", sandholdOrgUseFacts{conn: conn("https://sts.example.net"), enr: enr}, false, "neither"},
		{"plain http org server is another origin", sandholdOrgUseFacts{conn: conn("http://org.example.com"), enr: enr}, false, "neither"},
		{"published", sandholdOrgUseFacts{conn: conn("https://sts.example.net"), pub: pub, enr: enr}, true, ""},
		{"org server, no body", sandholdOrgUseFacts{conn: conn("https://org.example.com"), enr: enr}, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			published, err := sandholdOrgUse(c.f)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("err %v, want %q", err, c.refused)
				}
				return
			}
			if err != nil || published != c.published {
				t.Fatalf("published %v err %v", published, err)
			}
		})
	}
}

func TestSandholdOrgTarget(t *testing.T) {
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://sandhold.example.com", Issuer: "https://org.example.com"}
	cases := []struct {
		name      string
		f         sandholdOrgTargetFacts
		node      string
		issuer    string
		published bool
		refused   string
	}{
		{"published", sandholdOrgTargetFacts{pub: pub}, pub.NodeURL, pub.Issuer, true, ""},
		{"published, same node named", sandholdOrgTargetFacts{pub: pub, raw: "https://sandhold.example.com/"}, pub.NodeURL, pub.Issuer, true, ""},
		{"published, another node named", sandholdOrgTargetFacts{pub: pub, raw: "https://other.example.com"}, "", "", false, "goes only there"},
		{"agent access off", sandholdOrgTargetFacts{pub: config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: pub.NodeURL}}, "", "", false, "Agent Access is off"},
		{"no body, no node", sandholdOrgTargetFacts{orgServer: "https://org.example.com"}, "", "", false, "name the node"},
		{"no body, node named", sandholdOrgTargetFacts{raw: "https://sandhold.example.com", orgServer: "https://org.example.com/x"}, pub.NodeURL, "https://org.example.com", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			node, issuer, published, err := sandholdOrgTarget(c.f)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("err %v, want %q", err, c.refused)
				}
				return
			}
			if err != nil || node != c.node || issuer != c.issuer || published != c.published {
				t.Fatalf("got %q %q %v %v", node, issuer, published, err)
			}
		})
	}
}

func sandholdVendor(t *testing.T) sandboxremote.Vendor {
	t.Helper()
	v, ok := sandboxremote.VendorFor(sandboxremote.VendorSandHold)
	if !ok {
		t.Fatal("no sandhold vendor")
	}
	return v
}

// TestSandholdOrgRunStopsAtTheNextExchange (SH3 re-review M1): a token
// client built while the org connection was usable rechecks it before each
// exchange. With tokens that expire at once, a switch to another
// organization, leaving it, a re-enrolment as another member or a withdrawn
// body stops the next exchange before anything reaches the token endpoint.
func TestSandholdOrgRunStopsAtTheNextExchange(t *testing.T) {
	sts := newOrgE2ESTS(t)
	sts.expiresIn = 1 // under the client's skew: every Token call exchanges
	node := "https://node.example.com"
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, Issuer: sts.srv.URL}
	enr := &store.Enrolment{OrgID: "org-acme", OrgServerURL: "https://org.example.com", UserID: "member-1"}
	cases := []struct {
		name string
		pub  config.TerminalSandboxSandHoldPublished
		enr  *store.Enrolment
		want string
	}{
		{"switched organization", pub, &store.Enrolment{OrgID: "org-other", OrgServerURL: "https://other.example.com", UserID: "member-9"}, "another Observer organization"},
		{"left the organization", pub, nil, "no longer enrolled"},
		{"enrolled again as another member", pub, &store.Enrolment{OrgID: "org-acme", OrgServerURL: "https://org.example.com", UserID: "member-2"}, "another member"},
		{"body withdrawn", config.TerminalSandboxSandHoldPublished{}, enr, "neither the one your organization publishes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, world := orgE2ESetup(t, pub, "https://org.example.com", sts)
			world.set(pub, enr)
			conn := &sandhold.Connection{URL: node, OrgIssuer: sts.srv.URL, ObserverOrgID: enr.OrgID, ObserverOrgServer: enr.OrgServerURL}
			tc, _, err := sandholdOrgTokens(context.Background(), conn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tc.Token(context.Background(), node, ""); err != nil {
				t.Fatalf("first token: %v", err)
			}
			if _, err := tc.Token(context.Background(), node, ""); err != nil {
				t.Fatalf("second token (still usable): %v", err)
			}
			sts.mu.Lock()
			before := sts.hits
			sts.mu.Unlock()
			if before != 2 {
				t.Fatalf("the token endpoint saw %d exchanges, want 2", before)
			}
			world.set(c.pub, c.enr)
			_, err = tc.Token(context.Background(), node, "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("after the change: %v, want %q", err, c.want)
			}
			sts.mu.Lock()
			after := sts.hits
			sts.hits = 0
			sts.mu.Unlock()
			if after != before {
				t.Fatalf("%d request(s) reached the token endpoint after the change", after-before)
			}
		})
	}
}

// TestSandholdOrgRunSingleOrigin (SH3 round 4 SHOULD 2): in the default
// deployment the issuer is the org server's own origin, so the org server
// rule passes whatever the body says. A running terminal still stops at its
// next exchange once the body names another node ("org node changed"); a
// body withdrawn outright does not stop it, which is what the docs say.
func TestSandholdOrgRunSingleOrigin(t *testing.T) {
	sts := newOrgE2ESTS(t)
	sts.expiresIn = 1 // under the client's skew: every Token call exchanges
	node := "https://node.example.com"
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: node, Issuer: sts.srv.URL}
	enr := &store.Enrolment{OrgID: "org-acme", OrgServerURL: sts.srv.URL, UserID: "member-1"}
	moved := pub
	moved.NodeURL = "https://other.example.com"
	for _, c := range []struct {
		name string
		pub  config.TerminalSandboxSandHoldPublished
		want string
	}{
		{"the body names another node", moved, "your organization's SandHold node is https://other.example.com"},
		{"the body is withdrawn", config.TerminalSandboxSandHoldPublished{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, world := orgE2ESetup(t, pub, sts.srv.URL, sts)
			world.set(pub, enr)
			conn := &sandhold.Connection{URL: node, OrgIssuer: sts.srv.URL, ObserverOrgID: enr.OrgID, ObserverOrgServer: enr.OrgServerURL}
			tc, _, err := sandholdOrgTokens(context.Background(), conn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tc.Token(context.Background(), node, ""); err != nil {
				t.Fatalf("first token: %v", err)
			}
			world.set(c.pub, enr)
			_, err = tc.Token(context.Background(), node, "")
			if c.want == "" {
				if err != nil {
					t.Fatalf("a withdrawn body with the org server as issuer: %v, want the run to go on", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("after the change: %v, want %q", err, c.want)
			}
		})
	}
}
