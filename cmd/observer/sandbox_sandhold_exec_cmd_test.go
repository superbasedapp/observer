//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/policyfam/terminalsisolation"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestPlanSandholdCLIBox walks the plan of `observer sandbox run|shell`'s
// box: the CLI's own rules, the organization's floors judged as a sandboxed
// terminal's launch on the SandHold row is judged (sandboxselect.FloorDrop
// and the egress host pin), the org's SandHold policy and the lifetime
// (SANDHOLD-CLI-4). One case per rule and per floor.
func TestPlanSandholdCLIBox(t *testing.T) {
	t.Parallel()
	sb := config.Default().Terminal.Sandbox
	sb.SandHold.Template = "py312"
	row := sb.SandHold
	orgList := row
	orgList.Published = config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://node.example", NetworkAllow: []string{"pypi.org", "*.github.com"}, NetworkAllowSet: true}
	orgFloor := row
	orgFloor.Published = config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://node.example", MinIsolation: string(vocab.ClassContainer)}
	orgConn := row
	orgConn.Published = config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://node.example", RequireOrgConnection: true}
	long := row
	long.MaxLifetimeSeconds = 30 * 86400
	capped := sb.Hosted
	capped.MaxRunMinutes, capped.LimitsSet.MaxRunMinutes = 60, true
	base := func(mut func(*sandholdCLIFacts)) sandholdCLIFacts {
		f := sandholdCLIFacts{sandbox: sb, source: sandboxremote.SourceKeystore, selected: true}
		if mut != nil {
			mut(&f)
		}
		return f
	}
	// offering is a connection whose node offered these classes at connect.
	offering := func(classes ...vocab.IsoClass) *sandhold.Connection {
		c := &sandhold.Connection{URL: "https://node.example"}
		for _, cl := range classes {
			c.Offers = append(c.Offers, sandhold.Offer{Tier: string(cl), Class: cl})
		}
		return c
	}
	// floor sets an org terminals.isolation spec that accepts beta, so the
	// case judges its own floor, not S4b.
	floor := func(spec terminalsisolation.PolicySpec) func(*sandholdCLIFacts) {
		return func(f *sandholdCLIFacts) {
			spec.FloorAcceptsBeta = true
			f.floors, f.floorsOK = spec, true
		}
	}
	cases := []struct {
		name    string
		facts   sandholdCLIFacts
		refuse  string
		check   func(t *testing.T, p sandholdCLIPlan)
		lifeMax time.Duration
	}{
		{name: "defaults: no network, the node places it, the row's template and lifetime", facts: base(nil), lifeMax: 24 * time.Hour, check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Tier != vocab.TierNone || p.spec.Isolation != "" || p.spec.AllowHostsSet || p.spec.Template != "py312" || p.spec.TimeoutSeconds != 900 {
				t.Errorf("spec = %+v", p.spec)
			}
		}},
		{name: "the component is not selected", facts: base(func(f *sandholdCLIFacts) { f.selected = false }), refuse: "not selected"},
		{name: "an org pin of the backends that left none", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.PinnedNoBackend, f.backendsPinned = sandholdBackendsPinKey, true
		}), refuse: "allows none of the sandbox backends"},
		{name: "an org pin of the backends without SandHold", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.Backends, f.backendsPinned = []string{"docker"}, true
		}), refuse: "does not include SandHold"},
		{name: "an org pin of the backends with SandHold passes", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.Backends, f.backendsPinned = []string{"docker", "sandhold"}, true
		})},
		{name: "this machine's own backends list does not decide", facts: base(func(f *sandholdCLIFacts) { f.sandbox.Backends = []string{"docker"} })},
		{name: "a managed backends list without SandHold", facts: base(func(f *sandholdCLIFacts) {
			f.managedBackends, f.backendsManaged = []string{"bwrap"}, true
		}), refuse: "sandbox policy (terminal.sandbox.backends) does not include SandHold"},
		{name: "an empty managed backends list", facts: base(func(f *sandholdCLIFacts) { f.backendsManaged = true }), refuse: "enables no sandbox backend"},
		{name: "a managed backends list with SandHold passes, whatever this machine lists", facts: base(func(f *sandholdCLIFacts) {
			f.managedBackends, f.backendsManaged, f.sandbox.Backends = []string{"bwrap", "sandhold"}, true, []string{"bwrap"}
		})},
		{name: "--allow and --open-network together", facts: base(func(f *sandholdCLIFacts) { f.flags.allow, f.flags.open = []string{"pypi.org"}, true }), refuse: "cannot be used together"},
		{name: "--allow a host a list cannot carry", facts: base(func(f *sandholdCLIFacts) { f.flags.allow = []string{"http://pypi.org/x"} }), refuse: "is not a host"},
		{name: "--allow asks for the internet tier with that list", facts: base(func(f *sandholdCLIFacts) { f.flags.allow = []string{"PyPI.org"} }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Tier != vocab.TierInternet || !p.spec.AllowHostsSet || len(p.spec.AllowHosts) != 1 || p.spec.AllowHosts[0] != "pypi.org" {
				t.Errorf("spec = %+v", p.spec)
			}
		}},
		{name: "--open-network asks the internet tier with no list", facts: base(func(f *sandholdCLIFacts) { f.flags.open = true }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Tier != vocab.TierInternet || p.spec.AllowHostsSet {
				t.Errorf("spec = %+v", p.spec)
			}
		}},
		{name: "the org's host list refuses --open-network", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold, f.flags.open = orgList, true }), refuse: "--open-network cannot be used"},
		{name: "the org's host list refuses a host outside it", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.SandHold, f.flags.allow = orgList, []string{"pypi.org", "evil.example"}
		}), refuse: "evil.example"},
		{name: "a host inside the org's list passes", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold, f.flags.allow = orgList, []string{"api.github.com"} }), check: func(t *testing.T, p sandholdCLIPlan) {
			if !p.spec.AllowHostsSet || len(p.spec.AllowHosts) != 1 || p.spec.AllowHosts[0] != "api.github.com" {
				t.Errorf("spec = %+v", p.spec)
			}
		}},
		{name: "an org pin of egress_allow_hosts refuses --allow", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.EgressAllowHosts, f.sandbox.PinnedEgressHosts, f.flags.allow = []string{"pypi.org"}, true, []string{"pypi.org"}
		}), refuse: "your organization's pin of terminal.sandbox.egress_allow_hosts"},
		{name: "an org pin of egress_allow_hosts refuses --open-network", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.EgressAllowHosts, f.sandbox.PinnedEgressHosts, f.flags.open = []string{"pypi.org"}, true, true
		}), refuse: sandboxselect.VerdictEgressUnsupported},
		{name: "an org pin that left no host refuses a network", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.PinnedNoEgressHost, f.flags.open = "terminal.sandbox.egress_allow_hosts", true
		}), refuse: "no host in common"},
		{name: "an org egress pin leaves no network alone", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.EgressAllowHosts, f.sandbox.PinnedEgressHosts = []string{"pypi.org"}, true
		})},
		{name: "this machine's own egress_allow_hosts does not refuse --allow", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.EgressAllowHosts, f.flags.allow = []string{"pypi.org"}, []string{"pypi.org"}
		})},
		{name: "the org requires the org connection", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold = orgConn }), refuse: "requires the org connection"},
		{name: "--isolation by tier", facts: base(func(f *sandholdCLIFacts) { f.flags.isolation = "Sealed" }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassUserspaceKernel {
				t.Errorf("isolation = %q", p.spec.Isolation)
			}
		}},
		{name: "--isolation by level", facts: base(func(f *sandholdCLIFacts) { f.flags.isolation = "microvm" }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassHWVM {
				t.Errorf("isolation = %q", p.spec.Isolation)
			}
		}},
		{name: "--isolation that is no tier or level", facts: base(func(f *sandholdCLIFacts) { f.flags.isolation = "bunker" }), refuse: "not a SandHold tier"},
		{name: "the org's SandHold floor raises an unasked isolation", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold = orgFloor }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassContainer || !strings.Contains(p.floorFrom, "hosted_sandhold.min_isolation") {
				t.Errorf("isolation = %q from %q", p.spec.Isolation, p.floorFrom)
			}
		}},
		{name: "the org's SandHold floor refuses an isolation below it", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold, f.flags.isolation = orgFloor, "shared" }), refuse: "below your organization's SandHold floor"},
		{name: "an isolation at the floor passes and says no floor", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold, f.flags.isolation = orgFloor, "vault" }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassHWVM || p.floorFrom != "" {
				t.Errorf("isolation = %q from %q", p.spec.Isolation, p.floorFrom)
			}
		}},
		// This machine's own floor, as a terminal on the row takes it: the
		// node must offer it, it raises a class not asked, and a class
		// asked below it is refused.
		{name: "the machine's floor raises an unasked isolation", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.MinIsolation, f.conn = string(vocab.ClassContainer), offering(vocab.ClassContainer, vocab.ClassHWVM)
		}), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassContainer || !strings.Contains(p.floorFrom, "[terminal.sandbox] min_isolation") {
				t.Errorf("isolation = %q from %q", p.spec.Isolation, p.floorFrom)
			}
		}},
		{name: "the machine's floor refuses an isolation below it", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.MinIsolation, f.conn, f.flags.isolation = string(vocab.ClassContainer), offering(vocab.ClassProcess, vocab.ClassContainer), "shared"
		}), refuse: "below this machine's [terminal.sandbox] min_isolation"},
		{name: "the machine's floor the node does not offer", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.MinIsolation, f.conn = string(vocab.ClassHWVM), offering(vocab.ClassProcess, vocab.ClassContainer)
		}), refuse: "offers this machine no isolation at or above"},
		{name: "the machine's floor with no offers known", facts: base(func(f *sandholdCLIFacts) { f.sandbox.MinIsolation = string(vocab.ClassContainer) }), refuse: sandboxselect.VerdictBelowRequestedClass},
		{name: "the org's SandHold floor wins over a lower machine floor", facts: base(func(f *sandholdCLIFacts) {
			f.sandbox.SandHold, f.sandbox.MinIsolation, f.conn = orgFloor, string(vocab.ClassProcess), offering(vocab.ClassProcess, vocab.ClassContainer)
		}), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Isolation != vocab.ClassContainer || !strings.Contains(p.floorFrom, "hosted_sandhold.min_isolation") {
				t.Errorf("isolation = %q from %q", p.spec.Isolation, p.floorFrom)
			}
		}},
		// S4b: a floor in force that does not accept beta refuses the beta
		// SandHold row, whatever the floor is.
		{name: "S4b: a floor that does not accept beta", facts: base(func(f *sandholdCLIFacts) {
			f.floors, f.floorsOK = terminalsisolation.PolicySpec{AllowedBackends: []string{"sandhold"}}, true
		}), refuse: sandboxselect.VerdictBetaBelowFloor},
		// S6: the org's min_isolation counts the row's own class, never the
		// class the node would claim for the box; the SandHold row's class
		// is itself the node's claim, so it counts as none for a floor.
		{name: "S6: min_isolation hw_vm refuses even when hw_vm is asked of the node", facts: base(func(f *sandholdCLIFacts) {
			floor(terminalsisolation.PolicySpec{MinIsolation: vocab.ClassHWVM})(f)
			f.flags.isolation = "vault"
		}), refuse: sandboxselect.VerdictBelowOrgFloor},
		{name: "S6: min_isolation process refuses too", facts: base(floor(terminalsisolation.PolicySpec{MinIsolation: vocab.ClassProcess})), refuse: "class none is below"},
		{name: "S7: the org allows other backends only", facts: base(floor(terminalsisolation.PolicySpec{AllowedBackends: []string{"docker"}})), refuse: "not in the allowed backends"},
		{name: "S7: the org forbids hosted sandboxes", facts: base(floor(terminalsisolation.PolicySpec{ForbidRemote: true})), refuse: "remote backends are not allowed"},
		{name: "S7b: the org allows named regions only", facts: base(floor(terminalsisolation.PolicySpec{AllowedRegions: []string{"eu"}})), refuse: sandboxselect.VerdictRegionNotAllowed},
		{name: "S7e: the org requires the refusal audit", facts: base(floor(terminalsisolation.PolicySpec{RequireRefusalAudit: true})), refuse: sandboxselect.VerdictRefusalAuditRequired},
		{name: "the org requires full capture", facts: base(floor(terminalsisolation.PolicySpec{RequireFullCapture: true})), refuse: "captured terminal"},
		{name: "S6b: an egress floor refuses a network", facts: base(func(f *sandholdCLIFacts) {
			floor(terminalsisolation.PolicySpec{MinEgress: vocab.TierProxyOnly})(f)
			f.flags.allow = []string{"pypi.org"}
		}), refuse: sandboxselect.VerdictBelowEgressFloor},
		{name: "S6b: an egress floor passes no network", facts: base(floor(terminalsisolation.PolicySpec{MinEgress: vocab.TierProxyOnly}))},
		{name: "--timeout below a minute", facts: base(func(f *sandholdCLIFacts) { f.flags.timeout = 30 * time.Second }), refuse: "--timeout must be"},
		{name: "--timeout past a day", facts: base(func(f *sandholdCLIFacts) { f.flags.timeout = 25 * time.Hour }), refuse: "--timeout must be"},
		{name: "--timeout sets the create step", facts: base(func(f *sandholdCLIFacts) { f.flags.timeout = time.Hour }), lifeMax: 24 * time.Hour, check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.TimeoutSeconds != 3600 {
				t.Errorf("timeout = %d", p.spec.TimeoutSeconds)
			}
		}},
		{name: "a longer row lifetime is still cut at 24 hours", facts: base(func(f *sandholdCLIFacts) { f.sandbox.SandHold = long }), lifeMax: 24 * time.Hour},
		{name: "a max_run_minutes lowers the whole life", facts: base(func(f *sandholdCLIFacts) { f.sandbox.Hosted = capped }), lifeMax: time.Hour},
		{name: "--template wins over the row's", facts: base(func(f *sandholdCLIFacts) { f.flags.template = "node22" }), check: func(t *testing.T, p sandholdCLIPlan) {
			if p.spec.Template != "node22" {
				t.Errorf("template = %q", p.spec.Template)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := planSandholdCLIBox(tc.facts)
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refuse) {
					t.Fatalf("err = %v, want %q", err, tc.refuse)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.lifeMax != 0 && p.caps.MaxLife != tc.lifeMax {
				t.Errorf("max life = %s, want %s", p.caps.MaxLife, tc.lifeMax)
			}
			if tc.check != nil {
				tc.check(t, p)
			}
		})
	}
}

// sandholdExecNode is a fake SandHold node for `observer sandbox key|run`:
// it records each create, exec, timeout and delete.
type sandholdExecNode struct {
	srv *httptest.Server
	mux *http.ServeMux
	mu  sync.Mutex
	now func() time.Time

	creates  []map[string]any
	commands []string
	timeouts []int
	deleted  []string
	keys     []map[string]any
	keyAns   any
	exitCode int
	network  string
	// hang: exec sends one line of output, then holds until the client
	// goes (a command still running).
	hang bool
}

func newSandholdExecNode(t *testing.T, now func() time.Time) *sandholdExecNode {
	t.Helper()
	n := &sandholdExecNode{now: now, network: "none", keyAns: map[string]any{"id": "key_9", "key": "sbk_minted_one", "expiresAt": "2026-12-15T00:00:00Z"}}
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-API-Key") != sandholdTestKey {
			sandholdWriteJSON(w, 401, map[string]string{"error": "no valid credential"})
			return false
		}
		return true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.creates = append(n.creates, body)
		iso, _ := body["isolation"].(string)
		secs, _ := body["timeoutSeconds"].(float64)
		network := n.network
		n.mu.Unlock()
		if iso == "" {
			iso = "shielded"
		}
		sandholdWriteJSON(w, 201, map[string]any{"id": "sb-1", "state": "Running", "isolation": iso, "network": network, "runsOn": "kata", "expiresAt": n.now().Add(time.Duration(secs) * time.Second)})
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}/exec", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var body struct {
			Command string `json:"command"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.commands = append(n.commands, body.Command)
		code, hang := n.exitCode, n.hang
		n.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		if hang {
			_, _ = fmt.Fprintf(w, "event: stdout\ndata: {\"text\":\"working\\n\"}\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprintf(w, "event: stdout\ndata: {\"text\":\"hello from the box\\n\"}\n\n")
		_, _ = fmt.Fprintf(w, "event: stderr\ndata: {\"text\":\"a warning\\n\"}\n\n")
		_, _ = fmt.Fprintf(w, "event: exit\ndata: {\"exitCode\":%d}\n\n", code)
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}/timeout", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var body struct {
			Seconds int `json:"seconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.timeouts = append(n.timeouts, body.Seconds)
		n.mu.Unlock()
		sandholdWriteJSON(w, 200, map[string]any{"id": r.PathValue("id"), "expiresAt": n.now().Add(time.Duration(body.Seconds) * time.Second)})
	})
	mux.HandleFunc("DELETE /v1/sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		n.mu.Lock()
		n.deleted = append(n.deleted, r.PathValue("id"))
		n.mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.keys = append(n.keys, body)
		ans := n.keyAns
		n.mu.Unlock()
		sandholdWriteJSON(w, 201, ans)
	})
	n.mux = mux
	n.srv = httptest.NewServer(mux)
	t.Cleanup(n.srv.Close)
	return n
}

// handle adds a route to the node (before its first request).
func (n *sandholdExecNode) handle(pattern string, h http.HandlerFunc) { n.mux.HandleFunc(pattern, h) }

// sandholdExecTestEnv points the row's credential at node through
// SANDHOLD_URL and SANDHOLD_API_KEY (no keychain, no saved sign-in).
func sandholdExecTestEnv(t *testing.T, node string) {
	t.Helper()
	// Never the OS keychain: a file store in a temporary dir.
	savedKS := sandholdKeystoreOpen
	ksDir := t.TempDir()
	sandholdKeystoreOpen = func(string) keystore.Store {
		return keystore.NewFileStore(sandhold.KeystoreService, hostedCredDir(ksDir))
	}
	t.Cleanup(func() { sandholdKeystoreOpen = savedKS })
	saved := sandholdLookupEnv
	sandholdLookupEnv = func(k string) (string, bool) {
		switch k {
		case sandhold.EnvKey:
			return sandholdTestKey, true
		case sandhold.EnvURL:
			return node, true
		}
		return "", false
	}
	t.Cleanup(func() { sandholdLookupEnv = saved })
}

// sandholdFakeClock is a clock the keep-alive's waits advance.
type sandholdFakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *sandholdFakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *sandholdFakeClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.t = c.t.Add(d)
	t := c.t
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- t
	return ch
}

// sandholdCLITestSeams sets the box start's clock.
func sandholdCLITestSeams(t *testing.T, clock *sandholdFakeClock) {
	t.Helper()
	saved := sandholdCLISeams
	sandholdCLISeams.now, sandholdCLISeams.after = clock.now, clock.after
	t.Cleanup(func() { sandholdCLISeams = saved })
}

func sandholdCLITestInput(t *testing.T) sandholdCLIInput {
	t.Helper()
	return sandholdCLIInput{
		observerDir: t.TempDir(), sandbox: config.Default().Terminal.Sandbox, selected: true,
	}
}

// sandholdLedgerFor reads the hosted spend ledger.
func sandholdLedgerFor(t *testing.T, dir string, now time.Time) sandboxremote.Ledger {
	t.Helper()
	var got sandboxremote.Ledger
	_ = hostedUpdateLedger(dir, now, func(l *sandboxremote.Ledger) error {
		got = *l
		return fmt.Errorf("read only")
	})
	return got
}

// TestSandholdCLIRun runs one command end to end: the box is created as
// planned, the command's output and exit code come back, the box is
// deleted and its minutes settled, and the key never shows.
func TestSandholdCLIRun(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	node.exitCode = 3
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	var errOut, out bytes.Buffer
	ctx := context.Background()
	s, err := openSandholdCLIBox(ctx, "run", sandholdBoxFlags{isolation: "vault"}, in, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	code, err := sandholdRunOnce(ctx, s.b, s.id, []string{"python", "-c", "print('hi; rm -rf /')"}, &out, &errOut)
	s.end(ctx)
	if err != nil || code != 3 {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	if out.String() != "hello from the box\n" || !strings.Contains(errOut.String(), "a warning") {
		t.Errorf("out = %q, errOut = %q", out.String(), errOut.String())
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.creates) != 1 || node.creates[0]["isolation"] != "vault" || node.creates[0]["timeoutSeconds"] != float64(900) || node.creates[0]["network"] != nil {
		t.Errorf("create = %+v", node.creates)
	}
	if len(node.commands) != 1 || node.commands[0] != `'python' '-c' 'print('\''hi; rm -rf /'\'')'` {
		t.Errorf("command = %q (argv must reach the node quoted, never as a shell line)", node.commands)
	}
	if len(node.deleted) != 1 || node.deleted[0] != "sb-1" {
		t.Errorf("deleted = %v", node.deleted)
	}
	for _, s := range []string{errOut.String(), out.String()} {
		if strings.Contains(s, sandholdTestKey) {
			t.Fatal("the key was printed")
		}
	}
	if !strings.Contains(errOut.String(), "sandbox sb-1 ready") || !strings.Contains(errOut.String(), "at most 1440 minutes") {
		t.Errorf("errOut = %q", errOut.String())
	}
	l := sandholdLedgerFor(t, in.observerDir, clock.now())
	if len(l.Entries) != 1 || !l.Entries[0].Settled || l.Entries[0].Provider != sandboxremote.VendorSandHold {
		t.Errorf("ledger = %+v", l.Entries)
	}
}

// sandholdCancelOnWrite cancels a context at the first output, as a
// signal arriving while the command runs would.
type sandholdCancelOnWrite struct {
	cancel context.CancelFunc
	buf    bytes.Buffer
}

func (w *sandholdCancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return w.buf.Write(p)
}

// TestSandholdCLIRunStoppedBySignal (round 2, S1): a signal (the run's
// context ended) while the command runs stops it, and the box is still
// deleted and its minutes settled; the exit is 130.
func TestSandholdCLIRunStoppedBySignal(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	node.hang = true
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errOut bytes.Buffer
	s, err := openSandholdCLIBox(ctx, "run", sandholdBoxFlags{}, in, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	// No extension comes due while the command runs.
	s.after = func(time.Duration) <-chan time.Time { return nil }
	out := &sandholdCancelOnWrite{cancel: cancel}
	err = sandholdRunIn(ctx, s, []string{"sleep", "600"}, out, &errOut)
	var code exitErr
	if !errors.As(err, &code) || int(code) != sandholdSignalExit {
		t.Fatalf("err = %v, want exit %d", err, sandholdSignalExit)
	}
	if out.buf.String() != "working\n" || !strings.Contains(errOut.String(), "stopped by a signal") {
		t.Errorf("out = %q, errOut = %q", out.buf.String(), errOut.String())
	}
	node.mu.Lock()
	deleted := append([]string(nil), node.deleted...)
	node.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != "sb-1" {
		t.Errorf("deleted = %v: the box outlived the signal", deleted)
	}
	l := sandholdLedgerFor(t, in.observerDir, clock.now())
	if len(l.Entries) != 1 || !l.Entries[0].Settled {
		t.Errorf("ledger = %+v: the reservation was not settled", l.Entries)
	}
}

// TestSandboxRunFlagsBeforeTheCommand (round 2, nit 7): a flag after the
// command is the command's, so `sandbox run python3 x.py --open-network`
// opens no network; flags before the command are the verb's.
func TestSandboxRunFlagsBeforeTheCommand(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		args  []string
		open  bool
		allow []string
		rest  []string
	}{
		"a flag after the command":  {args: []string{"python3", "x.py", "--open-network"}, rest: []string{"python3", "x.py", "--open-network"}},
		"--allow after the command": {args: []string{"curl", "--allow", "evil.example"}, rest: []string{"curl", "--allow", "evil.example"}},
		"a flag before --":          {args: []string{"--open-network", "--", "python3", "x.py"}, open: true, rest: []string{"python3", "x.py"}},
		"a flag before, no --":      {args: []string{"--allow", "pypi.org", "python3", "-c", "x"}, allow: []string{"pypi.org"}, rest: []string{"python3", "-c", "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd := newSandboxRunCmd()
			if err := cmd.ParseFlags(c.args); err != nil {
				t.Fatal(err)
			}
			open, _ := cmd.Flags().GetBool("open-network")
			allow, _ := cmd.Flags().GetStringSlice("allow")
			if open != c.open || strings.Join(allow, ",") != strings.Join(c.allow, ",") || strings.Join(cmd.Flags().Args(), " ") != strings.Join(c.rest, " ") {
				t.Errorf("open = %v, allow = %v, args = %q", open, allow, cmd.Flags().Args())
			}
		})
	}
}

// TestSandholdCLIRunRefusedBeforeCreate: a plan refusal sends nothing.
func TestSandholdCLIRunRefusedBeforeCreate(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	in.selected = false
	if _, err := openSandholdCLIBox(context.Background(), "run", sandholdBoxFlags{}, in, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not selected") {
		t.Fatalf("err = %v", err)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.creates) != 0 {
		t.Errorf("a refused plan created a box: %+v", node.creates)
	}
}

// TestSandholdCLIRunRefusesAMoreOpenBox: the node's answer is read back, and
// a box with a more open network than asked is deleted and refused.
func TestSandholdCLIRunRefusesAMoreOpenBox(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	node.network = "open"
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	if _, err := openSandholdCLIBox(context.Background(), "run", sandholdBoxFlags{}, in, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "network") {
		t.Fatalf("err = %v", err)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.deleted) != 1 {
		t.Errorf("the too-open box was not deleted: %v", node.deleted)
	}
}

// TestSandholdCLIKeepAlive: the box is extended while its command runs, up
// to its whole life (24 hours), then it is said to stop by itself.
func TestSandholdCLIKeepAlive(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	var errOut bytes.Buffer
	s, err := openSandholdCLIBox(context.Background(), "shell", sandholdBoxFlags{keep: true}, in, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	start := s.created
	s.keepAlive(context.Background())
	if want := start.Add(24 * time.Hour); !s.deadline.Equal(want) {
		t.Errorf("deadline = %s, want %s", s.deadline, want)
	}
	if !strings.Contains(errOut.String(), "reached its longest life") {
		t.Errorf("errOut = %q", errOut.String())
	}
	node.mu.Lock()
	if len(node.timeouts) < 90 {
		t.Errorf("only %d extensions over a day of 15-minute steps", len(node.timeouts))
	}
	for _, secs := range node.timeouts {
		if secs <= 0 || secs > 900 {
			t.Errorf("an extension asked for %d seconds", secs)
		}
	}
	node.mu.Unlock()
	// --keep: the box is left, its reservation kept.
	s.end(context.Background())
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.deleted) != 0 || !strings.Contains(errOut.String(), "kept; it stops by itself") {
		t.Errorf("deleted = %v, errOut = %q", node.deleted, errOut.String())
	}
}

// TestSandholdCLIKeepAliveDailyCap: a daily_box_minutes cap counts the
// CLI box's extensions on the hosted spend ledger and stops them past it.
func TestSandholdCLIKeepAliveDailyCap(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	in.sandbox.Hosted.DailyBoxMinutes, in.sandbox.Hosted.LimitsSet.DailyBoxMinutes = 30, true
	var errOut bytes.Buffer
	s, err := openSandholdCLIBox(context.Background(), "run", sandholdBoxFlags{}, in, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	s.keepAlive(context.Background())
	if !strings.Contains(errOut.String(), sandboxremote.VerdictDailyCapReached) {
		t.Errorf("errOut = %q", errOut.String())
	}
	node.mu.Lock()
	n := len(node.timeouts)
	node.mu.Unlock()
	if n != 1 {
		t.Errorf("extensions = %d, want 1 before the 30-minute cap", n)
	}
	if used := sandholdLedgerFor(t, in.observerDir, clock.now()).Used(sandboxremote.VendorSandHold, sandboxremote.DayOf(s.created)); used > 30 {
		t.Errorf("ledger counts %d minutes, over the cap", used)
	}
	// A second box the same day is refused at its create.
	if _, err := openSandholdCLIBox(context.Background(), "run", sandholdBoxFlags{}, in, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), sandboxremote.VerdictDailyCapReached) {
		t.Errorf("second box: err = %v", err)
	}
}

// TestSandholdKey mints a key: printed once on stdout, its id on stderr, the
// machine's own key never; refusals send nothing.
func TestSandholdKey(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	node := newSandholdExecNode(t, clock.now)
	sandholdExecTestEnv(t, node.srv.URL)
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if err := runSandholdKey(context.Background(), &out, &errOut, dir, config.TerminalSandboxSandHoldPublished{}, " ci ", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if out.String() != "sbk_minted_one\n" || !strings.Contains(errOut.String(), "key id key_9, expires 2026-12-15T00:00:00Z") {
		t.Errorf("out = %q, errOut = %q", out.String(), errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), sandholdTestKey) {
		t.Fatal("the machine's own key was printed")
	}
	node.mu.Lock()
	if len(node.keys) != 1 || node.keys[0]["name"] != "ci" || node.keys[0]["ttlSeconds"] != float64(86400) {
		t.Errorf("mint = %+v", node.keys)
	}
	node.keyAns = map[string]any{"id": "key_10", "key": "two words\x1b[31m"}
	node.mu.Unlock()
	if err := runSandholdKey(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, dir, config.TerminalSandboxSandHoldPublished{}, "", time.Hour); err == nil || !strings.Contains(err.Error(), "no usable key") {
		t.Errorf("a malformed key: err = %v", err)
	}
	for name, c := range map[string]struct {
		pub  config.TerminalSandboxSandHoldPublished
		ttl  time.Duration
		key  string
		want string
	}{
		"the org requires the org connection": {pub: config.TerminalSandboxSandHoldPublished{Offered: true, RequireOrgConnection: true}, ttl: time.Hour, want: "mints no SandHold keys"},
		"a ttl under a minute":                {ttl: time.Second, want: "--ttl"},
		"a name with a control character":     {ttl: time.Hour, key: "ci\x1b", want: "--name"},
	} {
		node.mu.Lock()
		before := len(node.keys)
		node.mu.Unlock()
		if err := runSandholdKey(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, dir, c.pub, c.key, c.ttl); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
		node.mu.Lock()
		if len(node.keys) != before {
			t.Errorf("%s: a refused mint reached the node", name)
		}
		node.mu.Unlock()
	}
}

// TestSandboxVerbsGuardHelpMatchesCobra pins the guard's help reading of
// `observer sandbox run`, `shell` (R-168), `key` and the SandHold R-165
// verbs (connect, disconnect, open, use, profiles create/edit/dup/rm,
// secrets set/rm, hosted adopt, and the SDK app sandbox's token mint and
// revoke; round 6) to each cobra command's own parse, the verb built inside
// Observer's real root so that it carries the flags it inherits (the root's
// --no-crossmount, the profiles and secrets parents' --config). For every
// flag, its own and inherited, long and short, with a help flag as the
// flag's value (`--name -h`, `--page --help`, `--page=--help`, `--shell -h
// --shell x`), after the value, after a value that starts with a dash and
// around run's command, and for the help flag's own settings (-h and --help
// are one flag, the last setting winning: `-h --help=false` runs), the guard
// stops the line exactly when cobra would run the command (`use --dry-run`
// only prints, so it passes too). A flag added to a verb or to the root
// without a matching guard entry fails here: a boolean read as taking a
// value asks for `--flag -h`, and a flag that takes a value read as unknown
// asks for `--flag -x --help`. A line cobra refuses to parse runs nothing,
// so it is not compared.
func TestSandboxVerbsGuardHelpMatchesCobra(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	observe, err := policy.New(policy.Config{Mode: policy.ModeObserve, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	// path is the command under observer; stops is the guard's decision on
	// a line that runs it (enforce mode: R-168 and the key ask, the other
	// R-165 rows deny); quiet is a boolean flag that makes the command only
	// print, which the guard lets through.
	verbs := []struct {
		path             []string
		rule             string
		stops            policy.Decision
		local, inherited int
		quiet            string
		// need is a boolean flag the command must have set for the guard
		// to stop it (benchmark run spends only with --confirm-spend);
		// every shape is compared with and without it.
		need string
		// observe reads the row's lines in observe mode, where its ask
		// shows: in enforce another row's deny can come first (the
		// person's --consent tick on security assess box is R-165's).
		observe bool
		// omitTag names the build tag that leaves the verb out of the
		// root (the apps rows are built only without it); a build
		// without the verb skips its row.
		omitTag string
	}{
		{path: []string{"sandbox", "run"}, rule: "R-168", stops: policy.DecisionAsk, local: 7, inherited: 1},
		{path: []string{"sandbox", "shell"}, rule: "R-168", stops: policy.DecisionAsk, local: 8, inherited: 1},
		{path: []string{"sandbox", "key"}, rule: "R-165", stops: policy.DecisionAsk, local: 3, inherited: 1},
		{path: []string{"sandbox", "connect"}, rule: "R-165", stops: policy.DecisionDeny, local: 3, inherited: 1},
		{path: []string{"sandbox", "disconnect"}, rule: "R-165", stops: policy.DecisionDeny, local: 1, inherited: 1},
		{path: []string{"sandbox", "open"}, rule: "R-165", stops: policy.DecisionDeny, local: 3, inherited: 1},
		{path: []string{"sandbox", "use"}, rule: "R-165", stops: policy.DecisionDeny, local: 4, inherited: 1, quiet: "dry-run"},
		{path: []string{"sandbox", "profiles", "create"}, rule: "R-165", stops: policy.DecisionDeny, local: 17, inherited: 2},
		{path: []string{"sandbox", "profiles", "edit"}, rule: "R-165", stops: policy.DecisionDeny, local: 18, inherited: 2},
		{path: []string{"sandbox", "profiles", "dup"}, rule: "R-165", stops: policy.DecisionDeny, local: 0, inherited: 2},
		{path: []string{"sandbox", "profiles", "rm"}, rule: "R-165", stops: policy.DecisionDeny, local: 2, inherited: 2},
		{path: []string{"sandbox", "secrets", "set"}, rule: "R-165", stops: policy.DecisionDeny, local: 2, inherited: 2},
		{path: []string{"sandbox", "secrets", "rm"}, rule: "R-165", stops: policy.DecisionDeny, local: 1, inherited: 2},
		{path: []string{"sandbox", "hosted", "adopt"}, rule: "R-165", stops: policy.DecisionDeny, local: 0, inherited: 1},
		{path: []string{"apps", "sandbox", "token", "mint"}, rule: "R-165", stops: policy.DecisionDeny, local: 4, inherited: 1, omitTag: "sbo_omit_apps_sandbox"},
		{path: []string{"apps", "sandbox", "token", "revoke"}, rule: "R-165", stops: policy.DecisionDeny, local: 0, inherited: 1, omitTag: "sbo_omit_apps_sandbox"},
		// Every other R-168 command (round 8, finding G): its row declares
		// its flags, so a help word as a flag's value is the value.
		{path: []string{"launch"}, rule: "R-168", stops: policy.DecisionAsk, local: 12, inherited: 1},
		{path: []string{"ide"}, rule: "R-168", stops: policy.DecisionAsk, local: 3, inherited: 1},
		{path: []string{"benchmark", "run"}, rule: "R-168", stops: policy.DecisionAsk, local: 9, inherited: 1, need: "confirm-spend", omitTag: "sbo_omit_benchmark"},
		{path: []string{"terminals", "confirm"}, rule: "R-168", stops: policy.DecisionAsk, local: 0, inherited: 3},
		{path: []string{"cloud-session", "worker", "run"}, rule: "R-168", stops: policy.DecisionAsk, local: 5, inherited: 1},
		{path: []string{"sandbox", "org-shell", "resume"}, rule: "R-168", stops: policy.DecisionAsk, local: 1, inherited: 1, omitTag: "sbo_omit_terminals_sandbox_openshell_org"},
		{path: []string{"security", "assess", "box"}, rule: "R-168", stops: policy.DecisionAsk, local: 21, inherited: 1, quiet: "plan", observe: true, omitTag: "sbo_omit_security"},
	}
	// The help flag's own settings (launcher_guard_help_test.go).
	helpSettings := guardHelpSettings
	for _, vb := range verbs {
		cmdLine := strings.Join(vb.path, " ")
		t.Run(cmdLine, func(t *testing.T) {
			// root is one build of the CLI for the verb's lines and verb its
			// command in it; each parse sets the help and quiet flags back
			// to false first, so no setting carries to the next line.
			root := newRootCmd()
			verb, _, err := root.Find(vb.path)
			if err != nil || verb.Name() != vb.path[len(vb.path)-1] {
				if vb.omitTag != "" {
					t.Skipf("observer %s is not in this build (%s)", cmdLine, vb.omitTag)
				}
				t.Fatalf("observer %s: not found in the root (%v)", cmdLine, err)
			}
			verb.InitDefaultHelpFlag()
			// stopsLine reports whether the guard stops `observer line`;
			// stops is stopsLine for the verb's path followed by args.
			eng := e
			if vb.observe {
				eng = observe
			}
			stopsLine := func(line []string) bool {
				v := eng.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + strings.Join(line, " "), Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
				return v.RuleID == vb.rule && v.Decision == vb.stops
			}
			stops := func(args []string) bool {
				return stopsLine(append(append([]string{}, vb.path...), args...))
			}
			// cobraRuns reports whether cobra runs the command for its
			// arguments args (neither help nor the quiet flag is set);
			// parsed is false when cobra refuses the line.
			cobraRuns := func(args []string) (runs, parsed bool) {
				for _, name := range []string{"help", vb.quiet, vb.need} {
					if name != "" {
						if err := verb.Flags().Set(name, "false"); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := verb.ParseFlags(args); err != nil {
					return false, false
				}
				h, err := verb.Flags().GetBool("help")
				if err != nil {
					t.Fatal(err)
				}
				q, n := false, true
				if vb.quiet != "" {
					if q, err = verb.Flags().GetBool(vb.quiet); err != nil {
						t.Fatal(err)
					}
				}
				if vb.need != "" {
					if n, err = verb.Flags().GetBool(vb.need); err != nil {
						t.Fatal(err)
					}
				}
				return !h && !q && n, true
			}
			var shapes [][]string
			// letters are the help flag's shorthand, the verb's boolean
			// shorthands and one it does not declare, for the single-dash
			// groups; own are its flags' names, for the placement pass.
			letters := []string{"h", "x"}
			var own []string
			visit := func(f *pflag.Flag) {
				names := []string{"--" + f.Name}
				if f.Shorthand != "" {
					names = append(names, "-"+f.Shorthand)
					if f.Value.Type() == "bool" {
						letters = append(letters, f.Shorthand)
					}
				}
				own = append(own, names...)
				for _, name := range names {
					if f.Value.Type() == "bool" {
						shapes = append(shapes,
							[]string{name, "-h"}, []string{name, "--help"}, []string{name, "-h", name}, []string{name, "-h", "--help=false"},
							[]string{name, "--help", "sh"}, []string{name, "sh", "--help"}, []string{name, "sh", "-c", "x", "-h"},
							[]string{name + "=false", "-h"}, []string{"-h", name + "=0"})
						continue
					}
					val, dashed := "v", "-x"
					if f.Value.Type() == "duration" {
						val, dashed = "1m", "-1m"
					}
					shapes = append(shapes,
						[]string{name, "-h"}, []string{name, "--help"}, []string{name, "-h=1"},
						[]string{name, val, "--help"}, []string{name, "-h", name, val}, []string{name, "--help", name, val},
						[]string{name, dashed, "--help"}, []string{name, dashed, "-h", "sh"}, []string{name + "=" + val, "-h"},
						[]string{name, val, "-h", "--help=0"}, []string{name, "--help=false", "-h"},
						[]string{name, val, "-h", "sh"}, []string{name, val, "sh", "--help"}, []string{name, val, "sh", "-c", "x", "-h"},
						[]string{name + "=--help"}, []string{name + "=-h"}, []string{name + "=-h", "--help"}, []string{"-h", name + "=--help=false"},
						[]string{"sh", name, "--help"}, []string{"--no-crossmount", name, "-h"})
				}
			}
			local, inherited := 0, 0
			verb.LocalFlags().VisitAll(func(f *pflag.Flag) {
				if f.Name != "help" {
					local++
					visit(f)
				}
			})
			verb.InheritedFlags().VisitAll(func(f *pflag.Flag) {
				inherited++
				visit(f)
			})
			if local != vb.local || inherited != vb.inherited {
				t.Fatalf("%s has %d flags of its own and %d inherited, want %d and %d: give a new flag its guard entry and its count here",
					cmdLine, local, inherited, vb.local, vb.inherited)
			}
			for _, hs := range helpSettings {
				shapes = append(shapes, hs, append(append([]string{}, hs...), "sh", "-c", "id"))
			}
			// Single-dash groups (round 7, finding E): pflag reads a group
			// one letter at a time, so -hh=false is -h then -h=false (help
			// off) and -yh is -y then -h (help on). Every group of up to
			// three letters, bare or with a value, alone, after -h and
			// before an operand.
			var groups []string
			var grow func(g string)
			grow = func(g string) {
				if g != "" {
					groups = append(groups, g)
				}
				if len(g) < 3 {
					for _, l := range letters {
						grow(g + l)
					}
				}
			}
			grow("")
			for _, g := range groups {
				for _, v := range []string{"", "=false", "=0", "=1", "=f"} {
					shapes = append(shapes, []string{"-" + g + v}, []string{"-h", "-" + g + v}, []string{"--help", "-" + g + v},
						[]string{"-" + g + v, "sh", "-c", "id"}, []string{"-" + g + v, "-h"})
				}
			}
			shapes = append(shapes, []string{"--help"}, []string{"-h"}, []string{"sh", "--help"}, []string{"--", "sh", "-h"}, []string{"--weird", "-h"})
			if q := "--" + vb.quiet; vb.quiet != "" {
				// The quiet flag read the way pflag reads it: the last
				// setting wins, and --config takes the word after it.
				shapes = append(shapes, []string{q}, []string{q + "=false"}, []string{q + "=t"}, []string{q, q + "=0"}, []string{q + "=0", q},
					[]string{"--config", q}, []string{"--config", q, q}, []string{"--config=" + q}, []string{"sh", q}, []string{"--", q})
			}
			if n := "--" + vb.need; vb.need != "" {
				// Each shape also with the flag the command needs, first.
				for _, args := range slices.Clone(shapes) {
					shapes = append(shapes, append([]string{n}, args...))
				}
				shapes = append(shapes, []string{n}, []string{n + "=false"}, []string{n, n + "=0"}, []string{n + "=0", n}, []string{"sh", n})
			}
			compared := 0
			for _, args := range shapes {
				runs, parsed := cobraRuns(args)
				if !parsed {
					continue
				}
				compared++
				if got := stops(args); got != runs {
					t.Errorf("observer %s %s: cobra runs it %v, guard stops it %v", cmdLine, strings.Join(args, " "), runs, got)
				}
			}
			if compared < 4*(vb.local+vb.inherited)+len(helpSettings)+len(groups) {
				t.Fatalf("%s: only %d of %d shapes parsed", cmdLine, compared, len(shapes))
			}

			// Placement (round 7, finding F, open since OSH-141): one or
			// two flags before or between the path's words, the line
			// resolved the way the CLI resolves it (the root's Find, which
			// gives a flag it does not know at a level the next word, then
			// the found command's flag parse of what Find leaves). Where
			// cobra runs the verb the guard stops it, and where it only
			// prints the guard lets it through. A line that resolves to
			// another command, or that the verb refuses to parse, runs
			// nothing of the verb's and is not compared.
			placedRuns := func(line []string) (runs, landed bool) {
				c, rest, err := root.Find(line)
				if err != nil || c != verb {
					return false, false
				}
				return cobraRuns(rest)
			}
			tokens := []string{
				"--config", "--config=c", "--x", "-x", "-y", "--yes", "--no-crossmount", "-h", "--help",
				"-hh=false", "-yh=false", "v", "--name", "--no-browser", "--keep", "--dry-run", "--page",
			}
			for _, n := range own {
				if !slices.Contains(tokens, n) {
					tokens = append(tokens, n)
				}
			}
			// place puts the token lists ins[k] before path word k.
			place := func(ins map[int][]string, tail []string) []string {
				var line []string
				for k, w := range vb.path {
					line = append(append(line, ins[k]...), w)
				}
				return append(line, tail...)
			}
			tails := [][]string{{"x"}, {"x", "-h"}}
			if vb.need != "" {
				tails = append(tails, []string{"--" + vb.need, "x"}, []string{"--" + vb.need, "x", "-h"})
			}
			var lines [][]string
			for _, tail := range tails {
				for g := range vb.path {
					for _, a := range tokens {
						lines = append(lines, place(map[int][]string{g: {a}}, tail))
						for _, b := range tokens {
							lines = append(lines, place(map[int][]string{g: {a, b}}, tail))
							for g2 := g + 1; g2 < len(vb.path); g2++ {
								lines = append(lines, place(map[int][]string{g: {a}, g2: {b}}, tail))
							}
						}
					}
				}
			}
			placed := 0
			for _, line := range lines {
				runs, landed := placedRuns(line)
				if !landed {
					continue
				}
				placed++
				if got := stopsLine(line); got != runs {
					t.Errorf("observer %s: cobra runs %s %v, guard stops it %v", strings.Join(line, " "), cmdLine, runs, got)
				}
			}
			if placed < len(tokens)*len(vb.path) {
				t.Fatalf("%s: only %d of %d placed lines reach the verb", cmdLine, placed, len(lines))
			}
		})
	}
}

// TestSandholdCLIShellStoppedBySignal (round 3, S1): a SandHold terminal
// session runs on its own context, so a signal (the shell's context ended)
// must close it; the session then ends, and the box is deleted and its
// minutes settled. The fake node holds the terminal open until the client
// goes, as a shell still running does.
func TestSandholdCLIShellStoppedBySignal(t *testing.T) {
	clock := &sandholdFakeClock{t: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	sandholdCLITestSeams(t, clock)
	node := newSandholdExecNode(t, clock.now)
	opened, gone := make(chan struct{}), make(chan struct{})
	node.handle("PUT /v1/sandboxes/{id}/files", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	node.handle("GET /v1/sandboxes/{id}/pty", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		close(opened)
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				close(gone)
				return
			}
		}
	})
	sandholdExecTestEnv(t, node.srv.URL)
	in := sandholdCLITestInput(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errOut, out bytes.Buffer
	s, err := openSandholdCLIBox(ctx, "shell", sandholdBoxFlags{}, in, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	s.after = func(time.Duration) <-chan time.Time { return nil }
	// Input that never ends: only the signal can end the session.
	stdin, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdinW.Close(); _ = stdin.Close() })
	go func() {
		<-opened
		cancel()
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = sandholdTerminal(ctx, s, []string{"/bin/sh"}, stdin, &out)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the shell session outlived the signal")
	}
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the terminal socket stayed open")
	}
	s.end(context.Background())
	node.mu.Lock()
	deleted := append([]string(nil), node.deleted...)
	node.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != "sb-1" {
		t.Errorf("deleted = %v: the box outlived the signal", deleted)
	}
	l := sandholdLedgerFor(t, in.observerDir, clock.now())
	if len(l.Entries) != 1 || !l.Entries[0].Settled {
		t.Errorf("ledger = %+v: the reservation was not settled", l.Entries)
	}
}
