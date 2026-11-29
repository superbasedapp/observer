//go:build !sbo_omit_agentaccess_relay

package main

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guard"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess/resultscan"
	"github.com/marmutapp/superbased-observer/internal/mcprelay/localpdp"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	famcp "github.com/marmutapp/superbased-observer/internal/policyfam/mcpaccess"
)

// mcpRelayConditionHandle applies a one-grant enforce table (any subject ->
// vs-gh.create_issue, tools/call allow) whose grant carries cond, on cfg.
func mcpRelayConditionHandle(t *testing.T, cfg config.Config, cond mcpaccess.Conditions) *mcpRelayHandle {
	t.Helper()
	b := famcp.Body{Mode: "enforce", Registry: mcpaccess.Registry{
		Issuer: "https://auth.acme", Org: "acme", GatewayBaseURI: "https://gw.acme", PolicyGen: 5,
		VServers: []mcpaccess.VServer{{
			ID: "vs-gh", Slug: "github", SenderConstraint: "bearer",
			Servers: []mcpaccess.Server{{ID: "gh", Target: "https://mcp.github.com/mcp", CredentialMode: "service"}},
		}},
	}, Grants: []mcpaccess.Grant{{
		ID: "g-cond", Ord: 1, Subject: mcpaccess.Subject{Kind: mcpaccess.SubjectAny},
		Resource: mcpaccess.Resource{VServer: "vs-gh", Name: "create_issue"}, Action: mcpaccess.ActionCall,
		Effect: mcpaccess.EffectAllow, Enabled: true, Conditions: cond,
	}}}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	spec, _, err := famcp.CompileBody(raw, famcp.DefaultMaxBytes)
	if err != nil {
		t.Fatalf("CompileBody: %v", err)
	}
	h := newMCPRelayHandle(cfg, nil, nil, slog.New(slog.DiscardHandler))
	h.Apply(orgclient.PolicyResourceResult{
		Status: orgclient.PRApplied, Version: 3, BodyHash: strings.Repeat("d", 64),
		OrgKey: "org", Generation: 1, EnforceAllowed: true, Spec: spec,
	})
	if h.Table() == nil {
		t.Fatalf("table not applied: %+v", h.State())
	}
	return h
}

func pdpConds(c mcpaccess.PDPConditions) mcpaccess.Conditions {
	return mcpaccess.Conditions{PDPConditions: &c}
}

func verdictIs(got guard.MCPAccessVerdict, allowed bool) bool {
	return got.Known && got.Allowed == allowed && got.OrgDenied == !allowed
}

// TestMCPRelay_TaintGrantEvaluates (W2M-3, HW-W2MA-1): the relay handle's
// local engine carries a session taint store - the store buildMCPRelay hands
// the relay - so a grant naming a taint EVALUATES: a clean session passes, a
// session carrying the taint is refused by name, another session passes. A
// hook process clears the store (it cannot see a relay's taints), so there a
// taint grant still denies for want of taint state, never reads clean.
func TestMCPRelay_TaintGrantEvaluates(t *testing.T) {
	cfg := mcpRelayTestCfg(t, true)
	h := mcpRelayConditionHandle(t, cfg, pdpConds(mcpaccess.PDPConditions{Taints: []string{"secrets"}}))
	if h.engine.Taints == nil {
		t.Fatal("the relay handle's engine has no taint store")
	}
	call := mcpAccessCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(`{"title":"x"}`), SessionID: "s1"}
	if got := h.decideCall(call); !verdictIs(got, true) {
		t.Fatalf("clean session = %+v, want allowed (the taint row evaluates, not deny-by-absence)", got)
	}
	h.engine.Taints.Record(localpdp.TaintOrg, resultscan.SessionKey("s1", "", "", ""), []string{"secrets.github_pat", "secrets"}, time.Now())
	got := h.decideCall(call)
	if !verdictIs(got, false) || !strings.Contains(got.Reason, "session carries taint secrets") {
		t.Fatalf("tainted session = %+v, want an org deny naming the taint", got)
	}
	other := call
	other.SessionID = "s2"
	if got := h.decideCall(other); !verdictIs(got, true) {
		t.Fatalf("another session = %+v, want allowed", got)
	}
	anon := call
	anon.SessionID = ""
	if got := h.decideCall(anon); !verdictIs(got, false) || !strings.Contains(got.Reason, "no session identity") {
		t.Fatalf("no session id = %+v, want a deny (cannot prove the session clean)", got)
	}

	// The hook process reads the cached table with no taint store.
	lookup := hookMCPAccessLookup(cfg)
	if lookup == nil {
		t.Fatal("no hook lookup over the cached table")
	}
	if got := lookup("github", "create_issue"); !verdictIs(got, false) || !strings.Contains(got.Reason, "taint state is not available") {
		t.Fatalf("hook process = %+v, want a deny for want of taint state", got)
	}
}

// TestMCPRelay_DecideCallPassesArgsAndSession (W2M-5, R-W2MA-2): decideCall
// hands the local engine the call's {"name","arguments"} as Params, so an
// argument predicate is evaluated (a holding call passes, a failing one is
// refused) instead of reading as a deny; a point with no arguments (decide),
// and arguments that are not JSON, still deny - never an inert "no finding".
func TestMCPRelay_DecideCallPassesArgsAndSession(t *testing.T) {
	h := mcpRelayConditionHandle(t, mcpRelayTestCfg(t, true), pdpConds(mcpaccess.PDPConditions{
		Args: []mcpaccess.ArgPredicate{{Path: "repo", Op: mcpaccess.ArgPrefix, Prefix: "acme/"}},
	}))
	cases := []struct {
		name    string
		args    string
		allowed bool
	}{
		{"holding predicate", `{"repo":"acme/web","title":"x"}`, true},
		{"failing predicate", `{"repo":"evil/web"}`, false},
		{"missing argument", `{"title":"x"}`, false},
		{"no arguments", ``, false},
		{"arguments not JSON", `{"repo":`, false},
		{"arguments not an object", `"acme/web"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := h.decideCall(mcpAccessCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(tc.args), SessionID: "s1"})
			if !verdictIs(got, tc.allowed) {
				t.Fatalf("decideCall(%s) = %+v, want allowed=%v", tc.args, got, tc.allowed)
			}
			if !tc.allowed && !strings.Contains(got.Reason, "args predicate: args:") {
				t.Fatalf("deny reason = %q, want the args row", got.Reason)
			}
		})
	}
	// The (server, tool) seam has no arguments: the predicate cannot hold.
	if got := h.decide("github", "create_issue"); !verdictIs(got, false) {
		t.Fatalf("decide without arguments = %+v, want a deny (fail closed)", got)
	}
	// The params decideCall renders carry the name and the arguments verbatim.
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(mcpAccessCallParams(mcpAccessCall{Tool: "create_issue", Arguments: json.RawMessage(`{"repo":"acme/x"}`)}), &p); err != nil ||
		p.Name != "create_issue" || string(p.Arguments) != `{"repo":"acme/x"}` {
		t.Fatalf("params = %+v %v", p, err)
	}
	if k := mcpAccessTaintKey(mcpAccessCall{SessionID: "abc"}); k != resultscan.SessionKey("abc", "", "", "") {
		t.Fatalf("taint key = %q, want the relay's session key", k)
	}
	if k := mcpAccessTaintKey(mcpAccessCall{}); k != "" {
		t.Fatalf("no session = %q, want no key", k)
	}
}
