package secassess

import (
	"slices"
	"strings"
	"testing"
)

// goodFacts is a machine that passes every sandbox rule for a pen test.
func goodFacts() Facts {
	return Facts{
		ProjectOnDisk: true, SandboxProbed: true, Tier: "proxy_only",
		Backends: []BackendFact{
			{ID: "oci-runc", Label: "Containers", Available: true, Local: true, Tiers: []string{"proxy_only", "internet"}, FullCapture: true},
			{ID: "bwrap", Label: "Bubblewrap", Available: true, Local: true, Tiers: []string{"internet", "proxy_only", "none", "host"}, FullCapture: true},
		},
		ToolSandboxable: true, ToolProxyRouted: true, SourceLiveAvailable: true, ProxyPort: 8820,
	}
}

func goodRequest(id ID) Request {
	return Request{Kind: id, Target: "http://localhost:3000", ConfirmTarget: "http://localhost:3000/", Sandbox: true}
}

// TestEligibleRules: one row per rule of the table, each with the fact or
// request that trips it and the rule, code and a fragment of the sentence.
func TestEligibleRules(t *testing.T) {
	cases := []struct {
		name   string
		kind   ID
		mutate func(f *Facts, r *Request)
		rule   string
		code   string
		reason string
	}{
		{"E1 rasp is not agent-shaped", RASP, func(*Facts, *Request) {}, "E1", CodeNotLaunchable, "deployed application"},
		{"E2 project folder missing", ThreatModel, func(f *Facts, _ *Request) { f.ProjectOnDisk = false }, "E2", CodeProjectMissing, "not on this machine"},
		{"E3 no target", PentestLocal, func(_ *Facts, r *Request) { r.Target = "" }, "E3", CodeTargetRequired, "Name the development server"},
		{"E3 remote target", PentestLocal, func(_ *Facts, r *Request) { r.Target = "http://example.com:80/" }, "E3", CodeTargetRequired, "localhost, 127.0.0.1 or [::1]"},
		{"E3 no port", RedTeamLocal, func(_ *Facts, r *Request) { r.Target = "http://localhost/" }, "E3", CodeTargetRequired, "no port"},
		{"E3 an address past the launch cap", PentestLocal, func(_ *Facts, r *Request) {
			r.Target = "http://localhost:3000/" + strings.Repeat("a", MaxLaunchTargetBytes)
		}, "E3", CodeTargetRequired, "over 512 characters"},
		{"E3 credentials in the URL", PentestLocal, func(_ *Facts, r *Request) { r.Target = "http://u:p@localhost:3000/" }, "E3", CodeTargetRequired, "user information"},
		{"E3a a second address for a kind that tests one", RedTeamLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{Name: "API", URL: "http://localhost:4000/"}}
		}, "E3a", CodeTargetsSingleOnly, "tests one address"},
		{"E3b a fourth address", PentestLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{URL: "http://localhost:4000/"}, {URL: "http://localhost:5000/"}, {URL: "http://localhost:6000/"}}
		}, "E3b", CodeTargetsTooMany, "every address shares one time box"},
		{"E3 the second address is not on loopback", PentestLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{Name: "API", URL: "http://example.com:4000/"}}
		}, "E3", CodeTargetRequired, "Address 2 (API): The target must be localhost"},
		{"E3c two addresses on one port", PentestLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{Name: "API", URL: "http://127.0.0.1:3000/"}}
		}, "E3c", CodeTargetsConflict, "both on port 3000"},
		{"E3d sub-agents for a kind that has no switch for them", PentestRetest, func(_ *Facts, r *Request) { r.SubAgents = true }, "E3d", CodeSubAgentsNotOffered, "no switch for the agent's own sub-agents"},
		{"E3c two addresses under one name", PentestLocal, func(_ *Facts, r *Request) {
			r.TargetName = "app"
			r.More = []AddressInput{{Name: "APP", URL: "http://localhost:4000/"}}
		}, "E3c", CodeTargetsConflict, "two addresses are named"},
		{"E3c IPv4 and IPv6 mixed", PentestLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{Name: "API", URL: "http://[::1]:4000/"}}
		}, "E3c", CodeTargetsConflict, "different loopback families"},
		{"E4 confirmation of several addresses names them all", PentestLocal, func(_ *Facts, r *Request) {
			r.TargetName = "frontend"
			r.More = []AddressInput{{Name: "API", URL: "http://localhost:4000/"}}
			r.ConfirmTarget = "http://localhost:3000/"
		}, "E4", CodeTargetUnconfirmed, "Confirm every address shown, by name"},
		{"E5 the proxy port is one of several addresses", PentestLocal, func(_ *Facts, r *Request) {
			r.More = []AddressInput{{Name: "API", URL: "http://localhost:8820/"}}
			r.ConfirmTarget = "address 1: http://localhost:3000/; API: http://localhost:8820/"
		}, "E5", CodeTargetReservedPort, "API is on port 8820. Port 8820 is Observer's own proxy port"},
		{"E4 confirmation differs", PentestLocal, func(_ *Facts, r *Request) { r.ConfirmTarget = "http://localhost:3001/" }, "E4", CodeTargetUnconfirmed, "does not match"},
		{"E4 no confirmation", RedTeamLocal, func(_ *Facts, r *Request) { r.ConfirmTarget = "" }, "E4", CodeTargetUnconfirmed, "does not match"},
		{"E5 the proxy port", PentestLocal, func(_ *Facts, r *Request) {
			r.Target, r.ConfirmTarget = "http://127.0.0.1:8820/", "http://127.0.0.1:8820/"
		}, "E5", CodeTargetReservedPort, "proxy port"},
		{"E6 not sandboxed", PentestLocal, func(_ *Facts, r *Request) { r.Sandbox = false }, "E6", CodeSandboxRequired, "only in a sandbox"},
		{"E7 no probe", PentestLocal, func(f *Facts, _ *Request) { f.SandboxProbed = false }, "E7", CodeSandboxUnavailable, "no sandbox support"},
		{"E7 no backend available", PentestLocal, func(f *Facts, _ *Request) {
			for i := range f.Backends {
				f.Backends[i].Available = false
			}
		}, "E7", CodeSandboxUnavailable, "No sandbox backend is available"},
		{"E7 a turned-on remote backend is named with the reason", PentestLocal, func(f *Facts, _ *Request) {
			f.Backends = []BackendFact{
				{ID: "bwrap", Label: "Bubblewrap", Local: true, Reason: "bwrap is not on PATH.", Tiers: []string{"proxy_only"}},
				{ID: "daytona", Label: "Daytona", Enabled: true, Beta: true, Reason: "this backend does not offer the host tier"},
			}
		}, "E7", CodeSandboxUnavailable, "Bubblewrap (bwrap) cannot be used: it is not available (bwrap is not on PATH). Daytona is turned on, but cannot run this assessment: it runs on a remote provider, so it cannot reach your app on this machine"},
		{"E7 tool cannot be sandboxed", PentestLocal, func(f *Facts, _ *Request) {
			f.ToolSandboxable, f.ToolSandboxReason = false, "state dirs not grounded"
		}, "E7", CodeSandboxUnavailable, "state dirs not grounded"},
		{"E8 internet tier", PentestLocal, func(f *Facts, _ *Request) { f.Tier = "internet" }, "E8", CodeTierNotConfined, "internet"},
		{"E8 empty tier means internet", RedTeamLocal, func(f *Facts, _ *Request) { f.Tier = "" }, "E8", CodeTierNotConfined, "internet"},
		{"E8 host tier", PentestLocal, func(f *Facts, _ *Request) { f.Tier = "host" }, "E8", CodeTierNotConfined, "host"},
		{"E8 none tier", PentestLocal, func(f *Facts, _ *Request) { f.Tier = "none" }, "E8", CodeTierNotConfined, "no route to its model"},
		{"E8b tool not proxy routed", PentestLocal, func(f *Facts, _ *Request) { f.ToolProxyRouted = false }, "E8b", CodeToolNotProxyRouted, "not routed through Observer's proxy"},
		{"E9 no grounded backend", PentestLocal, func(f *Facts, _ *Request) { f.Backends = f.Backends[:1] }, "E9", CodeBackendNotGrounded, "No sandbox backend on this machine is grounded"},
		{"E9 grounded backend beta", PentestLocal, func(f *Facts, _ *Request) { f.Backends[1].Beta = true }, "E9", CodeBackendNotGrounded, "grounded"},
		{"E9 grounded backend not full capture", PentestLocal, func(f *Facts, _ *Request) { f.Backends[1].FullCapture = false }, "E9", CodeBackendNotGrounded, "grounded"},
		{"E9 grounded backend lacks the tier", PentestLocal, func(f *Facts, _ *Request) { f.Backends[1].Tiers = []string{"internet"} }, "E9", CodeBackendNotGrounded, "grounded"},
		{"E9 grounded backend hosted", PentestLocal, func(f *Facts, _ *Request) { f.Backends[1].Local = false }, "E9", CodeBackendNotGrounded, "grounded"},
		{"E9 a named backend that is not grounded", PentestLocal, func(_ *Facts, r *Request) { r.Backend = "oci-runc" }, "E9", CodeBackendNotGrounded, "oci-runc is not one this assessment can use: it does not give the box a private loopback of its own"},
		{"E9 a named remote backend", PentestLocal, func(f *Facts, r *Request) {
			f.Backends = append(f.Backends, BackendFact{ID: "daytona", Label: "Daytona", Available: true, Tiers: []string{"proxy_only"}, FullCapture: true})
			r.Backend = "daytona"
		}, "E9", CodeBackendNotGrounded, "daytona is not one this assessment can use: it runs on a remote provider"},
		{"E9 a turned-on remote backend is named with the reason", PentestLocal, func(f *Facts, _ *Request) {
			f.Backends[1].Available, f.Backends[1].Reason = false, "not on PATH"
			f.Backends = append(f.Backends, BackendFact{ID: "daytona", Label: "Daytona", Enabled: true, Available: true, Tiers: []string{"proxy_only"}, FullCapture: true})
		}, "E9", CodeBackendNotGrounded, "Bubblewrap (bwrap) cannot be used: it is not available (not on PATH). Daytona is turned on, but cannot run this assessment: it runs on a remote provider"},
		{"E10 a clone workspace", PentestLocal, func(_ *Facts, r *Request) { r.WorkspaceSource = "clone-local" }, "E10", CodeSourceNotLive, "live workspace"},
		{"E10 live unavailable", RedTeamLocal, func(f *Facts, _ *Request) { f.SourceLiveAvailable = false }, "E10", CodeSourceNotLive, "not available"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, r := goodFacts(), goodRequest(tc.kind)
			tc.mutate(&f, &r)
			v := Eligible(tc.kind, f, r)
			if v.OK || v.Rule != tc.rule || v.Code != tc.code || !strings.Contains(v.Reason, tc.reason) {
				t.Fatalf("verdict = %+v, want rule %s code %s reason containing %q", v, tc.rule, tc.code, tc.reason)
			}
		})
	}
	// Every rule of the table has at least one row above.
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.rule] = true
	}
	for _, id := range RuleIDs() {
		if !covered[id] {
			t.Errorf("rule %s has no test row", id)
		}
	}
}

// TestEligiblePasses: what a passing launch is made of, per kind.
func TestEligiblePasses(t *testing.T) {
	t.Run("pen test: forced sandbox, live source, the grounded backend", func(t *testing.T) {
		v := Eligible(PentestLocal, goodFacts(), goodRequest(PentestLocal))
		if !v.OK || !v.ForceSandbox || v.ForceSource != "live" || v.Backend != "bwrap" || v.Target.String() != "http://localhost:3000/" {
			t.Fatalf("verdict = %+v", v)
		}
	})
	t.Run("red team may name the grounded backend, or Automatic", func(t *testing.T) {
		for _, choice := range []string{"bwrap", "auto", ""} {
			r := goodRequest(RedTeamLocal)
			r.Backend = choice
			if v := Eligible(RedTeamLocal, goodFacts(), r); !v.OK || v.Backend != "bwrap" {
				t.Errorf("backend %q: %+v", choice, v)
			}
		}
	})
	t.Run("a plan read does not need the confirmation", func(t *testing.T) {
		r := goodRequest(PentestLocal)
		r.ConfirmTarget, r.Plan = "", true
		if v := Eligible(PentestLocal, goodFacts(), r); !v.OK {
			t.Fatalf("verdict = %+v", v)
		}
	})
	t.Run("optional-sandbox kinds are not judged by the sandbox rules", func(t *testing.T) {
		bad := Facts{ProjectOnDisk: true}
		for _, id := range []ID{ThreatModel, CSPMReadonly, IASTInstrumentedTests} {
			v := Eligible(id, bad, Request{Kind: id})
			if !v.OK || v.ForceSandbox || v.ForceSource != "" || v.Backend != "" {
				t.Errorf("%s: %+v", id, v)
			}
		}
	})
	t.Run("a loopback IPv6 target is accepted", func(t *testing.T) {
		r := goodRequest(PentestLocal)
		r.Target, r.ConfirmTarget = "http://[::1]:5173/app", "http://[::1]:5173/app"
		if v := Eligible(PentestLocal, goodFacts(), r); !v.OK {
			t.Fatalf("verdict = %+v", v)
		}
	})
	t.Run("three addresses are confirmed by name, in order", func(t *testing.T) {
		r := goodRequest(PentestLocal)
		r.TargetName = "frontend"
		r.More = []AddressInput{{Name: "API", URL: "http://localhost:4000/v1"}, {Name: "admin app", URL: "http://127.0.0.1:5000"}}
		const want = "frontend: http://localhost:3000/; API: http://localhost:4000/v1; admin app: http://127.0.0.1:5000/"
		r.ConfirmTarget = want
		v := Eligible(PentestLocal, goodFacts(), r)
		if !v.OK || len(v.Targets) != 3 || v.Target.String() != "http://localhost:3000/" || ConfirmText(v.Targets) != want {
			t.Fatalf("verdict = %+v", v)
		}
		if got := TargetNames(v.Targets); !slices.Equal(got, []string{"frontend", "API", "admin app"}) {
			t.Errorf("names = %v", got)
		}
		// A plan read needs no confirmation; a launch that echoes only the first address does not pass.
		r.ConfirmTarget = "http://localhost:3000/"
		if v := Eligible(PentestLocal, goodFacts(), r); v.OK || v.Rule != "E4" {
			t.Errorf("echoing one of three addresses passed: %+v", v)
		}
	})
	t.Run("an address without a name takes its position's default", func(t *testing.T) {
		r := goodRequest(PentestLocal)
		r.More = []AddressInput{{URL: "http://localhost:4000/"}}
		r.ConfirmTarget = "address 1: http://localhost:3000/; address 2: http://localhost:4000/"
		if v := Eligible(PentestLocal, goodFacts(), r); !v.OK {
			t.Fatalf("verdict = %+v", v)
		}
	})
	t.Run("one address keeps the confirmation it always had", func(t *testing.T) {
		v := Eligible(PentestLocal, goodFacts(), goodRequest(PentestLocal))
		if !v.OK || len(v.Targets) != 1 || ConfirmText(v.Targets) != "http://localhost:3000/" {
			t.Fatalf("verdict = %+v", v)
		}
	})
	t.Run("an unknown kind is refused as not agent-shaped", func(t *testing.T) {
		if v := Eligible("nope", goodFacts(), Request{}); v.OK || v.Code != CodeNotLaunchable {
			t.Fatalf("verdict = %+v", v)
		}
	})
}

// TestRuleOrder: the first refusal wins, in table order.
func TestRuleOrder(t *testing.T) {
	want := []string{"E1", "E2", "E3a", "E3b", "E3", "E3c", "E3d", "E4", "E5", "E6", "E7", "E8", "E8b", "E9", "E10"}
	if got := RuleIDs(); !slices.Equal(got, want) {
		t.Fatalf("rules = %v", got)
	}
	// A request that breaks E2 and E3 reports E2.
	f, r := goodFacts(), goodRequest(PentestLocal)
	f.ProjectOnDisk, r.Target = false, ""
	if v := Eligible(PentestLocal, f, r); v.Rule != "E2" {
		t.Errorf("rule = %s", v.Rule)
	}
}

// TestGroundedBackends pins the table: bwrap only, grounded in the docs.
func TestGroundedBackends(t *testing.T) {
	if got := LoopbackBackendIDs(); !slices.Equal(got, []string{"bwrap"}) {
		t.Fatalf("grounded backends = %v", got)
	}
	for _, b := range loopbackBackends {
		if !strings.Contains(b.Ground, "docs/") {
			t.Errorf("%s has no grounding document", b.ID)
		}
	}
}

// TestAutoBackend (autoBackend, which AutoBackendFor reads): the backend the route picks when the caller names none is the
// first one rule E9 would accept, and "" when there is none. A plan refused before
// E9 has chosen reads it, so the two never differ (they read one function).
func TestAutoBackend(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *Facts)
		relax  bool
		want   string
	}{
		{"the one grounded row that is eligible", func(*Facts) {}, false, "bwrap"},
		{"the grounded row is not available", func(f *Facts) { f.Backends[1].Available = false }, false, ""},
		{"the grounded row is beta", func(f *Facts) { f.Backends[1].Beta = true }, false, ""},
		{"the grounded row is not local", func(f *Facts) { f.Backends[1].Local = false }, false, ""},
		{"the grounded row does not capture fully", func(f *Facts) { f.Backends[1].FullCapture = false }, false, ""},
		{"the grounded row lacks the live tier", func(f *Facts) { f.Backends[1].Tiers = []string{"none", "host"} }, false, ""},
		{"the relaxed tier needs the internet tier", func(f *Facts) { f.Backends[1].Tiers = []string{"proxy_only"} }, true, ""},
		{"the relaxed tier with the internet tier", func(*Facts) {}, true, "bwrap"},
		{"no backend at all", func(f *Facts) { f.Backends = nil }, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodFacts()
			c.mutate(&f)
			if got := autoBackend(f, RunTier{Live: confinedTier, Relaxed: c.relax}); got != c.want {
				t.Errorf("autoBackend = %q, want %q", got, c.want)
			}
			// Rule E9 with no backend named chooses the same one, or refuses when there is none.
			r := goodRequest(PentestLocal)
			r.TierRelax = c.relax
			v := Eligible(PentestLocal, f, r)
			if c.want != "" && (!v.OK || v.Backend != c.want) {
				t.Errorf("E9 chose %q (ok %v rule %s), want %q", v.Backend, v.OK, v.Rule, c.want)
			}
		})
	}
}

// TestBackendWhyNot: one row per reason of the table, in table order. A remote
// row is told it runs remotely before it is told anything about its tiers, and an
// eligible row has no reason (backendEligible is exactly that).
func TestBackendWhyNot(t *testing.T) {
	ok := BackendFact{ID: "bwrap", Available: true, Local: true, Tiers: []string{"proxy_only"}, FullCapture: true}
	cases := []struct {
		name   string
		mutate func(b *BackendFact)
		want   string
	}{
		{"W1 a remote row", func(b *BackendFact) { b.ID, b.Local, b.Beta, b.Available = "daytona", false, true, false }, "it runs on a remote provider, so it cannot reach your app on this machine or return the result files"},
		{"W2 a local row with no private loopback", func(b *BackendFact) { b.ID = "oci-runc" }, "it does not give the box a private loopback of its own"},
		{"W3 not available, with the probe's reason", func(b *BackendFact) { b.Available, b.Reason = false, "bwrap is not on PATH." }, "it is not available (bwrap is not on PATH)"},
		{"W3 not available, no reason", func(b *BackendFact) { b.Available = false }, "it is not available here"},
		{"W4 beta", func(b *BackendFact) { b.Beta = true }, "it is still in beta, and this assessment never runs on a beta backend"},
		{"W5 not full capture", func(b *BackendFact) { b.FullCapture = false }, "it does not capture the agent's work fully on the proxy only network tier"},
		{"W6 lacks the tier", func(b *BackendFact) { b.Tiers = []string{"internet"} }, "it does not offer the proxy only network tier"},
		{"eligible", func(*BackendFact) {}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := ok
			c.mutate(&b)
			rt := RunTier{Live: confinedTier}
			if got := backendWhyNot(b, rt); got != c.want {
				t.Errorf("backendWhyNot = %q, want %q", got, c.want)
			}
			if eligible := backendEligible(b, rt); eligible != (c.want == "") {
				t.Errorf("backendEligible = %v for %q", eligible, c.want)
			}
		})
	}
}

// TestRefusalCodesAreTheTableRowsInOrder: the list of refusal codes a screen
// can show is the code of every row of the eligibility table, in the order the
// table walks them, each once.
func TestRefusalCodesAreTheTableRowsInOrder(t *testing.T) {
	t.Parallel()
	got := RefusalCodes()
	if len(got) != len(rules) {
		t.Fatalf("%d codes for %d rules", len(got), len(rules))
	}
	seen := map[string]bool{}
	for i, r := range rules {
		if got[i] != r.Code {
			t.Errorf("code %d is %q, the rule %s has %q", i, got[i], r.ID, r.Code)
		}
		if seen[r.Code] {
			t.Errorf("code %q appears twice", r.Code)
		}
		seen[r.Code] = true
	}
}
