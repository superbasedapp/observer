package secassess

import (
	"slices"
	"strings"
	"testing"
)

// narrowFacts is a machine on the default internet tier whose one grounded
// backend can start one run's box on proxy only.
func narrowFacts(tier string) Facts {
	f := goodFacts()
	f.Tier = tier
	for i := range f.Backends {
		if f.Backends[i].ID == "bwrap" {
			f.Backends[i].NarrowsTier = true
			f.Backends[i].FullCaptureNarrowed = true
		}
	}
	return f
}

// TestRunTierRows: one row per row of the table that decides the tier of a
// run's box, each with the facts that reach it and what it answers.
func TestRunTierRows(t *testing.T) {
	relaxed := func(f *Facts, r *Request) {
		f.TierRelaxOK = true
		f.TierRelax = TierFacts{Hosts: []string{"api.example.com"}}
		r.TierRelax = true
	}
	cases := []struct {
		name   string
		kind   ID
		tier   string
		mutate func(f *Facts, r *Request)
		row    string
		want   RunTier
	}{
		{"N1 a kind with no required sandbox keeps the machine's tier", ThreatModel, "internet", nil, "N1", RunTier{Live: "internet"}},
		{"N1 the empty tier stays empty", ThreatModel, "", nil, "N1", RunTier{Live: ""}},
		{"N2 a confined machine is as it is", PentestLocal, "proxy_only", nil, "N2", RunTier{Live: "proxy_only"}},
		{"N2 a confined machine ignores the tick", PentestLocal, "proxy_only", relaxed, "N2", RunTier{Live: "proxy_only"}},
		{"N3 the tick keeps the wider tier", PentestLocal, "internet", relaxed, "N3", RunTier{Live: "internet", Relaxed: true}},
		{"N3 the tick on the empty tier", PentestLocal, "", relaxed, "N3", RunTier{Live: "internet", Relaxed: true}},
		{"N3 the tick is checked first, even for a backend that narrows", RedTeamLocal, "internet", relaxed, "N3", RunTier{Live: "internet", Relaxed: true}},
		{"N3 a tick the consent route did not allow narrows instead", PentestLocal, "internet", func(f *Facts, r *Request) { relaxed(f, r); f.TierRelaxOK = false }, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N3 a tick with no host list narrows instead", PentestLocal, "internet", func(f *Facts, r *Request) { relaxed(f, r); f.TierRelax = TierFacts{} }, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N4 internet narrows", PentestLocal, "internet", nil, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N4 the empty tier narrows", RedTeamLocal, "", nil, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N4 the retest narrows", PentestRetest, "internet", nil, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N4 the model red team narrows", LLMRedTeamAgent, "internet", nil, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N4 a named backend that can narrow", PentestLocal, "internet", func(_ *Facts, r *Request) { r.Backend = "bwrap" }, "N4", RunTier{Live: "proxy_only", Narrowed: true}},
		{"N5 none is never narrowed", PentestLocal, "none", nil, "N5", RunTier{Live: "none"}},
		{"N5 host is never narrowed", PentestLocal, "host", nil, "N5", RunTier{Live: "host"}},
		{"N5 no backend can narrow", PentestLocal, "internet", func(f *Facts, _ *Request) {
			for i := range f.Backends {
				f.Backends[i].NarrowsTier = false
			}
		}, "N5", RunTier{Live: "internet"}},
		{"N5 the backend that narrows is not available", PentestLocal, "internet", func(f *Facts, _ *Request) { f.Backends[1].Available = false }, "N5", RunTier{Live: "internet"}},
		{"N5 the backend that narrows is beta", PentestLocal, "internet", func(f *Facts, _ *Request) { f.Backends[1].Beta = true }, "N5", RunTier{Live: "internet"}},
		{"N5 the backend that narrows does not capture fully on the narrowed tier", PentestLocal, "internet", func(f *Facts, _ *Request) { f.Backends[1].FullCaptureNarrowed = false }, "N5", RunTier{Live: "internet"}},
		{"N5 the backend that narrows lacks the narrowed tier", PentestLocal, "internet", func(f *Facts, _ *Request) { f.Backends[1].Tiers = []string{"internet", "none"} }, "N5", RunTier{Live: "internet"}},
		{"N5 a named backend that cannot narrow", PentestLocal, "internet", func(_ *Facts, r *Request) { r.Backend = "oci-runc" }, "N5", RunTier{Live: "internet"}},
		{"N5 no backend at all", PentestLocal, "internet", func(f *Facts, _ *Request) { f.Backends = nil }, "N5", RunTier{Live: "internet"}},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, r := narrowFacts(c.tier), goodRequest(c.kind)
			if c.mutate != nil {
				c.mutate(&f, &r)
			}
			k, _ := KindByID(string(c.kind))
			got := RunTierOf(k, f, r)
			if got != c.want {
				t.Fatalf("RunTierOf = %+v, want %+v", got, c.want)
			}
			// The row that decided is the first whose condition holds.
			var first string
			for _, row := range runTierRows {
				if row.when(k, f, r) {
					first = row.ID
					break
				}
			}
			if first != c.row {
				t.Fatalf("decided by row %s, want %s", first, c.row)
			}
		})
		seen[c.row] = true
	}
	for _, id := range RunTierIDs() {
		if !seen[id] {
			t.Errorf("run-tier row %s has no test row", id)
		}
	}
}

// TestEligibleNarrowsItsOwnTier: the machine-tier by kind table of the verdict.
// A machine left on internet no longer refuses the kinds that need a confined
// box: the run's box narrows to proxy only and the verdict says so, with every
// fact that reads "the tier of this run" reading proxy_only. A machine on none
// or host keeps the refusal, and a kind with no required sandbox is untouched.
func TestEligibleNarrowsItsOwnTier(t *testing.T) {
	sandboxKinds := []ID{PentestLocal, RedTeamLocal, PentestRetest, LLMRedTeamAgent}
	for _, kind := range sandboxKinds {
		for _, tc := range []struct {
			tier     string
			ok       bool
			narrowed bool
			wantTier string
			code     string
		}{
			{"proxy_only", true, false, "proxy_only", ""},
			{"internet", true, true, "proxy_only", ""},
			{"", true, true, "proxy_only", ""},
			{"none", false, false, "none", CodeTierNotConfined},
			{"host", false, false, "host", CodeTierNotConfined},
		} {
			t.Run(string(kind)+"/"+tc.tier, func(t *testing.T) {
				f, r := narrowFacts(tc.tier), goodRequest(kind)
				if kind == PentestRetest || kind == LLMRedTeamAgent {
					r = goodRequest(kind)
				}
				v := Eligible(kind, f, r)
				if v.OK != tc.ok || v.Code != tc.code || v.TierNarrowed != tc.narrowed || v.Tier != tc.wantTier {
					t.Fatalf("verdict = %+v, want ok=%v code=%q narrowed=%v tier=%q", v, tc.ok, tc.code, tc.narrowed, tc.wantTier)
				}
				if tc.ok && !v.ForceSandbox {
					t.Fatalf("a sandbox kind's verdict must force the sandbox: %+v", v)
				}
				if v.TierRelaxed {
					t.Fatalf("narrowing is not the person's tick: %+v", v)
				}
			})
		}
	}
	// A kind that needs no sandbox carries no tier.
	v := Eligible(ThreatModel, narrowFacts("internet"), goodRequest(ThreatModel))
	if !v.OK || v.Tier != "" || v.TierNarrowed {
		t.Errorf("a kind with no required sandbox: %+v", v)
	}
}

// TestEligibleNarrowingIsRefusedWhenNoBackendCanNarrow: the plain refusal, with
// the F2 link's words, stays for a backend that cannot narrow per run, and a
// named one is told why.
func TestEligibleNarrowingIsRefusedWhenNoBackendCanNarrow(t *testing.T) {
	f := narrowFacts("internet")
	for i := range f.Backends {
		f.Backends[i].NarrowsTier = false
	}
	v := Eligible(PentestLocal, f, goodRequest(PentestLocal))
	if v.OK || v.Rule != "E8" || v.Code != CodeTierNotConfined || v.TierNarrowed || v.Tier != "internet" {
		t.Fatalf("verdict = %+v", v)
	}
	if !strings.Contains(v.Reason, "not confined enough") || !strings.Contains(v.Reason, "proxy only") {
		t.Errorf("reason = %q", v.Reason)
	}
	// A named backend that cannot narrow says so.
	f = narrowFacts("internet")
	f.Backends[0].Tiers = []string{"proxy_only", "internet"}
	r := goodRequest(PentestLocal)
	r.Backend = "oci-runc"
	v = Eligible(PentestLocal, f, r)
	if v.OK || v.Rule != "E8" || !strings.Contains(v.Reason, "cannot start one run on a narrower network than the machine's setting") {
		t.Fatalf("named backend verdict = %+v", v)
	}
}

// TestEligibleNarrowedRunReadsTheNarrowedFacts: E5, E8b and E9 read the tier the
// box really gets. No gateway listens in a narrowed box, so its port is not
// reserved; the agent must still be proxy routed; and the backend is judged on
// the confined tier (W7 when it cannot narrow).
func TestEligibleNarrowedRunReadsTheNarrowedFacts(t *testing.T) {
	// E5: the gateway port is reserved on a machine whose box has a gateway
	// (the tick, or the machine already internet with nothing narrowed) and not
	// in a narrowed box.
	narrowed := narrowFacts("internet")
	narrowed.GatewayPort = 3128
	r := goodRequest(PentestLocal)
	r.Target, r.ConfirmTarget = "http://127.0.0.1:3128/", "http://127.0.0.1:3128/"
	if v := Eligible(PentestLocal, narrowed, r); !v.OK || !v.TierNarrowed {
		t.Errorf("the gateway port in a narrowed box: %+v", v)
	}
	wide := narrowFacts("internet")
	wide.GatewayPort = 3128
	for i := range wide.Backends {
		wide.Backends[i].NarrowsTier = false
	}
	if v := Eligible(PentestLocal, wide, r); v.OK || v.Rule != "E5" || v.TierNarrowed {
		t.Errorf("a wide box has the gateway, so its port stays reserved: %+v", v)
	}
	// E8b: a narrowed run still needs the agent proxy routed.
	noRoute := narrowFacts("internet")
	noRoute.ToolProxyRouted = false
	if v := Eligible(PentestLocal, noRoute, goodRequest(PentestLocal)); v.OK || v.Rule != "E8b" || !v.TierNarrowed {
		t.Errorf("a narrowed run with no proxy route: %+v", v)
	}
	// E9: a named backend that cannot narrow does not run a narrowed run. W7.
	b := BackendFact{ID: "bwrap", Available: true, Local: true, Tiers: []string{"proxy_only"}, FullCapture: true, FullCaptureNarrowed: true}
	rt := RunTier{Live: confinedTier, Narrowed: true}
	if got := backendWhyNot(b, rt); got != "it cannot start one run on a narrower network than the machine's setting" {
		t.Errorf("W7 = %q", got)
	}
	b.NarrowsTier = true
	if got := backendWhyNot(b, rt); got != "" {
		t.Errorf("a backend that can narrow = %q", got)
	}
	// Capture is read on the narrowed tier for a narrowed run, on the machine's
	// for any other (W5).
	b.FullCaptureNarrowed = false
	if got := backendWhyNot(b, rt); !strings.Contains(got, "does not capture the agent's work fully on the proxy only network tier") {
		t.Errorf("narrowed capture = %q", got)
	}
	b.FullCapture, b.FullCaptureNarrowed = false, true
	if got := backendWhyNot(b, rt); got != "" {
		t.Errorf("the machine's tier capture does not judge a narrowed run: %q", got)
	}
	if got := backendWhyNot(b, RunTier{Live: confinedTier}); !strings.Contains(got, "does not capture the agent's work fully") {
		t.Errorf("an unnarrowed run reads the machine's capture: %q", got)
	}
}

// TestAutoBackendForReadsTheRunTier: the backend the launch picks is judged on
// the tier the box really gets, so a narrowed run picks the one that can narrow.
func TestAutoBackendForReadsTheRunTier(t *testing.T) {
	f := narrowFacts("internet")
	k, _ := KindByID(string(PentestLocal))
	if got := AutoBackendFor(k, f, goodRequest(PentestLocal)); got != "bwrap" {
		t.Errorf("AutoBackendFor = %q", got)
	}
	// With no backend that can narrow the run is not narrowed, and rule E8
	// refuses it; the pick then names the first backend eligible on the confined
	// tier, as AutoBackend always did.
	for i := range f.Backends {
		f.Backends[i].NarrowsTier = false
	}
	if got := AutoBackendFor(k, f, goodRequest(PentestLocal)); got != "bwrap" {
		t.Errorf("a refused run names the confined pick: %q", got)
	}
	// A run that IS narrowed never picks a backend that cannot narrow (W7).
	f = narrowFacts("internet")
	f.Backends = append(f.Backends, BackendFact{ID: "apple-container", Available: true, Local: true, Tiers: []string{"proxy_only"}, FullCapture: true, FullCaptureNarrowed: true})
	f.Backends[1].Beta = true // bwrap
	if got := AutoBackendFor(k, f, goodRequest(PentestLocal)); got != "" {
		t.Errorf("no eligible backend can narrow: %q", got)
	}
	// The one value a launch carries is the confined tier and nothing else.
	if NarrowProxyOnly != "proxy_only" || !slices.Contains(RunTierIDs(), "N4") {
		t.Errorf("the narrowing value or the table changed: %q %v", NarrowProxyOnly, RunTierIDs())
	}
	if !strings.Contains(TierNarrowedWords, "Your sandbox network setting stays as it is.") {
		t.Errorf("TierNarrowedWords = %q", TierNarrowedWords)
	}
}
