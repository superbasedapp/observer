//go:build !sbo_omit_security

package dashboard

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// narrowProbe is a probe whose one backend can start one run's box on proxy
// only (the registry's capability flag, mapped by the cmd seam) and captures
// fully there.
func narrowProbe(tier string, narrows bool) SandboxAvailability {
	av := assessProbe(tier, "claude-code")
	av.Backends[0].NarrowsTierPerRun = narrows
	av.Backends[0].CaptureByTier = map[string]string{"proxy_only": "full (relay)", "internet": "full (gateway-guarded)"}
	return av
}

// TestSecurityAssessNarrowsItsOwnBox (F8): a machine left on the default
// internet tier no longer refuses a pen test. The plan says the box reaches only
// the model connection and the machine's setting stays as it is; the launch
// carries the one closed narrowing value to the sandbox, the stored run records
// the tier the box really got, and the machine's setting is never written.
func TestSecurityAssessNarrowsItsOwnBox(t *testing.T) {
	av := narrowProbe("internet", true)
	h := newRelaxHarness(t, relaxOn)
	h.s.opts.SandboxProber = &fakeSandboxProber{avail: av}

	p := h.plan("")
	if !p.OK || p.Tier != "proxy_only" || !p.TierNarrowed || p.TierNote != secassess.TierNarrowedWords {
		t.Fatalf("plan = ok %v rule %s code %s tier %q narrowed %v note %q", p.OK, p.Rule, p.Code, p.Tier, p.TierNarrowed, p.TierNote)
	}
	// The list does not block the kind on a machine that can narrow.
	var list securityAssessListJS
	getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list)
	for _, k := range list.Kinds {
		if k.ID == "pentest_local" && k.Blocked != "" {
			t.Errorf("the pen test is blocked on a machine that can narrow: %+v", k)
		}
	}

	id := secassesssvc.NewRunID()
	code, body := h.launch(h.launchBody(id, nil))
	if code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	spec := h.lm.lastFreshSpec
	if !spec.Sandbox || spec.Backend != "bwrap" || spec.NarrowTier != secassess.NarrowProxyOnly {
		t.Fatalf("fresh spec = sandbox %v backend %q narrow %q", spec.Sandbox, spec.Backend, spec.NarrowTier)
	}
	run, _ := h.runs.Get(id)
	if run.Tier != "proxy_only" {
		t.Errorf("the stored run's tier = %q, want the box's own, proxy_only", run.Tier)
	}

	// The browser cannot ask for it: a body member of that name is not read, and
	// a launch that needs no narrowing carries none.
	good := narrowProbe("proxy_only", true)
	h.s.opts.SandboxProber = &fakeSandboxProber{avail: good}
	code, body = h.launch(h.launchBody(secassesssvc.NewRunID(), map[string]any{"narrow_tier": "proxy_only", "narrowTier": "proxy_only"}))
	if code != http.StatusOK || h.lm.lastFreshSpec.NarrowTier != "" {
		t.Fatalf("a confined machine: %d %v narrow %q", code, body, h.lm.lastFreshSpec.NarrowTier)
	}
}

// TestSecurityAssessNarrowingKeepsTheRefusalsItShould: none and host keep their
// refusal with the F2 link, and an internet machine whose backend cannot narrow
// keeps today's refusal; nothing starts.
func TestSecurityAssessNarrowingKeepsTheRefusalsItShould(t *testing.T) {
	for _, tc := range []struct {
		name string
		av   SandboxAvailability
	}{
		{"the none tier", narrowProbe("none", true)},
		{"the host tier", narrowProbe("host", true)},
		{"internet with a backend that cannot narrow", narrowProbe("internet", false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRelaxHarness(t, relaxOn)
			h.s.opts.SandboxProber = &fakeSandboxProber{avail: tc.av}
			if p := h.plan(""); p.OK || p.Code != secassess.CodeTierNotConfined || p.TierNarrowed {
				t.Fatalf("plan = ok %v code %s narrowed %v", p.OK, p.Code, p.TierNarrowed)
			}
			code, body := h.launch(h.launchBody(secassesssvc.NewRunID(), nil))
			if code != http.StatusConflict || body["code"] != secassess.CodeTierNotConfined || h.lm.lastFreshSpec.Tool != "" {
				t.Fatalf("launch: %d %v launched %+v", code, body, h.lm.lastFreshSpec)
			}
		})
	}
}

// TestSecurityAssessTheTickIsCheckedBeforeNarrowing: a person who ticked the
// run under the wider tier keeps it (the tier relaxation, with its host list),
// and without the tick the same machine narrows.
func TestSecurityAssessTheTickIsCheckedBeforeNarrowing(t *testing.T) {
	h := newRelaxHarness(t, relaxOn+"max_network_tier = \"internet\"\n")
	h.s.opts.SandboxProber = &fakeSandboxProber{avail: narrowProbe("internet", true)}
	cfg := "[guard]\nenabled = true\nmode = \"enforce\"\n\n[terminal.sandbox]\negress_allow_hosts = [\"registry.npmjs.org\"]\n\n[security.assessments]\n" + relaxOn + "max_network_tier = \"internet\"\n"
	if err := os.WriteFile(h.s.opts.ConfigPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	id := secassesssvc.NewRunID()
	code, body := h.launch(h.launchBody(id, map[string]any{"tier_relax": true}))
	if code != http.StatusOK {
		t.Fatalf("ticked launch: %d %v", code, body)
	}
	if h.lm.lastFreshSpec.NarrowTier != "" {
		t.Errorf("a ticked run is narrowed anyway: %q", h.lm.lastFreshSpec.NarrowTier)
	}
	if run, _ := h.runs.Get(id); run.Tier != "internet" || len(run.Relax) != 1 {
		t.Errorf("ticked run = tier %q relax %+v", run.Tier, run.Relax)
	}
	if p := h.plan("&tier_relax=1"); !p.OK || p.TierNarrowed || p.Tier != "internet" {
		t.Errorf("ticked plan = ok %v narrowed %v tier %q", p.OK, p.TierNarrowed, p.Tier)
	}

	id = secassesssvc.NewRunID()
	code, body = h.launch(h.launchBody(id, nil))
	if code != http.StatusOK || h.lm.lastFreshSpec.NarrowTier != secassess.NarrowProxyOnly {
		t.Fatalf("unticked launch: %d %v narrow %q", code, body, h.lm.lastFreshSpec.NarrowTier)
	}
	if run, _ := h.runs.Get(id); run.Tier != "proxy_only" || len(run.Relax) != 0 {
		t.Errorf("unticked run = tier %q relax %+v", run.Tier, run.Relax)
	}
}

// TestSecurityAssessNarrowedRunReadsTheNarrowedTier: the facts that read the
// tier for this run read proxy_only, not the machine's setting: the gateway port
// is not reserved (no gateway listens in a narrowed box), and the plan's secret
// mode and preflight see the confined tier.
func TestSecurityAssessNarrowedRunReadsTheNarrowedTier(t *testing.T) {
	h := newRelaxHarness(t, relaxOn)
	h.s.opts.SandboxProber = &fakeSandboxProber{avail: narrowProbe("internet", true)}
	// assessTestServer puts the sandbox gateway on 3128.
	code, body := h.launch(h.launchBody(secassesssvc.NewRunID(), map[string]any{
		"target": "http://localhost:3128/", "confirm_target": "http://localhost:3128/",
	}))
	if code != http.StatusOK || h.lm.lastFreshSpec.NarrowTier != secassess.NarrowProxyOnly {
		t.Fatalf("the gateway port in a narrowed box: %d %v narrow %q", code, body, h.lm.lastFreshSpec.NarrowTier)
	}
	// A box that keeps the gateway still reserves its port.
	h.s.opts.SandboxProber = &fakeSandboxProber{avail: narrowProbe("internet", false)}
	code, body = h.launch(h.launchBody(secassesssvc.NewRunID(), map[string]any{
		"target": "http://localhost:3128/", "confirm_target": "http://localhost:3128/",
	}))
	if code != http.StatusConflict || !strings.Contains(body["rule"], "E") {
		t.Fatalf("a wide box keeps the gateway port reserved: %d %v", code, body)
	}
}
