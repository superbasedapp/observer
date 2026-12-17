//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

// narrowFakeDriver is a registered driver that is not bubblewrap: the table
// reads its registry row, never its type.
type narrowFakeDriver struct{ termsvc.SandboxLifecycle }

func (*narrowFakeDriver) probe(context.Context) sandboxselect.Probe { return sandboxselect.Probe{} }
func (*narrowFakeDriver) version() string                           { return "" }

// TestLaunchEgressNarrowing (F8): the per-run tier is decided in one place from
// the machine's tier, the narrowing the launch asked for and the driver's
// registry row. No request leaves the machine's tier alone, the one narrowing
// is internet to proxy only on a row that can, and anything else is refused.
func TestLaunchEgressNarrowing(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fake := &narrowFakeDriver{}
	for _, tc := range []struct {
		name    string
		machine string
		narrow  string
		driver  sandboxDriver // nil is bubblewrap
		backend string        // the id the fake is registered under
		want    sandbox.Egress
		refuse  string
	}{
		{"no request keeps internet", "internet", "", nil, "", sandbox.EgressInternet, ""},
		{"no request keeps proxy only", "proxy_only", "", nil, "", sandbox.EgressProxyOnly, ""},
		{"no request keeps none", "none", "", nil, "", sandbox.EgressNone, ""},
		{"no request keeps host", "host", "", nil, "", sandbox.EgressHost, ""},
		{"no request on a driver that cannot narrow keeps the machine's tier", "internet", "", fake, sandboxbackend.BackendOCIRunc, sandbox.EgressInternet, ""},
		{"internet narrows to proxy only on bubblewrap", "internet", "proxy_only", nil, "", sandbox.EgressProxyOnly, ""},
		{"the default (empty) tier is internet", "", "proxy_only", nil, "", sandbox.EgressProxyOnly, ""},
		{"proxy only is not narrowed again", "proxy_only", "proxy_only", nil, "", "", "cannot move from the proxy_only tier"},
		{"none is never narrowed", "none", "proxy_only", nil, "", "", "cannot move from the none tier"},
		{"host is never narrowed", "host", "proxy_only", nil, "", "", "cannot move from the host tier"},
		{"internet cannot be narrowed to none", "internet", "none", nil, "", "", "cannot move from the internet tier"},
		{"internet cannot be narrowed to host", "internet", "host", nil, "", "", "cannot move from the internet tier"},
		{"a value that is not the closed one", "internet", "proxy-only", nil, "", "", "cannot move from the internet tier"},
		{"a driver that cannot narrow refuses", "internet", "proxy_only", fake, sandboxbackend.BackendOCIRunc, "", "cannot start one run on a narrower network than the machine's setting"},
		{"a driver the runtime does not know refuses", "internet", "proxy_only", fake, "", "", "cannot start one run on a narrower network than the machine's setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, err := newSandboxRuntime(config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: tc.machine}, nil, t.TempDir(), exe, nil)
			if err != nil {
				t.Fatalf("newSandboxRuntime: %v", err)
			}
			if tc.backend != "" {
				if rt.drivers == nil {
					rt.drivers = map[string]sandboxDriver{}
				}
				rt.drivers[tc.backend] = fake
			}
			machine := rt.egress
			got, err := rt.launchEgress(tc.driver, tc.narrow)
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refuse) {
					t.Fatalf("err = %v, want one containing %q", err, tc.refuse)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Mode != tc.want {
				t.Fatalf("tier = %s, want %s", got.Mode, tc.want)
			}
			// The machine's own row is never changed by a launch.
			if rt.egress != machine {
				t.Fatalf("the machine's tier changed: %+v -> %+v", machine, rt.egress)
			}
		})
	}
}

// TestCreateNarrowedRunEvidence (F8): a run narrowed for itself carries the tier
// its box really gets in its isolation record, its note and the created run, and
// the runtime's own setting is untouched. A refused narrowing creates nothing.
func TestCreateNarrowedRunEvidence(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	newRT := func(egress string) *sandboxRuntime {
		rt, err := newSandboxRuntime(config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: egress}, nil, t.TempDir(), exe, nil)
		if err != nil {
			t.Fatalf("newSandboxRuntime: %v", err)
		}
		return rt
	}
	req := func(narrow string) termsvc.PrepareRequest {
		return termsvc.PrepareRequest{Tool: "claude-code", ProjectRoot: t.TempDir(), WorkspaceSource: "live", NarrowTier: narrow}
	}

	rt := newRT("internet")
	narrowed, err := rt.Create(context.Background(), req("proxy_only"))
	if err != nil {
		t.Fatalf("narrowed Create: %v", err)
	}
	if narrowed.NarrowTier != "proxy_only" || narrowed.Isolation.EgressTier != "proxy_only" || !strings.Contains(narrowed.Note, "egress=proxy_only") || !strings.Contains(narrowed.Note, "the machine's setting stays internet") {
		t.Errorf("narrowed run = tier %q isolation %q note %q", narrowed.NarrowTier, narrowed.Isolation.EgressTier, narrowed.Note)
	}
	if rt.egress.Mode != sandbox.EgressInternet {
		t.Errorf("the machine's setting changed to %s", rt.egress.Mode)
	}
	// The same runtime, asked for nothing, still builds on the machine's tier.
	plain, err := rt.Create(context.Background(), req(""))
	if err != nil {
		t.Fatalf("plain Create: %v", err)
	}
	if plain.NarrowTier != "" || plain.Isolation.EgressTier != "internet" || strings.Contains(plain.Note, "narrowed") {
		t.Errorf("plain run = tier %q isolation %q note %q", plain.NarrowTier, plain.Isolation.EgressTier, plain.Note)
	}
	// A machine that cannot be narrowed refuses before anything is created.
	for _, egress := range []string{"none", "host", "proxy_only"} {
		if _, err := newRT(egress).Create(context.Background(), req("proxy_only")); err == nil {
			t.Errorf("a %s machine accepted a narrowing", egress)
		}
	}
}
