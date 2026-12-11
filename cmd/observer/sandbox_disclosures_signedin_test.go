//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
)

// TestSandboxSignedInDisclosure (fresh-machine run 2026-12-02): a row whose
// probe found this machine's sign-in no longer says it "needs" one; a row
// not signed in, or whose sign-in was never checked, still does.
func TestSandboxSignedInDisclosure(t *testing.T) {
	row := sandboxbackend.Capability{ID: "x", Discloses: []sandboxbackend.Disclosure{sandboxbackend.DiscloseAccountLogin}}
	needs := sandboxDisclosureText(sandboxbackend.DiscloseAccountLogin, "")
	cases := []struct {
		name  string
		probe sandboxselect.Probe
		ok    bool
		want  string
	}{
		{"connected and usable", sandboxselect.Probe{Compiled: true}, true, sandboxSignedInText},
		{"connected, consent pending", sandboxselect.Probe{Compiled: true, Verdict: sandboxselect.VerdictConsentRequired}, true, sandboxSignedInText},
		{"not connected", sandboxselect.Probe{Compiled: true, Verdict: verdictHostedCredentialMissing}, true, needs},
		{"key expired", sandboxselect.Probe{Compiled: true, Verdict: "credential_expired"}, true, needs},
		{"not enabled: never checked", sandboxselect.Probe{Compiled: true, Verdict: sandboxselect.VerdictDisabledByConfig}, true, needs},
		{"no driver probe", sandboxselect.Probe{}, false, needs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sandboxDisclosuresSignedIn(row, "", sandboxProbeSignedIn(tc.probe, tc.ok))
			if len(got) != 1 || got[0].Text != tc.want {
				t.Errorf("got %+v, want %q", got, tc.want)
			}
		})
	}
}
