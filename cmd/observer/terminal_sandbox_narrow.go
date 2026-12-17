//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// terminal_sandbox_narrow.go is the one place a launch's own network tier is
// decided (security assessments, F8). A launch that asks for it
// (termsvc.PrepareRequest.NarrowTier) starts its box on a tighter tier than the
// machine's setting and leaves the setting as it is; a launch that does not ask
// reads the machine's row exactly as it always did.

// launchEgress is the tier row one launch's box really gets: the machine's
// (r.egress) when narrow is empty, or the narrowed row sandbox.NarrowedEgress
// allows for this machine tier. d is the driver the launch chose (nil: bwrap),
// checked through the registry's capability, never by name: a row that cannot
// build a box on a tier of its own refuses the launch, so a run never starts on
// the wider tier in silence. Every site of the bwrap launch that reads the tier
// reads the row this returns, so the floors, the capture level, the isolation
// record and the box itself agree.
func (r *sandboxRuntime) launchEgress(d sandboxDriver, narrow string) (sandbox.EgressProfile, error) {
	if narrow == "" {
		return r.egress, nil
	}
	backend := sandboxbackend.BackendBwrap
	if d != nil {
		backend = r.driverBackend(d)
	}
	if row, ok := sandboxbackend.Get(backend); !ok || !row.CanNarrowTierPerRun() {
		return sandbox.EgressProfile{}, fmt.Errorf("terminal_sandbox: the %q sandbox cannot start one run on a narrower network than the machine's setting, "+
			"so this launch is refused rather than started on the wider one; choose bubblewrap, or set the sandbox network to proxy only", backend)
	}
	egress, err := sandbox.NarrowedEgress(r.egress, narrow)
	if err != nil {
		return sandbox.EgressProfile{}, fmt.Errorf("terminal_sandbox: %w", err)
	}
	return egress, nil
}

// narrowedNote is the words a narrowed launch adds to the run's note: the
// machine's tier is named so the note never reads as if the setting changed.
func (r *sandboxRuntime) narrowedNote(narrow string) string {
	if narrow == "" {
		return ""
	}
	return fmt.Sprintf(" (narrowed for this run; the machine's setting stays %s)", r.egress.Mode)
}
