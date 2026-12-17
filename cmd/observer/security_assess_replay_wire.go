//go:build !sbo_omit_security

package main

import (
	"context"
	"os"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassessreplay"
)

// security_assess_replay_wire.go is the cmd wiring of "Replay in a clean box"
// (lane A2 of the security gap closure plan): it builds the dashapi.Replay seam
// the dashboard's replay route uses from internal/secassessreplay, the one
// package that starts the box. It also holds the dispatch of the box's own
// process: the box runs this very binary as its relay, started with the
// argument secassessreplay.BoxArg, which runs before anything else of the
// binary starts (main.go). With sbo_omit_security neither is linked and
// security_assess_replay_wire_omit.go stands in.

// replayBoxDispatch runs the box's relay when this process was started as one,
// and reports that it did.
func replayBoxDispatch(args []string) (int, bool) {
	if len(args) < 2 || args[1] != secassessreplay.BoxArg {
		return 0, false
	}
	return secassessreplay.BoxMain(args[2:]), true
}

// dashboardReplay builds the seam. ctx is the daemon's root context.
func dashboardReplay(ctx context.Context) *dashapi.Replay {
	exe, _ := os.Executable()
	return secassessreplay.New(secassessreplay.Config{SelfExe: exe, Probe: replayProbe()}).Seam(ctx)
}
