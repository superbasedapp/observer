//go:build sbo_omit_security

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_assess_replay_wire_omit.go stands in for
// security_assess_replay_wire.go in a build without the security module: no
// replay seam is wired and no box process exists.
func replayBoxDispatch([]string) (int, bool) { return 0, false }

func dashboardReplay(context.Context) *dashapi.Replay { return nil }
