//go:build !sbo_omit_terminals && !sbo_omit_terminals_sandbox

package main

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// launch_cli_sandbox.go is the sandbox module's half of launch_cli.go: the
// backend table lookup `observer launch --wait session` needs. Its omit twin
// is launch_cli_sandbox_omit.go.

// sessionWaitUnlinked reports whether a run on backend never gets a session
// id while it runs, so a session wait on it could only end at the run's
// end or the timeout. A hosted row's box (SandHold and the other vendors,
// Location remote) sends no session announcement back the way the local
// rows' launchers do, its transcripts reach this machine only on the
// checkpoint pull and at teardown (re-keyed under the run), and the
// discovery sweep matches a session by this machine's project folder,
// which a box session does not carry. Nothing links such a run while it is
// live.
func sessionWaitUnlinked(backend string) bool {
	c, ok := sandboxbackend.Get(strings.TrimSpace(backend))
	return ok && c.Iso.Location == sandboxvocab.LocationRemote
}
