//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// terminal_sandbox_hosted_exitmark_linux.go is the daemon-exit mark of a
// hosted run whose agent a detached keeper holds (KeeperByExec, the local
// re-adoption's R-033 precedent): the daemon, stopping, marks each such run
// whose helper still runs before its PTYs close; the helper, stopped by the
// hangup that follows, finds a fresh mark for its run (hostedKeptHoldOnStop)
// and leaves the box and its agent running instead of tearing it down. Its
// helper gone, the run is listed as a leftover the next start offers to
// re-attach (`observer sandbox hosted adopt`). Any other stop, or a mark
// older than hostedExitMarkFresh, ends the run as before.

// hostedExitMarkFresh is how long a mark holds a run (the hangup follows the
// mark within the daemon's own stop).
const hostedExitMarkFresh = time.Minute

// hostedExitMark is a mark's body.
type hostedExitMark struct {
	V        int       `json:"v"`
	RunID    string    `json:"run_id"`
	MarkedAt time.Time `json:"marked_at"`
}

func init() {
	sandboxDaemonExitMarkers = append(sandboxDaemonExitMarkers, hostedMarkDaemonExit)
	startNotes = append(startNotes, hostedAdoptableStartNote)
}

// hostedExitMarkPath is a run's mark.
func hostedExitMarkPath(observerDir, runID string) string {
	return filepath.Join(hostedStateDir(observerDir), "exitmarks", runID+".json")
}

// hostedMarkDaemonExit marks this machine's kept runs. Best-effort.
func hostedMarkDaemonExit() {
	if dir, err := hostedObserverDir(); err == nil {
		hostedMarkDaemonExitIn(dir, time.Now())
	}
}

// hostedMarkDaemonExitIn marks every running hosted run of observerDir
// whose agent a guest keeper holds and whose helper still runs; it returns
// the runs it marked.
func hostedMarkDaemonExitIn(observerDir string, now time.Time) []string {
	var marked []string
	for _, rec := range hostedLoadRecords(observerDir) {
		if rec.State != sandboxremote.StateRunning || rec.Extra[sandboxremote.ExtraGuestAttach] != "1" || !hostedHelperAlive(rec.Extra[hostedHelperPIDKey]) {
			continue
		}
		b, err := json.Marshal(hostedExitMark{V: 1, RunID: rec.RunID, MarkedAt: now.UTC()})
		if err != nil {
			continue
		}
		p := hostedExitMarkPath(observerDir, rec.RunID)
		if os.MkdirAll(filepath.Dir(p), 0o700) != nil || os.WriteFile(p, b, 0o600) != nil {
			continue
		}
		marked = append(marked, rec.RunID)
	}
	return marked
}

// hostedConsumeDaemonExitMark reports whether a fresh mark holds runID, and
// removes the mark either way.
func hostedConsumeDaemonExitMark(observerDir, runID string, now time.Time) bool {
	p := hostedExitMarkPath(observerDir, runID)
	b, err := hostedReadOwnerOnly(p, 4096)
	_ = os.Remove(p)
	if err != nil {
		return false
	}
	var m hostedExitMark
	if json.Unmarshal(b, &m) != nil || m.V != 1 || m.RunID != runID {
		return false
	}
	age := now.Sub(m.MarkedAt)
	return age >= -5*time.Second && age <= hostedExitMarkFresh
}

// hostedAdoptableStartNote is `observer start`'s line for each hosted box
// from an earlier run that still holds its agent (a run a daemon exit kept,
// sandboxremote.Leftovers' Adoptable): where to re-attach it. It reads only
// this machine's records and calls no provider.
func hostedAdoptableStartNote(w io.Writer) {
	obs, err := hostedObserverDir()
	if err != nil {
		return
	}
	hostedAdoptableNotes(obs, w, time.Now())
}

// hostedAdoptableNotes writes the start note for the records under
// observerDir.
func hostedAdoptableNotes(observerDir string, w io.Writer, now time.Time) {
	recs := hostedLoadRecords(observerDir)
	for _, l := range sandboxremote.Leftovers(recs, hostedLiveRuns(observerDir, recs), now) {
		if !l.Adoptable {
			continue
		}
		fmt.Fprintf(w, "NOTE hosted run %s on %s still holds its agent (it stops by itself in %s): re-attach with `observer sandbox hosted adopt %s`, or Re-attach in a terminal under Terminals > Settings > Sandbox isolation > Hosted sandboxes; `observer sandbox hosted delete %s` ends it\n",
			l.RunID, l.Provider, time.Duration(l.ExpiresInSeconds)*time.Second, l.RunID, l.RunID)
	}
}
