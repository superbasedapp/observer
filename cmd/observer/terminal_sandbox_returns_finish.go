//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// terminal_sandbox_returns_finish.go is "Finish and bring the changes back"
// on the panel of a run in a remote box (v1.49.2). Such a run brings its
// changes home only when it ends (the helper's teardown saves the box's diff
// under <observer>/sandbox-hosted/returns and deletes the box), and an
// interactive agent does not end on its own once its work is done, so a run
// left open kept its box and brought nothing back. The person's click marks
// the run finished and sends its helper the stop a closed terminal sends
// (SIGTERM), but leaves the terminal open: the helper's end (the agent
// ended, the diff saved, the box deleted) reads on it as it happens, and the
// panel then offers the diff. The helper finds the mark at its stop
// (hostedRun.finishedByPerson) and ends as an agent's own exit does, not as a
// failure. The route is owner-local, needs the confirm token, and guard rule
// R-165 denies an agent's POST to it like every route under
// /api/terminal/sandbox/returns. Its web/CLI parity row names `observer
// terminals stop <run>`, which ends the run the same way (closing its
// terminal), so the box's diff is saved then too.

// sandboxReturnsFinishPath is the finish route.
const sandboxReturnsFinishPath = sandboxReturnsPath + "/finish"

// hostedFinishMarkFresh is how long a finish mark holds: the helper reads it
// at the stop the click sends right after writing it.
const hostedFinishMarkFresh = 10 * time.Minute

// hostedFinishMark is a finish mark's body.
type hostedFinishMark struct {
	V        int       `json:"v"`
	RunID    string    `json:"run_id"`
	MarkedAt time.Time `json:"marked_at"`
}

// hostedFinishMarkPath is runID's finish mark.
func hostedFinishMarkPath(observerDir, runID string) string {
	return filepath.Join(hostedStateDir(observerDir), "finishmarks", runID+".json")
}

// writeHostedFinishMark marks runID finished by the person (0600).
func writeHostedFinishMark(observerDir, runID string, now time.Time) error {
	b, err := json.Marshal(hostedFinishMark{V: 1, RunID: runID, MarkedAt: now.UTC()})
	if err != nil {
		return err
	}
	p := hostedFinishMarkPath(observerDir, runID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return replaceFileAtomic(p, b, 0o600)
}

// hostedConsumeFinishMark reports whether a fresh finish mark holds runID,
// and removes the mark either way.
func hostedConsumeFinishMark(observerDir, runID string, now time.Time) bool {
	p := hostedFinishMarkPath(observerDir, runID)
	b, err := readRegularCapped(p, 4096)
	_ = os.Remove(p)
	if err != nil {
		return false
	}
	var m hostedFinishMark
	if json.Unmarshal(b, &m) != nil || m.V != 1 || m.RunID != runID {
		return false
	}
	age := now.Sub(m.MarkedAt)
	return age >= -5*time.Second && age <= hostedFinishMarkFresh
}

// finishHostedRun is the finish action: the run must have a hosted box
// record whose helper still runs on this machine; the mark is written, then
// the helper is sent its stop. It does not wait for the end.
func finishHostedRun(_ context.Context, observerDir, _, run string) (any, int, error) {
	if !returnsRunIDOK(run) {
		return nil, http.StatusBadRequest, errors.New("a run id is required")
	}
	var pid string
	found := false
	for _, rec := range hostedLoadRecords(observerDir) {
		if rec.RunID == run {
			pid, found = rec.Extra[hostedHelperPIDKey], true
			break
		}
	}
	if !found {
		return nil, http.StatusNotFound, errors.New("there is no box for that run on this machine: the run has ended already, and its changes are listed under Changes from sandboxed runs")
	}
	if !hostedHelperAlive(pid) {
		return nil, http.StatusConflict, errors.New("that run is not running on this machine any more, so there is nothing to finish here")
	}
	if err := writeHostedFinishMark(observerDir, run, time.Now()); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if err := hostedSignalHelper(pid); err != nil {
		_ = os.Remove(hostedFinishMarkPath(observerDir, run))
		return nil, http.StatusConflict, err
	}
	return map[string]string{"finishing": run}, http.StatusOK, nil
}
