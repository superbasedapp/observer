//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// hostedExecutionByLocation is where a hosted run's sessions ran, by the
// row's own Location capability (never its backend id): a box on compute
// this machine does not run is a hosted sandbox. A row with no entry stamps
// nothing, the honest unknown.
var hostedExecutionByLocation = map[vocab.Location]string{
	vocab.LocationRemote: models.ExecutionHostedSandbox,
}

// hostedExecutionLocation is the execution location the hosted driver
// records in a run's plan for row id ("" when the row is unknown or its
// location maps to none).
func hostedExecutionLocation(id string) string {
	row, ok := sandboxbackend.Get(id)
	if !ok {
		return ""
	}
	return hostedExecutionByLocation[row.Iso.Location]
}

// hostedStampExecution stamps each session a run's pulled transcripts
// landed with the run's execution location and, when it is a valid
// reference, the box id (Store.SetSessionExecution: the first stamp wins,
// an empty field never clears). It runs on every pull, so by the time the
// run settles (after the teardown's final pull) every session is stamped.
func hostedStampExecution(ctx context.Context, st *store.Store, runs hostedCaptureRuns, sessions map[string]bool) error {
	if runs.Location == "" {
		return nil
	}
	ref := ""
	if orgcontract.ValidVendorSessionRef(runs.Box) {
		ref = runs.Box
	}
	for id := range sessions {
		if id == "" {
			continue
		}
		if _, err := st.SetSessionExecution(ctx, models.SessionExecution{SessionID: id, ExecutionLocation: runs.Location, VendorSessionRef: ref}); err != nil {
			return err
		}
	}
	return nil
}
