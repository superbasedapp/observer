//go:build linux && !sbo_omit_terminals_sandbox_credentials && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxcred"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestHostedCredAdoptExtendsTheRecord (reattach review, item 3): a held
// run's credential record is extended for its re-adoption, so the adopter's
// model calls keep their key; a record that already lasts longer is left.
func TestHostedCredAdoptExtendsTheRecord(t *testing.T) {
	obs := t.TempDir()
	soon := credNow().Add(time.Hour)
	rec := credRunRecord{V: credRecordVersion, RunID: "run-ca", Provider: "anthropic", Custody: vocab.CustodyHostBound, Lane: sandboxcred.LaneLocal, Expires: soon}
	if err := credWriteRecord(obs, rec); err != nil {
		t.Fatal(err)
	}
	plan := hostedPlanFile{RunID: "run-ca", ObserverDir: obs}
	later := soon.Add(5 * time.Hour)
	if hostedCredAdoptHook == nil {
		t.Fatal("no adopt hook in this build")
	}
	hostedCredAdoptHook(plan, later)
	got, err := credReadRecord(obs, "run-ca")
	if err != nil || !got.Expires.Equal(later) {
		t.Fatalf("expires %v (%v), want %v", got.Expires, err, later)
	}
	hostedCredAdoptHook(plan, soon)
	if got, _ := credReadRecord(obs, "run-ca"); !got.Expires.Equal(later) {
		t.Fatalf("an earlier time shortened the record: %v", got.Expires)
	}
	hostedCredAdoptHook(hostedPlanFile{RunID: "run-none", ObserverDir: obs}, later) // no record: nothing
}
