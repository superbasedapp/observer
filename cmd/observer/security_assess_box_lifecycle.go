//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// security_assess_box_lifecycle.go makes and deletes the box of one box assessment.
// It uses the terminals' own state and nothing parallel: a teardown record written
// BEFORE the create call and moved with the vendor's answers (so a killed daemon
// leaves the truth behind and `observer sandbox hosted` lists a leftover), and the
// daily box-minute ledger (reserve before the create, settle at the delete). A
// record is named <run id>-scan, -run, -fetch or -review and its box carries the
// same word as its label, so a create whose answer was lost is found by label and
// deleted.
//
// Fixes over the fork (4ebfdddd32 and its follow-ups): the connection is any row's
// client, not one backend's; a box that could not be confirmed deleted clears the
// daemon's own pid from its record at once (the fork left it "live" until the next
// restart, so the leftover list did not show it); the restart pass and a same-
// process cleanup clear the record's own pid before the delete (the terminals'
// delete refuses a run whose helper is alive). A box made from a saved profile is
// asked for exactly the hosts the plan showed and the consent named (the create
// refuses an empty list rather than let a row read it as no list at all).

// boxKind names a box of a run: the scan box (the static steps, no network), the run
// box (the project's tests and the app scan, from a saved profile), the fetch box (a
// repository run's source, made, used and deleted before any other box exists) and
// the review box (the model review, from a saved profile that links the model's key).
type boxKind string

// The boxes of a run.
const (
	boxKindScan   boxKind = "scan"
	boxKindRun    boxKind = "run"
	boxKindFetch  boxKind = "fetch"
	boxKindReview boxKind = "review"
)

// boxKinds is every kind.
var boxKinds = []boxKind{boxKindScan, boxKindRun, boxKindFetch, boxKindReview}

// boxRecordID is a box's teardown record name (and label value).
func boxRecordID(runID string, k boxKind) string { return runID + "-" + string(k) }

// boxDeleteWait bounds the delete of one box (a fresh context: the run's own may
// be cancelled, the box is deleted anyway).
const boxDeleteWait = 90 * time.Second

// boxMaker is the connection to the row for one assessment.
type boxMaker struct {
	obsDir string
	conn   boxConn
	// dailyMinutes is the row's daily box-minute limit (0: none).
	dailyMinutes int
	now          func() time.Time
}

// makeSpec is the part of a create the caller chooses.
type makeSpec struct {
	// Kind is the box's kind (its record name).
	Kind boxKind
	// Minutes is the lifetime the plan showed, after the box-minute limits.
	Minutes int
	// Isolation is the class asked of a row that offers several ("" lets the row
	// choose; the read-back judges either way).
	Isolation vocab.IsoClass
	// Profile is the saved profile a run, fetch or review box is made from ("" for
	// the scan box, which has no profile and no network). AllowHosts are the only
	// hosts such a box may reach: the profile's network narrowed to them, read back
	// and refused when it got more.
	Profile    string
	AllowHosts []string
}

// madeBox is one live box and what its record needs to end it.
type madeBox struct {
	maker   *boxMaker
	kind    boxKind
	id      string
	rec     sandboxremote.Record
	started time.Time
	// deadline is when the box's own timeout ends it at the latest.
	deadline time.Time
}

// create reserves the minutes, writes the intent, makes the box with NO network
// and records its id. A refused or lost create settles or deletes as the terminals'
// does.
func (m *boxMaker) create(ctx context.Context, runID string, s makeSpec) (*madeBox, error) {
	recID := boxRecordID(runID, s.Kind)
	spec := sandboxremote.BoxSpec{
		RunID: recID, Labels: map[string]string{sandboxremote.LabelKey: recID},
		Tier: vocab.TierNone, Isolation: s.Isolation, Region: m.conn.Region,
	}
	if s.Profile != "" {
		// A box from a profile gets the profile's own network narrowed to the hosts
		// the plan showed, and the row refuses (and deletes) a box that got more. An
		// empty list is refused before anything is reserved or made.
		if len(s.AllowHosts) == 0 {
			return nil, fmt.Errorf("the %s box was asked for no hosts, so it was not made", s.Kind)
		}
		spec.Template, spec.FromProfile = s.Profile, true
		spec.Tier = vocab.TierInternet
		spec.AllowHosts, spec.AllowHostsSet, spec.StrictNetwork = append([]string(nil), s.AllowHosts...), true, true
	}
	now := m.now()
	minutes := s.Minutes
	if err := hostedUpdateLedger(m.obsDir, now, func(l *sandboxremote.Ledger) error {
		got, err := sandboxremote.PlanTimeout(minutes, m.dailyMinutes, l.Used(m.conn.Provider, sandboxremote.DayOf(now)))
		if err != nil {
			return err
		}
		minutes = got
		l.Reserve(m.conn.Provider, sandboxremote.DayOf(now), recID, minutes)
		return nil
	}); err != nil {
		return nil, err
	}
	rec := sandboxremote.NewIntent(recID, m.conn.Provider, m.conn.Endpoint, m.conn.Region, recID, now, time.Duration(minutes)*time.Minute)
	// The daemon's own pid: while it lives the box is not a leftover; once the job
	// ends (delete failed) or the process is gone, the leftover list shows it.
	rec.Extra = map[string]string{hostedHelperPIDKey: strconv.Itoa(os.Getpid())}
	if err := hostedSaveRecord(m.obsDir, rec); err != nil {
		m.settleNone(recID)
		return nil, fmt.Errorf("record the create intent: %w", err)
	}
	spec.TimeoutSeconds = minutes * 60
	info, err := m.conn.Client.Create(ctx, spec)
	switch {
	case errors.Is(err, sandboxremote.ErrCreateUnknown):
		_ = rec.Apply(sandboxremote.EvCreateLost)
		_ = hostedSaveRecord(m.obsDir, rec)
		m.resolveLost(context.WithoutCancel(ctx), &rec)
		return nil, fmt.Errorf("the create answer was lost; any box made under this run's label was deleted: %w", err)
	case err != nil:
		_ = rec.Apply(sandboxremote.EvCreateFailed)
		_ = hostedRemoveRecord(m.obsDir, rec)
		m.settleNone(recID)
		return nil, fmt.Errorf("create the %s: %w", boxWords(s.Kind), err)
	}
	rec.VendorID = info.ID
	for k, v := range info.Extra {
		if k != hostedHelperPIDKey {
			rec.Extra[k] = v
		}
	}
	_ = rec.Apply(sandboxremote.EvCreateOK)
	if err := hostedSaveRecord(m.obsDir, rec); err != nil {
		// The box exists and its id is not on disk: delete it now.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), boxDeleteWait)
		_ = hostedDeleteConfirmed(dctx, m.conn.Client, info.ID)
		cancel()
		m.settleNone(recID)
		return nil, fmt.Errorf("record the box id: %w", err)
	}
	return &madeBox{maker: m, kind: s.Kind, id: info.ID, rec: rec, started: now, deadline: rec.Deadline}, nil
}

// delete ends the box and confirms it is gone, then removes the record and settles
// the ledger to the minutes it ran. It reports whether the box is confirmed gone;
// when it is not, the record stays (the leftover list shows it, its pid cleared)
// and the box stops at its own timeout.
func (b *madeBox) delete(ctx context.Context) bool {
	m := b.maker
	_ = b.rec.Apply(sandboxremote.EvDeleteSent)
	_ = hostedSaveRecord(m.obsDir, b.rec)
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), boxDeleteWait)
	defer cancel()
	if err := hostedDeleteConfirmed(dctx, m.conn.Client, b.id); err != nil {
		_ = b.rec.Apply(sandboxremote.EvDeleteFailed)
		b.rec.LastError = sandboxremote.Redact(err.Error(), m.conn.Cred.Secrets())
		// The job is over: the record no longer names a live helper, so the
		// leftover list shows the box now, not at the next restart.
		delete(b.rec.Extra, hostedHelperPIDKey)
		_ = hostedSaveRecord(m.obsDir, b.rec)
		return false
	}
	_ = b.rec.Apply(sandboxremote.EvDeleteConfirm)
	_ = hostedRemoveRecord(m.obsDir, b.rec)
	ran := m.now().Sub(b.started)
	_ = hostedUpdateLedger(m.obsDir, m.now(), func(l *sandboxremote.Ledger) error {
		l.Settle(b.rec.RunID, ran)
		return nil
	})
	return true
}

// resolveLost lists the label of a create whose answer was lost: a box found is
// deleted (it never started work), none found ends the record. When the list or a
// delete fails the record stays create_lost, with the daemon's pid cleared, so the
// leftover list shows it.
func (m *boxMaker) resolveLost(ctx context.Context, rec *sandboxremote.Record) {
	dctx, cancel := context.WithTimeout(ctx, boxDeleteWait)
	defer cancel()
	list, err := m.conn.Client.ListByLabel(dctx, sandboxremote.LabelKey, rec.RunID)
	if err != nil {
		m.leaveRecord(rec)
		return
	}
	for _, b := range list {
		if derr := hostedDeleteConfirmed(dctx, m.conn.Client, b.ID); derr != nil {
			m.leaveRecord(rec)
			return
		}
	}
	_ = rec.Apply(sandboxremote.EvNotFound)
	_ = hostedRemoveRecord(m.obsDir, *rec)
	_ = hostedUpdateLedger(m.obsDir, m.now(), func(l *sandboxremote.Ledger) error {
		l.Settle(rec.RunID, 0)
		return nil
	})
}

// leaveRecord keeps a record whose box is not confirmed gone, no longer naming this
// process as its live helper.
func (m *boxMaker) leaveRecord(rec *sandboxremote.Record) {
	delete(rec.Extra, hostedHelperPIDKey)
	_ = hostedSaveRecord(m.obsDir, *rec)
}

// settleNone settles a reservation to nothing (no box was made).
func (m *boxMaker) settleNone(recID string) {
	_ = hostedUpdateLedger(m.obsDir, m.now(), func(l *sandboxremote.Ledger) error {
		l.Settle(recID, 0)
		return nil
	})
}

// boxCleanup deletes the box a run's record names (the restart pass, and a job
// that ended on an internal error): the record goes through the terminals' own
// leftover delete, which finds a lost create by label and removes the record once
// the row confirms. Nil when none is left. A record naming this process as its
// helper is stale by construction (the job that wrote it has ended, or the
// process id was recycled by a new daemon), so its pid is cleared first. Every box
// of the run (scan, run, fetch, review) is looked for, and the copy of a fetched
// repository this machine holds is removed.
func boxCleanup(ctx context.Context, obsDir, runID string) error {
	var errs []error
	removeBoxSrc(runID)
	for _, rec := range hostedLoadRecords(obsDir) {
		kind, ok := boxKindOfRecord(runID, rec.RunID)
		if !ok {
			continue
		}
		if rec.Extra[hostedHelperPIDKey] == strconv.Itoa(os.Getpid()) {
			delete(rec.Extra, hostedHelperPIDKey)
			_ = hostedSaveRecord(obsDir, rec)
		}
		if err := hostedDeleteLeftover(ctx, obsDir, rec.RunID); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", kind, err))
		}
	}
	return errors.Join(errs...)
}

// boxKindOfRecord is the kind of box a teardown record of this run names.
func boxKindOfRecord(runID, recID string) (boxKind, bool) {
	for _, k := range boxKinds {
		if recID == boxRecordID(runID, k) {
			return k, true
		}
	}
	return "", false
}

// boxWords names a kind of box in a sentence: "box" for the scan box (the one box
// of a run that only scans), "<kind> box" for the others.
func boxWords(k boxKind) string {
	if k == boxKindScan || k == "" {
		return "box"
	}
	return string(k) + " box"
}
