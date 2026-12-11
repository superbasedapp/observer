//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// terminal_sandbox_hosted_hold_linux.go holds what a kept run (a box whose
// agent a guest keeper holds) needs between the helper that holds it and
// the one that adopts it (the reattach review of 2026-12-07): how an attach
// ended, the hold itself (the relay record kept, one extension), and the
// dead-run hold that keeps the run's relay record past the daemon's prune.

// errHostedAttachNotStarted marks an attach that failed before the keeper
// took it (the exec, the secret or the PTY handshake), so the keeper started
// no agent for it.
var errHostedAttachNotStarted = errors.New("the attach did not reach the keeper")

// hostedAttachEnd is how one attach of a kept run ended.
type hostedAttachEnd int

const (
	// hostedAttachAgentExited: the agent's status came back.
	hostedAttachAgentExited hostedAttachEnd = iota
	// hostedAttachNotStarted: the attach failed before the keeper took it,
	// so it started no agent.
	hostedAttachNotStarted
	// hostedAttachLost: the attach ended after the keeper took it, without
	// the agent's status (the stream was cut, or another attach replaced
	// it); the agent may still run.
	hostedAttachLost
)

// hostedAttachEnds are the rules, walked top-down; the first that matches
// decides (no rule matching is the agent's own end).
var hostedAttachEnds = []struct {
	end   hostedAttachEnd
	match func(hostedAttachResult) bool
}{
	{hostedAttachNotStarted, func(r hostedAttachResult) bool { return errors.Is(r.err, errHostedAttachNotStarted) }},
	{hostedAttachNotStarted, func(r hostedAttachResult) bool { return r.err == nil && r.code == sandboxHelperFailCode }},
	{hostedAttachLost, func(r hostedAttachResult) bool { return r.err != nil }},
	{hostedAttachLost, func(r hostedAttachResult) bool { return r.code == guestAttachLostCode }},
}

// hostedClassifyAttach says how an attach ended.
func hostedClassifyAttach(r hostedAttachResult) hostedAttachEnd {
	for _, row := range hostedAttachEnds {
		if row.match(r) {
			return row.end
		}
	}
	return hostedAttachAgentExited
}

// hostedAttachCodeLost reports whether an attach verb's status says the attach
// failed or was lost rather than that the agent ended.
func hostedAttachCodeLost(code int) bool {
	return code == guestAttachLostCode || code == sandboxHelperFailCode
}

// hostedHoldExtendWait bounds the one extension a hold sends.
var hostedHoldExtendWait = 20 * time.Second

// hold leaves a kept run's box and agent running for a later adoption: its
// relay record outlives this process (the path classes the adopter re-keys,
// sandboxRelayKeptRuns), a kept-alive box is extended once, so it does not
// stop within a minute of the hold (reattach review, item 5), and the
// record is saved with its stop time. The credential record stays (drive's
// teardown hook skips a held run).
func (r *hostedRun) hold(ctx context.Context) {
	sandboxRelayKeptRuns.Store(r.plan.RunID, true)
	if dl, ok := r.holdExtend(ctx); ok && dl.After(r.rec.Deadline) {
		r.rec.Deadline = dl
	}
	_ = hostedSaveRecord(r.plan.ObserverDir, r.rec)
}

// holdExtend sends one extension of a kept-alive box, within its whole life
// and the daily cap (extendOnce books it), bounded by hostedHoldExtendWait.
func (r *hostedRun) holdExtend(ctx context.Context) (time.Time, bool) {
	if r.plan.KeepAliveSeconds <= 0 || r.rec.VendorID == "" || r.client == nil {
		return r.rec.Deadline, false
	}
	ext, ok := r.client.(sandboxremote.Extender)
	if !ok {
		return r.rec.Deadline, false
	}
	k := sandboxremote.KeepAlive{
		Step:    time.Duration(r.plan.KeepAliveSeconds) * time.Second,
		MaxLife: time.Duration(max(r.plan.MaxLifetimeSeconds, r.plan.KeepAliveSeconds)) * time.Second,
		Created: r.rec.CreatedAt,
	}
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hostedHoldExtendWait)
	defer cancel()
	dl, ok := r.extendOnce(ectx, ext, k, r.rec.Deadline)
	if ok {
		_ = hostedRaiseRecordDeadline(r.plan.ObserverDir, r.plan.RunID, r.rec.VendorID, dl)
	}
	return dl, ok
}

// hostedAdoptUntil is how long a re-adopted run's credential record must
// last: the box's whole life from its start (or its stop time, if later),
// with the same ten minutes the setup gives.
func hostedAdoptUntil(r *hostedRun) time.Time {
	until := r.rec.Deadline
	if r.plan.MaxLifetimeSeconds > 0 && !r.start.IsZero() {
		if t := r.start.Add(time.Duration(r.plan.MaxLifetimeSeconds) * time.Second); t.After(until) {
			until = t
		}
	}
	return until.Add(10 * time.Minute)
}

func init() { sandboxDeadRunHolds = append(sandboxDeadRunHolds, hostedKeptDeadRunHold) }

// hostedKeptDeadRunHold keeps the relay record of a hosted run held for
// re-attach (a running box a guest keeper holds, before its stop time):
// the daemon's prune of dead helpers' records would remove it, and the
// adopter would then build one without its path classes (item 2).
func hostedKeptDeadRunHold(observerDir, runID string) bool {
	if !vocab.ValidRelayRunID(runID) {
		return false
	}
	var rec sandboxremote.Record
	found := false
	_ = hostedWithState(observerDir, false, func() error {
		rec, found = hostedReadRecordLocked(hostedRecordPath(observerDir, runID))
		return nil
	})
	if !found || rec.State != sandboxremote.StateRunning || rec.Extra[sandboxremote.ExtraGuestAttach] != "1" {
		return false
	}
	return rec.Deadline.IsZero() || time.Now().Before(rec.Deadline)
}
