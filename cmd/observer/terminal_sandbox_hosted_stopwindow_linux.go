//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// terminal_sandbox_hosted_stopwindow_linux.go fits a hosted run's teardown
// into the daemon's stop window (round 3 of the reattach review, SHOULD 3).
// The shipped systemd unit gives the daemon TimeoutStopSec (120 s) to stop
// and then kills what is left of its control group, the hosted helpers
// included, so a teardown at its own deadlines (pulls 5 min, export 3 min,
// delete 2 min) could be cut before its delete and leave the box billed
// until the vendor's timeout. The daemon, stopping, now leaves a stop mark
// before its terminals close, saying whether it runs as a systemd unit
// (INVOCATION_ID in its environment). A helper whose stop request came while
// that mark was fresh, from a daemon under systemd, saves its staged diff
// and cuts its pulls and export hostedStopPreDelete after the request and
// ends its delete by hostedStopDeleteBy, so the delete is sent and confirmed
// (or reported failed, the box listed) inside the window. Transcripts not
// pulled by then are lost with the box: the delete is put first because a
// box left running bills until its timeout. A terminal closed from the
// dashboard (no fresh mark), and a daemon stopped without a service manager
// (lead ruling 2026-12-08: nothing kills its helpers on a clock), keep the
// full deadlines. Round 4: the mark is removed at the next daemon start,
// is fresh for hostedStopMarkFresh only, and a run decides once whether its
// stop was such a stop (hostedStopVerdict) for both of its bounds.

func init() {
	sandboxDaemonExitMarkers = append(sandboxDaemonExitMarkers, hostedMarkDaemonStopping)
	startNotes = append(startNotes, hostedClearStopMarkAtStart)
}

// The stop window's budget, measured from the helper's stop request.
// Variables for tests; TestHostedStopWindowFitsTheUnit pins them inside the
// unit's TimeoutStopSec.
var (
	hostedStopPreDelete = 60 * time.Second
	hostedStopDeleteBy  = 100 * time.Second
)

// errHostedStopWindow is the cause a stop-window bound cancels with.
var errHostedStopWindow = errors.New("the daemon is stopping")

// hostedStopClock records a helper's first stop request (SIGHUP or SIGTERM)
// beside the stopped channel the run consumes, so the teardown can still
// tell when, and whether, a stop came.
type hostedStopClock struct {
	once sync.Once
	seen chan struct{}
	at   time.Time
}

func newHostedStopClock() *hostedStopClock { return &hostedStopClock{seen: make(chan struct{})} }

// mark records the first stop request; later ones change nothing.
func (c *hostedStopClock) mark(at time.Time) {
	c.once.Do(func() {
		c.at = at
		close(c.seen)
	})
}

// Seen is closed at the first stop request; nil (never ready) on a nil
// clock, the terminal of a test or of a helper with no signals.
func (c *hostedStopClock) Seen() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.seen
}

// At is the first stop request's time; read it only once Seen is closed.
func (c *hostedStopClock) At() time.Time { return c.at }

// hostedStopVerdict is a run's one answer to whether its stop request came
// from a daemon stop that bounds the teardown (round 4 of the reattach
// review, item 2): decided the first time a bound needs it, after the stop
// request, and kept for every bound after, so the pulls' bound and the
// delete's bound never disagree (a mark written between the two reads used
// to cancel a delete the pulls had run past at once).
type hostedStopVerdict struct {
	once    sync.Once
	bounded bool
}

// stopDecider returns the run's verdict: whether its stop request at `at`
// bounds its teardown, decided once per run (hostedDaemonStopping may wait up
// to hostedStopMarkWait for the daemon's mark). The seams are read here, in
// the caller's goroutine, not in the bound's.
func (r *hostedRun) stopDecider() func(at time.Time) bool {
	stopping, dir, wait := hostedDaemonStopping, r.plan.ObserverDir, hostedStopMarkWait
	return func(at time.Time) bool {
		r.stopVerdict.once.Do(func() { r.stopVerdict.bounded = stopping(dir, at, wait) })
		return r.stopVerdict.bounded
	}
}

// stopBound returns a child of ctx that is cancelled with
// errHostedStopWindow d after the run's stop request, when that request
// came from the daemon's own stop under systemd (the run's one verdict);
// until such a stop comes it ends only with ctx. The returned func releases
// it.
func (r *hostedRun) stopBound(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancelCause(ctx)
	release := func() { cancel(nil) }
	seen := r.t.stop.Seen()
	if seen == nil {
		return c, release
	}
	clock, decide := r.t.stop, r.stopDecider()
	go func() {
		select {
		case <-c.Done():
			return
		case <-seen:
		}
		at := clock.At()
		if !decide(at) {
			return
		}
		tm := time.NewTimer(time.Until(at.Add(d)))
		defer tm.Stop()
		select {
		case <-c.Done():
		case <-tm.C:
			cancel(errHostedStopWindow)
		}
	}()
	return c, release
}

// hostedStopMarkSkew is how far a stop request may come before the daemon's
// mark and still be its stop (the two clocks are the same machine's; the
// mark is written before the terminals close, but a unit that signals the
// whole control group at once can reach a helper first).
const hostedStopMarkSkew = 5 * time.Second

// hostedStopMarkFresh is how long after the mark a stop request is still
// the daemon's stop: the terminals close right after the mark, within the
// daemon's own stop (round 4: its own constant, not the 60 s exit-mark
// freshness, so a terminal closed from the next daemon's dashboard soon
// after is not read as a daemon stop even if the mark survived).
const hostedStopMarkFresh = 15 * time.Second

// hostedStopMarkWait is how long a run's verdict waits, after its stop
// request, for a mark that is not there yet (hostedStopMarkSkew); a
// variable for tests, read when a bound is made.
var hostedStopMarkWait = hostedStopMarkSkew

// hostedStopMarkPoll is how often that wait reads the mark again.
const hostedStopMarkPoll = 100 * time.Millisecond

// hostedStopMark is the daemon's stop mark. Systemd says the daemon runs as
// a systemd unit (INVOCATION_ID set in its environment), which is what
// bounds a teardown (lead ruling 2026-12-08); a mark without it bounds
// nothing.
type hostedStopMark struct {
	V        int       `json:"v"`
	MarkedAt time.Time `json:"marked_at"`
	Systemd  bool      `json:"systemd,omitempty"`
}

// hostedStopMarkPath is the daemon's stop mark (one for every run).
func hostedStopMarkPath(observerDir string) string {
	return filepath.Join(hostedStateDir(observerDir), "daemon-stopping.json")
}

// hostedDaemonUnderSystemd reports whether this process runs as a systemd
// unit: systemd sets INVOCATION_ID for a unit's processes (the same row
// internal/supervisor reads first).
func hostedDaemonUnderSystemd() bool { return os.Getenv("INVOCATION_ID") != "" }

// hostedStopBoundsTeardown reports whether a daemon stop bounds the hosted
// teardowns its PTY close starts: only under systemd, and not for an
// in-place restart (restartRequested: the daemon re-executes itself in the
// same unit, so nothing kills the helpers on the unit's stop clock and they
// keep the teardown's full deadlines).
func hostedStopBoundsTeardown(underSystemd, restarting bool) bool {
	return underSystemd && !restarting
}

// hostedMarkDaemonStopping is the daemon-exit marker that leaves the stop
// mark. Best-effort.
func hostedMarkDaemonStopping() {
	if dir, err := hostedObserverDir(); err == nil {
		hostedMarkDaemonStoppingIn(dir, time.Now(), hostedStopBoundsTeardown(hostedDaemonUnderSystemd(), restartRequested.Load()))
	}
}

// hostedMarkDaemonStoppingIn writes the stop mark when observerDir holds a
// hosted run (no run, no file); it reports whether it wrote one.
func hostedMarkDaemonStoppingIn(observerDir string, now time.Time, systemd bool) bool {
	if len(hostedLoadRecords(observerDir)) == 0 {
		return false
	}
	b, err := json.Marshal(hostedStopMark{V: 1, MarkedAt: now.UTC(), Systemd: systemd})
	if err != nil {
		return false
	}
	p := hostedStopMarkPath(observerDir)
	return os.MkdirAll(filepath.Dir(p), 0o700) == nil && os.WriteFile(p, b, 0o600) == nil
}

// hostedClearStopMarkAtStart is `observer start`'s hook that removes the
// previous daemon's stop mark (round 4, item 2), so a terminal of this
// daemon closed from the dashboard is never read as that daemon's stop. It
// prints nothing.
func hostedClearStopMarkAtStart(io.Writer) {
	if dir, err := hostedObserverDir(); err == nil {
		hostedClearStopMark(dir)
	}
}

// hostedClearStopMark removes observerDir's stop mark; a missing one is no
// error. Best-effort.
func hostedClearStopMark(observerDir string) {
	_ = os.Remove(hostedStopMarkPath(observerDir))
}

// hostedReadStopMark reads the stop mark for a stop request at `at`: fresh
// when the mark was written at most hostedStopMarkFresh before it (or
// hostedStopMarkSkew after), and whether that daemon ran under systemd.
func hostedReadStopMark(observerDir string, at time.Time) (fresh, systemd bool) {
	b, err := hostedReadOwnerOnly(hostedStopMarkPath(observerDir), 4096)
	if err != nil {
		return false, false
	}
	var m hostedStopMark
	if json.Unmarshal(b, &m) != nil || m.V != 1 {
		return false, false
	}
	age := at.Sub(m.MarkedAt)
	if age < -hostedStopMarkSkew || age > hostedStopMarkFresh {
		return false, false
	}
	return true, m.Systemd
}

// hostedDaemonStopping reports whether a stop request at `at` came from the
// daemon's stop under systemd: a fresh mark that says so. With no fresh
// mark it reads again until `wait` after the request, since a unit that
// signals its whole control group at once can deliver the stop before the
// daemon writes the mark. A variable so a test can stand in.
var hostedDaemonStopping = func(observerDir string, at time.Time, wait time.Duration) bool {
	deadline := at.Add(wait)
	for {
		if fresh, systemd := hostedReadStopMark(observerDir, at); fresh {
			return systemd
		}
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		time.Sleep(min(left, hostedStopMarkPoll))
	}
}
