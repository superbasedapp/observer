//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox_life.go is the SDK sandbox facility's life beside the
// requests: the daemon's instance mark, which keeps an app's box out of the
// hosted leftovers list while the daemon that made it runs, and the tick
// that ends expired boxes, ends a revoked app's boxes and sweeps the boxes
// a stopped or crashed daemon left.
//
// A box record names the daemon start that made it (sdkInstanceKey). The
// daemon writes a beat file for its start under the hosted state, renewed
// every sdkTick while it holds any box, and removes it when it stops. A
// record whose start beat within sdkLiveFor is live: the leftovers list
// skips it, a delete of it from there needs --force, and another daemon
// on the same directory leaves it alone. A record whose start no longer
// beats is a leftover: the next daemon's tick deletes its box (at start,
// then again on every tick until the node confirms), and until then it
// shows in `observer sandbox hosted leftovers`.

// sdkInstanceKey is the box record's Extra key for the daemon start.
const sdkInstanceKey = "sdk_instance"

// The tick and the beat's freshness (variables so tests shorten them).
var (
	sdkTick    = 15 * time.Second
	sdkLiveFor = 2 * time.Minute
	// sdkStopWait bounds each held box's delete at a graceful stop. The
	// deletes run in parallel and end inside the daemon's 20-second stop
	// bound (daemonShutdownBound): each is bounded by the lower of this and
	// the time left in that window less sdkStopReserve and sdkStopGrace
	// (sdkStopBudget), so a node that does not answer, or a stop that began
	// late, leaves its box to the next start's sweep rather than forcing the
	// exit.
	sdkStopWait = 15 * time.Second
	// sdkStopReserve is the part of the stop window kept for what runs
	// after the facility's stop: the WAL checkpoint and the closes.
	sdkStopReserve = 5 * time.Second
)

// sdkStops are the stops of the facilities this process started: `observer
// start` runs them once every component has returned (runSDKSandboxStops),
// so a stop that began at the signal is waited for, and one the signal
// never started (a component failed) still runs. left, when set, is the
// time left in the daemon's stop window (setSDKSandboxStopClock).
var sdkStops struct {
	mu   sync.Mutex
	fns  []func()
	left func() time.Duration
}

// setSDKSandboxStopClock gives the facilities the time left in the daemon's
// stop window (`observer start`: daemonShutdownBound less the stop
// watchdog's elapsed time), which bounds their graceful stop.
func setSDKSandboxStopClock(left func() time.Duration) {
	sdkStops.mu.Lock()
	sdkStops.left = left
	sdkStops.mu.Unlock()
}

// sdkStopBudget bounds each delete of a graceful stop starting now:
// sdkStopWait, or less when the stop window has less left than that,
// sdkStopReserve and sdkStopGrace. The stop waits for its deletes up to the
// budget plus sdkStopGrace, so it ends with sdkStopReserve of the window
// still left. Zero or less means no time: no node is called.
func sdkStopBudget() time.Duration {
	sdkStops.mu.Lock()
	left := sdkStops.left
	sdkStops.mu.Unlock()
	if left == nil {
		return sdkStopWait
	}
	return min(sdkStopWait, left()-sdkStopReserve-sdkStopGrace)
}

// errSDKStopping is a beat refused because the facility has stopped.
var errSDKStopping = errors.New("the daemon is stopping")

// runSDKSandboxStops runs every started facility's stop and waits for them.
func runSDKSandboxStops() {
	sdkStops.mu.Lock()
	fns := append([]func(){}, sdkStops.fns...)
	sdkStops.mu.Unlock()
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	wg.Wait()
}

func init() {
	hostedRunLiveChecks = append(hostedRunLiveChecks, sdkRecordLive)
}

// sdkBeat is one daemon start's beat file.
type sdkBeat struct {
	PID  int       `json:"pid"`
	Beat time.Time `json:"beat"`
}

// sdkBeatDir holds the beat files.
func sdkBeatDir(observerDir string) string {
	return filepath.Join(hostedStateDir(observerDir), "sdk-live")
}

// sdkBeatPath is one start's beat file ("" for an instance that is not a
// plain hex name).
func sdkBeatPath(observerDir, instance string) string {
	if instance == "" || strings.Trim(instance, "0123456789abcdef") != "" {
		return ""
	}
	return filepath.Join(sdkBeatDir(observerDir), instance+".json")
}

// beat renews this start's beat file. Once the stop has begun it writes
// nothing (errSDKStopping): checked under the state lock unbeat removes
// the file under, so a beat that began before the stop either lands before
// that removal or sees the stop, and no beat outlives it. The stop is read
// from its context, never s.mu, which is taken before the state lock
// elsewhere (bookCreate).
func (s *sdkSandbox) beat() error {
	p := sdkBeatPath(s.observerDir, s.instance)
	if p == "" {
		return errors.New("the daemon's instance mark is not usable")
	}
	return hostedWithState(s.observerDir, true, func() error {
		if s.stopCtx.Err() != nil {
			return errSDKStopping
		}
		return hostedWriteOwned(p, sdkBeat{PID: s.pid, Beat: s.now().UTC()})
	})
}

// unbeat removes this start's beat file (the daemon stops: its boxes
// become leftovers for the next start to sweep).
func (s *sdkSandbox) unbeat() {
	p := sdkBeatPath(s.observerDir, s.instance)
	if p == "" {
		return
	}
	_ = hostedWithState(s.observerDir, false, func() error {
		_ = os.Remove(p)
		return nil
	})
}

// sdkInstanceLive reports whether daemon start instance beat within
// sdkLiveFor of now.
func sdkInstanceLive(observerDir, instance string, now time.Time) bool {
	p := sdkBeatPath(observerDir, instance)
	if p == "" {
		return false
	}
	var b sdkBeat
	_ = hostedWithState(observerDir, false, func() error {
		data, err := hostedReadOwned(p)
		if err == nil {
			_ = json.Unmarshal(data, &b)
		}
		return nil
	})
	return !b.Beat.IsZero() && now.Sub(b.Beat) < sdkLiveFor && b.Beat.Before(now.Add(sdkLiveFor))
}

// sdkRecordLive is the hosted leftovers list's check for an app's box: an
// SDK record whose daemon start still beats is live, unless its create was
// lost (then it is shown, as the box may exist with nobody holding it).
func sdkRecordLive(observerDir string, rec sandboxremote.Record) bool {
	if !sdksandbox.IsSDKRun(rec.RunID) || rec.State == sandboxremote.StateCreateLost || rec.State == sandboxremote.StateGone {
		return false
	}
	return sdkInstanceLive(observerDir, rec.Extra[sdkInstanceKey], time.Now())
}

// start runs the facility's tick for the daemon's life: once at start,
// then every sdkTick, until ctx ends, when the facility stops (shutdown).
// The stop begins at once on its own goroutine, never behind a tick: a
// sweep in progress then has its node calls cancelled (stopCtx).
func (s *sdkSandbox) start(ctx context.Context) {
	sdkStops.mu.Lock()
	sdkStops.fns = append(sdkStops.fns, s.shutdown)
	sdkStops.mu.Unlock()
	s.background(func() {
		select {
		case <-ctx.Done():
			s.shutdown()
		case <-s.stopCtx.Done():
		}
	})
	s.background(func() {
		s.tick()
		t := time.NewTicker(sdkTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCtx.Done():
				return
			case <-t.C:
				s.tick()
			}
		}
	})
}

// shutdown stops the facility once: every later call waits for the first.
func (s *sdkSandbox) shutdown() { s.stopOnce.Do(s.stop) }

// stop is the graceful stop: a sweep in progress is cancelled, no new box
// from here on, the creates in flight are cancelled (each becomes a lost
// create its record keeps), and the held boxes are deleted in parallel,
// each bounded by sdkStopBudget, then the beat file goes. The wait for the
// deletes is itself bounded by the same budget plus sdkStopGrace, for a
// client that does not end its call with its context. A box whose delete
// fails or does not finish keeps its record: the next start's sweep deletes
// it, and it shows in the hosted leftovers list meanwhile.
func (s *sdkSandbox) stop() {
	s.stopCancel()
	s.mu.Lock()
	s.stopping = true
	var held []sdkBox
	for id, b := range s.boxes {
		delete(s.boxes, id)
		s.ending[b.RunLabel] = true
		held = append(held, *b)
	}
	for _, c := range s.creating {
		c.cancel()
	}
	s.mu.Unlock()
	wait := sdkStopBudget()
	var wg sync.WaitGroup
	for _, b := range held {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.endBoxWithin(b, s.now(), sdkEndStopped, wait)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(max(wait, 0) + sdkStopGrace)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
	s.unbeat()
}

// sdkStopGrace is how long past its budget the stop waits for a delete
// whose client did not end the call with its context.
const sdkStopGrace = time.Second

// isStopping reports whether the facility has stopped.
func (s *sdkSandbox) isStopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

// holdsAny reports whether the daemon holds any box or create.
func (s *sdkSandbox) holdsAny() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.boxes) > 0 || len(s.creating) > 0 || len(s.ending) > 0
}

// tick renews the beat while a box is held, ends expired boxes, ends the
// boxes of apps revoked since, and sweeps leftovers. A machine with no app
// box record and none held does nothing: no file is written and no node
// is called.
func (s *sdkSandbox) tick() {
	if s.isStopping() {
		// A stopped facility writes no beat: its records are leftovers now.
		return
	}
	held := s.holdsAny()
	if held {
		_ = s.beat()
		s.reap()
	}
	s.endUnrecorded(s.now())
	if !held && !s.hasSDKRecords() {
		return
	}
	if _, on := s.load(); !on {
		return
	}
	if f, err := sdkReadApps(s.observerDir); err == nil {
		s.dropRevoked(f)
	}
	s.sweepLeftovers(s.stopCtx)
}

// sdkRecordGone reports whether run label's hosted record is known to be
// gone: the file is absent. A record that cannot be checked (the runs
// directory unreadable, say) is not gone.
func sdkRecordGone(observerDir, label string) bool {
	gone := false
	_ = hostedWithState(observerDir, false, func() error {
		_, err := os.Lstat(hostedRecordPath(observerDir, label))
		gone = errors.Is(err, fs.ErrNotExist)
		return nil
	})
	return gone
}

// endUnrecorded ends the runs whose hosted record a person deleted (with
// `observer sandbox hosted delete`, --force for a box this daemon holds,
// which deletes the box and settles the ledger): a box this daemon tracks
// stops being tracked and its run ends as gone, and an open run no daemon
// tracks, past sdkLiveFor from its create (a create in another daemon has
// its record by then), ends as gone. Without this the run stays open,
// counted among its app's open boxes and never trimmed. No node is called.
func (s *sdkSandbox) endUnrecorded(now time.Time) {
	s.mu.Lock()
	tracked := make([]sdkBox, 0, len(s.boxes))
	for _, b := range s.boxes {
		tracked = append(tracked, *b)
	}
	s.mu.Unlock()
	for _, b := range tracked {
		if !sdkRecordGone(s.observerDir, b.RunLabel) {
			continue
		}
		// A record is removed only after its box leaves s.boxes, unless a
		// person deleted it; a box gone from s.boxes meanwhile is not ours
		// to settle.
		s.mu.Lock()
		cur := s.boxes[b.ID]
		still := cur != nil && cur.RunLabel == b.RunLabel
		if still {
			delete(s.boxes, b.ID)
		}
		s.mu.Unlock()
		if still {
			s.settle(b, now, sdkEndGone)
		}
	}
	f, err := sdkReadApps(s.observerDir)
	if err != nil {
		return
	}
	for _, r := range f.Runs {
		if !r.EndedAt.IsZero() || now.Sub(r.CreatedAt) < sdkLiveFor {
			continue
		}
		s.mu.Lock()
		mine := s.tracksLocked(r.RunLabel)
		s.mu.Unlock()
		if mine || !sdkRecordGone(s.observerDir, r.RunLabel) {
			continue
		}
		end := now
		if !r.Deadline.IsZero() && r.Deadline.Before(end) {
			end = r.Deadline
		}
		s.endRun(r.RunLabel, end, end.Sub(r.CreatedAt), sdkEndGone)
	}
}

// hasSDKRecords reports whether any app box record is kept.
func (s *sdkSandbox) hasSDKRecords() bool {
	for _, rec := range hostedLoadRecords(s.observerDir) {
		if sdksandbox.IsSDKRun(rec.RunID) && rec.State != sandboxremote.StateGone {
			return true
		}
	}
	return false
}

// sweepable reports whether the sweep should clear rec: an app's box that
// no running daemon holds (its start no longer beats, or it is this
// daemon's and this daemon no longer tracks it).
func (s *sdkSandbox) sweepable(rec sandboxremote.Record, now time.Time) bool {
	if !sdksandbox.IsSDKRun(rec.RunID) || rec.State == sandboxremote.StateGone {
		return false
	}
	inst := rec.Extra[sdkInstanceKey]
	if inst == s.instance {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.tracksLocked(rec.RunID)
	}
	return !sdkInstanceLive(s.observerDir, inst, now)
}

// sweepLeftovers deletes the boxes of app box records no running daemon
// holds and ends their runs as lost. A record it cannot clear stays in the
// hosted leftovers list and is tried again at the next tick. Its node
// calls end with ctx (the facility's stop context on a tick), and no
// record is begun after ctx ends. It returns how many it cleared.
func (s *sdkSandbox) sweepLeftovers(ctx context.Context) int {
	if !s.sweepMu.TryLock() {
		return 0
	}
	defer s.sweepMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	n := 0
	conns := map[string]*sdkConn{}
	now := s.now()
	for _, rec := range hostedLoadRecords(s.observerDir) {
		if ctx.Err() != nil {
			// The stop began: what is left stays for the next sweep.
			break
		}
		if !s.sweepable(rec, now) {
			continue
		}
		key := rec.Provider + " " + rec.Endpoint
		conn := conns[key]
		if conn == nil {
			c, err := s.connect(sdkTarget{Backend: rec.Provider, Endpoint: rec.Endpoint})
			if err != nil {
				continue
			}
			conn = &c
			conns[key] = conn
		}
		if s.clearRecord(ctx, *conn, rec) {
			n++
		}
	}
	s.pruneBeats(now)
	return n
}

// pruneBeats removes the beat files of other starts that no longer beat
// and that no record names.
func (s *sdkSandbox) pruneBeats(now time.Time) {
	named := map[string]bool{s.instance: true}
	for _, rec := range hostedLoadRecords(s.observerDir) {
		named[rec.Extra[sdkInstanceKey]] = true
	}
	entries, err := os.ReadDir(sdkBeatDir(s.observerDir))
	if err != nil {
		return
	}
	for _, e := range entries {
		inst, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || named[inst] || sdkInstanceLive(s.observerDir, inst, now) {
			continue
		}
		if p := sdkBeatPath(s.observerDir, inst); p != "" {
			_ = hostedWithState(s.observerDir, false, func() error {
				if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				return nil
			})
		}
	}
}
