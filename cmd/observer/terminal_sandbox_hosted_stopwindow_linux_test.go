//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// TestHostedStopWindowFitsTheUnit pins the stop window's budget inside the
// shipped systemd unit's TimeoutStopSec, with room for the daemon's own
// stop around it, and the pulls' cut before the delete's end.
func TestHostedStopWindowFitsTheUnit(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "deploy", "supervisor", "observer.service"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var window time.Duration
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "TimeoutStopSec="); ok {
			if window, err = time.ParseDuration(v); err != nil {
				t.Fatalf("TimeoutStopSec=%s: %v", v, err)
			}
		}
	}
	if window == 0 {
		t.Fatal("the unit sets no TimeoutStopSec")
	}
	const daemonSlack = 15 * time.Second
	if hostedStopDeleteBy+daemonSlack > window {
		t.Errorf("the delete ends %v after the stop request, which with %v for the daemon's own stop is past the unit's %v", hostedStopDeleteBy, daemonSlack, window)
	}
	if hostedStopPreDelete >= hostedStopDeleteBy {
		t.Errorf("the pulls are cut at %v, not before the delete's end at %v", hostedStopPreDelete, hostedStopDeleteBy)
	}
	if full := hostedTeardownPullTimeout + hostedTeardownExportTimeout + hostedTeardownDeleteTimeout; full <= window {
		t.Logf("the full teardown (%v) fits the window (%v) on its own", full, window)
	}
}

// stubStopWindow shortens the stop window and stands in the daemon's stop
// mark (stopping says whether the mark is fresh).
func stubStopWindow(t *testing.T, pre, by time.Duration, stopping bool) {
	t.Helper()
	oldPre, oldBy, oldMark := hostedStopPreDelete, hostedStopDeleteBy, hostedDaemonStopping
	t.Cleanup(func() { hostedStopPreDelete, hostedStopDeleteBy, hostedDaemonStopping = oldPre, oldBy, oldMark })
	hostedStopPreDelete, hostedStopDeleteBy = pre, by
	hostedDaemonStopping = func(string, time.Time, time.Duration) bool { return stopping }
}

// stopWindowDiff is the staged diff the stop-window teardown test's box
// answers.
const stopWindowDiff = "diff --git a/f b/f\n"

// stopWindowClient is the vendor of the stop-window teardown test: the box
// answers its staged diff, a slow transcript listing (slowPull) or a slow
// staged diff (slowDiff) answers only when its context ends, and, like a
// real vendor call, no exec starts on a context that already ended.
type stopWindowClient struct {
	*fakeBoxClient
	slowPull, slowDiff bool
}

func (s stopWindowClient) Exec(ctx context.Context, id string, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	argv := strings.Join(spec.Argv, " ")
	isDiff := strings.Contains(argv, " "+sandbox.GuestStagedDiff+" ")
	if (s.slowPull && len(spec.Argv) > 0 && spec.Argv[0] == "find") || (s.slowDiff && isDiff) {
		<-ctx.Done()
		return nil, context.Cause(ctx)
	}
	if isDiff {
		s.record("exec " + argv)
		return newFakeProcess(stopWindowDiff, 0), nil
	}
	return s.fakeBoxClient.Exec(ctx, id, spec)
}

// TestHostedStopWindowBoundsTheTeardown: a stop the daemon's own stop sent
// (its mark fresh) cuts the pulls and the export hostedStopPreDelete after
// the stop request, says so, and still deletes the box; a terminal closed
// from the dashboard, or a run with no stop at all, keeps the export's own
// deadline. The staged diff is saved before the transcript pulls (round 4,
// item 1), so a pull longer than the window leaves the diff saved, and a
// diff the window cut is named in the cut-short line.
func TestHostedStopWindowBoundsTheTeardown(t *testing.T) {
	// The rows that stop before the teardown need the staged diff (a few
	// fake execs and file writes) done inside pre, so pre leaves room for a
	// loaded machine under -race.
	const pre, exportTimeout = 500 * time.Millisecond, 2500 * time.Millisecond
	for _, tc := range []struct {
		name     string
		clock    bool          // the terminal records its stop request
		stopAt   time.Duration // after the teardown starts (negative: before)
		stopping bool          // the daemon's stop mark is fresh
		slowPull bool          // the transcript listing answers only when cut
		slowDiff bool          // the staged diff answers only when cut
		wantCut  bool
	}{
		{name: "a daemon stop before the teardown", clock: true, stopAt: -10 * time.Millisecond, stopping: true, wantCut: true},
		{name: "a daemon stop during the export", clock: true, stopAt: 100 * time.Millisecond, stopping: true, wantCut: true},
		{name: "a slow pull under a daemon stop", clock: true, stopAt: -10 * time.Millisecond, stopping: true, slowPull: true, wantCut: true},
		{name: "a slow staged diff under a daemon stop", clock: true, stopAt: -10 * time.Millisecond, stopping: true, slowDiff: true, wantCut: true},
		{name: "a terminal closed from the dashboard", clock: true, stopAt: -10 * time.Millisecond, stopping: false, wantCut: false},
		{name: "no stop request known", clock: false, stopping: true, wantCut: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubStopWindow(t, pre, 5*time.Second, tc.stopping)
			oldExport, oldE := hostedTeardownExport, hostedTeardownExportTimeout
			t.Cleanup(func() { hostedTeardownExport, hostedTeardownExportTimeout = oldExport, oldE })
			hostedTeardownExportTimeout = exportTimeout
			var cause error
			hostedTeardownExport = func(ctx context.Context, _ *hostedRun) {
				<-ctx.Done()
				cause = context.Cause(ctx)
			}
			c := newFakeBoxClient()
			info, err := c.Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			obs := t.TempDir()
			r := &hostedRun{
				plan: hostedPlanFile{RunID: "run-stopw", ObserverDir: obs, Tool: "claude-code", DBExport: true, ToolStateRel: []string{".claude/projects"}}, t: hostedTerm{out: &out},
				client: stopWindowClient{fakeBoxClient: c, slowPull: tc.slowPull, slowDiff: tc.slowDiff},
				rec:    sandboxremote.Record{RunID: "run-stopw", VendorID: info.ID, State: sandboxremote.StateRunning},
				now:    time.Now, start: time.Now(),
			}
			began := time.Now()
			if tc.clock {
				r.t.stop = newHostedStopClock()
				if tc.stopAt < 0 {
					r.t.stop.mark(began.Add(tc.stopAt))
				} else {
					time.AfterFunc(tc.stopAt, func() { r.t.stop.mark(time.Now()) })
				}
			}
			r.teardown(context.Background())
			took := time.Since(began)
			said := strings.Contains(out.String(), "daemon is stopping")
			saidDiff := strings.Contains(out.String(), "the staged diff and the transcript pull were cut short")
			if tc.wantCut {
				if !errors.Is(cause, errHostedStopWindow) {
					t.Errorf("the export ended with %v, want the stop window's cut", cause)
				}
				if limit := tc.stopAt + pre + time.Second; took >= limit || took >= exportTimeout {
					t.Errorf("the teardown took %v: want the export cut %v after the stop request", took, pre)
				}
				if !said {
					t.Errorf("the terminal does not say the pull was cut: %q", out.String())
				}
			} else {
				if !errors.Is(cause, context.DeadlineExceeded) {
					t.Errorf("the export ended with %v, want its own deadline", cause)
				}
				if took < exportTimeout {
					t.Errorf("the teardown took %v: the export lost part of its %v", took, exportTimeout)
				}
				if said {
					t.Errorf("the terminal says the daemon is stopping: %q", out.String())
				}
			}
			if saidDiff != tc.slowDiff {
				t.Errorf("the cut-short line names the staged diff: %v, want %v: %q", saidDiff, tc.slowDiff, out.String())
			}
			diff, derr := os.ReadFile(filepath.Join(hostedReturnsDir(obs), "run-stopw.diff"))
			if tc.slowDiff {
				if derr == nil || r.rec.DiffError == "" {
					t.Errorf("a diff the window cut reads as saved (%v, record %q)", derr, r.rec.DiffError)
				}
				if !strings.HasPrefix(r.rec.DiffError, "cut by the daemon's stop window: ") {
					t.Errorf("the saved reason does not name the stop window: %q", r.rec.DiffError)
				}
			} else if derr != nil || string(diff) != stopWindowDiff || r.rec.DiffError != "" {
				t.Errorf("the staged diff was not saved before the box went: %v %q (record %q): %q", derr, diff, r.rec.DiffError, out.String())
			}
			if _, err := c.box(info.ID); err == nil {
				t.Fatalf("the box was not deleted: %q", out.String())
			}
		})
	}
}

// slowDeleteClient is a vendor whose delete answers only when its context
// ends (a slow or hung provider).
type slowDeleteClient struct{ *fakeBoxClient }

func (s slowDeleteClient) Delete(ctx context.Context, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

// TestHostedStopWindowBoundsTheDelete: under a daemon stop, a delete that
// does not answer ends hostedStopDeleteBy after the stop request, not at
// its own 2 min deadline; the delete is reported failed and the box stays
// listed. A dashboard close keeps the delete's own deadline.
func TestHostedStopWindowBoundsTheDelete(t *testing.T) {
	const by = 400 * time.Millisecond
	for _, stopping := range []bool{true, false} {
		t.Run(map[bool]string{true: "daemon stop", false: "dashboard close"}[stopping], func(t *testing.T) {
			stubStopWindow(t, 100*time.Millisecond, by, stopping)
			oldDel := hostedTeardownDeleteTimeout
			t.Cleanup(func() { hostedTeardownDeleteTimeout = oldDel })
			hostedTeardownDeleteTimeout = 3 * time.Second
			fc := newFakeBoxClient()
			info, err := fc.Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			obs := t.TempDir()
			r := &hostedRun{
				plan: hostedPlanFile{RunID: "run-stopd", ObserverDir: obs, Tool: "claude-code"}, t: hostedTerm{out: &out, stop: newHostedStopClock()},
				client: slowDeleteClient{fc}, rec: sandboxremote.Record{RunID: "run-stopd", VendorID: info.ID, State: sandboxremote.StateRunning},
				now: time.Now, start: time.Now(),
			}
			began := time.Now()
			r.t.stop.mark(began)
			r.teardown(context.Background())
			took := time.Since(began)
			if stopping && took >= by+time.Second {
				t.Errorf("the delete ended %v after the stop request, want about %v", took, by)
			}
			if !stopping && took < hostedTeardownDeleteTimeout {
				t.Errorf("the delete ended after %v, before its own %v", took, hostedTeardownDeleteTimeout)
			}
			if r.rec.State == sandboxremote.StateGone || r.rec.LastError == "" {
				t.Errorf("the record is %q (%q), want the delete reported failed", r.rec.State, r.rec.LastError)
			}
			if !strings.Contains(out.String(), "could not be deleted") {
				t.Errorf("the terminal does not report the failed delete: %q", out.String())
			}
			if len(hostedLoadRecords(obs)) != 1 {
				t.Error("the box's record is not kept listed")
			}
		})
	}
}

// TestHostedStopMark: the daemon leaves its stop mark only where a hosted
// run is recorded, the mark says whether the daemon runs under systemd, and
// a stop request reads it as fresh only within hostedStopMarkFresh after it
// (round 4: 15 s, not the exit mark's 60 s) or hostedStopMarkSkew before.
func TestHostedStopMark(t *testing.T) {
	obs := t.TempDir()
	now := time.Now()
	if hostedMarkDaemonStoppingIn(obs, now, true) {
		t.Fatal("a stop mark was written with no hosted run")
	}
	if _, err := os.Stat(hostedStopMarkPath(obs)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the mark file exists with no hosted run: %v", err)
	}
	if fresh, _ := hostedReadStopMark(obs, now); fresh {
		t.Fatal("no mark reads as a daemon stop")
	}
	if err := hostedSaveRecord(obs, sandboxremote.Record{RunID: "run-mark", VendorID: "box1", State: sandboxremote.StateRunning}); err != nil {
		t.Fatal(err)
	}
	if hostedStopMarkFresh >= hostedExitMarkFresh || hostedStopMarkFresh < 10*time.Second || hostedStopMarkFresh > 20*time.Second {
		t.Errorf("the stop mark is fresh for %v: want 10 s to 20 s, under the exit mark's %v", hostedStopMarkFresh, hostedExitMarkFresh)
	}
	for _, systemd := range []bool{true, false} {
		if !hostedMarkDaemonStoppingIn(obs, now, systemd) {
			t.Fatal("no stop mark was written with a hosted run recorded")
		}
		for _, tc := range []struct {
			at   time.Duration
			want bool
		}{
			{at: 0, want: true},
			{at: 2 * time.Second, want: true},
			{at: hostedStopMarkFresh, want: true},
			{at: hostedStopMarkFresh + time.Second, want: false},
			{at: hostedExitMarkFresh, want: false},
			{at: -hostedStopMarkSkew, want: true},
			{at: -hostedStopMarkSkew - time.Second, want: false},
		} {
			fresh, sd := hostedReadStopMark(obs, now.Add(tc.at))
			if fresh != tc.want {
				t.Errorf("a stop request %v after the mark: fresh %v, want %v", tc.at, fresh, tc.want)
			}
			if fresh && sd != systemd {
				t.Errorf("a mark written with systemd %v reads %v", systemd, sd)
			}
		}
	}
}

// TestHostedDaemonUnderSystemd: the mark's systemd field is INVOCATION_ID
// in the daemon's own environment, and the registered marker writes it.
func TestHostedDaemonUnderSystemd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	obs, err := hostedObserverDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := hostedSaveRecord(obs, sandboxremote.Record{RunID: "run-sd", VendorID: "box1", State: sandboxremote.StateRunning}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env  string
		want bool
	}{{env: "0f1e2d3c4b5a69788796a5b4c3d2e1f0", want: true}, {env: "", want: false}} {
		t.Setenv("INVOCATION_ID", tc.env)
		if got := hostedDaemonUnderSystemd(); got != tc.want {
			t.Errorf("INVOCATION_ID %q: under systemd %v, want %v", tc.env, got, tc.want)
		}
		hostedMarkDaemonStopping()
		fresh, sd := hostedReadStopMark(obs, time.Now())
		if !fresh || sd != tc.want {
			t.Errorf("INVOCATION_ID %q: the mark reads fresh %v systemd %v, want systemd %v", tc.env, fresh, sd, tc.want)
		}
	}
}

// TestHostedStopBoundsOnlyAStop: an in-place restart (the dashboard's
// Restart now re-executes the daemon in the same unit) never bounds the
// teardowns, under systemd or not; only a systemd stop does.
func TestHostedStopBoundsOnlyAStop(t *testing.T) {
	for _, tc := range []struct {
		systemd, restarting, want bool
	}{
		{systemd: true, restarting: false, want: true},
		{systemd: true, restarting: true, want: false},
		{systemd: false, restarting: false, want: false},
		{systemd: false, restarting: true, want: false},
	} {
		if got := hostedStopBoundsTeardown(tc.systemd, tc.restarting); got != tc.want {
			t.Errorf("systemd %v, restarting %v: bounds %v, want %v", tc.systemd, tc.restarting, got, tc.want)
		}
	}

	// The registered marker reads the restart flag: a restart under
	// systemd writes a mark that bounds nothing.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("INVOCATION_ID", "0f1e2d3c4b5a69788796a5b4c3d2e1f0")
	obs, err := hostedObserverDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := hostedSaveRecord(obs, sandboxremote.Record{RunID: "run-rs", VendorID: "box1", State: sandboxremote.StateRunning}); err != nil {
		t.Fatal(err)
	}
	was := restartRequested.Load()
	restartRequested.Store(true)
	t.Cleanup(func() { restartRequested.Store(was) })
	hostedMarkDaemonStopping()
	if fresh, sd := hostedReadStopMark(obs, time.Now()); !fresh || sd {
		t.Errorf("a restart under systemd: the mark reads fresh %v systemd %v, want a fresh mark that bounds nothing", fresh, sd)
	}
}

// stopWindowRun is a run with a recorded stop request at `at`, for the
// verdict tests (no box: only its bounds are used).
func stopWindowRun(obs string, at time.Time) *hostedRun {
	r := &hostedRun{plan: hostedPlanFile{RunID: "run-v", ObserverDir: obs}, t: hostedTerm{stop: newHostedStopClock()}, now: time.Now}
	r.t.stop.mark(at)
	return r
}

// boundCut reports whether ctx was cut by the stop window within wait.
func boundCut(ctx context.Context, wait time.Duration) bool {
	select {
	case <-ctx.Done():
		return errors.Is(context.Cause(ctx), errHostedStopWindow)
	case <-time.After(wait):
		return false
	}
}

// TestHostedStopWindowOnlyUnderSystemd (lead ruling 2026-12-08): a fresh
// stop mark bounds the teardown only when the daemon that wrote it ran as
// the systemd unit; a daemon stopped without a service manager keeps the
// teardown's full deadlines, decided at once (no wait for another mark).
func TestHostedStopWindowOnlyUnderSystemd(t *testing.T) {
	oldWait := hostedStopMarkWait
	t.Cleanup(func() { hostedStopMarkWait = oldWait })
	hostedStopMarkWait = 2 * time.Second
	const exportTimeout = 800 * time.Millisecond
	for _, systemd := range []bool{true, false} {
		t.Run(map[bool]string{true: "systemd", false: "no service manager"}[systemd], func(t *testing.T) {
			oldPre, oldBy, oldExport, oldE := hostedStopPreDelete, hostedStopDeleteBy, hostedTeardownExport, hostedTeardownExportTimeout
			t.Cleanup(func() {
				hostedStopPreDelete, hostedStopDeleteBy, hostedTeardownExport, hostedTeardownExportTimeout = oldPre, oldBy, oldExport, oldE
			})
			hostedStopPreDelete, hostedStopDeleteBy, hostedTeardownExportTimeout = 150*time.Millisecond, 5*time.Second, exportTimeout
			var cause error
			hostedTeardownExport = func(ctx context.Context, _ *hostedRun) {
				<-ctx.Done()
				cause = context.Cause(ctx)
			}
			obs := t.TempDir()
			c := newFakeBoxClient()
			info, err := c.Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600})
			if err != nil {
				t.Fatal(err)
			}
			rec := sandboxremote.Record{RunID: "run-sd", VendorID: info.ID, State: sandboxremote.StateRunning}
			if err := hostedSaveRecord(obs, rec); err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			if !hostedMarkDaemonStoppingIn(obs, began, systemd) {
				t.Fatal("no stop mark")
			}
			var out bytes.Buffer
			r := &hostedRun{
				plan: hostedPlanFile{RunID: "run-sd", ObserverDir: obs, Tool: "claude-code", DBExport: true}, t: hostedTerm{out: &out, stop: newHostedStopClock()},
				client: c, rec: rec, now: time.Now, start: time.Now(),
			}
			r.t.stop.mark(began)
			r.teardown(context.Background())
			took := time.Since(began)
			if systemd {
				if !errors.Is(cause, errHostedStopWindow) || took >= exportTimeout {
					t.Errorf("under systemd the export ended with %v after %v, want the stop window's cut", cause, took)
				}
			} else {
				if !errors.Is(cause, context.DeadlineExceeded) || took < exportTimeout {
					t.Errorf("with no service manager the export ended with %v after %v, want its own %v", cause, took, exportTimeout)
				}
				if strings.Contains(out.String(), "daemon is stopping") {
					t.Errorf("the terminal says the daemon is stopping: %q", out.String())
				}
				// The fresh mark is the daemon's answer: no wait for another.
				t0 := time.Now()
				if hostedDaemonStopping(obs, began, hostedStopMarkWait) {
					t.Error("a mark without systemd reads as a bounding stop")
				}
				if waited := time.Since(t0); waited >= hostedStopMarkWait/2 {
					t.Errorf("the verdict waited %v on a fresh mark", waited)
				}
			}
		})
	}
}

// TestHostedStopMarkClearedAtStart (round 4, item 2): the next daemon's
// start removes the previous daemon's stop mark, so a terminal of the new
// daemon closed from its dashboard within the mark's freshness is not
// bounded.
func TestHostedStopMarkClearedAtStart(t *testing.T) {
	want := reflect.ValueOf(hostedClearStopMarkAtStart).Pointer()
	var found bool
	for _, f := range startNotes {
		if f != nil && reflect.ValueOf(f).Pointer() == want {
			found = true
		}
	}
	if !found {
		t.Fatal("hostedClearStopMarkAtStart is not one of the start hooks")
	}
	oldWait := hostedStopMarkWait
	t.Cleanup(func() { hostedStopMarkWait = oldWait })
	hostedStopMarkWait = 100 * time.Millisecond

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	obs, err := hostedObserverDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := hostedSaveRecord(obs, sandboxremote.Record{RunID: "run-old", VendorID: "box1", State: sandboxremote.StateRunning}); err != nil {
		t.Fatal(err)
	}
	stoppedAt := time.Now()
	if !hostedMarkDaemonStoppingIn(obs, stoppedAt, true) {
		t.Fatal("no stop mark")
	}
	var note bytes.Buffer
	hostedClearStopMarkAtStart(&note)
	if note.Len() != 0 {
		t.Errorf("the start hook printed %q", note.String())
	}
	if _, err := os.Stat(hostedStopMarkPath(obs)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the previous daemon's mark is still there: %v", err)
	}
	hostedClearStopMarkAtStart(&note) // no mark: nothing to do
	r := stopWindowRun(obs, stoppedAt.Add(time.Second))
	ctx, release := r.stopBound(context.Background(), 50*time.Millisecond)
	defer release()
	if boundCut(ctx, hostedStopMarkWait+400*time.Millisecond) {
		t.Fatal("a dashboard close of the next daemon's run was bounded by the previous daemon's stop")
	}
}

// TestHostedStopVerdictIsDecidedOnce (round 4, item 2): a run decides once
// whether its stop was the daemon's, and both bounds use that answer: a
// mark written, or removed, between the pulls' bound and the delete's bound
// changes neither. A mark written just after the stop request (a unit that
// signals the whole control group at once) is waited for.
func TestHostedStopVerdictIsDecidedOnce(t *testing.T) {
	oldWait := hostedStopMarkWait
	t.Cleanup(func() { hostedStopMarkWait = oldWait })
	hostedStopMarkWait = 300 * time.Millisecond
	const d = 50 * time.Millisecond
	setup := func(t *testing.T) string {
		obs := t.TempDir()
		if err := hostedSaveRecord(obs, sandboxremote.Record{RunID: "run-v", VendorID: "box1", State: sandboxremote.StateRunning}); err != nil {
			t.Fatal(err)
		}
		return obs
	}

	t.Run("a mark written between the bounds", func(t *testing.T) {
		obs := setup(t)
		at := time.Now()
		r := stopWindowRun(obs, at)
		pre, endPre := r.stopBound(context.Background(), d)
		if r.stopDecider()(at) {
			t.Fatal("no mark, yet the run's stop reads as the daemon's")
		}
		if boundCut(pre, 200*time.Millisecond) {
			t.Fatal("the pulls' bound cut with no mark")
		}
		endPre()
		if !hostedMarkDaemonStoppingIn(obs, at.Add(10*time.Millisecond), true) {
			t.Fatal("no stop mark")
		}
		del, endDel := r.stopBound(context.Background(), d)
		defer endDel()
		if boundCut(del, 400*time.Millisecond) {
			t.Fatal("the delete's bound read the mark written after the run's verdict")
		}
	})

	t.Run("a mark removed between the bounds", func(t *testing.T) {
		obs := setup(t)
		at := time.Now()
		if !hostedMarkDaemonStoppingIn(obs, at, true) {
			t.Fatal("no stop mark")
		}
		r := stopWindowRun(obs, at)
		pre, endPre := r.stopBound(context.Background(), d)
		if !boundCut(pre, time.Second) {
			t.Fatal("the pulls' bound did not cut under a fresh mark")
		}
		endPre()
		hostedClearStopMark(obs)
		del, endDel := r.stopBound(context.Background(), d)
		defer endDel()
		if !boundCut(del, time.Second) {
			t.Fatal("the delete's bound lost the run's verdict when the mark went")
		}
	})

	t.Run("a mark written just after the stop", func(t *testing.T) {
		// A long wait costs nothing when the test passes (the read returns
		// as soon as the mark is there) and leaves room for a late timer
		// on a loaded machine.
		hostedStopMarkWait = 2 * time.Second
		obs := setup(t)
		at := time.Now()
		r := stopWindowRun(obs, at)
		time.AfterFunc(100*time.Millisecond, func() { hostedMarkDaemonStoppingIn(obs, time.Now(), true) })
		pre, endPre := r.stopBound(context.Background(), d)
		defer endPre()
		if !boundCut(pre, 3*time.Second) {
			t.Fatal("a mark written 100 ms after the stop request was not waited for")
		}
	})
}

// TestHostedStopMarkerIsRegistered: the daemon's stop runs the stop mark.
func TestHostedStopMarkerIsRegistered(t *testing.T) {
	var found bool
	want := reflect.ValueOf(hostedMarkDaemonStopping).Pointer()
	for _, f := range sandboxDaemonExitMarkers {
		if f != nil && reflect.ValueOf(f).Pointer() == want {
			found = true
		}
	}
	if !found {
		t.Fatal("hostedMarkDaemonStopping is not one of the daemon-exit markers")
	}
}

// TestHostedSignalLoopRecordsTheStop: the helper's signal loop records its
// first stop request's time beside the stop it hands the run, and a resize
// is not a stop. It is fed from a channel: realHostedTerm itself ignores
// SIGINT for the whole process, which children started later inherit.
func TestHostedSignalLoopRecordsTheStop(t *testing.T) {
	sigs := make(chan os.Signal, 4)
	quit := make(chan struct{})
	defer close(quit)
	resized := make(chan struct{}, 1)
	stopped := make(chan string, 2)
	clock := newHostedStopClock()
	go hostedSignalLoop(sigs, quit, resized, stopped, clock)

	sigs <- syscall.SIGWINCH
	select {
	case <-resized:
	case <-time.After(5 * time.Second):
		t.Fatal("the resize was not handed on")
	}
	select {
	case <-clock.Seen():
		t.Fatal("a resize was recorded as a stop")
	default:
	}

	before := time.Now()
	sigs <- syscall.SIGHUP
	select {
	case <-clock.Seen():
	case <-time.After(5 * time.Second):
		t.Fatal("the stop request was not recorded")
	}
	if at := clock.At(); at.Before(before) || time.Since(at) > 5*time.Second {
		t.Errorf("the stop was recorded at %v, sent at %v", at, before)
	}
	select {
	case reason := <-stopped:
		if reason != syscall.SIGHUP.String() {
			t.Errorf("the run got the stop %q", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the run was not handed the stop")
	}
	first := clock.At()
	sigs <- syscall.SIGTERM
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the second stop was not handed on")
	}
	if !clock.At().Equal(first) {
		t.Error("a later stop request moved the recorded time")
	}
}
