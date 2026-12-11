//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/relaymux"
)

// keptTestRun is a running SandHold run on a fake box.
func keptTestRun(t *testing.T) (*hostedRun, *fakeBoxClient, *bytes.Buffer) {
	t.Helper()
	obs := t.TempDir()
	c := newFakeBoxClient()
	info, err := c.Create(context.Background(), sandboxremote.BoxSpec{})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := sandboxremote.VendorFor("sandhold")
	var out bytes.Buffer
	r := &hostedRun{
		plan:   hostedPlanFile{RunID: "run-k", Provider: "sandhold", ObserverDir: obs, Root: "/w", Tool: "claude"},
		t:      hostedTerm{in: strings.NewReader(""), out: &out, size: func() (uint16, uint16) { return 24, 80 }},
		now:    time.Now,
		vendor: v, client: c, layout: v.Layout("/w"),
		rec: sandboxremote.Record{RunID: "run-k", Provider: "sandhold", VendorID: info.ID, State: sandboxremote.StateRunning, CreatedAt: time.Now()},
	}
	if err := hostedSaveRecord(obs, r.rec); err != nil {
		t.Fatal(err)
	}
	return r, c, &out
}

// stubKept stands in for the keeper start and the attach.
func stubKept(t *testing.T, start func([]string, []byte) error, attach func(n int, term io.ReadWriteCloser, key []byte) (int, error)) {
	t.Helper()
	ps, pa, pt, pw := hostedKeeperStart, hostedKeptAttach, hostedInRunReattachTries, hostedInRunReattachWait
	t.Cleanup(func() {
		hostedKeeperStart, hostedKeptAttach, hostedInRunReattachTries, hostedInRunReattachWait = ps, pa, pt, pw
	})
	hostedInRunReattachTries, hostedInRunReattachWait = 3, time.Millisecond
	hostedKeeperStart = func(_ context.Context, _ *hostedRun, argv []string, key []byte) error { return start(argv, key) }
	n := 0
	hostedKeptAttach = func(_ context.Context, _ *hostedRun, term io.ReadWriteCloser, key []byte, _ func(*relaymux.Host)) (int, error) {
		n++
		return attach(n, term, key)
	}
}

// TestHostedKeptByExecAttachesAndReattaches pins the detached keeper's home
// side: the keeper is started with the run's own key (kept owner-only at
// home, named in the record's secret files, the record marked for a guest
// attach), the terminal attaches, a cut connection re-attaches (a failed
// try counted, one that reached the agent resets the count), and the
// agent's status ends the run as the agent's own exit.
func TestHostedKeptByExecAttachesAndReattaches(t *testing.T) {
	r, _, out := keptTestRun(t)
	var started []byte
	stubKept(t, func(argv []string, key []byte) error {
		started = key
		if strings.Join(argv, " ") != "claude --x" {
			t.Errorf("the keeper got argv %v", argv)
		}
		return nil
	}, func(n int, term io.ReadWriteCloser, key []byte) (int, error) {
		if !bytes.Equal(key, started) {
			t.Errorf("attach %d got another key", n)
		}
		switch n {
		case 1:
			_, _ = term.Write([]byte("agent-up"))
			return 1, errors.New("websocket closed")
		case 2:
			return sandboxHelperFailCode, nil // the attach did not take
		case 3:
			_, _ = term.Write([]byte("back"))
			return 1, errors.New("websocket closed again")
		}
		_, _ = term.Write([]byte("done"))
		return 3, nil
	})
	code, err := r.runKeptByExec(context.Background(), []string{"claude", "--x"})
	if err != nil || code != 3 || !r.agentExited {
		t.Fatalf("code %d err %v exited %v; out %q", code, err, r.agentExited, out.String())
	}
	key, err := hostedReadKeeperKey(r.plan.ObserverDir, "run-k")
	if err != nil || !bytes.Equal(key, started) || len(key) != 32 {
		t.Fatalf("the kept key %x (%v) is not the keeper's", key, err)
	}
	if r.rec.Extra[sandboxremote.ExtraGuestAttach] != "1" || !slices.Contains(r.rec.SecretFiles, hostedKeeperKeyPath(r.plan.ObserverDir, "run-k")) {
		t.Fatalf("record %+v", r.rec)
	}
	if got := strings.Count(out.String(), "re-attaching this terminal to the kept agent"); got != 3 {
		t.Fatalf("%d re-attach lines in %q", got, out.String())
	}
}

// TestHostedKeptByExecStop pins the stop: a daemon exit that marked the run
// leaves the box held for the next start (no error, keptForReattach), any
// other stop ends the run (an error, so the box is torn down).
func TestHostedKeptByExecStop(t *testing.T) {
	for _, marked := range []bool{true, false} {
		r, _, _ := keptTestRun(t)
		stopped := make(chan string, 1)
		r.t.stopped = stopped
		if marked {
			r.rec.Extra = map[string]string{sandboxremote.ExtraGuestAttach: "1", hostedHelperPIDKey: "4242"}
			_ = hostedSaveRecord(r.plan.ObserverDir, r.rec)
			old := hostedHelperAlive
			hostedHelperAlive = func(pid string) bool { return pid == "4242" }
			got := hostedMarkDaemonExitIn(r.plan.ObserverDir, time.Now())
			hostedHelperAlive = old
			if len(got) != 1 || got[0] != "run-k" {
				t.Fatalf("marked %v", got)
			}
		}
		release := make(chan struct{})
		stubKept(t, func([]string, []byte) error { return nil }, func(int, io.ReadWriteCloser, []byte) (int, error) {
			stopped <- "SIGHUP"
			<-release
			return 1, errors.New("cancelled")
		})
		code, err := r.runKeptByExec(context.Background(), []string{"claude"})
		close(release)
		if code != 129 || (err == nil) != marked || r.keptForReattach != marked {
			t.Fatalf("marked %v: code %d err %v kept %v", marked, code, err, r.keptForReattach)
		}
	}
}

// TestHostedDaemonExitMark pins the mark: only a running run a guest keeper
// holds whose helper is alive is marked; a mark holds its run once, while
// fresh.
func TestHostedDaemonExitMark(t *testing.T) {
	obs := t.TempDir()
	old := hostedHelperAlive
	hostedHelperAlive = func(pid string) bool { return pid == "4242" }
	t.Cleanup(func() { hostedHelperAlive = old })
	recs := []sandboxremote.Record{
		{RunID: "run-a", Provider: "sandhold", VendorID: "b1", State: sandboxremote.StateRunning, Extra: map[string]string{sandboxremote.ExtraGuestAttach: "1", hostedHelperPIDKey: "4242"}},
		{RunID: "run-b", Provider: "sandhold", VendorID: "b2", State: sandboxremote.StateRunning, Extra: map[string]string{hostedHelperPIDKey: "4242"}},
		{RunID: "run-c", Provider: "sandhold", VendorID: "b3", State: sandboxremote.StateRunning, Extra: map[string]string{sandboxremote.ExtraGuestAttach: "1", hostedHelperPIDKey: "1"}},
	}
	for _, rec := range recs {
		if err := hostedSaveRecord(obs, rec); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if got := hostedMarkDaemonExitIn(obs, now); len(got) != 1 || got[0] != "run-a" {
		t.Fatalf("marked %v, want only run-a", got)
	}
	if hostedConsumeDaemonExitMark(obs, "run-b", now) {
		t.Fatal("an unmarked run is held")
	}
	if !hostedConsumeDaemonExitMark(obs, "run-a", now.Add(10*time.Second)) {
		t.Fatal("a fresh mark did not hold its run")
	}
	if hostedConsumeDaemonExitMark(obs, "run-a", now.Add(10*time.Second)) {
		t.Fatal("a mark held its run twice")
	}
	hostedMarkDaemonExitIn(obs, now)
	if hostedConsumeDaemonExitMark(obs, "run-a", now.Add(hostedExitMarkFresh+time.Second)) {
		t.Fatal("a stale mark held its run")
	}
}

// TestHostedAdoptEndsTheRunLikeItsHelper pins the re-adoption's end: it
// reads the run's kept plan, attaches with the kept key, and once the
// agent's status came back runs the run's own teardown (the staged diff
// pulled, then the box deleted and its record and secret files removed);
// an attach that fails leaves the box and the record as they were.
func TestHostedAdoptEndsTheRunLikeItsHelper(t *testing.T) {
	for _, fail := range []bool{false, true} {
		r, c, _ := keptTestRun(t)
		obs := r.plan.ObserverDir
		key := bytes.Repeat([]byte{9}, 32)
		if err := hostedSaveKeeperKey(obs, "run-k", key); err != nil {
			t.Fatal(err)
		}
		r.rec.SecretFiles = append(r.rec.SecretFiles, hostedKeeperKeyPath(obs, "run-k"))
		r.plan.CheckpointMinutes = 60
		r.saveKeptState()
		if err := hostedSaveRecord(obs, r.rec); err != nil {
			t.Fatal(err)
		}
		var execs []string
		c.execs = func(_ *fakeBox, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
			execs = append(execs, strings.Join(spec.Argv, " "))
			return newFakeProcess("", 0), nil
		}
		stubKept(t, func([]string, []byte) error { return nil }, func(_ int, term io.ReadWriteCloser, got []byte) (int, error) {
			if !bytes.Equal(got, key) {
				t.Errorf("the attach got another key")
			}
			if fail {
				return 1, errors.New("the keeper is gone")
			}
			_, _ = term.Write([]byte("bye"))
			return 0, nil
		})
		var out bytes.Buffer
		stops := 0
		err := hostedAdoptAndEndLinux(context.Background(), hostedAdoptment{
			observerDir: obs, rec: r.rec, v: r.vendor, c: c, in: strings.NewReader(""), out: &out,
			guest: true, relayNote: "relay", stopRelay: func() { stops++ },
		})
		box, gerr := c.box(r.rec.VendorID)
		_, recErr := hostedFindRecord(obs, "run-k")
		_, keyErr := os.Stat(hostedKeeperKeyPath(obs, "run-k"))
		if fail {
			if err == nil || gerr != nil || box.deleted || recErr != nil || keyErr != nil {
				t.Fatalf("a failed attach: err %v, box %v, record %v, key %v", err, gerr, recErr, keyErr)
			}
			continue
		}
		if err != nil || gerr == nil || recErr == nil || !errors.Is(keyErr, os.ErrNotExist) || stops != 1 {
			t.Fatalf("err %v, box gone %v, record %v, key %v, relay stops %d; out %q", err, gerr, recErr, keyErr, stops, out.String())
		}
		if !strings.Contains(out.String(), "re-adopted run run-k") || !strings.Contains(out.String(), "was deleted") {
			t.Fatalf("out %q", out.String())
		}
		if _, err := os.Stat(hostedKeptStatePath(obs, "run-k")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the kept state outlived the record")
		}
		if len(execs) == 0 {
			t.Fatal("the teardown ran nothing in the box before the delete (no staged diff)")
		}
	}
}

// TestHostedAdoptableStartNote pins the start's offer: a box from an
// earlier run that still holds its agent is named with its re-attach
// command; a SandHold run whose guest reattach is dark, or a box past its
// timeout, is not.
func TestHostedAdoptableStartNote(t *testing.T) {
	if v, _ := sandboxremote.VendorFor("sandhold"); !v.KeeperByExec || v.GuestReattach || hostedGuestReattachOn(v) || hostedRunKeptByExec(v) {
		t.Fatalf("the SandHold row's reattach is not held dark until its live check: %+v", v)
	}
	obs := t.TempDir()
	now := time.Now()
	for _, rec := range []sandboxremote.Record{
		{RunID: "run-e", Provider: sandboxremote.VendorE2B, VendorID: "b1", State: sandboxremote.StateRunning, CreatedAt: now.Add(-time.Minute), Deadline: now.Add(10 * time.Minute)},
		{RunID: "run-s", Provider: "sandhold", VendorID: "b2", State: sandboxremote.StateRunning, CreatedAt: now.Add(-time.Minute), Deadline: now.Add(10 * time.Minute), Extra: map[string]string{sandboxremote.ExtraGuestAttach: "1"}},
		{RunID: "run-x", Provider: sandboxremote.VendorE2B, VendorID: "b3", State: sandboxremote.StateRunning, CreatedAt: now.Add(-time.Hour), Deadline: now.Add(-time.Minute)},
	} {
		if err := hostedSaveRecord(obs, rec); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	hostedAdoptableNotes(obs, &out, now)
	got := out.String()
	if strings.Count(got, "NOTE hosted run") != 1 || !strings.Contains(got, "`observer sandbox hosted adopt run-e`") || !strings.Contains(got, "Re-attach in a terminal") {
		t.Fatalf("notes %q", got)
	}
}
