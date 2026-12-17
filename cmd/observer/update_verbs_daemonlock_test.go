//go:build !sbo_omit_org_update

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/diag"
)

// TestLiveDaemonForSkipsSelfAndEmpty pins the two "no daemon" answers of
// liveDaemonFor that need no second process: an empty database path, and a
// lock this very process wrote (a CLI never refuses because of itself).
func TestLiveDaemonForSkipsSelfAndEmpty(t *testing.T) {
	if _, ok := liveDaemonFor(""); ok {
		t.Fatal("an empty database path must answer no daemon")
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "observer.db")
	if _, err := diag.WriteLock(dir, diag.LockInfo{PID: os.Getpid(), StartedAt: time.Now().UTC(), DBPath: dbPath}); err != nil {
		t.Fatal(err)
	}
	if _, ok := liveDaemonFor(dbPath); ok {
		t.Fatal("this process's own lock must not count as a running daemon")
	}
}

// TestUpdateUnderDaemonRefusalNamesCauseAndFix pins REVIEW-4 P4-09: the
// refusal names the daemon, the cause and a fix, and never offers the
// daemon's own update loop for a rollback. For an apply, what it says about
// that loop depends on whether the loop runs (headless phase 0: the lock's
// UpdateLoop) and whether it applies ([update].auto_apply): a daemon that
// runs no loop is never said to apply the update itself.
func TestUpdateUnderDaemonRefusalNamesCauseAndFix(t *testing.T) {
	db := filepath.Join(t.TempDir(), "observer.db")
	on := updateLoopView{AutoApply: true, Why: "on - set explicitly by [update].auto_apply in this node's config"}
	off := updateLoopView{Why: "off - the default for a BYO node; set [update].auto_apply = true to make this node zero-touch"}
	for _, tc := range []struct {
		name     string
		loopRuns bool
		rollback bool
		loop     updateLoopView
		want     []string
		notWant  []string
	}{
		{
			name: "apply, loop runs, auto-apply on", loopRuns: true, loop: on,
			want:    []string{"observer update apply refused", "pid 4242", "swap the binary", "observer service stop", "observer-4242.lock", "let the daemon apply it itself", "checks every 10 minutes", "[update].auto_apply: on - set explicitly"},
			notWant: []string{"runs no update loop", "applies nothing now"},
		},
		{
			name: "apply, loop runs, auto-apply off", loopRuns: true, loop: off,
			want:    []string{"observer update apply refused", "applies nothing now", "[update].auto_apply: off - the default for a BYO node", "`observer restart`", "observer service stop"},
			notWant: []string{"runs no update loop", "checks every 10 minutes"},
		},
		{
			name: "apply, no loop (an older or update-off daemon)", loop: on,
			want:    []string{"observer update apply refused", "runs no update loop, so it will not apply the update itself", "observer service stop"},
			notWant: []string{"let the daemon apply it itself", "checks every 10 minutes"},
		},
		{
			name: "rollback", loopRuns: true, rollback: true, loop: on,
			want:    []string{"observer update rollback refused", "pid 4242", "database snapshot", "observer service stop"},
			notWant: []string{"auto_apply", "update loop"},
		},
	} {
		lock := diag.LockInfo{PID: 4242, UpdateLoop: tc.loopRuns}
		msg := updateUnderDaemonRefusal(lock, db, "127.0.0.1:8081", tc.rollback, tc.loop)
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: refusal lacks %q:\n%s", tc.name, w, msg)
			}
		}
		for _, nw := range tc.notWant {
			if strings.Contains(msg, nw) {
				t.Errorf("%s: refusal must not say %q:\n%s", tc.name, nw, msg)
			}
		}
	}
}
