//go:build !sbo_omit_org_update

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/firstrunstate"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/update"
)

// TestHeadlessStartRunsTheUpdateRuntime drives the REAL `observer start
// --no-dashboard` wiring with no attach socket (the headless daemon of
// deploy/observer-gateway and deploy/observer-devnode, which before headless
// phase 0 opened no handle of its own) and asserts that it runs what used to
// run only beside a dashboard: the boot recovery settles a state left
// `applying` with no parent watching, the update posture is published, and
// the first-run install kind is recorded.
func TestHeadlessStartRunsTheUpdateRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("drives a real observer start (full tier); daemon_upkeep_test.go covers the pieces")
	}
	requireActiveAdapters(t, "claude-code")
	requireAdapter(t, "claude-code")
	withVersion(t, "9.9.9")
	t.Setenv(handshakeNonceEnv, "")
	isolateSupervisionEnv(t)
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

	dbPath := filepath.Join(dir, ".observer", "observer.db")
	cfgPath := filepath.Join(dir, ".observer", "config.toml")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	port, err := freeTCPPort()
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	cfg := config.Default()
	cfg.Observer.DBPath = dbPath
	cfg.Observer.LogLevel = "error"
	cfg.Observer.Watch.EnabledAdapters = []string{"claude-code"}
	cfg.Observer.Hooks.AutoRegister = false
	cfg.Proxy.Port = port
	cfg.Terminal.Attach.Enabled = false
	cfg.Update.Enabled = true
	if err := config.WriteToml(cfgPath, cfg); err != nil {
		t.Fatalf("WriteToml: %v", err)
	}

	// A node that was killed mid-apply after its parent exited: the state
	// says applying, the running binary is the target, nobody is watching.
	ctx := context.Background()
	pre, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("preseed: %v", err)
	}
	st := store.New(pre)
	row, err := st.LoadUpdateState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	row.State = update.StateApplying
	row.TargetVersion = "v9.9.9"
	if err := st.SaveUpdateState(ctx, row); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	startCmd := newStartCmd()
	cleanupInProcessDaemon(t)
	startCmd.SetArgs([]string{"--no-dashboard", "--no-open", "--config", cfgPath})
	out := &syncBuffer{}
	startCmd.SetOut(out)
	startCmd.SetErr(out)
	done := make(chan error, 1)
	go func() { done <- startCmd.ExecuteContext(runCtx) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(daemonShutdownBound):
			t.Errorf("observer start still running %v after the stop", daemonShutdownBound)
		}
	}

	check, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		stop()
		t.Fatal(err)
	}
	defer func() { _ = check.Close() }()
	cst := store.New(check)
	var state update.State
	var posture bool
	var install firstrunstate.Install
	deadline := time.Now().Add(60 * time.Second)
	for {
		if r, lerr := cst.LoadUpdateState(ctx); lerr == nil {
			state = r.State
		}
		if p, perr := cst.SelectUpdatePosture(ctx); perr == nil && p != nil {
			posture = true
		}
		install = firstrunstate.New(firstrunstate.Path(dbPath)).Load().Install
		if state == update.StateApplied && posture && install != firstrunstate.InstallUnknown {
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("headless start: state=%s posture=%v install=%q, want applied/true/recorded; output:\n%s", state, posture, install, out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "dashboard disabled via --no-dashboard") {
		t.Errorf("the daemon did not start headless; output:\n%s", out.String())
	}
	// The lock says so, which is what `observer update apply` reads to tell
	// a headless user truthfully whether the daemon applies an update itself,
	// and says it serves no dashboard.
	locks, err := diag.LiveLocks(filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("LiveLocks: %v", err)
	}
	found := false
	for _, l := range locks {
		if l.PID == os.Getpid() {
			found = true
			if !l.UpdateLoop {
				t.Errorf("the headless daemon's lock does not record its update loop: %+v", l)
			}
			// The VS Code extension reads this to show "this daemon serves
			// no dashboard" instead of a dead panel.
			if !l.NoDashboard {
				t.Errorf("the headless daemon's lock does not say it serves no dashboard: %+v", l)
			}
		}
	}
	if !found {
		t.Errorf("no lock for this daemon among %+v", locks)
	}
	stop()
}
