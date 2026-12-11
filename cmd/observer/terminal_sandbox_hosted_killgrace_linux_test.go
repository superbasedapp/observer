//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/termrun"
	"github.com/marmutapp/superbased-observer/internal/termsession"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

// TestHostedTerminalGetsTheTeardownGrace pins the launch: a hosted run's
// terminal (its wrap argv is the hosted helper) gets the helper teardown's
// kill grace; a terminal wrapped by any other sandbox, and an unsandboxed
// one, keep termsession's default (zero in the spec).
func TestHostedTerminalGetsTheTeardownGrace(t *testing.T) {
	withDaemonConfigPath(t, "")
	want, ok := hostedKillGrace([]string{"/o", hostedHostVerb})
	if !ok || want <= termsession.DefaultKillGrace || want > termsession.MaxKillGrace {
		t.Fatalf("hosted kill grace %v (ok %v): not above the default and within the cap", want, ok)
	}
	if want < hostedTeardownPullTimeout+hostedTeardownExportTimeout+hostedTeardownDeleteTimeout {
		t.Fatalf("the grace %v is shorter than the teardown's own deadlines", want)
	}
	for _, tc := range []struct {
		name      string
		sandboxed bool
		wrap      []string
		want      time.Duration
	}{
		{"hosted", true, []string{"/o", hostedHostVerb, "--plan", "/p.json", "--"}, want},
		{"bwrap", true, []string{"/usr/bin/bwrap", "--die-with-parent", "--"}, 0},
		{"unsandboxed", false, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp := &recordingSpawner{}
			mgr := termsession.NewManager(termsession.Options{Spawner: sp, ReapInterval: time.Hour, Now: time.Now})
			t.Cleanup(mgr.Shutdown)
			l := &ptyLauncher{mgr: mgr, binPath: "/observer"}
			if _, err := l.Spawn(termsvc.LaunchRequest{Kind: termrun.KindFresh, Subcommand: "claude", Sandboxed: tc.sandboxed, WrapArgv: tc.wrap}); err != nil {
				t.Fatal(err)
			}
			if got := sp.lastSpec().KillGrace; got != tc.want {
				t.Fatalf("KillGrace = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestHostedSlowTeardownFitsTheGrace is the slow fake provider: a teardown
// whose in-box step answers slowly (3 s here) outlasts the old 2 s grace,
// which cut it off before the delete and left the box billed, and still
// deletes the box. The grace covers the teardown at its own deadlines.
func TestHostedSlowTeardownFitsTheGrace(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a slow teardown")
	}
	old := hostedTeardownExport
	t.Cleanup(func() { hostedTeardownExport = old })
	hostedTeardownExport = func(ctx context.Context, _ *hostedRun) {
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second): // a slow provider
		}
	}
	c := newFakeBoxClient()
	info, err := c.Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := &hostedRun{
		plan: hostedPlanFile{RunID: "run-slowp", ObserverDir: t.TempDir(), Tool: "claude-code", DBExport: true}, t: hostedTerm{out: &out},
		client: c, rec: sandboxremote.Record{RunID: "run-slowp", VendorID: info.ID, State: sandboxremote.StateRunning},
		now: time.Now, start: time.Now(),
	}
	began := time.Now()
	r.teardown(context.Background())
	took := time.Since(began)
	grace, _ := hostedKillGrace([]string{"/o", hostedHostVerb})
	if took <= termsession.DefaultKillGrace || took >= grace {
		t.Fatalf("the slow teardown took %v: want more than the default %v and less than the hosted grace %v", took, termsession.DefaultKillGrace, grace)
	}
	if _, err := c.box(info.ID); err == nil {
		t.Fatalf("the box was not deleted: %q", out.String())
	}
}
