package secassesssvc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// setupBox answers each request by its method and path, as a fresh copy of an app
// that has no data would.
type setupBox struct{ answers map[string]int }

func (b *setupBox) Mode() string { return "copy" }
func (b *setupBox) ReadyMS() int { return 1 }
func (b *setupBox) Close() error { return nil }
func (b *setupBox) Do(_ context.Context, _ string, req secassess.ReplayRequest) (ReplayBoxAnswer, error) {
	return ReplayBoxAnswer{Status: b.answers[req.Method+" "+req.Path], Body: []byte("{}")}, nil
}

// TestReplayJudgesTheSetupSteps: the replay sends the setup steps, keeps each
// answer and judges it. A setup step the app refused leaves a replayed record
// whose verdict does not show the setup working, and the close refuses it for
// that reason (the attack answering 404 there is not the weakness gone); the
// same replay with the setup answering as logged is offered the close.
func TestReplayJudgesTheSetupSteps(t *testing.T) {
	const run = "00000000000000b1"
	side := NewSideData(t.TempDir())
	plan := secassess.ReplayPlan{
		Finding: "PT-01",
		Setup:   []secassess.ReplayRequest{{Method: "POST", Path: "/api/items", Body: `{"name":"a"}`}},
		Attack:  secassess.ReplayRequest{Method: "GET", Path: "/api/items/1"},
		Control: secassess.ReplayRequest{Method: "GET", Path: "/health"},
		When:    secassess.PTMatch{Status: 200},
		// The log: the setup created the item (201), the control answered 200.
		LogSetup: []int{201}, LogAttack: 200, LogControl: 200,
	}
	replay := func(setup int) secassess.ReplayView {
		t.Helper()
		job, err := NewReplay(side, ReplayInput{Run: Run{ID: run}, Finding: "PT-01", Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		defer job.release()
		if err := job.w.add(secassess.ReplayKindStart, time.Now(), secassess.ReplayStartData{Finding: "PT-01", LogSetup: plan.LogSetup}); err != nil {
			t.Fatal(err)
		}
		// The attack gets a 404 either way: with the setup refused the app has no
		// item, and with the setup done the fix refuses the read.
		box := &setupBox{answers: map[string]int{"POST /api/items": setup, "GET /api/items/1": 404, "GET /health": 200}}
		job.sendAll(context.Background(), &replayRun{j: job, plan: plan, host: "app.test"}, box)
		views := ReadReplays(side, run)
		v := views[len(views)-1]
		if v.State != secassess.ReplayStateReplayed || v.Verdict == nil || v.SetupCount != 1 {
			t.Fatalf("replay %+v verdict %+v", v, v.Verdict)
		}
		return v
	}
	closeOf := func(v secassess.ReplayView) secassess.CloseDecision {
		return secassess.DecideClose(secassess.CloseFacts{
			Audit: secassess.AuditNoChange, Tracked: true, Status: "open", ReplayAfterSighting: true, Latest: &v,
		})
	}

	refused := replay(400)
	if refused.Verdict.SetupWorks || refused.Verdict.AttackHeld || !refused.Verdict.AttackAnswered || !refused.Verdict.ControlWorks {
		t.Fatalf("verdict %+v: want setup not working, attack not held and answered, control working", refused.Verdict)
	}
	if len(refused.Verdict.Differs) == 0 || !strings.Contains(refused.Verdict.Differs[0], "Setup step 1 (POST /api/items) was answered 201 in the log and 400 in the replay") {
		t.Errorf("differs %q does not name the setup step", refused.Verdict.Differs)
	}
	if d := closeOf(refused); d.Allowed || d.Code != secassess.CloseSetupFailed {
		t.Fatalf("close decision %+v, want refused as %s", d, secassess.CloseSetupFailed)
	}

	worked := replay(201)
	if !worked.Verdict.SetupWorks || len(worked.Verdict.Differs) != 1 {
		t.Fatalf("verdict %+v: want setup working (the only difference is the attack's 404)", worked.Verdict)
	}
	if d := closeOf(worked); !d.Allowed {
		t.Fatalf("close decision %+v, want offered when the setup answered as logged", d)
	}
}
