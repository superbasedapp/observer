package orgclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/pushsched"
)

// kickfloor_test.go pins the daemon CPU lane's cadence rules (2026-12-02):
// no kick source can run a loop faster than its floor, and a policy version
// the node already saw, or one of a family it declines, never kicks a fetch.

// TestPolicyKickRules walks the push-ack nudge table with an accept list
// installed (what PolicyResourcePollLoopLive does).
func TestPolicyKickRules(t *testing.T) {
	cases := []struct {
		name      string
		acks      []string
		wantKicks []bool
	}{
		{
			"a declined family's advance does not kick",
			[]string{`{"policy_versions":{"admission.input":7}}`, `{"policy_versions":{"admission.input":8}}`},
			[]bool{false, false},
		},
		{
			"the same declined version on every ack never kicks",
			[]string{`{"policy_versions":{"admission.input":8}}`, `{"policy_versions":{"admission.input":8}}`, `{"policy_versions":{"admission.input":8}}`},
			[]bool{false, false, false},
		},
		{
			"an accepted family's advance kicks once",
			[]string{`{"policy_versions":{"node.governance":1}}`, `{"policy_versions":{"node.governance":2}}`, `{"policy_versions":{"node.governance":2}}`},
			[]bool{false, true, false},
		},
		{
			"a mixed advance kicks for the accepted family",
			[]string{`{"policy_versions":{"node.governance":1,"admission.input":1}}`, `{"policy_versions":{"node.governance":2,"admission.input":2}}`},
			[]bool{false, true},
		},
		{
			"a newly appearing declined family does not kick",
			[]string{`{"policy_versions":{"node.governance":1}}`, `{"policy_versions":{"node.governance":1,"admission.input":1}}`},
			[]bool{false, false},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := New(config.OrgClientConfig{}, nil, nil, "test", nil, nil)
			accepted := func() []string { return []string{"node.governance"} }
			c.policyKickFamilies.Store(&accepted)
			for i, ack := range tc.acks {
				c.maybeKickPolicyResourceFetch([]byte(ack))
				got := false
				select {
				case <-c.policyResourceKick:
					got = true
				default:
				}
				if got != tc.wantKicks[i] {
					t.Fatalf("ack %d %s: kicked=%v, want %v", i, ack, got, tc.wantKicks[i])
				}
			}
		})
	}
}

// TestRunLoopKickNeverBelowFloor kicks a kicked loop every second for two
// minutes: the cycles stay at least loopKickFloor apart.
func TestRunLoopKickNeverBelowFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(config.OrgClientConfig{}, nil, nil, "test", nil, quietLogger())
		kick := make(chan struct{}, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for i := 0; i < 120; i++ {
				time.Sleep(time.Second)
				select {
				case kick <- struct{}{}:
				default:
				}
			}
			time.Sleep(time.Second)
			cancel()
		}()
		var at []time.Time
		err := c.runLoopKick(ctx, time.Hour, kick, func(context.Context) error {
			at = append(at, time.Now())
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("runLoopKick = %v", err)
		}
		if len(at) < 2 {
			t.Fatalf("cycles = %d, want the kicks to run several", len(at))
		}
		for i := 1; i < len(at); i++ {
			if gap := at[i].Sub(at[i-1]); gap < loopKickFloor {
				t.Fatalf("cycle %d ran %v after the previous one, under the %v floor", i, gap, loopKickFloor)
			}
		}
		if max := int(120*time.Second/loopKickFloor) + 1; len(at) > max {
			t.Fatalf("cycles = %d over 120 s of kicks, want at most %d", len(at), max)
		}
	})
}

// TestRunPushLoopContinuousActivityKeepsTheFloor: activity committed every
// second (an agent working) never pushes more often than the activity floor.
func TestRunPushLoopContinuousActivityKeepsTheFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(config.OrgClientConfig{PushIntervalSeconds: 600}, nil, &memBearerStore{}, "v", http.DefaultClient, quietLogger())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for i := 0; i < 300; i++ {
				time.Sleep(time.Second)
				c.NotePushActivity()
			}
			cancel()
		}()
		var at []time.Time
		err := c.runPushLoop(ctx, func(context.Context, cycleKind) (PushResult, error) {
			at = append(at, time.Now())
			return PushResult{}, nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("runPushLoop = %v", err)
		}
		for i := 1; i < len(at); i++ {
			if gap := at[i].Sub(at[i-1]); gap < pushsched.DefaultFloor {
				t.Fatalf("push %d ran %v after the previous one, under the %v floor", i, gap, pushsched.DefaultFloor)
			}
		}
		if len(at) < 2 {
			t.Fatalf("pushes = %d, want activity to drive several", len(at))
		}
	})
}
