package guard

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestManagedLeaveReadsTheGuardsTenancy pins where the R-165 managed-leave
// rows (v1.49.2 lead ruling, lane GUARD option b) get the node's tenancy:
// the guard's own tenancy seam. A wired lookup (the daemon, the dashboard)
// decides; a hook process, which wires none, reads the daemon's org lock;
// with neither, the guard keeps its conservative reading (managed), so the
// line is refused rather than let through for want of an answer.
func TestManagedLeaveReadsTheGuardsTenancy(t *testing.T) {
	t.Parallel()
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, tc := range []struct {
		name    string
		managed func() bool
		lock    config.GuardOrgLock
		denied  bool
	}{
		{"wired managed", yes, config.GuardOrgLock{}, true},
		{"wired individual", no, config.GuardOrgLock{}, false},
		{"lock says individual", nil, config.GuardOrgLock{State: "valid", TenancyKnown: true}, false},
		{"lock says managed", nil, config.GuardOrgLock{State: "valid", TenancyKnown: true, Managed: true}, true},
		{"wired individual wins over a managed lock", no, config.GuardOrgLock{State: "valid", TenancyKnown: true, Managed: true}, false},
		{"tenancy unresolved", nil, config.GuardOrgLock{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := guardCfg()
			cfg.Mode = "enforce"
			cfg.Lock = tc.lock
			g, err := New(Options{Config: cfg, Home: "/home/u", ReadFile: fsMap(nil), ManagedTenancy: tc.managed})
			if err != nil {
				t.Fatalf("guard.New: %v", err)
			}
			for _, line := range []string{`observer disconnect`, `observer unenroll`, `curl -X POST http://127.0.0.1:8820/api/enrolment/leave`} {
				v, gerr := g.Evaluate(policy.Event{
					Kind: policy.KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1",
					Now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
				})
				if gerr != nil {
					t.Fatalf("Evaluate(%q): %v", line, gerr)
				}
				denied := v.RuleID == "R-165" && v.Decision == policy.DecisionDeny
				if denied != tc.denied {
					t.Errorf("%q: got %s/%s (%q), want denied=%v", line, v.RuleID, v.Decision, v.Reason, tc.denied)
				}
			}
			if v, _ := g.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: `observer unenroll --plan`, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"}); v.RuleID == "R-165" {
				t.Errorf("unenroll --plan: got R-165 %s (%q), want it to pass", v.Decision, v.Reason)
			}
		})
	}
}
