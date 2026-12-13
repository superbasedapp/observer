package guard

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestNodePortsReachTheEngine pins the guard's half of review R4-S2 (v1.49.2
// lane GUARD round 5): Options.NodePorts is what the R-165 expanded-path
// reading reads as this node's own ports. A wired answer replaces the
// shipped defaults (8081 and 8820); with none, they apply.
func TestNodePortsReachTheEngine(t *testing.T) {
	t.Parallel()
	moved := func() []int { return []int{9090, 18820} }
	for _, tc := range []struct {
		name   string
		ports  func() []int
		line   string
		denied bool
	}{
		{"a wired dashboard port", moved, `curl -X POST "http://localhost:9090/api/guard/$P"`, true},
		{"a wired proxy port", moved, `curl -X POST "http://127.0.0.1:18820/api/$P"`, true},
		{"the default port once moved away", moved, `curl -X POST "http://localhost:8081/api/guard/$P"`, false},
		{"unwired: the default dashboard port", nil, `curl -X POST "http://localhost:8081/api/guard/$P"`, true},
		{"unwired: another loopback port", nil, `curl -X POST "http://localhost:3000/api/guard/$P"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := guardCfg()
			cfg.Mode = "enforce"
			g, err := New(Options{Config: cfg, Home: "/home/u", ReadFile: fsMap(nil), NodePorts: tc.ports})
			if err != nil {
				t.Fatalf("guard.New: %v", err)
			}
			v, gerr := g.Evaluate(policy.Event{
				Kind: policy.KindShellExec, Target: tc.line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1",
				Now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
			})
			if gerr != nil {
				t.Fatalf("Evaluate: %v", gerr)
			}
			if denied := v.RuleID == "R-165" && v.Decision == policy.DecisionDeny; denied != tc.denied {
				t.Errorf("%q: got %s/%s (%q), want denied=%v", tc.line, v.RuleID, v.Decision, v.Reason, tc.denied)
			}
		})
	}
}
