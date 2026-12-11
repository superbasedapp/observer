package guard

import (
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestMaybeAlertBatch pins the per-batch desktop alert bound added after
// the 2026-10-17 R-151 flood: identical findings in one ingest batch raise
// ONE notification labelled with their count, distinct rules notify
// separately up to maxAlertsPerBatch, the rest fold into one summary, and
// the MaybeAlert gates (severity, no-rule) still apply.
func TestMaybeAlertBatch(t *testing.T) {
	t.Parallel()
	n := &recordingNotifier{}
	cfg := guardCfg()
	cfg.Alerts.Desktop = true
	cfg.Alerts.MinSeverity = "high"
	g, err := New(Options{
		Config: cfg, Home: "/home/u", Notifier: n,
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}
	v := func(sev policy.Severity, rule string) ActionVerdict {
		return ActionVerdict{
			Input:   ActionInput{Tool: "freebuff"},
			Verdict: policy.Verdict{RuleID: rule, Severity: sev, Decision: policy.DecisionFlag, Reason: "r"},
		}
	}

	// 190 identical R-151 flags + one below threshold + one with no rule.
	var batch []ActionVerdict
	for i := 0; i < 190; i++ {
		batch = append(batch, v(policy.SeverityHigh, "R-151"))
	}
	batch = append(batch, v(policy.SeverityWarn, "R-150"), ActionVerdict{})
	g.MaybeAlertBatch(batch)
	if len(n.titles) != 1 || !strings.Contains(n.titles[0], "R-151") || !strings.HasSuffix(n.titles[0], " x190") {
		t.Fatalf("alerts = %v, want one \"R-151 ... x190\"", n.titles)
	}

	// Eight distinct rules: five notify, the other three fold into one summary.
	n.titles = nil
	batch = batch[:0]
	for _, r := range []string{"R-101", "R-102", "R-103", "R-104", "R-105", "R-106", "R-107", "R-108"} {
		batch = append(batch, v(policy.SeverityCritical, r))
	}
	g.MaybeAlertBatch(batch)
	if len(n.titles) != maxAlertsPerBatch+1 {
		t.Fatalf("alerts = %d %v, want %d", len(n.titles), n.titles, maxAlertsPerBatch+1)
	}
	if !strings.Contains(n.titles[len(n.titles)-1], "more findings") {
		t.Errorf("last alert = %q, want the summary", n.titles[len(n.titles)-1])
	}

	// A single finding keeps MaybeAlert's exact title (no count suffix).
	n.titles = nil
	g.MaybeAlertBatch([]ActionVerdict{v(policy.SeverityCritical, "R-101")})
	one := &recordingNotifier{}
	g.notifier = one
	g.MaybeAlert(v(policy.SeverityCritical, "R-101"))
	if len(n.titles) != 1 || len(one.titles) != 1 || n.titles[0] != one.titles[0] {
		t.Errorf("single batch alert %v != MaybeAlert %v", n.titles, one.titles)
	}
}
