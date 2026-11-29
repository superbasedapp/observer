package guard

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/ledgerofrecord"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// ledgerSnap is a daily window of $4 own spend, $3 of it through the gateway,
// with a gateway figure committed at $6.
func ledgerSnap(asOf time.Time) BudgetSnapshot {
	return BudgetSnapshot{
		DailyUSD: 4, MonthlyUSD: 4, DailyTokens: 400, MonthlyTokens: 400,
		GatewayLedger: BudgetGatewayLedger{
			Figures: ledgerofrecord.WindowFigures{Daily: ledgerofrecord.PublishedFigure{
				GatewayLedger: true, USDMicros: 6_000_000, Tokens: 600, AsOf: asOf.Format(time.RFC3339),
			}},
			DailyUSD: 3, MonthlyUSD: 3, DailyTokens: 300, MonthlyTokens: 300,
		},
	}
}

// TestGuardComposesGatewayLedger: in a window whose cap the gateway also
// enforces, the stamped daily spend is the node's non-gateway spend plus the
// gateway's committed amount (here $1 + $6 = $7 against a $5 cap: a breach
// the node's own $4 would never have shown), the monthly window without a
// figure is unchanged, a stale figure composes to today's comparison, and the
// display spend agrees with the verdict.
func TestGuardComposesGatewayLedger(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	cfg := guardCfg()
	cfg.Mode = "observe"
	cfg.Budget.DailyUSD = 5

	g := newTestGuard(t, cfg, nil)
	clock := newFakeBudgetClock(now)
	g.budgetClock = clock.Now
	g.SetBudgetLookup(func(string) (BudgetSnapshot, bool) { return ledgerSnap(now.Add(-time.Minute)), true })
	out := g.EvaluateActions([]ActionInput{budgetIn("s1", "echo one", now)})
	if len(out) != 1 || out[0].Verdict.RuleID != "B-602" || out[0].Verdict.Decision != policy.DecisionFlag {
		t.Fatalf("composed daily $7 against $5 must flag B-602, got %+v", out)
	}
	spend, ok := g.BudgetWindowSpendNow()
	if !ok || spend.DailyUSD != 7 || spend.LocalDailyUSD != 7 || spend.DailyTokens != 700 {
		t.Fatalf("display spend = %+v, want daily $7 / 700 tokens like the verdict", spend)
	}
	if spend.MonthlyUSD != 4 || spend.MonthlyTokens != 400 {
		t.Fatalf("monthly has no figure and must stay the node's own $4, got %+v", spend)
	}

	stale := newTestGuard(t, cfg, nil)
	staleClock := newFakeBudgetClock(now)
	stale.budgetClock = staleClock.Now
	stale.SetBudgetLookup(func(string) (BudgetSnapshot, bool) { return ledgerSnap(now.Add(-time.Hour)), true })
	if out := stale.EvaluateActions([]ActionInput{budgetIn("s1", "echo one", now)}); len(out) != 0 {
		t.Fatalf("a stale figure composes to the node's own $4 (no breach), got %+v", out)
	}
	if spend, ok := stale.BudgetWindowSpendNow(); !ok || spend.DailyUSD != 4 {
		t.Fatalf("stale display spend = %+v, want $4", spend)
	}
}

// TestBudgetGatewayLedgerTiedToBaseline is review D2 at the guard: a figure
// older than MaxAge at the decision stays applied while the baseline composed
// beside it (BaselineAt) is in force, because that baseline had the gateway
// turns taken out; with no baseline composed, a stale figure composes nothing.
func TestBudgetGatewayLedgerTiedToBaseline(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	asOf := now.Add(-10 * time.Minute)
	l := ledgerSnap(asOf).GatewayLedger
	l.MaxAge = 5 * time.Minute
	if d, _, _, _ := l.compose(now, 4, 400, 4, 400); d != 4 {
		t.Fatalf("stale figure with no baseline composed = %v, want the node's own $4", d)
	}
	l.BaselineAt = asOf.Add(time.Minute)
	if d, dt, _, _ := l.compose(now, 4, 400, 4, 400); d != 7 || dt != 700 {
		t.Fatalf("figure tied to the baseline in force = %v / %v, want $7 / 700", d, dt)
	}
	l.BaselineAt = now.Add(-time.Minute)
	if d, _, _, _ := l.compose(now, 4, 400, 4, 400); d != 4 {
		t.Fatalf("a figure already stale when the baseline was composed = %v, want $4", d)
	}
}

func TestBudgetGatewayLedgerCompose(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	var zero BudgetGatewayLedger
	if d, dt, m, mt := zero.compose(now, 1, 2, 3, 4); d != 1 || dt != 2 || m != 3 || mt != 4 {
		t.Fatal("no figures compose nothing")
	}
	l := ledgerSnap(now).GatewayLedger
	l.Figures.Monthly = ledgerofrecord.PublishedFigure{GatewayLedger: true, USDMicros: 1_000_000, AsOf: now.Format(time.RFC3339)}
	l.MonthlyAfterUSD = 0.5
	d, dt, m, _ := l.compose(now, 4, 400, 4, 400)
	if d != 7 || dt != 700 || m != 4-3+1+0.5 {
		t.Fatalf("compose = %v %v %v", d, dt, m)
	}
}
