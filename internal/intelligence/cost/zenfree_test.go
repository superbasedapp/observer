package cost

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// insertZenCall writes what the keyless OpenCode Zen pass-through records for one tunnel
// (internal/proxy recordZenPass): provider opencode, stop reason pass_through, no tokens, no cost.
// The provider and stop reason are parameters so a row that only looks like one can be tested too.
func insertZenCall(t *testing.T, database *sql.DB, f fixture, ts time.Time, model, provider, stop string) {
	t.Helper()
	if _, err := database.ExecContext(context.Background(),
		`INSERT INTO api_turns (session_id, project_id, timestamp, provider, model, input_tokens, output_tokens, stop_reason, request_id)
		 VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)`,
		f.sessionID, f.projectID, ts.UTC().Format(time.RFC3339Nano), provider, model, stop, "zenpass-"+ts.Format("150405.000000000")); err != nil {
		t.Fatalf("insert zen call: %v", err)
	}
}

// Q3: a free OpenCode Zen call has no tokens, so the noise filter hid it. It is a real call that
// cost nothing: shown as a call, labelled free, at $0, never added to spend.
func TestSummary_ShowsFreeZenCallsAtZeroAndNeverAsSpend(t *testing.T) {
	database := openTestDB(t)
	f := seedSession(t, database, "/repo/zen", "sess-zen", "opencode")
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	insertAPITurn(t, database, f, now, "claude-sonnet-4-20250514", 1_000_000, 500_000)
	insertZenCall(t, database, f, now.Add(time.Minute), "big-pickle", zenpass.Provider, zenpass.StopReason)
	insertZenCall(t, database, f, now.Add(2*time.Minute), "big-pickle", zenpass.Provider, zenpass.StopReason)
	insertZenCall(t, database, f, now.Add(3*time.Minute), "nemotron-3.5-lightning-free", zenpass.Provider, zenpass.StopReason)
	// What is not a free pass-through stays noise: a zero-token row of another provider, and a
	// zero-token opencode row with another stop reason.
	insertZenCall(t, database, f, now.Add(4*time.Minute), "claude-haiku-4-5-20251001", "anthropic", zenpass.StopReason)
	insertZenCall(t, database, f, now.Add(5*time.Minute), "some-zen-model", zenpass.Provider, "end_turn")

	e := NewEngine(config.IntelligenceConfig{})
	got, err := e.Summary(context.Background(), database, Options{GroupBy: GroupByModel, Source: SourceAuto})
	if err != nil {
		t.Fatal(err)
	}
	if got.TurnCount != 4 || got.FreeCallCount != 3 {
		t.Fatalf("turns %d free %d, want 4 and 3 (the paid turn and three free calls)", got.TurnCount, got.FreeCallCount)
	}
	byModel := map[string]Row{}
	for _, r := range got.Rows {
		byModel[r.Key] = r
	}
	if len(byModel) != 3 {
		t.Fatalf("rows %v", byModel)
	}
	big := byModel["big-pickle"]
	if big.TurnCount != 2 || big.FreeCallCount != 2 || big.CostUSD != 0 || big.AICostUSD != 0 || big.PricedTurnCount != 2 || big.UnpricedTurnCount != 0 || len(big.UnknownModels) != 0 {
		t.Errorf("big-pickle: %+v", big)
	}
	if big.Tokens.Input != 0 || big.Tokens.Output != 0 {
		t.Errorf("a free call carries no tokens: %+v", big.Tokens)
	}
	if big.PricingSource != "exact" {
		t.Errorf("pricing source %q: a free call is a certain $0, not a pricing miss", big.PricingSource)
	}
	paid := byModel["claude-sonnet-4-20250514"]
	if paid.FreeCallCount != 0 || paid.CostUSD <= 0 {
		t.Errorf("paid row: %+v", paid)
	}
	// Spend is the paid turn's alone, and no free call is counted as an unpriced or unknown model.
	if got.TotalCost != paid.CostUSD {
		t.Errorf("total %v, paid %v: a free call was added to spend", got.TotalCost, paid.CostUSD)
	}
	if got.UnpricedTurnCount != 0 || got.UnknownModelCount != 0 || got.UnpricedTokens != 0 {
		t.Errorf("a free call was counted as unpriced: %+v", got)
	}
	if _, bad := byModel["some-zen-model"]; bad {
		t.Error("a zero-token row that is not a pass-through was shown")
	}
	if _, bad := byModel["claude-haiku-4-5-20251001"]; bad {
		t.Error("a zero-token row of another provider was shown")
	}
}

// The same calls, grouped by day: a bucket holding paid and free turns says how many were free, and a
// proxy-only read shows them too.
func TestSummary_FreeZenCallsInADayBucketAndOnTheProxyRead(t *testing.T) {
	database := openTestDB(t)
	f := seedSession(t, database, "/repo/zen2", "sess-zen2", "opencode")
	day := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	insertAPITurn(t, database, f, day, "claude-sonnet-4-20250514", 100_000, 10_000)
	insertZenCall(t, database, f, day.Add(time.Minute), "big-pickle", zenpass.Provider, zenpass.StopReason)
	e := NewEngine(config.IntelligenceConfig{})
	for _, src := range []Source{SourceAuto, SourceProxy} {
		got, err := e.Summary(context.Background(), database, Options{GroupBy: GroupByDay, Source: src})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Rows) != 1 || got.Rows[0].TurnCount != 2 || got.Rows[0].FreeCallCount != 1 || got.FreeCallCount != 1 {
			t.Errorf("%s: %+v", src, got.Rows)
		}
	}
	// A transcript-only read never sees a pass-through (it is a proxy record).
	got, err := e.Summary(context.Background(), database, Options{GroupBy: GroupByDay, Source: SourceJSONL})
	if err != nil {
		t.Fatal(err)
	}
	if got.FreeCallCount != 0 {
		t.Errorf("jsonl read: %+v", got)
	}
}

// The per-turn rows (the Projects page's grain) price a free call at a real $0.
func TestTurnRows_FreeZenCallIsPricedAtZero(t *testing.T) {
	database := openTestDB(t)
	f := seedSession(t, database, "/repo/zen3", "sess-zen3", "opencode")
	insertZenCall(t, database, f, time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC), "big-pickle", zenpass.Provider, zenpass.StopReason)
	e := NewEngine(config.IntelligenceConfig{})
	rows, err := e.TurnRows(context.Background(), database, Options{Source: SourceAuto})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !rows[0].Priced || rows[0].CostUSD != 0 || !rows[0].FullyPriced() {
		t.Errorf("%+v", rows)
	}
}
