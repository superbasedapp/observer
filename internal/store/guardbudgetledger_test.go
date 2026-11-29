package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/ledgerofrecord"
	"github.com/marmutapp/superbased-observer/internal/models"
)

func insertRoutedGuardBudgetAPI(t *testing.T, db *sql.DB, sessionID, model, route, authority string, at time.Time, input, output int64, usd float64) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), `
		INSERT INTO api_turns(session_id, timestamp, provider, model, input_tokens, output_tokens, cost_usd, route, authority_source)
		VALUES (?, ?, 'anthropic', ?, ?, ?, ?, ?, ?)`,
		sessionID, timestamp(at), model, input, output, usd, route, authority); err != nil {
		t.Fatalf("insert routed api_turn: %v", err)
	}
}

func storedPricer(string, time.Time, PushTokenSplit) (float64, string, bool) {
	return 0, "", false
}

// TestLedgerOfRecordStampsPinned pins ledgerofrecord's re-declared proxy
// stamps to the proxy's own (internal/models), the vocabulary the rule reads.
func TestLedgerOfRecordStampsPinned(t *testing.T) {
	if ledgerofrecord.GatewayAuthorityValue != models.TurnAuthorityGateway ||
		ledgerofrecord.GatewayRouteExcluded != models.TurnRouteDirect {
		t.Fatal("ledgerofrecord's stamp vocabulary drifted from internal/models")
	}
	if ledgerofrecord.ClassifyTurn(true, models.TurnRouteGateway, models.TurnAuthorityGateway) != ledgerofrecord.PathGateway ||
		ledgerofrecord.ClassifyTurn(true, models.TurnRouteDirect, models.TurnAuthorityNode) != ledgerofrecord.PathNode {
		t.Fatal("the proxy's own stamps must classify as gateway and node")
	}
}

// TestNodeExcludesGatewayRoutedTurns: a proxy turn stamped gateway authority is
// reported as gateway-recorded in the daily and monthly windows (and split at
// the figure cutoff), while every total still counts it: only a caller that
// also adds the gateway figure may remove it (ledgerofrecord.ComposeNode).
func TestNodeExcludesGatewayRoutedTurns(t *testing.T) {
	s, db := newTestStore(t)
	guardBudgetTestSession(t, s, "sess")
	before := time.Date(2026, 9, 10, 9, 0, 0, 0, time.UTC)
	after := time.Date(2026, 9, 10, 11, 0, 0, 0, time.UTC)
	insertRoutedGuardBudgetAPI(t, db, "sess", "m-gw-1", models.TurnRouteGateway, models.TurnAuthorityGateway, before, 100, 50, 3.00)
	insertRoutedGuardBudgetAPI(t, db, "sess", "m-gw-2", models.TurnRouteGateway, models.TurnAuthorityGateway, after, 10, 5, 0.50)
	insertRoutedGuardBudgetAPI(t, db, "sess", "m-direct", models.TurnRouteDirect, models.TurnAuthorityNode, before, 1, 1, 2.00)
	// A gateway authority whose route says direct is not a gateway turn.
	insertRoutedGuardBudgetAPI(t, db, "sess", "m-odd", models.TurnRouteDirect, models.TurnAuthorityGateway, before, 1, 1, 0.25)
	// A pre-095 row carries no stamps: a direct turn.
	insertGuardBudgetAPI(t, db, "sess", "m-legacy", before, 1, 1, 1.00)

	day, week, month := guardBudgetTestWindows()
	cutoff := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	spend, err := s.GuardBudgetSpendPriced(context.Background(), "", day, week, month, storedPricer,
		GuardBudgetReadOptions{GatewayFigureCutoff: cutoff})
	if err != nil {
		t.Fatalf("GuardBudgetSpendPriced: %v", err)
	}
	assertGuardBudgetNear(t, "daily total", spend.DailyUSD, 6.75)
	assertGuardBudgetNear(t, "monthly total", spend.MonthlyUSD, 6.75)
	assertGuardBudgetNear(t, "daily gateway", spend.Gateway.DailyUSD, 3.50)
	assertGuardBudgetNear(t, "monthly gateway", spend.Gateway.MonthlyUSD, 3.50)
	assertGuardBudgetNear(t, "daily gateway after the cutoff", spend.Gateway.DailyAfterUSD, 0.50)
	if spend.Gateway.DailyTokens != 165 || spend.Gateway.DailyAfterTokens != 15 {
		t.Errorf("gateway tokens = %d / %d after, want 165 / 15", spend.Gateway.DailyTokens, spend.Gateway.DailyAfterTokens)
	}
	if spend.Gateway.UnclassifiedDailyUSD != 0 {
		t.Errorf("no transcript rows, but unclassified = %v", spend.Gateway.UnclassifiedDailyUSD)
	}
	// Composed with an applied figure, the node's own gateway turns are
	// replaced by the gateway's committed amount plus the ones it cannot hold
	// yet.
	usd, _ := ledgerofrecord.ComposeNode(ledgerofrecord.NodeTally{
		USD: spend.DailyUSD, GatewayUSD: spend.Gateway.DailyUSD, GatewayAfterFigureUSD: spend.Gateway.DailyAfterUSD,
	}, ledgerofrecord.GatewayFigure{Applied: true, CommittedUSDMicros: 9_000_000})
	assertGuardBudgetNear(t, "composed daily", usd, 6.75-3.50+9.00+0.50)

	// No cutoff: nothing is reported as after.
	spend, err = s.GuardBudgetSpendPriced(context.Background(), "", day, week, month, storedPricer)
	if err != nil {
		t.Fatal(err)
	}
	if spend.Gateway.DailyAfterUSD != 0 || spend.Gateway.DailyUSD != 3.50 {
		t.Errorf("without a cutoff: gateway %v, after %v", spend.Gateway.DailyUSD, spend.Gateway.DailyAfterUSD)
	}
}

// TestTranscriptOnlyTurnCountedByNode: a transcript row with no proxy twin has
// no path fact (rule 4): it stays in the node's totals, is never reported as
// gateway-recorded, and is reported as unclassified.
func TestTranscriptOnlyTurnCountedByNode(t *testing.T) {
	s, db := newTestStore(t)
	guardBudgetTestSession(t, s, "native")
	at := time.Date(2026, 9, 10, 9, 0, 0, 0, time.UTC)
	insertGuardBudgetUsage(t, db, "native", "m-native", "evt-1", at, 100, 50, 1.25)

	day, week, month := guardBudgetTestWindows()
	spend, err := s.GuardBudgetSpendPriced(context.Background(), "", day, week, month, storedPricer,
		GuardBudgetReadOptions{GatewayFigureCutoff: day})
	if err != nil {
		t.Fatalf("GuardBudgetSpendPriced: %v", err)
	}
	assertGuardBudgetNear(t, "daily total", spend.DailyUSD, 1.25)
	assertGuardBudgetNear(t, "gateway part", spend.Gateway.DailyUSD, 0)
	assertGuardBudgetNear(t, "unclassified daily", spend.Gateway.UnclassifiedDailyUSD, 1.25)
	assertGuardBudgetNear(t, "unclassified monthly", spend.Gateway.UnclassifiedMonthlyUSD, 1.25)
	usd, _ := ledgerofrecord.ComposeNode(ledgerofrecord.NodeTally{USD: spend.DailyUSD, GatewayUSD: spend.Gateway.DailyUSD},
		ledgerofrecord.GatewayFigure{Applied: true})
	assertGuardBudgetNear(t, "composed daily keeps the transcript row", usd, 1.25)
}

func setLineage(t *testing.T, db *sql.DB, id, parent string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`UPDATE sessions SET parent_thread_id = ?, thread_source = 'subagent' WHERE id = ?`, parent, id); err != nil {
		t.Fatalf("set lineage %s -> %s: %v", id, parent, err)
	}
}

// TestParentThreadFoldsChildSpend: a subagent session's spend counts in its
// lineage's session window, seen from the parent and from the child alike, so
// a child never gets a fresh session allowance (gap row C8, Plane B half).
// Forks (forked_from_id) are not folded.
func TestParentThreadFoldsChildSpend(t *testing.T) {
	s, db := newTestStore(t)
	for _, id := range []string{"parent", "child", "grandchild", "sibling", "unrelated"} {
		guardBudgetTestSession(t, s, id)
	}
	setLineage(t, db, "child", "parent")
	setLineage(t, db, "grandchild", "child")
	setLineage(t, db, "sibling", "parent")
	if _, err := db.ExecContext(context.Background(), `UPDATE sessions SET forked_from_id = 'parent' WHERE id = 'unrelated'`); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC) // before every window: session lifetime only
	insertGuardBudgetUsage(t, db, "parent", "m", "p1", old, 10, 10, 1.00)
	insertGuardBudgetUsage(t, db, "child", "m", "c1", old, 20, 20, 2.00)
	insertGuardBudgetUsage(t, db, "grandchild", "m", "g1", old, 30, 30, 4.00)
	insertGuardBudgetUsage(t, db, "sibling", "m", "s1", old, 40, 40, 8.00)
	insertGuardBudgetUsage(t, db, "unrelated", "m", "u1", old, 50, 50, 16.00)

	day, week, month := guardBudgetTestWindows()
	for _, from := range []string{"parent", "child", "grandchild", "sibling"} {
		spend, err := s.GuardBudgetSpendPriced(context.Background(), from, day, week, month, storedPricer)
		if err != nil {
			t.Fatalf("GuardBudgetSpendPriced(%s): %v", from, err)
		}
		assertGuardBudgetNear(t, "session window from "+from, spend.SessionUSD, 15.00)
		if len(spend.SessionFamily) != 4 {
			t.Errorf("family from %s = %v, want the four lineage members", from, spend.SessionFamily)
		}
	}
	spend, err := s.GuardBudgetSpendPriced(context.Background(), "child", day, week, month, storedPricer)
	if err != nil {
		t.Fatal(err)
	}
	if spend.SessionFamilyTokens != 20+60+80 {
		t.Errorf("family tokens beside child = %d, want %d (parent, grandchild, sibling)", spend.SessionFamilyTokens, 20+60+80)
	}
	spend, err = s.GuardBudgetSpendPriced(context.Background(), "unrelated", day, week, month, storedPricer)
	if err != nil {
		t.Fatal(err)
	}
	assertGuardBudgetNear(t, "a fork keeps its own session window", spend.SessionUSD, 16.00)
	if spend.SessionFamily != nil {
		t.Errorf("a session with no lineage reports no family, got %v", spend.SessionFamily)
	}
}

// TestParentFoldFailureKeepsTheSessionTotal is review D5: a lineage member
// whose rows cannot be read leaves the requested session's own total (the
// pre-fold number) instead of failing the whole budget read, and nothing of a
// half-done fold leaks in (a-good is folded before z-bad fails).
func TestParentFoldFailureKeepsTheSessionTotal(t *testing.T) {
	s, db := newTestStore(t)
	for _, id := range []string{"parent", "a-good", "z-bad"} {
		guardBudgetTestSession(t, s, id)
	}
	setLineage(t, db, "a-good", "parent")
	setLineage(t, db, "z-bad", "parent")
	old := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC) // before every window: session lifetime only
	insertGuardBudgetUsage(t, db, "parent", "m", "p1", old, 10, 10, 1.00)
	insertGuardBudgetUsage(t, db, "a-good", "m", "g1", old, 20, 20, 2.00)
	// A counter that is not a number fails the member read's scan; the main
	// read never sees the row (another session, before every window).
	if _, err := db.ExecContext(context.Background(), `
		INSERT INTO token_usage(
			session_id, timestamp, tool, model, input_tokens, output_tokens,
			estimated_cost_usd, source, reliability, source_event_id)
		VALUES ('z-bad', ?, 'claude-code', 'm', 'not-a-number', 1, 4.00, 'jsonl', 'estimated', 'b1')`,
		timestamp(old)); err != nil {
		t.Fatalf("insert unreadable row: %v", err)
	}

	day, week, month := guardBudgetTestWindows()
	spend, err := s.GuardBudgetSpendPriced(context.Background(), "parent", day, week, month, storedPricer)
	if err != nil {
		t.Fatalf("a failed lineage read must not fail the budget read: %v", err)
	}
	assertGuardBudgetNear(t, "session window keeps its own spend", spend.SessionUSD, 1.00)
	if spend.SessionFamily != nil || spend.SessionFamilyTokens != 0 {
		t.Errorf("a failed fold reported family %v / %d tokens, want none", spend.SessionFamily, spend.SessionFamilyTokens)
	}
}

// TestParentFoldCycleAndDepth pins the family walk's guards: a cycle stops the
// walk, the depth cap bounds both directions, the size cap bounds the family,
// and a lookup error is returned, never swallowed into a smaller family.
func TestParentFoldCycleAndDepth(t *testing.T) {
	parents := map[string]string{}
	children := map[string][]string{}
	link := func(child, parent string) {
		parents[child] = parent
		children[parent] = append(children[parent], child)
	}
	parentOf := func(id string) (string, error) { return parents[id], nil }
	childrenOf := func(id string) ([]string, error) { return children[id], nil }

	// a <-> b cycle with c under b.
	link("b", "a")
	link("a", "b")
	link("c", "b")
	fam, err := sessionFamily("c", parentOf, childrenOf, 8, 32)
	if err != nil || len(fam) != 3 {
		t.Fatalf("cycle: family = %v %v, want a, b, c once each", fam, err)
	}

	// A chain of 12: the walk up stops at the depth cap.
	parents, children = map[string]string{}, map[string][]string{}
	ids := []string{"n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9", "n10", "n11"}
	for i := 1; i < len(ids); i++ {
		link(ids[i], ids[i-1])
	}
	fam, err = sessionFamily("n11", parentOf, childrenOf, 3, 32)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"n8": true, "n9": true, "n10": true, "n11": true}
	if len(fam) != len(want) {
		t.Fatalf("depth-capped family = %v, want n8..n11", fam)
	}
	for _, id := range fam {
		if !want[id] {
			t.Fatalf("depth-capped family = %v, want n8..n11", fam)
		}
	}

	// A wide root: the size cap bounds the family.
	parents, children = map[string]string{}, map[string][]string{}
	for _, k := range []string{"k1", "k2", "k3", "k4", "k5"} {
		link(k, "root")
	}
	fam, err = sessionFamily("root", parentOf, childrenOf, 8, 3)
	if err != nil || len(fam) != 3 {
		t.Fatalf("size-capped family = %v %v, want 3 members", fam, err)
	}

	boom := errors.New("boom")
	if _, err := sessionFamily("x", func(string) (string, error) { return "", boom }, childrenOf, 8, 32); !errors.Is(err, boom) {
		t.Fatalf("a parent lookup error must surface, got %v", err)
	}

	// The same cycle through the store: the read still answers.
	s, db := newTestStore(t)
	guardBudgetTestSession(t, s, "x")
	guardBudgetTestSession(t, s, "y")
	setLineage(t, db, "x", "y")
	setLineage(t, db, "y", "x")
	insertGuardBudgetUsage(t, db, "x", "m", "x1", time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), 1, 1, 1.00)
	insertGuardBudgetUsage(t, db, "y", "m", "y1", time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), 1, 1, 2.00)
	day, week, month := guardBudgetTestWindows()
	spend, err := s.GuardBudgetSpendPriced(context.Background(), "x", day, week, month, storedPricer)
	if err != nil {
		t.Fatalf("cyclic lineage read: %v", err)
	}
	assertGuardBudgetNear(t, "cyclic family session window", spend.SessionUSD, 3.00)
}
