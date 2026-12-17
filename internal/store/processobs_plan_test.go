package store

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/models"
)

// explainPlan returns the EXPLAIN QUERY PLAN detail lines of q.
func explainPlan(t *testing.T, s *Store, q string, args ...any) string {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan row: %v", err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}
	return strings.Join(plan, "\n")
}

// TestProcessCorrelationQueriesSeekTheSession pins the PLAN of the two
// actions reads the 90 s correlation sweep makes for every active session.
// Both must seek a session_id-leading index. A plan on idx_actions_type or
// idx_actions_type_target_cover reads every run_command action in the whole
// history, all sessions, on every call: that was a large share of the
// daemon's steady CPU and page-cache reads on a long-lived node. SQLite is
// queried with NO statistics here, exactly as in production.
func TestProcessCorrelationQueriesSeekTheSession(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	for _, tc := range []struct {
		name string
		q    string
		args []any
	}{
		{"runCommandActionsQuery", runCommandActionsQuery, []any{"s1", models.ActionRunCommand}},
		{"sessionActionCursorQuery", sessionActionCursorQuery, []any{"s1", "s1", models.ActionRunCommand}},
	} {
		plan := explainPlan(t, s, tc.q, tc.args...)
		t.Logf("%s plan:\n%s", tc.name, plan)
		var actionsLines []string
		for _, l := range strings.Split(plan, "\n") {
			if strings.Contains(l, " actions ") || strings.HasSuffix(l, " actions") {
				actionsLines = append(actionsLines, l)
			}
		}
		if len(actionsLines) == 0 {
			t.Fatalf("%s: no actions step in the plan:\n%s", tc.name, plan)
		}
		for _, l := range actionsLines {
			if strings.Contains(l, "idx_actions_type") || strings.Contains(l, "SCAN actions") {
				t.Errorf("%s reads actions across every session: %q", tc.name, l)
			}
			if !strings.Contains(l, "session_id=?") {
				t.Errorf("%s does not seek the session: %q", tc.name, l)
			}
		}
	}
}
