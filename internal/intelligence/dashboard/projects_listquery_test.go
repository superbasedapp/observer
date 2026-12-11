package dashboard

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// projectListSessionINForm is the windowed session-count predicate as it
// stood before v1.49.1 (lane PROJ-PERF): the reference the EXISTS form is
// checked against. SQLite planned it as a CORRELATED LIST SUBQUERY on
// idx_actions_project_ts, re-run for every session of every project; on a
// 4.5M-action node the 30-day Projects list did not finish in 300 s.
const projectListSessionINForm = " AND s.id IN (SELECT a.session_id FROM actions a WHERE a.project_id = p.id"

// projectListSessionEXISTSForm is the shipped prefix of the same predicate.
// Both forms continue with the same actWhere and ")", and bind the same
// args in the same place, so swapping the prefix yields the old query.
const projectListSessionEXISTSForm = " AND EXISTS (SELECT 1 FROM actions a WHERE a.session_id = s.id AND +a.project_id = p.id"

// referenceProjectListQuery returns the pre-v1.49.1 text of the windowed
// list query for sc: the shipped query with the session predicate's prefix
// swapped back. It fails the test unless the shipped query carries the
// EXISTS prefix exactly once, so a later change to the predicate cannot
// leave this comparison silently testing nothing.
func referenceProjectListQuery(t *testing.T, q string) string {
	t.Helper()
	if n := strings.Count(q, projectListSessionEXISTSForm); n != 1 {
		t.Fatalf("windowed list query carries the EXISTS session predicate %d times, want 1:\n%s", n, q)
	}
	return strings.Replace(q, projectListSessionEXISTSForm, projectListSessionINForm, 1)
}

// projectListResult is one scanned row of the list query.
type projectListResult struct {
	ID           int64
	RootPath     string
	SessionCount int
	ActionCount  int
	LastSeen     string
}

func runProjectListQuery(t *testing.T, database *sql.DB, q string, args []any) []projectListResult {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), q, args...)
	if err != nil {
		t.Fatalf("list query: %v\n%s", err, q)
	}
	defer rows.Close()
	var out []projectListResult
	for rows.Next() {
		var r projectListResult
		var last sql.NullString
		if err := rows.Scan(&r.ID, &r.RootPath, &r.SessionCount, &r.ActionCount, &last); err != nil {
			t.Fatal(err)
		}
		r.LastSeen = last.String
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// seedProjectListFixture writes a small corpus straight into a migrated
// database, relative to a fixed window [since, until):
//
//	sA  /fx/p1 claude-code  two p1 actions in the window; token_usage m-a
//	sB  /fx/p1 codex        one p1 action before the window
//	sC  /fx/p1 claude-code  p1 action before the window, p2 action in it; token_usage m-a
//	sD  /fx/p2 codex        p2 and p1 actions in the window; api_turns m-b
//	sE  /fx/p2 claude-code  one p2 action exactly at until (out when until is bound)
//	sF  /fx/p3 claude-code  one p3 action exactly at since (in)
//	sG  /fx/p3 codex        no actions
//
// sC and sD are the sessions whose actions sit under two projects: the
// list counts a session under its own project only, and only for an action
// filed under that project.
// foldedProjectRoot is the fixture's folded project row (see
// seedProjectListFixture).
const foldedProjectRoot = "/fx/p1/.claude/worktrees/w"

func seedProjectListFixture(t *testing.T, since, until time.Time) *sql.DB {
	t.Helper()
	ctx := context.Background()
	database, err := openTestDB(ctx, db.Options{Path: filepath.Join(t.TempDir(), "list.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
	in := since.Add(24 * time.Hour)
	before := since.Add(-24 * time.Hour)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := database.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	project := map[string]int64{}
	for _, root := range []string{"/fx/p1", "/fx/p2", "/fx/p3"} {
		res, err := database.ExecContext(ctx, `INSERT INTO projects (root_path, created_at) VALUES (?, ?)`, root, ts(before))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		project[root] = id
	}
	// A row the worktree-roots backfill folded into /fx/p1, with nothing
	// filed under it since: the list's fold predicate leaves it out of every
	// case, so it is in no want map below.
	exec(`INSERT INTO projects (root_path, name, created_at) VALUES (?, ?, ?)`,
		foldedProjectRoot, store.WorktreeRootMovedMark(project["/fx/p1"]), ts(before))
	for _, s := range []struct{ id, root, tool string }{
		{"sA", "/fx/p1", "claude-code"},
		{"sB", "/fx/p1", "codex"},
		{"sC", "/fx/p1", "claude-code"},
		{"sD", "/fx/p2", "codex"},
		{"sE", "/fx/p2", "claude-code"},
		{"sF", "/fx/p3", "claude-code"},
		{"sG", "/fx/p3", "codex"},
	} {
		exec(`INSERT INTO sessions (id, project_id, tool, started_at) VALUES (?, ?, ?, ?)`,
			s.id, project[s.root], s.tool, ts(before))
	}
	for _, a := range []struct {
		session, root, tool string
		at                  time.Time
	}{
		{"sA", "/fx/p1", "claude-code", in},
		{"sA", "/fx/p1", "claude-code", in.Add(time.Hour)},
		{"sB", "/fx/p1", "codex", before},
		{"sC", "/fx/p1", "claude-code", before},
		{"sC", "/fx/p2", "claude-code", in.Add(2 * time.Hour)},
		{"sD", "/fx/p2", "codex", in.Add(3 * time.Hour)},
		{"sD", "/fx/p1", "codex", in.Add(4 * time.Hour)},
		{"sE", "/fx/p2", "claude-code", until},
		{"sF", "/fx/p3", "claude-code", since},
	} {
		exec(`INSERT INTO actions (session_id, project_id, timestamp, action_type, tool) VALUES (?, ?, ?, 'read_file', ?)`,
			a.session, project[a.root], ts(a.at), a.tool)
	}
	exec(`INSERT INTO token_usage (session_id, timestamp, tool, source, model) VALUES ('sA', ?, 'claude-code', 'jsonl', 'm-a'), ('sC', ?, 'claude-code', 'jsonl', 'm-a')`,
		ts(in), ts(in))
	exec(`INSERT INTO api_turns (session_id, project_id, timestamp, provider, model, input_tokens, output_tokens) VALUES ('sD', ?, ?, 'openai', 'm-b', 10, 5)`,
		project["/fx/p2"], ts(in))
	return database
}

// TestProjectListSessionCountMatchesINForm pins that the EXISTS session
// count returns, for every project and every filter combination, exactly
// what the pre-v1.49.1 IN form returned (the whole row is compared, so the
// argument order is pinned too), and that the fixture actually exercises
// the window edges, the tool and model filters and the two-project
// sessions (the hand-computed counts).
func TestProjectListSessionCountMatchesINForm(t *testing.T) {
	since := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	until := since.AddDate(0, 0, 30)
	database := seedProjectListFixture(t, since, until)

	cases := []struct {
		name string
		sc   projectListScope
		// want is root_path -> session_count; a root absent from want is
		// absent from the list.
		want map[string]int
	}{
		{
			"since and until",
			projectListScope{windowed: true, since: since, until: until},
			map[string]int{"/fx/p1": 1, "/fx/p2": 1, "/fx/p3": 1},
		},
		{
			"since only (the page's days=30)",
			projectListScope{windowed: true, since: since},
			map[string]int{"/fx/p1": 1, "/fx/p2": 2, "/fx/p3": 1},
		},
		{
			"window holding everything",
			projectListScope{windowed: true, since: since.AddDate(-1, 0, 0), until: until.Add(time.Hour)},
			map[string]int{"/fx/p1": 3, "/fx/p2": 2, "/fx/p3": 1},
		},
		{
			"window holding nothing",
			projectListScope{windowed: true, since: until.AddDate(1, 0, 0), until: until.AddDate(2, 0, 0)},
			map[string]int{"/fx/p1": 0, "/fx/p2": 0, "/fx/p3": 0},
		},
		{
			"tool claude-code",
			projectListScope{windowed: true, since: since, until: until, tool: "claude-code"},
			map[string]int{"/fx/p1": 1, "/fx/p2": 0, "/fx/p3": 1},
		},
		{
			"tool codex",
			projectListScope{windowed: true, since: since, until: until, tool: "codex"},
			map[string]int{"/fx/p1": 0, "/fx/p2": 1, "/fx/p3": 0},
		},
		{
			"tool codex since only",
			projectListScope{windowed: true, since: since, tool: "codex"},
			map[string]int{"/fx/p1": 0, "/fx/p2": 1, "/fx/p3": 0},
		},
		{
			"model m-a (token_usage)",
			projectListScope{windowed: true, since: since, until: until, model: "m-a"},
			map[string]int{"/fx/p1": 1},
		},
		{
			"model m-b (api_turns)",
			projectListScope{windowed: true, since: since, until: until, model: "m-b"},
			map[string]int{"/fx/p2": 1},
		},
		{
			"model nobody used",
			projectListScope{windowed: true, since: since, until: until, model: "m-none"},
			map[string]int{},
		},
		{
			"tool and model",
			projectListScope{windowed: true, since: since, until: until, tool: "codex", model: "m-a"},
			map[string]int{"/fx/p1": 0},
		},
		{
			"tool, model and project",
			projectListScope{windowed: true, since: since, tool: "claude-code", model: "m-a", project: "/fx/p1"},
			map[string]int{"/fx/p1": 1},
		},
		{
			"project only",
			projectListScope{windowed: true, since: since, until: until, project: "/fx/p2"},
			map[string]int{"/fx/p2": 1},
		},
		{
			"project filter naming the folded row",
			projectListScope{windowed: true, since: since, project: foldedProjectRoot},
			map[string]int{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, args := projectListQuery(tc.sc)
			got := runProjectListQuery(t, database, q, args)
			ref := runProjectListQuery(t, database, referenceProjectListQuery(t, q), args)
			if !reflect.DeepEqual(got, ref) {
				t.Fatalf("EXISTS form differs from the IN form:\n got %+v\nwant %+v", got, ref)
			}
			counts := map[string]int{}
			for _, r := range got {
				counts[r.RootPath] = r.SessionCount
			}
			if !reflect.DeepEqual(counts, tc.want) {
				t.Errorf("session counts = %v, want %v", counts, tc.want)
			}
		})
	}
}

// TestProjectListWindowedPlanSeeksSessionIndex pins the plan the v1.49.1
// fix depends on, against the real migrated schema: no CORRELATED LIST
// SUBQUERY anywhere in the windowed list, and the session count's action
// probe is a seek on idx_actions_session_ts (session_id=? AND timestamp
// ...), one per session, not a scan of the project's window per session.
// The unary + on a.project_id is what keeps the planner off the covering
// idx_actions_project_ts; dropping it fails this test.
func TestProjectListWindowedPlanSeeksSessionIndex(t *testing.T) {
	since := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	until := since.AddDate(0, 0, 30)
	database := seedProjectListFixture(t, since, until)

	for _, tc := range []struct {
		name string
		sc   projectListScope
		seek string
	}{
		{
			"since only",
			projectListScope{windowed: true, since: since},
			"USING INDEX idx_actions_session_ts (session_id=? AND timestamp>?)",
		},
		{
			"since and until",
			projectListScope{windowed: true, since: since, until: until},
			"USING INDEX idx_actions_session_ts (session_id=? AND timestamp>? AND timestamp<?)",
		},
		{
			"tool and model",
			projectListScope{windowed: true, since: since, tool: "codex", model: "m-a"},
			"USING INDEX idx_actions_session_ts (session_id=? AND timestamp>?)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, args := projectListQuery(tc.sc)
			plan := explainQueryPlan(t, database, q, args)
			for _, n := range plan {
				if strings.Contains(n.detail, "CORRELATED LIST SUBQUERY") {
					t.Errorf("plan has a correlated list subquery: %q\n%s", n.detail, planText(plan))
				}
			}
			// The session count is the subquery that searches s (sessions);
			// its action probe is a sibling node under the same parent.
			parent := -1
			for _, n := range plan {
				if strings.HasPrefix(n.detail, "SEARCH s ") {
					parent = n.parent
				}
			}
			if parent < 0 {
				t.Fatalf("no SEARCH s node in the plan:\n%s", planText(plan))
			}
			found := false
			for _, n := range plan {
				if n.parent == parent && strings.HasPrefix(n.detail, "SEARCH a ") && strings.Contains(n.detail, tc.seek) {
					found = true
				}
			}
			if !found {
				t.Errorf("session count does not seek %q:\n%s", tc.seek, planText(plan))
			}
		})
	}

	// The reference IN form plans as the correlated list subquery this lane
	// removed, so the assertion above is a real discriminator.
	q, args := projectListQuery(projectListScope{windowed: true, since: since})
	if !strings.Contains(planText(explainQueryPlan(t, database, referenceProjectListQuery(t, q), args)), "CORRELATED LIST SUBQUERY") {
		t.Error("the reference IN form no longer plans as a correlated list subquery; this test no longer discriminates")
	}
}

type planNode struct {
	id, parent int
	detail     string
}

func explainQueryPlan(t *testing.T, database *sql.DB, q string, args []any) []planNode {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var out []planNode
	for rows.Next() {
		var n planNode
		var notused int
		if err := rows.Scan(&n.id, &n.parent, &notused, &n.detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func planText(plan []planNode) string {
	var b strings.Builder
	for _, n := range plan {
		b.WriteString(n.detail)
		b.WriteString("\n")
	}
	return b.String()
}
