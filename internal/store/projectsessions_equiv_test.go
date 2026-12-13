package store

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"
)

// projectSessionsUnionFormV1491 is loadProjectSessionsQuery as v1.49.1
// shipped it, byte for byte: every activity table as one UNION arm. The
// v1.49.2 text (lane WATCHPROJ D2-7) probes api_turns, token_usage and
// summary_calls per candidate session instead; this is the reference it must
// agree with.
const projectSessionsUnionFormV1491 = `
	SELECT id, tool, started_at, COALESCE(ended_at, '')
	  FROM sessions s
	 WHERE s.project_id = ?
	   AND (
	     (s.started_at >= ? AND s.started_at < ?)
	     OR s.id IN (
	       SELECT session_id FROM actions
	        WHERE project_id = ? AND timestamp >= ? AND timestamp < ?
	       UNION
	       SELECT session_id FROM file_changes
	        WHERE project_id = ? AND saved_at >= ? AND saved_at < ? AND session_id IS NOT NULL
	       UNION
	       SELECT session_id FROM api_turns
	        WHERE timestamp >= ? AND timestamp < ? AND session_id IS NOT NULL
	       UNION
	       SELECT session_id FROM token_usage
	        WHERE timestamp >= ? AND timestamp < ?
	       UNION
	       SELECT session_id FROM summary_calls
	        WHERE timestamp >= ? AND timestamp < ? AND session_id IS NOT NULL
	     )
	   )
	 ORDER BY s.started_at`

// TestLoadProjectSessionsMatchesTheUnionForm seeds one session per way a
// session can qualify (or nearly qualify) for a project's window and checks
// that LoadProjectSessions returns exactly the expected sessions, in the
// same order as the v1.49.1 UNION text, for each project and for a project
// with no sessions.
func TestLoadProjectSessionsMatchesTheUnionForm(t *testing.T) {
	t.Parallel()
	s, db := newTestStore(t)
	ctx := context.Background()
	p, err := s.UpsertProject(ctx, "/repo/equiv-p", "")
	if err != nil {
		t.Fatalf("UpsertProject p: %v", err)
	}
	q, err := s.UpsertProject(ctx, "/repo/equiv-q", "")
	if err != nil {
		t.Fatalf("UpsertProject q: %v", err)
	}
	empty, err := s.UpsertProject(ctx, "/repo/equiv-empty", "")
	if err != nil {
		t.Fatalf("UpsertProject empty: %v", err)
	}

	w0 := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	w1 := w0.Add(24 * time.Hour)
	in := w0.Add(3 * time.Hour)
	ts := func(t time.Time) string { return t.Format(time.RFC3339Nano) }
	// before is a distinct pre-window start per session, so the ORDER BY
	// started_at the two forms share is a total order.
	n := 0
	before := func() string { n++; return ts(w0.Add(-time.Duration(40+n) * time.Hour)) }

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("seed %q: %v", query, err)
		}
	}
	session := func(id string, project int64, started string) {
		exec(`INSERT INTO sessions (id, project_id, tool, started_at) VALUES (?, ?, 'claude-code', ?)`, id, project, started)
	}
	action := func(sessionID string, project int64, at time.Time) {
		exec(`INSERT INTO actions (session_id, project_id, timestamp, action_type, tool, success, target)
		      VALUES (?, ?, ?, 'user_prompt', 'claude-code', 1, 'x')`, sessionID, project, ts(at))
	}
	fileChange := func(sessionID string, project int64, at time.Time) {
		exec(`INSERT INTO file_changes (session_id, project_id, file_path_hash, actor, source, saved_at)
		      VALUES (?, ?, ?, 'ai', 'tool', ?)`, sessionID, project, sessionID+ts(at), ts(at))
	}
	apiTurn := func(sessionID string, at time.Time) {
		exec(`INSERT INTO api_turns (session_id, timestamp, provider, model, input_tokens, output_tokens)
		      VALUES (?, ?, 'anthropic', 'claude-opus-4', 1, 1)`, sessionID, ts(at))
	}
	tokenUsage := func(sessionID string, at time.Time) {
		exec(`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens, source, source_file, source_event_id)
		      VALUES (?, ?, 'claude-code', 'claude-opus-4', 1, 1, 'jsonl', '/tmp/x.jsonl', ?)`, sessionID, ts(at), sessionID+ts(at))
	}
	summaryCall := func(sessionID string, at time.Time) {
		exec(`INSERT INTO summary_calls (session_id, timestamp, model) VALUES (?, ?, 'claude-haiku-4')`, sessionID, ts(at))
	}

	// Project p.
	session("p-started-in", p, ts(in))
	session("p-started-at-w0", p, ts(w0))
	session("p-started-at-w1", p, ts(w1)) // until is exclusive
	session("p-action", p, before())
	action("p-action", p, in)
	session("p-action-other-project", p, before())
	action("p-action-other-project", q, in) // the action arm is scoped to p
	session("p-file-change", p, before())
	fileChange("p-file-change", p, in)
	session("p-file-change-other-project", p, before())
	fileChange("p-file-change-other-project", q, in)
	session("p-api-turn", p, before())
	apiTurn("p-api-turn", in)
	session("p-api-turn-at-w0", p, before())
	apiTurn("p-api-turn-at-w0", w0)
	session("p-token-usage", p, before())
	tokenUsage("p-token-usage", in)
	session("p-token-usage-at-w1", p, before())
	tokenUsage("p-token-usage-at-w1", w1)
	session("p-summary-call", p, before())
	summaryCall("p-summary-call", in)
	session("p-quiet", p, before())
	action("p-quiet", p, w0.Add(-time.Hour))
	apiTurn("p-quiet", w1.Add(time.Hour))
	tokenUsage("p-quiet", w0.Add(-time.Minute))
	summaryCall("p-quiet", w1)
	session("p-everything", p, before())
	action("p-everything", p, in)
	fileChange("p-everything", p, in)
	apiTurn("p-everything", in)
	tokenUsage("p-everything", in)
	summaryCall("p-everything", in)

	// Project q: its own sessions never leak into p's list.
	session("q-started-in", q, ts(in))
	session("q-api-turn", q, before())
	apiTurn("q-api-turn", in)
	session("q-quiet", q, before())

	// Rows with no session (summary_calls.session_id is nullable; a NULL
	// matches nothing in either form).
	exec(`INSERT INTO summary_calls (session_id, timestamp, model) VALUES (NULL, ?, 'claude-haiku-4')`, ts(in))

	reference := func(project int64) []string {
		t.Helper()
		a, b := ts(w0), ts(w1)
		rows, err := db.QueryContext(ctx, projectSessionsUnionFormV1491,
			project, a, b, project, a, b, project, a, b, a, b, a, b, a, b)
		if err != nil {
			t.Fatalf("reference query: %v", err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var id, tool, started string
			var ended sql.NullString
			if err := rows.Scan(&id, &tool, &started, &ended); err != nil {
				t.Fatalf("reference scan: %v", err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("reference rows: %v", err)
		}
		return out
	}

	cases := []struct {
		name    string
		project int64
		want    []string
	}{
		{"p", p, []string{
			"p-started-at-w0", "p-started-in",
			"p-action", "p-file-change", "p-api-turn", "p-api-turn-at-w0",
			"p-token-usage", "p-summary-call", "p-everything",
		}},
		{"q", q, []string{"q-started-in", "q-api-turn"}},
		{"empty", empty, nil},
	}
	for _, tc := range cases {
		got, err := s.LoadProjectSessions(ctx, tc.project, w0, w1)
		if err != nil {
			t.Fatalf("%s: LoadProjectSessions: %v", tc.name, err)
		}
		var gotIDs []string
		for _, sess := range got {
			gotIDs = append(gotIDs, sess.ID)
		}
		if ref := reference(tc.project); !slices.Equal(gotIDs, ref) {
			t.Errorf("%s: LoadProjectSessions = %v, the v1.49.1 union form = %v", tc.name, gotIDs, ref)
		}
		want := slices.Clone(tc.want)
		slices.Sort(want)
		sorted := slices.Clone(gotIDs)
		slices.Sort(sorted)
		if !slices.Equal(sorted, want) {
			t.Errorf("%s: LoadProjectSessions = %v, want the set %v", tc.name, gotIDs, want)
		}
	}
}
