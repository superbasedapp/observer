package cost

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/spendverdict"
)

// TestLoadJSONLRowsResolvesProjectPathsLikeTheJoin pins v1.49.2 D2-7: an
// unfiltered token_usage read no longer joins sessions and projects per row,
// and resolves each session's project path afterwards. Every row must carry
// the path the per-row LEFT JOIN gives (the session's project root), in the
// order the join form returns them, and a project-scoped read (which still
// joins) must agree. (A row whose session has no sessions row cannot be
// stored: token_usage.session_id is a foreign key the store enforces.)
func TestLoadJSONLRowsResolvesProjectPathsLikeTheJoin(t *testing.T) {
	ctx := context.Background()
	database := openTestDB(t)
	base := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	fa := seedSession(t, database, "/p/a", "sa1", "claude-code")
	fa2 := seedSessionInProject(t, database, fa, "sa2", "codex")
	fb := seedSession(t, database, "/p/b", "sb1", "claude-code")
	for i, f := range []fixture{fa, fb, fa2, fa, fb, fa2, fa} {
		insertTokenUsageWithEventID(t, database, f, base.Add(time.Duration(i)*time.Minute), "claude-code", "claude-sonnet-4-5", 100, 10, "accurate", "e"+string(rune('a'+i)))
	}
	since := base.Add(-time.Hour)
	// The join form, as loadJSONLRows ran it for every read before v1.49.2.
	ref, err := database.QueryContext(ctx, `SELECT COALESCE(tu.source_event_id, ''), COALESCE(p.root_path, '')
	      FROM token_usage tu
	      LEFT JOIN sessions s ON s.id = tu.session_id
	      LEFT JOIN projects p ON p.id = s.project_id
	     WHERE `+spendverdict.UnpairedShadowRow("tu")+` AND tu.timestamp >= ?`, since.Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for ref.Next() {
		var id, path string
		if err := ref.Scan(&id, &path); err != nil {
			t.Fatal(err)
		}
		want = append(want, id+"="+path)
	}
	ref.Close()
	if err := ref.Err(); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(config.IntelligenceConfig{})
	rows, err := e.loadJSONLRows(ctx, database, Options{}, since, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.turnID+"="+r.projectPath)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("unfiltered rows (turn=path):\n got %v\nwant %v (the per-row join)", got, want)
	}

	scoped, err := e.loadJSONLRows(ctx, database, Options{ProjectID: fa.projectID}, since, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped) != 5 {
		t.Fatalf("project-scoped rows = %d, want 5", len(scoped))
	}
	for _, r := range scoped {
		if r.projectPath != "/p/a" {
			t.Fatalf("project-scoped row %s path = %q, want /p/a", r.turnID, r.projectPath)
		}
	}

	// No rows: no lookup, no error.
	empty, err := e.loadJSONLRows(ctx, database, Options{}, base.Add(time.Hour), false)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty window: rows=%d err=%v", len(empty), err)
	}
}
