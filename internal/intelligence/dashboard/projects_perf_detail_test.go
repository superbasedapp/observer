package dashboard

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
	"github.com/marmutapp/superbased-observer/internal/platform/sqlitedsn"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestProjectsPerfDetailTiming times the v1.49.2 D2-7 parts of the
// Projects page on a large database (the one TestProjectsPerfGenerate
// writes, or a migrated copy of a node database), opened read-only:
//
//   - the project detail's session list (store.LoadProjectSessions) for the
//     busiest project and a middling one, beside the v1.49.1 UNION form of
//     the same query (referenceProjectSessionsQuery), whose rows it must
//     equal;
//   - the list's all-time human-LOC check, with its plan;
//   - the 7-day and 30-day spend read five times a second apart under the
//     dashboard's row cache, each with its own `until = now`, as page loads
//     make it, then three times uncached;
//   - the list handler and the busiest project's detail handler, four
//     times each, a second apart.
//
// Skipped unless OBSERVER_PROJECTS_PERF_DB is set:
//
//	OBSERVER_PROJECTS_PERF_DB=/path/perf.db go test ./internal/intelligence/dashboard/ -run TestProjectsPerfDetailTiming -v -timeout 60m
func TestProjectsPerfDetailTiming(t *testing.T) {
	path := os.Getenv(perfDBEnv)
	if path == "" {
		t.Skip(perfDBEnv + " not set")
	}
	ctx := context.Background()
	database, err := sql.Open("sqlite", "file:"+sqlitedsn.Escape(path)+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	st := store.New(database)
	timeIt := func(label string, fn func() error) {
		t.Helper()
		start := time.Now()
		if err := fn(); err != nil {
			t.Errorf("%s: %v", label, err)
			return
		}
		t.Logf("%-58s %v", label, time.Since(start).Round(time.Millisecond))
	}

	// The busiest project by sessions, and the one at the median.
	var ids []int64
	rows, err := database.QueryContext(ctx, `SELECT project_id FROM sessions WHERE project_id IS NOT NULL GROUP BY project_id ORDER BY COUNT(*) DESC, project_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) == 0 {
		t.Fatal("no project has a session")
	}
	until := time.Now().UTC()
	since := until.AddDate(0, 0, -30)
	sinceStr, untilStr := since.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano)
	refIDs := func(pid int64) ([]string, error) {
		r, err := database.QueryContext(ctx, referenceProjectSessionsQuery,
			pid, sinceStr, untilStr, pid, sinceStr, untilStr, pid, sinceStr, untilStr,
			sinceStr, untilStr, sinceStr, untilStr, sinceStr, untilStr)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		var out []string
		for r.Next() {
			var id, tool, started, ended string
			if err := r.Scan(&id, &tool, &started, &ended); err != nil {
				return nil, err
			}
			out = append(out, id)
		}
		return out, r.Err()
	}
	for _, pick := range []struct {
		name string
		id   int64
	}{{"busiest", ids[0]}, {"median", ids[len(ids)/2]}} {
		for pass := 1; pass <= 2; pass++ {
			var got []string
			timeIt(fmt.Sprintf("LoadProjectSessions, %s project %d, pass %d", pick.name, pick.id, pass), func() error {
				sessions, err := st.LoadProjectSessions(ctx, pick.id, since, until)
				got = got[:0]
				for _, s := range sessions {
					got = append(got, s.ID)
				}
				return err
			})
			var want []string
			timeIt(fmt.Sprintf("  reference v1.49.1 UNION form, pass %d", pass), func() error {
				var err error
				want, err = refIDs(pick.id)
				return err
			})
			if !slices.Equal(got, want) {
				t.Errorf("%s project %d: LoadProjectSessions returned %d sessions, the reference form %d", pick.name, pick.id, len(got), len(want))
			}
			if pass == 1 {
				t.Logf("  %d sessions", len(got))
			}
		}
	}

	humanQ := `SELECT DISTINCT project_id FROM file_changes WHERE source IN (?, ?)`
	for pass := 1; pass <= 2; pass++ {
		timeIt(fmt.Sprintf("human-LOC check, pass %d", pass), func() error {
			r, err := database.QueryContext(ctx, humanQ, store.LOCSourceEditor, store.LOCSourceEditorEcho)
			if err != nil {
				return err
			}
			defer r.Close()
			for r.Next() {
			}
			return r.Err()
		})
	}
	plan, err := database.QueryContext(ctx, "EXPLAIN QUERY PLAN "+humanQ, store.LOCSourceEditor, store.LOCSourceEditorEcho)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for plan.Next() {
		var id, parent, notused int64
		var detail string
		if err := plan.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, detail)
	}
	plan.Close()
	t.Logf("  plan: %s", strings.Join(lines, " | "))

	// Page loads a second apart, each binding its own until = now, the way
	// the dashboard handlers do. 7 days fits the row cache (rowCacheMaxRows);
	// 30 days on this store does not, so it is read uncached either way.
	// Timings on this box are bimodal (about 2.2 s or 3.5 s for the same
	// 412k-row read), so each shape is sampled several times.
	for _, days := range []int{7, 30} {
		engine := cost.NewEngine(config.IntelligenceConfig{})
		cached := cost.WithRowCache(ctx)
		for load := 1; load <= 5; load++ {
			u := time.Now().UTC()
			timeIt(fmt.Sprintf("Summary GroupByProject %d days, row cache, load %d", days, load), func() error {
				_, err := engine.Summary(cached, database, cost.Options{GroupBy: cost.GroupByProject, Since: u.AddDate(0, 0, -days), Until: u, Limit: 1_000_000})
				return err
			})
			time.Sleep(time.Second)
		}
		for load := 1; load <= 3; load++ {
			u := time.Now().UTC()
			timeIt(fmt.Sprintf("Summary GroupByProject %d days, no cache, load %d", days, load), func() error {
				_, err := engine.Summary(ctx, database, cost.Options{GroupBy: cost.GroupByProject, Since: u.AddDate(0, 0, -days), Until: u, Limit: 1_000_000})
				return err
			})
		}
	}

	s, err := New(Options{DB: database, DBPath: path, CostEngine: cost.NewEngine(config.IntelligenceConfig{})})
	if err != nil {
		t.Logf("handler skipped: New: %v", err)
		return
	}
	for _, target := range []string{"/api/projects?days=30", fmt.Sprintf("/api/project/%d?days=30", ids[0])} {
		for pass := 1; pass <= 4; pass++ {
			if pass > 1 {
				time.Sleep(time.Second)
			}
			timeIt(fmt.Sprintf("GET %s (pass %d)", target, pass), func() error {
				rr := httptest.NewRecorder()
				s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, target, nil))
				if rr.Code != http.StatusOK {
					return fmt.Errorf("status %d: %.200s", rr.Code, rr.Body.String())
				}
				return nil
			})
		}
	}
}

// referenceProjectSessionsQuery is store.LoadProjectSessions' query as it
// shipped in v1.49.1 (one UNION of every in-window session id, three of its
// arms unscoped by project), kept verbatim so the timing above can show
// both and check they return the same sessions.
const referenceProjectSessionsQuery = `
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
