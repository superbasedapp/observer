package dashboard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
	"github.com/marmutapp/superbased-observer/internal/platform/sqlitedsn"
	"github.com/marmutapp/superbased-observer/internal/spendverdict"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The two tests in this file measure the Projects list handler on a large
// database (lane PROJ-PERF, v1.49.1). Both are skipped unless their
// environment variable is set, so they never run in CI.
//
// Generate a node-shaped synthetic database on the real migrated schema
// (400 projects, 3,000 sessions, 4.5M actions with about 16% in the last
// 30 days, 2M token_usage rows, 200k api_turns, 300k file_changes, 30k
// commits; scale with the _ACTIONS / _TOKENS variables):
//
//	OBSERVER_PROJECTS_PERF_GEN=/path/perf.db go test ./internal/intelligence/dashboard/ -run TestProjectsPerfGenerate -v -timeout 60m
//
// Time each part of handleProjects against a database (opened read-only;
// a copy of a node database works too, as long as its schema matches this
// build):
//
//	OBSERVER_PROJECTS_PERF_DB=/path/perf.db go test ./internal/intelligence/dashboard/ -run TestProjectsPerfTiming -v -timeout 60m

const (
	perfGenEnv    = "OBSERVER_PROJECTS_PERF_GEN"
	perfDBEnv     = "OBSERVER_PROJECTS_PERF_DB"
	perfActEnv    = "OBSERVER_PROJECTS_PERF_ACTIONS"
	perfTokEnv    = "OBSERVER_PROJECTS_PERF_TOKENS"
	perfOldLimit  = "OBSERVER_PROJECTS_PERF_OLD_TIMEOUT" // seconds for the pre-fix IN form; default 120
	perfProjects  = 400
	perfSessions  = 3000
	perfAPITurns  = 200_000
	perfFileChg   = 300_000
	perfCommits   = 30_000
	perfWindowPct = 16 // percent of sessions (and so of activity) in the last 30 days
)

func perfEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		t.Fatalf("%s=%q: want a positive integer", name, v)
	}
	return n
}

// TestProjectsPerfGenerate writes the synthetic database. Every expression
// is deterministic in the row number (a multiplicative hash), so two runs
// give the same shape; only the anchor (now) moves.
func TestProjectsPerfGenerate(t *testing.T) {
	path := os.Getenv(perfGenEnv)
	if path == "" {
		t.Skip(perfGenEnv + " not set")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("%s already exists; give a new path", path)
	}
	nActions := perfEnvInt(t, perfActEnv, 4_500_000)
	nTokens := perfEnvInt(t, perfTokEnv, 2_000_000)
	ctx := context.Background()
	database, err := openTestDB(ctx, db.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	nowEpoch := time.Now().UTC().Unix()

	exec := func(label, q string, args ...any) {
		t.Helper()
		start := time.Now()
		if _, err := database.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v\n%s", label, err, q)
		}
		t.Logf("%-28s %v", label, time.Since(start).Round(time.Millisecond))
	}
	// u(x, k) is a deterministic pseudo-uniform value in [0,1) for row x.
	u := func(x string, k int) string {
		return fmt.Sprintf("((((%s) * %d) %% 1000003) / 1000003.0)", x, 2654435761+k*40503)
	}
	ts := func(epochExpr string) string {
		return "strftime('%Y-%m-%dT%H:%M:%fZ', " + epochExpr + ", 'unixepoch')"
	}

	// Drop the secondary indexes of the bulk tables and rebuild them from
	// their own migrated text afterwards: the same indexes, built once over
	// the data instead of row by row.
	type idx struct{ name, sql string }
	var idxs []idx
	rows, err := database.QueryContext(ctx, `SELECT name, sql FROM sqlite_master
		WHERE type = 'index' AND sql IS NOT NULL AND tbl_name IN ('actions', 'token_usage', 'api_turns', 'file_changes')`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var i idx
		if err := rows.Scan(&i.name, &i.sql); err != nil {
			t.Fatal(err)
		}
		idxs = append(idxs, i)
	}
	rows.Close()
	for _, i := range idxs {
		exec("drop "+i.name, `DROP INDEX `+i.name)
	}

	exec("projects", `WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM g WHERE i < ?)
		INSERT INTO projects (id, root_path, name, created_at)
		SELECT i, '/perf/project-' || i, 'project-' || i, `+ts("? - 600*86400")+` FROM g`, perfProjects, nowEpoch)

	// Sessions: project skewed toward low ids (u^3), 16% started in the last
	// 30 days, the rest over the 510 days before; each runs up to 8 hours.
	exec("temp sessions", `CREATE TEMP TABLE perf_sess (i INTEGER PRIMARY KEY, id TEXT, project_id INT, tool TEXT, start_epoch INT, dur INT)`)
	exec("temp sessions fill", `WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM g WHERE i < ?)
		INSERT INTO perf_sess (i, id, project_id, tool, start_epoch, dur)
		SELECT i, 'perf-sess-' || i,
		       1 + CAST(? * `+u("i", 1)+` * `+u("i", 1)+` * `+u("i", 1)+` AS INT),
		       CASE i % 4 WHEN 0 THEN 'claude-code' WHEN 1 THEN 'codex' WHEN 2 THEN 'cursor' ELSE 'claude-code' END,
		       CASE WHEN i % 100 < ? THEN ? - CAST(`+u("i", 2)+` * 30 * 86400 AS INT) - 8*3600
		            ELSE ? - 30*86400 - CAST(`+u("i", 2)+` * 510 * 86400 AS INT) - 8*3600 END,
		       60 + CAST(`+u("i", 3)+` * 8 * 3600 AS INT)
		FROM g`, perfSessions, perfProjects, perfWindowPct, nowEpoch, nowEpoch)
	exec("sessions", `INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at)
		SELECT id, project_id, tool, 'claude-sonnet-4-5', `+ts("start_epoch")+`, `+ts("start_epoch + dur")+` FROM perf_sess`)

	// A session index skewed toward low ids (u^2), so a few sessions are long.
	pickSess := func(x string, k int) string {
		return "(1 + CAST(" + strconv.Itoa(perfSessions) + " * " + u(x, k) + " * " + u(x, k) + " AS INT))"
	}
	// Actions: 2% filed under a neighbouring project (a session that moved
	// between projects).
	exec("actions", `WITH RECURSIVE g(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM g WHERE j < ?)
		INSERT INTO actions (session_id, project_id, timestamp, action_type, tool, target, raw_tool_name, success, source_file, source_event_id)
		SELECT s.id,
		       CASE WHEN g.j % 50 = 0 THEN 1 + (s.project_id % ?) ELSE s.project_id END,
		       `+ts("s.start_epoch + CAST("+u("g.j", 5)+" * s.dur AS INT)")+`,
		       CASE g.j % 5 WHEN 0 THEN 'read_file' WHEN 1 THEN 'edit_file' WHEN 2 THEN 'run_command' WHEN 3 THEN 'search_text' ELSE 'user_prompt' END,
		       s.tool, 'file-' || (g.j % 5000), 'Edit', 1, 'perf-actions', 'a-' || g.j
		FROM g JOIN perf_sess s ON s.i = `+pickSess("g.j", 4), nActions, perfProjects)
	exec("token_usage", `WITH RECURSIVE g(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM g WHERE j < ?)
		INSERT INTO token_usage (session_id, timestamp, tool, source, model, input_tokens, output_tokens,
		                         cache_read_tokens, cache_creation_tokens, reliability, source_file, source_event_id, message_id)
		SELECT s.id, `+ts("s.start_epoch + CAST("+u("g.j", 7)+" * s.dur AS INT)")+`, s.tool, 'jsonl',
		       CASE g.j % 7 WHEN 0 THEN 'claude-haiku-4-5' WHEN 1 THEN 'gpt-5-codex' WHEN 2 THEN 'perf-unpriced-model' ELSE 'claude-sonnet-4-5' END,
		       100 + g.j % 5000, 20 + g.j % 900, g.j % 40000, g.j % 3000, 'accurate', 'perf-tokens', 't-' || g.j, 'm-' || g.j
		FROM g JOIN perf_sess s ON s.i = `+pickSess("g.j", 6), nTokens)
	exec("api_turns", `WITH RECURSIVE g(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM g WHERE j < ?)
		INSERT INTO api_turns (session_id, timestamp, provider, model, input_tokens, output_tokens, cache_read_tokens, request_id)
		SELECT s.id, `+ts("s.start_epoch + CAST("+u("g.j", 9)+" * s.dur AS INT)")+`, 'anthropic', 'claude-sonnet-4-5',
		       100 + g.j % 5000, 20 + g.j % 900, g.j % 40000, 'req-' || g.j
		FROM g JOIN perf_sess s ON s.i = `+pickSess("g.j", 8), perfAPITurns)
	exec("file_changes", `WITH RECURSIVE g(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM g WHERE j < ?)
		INSERT INTO file_changes (session_id, project_id, action_id, file_path_hash, input_digest, language, category,
		                          actor, source, added_code, modified_code, added_comment, saved_at)
		SELECT s.id, s.project_id, g.j, 'h-' || (g.j % 9000), 'd-' || g.j, 'go', 'code', 'ai', 'tool',
		       g.j % 40, g.j % 7, g.j % 5, `+ts("s.start_epoch + CAST("+u("g.j", 11)+" * s.dur AS INT)")+`
		FROM g JOIN perf_sess s ON s.i = `+pickSess("g.j", 10), perfFileChg)
	exec("project_commits", `WITH RECURSIVE g(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM g WHERE j < ?)
		INSERT INTO project_commits (project_id, sha, authored_at, committed_at, scanned_at)
		SELECT 1 + CAST(? * `+u("g.j", 12)+` * `+u("g.j", 12)+` AS INT), 'sha-' || g.j,
		       `+ts("? - CAST("+u("g.j", 13)+" * 540 * 86400 AS INT)")+`,
		       `+ts("? - CAST("+u("g.j", 13)+" * 540 * 86400 AS INT)")+`,
		       `+ts("?")+` FROM g`, perfCommits, perfProjects, nowEpoch, nowEpoch, nowEpoch)
	exec("project_commit_scan", `INSERT INTO project_commit_scan (project_id, last_sha, last_scan_at)
		SELECT id, 'sha', `+ts("?")+` FROM projects WHERE id % 3 = 0`, nowEpoch)
	exec("drop temp sessions", `DROP TABLE perf_sess`)

	for _, i := range idxs {
		exec("index "+i.name, i.sql)
	}
	// The node keeps its spend verdicts current (every Summary read refreshes
	// changed sessions); derive them once so the timing reads steady state.
	start := time.Now()
	n, err := spendverdict.Refresh(ctx, database, spendverdict.Options{})
	if err != nil {
		t.Fatalf("spendverdict.Refresh: %v", err)
	}
	t.Logf("%-28s %v (%d sessions)", "spend verdicts", time.Since(start).Round(time.Millisecond), n)

	for _, tb := range []string{"projects", "sessions", "actions", "token_usage", "api_turns", "file_changes", "project_commits", "spend_verdict_token", "spend_verdict_proxy"} {
		var c int64
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tb).Scan(&c); err != nil {
			t.Fatal(err)
		}
		t.Logf("rows %-22s %d", tb, c)
	}
	since := time.Unix(nowEpoch, 0).UTC().AddDate(0, 0, -30).Format(time.RFC3339Nano)
	var inWin int64
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM actions WHERE timestamp >= ?`, since).Scan(&inWin); err != nil {
		t.Fatal(err)
	}
	t.Logf("rows actions in last 30 days %d", inWin)
}

// TestProjectsPerfTiming times each part of handleProjects for the page's
// default request (days=30), plus the pre-fix IN form of the list query
// (bounded by a timeout) and the unwindowed list for comparison.
func TestProjectsPerfTiming(t *testing.T) {
	path := os.Getenv(perfDBEnv)
	if path == "" {
		t.Skip(perfDBEnv + " not set")
	}
	ctx := context.Background()
	// sqlitedsn.Escape keeps a path holding ?, # or % from being read as the
	// URI's query, fragment or an escape.
	database, err := sql.Open("sqlite", "file:"+sqlitedsn.Escape(path)+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	st := store.New(database)
	engine := cost.NewEngine(config.IntelligenceConfig{})
	oldLimit := time.Duration(perfEnvInt(t, perfOldLimit, 120)) * time.Second

	timeIt := func(label string, fn func() error) time.Duration {
		t.Helper()
		start := time.Now()
		err := fn()
		d := time.Since(start)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			t.Logf("%-46s did not finish in %v", label, d.Round(time.Millisecond))
		case err != nil:
			t.Errorf("%s: %v", label, err)
		default:
			t.Logf("%-46s %v", label, d.Round(time.Millisecond))
		}
		return d
	}
	runList := func(ctx context.Context, q string, args []any) (int, error) {
		rows, err := database.QueryContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			n++
		}
		if err := rows.Err(); err != nil {
			return n, err
		}
		return n, ctx.Err()
	}

	sc := projectListScopeFrom(httptest.NewRequest(http.MethodGet, "/api/projects?days=30", nil))
	until := time.Now().UTC()
	since := sc.since
	q, args := projectListQuery(sc)
	unwinQ, unwinArgs := projectListQuery(projectListScope{})

	for pass := 1; pass <= 2; pass++ {
		t.Logf("--- pass %d ---", pass)
		timeIt("list query, unwindowed", func() error { _, err := runList(ctx, unwinQ, unwinArgs); return err })
		timeIt("list query, days=30 (EXISTS)", func() error { _, err := runList(ctx, q, args); return err })
		timeIt("attachProjectExecution", func() error {
			type row struct {
				ID     int64
				Mix    map[string]int
				TwinOf int64
				Twins  []int64
			}
			ids, err := database.QueryContext(ctx, `SELECT id FROM projects`)
			if err != nil {
				return err
			}
			var rs []row
			for ids.Next() {
				var r row
				if err := ids.Scan(&r.ID); err != nil {
					ids.Close()
					return err
				}
				rs = append(rs, r)
			}
			ids.Close()
			return attachProjectExecution(ctx, st, rs, func(r *row) (int64, *map[string]int, *int64, *[]int64) {
				return r.ID, &r.Mix, &r.TwinOf, &r.Twins
			})
		})
		timeIt("store.LoadProjectListExtras", func() error {
			_, err := st.LoadProjectListExtras(ctx, since, until)
			return err
		})
		timeIt("CostEngine.Summary GroupByProject (no row cache)", func() error {
			_, err := engine.Summary(ctx, database, cost.Options{GroupBy: cost.GroupByProject, Since: since, Until: until, Limit: 1_000_000})
			return err
		})
		cached := cost.WithRowCache(ctx)
		timeIt("CostEngine.Summary GroupByProject (row cache)", func() error {
			_, err := engine.Summary(cached, database, cost.Options{GroupBy: cost.GroupByProject, Since: since, Until: until, Limit: 1_000_000})
			return err
		})
	}

	// How the window's rows reach a price. A model that is not an exact
	// pricing-table key walks the family ladder. Before the table cached its
	// family list (cost.Table.families), every such row rebuilt and sorted the
	// list from the whole table: on the synthetic database that was 6.8 s of
	// Summary's 7.3 s rollup.
	bySource := map[cost.PricingSource]int64{}
	for _, tbl := range []string{"token_usage", "api_turns"} {
		mrows, err := database.QueryContext(ctx, `SELECT COALESCE(model, ''), COUNT(*) FROM `+tbl+
			` WHERE timestamp >= ? AND timestamp < ? GROUP BY 1 ORDER BY 2 DESC`,
			since.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano))
		if err != nil {
			t.Fatal(err)
		}
		for mrows.Next() {
			var model string
			var n int64
			if err := mrows.Scan(&model, &n); err != nil {
				t.Fatal(err)
			}
			_, src, _ := engine.LookupWithSourceAt(model, until)
			bySource[src] += n
			if src != cost.PricingSourceExact {
				t.Logf("window %-11s %-40q %8d rows priced via %s", tbl, model, n, src)
			}
		}
		if err := mrows.Err(); err != nil {
			t.Fatal(err)
		}
		mrows.Close()
	}
	t.Logf("window rows by pricing path: %v", bySource)

	s, err := New(Options{DB: database, DBPath: path, CostEngine: engine})
	if err != nil {
		t.Logf("whole handler skipped: New: %v", err)
	} else {
		for pass := 1; pass <= 2; pass++ {
			timeIt(fmt.Sprintf("GET /api/projects?days=30 (handler, pass %d)", pass), func() error {
				rr := httptest.NewRecorder()
				s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/projects?days=30", nil))
				if rr.Code != http.StatusOK {
					return fmt.Errorf("status %d: %s", rr.Code, rr.Body.String())
				}
				return nil
			})
		}
	}

	oldCtx, cancel := context.WithTimeout(ctx, oldLimit)
	defer cancel()
	timeIt(fmt.Sprintf("list query, days=30 (pre-fix IN form, %v cap)", oldLimit), func() error {
		_, err := runList(oldCtx, referenceProjectListQuery(t, q), args)
		if oldCtx.Err() != nil {
			return context.DeadlineExceeded
		}
		return err
	})
}
