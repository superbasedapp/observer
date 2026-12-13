package cost

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/platform/sqlitedsn"

	_ "modernc.org/sqlite" // the driver the node uses
)

// TestLoadRowsPerfTiming times the two per-window loaders behind Summary on
// a large database (v1.49.2 D2-7: loadJSONLRows was about 8 us a row), with
// the bare walk of the same token_usage rows for scale. Skipped unless
// OBSERVER_PROJECTS_PERF_DB names a database (TestProjectsPerfGenerate in
// internal/intelligence/dashboard writes one), opened read-only:
//
//	OBSERVER_PROJECTS_PERF_DB=/path/perf.db go test ./internal/intelligence/cost/ -run TestLoadRowsPerfTiming -v -timeout 30m
func TestLoadRowsPerfTiming(t *testing.T) {
	path := os.Getenv("OBSERVER_PROJECTS_PERF_DB")
	if path == "" {
		t.Skip("OBSERVER_PROJECTS_PERF_DB not set")
	}
	ctx := context.Background()
	database, err := sql.Open("sqlite", "file:"+sqlitedsn.Escape(path)+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	e := NewEngine(config.IntelligenceConfig{})
	until := time.Now().UTC()
	since := until.AddDate(0, 0, -30)
	opts := Options{GroupBy: GroupByProject, Since: since, Until: until}
	perRow := func(d time.Duration, n int) float64 {
		if n == 0 {
			return 0
		}
		return float64(d.Microseconds()) / float64(n)
	}
	for pass := 1; pass <= 7; pass++ {
		start := time.Now()
		var walked int
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM token_usage WHERE timestamp >= ? AND timestamp < ?`,
			since.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano)).Scan(&walked); err != nil {
			t.Fatal(err)
		}
		t.Logf("pass %d: token_usage window walk   %8d rows %8v", pass, walked, time.Since(start).Round(time.Millisecond))

		start = time.Now()
		jsonl, err := e.loadJSONLRows(ctx, database, opts, since, true)
		if err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		t.Logf("pass %d: loadJSONLRows            %8d rows %8v  %.2f us/row", pass, len(jsonl), d.Round(time.Millisecond), perRow(d, len(jsonl)))

		start = time.Now()
		proxy, err := e.loadProxyRows(ctx, database, opts, since, true)
		if err != nil {
			t.Fatal(err)
		}
		d = time.Since(start)
		t.Logf("pass %d: loadProxyRows            %8d rows %8v  %.2f us/row", pass, len(proxy), d.Round(time.Millisecond), perRow(d, len(proxy)))
	}
}
