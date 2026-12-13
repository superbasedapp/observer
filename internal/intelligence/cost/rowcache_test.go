package cost

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

type rowCacheCase struct {
	name string
	opts Options
}

// TestRowCacheSummaryMatchesUncached is the equivalence proof for the
// 2026-09-27 raw-row cache (optimization review finding N4): for every
// group-by, filter and window, a Summary / TurnRows served through the cache
// — including windows answered by FILTERING a wider cached read — is deeply
// equal to the same call read straight from the database.
func TestRowCacheSummaryMatchesUncached(t *testing.T) {
	ctx := context.Background()
	for seed := int64(1); seed <= 3; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			database := openTestDB(t)
			rng := rand.New(rand.NewSource(seed))
			base := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
			now := base.Add(48 * time.Hour)
			fa := seedSession(t, database, "/p/a", "sa1", "claude-code")
			fa2 := seedSessionInProject(t, database, fa, "sa2", "codex")
			fb := seedSession(t, database, "/p/b", "sb1", "claude-code")
			fixtures := []fixture{fa, fa2, fb}
			models := []string{"claude-sonnet-4-5", "claude-opus-4-1", "gpt-5"}
			for i := 0; i < 240; i++ {
				f := fixtures[rng.Intn(len(fixtures))]
				ts := base.Add(time.Duration(rng.Intn(40*60)) * time.Minute)
				model := models[rng.Intn(len(models))]
				in, out := int64(100+rng.Intn(50)), int64(10+rng.Intn(20))
				tool := "claude-code"
				if f.sessionID == "sa2" {
					tool = "codex"
				}
				switch rng.Intn(4) {
				case 0: // proxy + JSONL twin sharing the request id
					id := fmt.Sprintf("msg_%d", i)
					insertAPITurnWithRequestID(t, database, f, ts, model, in, out, id)
					insertTokenUsageWithEventID(t, database, f, ts, tool, model, in, out, "accurate", id)
				case 1: // proxy + JSONL twin matched only by shape
					insertAPITurnWithRequestID(t, database, f, ts, model, in, out, fmt.Sprintf("resp_%d", i))
					insertTokenUsageWithEventID(t, database, f, ts, tool, model, in, out, "accurate", fmt.Sprintf("tk:%d", i))
				case 2: // JSONL only
					insertTokenUsageWithEventID(t, database, f, ts, tool, model, in, out, "approximate", fmt.Sprintf("j%d", i))
				default: // proxy only
					insertAPITurnWithRequestID(t, database, f, ts, model, in, out, fmt.Sprintf("p%d", i))
				}
			}
			if _, err := database.ExecContext(ctx, `UPDATE token_usage SET fast = 1 WHERE tool = 'codex' AND rowid % 3 = 0`); err != nil {
				t.Fatal(err)
			}

			e := NewEngine(config.IntelligenceConfig{})
			clock := func() time.Time { return now }
			// The cache's own clock sits inside the seeded rows (they run to
			// base+40h), so a window ending at "now" has rows after its Until
			// that the open-ended read must cut (v1.49.2 D2-7).
			cacheNow := base.Add(30 * time.Hour)
			e.rows.now = func() time.Time { return cacheNow }
			cases := []rowCacheCase{}
			windows := []struct {
				name         string
				since, until time.Time
			}{
				{"wide", base.Add(-time.Hour), time.Time{}},
				{"narrow", base.Add(20 * time.Hour), time.Time{}},
				{"narrower", base.Add(30*time.Hour + 7*time.Minute), time.Time{}},
				{"all-time", time.Time{}, time.Time{}},
				{"bounded", base.Add(10 * time.Hour), base.Add(25 * time.Hour)},
				{"until-now", base.Add(2 * time.Hour), cacheNow},
				{"until-now-narrower", base.Add(12 * time.Hour), cacheNow.Add(-20 * time.Second)},
				{"until-at-slack-edge", base.Add(3 * time.Hour), cacheNow.Add(-rowCacheOpenUntilSlack)},
				{"until-ahead", base.Add(12 * time.Hour), cacheNow.Add(6 * time.Hour)},
				{"until-on-a-row", base.Add(2 * time.Hour), base.Add(29*time.Hour + 30*time.Minute)},
			}
			filters := []struct {
				name string
				set  func(*Options)
			}{
				{"none", func(*Options) {}},
				{"project-root", func(o *Options) { o.ProjectRoot = "/p/a" }},
				{"project-id", func(o *Options) { o.ProjectID = fb.projectID }},
				{"tool", func(o *Options) { o.Tool = "codex" }},
			}
			groups := []GroupBy{GroupByModel, GroupByDay, GroupBySession, GroupByProject, GroupByTool, GroupByDayModel}
			for _, w := range windows {
				for _, f := range filters {
					for _, g := range groups {
						o := Options{Since: w.since, Until: w.until, GroupBy: g, Limit: 500, Now: clock}
						f.set(&o)
						cases = append(cases, rowCacheCase{name: w.name + "/" + f.name + "/" + string(g), opts: o})
					}
				}
			}
			cached := WithRowCache(ctx)
			// Two passes: the first populates (wide windows first, so the
			// narrower ones are answered by filtering), the second re-reads
			// every shape from a warm cache — which also proves a caller's
			// in-place mutation of its rows never reaches the cache.
			for pass := 0; pass < 2; pass++ {
				for _, c := range cases {
					want, err := e.Summary(ctx, database, c.opts)
					if err != nil {
						t.Fatal(err)
					}
					got, err := e.Summary(cached, database, c.opts)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("pass %d %s: cached Summary differs\n got=%+v\nwant=%+v", pass, c.name, got, want)
					}
					wantTurns, err := e.TurnRows(ctx, database, c.opts)
					if err != nil {
						t.Fatal(err)
					}
					gotTurns, err := e.TurnRows(cached, database, c.opts)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(gotTurns, wantTurns) {
						t.Fatalf("pass %d %s: cached TurnRows differ", pass, c.name)
					}
				}
			}
		})
	}
}

// TestRowCacheFreshness pins the freshness contract: an insert invalidates at
// once (fingerprint), an in-place UPDATE is invisible for at most rowCacheTTL,
// a narrower window is served from a wider entry without a read, and a wider
// window than the entry holds is a miss.
func TestRowCacheFreshness(t *testing.T) {
	ctx := WithRowCache(context.Background())
	database := openTestDB(t)
	base := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	f := seedSession(t, database, "/p/a", "s1", "claude-code")
	insertAPITurnWithRequestID(t, database, f, base, "claude-sonnet-4-5", 1000, 100, "r1")

	e := NewEngine(config.IntelligenceConfig{})
	var mu sync.Mutex
	clock := base.Add(time.Hour)
	e.rows.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	e.rows.afterFunc = func(time.Duration, func()) *time.Timer { return nil }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	opts := Options{Since: base.Add(-time.Hour), GroupBy: GroupByNone, Source: SourceProxy, Now: func() time.Time { return base.Add(time.Hour) }}
	total := func() int64 {
		t.Helper()
		s, err := e.Summary(ctx, database, opts)
		if err != nil {
			t.Fatal(err)
		}
		return s.TotalTokens.Input
	}
	if got := total(); got != 1000 {
		t.Fatalf("input = %d, want 1000", got)
	}
	// Insert: fingerprint moves, visible immediately.
	insertAPITurnWithRequestID(t, database, f, base.Add(time.Minute), "claude-sonnet-4-5", 500, 50, "r2")
	if got := total(); got != 1500 {
		t.Fatalf("after insert input = %d, want 1500 (an insert must invalidate the cache at once)", got)
	}
	// In-place UPDATE: invisible inside the TTL, visible after it.
	if _, err := database.ExecContext(context.Background(), `UPDATE api_turns SET input_tokens = 2000 WHERE request_id = 'r1'`); err != nil {
		t.Fatal(err)
	}
	if got := total(); got != 1500 {
		t.Fatalf("within TTL after UPDATE input = %d, want the cached 1500", got)
	}
	advance(rowCacheTTL)
	if got := total(); got != 2500 {
		t.Fatalf("after TTL input = %d, want 2500", got)
	}
	// A narrower window is a filter of the wide entry; a wider one is a miss
	// that re-reads (observable because it sees an UPDATE the entry predates).
	opts.Since = base.Add(30 * time.Second)
	if got := total(); got != 500 {
		t.Fatalf("narrow window input = %d, want 500", got)
	}
	if _, err := database.ExecContext(context.Background(), `UPDATE api_turns SET input_tokens = 3000 WHERE request_id = 'r1'`); err != nil {
		t.Fatal(err)
	}
	opts.Since = base.Add(-2 * time.Hour)
	if got := total(); got != 3500 {
		t.Fatalf("wider-than-cached window input = %d, want 3500 (a fresh read)", got)
	}
	// Without the context mark the cache is never consulted.
	if _, err := database.ExecContext(context.Background(), `UPDATE api_turns SET input_tokens = 4000 WHERE request_id = 'r1'`); err != nil {
		t.Fatal(err)
	}
	s, err := e.Summary(context.Background(), database, opts)
	if err != nil {
		t.Fatal(err)
	}
	if s.TotalTokens.Input != 4500 {
		t.Fatalf("unmarked context input = %d, want 4500 (uncached read)", s.TotalTokens.Input)
	}
}

// TestRowCacheKeyForUntil pins how a load's Until shapes its cache key
// (v1.49.2 lane WATCHPROJ D2-7): a bounded window that ends no earlier than
// rowCacheOpenUntilSlack before now is open-ended, so the next request's
// later Until finds it; an older Until and an all-time read keep an exact
// key.
func TestRowCacheKeyForUntil(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	since := now.Add(-30 * 24 * time.Hour)
	exact := func(u time.Time) string { return u.UTC().Format(time.RFC3339Nano) }
	cases := []struct {
		name         string
		since, until time.Time
		want         string
	}{
		{"no until", since, time.Time{}, ""},
		{"until now", since, now, rowCacheOpenUntil},
		{"until a second ago", since, now.Add(-time.Second), rowCacheOpenUntil},
		{"until at the slack edge", since, now.Add(-rowCacheOpenUntilSlack), rowCacheOpenUntil},
		{"until just past the slack", since, now.Add(-rowCacheOpenUntilSlack - time.Nanosecond), exact(now.Add(-rowCacheOpenUntilSlack - time.Nanosecond))},
		{"until in the future", since, now.Add(24 * time.Hour), rowCacheOpenUntil},
		{"a past month", since, now.Add(-7 * 24 * time.Hour), exact(now.Add(-7 * 24 * time.Hour))},
		{"all time until now", time.Time{}, now, exact(now)},
	}
	for _, tc := range cases {
		k, ok := rowCacheKeyFor(nil, "jsonl", Options{Until: tc.until}, tc.since, now)
		if !ok {
			t.Fatalf("%s: not cacheable", tc.name)
		}
		if k.until != tc.want {
			t.Errorf("%s: key until = %q, want %q", tc.name, k.until, tc.want)
		}
	}
	if _, ok := rowCacheKeyFor(nil, "jsonl", Options{Until: now, SessionIDs: []string{"s"}}, since, now); ok {
		t.Error("a session-scoped load is cacheable, want never cached")
	}
}

// TestRowCacheOpenUntilServesTheNextRequest is the D2-7 behaviour: a page
// that bounds its window with a fresh Until = now on every request reuses
// the previous request's read (an in-place UPDATE stays invisible inside the
// TTL, which only a cache hit can explain), still cuts rows at its own Until,
// and still re-reads on an insert. A window that ended before the slack keeps
// its exact key.
func TestRowCacheOpenUntilServesTheNextRequest(t *testing.T) {
	ctx := WithRowCache(context.Background())
	database := openTestDB(t)
	base := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	f := seedSession(t, database, "/p/a", "s1", "claude-code")
	insertAPITurnWithRequestID(t, database, f, base, "claude-sonnet-4-5", 1000, 100, "r1")

	e := NewEngine(config.IntelligenceConfig{})
	var mu sync.Mutex
	clock := base.Add(time.Hour)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	e.rows.now = now
	e.rows.afterFunc = func(time.Duration, func()) *time.Timer { return nil }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	total := func(until time.Time) int64 {
		t.Helper()
		s, err := e.Summary(ctx, database, Options{Since: base.Add(-time.Hour), Until: until, GroupBy: GroupByNone, Source: SourceProxy, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return s.TotalTokens.Input
	}
	update := func(n int) {
		t.Helper()
		if _, err := database.ExecContext(context.Background(), `UPDATE api_turns SET input_tokens = ? WHERE request_id = 'r1'`, n); err != nil {
			t.Fatal(err)
		}
	}

	if got := total(now()); got != 1000 {
		t.Fatalf("input = %d, want 1000", got)
	}
	update(2000)
	advance(2 * time.Second)
	if got := total(now()); got != 1000 {
		t.Fatalf("next request with a later Until: input = %d, want the cached 1000 (an Until of now must not miss)", got)
	}
	// A row after this request's Until is read by the open-ended load but
	// cut from the result; the insert moves the fingerprint, so the read is
	// fresh (and sees the UPDATE).
	insertAPITurnWithRequestID(t, database, f, now().Add(10*time.Minute), "claude-sonnet-4-5", 500, 50, "r2")
	if got := total(now()); got != 2000 {
		t.Fatalf("after an insert past Until: input = %d, want 2000 (fresh read, the later row cut)", got)
	}
	if got := total(now().Add(time.Hour)); got != 2500 {
		t.Fatalf("Until past the later row: input = %d, want 2500 (served from the same read)", got)
	}
	// A window that ended long ago keeps an exact key: two different past
	// Untils are two reads.
	past := base.Add(time.Minute)
	if got := total(past); got != 2000 {
		t.Fatalf("past window: input = %d, want 2000", got)
	}
	update(3000)
	if got := total(past.Add(time.Second)); got != 3000 {
		t.Fatalf("another past Until: input = %d, want 3000 (a fresh read, not the open entry)", got)
	}
}

// TestRowCacheOverCapOpenReadIsCut pins the over-cap path of an open-ended
// key (v1.49.2 D2-7): a read too large to keep is not stored, and the rows
// after the request's own Until, which the open-ended read includes, are
// cut from what it returns, the same as the cached path cuts them.
func TestRowCacheOverCapOpenReadIsCut(t *testing.T) {
	base := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	c := &rowCache{
		now:       func() time.Time { return base },
		afterFunc: func(time.Duration, func()) *time.Timer { return nil },
		maxRows:   3,
	}
	ts := func(d time.Duration) string { return base.Add(d).Format(time.RFC3339Nano) }
	loads := 0
	load := func() ([]rawRow, error) {
		loads++
		return []rawRow{{ts: ts(-3 * time.Minute)}, {ts: ts(-2 * time.Minute)}, {ts: ts(-time.Minute)}, {ts: ts(0)}, {ts: ts(time.Minute)}}, nil
	}
	since := base.Add(-time.Hour)
	k, ok := rowCacheKeyFor(nil, "proxy", Options{Since: since, Until: base}, since, base)
	if !ok || k.until != rowCacheOpenUntil {
		t.Fatalf("key = %+v, %v: want an open-ended key", k, ok)
	}
	for pass := 1; pass <= 2; pass++ {
		rows, err := c.load(k, since, base, rowFingerprint{}, load)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 3 {
			t.Fatalf("pass %d: %d rows, want the 3 before Until (the one at Until and the one after cut)", pass, len(rows))
		}
		for _, r := range rows {
			if r.ts >= ts(0) {
				t.Errorf("pass %d: row at %s is not before Until", pass, r.ts)
			}
		}
		if loads != pass {
			t.Errorf("pass %d: %d loads, want %d: an over-cap read is never kept", pass, loads, pass)
		}
	}
}
