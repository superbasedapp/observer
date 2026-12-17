//go:build !sbo_omit_telemetry

package telemetry_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// dedup_test.go pins TEL-S10: a derived event is staged at most once per
// identity however many passes see it, and no activity inside the lookback is
// skipped because the daemon was down, asleep or slow.

// clockCollector is a collector over the real store seam whose clock reads
// *now, so a test can walk passes forward in time.
func clockCollector(t *testing.T, database *sql.DB, now *time.Time) *telemetry.Collector {
	t.Helper()
	c := telemetry.NewCollector(store.NewTelemetryStore(database), telemetry.CollectorConfig{
		Tier: contract.TierBaseline, ClientVersion: "test-1.0.0",
		BatchInterval: 15 * time.Minute, MaxBatchBytes: 262144,
	})
	c.SetNow(func() time.Time { return *now })
	c.SetUUIDFunc(func() string { return "0b5c3d1e-1111-4222-8333-444455556666" })
	return c
}

// at is 2026-09-25 hh:mm UTC (the day the telemetry tests use).
func at(hh, mm int) time.Time { return time.Date(2026, 9, 25, hh, mm, 0, 0, time.UTC) }

// ts is at(hh, mm) as the RFC 3339 text the capture tables hold.
func ts(hh, mm int) string { return at(hh, mm).Format(time.RFC3339) }

// passes runs Derive at every step from first to last inclusive.
func passes(t *testing.T, c *telemetry.Collector, now *time.Time, first, last time.Time, step time.Duration) {
	t.Helper()
	for p := first; !p.After(last); p = p.Add(step) {
		*now = p
		if _, err := c.Derive(context.Background()); err != nil {
			t.Fatalf("Derive at %s: %v", p.Format(time.RFC3339), err)
		}
	}
}

// exec runs seed or mutation statements in order.
func exec(t *testing.T, database *sql.DB, stmts ...string) {
	t.Helper()
	for _, q := range stmts {
		if _, err := database.ExecContext(context.Background(), q); err != nil {
			t.Fatalf("exec %.60q: %v", q, err)
		}
	}
}

// stagedSummary counts the staged events by event name and sums the
// counters: "tool_calls" (tool_use.count), "tokens_in" (token_use).
func stagedSummary(t *testing.T, database *sql.DB) map[string]int {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), `SELECT event, payload FROM telemetry_staged`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var ev, payload string
		if err := rows.Scan(&ev, &payload); err != nil {
			t.Fatal(err)
		}
		out[ev]++
		var f map[string]any
		if err := json.Unmarshal([]byte(payload), &f); err != nil {
			t.Fatal(err)
		}
		switch ev {
		case contract.EventToolUse:
			n, _ := f["count"].(float64)
			out["tool_calls"] += int(n)
		case contract.EventTokenUse:
			n, _ := f["tokens_in"].(float64)
			out["tokens_in"] += int(n)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

const seedProject = `INSERT INTO projects (id, root_path, created_at) VALUES (1, '/tmp/proj', '2026-09-25T00:00:00Z')`

// TestDayActiveOncePerDay (TEL-S10 effect 1): a daemon deriving every 15
// minutes from 00:15 to 23:45 stages one day_active for the day. The 2h
// window staged it again every time the last copy fell out of the window
// (about every 2h15m: eleven a day).
func TestDayActiveOncePerDay(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject)
	now := at(0, 15)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, at(0, 15), at(23, 45), 15*time.Minute)
	if got := stagedSummary(t, database)[contract.EventDayActive]; got != 1 {
		t.Fatalf("day_active staged %d times for one day, want 1", got)
	}
}

// TestSessionEventsOncePerSession (TEL-S10 effect 1): a session longer than
// the old 2h window got a second session_start when it ended (the end put it
// back in the window, its start had fallen out of the dedup set), and the
// server counts sessions by session_start.
func TestSessionEventsOncePerSession(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-long', 1, 'claude-code', 'gpt-5', '`+ts(9, 0)+`', NULL, NULL)`)
	now := at(9, 15)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, at(9, 15), at(12, 15), 15*time.Minute)
	exec(t, database, `UPDATE sessions SET ended_at = '`+ts(12, 20)+`', error_rate = 0 WHERE id = 'ses-long'`)
	passes(t, c, &now, at(12, 30), at(16, 0), 15*time.Minute)
	got := stagedSummary(t, database)
	if got[contract.EventSessionStart] != 1 || got[contract.EventSessionEnd] != 1 {
		t.Fatalf("a 3h20m session staged %d session_start and %d session_end, want 1 and 1",
			got[contract.EventSessionStart], got[contract.EventSessionEnd])
	}
}

// TestActivityBeforeAGapIsDerived (TEL-S10 effect 2): when the daemon does
// not derive for more than 2h (stopped, or the machine asleep), the first
// pass after it looked back only 2h, so everything between the last pass
// and that point was never derived. Each row is one shape of that loss.
func TestActivityBeforeAGapIsDerived(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed []string
		// lastPass is the last pass before the gap; resume the first after.
		lastPass, resume time.Time
		// during runs after lastPass, before resume (capture during the gap).
		during []string
		want   map[string]int
	}{
		{
			// A whole session inside the gap (hooks write the store while
			// the daemon is down; the watcher backfills transcripts).
			name: "session wholly inside the gap",
			during: []string{
				`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
				 VALUES ('ses-gap', 1, 'codex', 'gpt-5', '` + ts(12, 5) + `', '` + ts(12, 40) + `', 0)`,
				`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success) VALUES
				 (1, 'ses-gap', 1, '` + ts(12, 10) + `', 'run_command', 'codex', 1),
				 (2, 'ses-gap', 1, '` + ts(12, 20) + `', 'read_file', 'codex', 1)`,
				`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens, cache_read_tokens, source)
				 VALUES ('ses-gap', '` + ts(12, 15) + `', 'codex', 'gpt-5', 70, 7, 0, 'test')`,
				`INSERT INTO failure_context (action_id, session_id, project_id, timestamp, command_hash, command_summary, error_category)
				 VALUES (1, 'ses-gap', 1, '` + ts(12, 11) + `', 'h1', 'sum', 'timeout')`,
			},
			lastPass: at(12, 0), resume: at(15, 0),
			want: map[string]int{
				contract.EventSessionStart: 1, contract.EventSessionEnd: 1,
				"tool_calls": 2, "tokens_in": 70, contract.EventError: 1,
			},
		},
		{
			// The machine sleeps just after the session ends: its start was
			// staged, its end fell before the first pass after wake.
			name: "session ending just before a sleep",
			seed: []string{
				`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
				 VALUES ('ses-eve', 1, 'codex', 'gpt-5', '` + ts(11, 0) + `', NULL, NULL)`,
			},
			during:   []string{`UPDATE sessions SET ended_at = '` + ts(11, 50) + `', error_rate = 0 WHERE id = 'ses-eve'`},
			lastPass: at(11, 45), resume: at(20, 0),
			want: map[string]int{contract.EventSessionStart: 1, contract.EventSessionEnd: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := openDB(t)
			exec(t, database, seedProject)
			exec(t, database, tc.seed...)
			now := tc.lastPass
			c := clockCollector(t, database, &now)
			passes(t, c, &now, tc.lastPass, tc.lastPass, time.Minute)
			exec(t, database, tc.during...)
			passes(t, c, &now, tc.resume, tc.resume.Add(30*time.Minute), 15*time.Minute)
			got := stagedSummary(t, database)
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("%s = %d, want %d (staged %v)", k, got[k], v, got)
				}
			}
		})
	}
}

// TestCountersCountEveryRowOnce: a long session's counters, staged by passes
// every 15 minutes over the whole day, add up to exactly the session's rows.
// The 2h window sealed a counter key for 2h after staging it and then counted
// only the trailing 2h, so every row between the two was never counted.
func TestCountersCountEveryRowOnce(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-day', 1, 'claude-code', 'gpt-5', '`+ts(9, 0)+`', NULL, NULL)`)
	// One tool call and one token row every 7 minutes from 09:00 to 15:00,
	// each landing in the store when it happens (rows never arrive dated in
	// the future of a pass).
	var pending []time.Time
	for m := 9 * 60; m < 15*60; m += 7 {
		pending = append(pending, at(0, 0).Add(time.Duration(m)*time.Minute))
	}
	wantCalls, wantTokens := len(pending), 10*len(pending)
	now := at(9, 5)
	c := clockCollector(t, database, &now)
	var id int64
	for p := at(9, 5); !p.After(at(17, 5)); p = p.Add(15 * time.Minute) {
		for len(pending) > 0 && !pending[0].After(p) {
			id++
			stamp := pending[0].Format(time.RFC3339)
			pending = pending[1:]
			if _, err := database.Exec(`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success)
				VALUES (?, 'ses-day', 1, ?, 'run_command', 'claude-code', 1)`, id, stamp); err != nil {
				t.Fatal(err)
			}
			if _, err := database.Exec(`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens, cache_read_tokens, source)
				VALUES ('ses-day', ?, 'claude-code', 'claude-sonnet-4', 10, 1, 0, 'test')`, stamp); err != nil {
				t.Fatal(err)
			}
		}
		passes(t, c, &now, p, p, time.Minute)
	}
	got := stagedSummary(t, database)
	if got["tool_calls"] != wantCalls || got["tokens_in"] != wantTokens {
		t.Fatalf("counted %d tool calls and %d input tokens, want %d and %d",
			got["tool_calls"], got["tokens_in"], wantCalls, wantTokens)
	}
}

// TestPromptCycleOlderThanTwoHoursIsDerived: a cycle that completes more
// than 2h after its prompt (one long agent run) is staged; the 2h window
// never saw its prompt again once the cycle was complete.
func TestPromptCycleOlderThanTwoHoursIsDerived(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-run', 1, 'claude-code', 'claude-sonnet-4', '`+ts(9, 0)+`', NULL, NULL)`,
		`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success, raw_tool_input)
		 VALUES (1, 'ses-run', 1, '`+ts(9, 0)+`', 'user_prompt', 'claude-code', 1, 'refactor everything')`,
		`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, source) VALUES
		 ('ses-run', '`+ts(9, 1)+`', 'claude-code', 'claude-sonnet-4', 100, 10, 0, 0, 'test'),
		 ('ses-run', '`+ts(10, 30)+`', 'claude-code', 'claude-sonnet-4', 100, 10, 0, 0, 'test'),
		 ('ses-run', '`+ts(11, 40)+`', 'claude-code', 'claude-sonnet-4', 100, 10, 0, 0, 'test')`)
	now := at(9, 15)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, at(9, 15), at(12, 30), 15*time.Minute)
	if got := stagedSummary(t, database)[contract.EventPromptCycle]; got != 2 {
		t.Fatalf("prompt_cycle staged %d segments for the 9:00 cycle, want 2 (trigger + tool_call)", got)
	}
}

// TestAckedEventsAreNeverStagedAgain: an event that was sent and acked, and
// whose staged copy has since gone (aged out, evicted), is not derived and
// sent a second time by a later pass that still sees its source rows.
func TestAckedEventsAreNeverStagedAgain(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-1', 1, 'claude-code', 'gpt-5', '`+ts(11, 0)+`', '`+ts(11, 30)+`', 0)`)
	now := at(12, 0)
	c := clockCollector(t, database, &now)
	ctx := context.Background()
	passes(t, c, &now, at(12, 0), at(12, 0), time.Minute)
	_, last, err := c.BuildEnvelope(ctx)
	if err != nil || last == 0 {
		t.Fatalf("BuildEnvelope: last=%d, %v", last, err)
	}
	if err := c.Ack(ctx, last); err != nil {
		t.Fatal(err)
	}
	// The staged copies go (the age ceiling or the row ceiling would).
	exec(t, database, `DELETE FROM telemetry_staged`)
	passes(t, c, &now, at(12, 15), at(13, 0), 15*time.Minute)
	if got := stagedSummary(t, database); got[contract.EventSessionStart]+got[contract.EventSessionEnd]+got[contract.EventDayActive] != 0 {
		t.Fatalf("acked events staged again: %v", got)
	}
}

// TestLookbackStopsAtCollectFrom: a pass after a long gap still never looks
// at activity from before the "collected from" watermark.
func TestLookbackStopsAtCollectFrom(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate) VALUES
		 ('ses-before', 1, 'codex', 'gpt-5', '`+ts(9, 0)+`', '`+ts(9, 30)+`', 0),
		 ('ses-after', 1, 'codex', 'gpt-5', '`+ts(10, 30)+`', '`+ts(10, 50)+`', 0)`,
		`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success) VALUES
		 (1, 'ses-before', 1, '`+ts(9, 10)+`', 'run_command', 'codex', 1),
		 (2, 'ses-after', 1, '`+ts(10, 40)+`', 'run_command', 'codex', 1)`)
	now := at(15, 0)
	c := clockCollector(t, database, &now)
	c.SetCollectFrom(at(10, 0))
	passes(t, c, &now, at(15, 0), at(15, 30), 15*time.Minute)
	got := stagedSummary(t, database)
	if got[contract.EventSessionStart] != 1 || got["tool_calls"] != 1 {
		t.Fatalf("staged %v, want only ses-after (1 session_start, 1 tool call)", got)
	}
}

// TestResetIDForgetsOnlyUnsentIdentities: rotating the install id (reset-id,
// or adopting the server-issued id) purges the staged rows. What was never
// sent is derived again under the new identity; what was acked is not.
func TestResetIDForgetsOnlyUnsentIdentities(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-sent', 1, 'codex', 'gpt-5', '`+ts(11, 0)+`', NULL, NULL)`)
	now := at(12, 0)
	c := clockCollector(t, database, &now)
	ctx := context.Background()
	passes(t, c, &now, at(12, 0), at(12, 0), time.Minute)
	_, last, err := c.BuildEnvelope(ctx)
	if err != nil || last == 0 {
		t.Fatalf("BuildEnvelope: last=%d, %v", last, err)
	}
	if err := c.Ack(ctx, last); err != nil {
		t.Fatal(err)
	}
	exec(t, database, `INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-unsent', 1, 'codex', 'gpt-5', '`+ts(12, 5)+`', NULL, NULL)`)
	passes(t, c, &now, at(12, 15), at(12, 15), time.Minute)
	if _, err := c.ResetInstallID(ctx); err != nil {
		t.Fatal(err)
	}
	passes(t, c, &now, at(12, 30), at(12, 30), time.Minute)
	got := stagedSummary(t, database)
	if got[contract.EventSessionStart] != 1 {
		t.Errorf("after reset: %d session_start staged, want 1 (ses-unsent again; ses-sent was acked)", got[contract.EventSessionStart])
	}
	if got[contract.EventDayActive] != 0 {
		t.Errorf("after reset: the acked day_active was staged again: %v", got)
	}
}

// TestUpgradeKeepsStagedIdentities: on a store the 2h-window build staged
// into, the first passes of this build do not stage again what that build
// staged (its rows carry the key but have no identity record), and its
// counters are not counted a second time.
func TestUpgradeKeepsStagedIdentities(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate)
		 VALUES ('ses-old', 1, 'claude-code', 'gpt-5', '`+ts(8, 0)+`', NULL, NULL)`,
		`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success) VALUES
		 (1, 'ses-old', 1, '`+ts(8, 10)+`', 'run_command', 'claude-code', 1)`,
		// What the old build staged at 08:15: the session start, the day,
		// and the 08:10 call under its per-session counter key.
		`UPDATE telemetry_state SET install_id = 'inst-0123456789ab', next_seq = 4 WHERE id = 1`,
		`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key) VALUES
		 ('inst-0123456789ab', 1, 'session_start', '{"adapter":"claudecode","launch":"external"}', 2, '`+ts(8, 15)+`', 'ses-old'),
		 ('inst-0123456789ab', 2, 'day_active', '{}', 2, '`+ts(8, 15)+`', 'day/2026-09-25'),
		 ('inst-0123456789ab', 3, 'tool_use', '{"count":1,"tool_name":"shell"}', 2, '`+ts(8, 15)+`', 'ses-old/shell')`)
	now := at(12, 15)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, at(12, 15), at(12, 30), 15*time.Minute)
	exec(t, database, `INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success)
		 VALUES (2, 'ses-old', 1, '`+ts(12, 40)+`', 'run_command', 'claude-code', 1)`)
	passes(t, c, &now, at(12, 45), at(14, 0), 15*time.Minute)
	got := stagedSummary(t, database)
	if got[contract.EventSessionStart] != 1 || got[contract.EventDayActive] != 1 {
		t.Errorf("upgrade staged the old build's events again: %v", got)
	}
	if got["tool_calls"] != 2 {
		t.Errorf("tool calls = %d, want 2 (the old build's 08:10 one and the new 12:40 one, each once)", got["tool_calls"])
	}
}

// TestStageKeysPrunedAfterRetention: a pass prunes the identity records
// staged more than 96h (the lookback plus a day) before it and keeps the
// rest; a session whose start fell before the 72h lookback gets its
// session_end but never a second session_start, whether its start record is
// still kept or already pruned.
func TestStageKeysPrunedAfterRetention(t *testing.T) {
	database := openDB(t)
	now := at(12, 0)
	stamp := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	exec(t, database, seedProject,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate) VALUES
		 ('ses-80h', 1, 'codex', 'gpt-5', '`+stamp(80*time.Hour)+`', '`+stamp(10*time.Minute)+`', 0),
		 ('ses-100h', 1, 'codex', 'gpt-5', '`+stamp(100*time.Hour)+`', '`+stamp(10*time.Minute)+`', 0)`,
		`INSERT INTO telemetry_stage_keys (event, dedup_key, staged_at) VALUES
		 ('session_start', 'ses-80h', '`+stamp(80*time.Hour)+`'),
		 ('session_start', 'ses-100h', '`+stamp(100*time.Hour)+`'),
		 ('day_active', 'day/2026-09-20', '`+stamp(120*time.Hour)+`')`)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, now, now, time.Minute)
	got := stagedSummary(t, database)
	if got[contract.EventSessionStart] != 0 || got[contract.EventSessionEnd] != 2 {
		t.Errorf("staged %v, want both session_end and no session_start", got)
	}
	var kept []string
	rows, err := database.Query(`SELECT event || ':' || dedup_key FROM telemetry_stage_keys WHERE event = 'session_start' OR dedup_key = 'day/2026-09-20' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, k)
	}
	if len(kept) != 1 || kept[0] != "session_start:ses-80h" {
		t.Errorf("records kept = %v, want session_start:ses-80h only (the 100h and 120h ones pruned)", kept)
	}
}

// TestBatchMetaKeepsItsWindow: batch_meta is deduplicated against the last
// 2h of staged rows only (not recorded), so a drop count that persists
// re-ships about every 2h, as it did before TEL-S10.
func TestBatchMetaKeepsItsWindow(t *testing.T) {
	database := openDB(t)
	exec(t, database, seedProject, `UPDATE telemetry_state SET dropped_count = 3 WHERE id = 1`)
	now := at(12, 0)
	c := clockCollector(t, database, &now)
	passes(t, c, &now, at(12, 0), at(16, 30), 15*time.Minute)
	if got := stagedSummary(t, database)[contract.EventBatchMeta]; got != 3 {
		t.Fatalf("batch_meta staged %d times over 4h30m, want 3 (12:00, 14:15, 16:30)", got)
	}
}
