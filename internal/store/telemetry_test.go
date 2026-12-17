//go:build !sbo_omit_telemetry

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/telemetry"
)

// newTelemetryTestStore opens a migrated database and its telemetry seam.
func newTelemetryTestStore(t *testing.T) (*TelemetryStore, *sql.DB) {
	t.Helper()
	_, database := newTestStore(t)
	return NewTelemetryStore(database), database
}

// telemetryExec runs seed statements, failing the test on the first error.
func telemetryExec(t *testing.T, database *sql.DB, stmts ...string) {
	t.Helper()
	for _, q := range stmts {
		if _, err := database.ExecContext(context.Background(), q); err != nil {
			t.Fatalf("seed %.60q: %v", q, err)
		}
	}
}

// telemetryCount returns one integer from a query.
func telemetryCount(t *testing.T, database *sql.DB, q string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := database.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// TestTelemetryStoreInstallIdentity covers the identity rows: an unminted
// store reads "", a claim sticks and a second claim keeps the first, a
// replace purges staged rows and restarts seq and ack, and a re-key keeps
// both while moving the staged rows.
func TestTelemetryStoreInstallIdentity(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()

	if iid, err := ts.InstallID(ctx); err != nil || iid != "" {
		t.Fatalf("fresh InstallID = %q, %v; want empty", iid, err)
	}
	first, err := ts.ClaimInstallID(ctx, "inst-aaaaaaaaaaaa")
	if err != nil || first != "inst-aaaaaaaaaaaa" {
		t.Fatalf("first claim = %q, %v", first, err)
	}
	if second, err := ts.ClaimInstallID(ctx, "inst-bbbbbbbbbbbb"); err != nil || second != first {
		t.Fatalf("second claim = %q, %v; want the first id kept", second, err)
	}

	telemetryExec(t, database,
		`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key)
		 VALUES ('inst-aaaaaaaaaaaa', 1, 'day_active', '{}', 2, '2026-09-25T12:00:00Z', 'day/2026-09-25')`,
		`UPDATE telemetry_state SET next_seq = 2, last_ack_seq = 1 WHERE id = 1`)
	if err := ts.RekeyInstallID(ctx, first, "inst-cccccccccccc"); err != nil {
		t.Fatalf("RekeyInstallID: %v", err)
	}
	if n := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_staged WHERE install_id = 'inst-cccccccccccc'`); n != 1 {
		t.Errorf("re-keyed staged rows = %d, want 1", n)
	}
	if acked, _ := ts.LastAckSeq(ctx); acked != 1 {
		t.Errorf("re-key changed the ack watermark to %d, want 1", acked)
	}

	if err := ts.ReplaceInstallID(ctx, "inst-dddddddddddd"); err != nil {
		t.Fatalf("ReplaceInstallID: %v", err)
	}
	if iid, _ := ts.InstallID(ctx); iid != "inst-dddddddddddd" {
		t.Errorf("after replace InstallID = %q", iid)
	}
	if n, _ := ts.StagedCount(ctx); n != 0 {
		t.Errorf("replace left %d staged rows, want 0", n)
	}
	if next := telemetryCount(t, database, `SELECT next_seq FROM telemetry_state WHERE id = 1`); next != 1 {
		t.Errorf("replace left next_seq = %d, want 1", next)
	}
	if acked, _ := ts.LastAckSeq(ctx); acked != 0 {
		t.Errorf("replace left last_ack_seq = %d, want 0", acked)
	}
}

// TestTelemetryStoreStageAssignsSeqAndKey: Stage numbers rows from next_seq
// under the stored id, keeps the dedup key in its own column (never in the
// payload) and refuses to stage before an id exists.
func TestTelemetryStoreStageAssignsSeqAndKey(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	bounds := telemetry.StageBounds{MaxRows: 100, Cutoff: "2026-09-22T12:00:00Z"}
	ev := telemetry.StagedEvent{Event: "day_active", Payload: `{}`, CreatedAt: "2026-09-25T12:00:00Z", DedupKey: "day/2026-09-25"}

	err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error { return tx.Stage(ctx, ev, bounds) })
	if err == nil {
		t.Fatal("Stage without an install id succeeded")
	}
	if n, _ := ts.StagedCount(ctx); n != 0 {
		t.Fatalf("a failed pass left %d rows (the transaction must roll back)", n)
	}

	if _, err := ts.ClaimInstallID(ctx, "inst-aaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	err = ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		for _, e := range []telemetry.StagedEvent{ev, {Event: "session_start", Payload: `{"adapter":"other"}`, CreatedAt: ev.CreatedAt, DedupKey: "ses-1"}} {
			if err := tx.Stage(ctx, e, bounds); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	rows, err := ts.StagedAfter(ctx, "inst-aaaaaaaaaaaa", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Seq != 1 || rows[1].Seq != 2 || rows[1].Payload != `{"adapter":"other"}` {
		t.Fatalf("staged rows = %+v, want seqs 1 and 2 with the payload as given", rows)
	}
	if key := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_staged WHERE dedup_key = 'ses-1' AND bytes = 19`); key != 1 {
		t.Errorf("dedup key or byte size not stored (%d rows)", key)
	}
	err = ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		keys, err := tx.StagedKeys(ctx, "2026-09-25T00:00:00Z")
		if err != nil {
			return err
		}
		if len(keys) != 2 {
			t.Errorf("StagedKeys = %+v, want 2", keys)
		}
		dropped, err := tx.DroppedCount(ctx)
		if err != nil || dropped != 0 {
			t.Errorf("DroppedCount = %d, %v", dropped, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestTelemetryStoreStageBounds: the row ceiling drops the oldest rows and
// the age ceiling drops rows created before the cutoff; each evicted row the
// server has not acknowledged is counted into dropped_count (the honest
// gap), and an acknowledged one is not (it was sent).
func TestTelemetryStoreStageBounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		seed        int
		ackedThru   int // last_ack_seq; seeded rows are seq 1001..1000+seed
		bounds      telemetry.StageBounds
		wantRows    int64
		wantDropped int64
	}{
		{"row ceiling", 60, 0, telemetry.StageBounds{MaxRows: 50, Cutoff: "2026-09-22T12:00:00Z"}, 50, 11},
		{"age ceiling", 5, 0, telemetry.StageBounds{MaxRows: 100, Cutoff: "2026-09-25T13:00:00Z"}, 1, 5},
		{"row ceiling, evicted rows acknowledged", 60, 1030, telemetry.StageBounds{MaxRows: 50, Cutoff: "2026-09-22T12:00:00Z"}, 50, 0},
		{"age ceiling, some acknowledged", 5, 1003, telemetry.StageBounds{MaxRows: 100, Cutoff: "2026-09-25T13:00:00Z"}, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, database := newTelemetryTestStore(t)
			ctx := context.Background()
			if _, err := ts.ClaimInstallID(ctx, "inst-aaaaaaaaaaaa"); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= tc.seed; i++ {
				if _, err := database.ExecContext(ctx,
					`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at)
					 VALUES ('inst-aaaaaaaaaaaa', ?, 'day_active', '{}', 2, '2026-09-25T12:00:00Z')`, 1000+i); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := database.ExecContext(ctx, `UPDATE telemetry_state SET last_ack_seq = ? WHERE id = 1`, tc.ackedThru); err != nil {
				t.Fatal(err)
			}
			err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
				return tx.Stage(ctx, telemetry.StagedEvent{Event: "day_active", Payload: `{}`, CreatedAt: "2026-09-25T14:00:00Z"}, tc.bounds)
			})
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			if n := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_staged`); n != tc.wantRows {
				t.Errorf("rows = %d, want %d", n, tc.wantRows)
			}
			if d := telemetryCount(t, database, `SELECT dropped_count FROM telemetry_state WHERE id = 1`); d != tc.wantDropped {
				t.Errorf("dropped_count = %d, want %d", d, tc.wantDropped)
			}
		})
	}
}

// TestTelemetryStoreDropAndPurge covers the three deletions: one malformed
// row (counted), a rejected seq window (counted) and a tier purge (not
// counted: a consent change, not a gap).
func TestTelemetryStoreDropAndPurge(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	for i, ev := range []string{"tool_use", "error", "day_active", "tool_use", "error"} {
		if _, err := database.ExecContext(ctx,
			`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at)
			 VALUES ('inst-aaaaaaaaaaaa', ?, ?, '{}', 2, '2026-09-25T12:00:00Z')`, i+1, ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := ts.DropStaged(ctx, 1); err != nil {
		t.Fatalf("DropStaged: %v", err)
	}
	n, err := ts.DropThrough(ctx, "inst-aaaaaaaaaaaa", 1, 3)
	if err != nil || n != 2 {
		t.Fatalf("DropThrough = %d, %v; want 2 (seqs 2, 3)", n, err)
	}
	if d := telemetryCount(t, database, `SELECT dropped_count FROM telemetry_state WHERE id = 1`); d != 3 {
		t.Errorf("dropped_count = %d, want 3", d)
	}
	purged, err := ts.PurgeStaged(ctx, func(event string) bool { return event == "tool_use" })
	if err != nil || purged != 1 {
		t.Fatalf("PurgeStaged = %d, %v; want 1 (seq 4)", purged, err)
	}
	rows, err := ts.StagedAfter(ctx, "inst-aaaaaaaaaaaa", 0)
	if err != nil || len(rows) != 1 || rows[0].Seq != 5 {
		t.Fatalf("left = %+v, %v; want seq 5 only", rows, err)
	}
	if d := telemetryCount(t, database, `SELECT dropped_count FROM telemetry_state WHERE id = 1`); d != 3 {
		t.Errorf("a purge changed dropped_count to %d", d)
	}
}

// TestTelemetryStoreAckIsMonotonic: Ack never lowers the watermark and
// records the batch time.
func TestTelemetryStoreAckIsMonotonic(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	for _, seq := range []int64{5, 3} {
		if err := ts.Ack(ctx, seq, "2026-09-25T12:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if acked, err := ts.LastAckSeq(ctx); err != nil || acked != 5 {
		t.Fatalf("LastAckSeq = %d, %v; want 5", acked, err)
	}
	var at string
	if err := database.QueryRowContext(ctx, `SELECT last_batch_at FROM telemetry_state WHERE id = 1`).Scan(&at); err != nil || at != "2026-09-25T12:00:00Z" {
		t.Errorf("last_batch_at = %q, %v", at, err)
	}
}

// TestTelemetryStoreDeriveReads covers the capture reads a derive pass
// makes, each bounded below by since.
func TestTelemetryStoreDeriveReads(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	telemetryExec(t, database,
		`INSERT INTO projects (id, root_path, created_at) VALUES (1, '/tmp/proj', '2026-09-25T10:00:00Z')`,
		`INSERT INTO sessions (id, project_id, tool, model, started_at, ended_at, error_rate) VALUES
		 ('ses-old', 1, 'codex', 'gpt-5', '2026-09-25T08:00:00Z', '2026-09-25T08:30:00Z', 0),
		 ('ses-1', 1, 'claude-code', 'gpt-5', '2026-09-25T11:00:00Z', NULL, NULL)`,
		`INSERT INTO actions (id, session_id, project_id, timestamp, action_type, tool, success, raw_tool_input) VALUES
		 (1, 'ses-old', 1, '2026-09-25T08:05:00Z', 'run_command', 'codex', 1, NULL),
		 (2, 'ses-1', 1, '2026-09-25T11:05:00Z', 'run_command', 'claude-code', 1, NULL),
		 (3, 'ses-1', 1, '2026-09-25T11:06:00Z', 'run_command', 'claude-code', 1, NULL),
		 (4, 'ses-1', 1, '2026-09-25T11:07:00Z', 'user_prompt', 'claude-code', 1, 'hello')`,
		`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, source) VALUES
		 ('ses-1', '2026-09-25T11:05:00Z', 'claude-code', 'gpt-5', 100, 40, 10, 5, 'test'),
		 ('ses-1', '2026-09-25T11:08:00Z', 'claude-code', 'gpt-5', 1, 2, 3, 4, 'test'),
		 ('ses-1', '2026-09-25T12:01:00Z', 'claude-code', NULL, 7, 0, 0, 0, 'test'),
		 ('ses-1', '2026-09-25T13:00:00Z', 'claude-code', 'gpt-5', 9, 0, 0, 0, 'test')`,
		`INSERT INTO failure_context (action_id, session_id, project_id, timestamp, command_hash, command_summary, error_category) VALUES
		 (2, 'ses-1', 1, '2026-09-25T11:05:30Z', 'h1', 'sum', 'timeout')`,
		`INSERT INTO terminal_run (run_id, tool, kind, launched_at) VALUES ('run-1', 'claude-code', 'fresh', '2026-09-25T10:59:00Z')`,
		`INSERT INTO terminal_run_session (run_id, session_id, confidence, source, observed_at) VALUES ('run-1', 'ses-1', 0.95, 'oob', '2026-09-25T11:00:05Z')`)
	const since, through = "2026-09-25T10:00:00Z", "2026-09-25T13:00:00Z"
	err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		sessions, err := tx.Sessions(ctx, since)
		if err != nil {
			return err
		}
		if len(sessions) != 1 || sessions[0].ID != "ses-1" || sessions[0].EndedAt != "" || sessions[0].Tool != "claude-code" {
			t.Errorf("Sessions = %+v, want ses-1 open", sessions)
		}
		counts, err := tx.ActionCounts(ctx, since, through)
		if err != nil {
			return err
		}
		got := map[string]int{}
		for _, c := range counts {
			got[c.SessionID+"/"+c.ActionType+"/"+c.Hour] = c.Count
		}
		if got["ses-1/run_command/2026-09-25T11"] != 2 || got["ses-1/user_prompt/2026-09-25T11"] != 1 || len(got) != 2 {
			t.Errorf("ActionCounts = %v", got)
		}
		// The NULL-model row reads as model "" (it used to fail the scan and
		// with it the whole pass); the 13:00 row is at through, excluded.
		tokens, err := tx.TokenTotals(ctx, since, through)
		if err != nil {
			return err
		}
		if len(tokens) != 2 || tokens[0].Hour != "2026-09-25T11" || tokens[0].Input != 101 || tokens[0].Output != 42 || tokens[0].CacheRead != 13 ||
			tokens[1].Hour != "2026-09-25T12" || tokens[1].Model != "" || tokens[1].Input != 7 {
			t.Errorf("TokenTotals = %+v", tokens)
		}
		failures, err := tx.FailureCounts(ctx, since, through)
		if err != nil {
			return err
		}
		if len(failures) != 1 || failures[0].Category != "timeout" || failures[0].Hour != "2026-09-25T11" || failures[0].Count != 1 {
			t.Errorf("FailureCounts = %+v", failures)
		}
		prompts, err := tx.Prompts(ctx, since)
		if err != nil {
			return err
		}
		if len(prompts) != 1 || prompts[0].ID != 4 || prompts[0].Text != "hello" {
			t.Errorf("Prompts = %+v", prompts)
		}
		rows, err := tx.SessionTokens(ctx, "ses-1", "2026-09-25T11:06:00Z")
		if err != nil {
			return err
		}
		if len(rows) != 3 || rows[0].Timestamp != "2026-09-25T11:08:00Z" || rows[0].CacheCreation != 4 {
			t.Errorf("SessionTokens = %+v, want the 11:08, 12:01 and 13:00 rows", rows)
		}
		actions, toks, err := tx.SessionLastActivity(ctx, "ses-1", since)
		if err != nil {
			return err
		}
		if actions != "2026-09-25T11:07:00Z" || toks != "2026-09-25T13:00:00Z" {
			t.Errorf("SessionLastActivity = %q, %q", actions, toks)
		}
		inApp, err := tx.InAppSessions(ctx, 0.5)
		if err != nil {
			return err
		}
		if len(inApp) != 1 || inApp[0] != "ses-1" {
			t.Errorf("InAppSessions = %v", inApp)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
}

// TestTelemetryStoreDeriveRollsBack: an error from the callback discards
// everything the pass staged.
func TestTelemetryStoreDeriveRollsBack(t *testing.T) {
	t.Parallel()
	ts, _ := newTelemetryTestStore(t)
	ctx := context.Background()
	if _, err := ts.ClaimInstallID(ctx, "inst-aaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		if err := tx.Stage(ctx, telemetry.StagedEvent{Event: "day_active", Payload: `{}`, CreatedAt: "2026-09-25T12:00:00Z"},
			telemetry.StageBounds{MaxRows: 10, Cutoff: "2026-09-22T12:00:00Z"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Derive = %v, want the callback's error", err)
	}
	if n, _ := ts.StagedCount(ctx); n != 0 {
		t.Errorf("rolled-back pass left %d rows", n)
	}
}

// TestTelemetryStoreStageRemembers: a staged event with Remember gets a
// durable identity record that outlives its staged row; one without does
// not; pruning drops the records staged before the horizon.
func TestTelemetryStoreStageRemembers(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	if _, err := ts.ClaimInstallID(ctx, "inst-aaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	bounds := telemetry.StageBounds{MaxRows: 100, Cutoff: "2026-09-22T00:00:00Z"}
	err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		for _, ev := range []telemetry.StagedEvent{
			{Event: "day_active", Payload: `{}`, CreatedAt: "2026-09-21T12:00:00Z", DedupKey: "day/2026-09-21", Remember: true},
			{Event: "day_active", Payload: `{}`, CreatedAt: "2026-09-25T12:00:00Z", DedupKey: "day/2026-09-25", Remember: true},
			{Event: "batch_meta", Payload: `{}`, CreatedAt: "2026-09-25T12:00:00Z", DedupKey: "drop/3"},
		} {
			if err := tx.Stage(ctx, ev, bounds); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	// The age ceiling took the 09-21 staged row; its record stays.
	if n := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_staged`); n != 2 {
		t.Errorf("staged rows = %d, want 2", n)
	}
	err = ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
		keys, err := tx.StageKeys(ctx)
		if err != nil {
			return err
		}
		if len(keys) != 2 || keys[0].DedupKey != "day/2026-09-21" || keys[1].DedupKey != "day/2026-09-25" {
			t.Errorf("records = %+v, want the two day_active (batch_meta is not remembered)", keys)
		}
		if err := tx.PruneStageKeys(ctx, "2026-09-22T00:00:00Z"); err != nil {
			return err
		}
		keys, err = tx.StageKeys(ctx)
		if err != nil {
			return err
		}
		if len(keys) != 1 || keys[0].DedupKey != "day/2026-09-25" || keys[0].CreatedAt != "2026-09-25T12:00:00Z" {
			t.Errorf("after prune = %+v, want day/2026-09-25 only", keys)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestTelemetryStoreUpgradeDedup: the first call records the identities an
// earlier build staged (not the windowed events') and fixes the counter
// floor at the newest staged counter row; later calls change nothing.
func TestTelemetryStoreUpgradeDedup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		seed      []string
		wantFloor string
		wantKeys  int64
	}{
		{"fresh store", nil, "", 0},
		{
			"earlier build staged",
			[]string{`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key) VALUES
				('inst-aaaaaaaaaaaa', 1, 'session_start', '{}', 2, '2026-09-25T08:00:00Z', 'ses-1'),
				('inst-aaaaaaaaaaaa', 2, 'tool_use', '{}', 2, '2026-09-25T08:00:00Z', 'ses-1/shell'),
				('inst-aaaaaaaaaaaa', 3, 'tool_use', '{}', 2, '2026-09-25T10:15:00Z', 'ses-1/shell'),
				('inst-aaaaaaaaaaaa', 4, 'batch_meta', '{}', 2, '2026-09-25T10:15:00Z', 'drop/1'),
				('inst-aaaaaaaaaaaa', 5, 'day_active', '{}', 2, '2026-09-25T11:00:00Z', 'day/2026-09-25')`},
			"2026-09-25T10:15:00Z", 3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, database := newTelemetryTestStore(t)
			ctx := context.Background()
			telemetryExec(t, database, tc.seed...)
			counters, windowed := []string{"tool_use", "token_use", "error"}, []string{"batch_meta"}
			for i := 0; i < 2; i++ {
				err := ts.Derive(ctx, func(tx telemetry.DeriveTx) error {
					floor, err := tx.UpgradeDedup(ctx, counters, windowed)
					if err != nil {
						return err
					}
					if floor != tc.wantFloor {
						t.Errorf("call %d: floor = %q, want %q", i, floor, tc.wantFloor)
					}
					return nil
				})
				if err != nil {
					t.Fatalf("call %d: %v", i, err)
				}
				// The second call must not re-run the backfill.
				if _, err := database.ExecContext(ctx, `INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key)
					VALUES ('inst-aaaaaaaaaaaa', ?, 'tool_use', '{}', 2, '2026-09-25T12:00:00Z', ?)`, 100+i, fmt.Sprintf("late/%d", i)); err != nil {
					t.Fatal(err)
				}
			}
			if n := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_stage_keys`); n != tc.wantKeys {
				t.Errorf("records = %d, want %d", n, tc.wantKeys)
			}
			if n := telemetryCount(t, database, `SELECT COUNT(*) FROM telemetry_stage_keys WHERE dedup_key = 'ses-1/shell' AND staged_at = '2026-09-25T10:15:00Z'`); tc.wantKeys > 0 && n != 1 {
				t.Error("a key staged twice should be recorded once, at its newest staging")
			}
		})
	}
}

// TestTelemetryStoreReplaceForgetsUnsentKeys: replacing the identity keeps
// the records of acked rows and forgets those of rows never acked.
func TestTelemetryStoreReplaceForgetsUnsentKeys(t *testing.T) {
	t.Parallel()
	ts, database := newTelemetryTestStore(t)
	ctx := context.Background()
	telemetryExec(t, database,
		`UPDATE telemetry_state SET install_id = 'inst-aaaaaaaaaaaa', next_seq = 4, last_ack_seq = 2 WHERE id = 1`,
		`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at, dedup_key) VALUES
		 ('inst-aaaaaaaaaaaa', 1, 'session_start', '{}', 2, '2026-09-25T08:00:00Z', 'ses-sent'),
		 ('inst-aaaaaaaaaaaa', 2, 'day_active', '{}', 2, '2026-09-25T08:00:00Z', 'day/2026-09-25'),
		 ('inst-aaaaaaaaaaaa', 3, 'session_start', '{}', 2, '2026-09-25T09:00:00Z', 'ses-unsent')`,
		`INSERT INTO telemetry_stage_keys (event, dedup_key, staged_at) VALUES
		 ('session_start', 'ses-sent', '2026-09-25T08:00:00Z'),
		 ('day_active', 'day/2026-09-25', '2026-09-25T08:00:00Z'),
		 ('session_start', 'ses-unsent', '2026-09-25T09:00:00Z'),
		 ('session_start', 'ses-gone', '2026-09-25T07:00:00Z')`)
	if err := ts.ReplaceInstallID(ctx, "inst-bbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	rows, err := database.QueryContext(ctx, `SELECT dedup_key FROM telemetry_stage_keys ORDER BY dedup_key`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		got = append(got, k)
	}
	want := []string{"day/2026-09-25", "ses-gone", "ses-sent"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("records after replace = %v, want %v (ses-unsent forgotten)", got, want)
	}
}
