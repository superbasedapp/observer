package store

import (
	"context"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/models"
)

// seedSweepSessions creates one project and the given claude-code sessions.
func seedSweepSessions(t *testing.T, s *Store, ids ...string) {
	t.Helper()
	ctx := context.Background()
	pid, err := s.UpsertProject(ctx, "/tmp/sweep", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err := s.UpsertSession(ctx, models.Session{
			ID: id, ProjectID: pid, Tool: models.ToolClaudeCode,
			StartedAt: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// plantDuplicatePair writes two byte-identical claude-code rows for one
// message straight into the table, the way residue from another writer (an
// import, a reassignment, an older build) looks: no InsertTokenEvents sweep
// has seen them.
func plantDuplicatePair(t *testing.T, s *Store, session, msgID string) {
	t.Helper()
	for _, ev := range []string{"a", "b"} {
		if _, err := s.db.Exec(`INSERT INTO token_usage (session_id, timestamp, tool, model,
			input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens,
			source, reliability, source_file, source_event_id, message_id)
			VALUES (?, '2026-12-15T09:00:00Z', 'claude-code', 'claude-opus-4-7', 1, 50, 900, 20,
			'jsonl', 'unreliable', ?, ?, ?)`,
			session, "/planted/"+session+"/"+msgID+".jsonl", "planted-"+ev, msgID); err != nil {
			t.Fatal(err)
		}
	}
}

func countMessageRows(t *testing.T, s *Store, session, msgID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM token_usage WHERE session_id = ? AND message_id = ?`,
		session, msgID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func sweepBatch(session, msgID, file string, n int) []models.TokenEvent {
	out := make([]models.TokenEvent, n)
	for i := range out {
		out[i] = models.TokenEvent{
			SourceFile: file, SourceEventID: msgID + "-" + string(rune('a'+i)),
			SessionID: session, Timestamp: time.Date(2026, 12, 15, 9, 1, i, 0, time.UTC),
			Tool: models.ToolClaudeCode, Model: "claude-opus-4-7",
			InputTokens: 2, OutputTokens: 70, CacheReadTokens: 1000, CacheCreationTokens: 30,
			Source: models.TokenSourceJSONL, Reliability: models.ReliabilityUnreliable,
			MessageID: msgID,
		}
	}
	return out
}

// TestInsertTokenEventsSweepIsScopedToBatchSessions pins the scope: between
// table-wide sweeps, a batch for one session neither scans nor changes another
// session's rows, while a duplicate the batch itself creates is still removed.
// Without the scope the batch for "live" would sweep "idle"'s residue too.
func TestInsertTokenEventsSweepIsScopedToBatchSessions(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	seedSweepSessions(t, s, "idle", "live")

	// A table-wide sweep has just run, so the next batch is scoped.
	s.tokenSweep.markFull(time.Now())
	plantDuplicatePair(t, s, "idle", "msg-idle")

	// The batch writes two identical rows for one message in "live": the
	// tuple sweep must collapse them even though the sweep is scoped.
	if _, err := s.InsertTokenEvents(ctx, sweepBatch("live", "msg-live", "/x/live.jsonl", 2)); err != nil {
		t.Fatal(err)
	}
	if got := countMessageRows(t, s, "live", "msg-live"); got != 1 {
		t.Fatalf("live duplicates: got %d rows, want 1 (the batch's own session is swept)", got)
	}
	if got := countMessageRows(t, s, "idle", "msg-idle"); got != 2 {
		t.Fatalf("idle residue: got %d rows, want 2 (a scoped batch leaves other sessions alone)", got)
	}
}

// TestInsertTokenEventsFullSweepBoundsResidue pins the bound: residue outside
// the batch's sessions is removed by the first batch of a process (the zero
// clock) and again once tokenDedupFullSweepEvery has passed.
func TestInsertTokenEventsFullSweepBoundsResidue(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	seedSweepSessions(t, s, "idle", "live")

	// First batch of the process: the clock is zero, the sweep is table-wide.
	plantDuplicatePair(t, s, "idle", "msg-first")
	if _, err := s.InsertTokenEvents(ctx, sweepBatch("live", "msg-1", "/x/live.jsonl", 1)); err != nil {
		t.Fatal(err)
	}
	if got := countMessageRows(t, s, "idle", "msg-first"); got != 1 {
		t.Fatalf("first batch: idle residue has %d rows, want 1", got)
	}

	// Within the period the next batch is scoped.
	plantDuplicatePair(t, s, "idle", "msg-later")
	if _, err := s.InsertTokenEvents(ctx, sweepBatch("live", "msg-2", "/x/live.jsonl", 1)); err != nil {
		t.Fatal(err)
	}
	if got := countMessageRows(t, s, "idle", "msg-later"); got != 2 {
		t.Fatalf("scoped batch: idle residue has %d rows, want 2", got)
	}

	// Once the period has passed, the next batch sweeps the whole table.
	s.tokenSweep.mu.Lock()
	s.tokenSweep.lastFull = time.Now().Add(-tokenDedupFullSweepEvery - time.Second)
	s.tokenSweep.mu.Unlock()
	if _, err := s.InsertTokenEvents(ctx, sweepBatch("live", "msg-3", "/x/live.jsonl", 1)); err != nil {
		t.Fatal(err)
	}
	if got := countMessageRows(t, s, "idle", "msg-later"); got != 1 {
		t.Fatalf("after the period: idle residue has %d rows, want 1", got)
	}
}

// TestExecTokenSweepChunksSessions pins that a scope larger than one chunk
// still reaches every session.
func TestExecTokenSweepChunksSessions(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	ids := make([]string, tokenSweepSessionChunk+5)
	for i := range ids {
		ids[i] = "s" + time.Duration(i).String()
	}
	seedSweepSessions(t, s, ids...)
	last := ids[len(ids)-1]
	plantDuplicatePair(t, s, last, "msg-tail")

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := execTokenSweep(ctx, tx, `DELETE FROM token_usage WHERE tool = ? AND source_event_id = 'planted-a'`,
		[]any{models.ToolClaudeCode}, ids); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := countMessageRows(t, s, last, "msg-tail"); got != 1 {
		t.Fatalf("session in the last chunk: got %d rows, want 1", got)
	}
}
