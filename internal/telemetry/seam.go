package telemetry

import "context"

// The collector's one seam to the node's database (TEL-S9). Every read of the
// capture tables (sessions, actions, token_usage, failure_context,
// terminal_run_session) and every write of the telemetry tables goes through
// Store, implemented by internal/store.TelemetryStore, the one writer of
// those tables. The collector itself holds no SQL: it decides what to derive,
// stage, send and drop, and the store runs the statements.

// Store is the collector's database seam. Rows cross it as the plain types
// below; nothing about the database leaks past it.
type Store interface {
	// InstallID returns the stored install id, or "" when none was minted.
	InstallID(ctx context.Context) (string, error)
	// ClaimInstallID stores fresh as the install id when none is stored and
	// returns the id stored afterwards: a concurrent minter may have won, and
	// both callers then agree on one identity.
	ClaimInstallID(ctx context.Context, fresh string) (string, error)
	// ReplaceInstallID makes iid the install identity and discards the old
	// identity's state: every staged row is purged, the seq counter restarts
	// at 1 and the ack watermark is cleared. The dedup records of the purged
	// rows that were never acked are forgotten, so a later pass derives
	// them again under the new identity; the records of acked rows stay, so
	// nothing that was sent is sent again (TEL-S10). The turn key is cleared,
	// so the new identity's turn ids share nothing with the old one's.
	ReplaceInstallID(ctx context.Context, iid string) error
	// RekeyInstallID makes to the install identity and re-keys the staged
	// rows held under from; the seq counter and ack watermark carry on.
	RekeyInstallID(ctx context.Context, from, to string) error
	// StagedCount reports how many rows the staging table holds.
	StagedCount(ctx context.Context) (int, error)
	// StagedAfter returns the staged rows of install iid with a seq above
	// after, in seq order.
	StagedAfter(ctx context.Context, iid string, after int64) ([]StagedRow, error)
	// DropStaged deletes one staged row and counts it into dropped_count.
	DropStaged(ctx context.Context, seq int64) error
	// DropThrough deletes the staged rows of install iid with a seq in
	// (lastAck, through], counts them into dropped_count, and returns how
	// many it deleted.
	DropThrough(ctx context.Context, iid string, lastAck, through int64) (int64, error)
	// PurgeStaged deletes every staged row whose event drop reports true and
	// returns how many it deleted.
	PurgeStaged(ctx context.Context, drop func(event string) bool) (int64, error)
	// LastAckSeq returns the durable send watermark.
	LastAckSeq(ctx context.Context) (int64, error)
	// Ack raises the send watermark to lastSeq (never lowers it) and records
	// at as the last batch time.
	Ack(ctx context.Context, lastSeq int64, at string) error
	// Derive runs fn in one transaction: everything fn reads and stages
	// commits together, or not at all when fn returns an error.
	Derive(ctx context.Context, fn func(DeriveTx) error) error
}

// DeriveTx is one derive pass's view of the database, valid only inside the
// Store.Derive callback. Timestamps are the stored RFC 3339 strings; since is
// an inclusive lower bound compared as a string, the way the capture tables
// are indexed.
type DeriveTx interface {
	// StagedKeys returns the (event, dedup key, created at) of the staged
	// rows created at or after since.
	StagedKeys(ctx context.Context, since string) ([]StagedKey, error)
	// UpgradeDedup moves a store onto the durable dedup record, once (the
	// first pass after agent migration 271, TEL-S10): every staged row whose
	// event is not in windowed becomes an identity record, and the counter
	// floor is set to the newest staged row of an event in counters ("" when
	// there is none: nothing was counted under the earlier keys). Later
	// calls change nothing. It returns the counter floor.
	UpgradeDedup(ctx context.Context, counters, windowed []string) (string, error)
	// PruneStageKeys deletes the identity records staged before before.
	PruneStageKeys(ctx context.Context, before string) error
	// TurnKey returns this install's turn key, storing fresh first when none
	// is stored (call it after UpgradeDedup, which writes the state row).
	// ReplaceInstallID clears it, so a reset install id starts a new turn id
	// sequence (v1.49.2 review S5).
	TurnKey(ctx context.Context, fresh string) (string, error)
	// StageKeys returns every identity record (CreatedAt is when it was
	// staged).
	StageKeys(ctx context.Context) ([]StagedKey, error)
	// InAppSessions returns the ids of sessions correlated to a dashboard
	// terminal run at or above minConfidence.
	InAppSessions(ctx context.Context, minConfidence float64) ([]string, error)
	// Sessions returns the sessions that started or ended at or after since,
	// oldest start first.
	Sessions(ctx context.Context, since string) ([]SessionRow, error)
	// ActionCounts returns the action counts per (session, action type,
	// hour) of the actions timestamped in [from, through).
	ActionCounts(ctx context.Context, from, through string) ([]ActionCountRow, error)
	// TokenTotals returns the token sums per (session, model, hour) of the
	// token rows timestamped in [from, through).
	TokenTotals(ctx context.Context, from, through string) ([]TokenTotalRow, error)
	// FailureCounts returns the failure counts per (session, error category,
	// hour) of the failures timestamped in [from, through).
	FailureCounts(ctx context.Context, from, through string) ([]FailureCountRow, error)
	// Prompts returns the user_prompt actions from since on, ordered by
	// session then id. Text is the prompt as stored: it is read only to
	// classify the prompt locally and never leaves the derive pass.
	Prompts(ctx context.Context, since string) ([]PromptRow, error)
	// SessionTokens returns session sid's token rows from since on.
	SessionTokens(ctx context.Context, sid, since string) ([]TokenRow, error)
	// SessionLastActivity returns the newest action timestamp and the newest
	// token timestamp of session sid from since on ("" when none).
	SessionLastActivity(ctx context.Context, sid, since string) (actions, tokens string, err error)
	// DroppedCount returns the cumulative count of staged events the bounds
	// or a permanent rejection dropped.
	DroppedCount(ctx context.Context) (int64, error)
	// Stage assigns the next seq under the stored install id, writes ev
	// (and, when ev.Remember, its identity record), and then enforces bounds
	// on the staging table, counting what it evicts into dropped_count. It
	// fails when no install id is stored.
	Stage(ctx context.Context, ev StagedEvent, bounds StageBounds) error
}

// StagedRow is one staged event as the batcher reads it.
type StagedRow struct {
	Seq       int64
	Event     string
	Payload   string
	CreatedAt string
}

// StagedKey is the dedup identity of one staged event, with the time it was
// staged.
type StagedKey struct {
	Event     string
	DedupKey  string
	CreatedAt string
}

// StagedEvent is one event to stage. Payload is the wire fields JSON;
// DedupKey is local identity, persisted beside the row and never sent.
// Remember also records the identity durably (telemetry_stage_keys), so no
// later pass stages it again.
type StagedEvent struct {
	Event     string
	Payload   string
	CreatedAt string
	DedupKey  string
	Remember  bool
}

// StageBounds bounds the staging table after an insert: at most MaxRows rows
// (drop-oldest), and none created before Cutoff (RFC 3339).
type StageBounds struct {
	MaxRows int
	Cutoff  string
}

// SessionRow is one sessions row a derive pass reads. Missing values read as
// "" and 0.
type SessionRow struct {
	ID        string
	Tool      string
	StartedAt string
	EndedAt   string
	ErrorRate float64
}

// ActionCountRow counts one session's actions of one type in one hour.
// Hour is the stored timestamp's first 13 characters ("2026-09-25T11").
type ActionCountRow struct {
	SessionID  string
	ActionType string
	Hour       string
	Count      int
}

// TokenTotalRow sums one session's token rows of one model in one hour.
type TokenTotalRow struct {
	SessionID string
	Model     string
	Hour      string
	Input     int64
	Output    int64
	CacheRead int64
}

// FailureCountRow counts one session's failures of one category in one hour.
type FailureCountRow struct {
	SessionID string
	Category  string
	Hour      string
	Count     int
}

// PromptRow is one user_prompt action.
type PromptRow struct {
	ID        int64
	SessionID string
	Timestamp string
	Text      string
}

// TokenRow is one token_usage row of a session.
type TokenRow struct {
	Timestamp     string
	Model         string
	Input         int64
	Output        int64
	CacheRead     int64
	CacheCreation int64
}
