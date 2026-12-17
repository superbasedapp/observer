package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// tokensweep.go decides how much of token_usage InsertTokenEvents' per-message
// dedup sweeps (the claude-code/codex tuple sweep and the claude-code
// snapshot-drift sweep) look at.
//
// WHY. Both sweeps used to scan every claude-code and codex row on every batch
// that carried one of those tools. A live session appends a line every few
// seconds, so a node with a large history re-checked hundreds of thousands of
// rows several times a minute to find duplicates that can only have appeared
// in the sessions the batch just wrote (L497 profile: the sweeps were most of
// insertTokenEvents' 14% of a settled daemon's CPU).
//
// THE RULE. A duplicate is a pair of rows in one (tool, session_id,
// message_id) partition. A batch only inserts or updates rows of its own
// sessions, so a batch can only create a duplicate in one of those sessions:
// the sweep is scoped to them. Rows can also arrive by other paths (the
// session reassignment that moves a sub-agent transcript's rows to its own
// session, an import, a backfill command run while the daemon is up, residue
// from an older build). So the table-wide sweep still runs on the first
// eligible batch of each process and again whenever the last one is older
// than tokenDedupFullSweepEvery: such a duplicate lives at most that long
// while the daemon is ingesting, where it used to live until the next batch.

// tokenDedupFullSweepEvery bounds how long a duplicate written outside
// InsertTokenEvents' own batches survives in a running daemon.
const tokenDedupFullSweepEvery = 10 * time.Minute

// tokenSweepSessionChunk caps the session ids bound into one scoped sweep
// statement, well under SQLite's bound-parameter limit.
const tokenSweepSessionChunk = 200

// tokenSweepClock remembers when the last table-wide sweep committed. Its zero
// value means "never", so a Store built by a struct literal sweeps the whole
// table on its first batch, as every batch did before the scope existed.
type tokenSweepClock struct {
	mu       sync.Mutex
	lastFull time.Time
}

// fullDue reports whether a batch starting at now runs the table-wide sweep.
func (c *tokenSweepClock) fullDue(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastFull.IsZero() || now.Sub(c.lastFull) >= tokenDedupFullSweepEvery
}

// markFull records a committed table-wide sweep that started at now.
func (c *tokenSweepClock) markFull(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.After(c.lastFull) {
		c.lastFull = now
	}
}

// sortedSessionIDs returns the set's members in a stable order.
func sortedSessionIDs(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// execTokenSweep runs one dedup sweep. query is a DELETE whose outer WHERE
// can be extended with one more AND term. sessions nil sweeps the whole
// table; otherwise the sweep is limited to those session ids, in chunks.
func execTokenSweep(ctx context.Context, tx *sql.Tx, query string, args []any, sessions []string) error {
	if sessions == nil {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
	for start := 0; start < len(sessions); start += tokenSweepSessionChunk {
		chunk := sessions[start:min(start+tokenSweepSessionChunk, len(sessions))]
		scoped := make([]any, 0, len(args)+len(chunk))
		scoped = append(scoped, args...)
		for _, id := range chunk {
			scoped = append(scoped, id)
		}
		q := fmt.Sprintf("%s AND token_usage.session_id IN (%s)",
			query, strings.TrimSuffix(strings.Repeat("?, ", len(chunk)), ", "))
		if _, err := tx.ExecContext(ctx, q, scoped...); err != nil {
			return err
		}
	}
	return nil
}
