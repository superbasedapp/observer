package store

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
)

// cursorLookupSQL is GetCursor's query.
const cursorLookupSQL = `SELECT byte_offset FROM parse_cursors WHERE source_file = ?`

// cursorLookup holds GetCursor's prepared statement. The watcher asks for a
// cursor once for every file its safety-net scan visits (every session file
// on the node, every 5 min), and preparing the same SELECT again each time
// was about 40% of the lookup's cost (lane L497). It is not a cache: every
// call runs the statement, so an answer always reflects the table as it is.
//
// The statement is prepared on first use. A failed prepare is not kept: the
// call falls back to a one-off query and the next call tries again.
type cursorLookup struct {
	mu   sync.Mutex
	stmt atomic.Pointer[sql.Stmt]
}

// row runs the lookup for sourceFile on db.
func (c *cursorLookup) row(ctx context.Context, db *sql.DB, sourceFile string) *sql.Row {
	if stmt := c.prepared(ctx, db); stmt != nil {
		return stmt.QueryRowContext(ctx, sourceFile)
	}
	return db.QueryRowContext(ctx, cursorLookupSQL, sourceFile)
}

// prepared returns the statement, preparing it on first use; nil when the
// prepare fails.
func (c *cursorLookup) prepared(ctx context.Context, db *sql.DB) *sql.Stmt {
	if stmt := c.stmt.Load(); stmt != nil {
		return stmt
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if stmt := c.stmt.Load(); stmt != nil {
		return stmt
	}
	stmt, err := db.PrepareContext(ctx, cursorLookupSQL)
	if err != nil {
		return nil
	}
	c.stmt.Store(stmt)
	return stmt
}
