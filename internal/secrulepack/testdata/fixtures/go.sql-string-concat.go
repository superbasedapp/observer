package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func search(ctx context.Context, db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go.sql-string-concat
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	// ruleid: go.sql-string-concat
	_, _ = db.ExecContext(ctx, "DELETE FROM users WHERE name = '"+r.FormValue("who")+"'")
	q := "SELECT * FROM orders WHERE region = '" + r.PathValue("region") + "'"
	// ruleid: go.sql-string-concat
	_ = db.QueryRowContext(ctx, q)
	// ok: go.sql-string-concat
	_, _ = db.Query("SELECT * FROM users WHERE name = ?", name)
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: go.sql-string-concat
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %d", id))
}

// The false-positive shapes of the 1.1.0 rule: identifiers and placeholder
// lists the program builds from its own constants.
const usersTable = "users"

func internal(ctx context.Context, db *sql.DB, cols []string, ids []int64) {
	// ok: go.sql-string-concat
	_, _ = db.Query("SELECT " + strings.Join(cols, ", ") + " FROM " + usersTable)
	marks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, v := range ids {
		args[i] = v
	}
	// ok: go.sql-string-concat
	_, _ = db.QueryContext(ctx, "SELECT name FROM users WHERE id IN ("+marks+")", args...)
	where := " WHERE deleted = 0"
	// ok: go.sql-string-concat
	_, _ = db.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET seen = 1%s", usersTable, where))
}

// pgx and the drivers shaped like it take a context first and the statement
// second.
func searchPgx(ctx context.Context, conn *pgx.Conn, pool *pgxpool.Pool, r *http.Request) {
	// ruleid: go.sql-string-concat
	_, _ = conn.Query(ctx, "SELECT * FROM users WHERE name = '"+r.FormValue("name")+"'")
	// ruleid: go.sql-string-concat
	_, _ = pool.Exec(r.Context(), "DELETE FROM sessions WHERE token = '"+r.URL.Query().Get("t")+"'")
	// ok: go.sql-string-concat
	_, _ = conn.Query(ctx, "SELECT * FROM users WHERE name = $1", r.FormValue("name"))
}

// A web framework's request context has Query and Param methods of its
// own: reading a parameter is not running a statement.
type webContext interface {
	Query(key string) string
	Param(key string) string
}

func listUsers(c webContext, db *sql.DB) {
	// ok: go.sql-string-concat
	if c.Query("page") != "" {
		// ok: go.sql-string-concat
		_, _ = db.Query("SELECT * FROM users WHERE team = ?", c.Param("team"))
	}
}

// A query-language engine's Exec takes only a context; a timeout read from
// the request reaches the context, not a statement.
type compiledQuery interface {
	Exec(ctx context.Context) error
}

func runQuery(r *http.Request, q compiledQuery) {
	limit, _ := time.ParseDuration(r.FormValue("timeout"))
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	// ok: go.sql-string-concat
	_ = q.Exec(ctx)
}
