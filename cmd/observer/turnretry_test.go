package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestTurnRetrySinkSavesATurnAfterABusyDatabase holds SQLite's write lock
// past the proxy's wait, then lets go: the turn lands, once.
func TestTurnRetrySinkSavesATurnAfterABusyDatabase(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, db.Options{Path: filepath.Join(t.TempDir(), "observer.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	k := newTurnRetrySink(store.New(d), slog.New(slog.NewTextHandler(io.Discard, nil)))
	k.pause = 20 * time.Millisecond

	lock, err := d.BeginTx(ctx, nil) // _txlock=immediate: holds the write lock
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	turn := models.APITurn{Provider: "anthropic", Model: "claude-sonnet-5-5", RequestID: "req_busy", InputTokens: 7, Timestamp: time.Now()}
	if _, err := k.InsertAPITurn(short, turn); err == nil {
		t.Fatal("the insert went through a held write lock")
	}
	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_turns WHERE request_id = 'req_busy' AND input_tokens = 7`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for deadline := time.Now().Add(20 * time.Second); count() == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("rows = %d, want the turn saved once", n)
	}
}
