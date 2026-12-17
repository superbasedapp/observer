package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// turnretry.go keeps a proxied turn whose save met a busy database. Right
// after a restart the watcher's catch-up can hold SQLite's write lock past
// the 30 s the proxy waits; the turn's tokens and cost exist nowhere else,
// so it is saved again in the background instead of being dropped.

const (
	// turnRetryWindow bounds how long one turn is kept for.
	turnRetryWindow = 10 * time.Minute
	// turnRetryAttempt bounds one attempt (the store's busy_timeout).
	turnRetryAttempt = 30 * time.Second
	// turnRetryPause is the wait between attempts.
	turnRetryPause = 2 * time.Second
	// turnRetryMax caps the turns waiting at once; past it a turn is dropped
	// with the caller's warning, as before.
	turnRetryMax = 256
)

// turnInsertFunc is store.InsertAPITurn's shape.
type turnInsertFunc func(context.Context, models.APITurn) (int64, error)

// turnRetrySink is the proxy's sink: the store, with InsertAPITurn retried
// in the background after a busy database. A turn saved that way has no id
// for its caller, so nothing is anchored to it; its own row is complete.
type turnRetrySink struct {
	*store.Store
	insert turnInsertFunc
	logger *slog.Logger
	slots  chan struct{}
	window time.Duration
	pause  time.Duration
}

func newTurnRetrySink(s *store.Store, logger *slog.Logger) *turnRetrySink {
	return &turnRetrySink{
		Store: s, insert: s.InsertAPITurn, logger: logger,
		slots: make(chan struct{}, turnRetryMax), window: turnRetryWindow, pause: turnRetryPause,
	}
}

// InsertAPITurn saves t, or hands it to the background after a busy
// database (proxy.Sink).
func (k *turnRetrySink) InsertAPITurn(ctx context.Context, t models.APITurn) (int64, error) {
	id, err := k.insert(ctx, t)
	if err == nil || !turnRetryable(err) {
		return id, err
	}
	select {
	case k.slots <- struct{}{}:
	default:
		return id, err
	}
	go func() {
		defer func() { <-k.slots }()
		k.retry(t)
	}()
	return 0, fmt.Errorf("the database is busy, saving this turn in the background: %w", err)
}

func (k *turnRetrySink) retry(t models.APITurn) {
	start := time.Now()
	for {
		time.Sleep(k.pause)
		ctx, cancel := context.WithTimeout(context.Background(), turnRetryAttempt)
		_, err := k.insert(ctx, t)
		cancel()
		if err == nil {
			k.logger.Info("proxy: a turn was saved after the database was busy", "model", t.Model, "waited", time.Since(start).Round(time.Second))
			return
		}
		if !turnRetryable(err) || time.Since(start) >= k.window {
			k.logger.Warn("proxy: a turn was lost, the database stayed busy", "model", t.Model, "waited", time.Since(start).Round(time.Second), "err", err)
			return
		}
	}
}

// turnRetryable reports whether a failed insert met a busy database: the
// lock itself, or the attempt's own deadline while it waited for it.
func turnRetryable(err error) bool {
	return db.IsTransientWriteError(err) || errors.Is(err, context.DeadlineExceeded)
}
