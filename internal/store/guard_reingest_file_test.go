package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/freshness"
	"github.com/marmutapp/superbased-observer/internal/guard"
	"github.com/marmutapp/superbased-observer/internal/models"
)

// TestIngest_GuardSeamFileActionReingestIsIdempotent pins the 2026-10-17
// R-151 alert-flood fix (notes/incidents/2026-10-17-guard-r151-alert-flood.md).
// File actions with a classifier take the per-event insertSingleAction path,
// whose upsert reports one affected row even for a re-scanned event. The
// guard stage used that as "inserted" and re-flagged every re-emitted file
// write on every watcher pass (freebuff re-emits a transcript's last
// message each pass): 4.97M duplicate guard_events for 141 actions on the
// operator box. A re-ingest of the same file write must add ZERO guard
// events and count ZERO inserted actions, while still refreshing file state.
func TestIngest_GuardSeamFileActionReingestIsIdempotent(t *testing.T) {
	t.Parallel()
	s, d := newTestStore(t)
	home := t.TempDir()
	g, err := guard.New(guard.Options{
		Config:   config.GuardConfig{Enabled: true, Mode: "observe"},
		Home:     home,
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}
	s.SetGuard(g)
	ctx := context.Background()

	project := filepath.Join(home, "proj")
	// A write to a credential location (R-152 flags it) — any flagged file
	// write exercises the same seam as the R-151 cross-project writes.
	outside := filepath.Join(home, ".ssh", "authorized_keys")
	for _, dir := range []string{project, filepath.Dir(outside)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(outside, []byte("ssh-ed25519 AAAA test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	classifier := freshness.New(d, freshness.Options{MaxHashSizeMB: 10, FastPathStatOnly: true})
	opts := IngestOptions{Classifier: classifier}

	events := []models.ToolEvent{{
		SourceFile: "chat-messages.json", SourceEventID: "m41-t0", SessionID: "sF", ProjectRoot: project,
		Timestamp: time.Date(2026, 9, 18, 11, 47, 0, 0, time.UTC), Tool: models.ToolFreebuff,
		ActionType: models.ActionWriteFile, Target: outside, Success: true,
	}}

	res, err := s.Ingest(ctx, events, nil, opts)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if res.ActionsInserted != 1 || res.GuardEventsRecorded != 1 {
		t.Fatalf("first ingest = (actions %d, guard %d), want (1, 1)", res.ActionsInserted, res.GuardEventsRecorded)
	}

	// The watcher re-emits the same message on every pass.
	for pass := 0; pass < 3; pass++ {
		res, err = s.Ingest(ctx, events, nil, opts)
		if err != nil {
			t.Fatalf("re-Ingest pass %d: %v", pass, err)
		}
		if res.ActionsInserted != 0 || res.GuardEventsRecorded != 0 {
			t.Fatalf("re-ingest pass %d = (actions %d, guard %d), want (0, 0)", pass, res.ActionsInserted, res.GuardEventsRecorded)
		}
	}
	rows, err := s.LoadGuardEventsForSession(ctx, "sF")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("guard rows after re-ingests = %d, want 1", len(rows))
	}
	// The re-scan still keeps file_state anchored on the existing action.
	var lastActionID int64
	if err := d.QueryRowContext(ctx, `SELECT last_action_id FROM file_state LIMIT 1`).Scan(&lastActionID); err != nil {
		t.Fatalf("file_state: %v", err)
	}
	if rows[0].ActionID == nil || lastActionID != *rows[0].ActionID {
		t.Errorf("file_state.last_action_id = %d, want the original action %v", lastActionID, rows[0].ActionID)
	}
}
