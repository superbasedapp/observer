package invariant

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestTerminalEndReasonDetailNeverRidesTheWire pins the end-reason narrowing
// on the org wire (SANDHOLD-CLI-3, v1.49.1): a terminal run's recorded end
// reason may carry a detail after the code (a hosted launch refused before
// its agent started names what the node said, a URL included), and that
// detail stays on the node. Even under full_content, the maximum disclosure
// surface, the composed terminal wire ships the vocabulary code only, and
// the detail appears nowhere in the batch. The store unit test
// (TestSelectTerminalRunRows_EndReasonDetailStaysOnTheNode) pins the seam;
// this pins the whole push.
func TestTerminalEndReasonDetailNeverRidesTheWire(t *testing.T) {
	const secDetail = "SECRET_ENDDETAIL_lugubrious_zz"
	ctx := context.Background()
	database, err := dbtemplate.Open(ctx, db.Options{Path: filepath.Join(t.TempDir(), "agent.db")})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer func() { _ = database.Close() }()
	st := store.New(database)

	now := time.Now().UTC()
	if err := st.InsertTerminalRun(ctx, store.TerminalRun{
		RunID: "run-end-detail", Tool: "claude-code", Kind: "fresh", LaunchedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("InsertTerminalRun: %v", err)
	}
	detailed := store.EndReasonLaunchRefused + ": the node refused the sandbox: " + secDetail + " https://sandhold.example/app/#/billing"
	if err := st.EndTerminalRun(ctx, "run-end-detail", now, 125, detailed); err != nil {
		t.Fatalf("EndTerminalRun: %v", err)
	}

	for _, share := range []store.ShareOptions{{FullContent: true}, {AdminManaged: true}} {
		batch, err := st.SelectUnpushedSince(ctx, store.PushCursor{}, 1<<20, "org-1", "dev@x", share, store.ScopeOptions{})
		if err != nil {
			t.Fatalf("SelectUnpushedSince: %v", err)
		}
		if len(batch.TerminalRuns) != 1 {
			t.Fatalf("share %+v: %d terminal runs shipped, want 1", share, len(batch.TerminalRuns))
		}
		if got := batch.TerminalRuns[0].EndReason; got != store.EndReasonLaunchRefused {
			t.Errorf("share %+v: end_reason %q shipped, want the code %q only", share, got, store.EndReasonLaunchRefused)
		}
		raw, err := json.Marshal(batch)
		if err != nil {
			t.Fatalf("marshal batch: %v", err)
		}
		if bytes.Contains(raw, []byte(secDetail)) || bytes.Contains(raw, []byte("sandhold.example")) {
			t.Errorf("share %+v: the end reason's detail rode the org wire", share)
		}
	}
}
