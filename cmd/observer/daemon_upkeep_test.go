package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/firstrunstate"
)

// TestUpdateSelfCheckAddr pins which listener the update handshake's child
// self-check waits for (headless phase 0): the dashboard's when it serves,
// else the proxy's when the proxy loop runs, else none (report at once).
func TestUpdateSelfCheckAddr(t *testing.T) {
	for _, tc := range []struct {
		name      string
		dashboard bool
		proxyRuns bool
		want      string
	}{
		{"dashboard serves", true, true, "127.0.0.1:8081"},
		{"dashboard serves, no proxy", true, false, "127.0.0.1:8081"},
		{"headless with the proxy", false, true, "127.0.0.1:8820"},
		{"headless without the proxy", false, false, ""},
	} {
		if got := updateSelfCheckAddr(tc.dashboard, "127.0.0.1:8081", tc.proxyRuns, "127.0.0.1:8820"); got != tc.want {
			t.Errorf("%s: updateSelfCheckAddr = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestStartDaemonUpdateRuntimeNilIsANoOp: a daemon with no updater
// ([update].enabled false, or a build without org.update) starts nothing.
func TestStartDaemonUpdateRuntimeNilIsANoOp(t *testing.T) {
	startDaemonUpdateRuntime(context.Background(), nil, "127.0.0.1:1")
}

// TestStartDaemonRecordsRecordsTheInstallKind: the start-time records every
// daemon owes write the first-run install kind beside the database (a fresh
// one here), and a nil handle records nothing.
func TestStartDaemonRecordsRecordsTheInstallKind(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "observer.db")
	startDaemonRecords(ctx, nil, dbPath, nil)
	if got := firstrunstate.New(firstrunstate.Path(dbPath)).Load().Install; got != firstrunstate.InstallUnknown {
		t.Fatalf("a nil handle recorded %q", got)
	}
	database, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	startDaemonRecords(ctx, database, dbPath, nil)
	if got := firstrunstate.New(firstrunstate.Path(dbPath)).Load().Install; got != firstrunstate.InstallFresh {
		t.Fatalf("install kind = %q, want %q", got, firstrunstate.InstallFresh)
	}
}
