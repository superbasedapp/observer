package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/marmutapp/superbased-observer/internal/migplan/sqliteledger/ledgertest"
)

// TestNumberedLineageIgnoresToleranceDirective: the numbered lineage's
// runner never reads +observer:tolerate-error (lead ruling B6, review MIG-1
// scenario 8). A numbered file that declares the error it raises still
// fails the migrate.
func TestNumberedLineageIgnoresToleranceDirective(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	lineage := fstest.MapFS{
		"001_t.sql":     {Data: []byte("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT);\n")},
		"002_again.sql": {Data: []byte("-- +observer:tolerate-error: duplicate column name: x\nALTER TABLE t ADD COLUMN x TEXT;\n")},
	}
	d := ledgertest.OpenRaw(t)
	err := runMigrationsTracks(ctx, d, defaultMigrationLockWait, lineage, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "duplicate column name") {
		t.Fatalf("a numbered file's declared tolerance was honoured: %v", err)
	}
	if got := ledgertest.Meta(t, d)[toleratedMigrationKeyPrefix+"002_again.sql"]; got != "" {
		t.Errorf("a tolerance was recorded for a numbered file: %q", got)
	}
}

// TestForkTrackToleranceIsAClosedList: the fork track honours a declared
// tolerance only for a file forkTolerances lists with that text; any other
// declaration is refused before the step runs, and a listed file's other
// errors stay fatal.
func TestForkTrackToleranceIsAClosedList(t *testing.T) {
	t.Parallel()
	const listed = "F002_telemetry_staged_dedup.sql"
	base := fstest.MapFS{
		"001_t.sql": {Data: []byte("CREATE TABLE t (id INTEGER PRIMARY KEY, dedup_key TEXT);\n")},
	}
	for _, tc := range []struct {
		name      string
		track     fstest.MapFS
		wantErr   string // "" = the migrate succeeds
		tolerated string // the file whose tolerance is recorded
	}{
		{
			name: "listed file, listed error: tolerated and recorded",
			track: fstest.MapFS{
				"F001_noop.sql": {Data: []byte("SELECT 1;\n")},
				listed:          {Data: []byte("-- +observer:tolerate-error: duplicate column name: dedup_key\nALTER TABLE t ADD COLUMN dedup_key TEXT;\n")},
			},
			tolerated: listed,
		},
		{
			name: "listed file, other error: fatal",
			track: fstest.MapFS{
				"F001_noop.sql": {Data: []byte("SELECT 1;\n")},
				listed:          {Data: []byte("-- +observer:tolerate-error: duplicate column name: dedup_key\nALTER TABLE missing ADD COLUMN dedup_key TEXT;\n")},
			},
			wantErr: "no such table",
		},
		{
			name: "listed file, other declared text: refused",
			track: fstest.MapFS{
				"F001_noop.sql": {Data: []byte("SELECT 1;\n")},
				listed:          {Data: []byte("-- +observer:tolerate-error: duplicate column name\nALTER TABLE t ADD COLUMN dedup_key TEXT;\n")},
			},
			wantErr: "not in the closed list",
		},
		{
			name: "unlisted file: refused",
			track: fstest.MapFS{
				"F001_other.sql": {Data: []byte("-- +observer:tolerate-error: duplicate column name: dedup_key\nALTER TABLE t ADD COLUMN dedup_key TEXT;\n")},
			},
			wantErr: "not in the closed list",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := ledgertest.OpenRaw(t)
			err := runMigrationsTracks(context.Background(), d, defaultMigrationLockWait, base, nil, tc.track)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("migrate: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("migrate: %v, want an error containing %q", err, tc.wantErr)
			}
			if tc.tolerated != "" {
				if got := ledgertest.Meta(t, d)[toleratedMigrationKeyPrefix+tc.tolerated]; !strings.Contains(got, "duplicate column name") {
					t.Errorf("recorded tolerance %q", got)
				}
			}
		})
	}
}
