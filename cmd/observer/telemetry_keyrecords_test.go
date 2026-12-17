//go:build !sbo_omit_telemetry

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestMoveTelemetryKeyRecords pins the one-time move of the records to the
// v1.49.2 telemetry key (TEL-S3): a registered record v1.49.1 left becomes
// the legacy record, a fresh machine just records the move, a later read
// changes nothing, and reading never creates the store's directory.
func TestMoveTelemetryKeyRecords(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	exists := func(dir, name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}

	t.Run("upgraded machine that sent", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, telemetryCloudRegisteredFile), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		moveTelemetryKeyRecords(dir, now)
		if exists(dir, telemetryCloudRegisteredFile) || !exists(dir, telemetryLegacyRegisteredFile) || !exists(dir, telemetryKeyV2File) {
			t.Fatal("the v1.49.1 record was not moved to the legacy record")
		}
		// A record the new key writes later is not moved again.
		if err := os.WriteFile(filepath.Join(dir, telemetryCloudRegisteredFile), []byte("y\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		moveTelemetryKeyRecords(dir, now)
		if !exists(dir, telemetryCloudRegisteredFile) {
			t.Fatal("a second read moved the new key's record")
		}
	})

	t.Run("machine that never sent", func(t *testing.T) {
		dir := t.TempDir()
		moveTelemetryKeyRecords(dir, now)
		if exists(dir, telemetryLegacyRegisteredFile) || !exists(dir, telemetryKeyV2File) {
			t.Fatal("a machine that never sent got a legacy record, or no move record")
		}
	})

	t.Run("no store directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "absent")
		moveTelemetryKeyRecords(dir, now)
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("reading created the store directory: %v", err)
		}
	})
}

// TestTelemetryNoticeMarkerMustBeRecorded pins v1.49.2 FMR1-1 and FMR2-1/2:
// only a marker recordTelemetryNoticeShown wrote counts as the notice shown.
// A bare touch, a directory, a symlink to a real marker or a foreign body is
// refused, wherever db_path puts the store.
func TestTelemetryNoticeMarkerMustBeRecorded(t *testing.T) {
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, marker string)
		want  bool
	}{
		{name: "recorded", want: true, setup: func(t *testing.T, marker string) {}},
		{name: "touch", setup: func(t *testing.T, marker string) { mustWrite(t, marker, "") }},
		{name: "directory", setup: func(t *testing.T, marker string) {
			if err := os.Mkdir(marker, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unknown place", setup: func(t *testing.T, marker string) { mustWrite(t, marker, now.Format(time.RFC3339)+"\nagent\n") }},
		{name: "no time", setup: func(t *testing.T, marker string) { mustWrite(t, marker, "yes\nterminal\n") }},
		{name: "extra lines", setup: func(t *testing.T, marker string) {
			mustWrite(t, marker, now.Format(time.RFC3339)+"\nterminal\nmore\n")
		}},
		{name: "windows line ends", want: true, setup: func(t *testing.T, marker string) {
			mustWrite(t, marker, now.Format(time.RFC3339)+"\r\nvscode\r\n")
		}},
		{name: "symlink", setup: func(t *testing.T, marker string) {
			real := filepath.Join(t.TempDir(), "real")
			mustWrite(t, real, now.Format(time.RFC3339)+"\nterminal\n")
			if err := os.Symlink(real, marker); err != nil {
				t.Skipf("symlinks unavailable here: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A custom db_path: the store in a directory of its own.
			dir := filepath.Join(t.TempDir(), "custom", "store")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := config.Config{Observer: config.ObserverConfig{DBPath: filepath.Join(dir, "my.db")}}
			marker := filepath.Join(dir, telemetryNoticeMarker)
			if tc.want && tc.name == "recorded" {
				if err := recordTelemetryNoticeShown(cfg, telemetryViaDashboard, now); err != nil {
					t.Fatal(err)
				}
			}
			tc.setup(t, marker)
			if got := telemetryNoticeRecorded(cfg); got != tc.want {
				t.Fatalf("telemetryNoticeRecorded = %v, want %v", got, tc.want)
			}
		})
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
