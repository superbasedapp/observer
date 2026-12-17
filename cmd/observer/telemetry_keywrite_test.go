//go:build !sbo_omit_telemetry

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestSetTelemetryKeyKeepsSmallConfigSmall pins that `observer telemetry
// consent` and `telemetry enable|disable` change only their one key: a small
// hand-written config.toml keeps every line and comment it had and gains at
// most the edited key (and its table header), never a full rendering of
// every default.
func TestSetTelemetryKeyKeepsSmallConfigSmall(t *testing.T) {
	const small = "# my observer config\n[observer]\nlog_level = \"warn\" # keep it quiet\n\n[terminal]\nenabled = true\n"
	cases := []struct {
		name     string
		body     string // "" leaves the file absent
		key      string
		value    string
		want     string // the line the edit must write
		maxLines int    // the whole file's line count afterwards
	}{
		{
			name: "consent off adds the telemetry table", body: small,
			key: "telemetry.tier", value: "off", want: `tier = "off"`, maxLines: 9,
		},
		{
			name: "consent off edits an existing tier in place",
			body: small + "\n[telemetry]\ntier = \"baseline\" # the default\n",
			key:  "telemetry.tier", value: "off", want: `tier = "off" # the default`, maxLines: 9,
		},
		{
			name: "consent baseline on a file with no telemetry table", body: small,
			key: "telemetry.tier", value: "enrichment", want: `tier = "enrichment"`, maxLines: 9,
		},
		{
			name: "disable the collector loop", body: small,
			key: "telemetry.enabled", value: "false", want: `enabled = false`, maxLines: 9,
		},
		{
			name: "no file yet writes only the key",
			key:  "telemetry.tier", value: "off", want: `tier = "off"`, maxLines: 3,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := setTelemetryKey(path, tc.key, tc.value)
			if err != nil {
				t.Fatalf("setTelemetryKey: %v", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got := string(raw)
			if !strings.Contains(got, tc.want) {
				t.Errorf("file lacks %q:\n%s", tc.want, got)
			}
			if n := strings.Count(strings.TrimRight(got, "\n"), "\n") + 1; n > tc.maxLines {
				t.Errorf("file grew to %d lines, want at most %d:\n%s", n, tc.maxLines, got)
			}
			for _, line := range strings.Split(tc.body, "\n") {
				if strings.HasPrefix(line, "tier =") || strings.HasPrefix(line, "enabled = false") {
					continue
				}
				if !strings.Contains(got, line) {
					t.Errorf("file lost line %q:\n%s", line, got)
				}
			}
			reread, err := config.Load(config.LoadOptions{GlobalPath: path})
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Telemetry != reread.Telemetry {
				t.Errorf("returned telemetry %+v, file reads %+v", cfg.Telemetry, reread.Telemetry)
			}
		})
	}
}
