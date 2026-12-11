package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHostedLimitsSetRecordsOnlyKeysSet (lead ruling 2026-12-07): Load
// records which hosted spend limits a file, an env override or a verified
// pin set, so a kept-alive row can tell a limit the person or the
// organization chose from the shipped default.
func TestHostedLimitsSetRecordsOnlyKeysSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		env  map[string]string
		want HostedLimitKeys
	}{
		{"no block", "", nil, HostedLimitKeys{}},
		{"unrelated hosted key", "[terminal.sandbox.hosted]\ncheckpoint_minutes = 7\n", nil, HostedLimitKeys{}},
		{"explicit default value", "[terminal.sandbox.hosted]\nmax_run_minutes = 60\n", nil, HostedLimitKeys{MaxRunMinutes: true}},
		{"both", "[terminal.sandbox.hosted]\nmax_run_minutes = 120\ndaily_box_minutes = 600\n", nil, HostedLimitKeys{MaxRunMinutes: true, DailyBoxMinutes: true}},
		{"env", "", map[string]string{"OBSERVER_TERMINAL_SANDBOX_HOSTED_DAILY_BOX_MINUTES": "600"}, HostedLimitKeys{DailyBoxMinutes: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.toml")
			body := "[observer]\ndb_path = \"" + filepath.ToSlash(filepath.Join(dir, "observer.db")) + "\"\n" + tc.body
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(LoadOptions{GlobalPath: path, Env: func(k string) string { return tc.env[k] }})
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Terminal.Sandbox.Hosted.LimitsSet; got != tc.want {
				t.Fatalf("set = %+v, want %+v", got, tc.want)
			}
		})
	}
	if got := (HostedLimitKeys{}).withPinned([]string{"terminal.sandbox.hosted.max_run_minutes", "guard.mode"}); got != (HostedLimitKeys{MaxRunMinutes: true}) {
		t.Fatalf("a verified pin did not count as set: %+v", got)
	}
}

// TestKeptAliveLimitsThroughThePinMerge goes through the real overlay
// (LoadGovernance with a sidecar): an organization pin above the shipped
// default is a kept-alive row's limit when the node set none (the merge
// alone would keep the shipped 240), a pin below a node's own value lowers
// it, a node's own lower value stands, and nothing set means no limit.
func TestKeptAliveLimitsThroughThePinMerge(t *testing.T) {
	for _, tc := range []struct {
		name               string
		local, pins        string
		wantRun, wantDaily int
	}{
		{"nothing set", "", "", 0, 0},
		{"pin above the default, nothing local", "", `"terminal.sandbox.hosted.daily_box_minutes":1000,"terminal.sandbox.hosted.max_run_minutes":600`, 600, 1000},
		{"pin below the default, nothing local", "", `"terminal.sandbox.hosted.max_run_minutes":30`, 30, 0},
		{"pin lowers a local value", "[terminal.sandbox.hosted]\ndaily_box_minutes = 2000\n", `"terminal.sandbox.hosted.daily_box_minutes":1000`, 0, 1000},
		{"a local value below the pin stands", "[terminal.sandbox.hosted]\nmax_run_minutes = 45\n", `"terminal.sandbox.hosted.max_run_minutes":600`, 45, 0},
		{"local only", "[terminal.sandbox.hosted]\nmax_run_minutes = 300\n", "", 300, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbDir := t.TempDir()
			cfgPath := govTempConfig(t, dbDir, tc.local)
			if tc.pins != "" {
				govWriteSidecar(t, dbDir, `{"schema":1,"state":"applied","pinned":{`+tc.pins+`}}`)
			}
			cfg, _, err := LoadGovernance(LoadOptions{GlobalPath: cfgPath, Env: noEnv})
			if err != nil {
				t.Fatal(err)
			}
			run, daily := cfg.Terminal.Sandbox.Hosted.KeptAliveLimits()
			if run != tc.wantRun || daily != tc.wantDaily {
				t.Fatalf("kept-alive limits = %d run / %d daily, want %d / %d (set %+v, values %d/%d)",
					run, daily, tc.wantRun, tc.wantDaily, cfg.Terminal.Sandbox.Hosted.LimitsSet,
					cfg.Terminal.Sandbox.Hosted.MaxRunMinutes, cfg.Terminal.Sandbox.Hosted.DailyBoxMinutes)
			}
		})
	}
}
