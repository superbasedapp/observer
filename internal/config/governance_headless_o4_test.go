package config

import (
	"testing"
)

// TestGovernanceHeadlessO4Pins walks headless plan O4's rows (L-490) through
// the config overlay. A free row lands either way; a process capture switch
// lands only when the pin turns it off, and a pin that would turn it on is
// skipped, never applied.
func TestGovernanceHeadlessO4Pins(t *testing.T) {
	type field = func(c *Config) *bool
	free := map[string]field{
		"compression.shell.enabled":    func(c *Config) *bool { return &c.Compression.Shell.Enabled },
		"compression.indexing.enabled": func(c *Config) *bool { return &c.Compression.Indexing.Enabled },
		"cachewarm.enabled":            func(c *Config) *bool { return &c.CacheWarm.Enabled },
		"advisor.enabled":              func(c *Config) *bool { return &c.Advisor.Enabled },
	}
	offOnly := map[string]field{
		"observer.process.env.enabled":        func(c *Config) *bool { return &c.Observer.Process.Env.Enabled },
		"observer.process.network.enabled":    func(c *Config) *bool { return &c.Observer.Process.Network.Enabled },
		"observer.process.filesystem.enabled": func(c *Config) *bool { return &c.Observer.Process.Filesystem.Enabled },
	}
	run := func(key string, f field, local, pinned, want, applied bool) {
		t.Helper()
		cfg := Default()
		*f(&cfg) = local
		var out GovernanceOutcome
		applyGovernancePins(&cfg, map[string]any{key: pinned}, &out)
		if got := *f(&cfg); got != want {
			t.Errorf("%s: local %v, pin %v: got %v, want %v", key, local, pinned, got, want)
		}
		if got := len(out.Applied) == 1 && out.Applied[0] == key; got != applied {
			t.Errorf("%s: local %v, pin %v: applied %v (%v), want %v", key, local, pinned, got, out.Applied, applied)
		}
		if _, skipped := out.Skipped[key]; skipped == applied {
			t.Errorf("%s: local %v, pin %v: skipped %v (%v)", key, local, pinned, skipped, out.Skipped)
		}
	}
	for key, f := range free {
		run(key, f, false, true, true, true)
		run(key, f, true, false, false, true)
	}
	for key, f := range offOnly {
		run(key, f, true, false, false, true)
		run(key, f, false, true, false, false)
	}
	for key := range free {
		if GovernanceHotKey(key) {
			t.Errorf("%s is hot; the daemon reads it at start", key)
		}
	}
}

// TestGovernanceHeadlessO4NoSidecarNoPin: the O4 rows ride the same rule as
// every pin. With no governance sidecar (a node that never held a grant
// writes none, cmd/observer TestSoloNodeWritesNoSidecarFile) the machine
// keeps its own value.
func TestGovernanceHeadlessO4NoSidecarNoPin(t *testing.T) {
	dbDir := t.TempDir()
	cfgPath := govTempConfig(t, dbDir, "[compression.shell]\nenabled = false\n[advisor]\nenabled = false\n")
	cfg, out, err := LoadGovernance(LoadOptions{GlobalPath: cfgPath, Env: noEnv})
	if err != nil {
		t.Fatalf("LoadGovernance: %v", err)
	}
	if cfg.Compression.Shell.Enabled || cfg.Advisor.Enabled || out.Governed() {
		t.Fatalf("no sidecar, yet shell=%v advisor=%v governed=%v", cfg.Compression.Shell.Enabled, cfg.Advisor.Enabled, out.Governed())
	}
	govWriteSidecar(t, dbDir, `{"schema":1,"state":"applied","pinned":{"compression.shell.enabled":true,"advisor.enabled":true}}`)
	cfg, out, err = LoadGovernance(LoadOptions{GlobalPath: cfgPath, Env: noEnv})
	if err != nil {
		t.Fatalf("LoadGovernance with sidecar: %v", err)
	}
	if !cfg.Compression.Shell.Enabled || !cfg.Advisor.Enabled || len(out.Applied) != 2 {
		t.Fatalf("sidecar pins not applied: shell=%v advisor=%v applied=%v", cfg.Compression.Shell.Enabled, cfg.Advisor.Enabled, out.Applied)
	}
}
