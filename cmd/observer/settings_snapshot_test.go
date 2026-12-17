package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/settingsnap"
)

// TestSettingsSnapshotReportsEveryAllowListedKey: on a default config every
// allow-listed key is readable and spelled (a named string or bool type must
// not read as "not reported"), and nothing outside the list appears.
func TestSettingsSnapshotReportsEveryAllowListedKey(t *testing.T) {
	cfg := config.Default()
	got := settingsSnapshotValues(&cfg)
	if len(got) != len(settingsnap.Keys) {
		for _, k := range settingsnap.Keys {
			if _, ok := got[k.Path]; !ok {
				t.Errorf("%s: not reported on a default config", k.Path)
			}
		}
	}
	for k, v := range got {
		if !settingsnap.ValueAllowed(k, v) {
			t.Errorf("%s = %q: outside the closed vocabulary", k, v)
		}
	}
}

// TestSettingsSnapshotProviderFollowsTheFile: the provider re-reads the
// config at each push, so a local edit reaches the next snapshot, and a file
// that stops loading keeps the last good reading.
func TestSettingsSnapshotProviderFollowsTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("[compression.conversation]\nenabled = true\n")
	p := settingsSnapshotProvider(path, config.Default(), nil)
	row, ok := p()
	if !ok || row.Values["compression.conversation.enabled"] != "true" {
		t.Fatalf("first read = %v %v", row.Values["compression.conversation.enabled"], ok)
	}
	write("[compression.conversation]\nenabled = false\n")
	if row, _ := p(); row.Values["compression.conversation.enabled"] != "false" {
		t.Fatalf("after an edit = %q, want false", row.Values["compression.conversation.enabled"])
	}
	write("[compression.conversation\nnot toml")
	if row, _ := p(); row.Values["compression.conversation.enabled"] != "false" {
		t.Fatalf("a broken file must keep the last good reading, got %q", row.Values["compression.conversation.enabled"])
	}
}
