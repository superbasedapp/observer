package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProxyZenPassThroughDefault pins the [proxy] zen_pass_through switch
// (fork review ZEN-3): on by default, as shipped, including for a [proxy]
// block that never names it; `zen_pass_through = false` turns it off.
func TestProxyZenPassThroughDefault(t *testing.T) {
	t.Parallel()
	if !Default().Proxy.ZenPassThrough {
		t.Fatal("Default().Proxy.ZenPassThrough = false, want true (the shipped default)")
	}
	for _, tc := range []struct {
		name string
		toml string
		want bool
	}{
		{"no config file", "", true},
		{"proxy block without the key", "[proxy]\nport = 8821\n", true},
		{"explicit true", "[proxy]\nzen_pass_through = true\n", true},
		{"explicit false", "[proxy]\nzen_pass_through = false\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.toml")
			if tc.toml != "" {
				if err := os.WriteFile(path, []byte(tc.toml), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := Load(LoadOptions{GlobalPath: path, Env: func(string) string { return "" }, GovernanceSidecar: NoGovernanceSidecar})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Proxy.ZenPassThrough != tc.want {
				t.Fatalf("proxy.zen_pass_through = %v, want %v", cfg.Proxy.ZenPassThrough, tc.want)
			}
		})
	}
}
