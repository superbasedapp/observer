package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestGuardNodePortsReadTheNodesListeners pins where the guard learns the
// node's own ports for R-165's expanded-path reading (review R4-S2): the
// configured proxy port, the configured dashboard address, and every
// dashboard address recorded beside the node database, a stale record
// included (deny-biased).
func TestGuardNodePortsReadTheNodesListeners(t *testing.T) {
	t.Setenv("OBSERVER_DASHBOARD_ADDR", "")
	dir := t.TempDir()
	db := filepath.Join(dir, "observer.db")
	if err := os.WriteFile(filepath.Join(dir, "dashboard-listen.json"), []byte(`{"addr":"127.0.0.1:7070","pid":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dashboard-listen.4242.json"), []byte(`{"addr":"[::1]:7171","pid":4242}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Proxy.Port = 18820
	cfg.Dashboard.Addr = "127.0.0.1:9090"
	cfg.Observer.DBPath = db
	got := guardNodePorts(cfg)()
	for _, want := range []int{18820, 9090, 7070, 7171} {
		if !slices.Contains(got, want) {
			t.Errorf("guardNodePorts = %v, want it to hold %d", got, want)
		}
	}
	if slices.Contains(got, 8081) {
		t.Errorf("guardNodePorts = %v: the default dashboard port is not this node's once the dashboard moved", got)
	}

	// The dashboard's default address when the configuration names none.
	cfg = config.Config{}
	cfg.Proxy.Port = 8820
	got = guardNodePorts(cfg)()
	if !slices.Contains(got, 8081) || !slices.Contains(got, 8820) {
		t.Errorf("guardNodePorts with the defaults = %v, want 8081 and 8820", got)
	}

	// The environment's dashboard address, as `observer start` reads it.
	t.Setenv("OBSERVER_DASHBOARD_ADDR", "127.0.0.1:6060")
	if got := guardNodePorts(cfg)(); !slices.Contains(got, 6060) {
		t.Errorf("guardNodePorts with OBSERVER_DASHBOARD_ADDR = %v, want 6060", got)
	}
}
