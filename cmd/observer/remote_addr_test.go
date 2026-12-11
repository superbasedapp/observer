//go:build !sbo_omit_remote

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

// TestRemoteApproveExecuteDashboardAddr pins where `observer remote
// approve-execute` reaches the running daemon: --addr when given, otherwise
// the daemon's own bind precedence (OBSERVER_DASHBOARD_ADDR, then
// [dashboard].addr from --config, then 127.0.0.1:8081). The flag used to
// default to 127.0.0.1:8080, the standalone `observer dashboard` port, which
// is not where a running daemon listens.
func TestRemoteApproveExecuteDashboardAddr(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	withDash := filepath.Join(home, "with-dashboard.toml")
	if err := os.WriteFile(withDash, []byte("[dashboard]\naddr = \"127.0.0.1:8082\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(home, "empty.toml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		env  string
		want string
	}{
		{"daemon default, not 8080", []string{"--config", empty}, "", "127.0.0.1:8081"},
		{"config [dashboard].addr", []string{"--config", withDash}, "", "127.0.0.1:8082"},
		{"env over config", []string{"--config", withDash}, "127.0.0.1:9123", "127.0.0.1:9123"},
		{"flag wins", []string{"--config", withDash, "--addr", "127.0.0.1:7000"}, "127.0.0.1:9123", "127.0.0.1:7000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OBSERVER_DASHBOARD_ADDR", tc.env)
			sub := approveExecuteSubcommand(t)
			if err := sub.ParseFlags(tc.args); err != nil {
				t.Fatalf("parse %v: %v", tc.args, err)
			}
			addr, _ := sub.Flags().GetString("addr")
			if got := remoteDaemonDashboardAddr(sub, addr); got != tc.want {
				t.Errorf("addr = %q, want %q", got, tc.want)
			}
		})
	}
}

// approveExecuteSubcommand returns `approve-execute` under a fresh `remote`
// parent, so the parent's persistent --config flag is inherited.
func approveExecuteSubcommand(t *testing.T) *cobra.Command {
	t.Helper()
	for _, c := range newRemoteCmd().Commands() {
		if c.Name() == "approve-execute" {
			return c
		}
	}
	t.Fatal("approve-execute subcommand not found")
	return nil
}
