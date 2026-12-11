//go:build !sbo_omit_agentaccess_relay && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// sandbox_sandhold_org_gate_test.go holds the org connection test that
// reaches the run's gate (sandholdOrgGatedBearer, sandbox_sandhold_org.go),
// which sbo_omit_agentaccess_relay leaves out, so it carries that file's tags.

// TestSandholdOrgEnvUnreadableDatabase (SH3 round 4 note 3): a machine with
// no node database holds no enrolment, but a database that cannot be read
// is "could not be checked", never "no longer enrolled", at the run's gate
// too.
func TestSandholdOrgEnvUnreadableDatabase(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dbPath := filepath.Join(t.TempDir(), "observer.db")
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[observer]\nlog_level = \"warn\"\ndb_path = "+strconv.Quote(dbPath)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, enr, err := sandholdOrgEnv(context.Background(), cfgPath); err != nil || enr != nil {
		t.Fatalf("no database: enrolment %+v, err %v; want none and no error", enr, err)
	}
	if err := os.WriteFile(dbPath, []byte("this is not a database, it is a sentence long enough to fill a page header"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, enr, err := sandholdOrgEnv(context.Background(), cfgPath); err == nil || enr != nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("an unreadable database: enrolment %+v, err %v; want could not be read", enr, err)
	}
	conn := &sandhold.Connection{URL: "https://node.example.com", OrgIssuer: "https://org.example.com", ObserverOrgID: "org-acme", ObserverOrgServer: "https://org.example.com", OrgConfig: cfgPath}
	_, err := sandholdOrgGatedBearer(conn, &store.Enrolment{OrgID: "org-acme", OrgServerURL: "https://org.example.com", UserID: "member-1"}, "captured")()
	if err == nil || !strings.Contains(err.Error(), "could not be checked") || strings.Contains(err.Error(), "no longer enrolled") {
		t.Fatalf("the run's gate on an unreadable database: %v", err)
	}
}
