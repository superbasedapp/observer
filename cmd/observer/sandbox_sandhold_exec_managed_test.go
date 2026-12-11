//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// sandholdManagedCLIEnv is a machine whose [terminal.sandbox] lists bwrap
// only, with the SandHold component selected and a node database at
// dbPath; no SandHold node is reachable (an env key points at a node that
// fails the test if called).
func sandholdManagedCLIEnv(t *testing.T) (cfgPath, dbPath string, calls *atomic.Int32) {
	t.Helper()
	requireUnstampedBuild(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	calls = &atomic.Int32{}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "no call is expected", http.StatusTeapot)
	}))
	t.Cleanup(node.Close)
	sandholdExecTestEnv(t, node.URL)
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "observer.db")
	cfgPath = filepath.Join(dir, "config.toml")
	body := "[observer]\ndb_path = \"" + filepath.ToSlash(dbPath) + "\"\n\n" +
		"[components]\nadd = [\"" + sdkSandboxComponent + "\", \"" + sandholdComponent + "\"]\n\n" +
		"[terminal.sandbox]\nenabled = true\nbackends = [\"bwrap\"]\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dbPath, calls
}

// TestSandholdCLIManagedDocument: `observer sandbox run|shell` read the
// organization's stored managed sandbox document, as every other sandbox
// verb does: its SandHold host list, floor and lifetime, its
// require_org_connection and its backends list.
func TestSandholdCLIManagedDocument(t *testing.T) {
	ctx := context.Background()
	hosts := []string{"pypi.org"}
	hosted := &orgcontract.SandboxManagedSandHoldV1{
		NodeURL: "https://node.example.com", NetworkAllow: &hosts,
		MinIsolation: string(vocab.ClassHWVM), MaxLifetimeSeconds: 600,
	}
	plan := func(t *testing.T, cfgPath string, flags sandholdBoxFlags) (sandholdCLIPlan, error) {
		t.Helper()
		in, err := loadSandholdCLIInput(ctx, "run", cfgPath)
		if err != nil {
			t.Fatalf("loadSandholdCLIInput: %v", err)
		}
		return planSandholdCLIBox(in.facts(flags, nil, sandboxremote.SourceKeystore))
	}
	refuses := func(t *testing.T, cfgPath string, flags sandholdBoxFlags, want string) {
		t.Helper()
		if _, err := plan(t, cfgPath, flags); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("flags %+v: err = %v, want %q", flags, err, want)
		}
	}

	t.Run("no document: this machine's own block", func(t *testing.T) {
		cfgPath, _, _ := sandholdManagedCLIEnv(t)
		p, err := plan(t, cfgPath, sandholdBoxFlags{open: true})
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		if p.spec.Tier != vocab.TierInternet || p.spec.AllowHostsSet || p.spec.Isolation != "" {
			t.Fatalf("spec = %+v", p.spec)
		}
	})

	t.Run("the org's host list, floor and lifetime", func(t *testing.T) {
		cfgPath, dbPath, _ := sandholdManagedCLIEnv(t)
		sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{HostedSandHold: hosted})
		refuses(t, cfgPath, sandholdBoxFlags{open: true}, "hosted_sandhold.network_allow")
		refuses(t, cfgPath, sandholdBoxFlags{allow: []string{"evil.example"}}, "not in your organization's SandHold host list: evil.example")
		refuses(t, cfgPath, sandholdBoxFlags{allow: []string{"pypi.org"}, isolation: "shared"}, "--isolation shared is below")
		p, err := plan(t, cfgPath, sandholdBoxFlags{allow: []string{"pypi.org"}})
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		if p.spec.Isolation != vocab.ClassHWVM || p.floorFrom == "" {
			t.Fatalf("isolation %q from %q, want the org's hw_vm floor", p.spec.Isolation, p.floorFrom)
		}
		if !p.spec.AllowHostsSet || len(p.spec.AllowHosts) != 1 || p.spec.AllowHosts[0] != "pypi.org" {
			t.Fatalf("hosts = %v (set %v)", p.spec.AllowHosts, p.spec.AllowHostsSet)
		}
		if p.caps.MaxLife != 600*time.Second || p.caps.Step > 600*time.Second {
			t.Fatalf("caps = %+v, want the org's 600s lifetime", p.caps)
		}
	})

	t.Run("require_org_connection", func(t *testing.T) {
		cfgPath, dbPath, _ := sandholdManagedCLIEnv(t)
		req := *hosted
		req.RequireOrgConnection = true
		sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{HostedSandHold: &req})
		refuses(t, cfgPath, sandholdBoxFlags{}, "requires the org connection for SandHold")
	})

	t.Run("a backends list without SandHold", func(t *testing.T) {
		cfgPath, dbPath, _ := sandholdManagedCLIEnv(t)
		sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{"bwrap"}})
		refuses(t, cfgPath, sandholdBoxFlags{}, "sandbox policy (terminal.sandbox.backends) does not include SandHold")
	})

	t.Run("an empty backends list", func(t *testing.T) {
		cfgPath, dbPath, _ := sandholdManagedCLIEnv(t)
		sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{}})
		refuses(t, cfgPath, sandholdBoxFlags{}, "enables no sandbox backend")
	})

	t.Run("a backends list with SandHold, which this machine does not list", func(t *testing.T) {
		cfgPath, dbPath, _ := sandholdManagedCLIEnv(t)
		sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{Backends: &[]string{"bwrap", sandboxremote.VendorSandHold}})
		if _, err := plan(t, cfgPath, sandholdBoxFlags{}); err != nil {
			t.Fatalf("plan: %v", err)
		}
	})
}

// TestSandholdKeyCmdManagedDocument: `observer sandbox key` reads what the
// organization publishes for SandHold from its stored managed sandbox
// document, so require_org_connection mints nothing and calls no node.
func TestSandholdKeyCmdManagedDocument(t *testing.T) {
	cfgPath, dbPath, calls := sandholdManagedCLIEnv(t)
	sdkStoreManagedSandbox(t, dbPath, orgcontract.SandboxManagedPolicyV1{HostedSandHold: &orgcontract.SandboxManagedSandHoldV1{
		NodeURL: "https://node.example.com", RequireOrgConnection: true,
	}})
	cmd := newSandboxKeyCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--config", cfgPath, "--name", "ci"})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "mints no SandHold keys") {
		t.Fatalf("key: err = %v, want the org connection refusal", err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the node was called %d times", n)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q", out.String())
	}
	// Without the document the same command reaches the node (and fails
	// there): the refusal above came from the document.
	cfgPath2, _, calls2 := sandholdManagedCLIEnv(t)
	cmd = newSandboxKeyCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--config", cfgPath2})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.Execute(); err == nil || strings.Contains(err.Error(), "mints no SandHold keys") {
		t.Fatalf("key without the document: err = %v", err)
	}
	if calls2.Load() == 0 {
		t.Fatal("without the document the node was never asked")
	}
}
