//go:build !sbo_omit_integration_mcp_server

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/mcp"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestNodeStatusReadersCoverEveryTopic pins the two halves of the topic
// table together: every topic the tool accepts has a reader here, and no
// reader answers a topic the tool does not offer.
func TestNodeStatusReadersCoverEveryTopic(t *testing.T) {
	topics := mcp.NodeStatusTopics()
	var readers []string
	for k := range nodeStatusReaders {
		readers = append(readers, k)
	}
	sort.Strings(readers)
	sorted := append([]string{}, topics...)
	sort.Strings(sorted)
	if strings.Join(readers, ",") != strings.Join(sorted, ",") {
		t.Fatalf("readers %v, topics %v", readers, sorted)
	}
}

// nodeStatusEnv opens a node database and config in a throwaway HOME and
// returns the backend over them.
func nodeStatusEnv(t *testing.T) (*mcpNodeStatusBackend, *store.Store) {
	t.Helper()
	cfgPath, dbPath := settingsTestEnv(t)
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[guard]\nenabled = true\nmode = \"observe\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(context.Background(), db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return newMCPNodeStatusBackend(cfgPath, database), store.New(database)
}

// nodeStatusJSON asks one topic and returns its answer as plain JSON.
func nodeStatusJSON(t *testing.T, b *mcpNodeStatusBackend, topic string) (map[string]any, string) {
	t.Helper()
	v, err := b.NodeStatus(context.Background(), topic)
	if err != nil {
		t.Fatalf("%s: %v", topic, err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: not an object: %s", topic, raw)
	}
	return m, string(raw)
}

// TestNodeStatusTopics drives each topic against a real node database:
// each answers from local state, the proposal carries the command the
// person types, a credential-shaped value is hidden, and nothing is
// written.
func TestNodeStatusTopics(t *testing.T) {
	b, st := nodeStatusEnv(t)
	ctx := context.Background()
	secret := "ghp_" + strings.Repeat("aB3dE5", 6)
	id, err := st.FileSettingsProposal(ctx, store.NewSettingsProposal{
		Key: "observability.sdk.destination", Value: "online", Category: "destination_online",
		Reason: "test", RequestedBy: "mcp:test", Note: "use " + secret,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GrantGuardApproval(ctx, store.GuardApprovalRow{RuleID: "R-110", Scope: "session", SessionID: "s-1", GrantedBy: "cli", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		topic string
		check func(t *testing.T, m map[string]any, raw string)
	}{
		{"proposals", func(t *testing.T, m map[string]any, raw string) {
			pending := m["pending"].([]any)
			if len(pending) != 1 {
				t.Fatalf("pending = %v", pending)
			}
			p := pending[0].(map[string]any)
			if p["approve_command"] != proposalApproveCommand(id) || p["reject_command"] == "" {
				t.Errorf("commands = %v", p)
			}
			if strings.Contains(raw, secret) || p["note"] != nodeStatusHiddenMarker {
				t.Errorf("a credential-shaped note leaked: %v", p["note"])
			}
		}},
		{"approvals", func(t *testing.T, m map[string]any, _ string) {
			rows := m["approvals"].([]any)
			if len(rows) != 1 || rows[0].(map[string]any)["rule"] != "R-110" {
				t.Errorf("approvals = %v", rows)
			}
		}},
		{"guard", func(t *testing.T, m map[string]any, _ string) {
			if m["enabled"] != true || m["mode"] != "observe" || m["rules"].(float64) <= 0 {
				t.Errorf("guard = %v", m)
			}
			if _, ok := m["verdicts_24h"]; !ok {
				t.Errorf("no verdict counts: %v", m)
			}
		}},
		{"components", func(t *testing.T, m map[string]any, _ string) {
			if len(m) == 0 {
				t.Errorf("components = %v", m)
			}
		}},
		{"health", func(t *testing.T, m map[string]any, _ string) {
			if m["schema_version"].(float64) <= 0 {
				t.Errorf("health = %v", m)
			}
		}},
		{"messages", func(t *testing.T, m map[string]any, _ string) {
			if m["count"].(float64) != 0 {
				t.Errorf("messages = %v", m)
			}
		}},
		{"requests", func(t *testing.T, m map[string]any, _ string) {
			if m["enrolled"] != false || !strings.Contains(m["note"].(string), "no network") {
				t.Errorf("requests = %v", m)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.topic, func(t *testing.T) {
			m, raw := nodeStatusJSON(t, b, tc.topic)
			tc.check(t, m, raw)
		})
	}
	t.Run("update", func(t *testing.T) {
		// Built with the update component it answers the local report;
		// without it, that the component is not in this build.
		v, err := b.NodeStatus(ctx, "update")
		if err != nil && !strings.Contains(err.Error(), "org.update") {
			t.Fatalf("update: %v", err)
		}
		if err == nil && v == nil {
			t.Fatal("update: no report")
		}
	})

	// Read-only: the proposal is still pending and the grant still single.
	pending, err := st.ListSettingsProposals(ctx, true, 0)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending after reads = %v %v", pending, err)
	}
	if _, err := b.NodeStatus(ctx, "nope"); err == nil {
		t.Fatal("an unknown topic answered")
	}
}

// TestHideCredentialShaped pins the backstop on nested values.
func TestHideCredentialShaped(t *testing.T) {
	secret := "sk-ant-api03-" + strings.Repeat("Ab3dE5fG7h", 9)
	v, err := hideCredentialShaped(map[string]any{"a": []any{"plain", secret}, "b": map[string]any{"c": secret}, "n": 3})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), "plain") || !strings.Contains(string(raw), `"n":3`) {
		t.Fatalf("hidden = %s", raw)
	}
}
