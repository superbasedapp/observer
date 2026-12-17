package mcp

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
)

// fakeNodeStatus records the topic it was asked and answers per topic.
type fakeNodeStatus struct {
	asked []string
	fail  map[string]error
}

func (f *fakeNodeStatus) NodeStatus(_ context.Context, topic string) (any, error) {
	f.asked = append(f.asked, topic)
	if err := f.fail[topic]; err != nil {
		return nil, err
	}
	return map[string]any{"answered": topic}, nil
}

func nodeStatusServer(t *testing.T, b NodeStatusBackend) *Server {
	t.Helper()
	database, err := dbtemplate.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "obs.db")})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	s, err := New(Options{DB: database, ServerName: "test", ServerVersion: "0", NodeStatus: b})
	if err != nil {
		t.Fatalf("mcp.New: %v", err)
	}
	return s
}

// TestGetNodeStatusEveryTopic drives each topic of the table through the
// tool: the backend is asked that topic, and the envelope names it and the
// CLI verb that shows the same thing.
func TestGetNodeStatusEveryTopic(t *testing.T) {
	b := &fakeNodeStatus{}
	s := nodeStatusServer(t, b)
	want := []string{"proposals", "approvals", "guard", "components", "health", "update", "messages", "requests"}
	if got := NodeStatusTopics(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("topic table = %v, want %v", got, want)
	}
	for _, topic := range want {
		t.Run(topic, func(t *testing.T) {
			out := callTool(t, s, "get_node_status", map[string]any{"topic": topic})
			row, _ := nodeStatusTopicByName(topic)
			if out["topic"] != topic || out["cli"] != row.cli || !strings.HasPrefix(row.cli, "observer ") {
				t.Fatalf("envelope = %v", out)
			}
			data, _ := out["data"].(map[string]any)
			if data["answered"] != topic {
				t.Fatalf("data = %v", out["data"])
			}
		})
	}
	if strings.Join(b.asked, ",") != strings.Join(want, ",") {
		t.Fatalf("backend asked %v", b.asked)
	}
}

// TestGetNodeStatusRefusals pins the honest answers: an unknown or missing
// topic is refused before the backend is asked, an unwired backend and a
// failing topic name the CLI command the person can run instead.
func TestGetNodeStatusRefusals(t *testing.T) {
	b := &fakeNodeStatus{fail: map[string]error{"update": errors.New("update is not in this build")}}
	s := nodeStatusServer(t, b)
	for _, args := range []map[string]any{{"topic": "secrets"}, {}} {
		if msg := callToolExpectError(t, s, "get_node_status", args); !strings.Contains(msg, "topic must be one of proposals, approvals") {
			t.Errorf("args %v: %q", args, msg)
		}
	}
	if len(b.asked) != 0 {
		t.Fatalf("a refused topic reached the backend: %v", b.asked)
	}
	if msg := callToolExpectError(t, s, "get_node_status", map[string]any{"topic": "update"}); !strings.Contains(msg, "not in this build") || !strings.Contains(msg, "`observer update status`") {
		t.Errorf("failing topic: %q", msg)
	}
	unwired := nodeStatusServer(t, nil)
	if msg := callToolExpectError(t, unwired, "get_node_status", map[string]any{"topic": "guard"}); !strings.Contains(msg, "no node status backend") || !strings.Contains(msg, "`observer guard status`") {
		t.Errorf("unwired: %q", msg)
	}
}

// TestGetNodeStatusSchema pins the schema's topic enum to the table, so a
// row added to one is added to the other.
func TestGetNodeStatusSchema(t *testing.T) {
	props := newGetNodeStatusTool(nil).InputSchema()["properties"].(map[string]any)
	enum := props["topic"].(map[string]any)["enum"].([]string)
	if strings.Join(enum, ",") != strings.Join(NodeStatusTopics(), ",") {
		t.Fatalf("schema enum %v, table %v", enum, NodeStatusTopics())
	}
}
