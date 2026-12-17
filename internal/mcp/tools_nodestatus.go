package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// get_node_status (headless plan
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md, phase
// 1, item 1): the read half of what the node dashboard shows, for a node run
// without one. ONE tool with a topic enum rather than one tool per topic,
// because every tool's schema rides every turn of every MCP client: eight
// tools would cost eight schemas where one costs one.
//
// Read-only. The backend (cmd/observer, mcp_nodestatus_wire.go) answers from
// the same reads the matching CLI verb makes, opens no network connection,
// never returns a credential and hides any value that looks like one. Each
// answer names the CLI verb, so the agent can tell the person what to type.

// nodeStatusTopic is one row of the closed topic table.
type nodeStatusTopic struct {
	name string
	// cli is the verb that shows the same thing in a terminal.
	cli string
	// what is the one-line description the schema carries.
	what string
}

// nodeStatusTopics is the closed topic table, in the schema's order.
var nodeStatusTopics = []nodeStatusTopic{
	{"proposals", "observer config proposals", "settings changes waiting for the person's approval, with the command that approves each"},
	{"approvals", "observer guard approvals", "guard exceptions (approval grants) in force"},
	{"guard", "observer guard status", "guard mode, strictness, rule counts and the last day's verdicts"},
	{"components", "observer components status", "which components are active on this machine, and why"},
	{"health", "observer status", "database size, schema, capture counts and per-tool last activity"},
	{"update", "observer update status", "this node's update state (local only)"},
	{"messages", "observer messages list", "message threads from the organization's admins held on this machine"},
	{"requests", "observer requests", "requests to the organization queued here and the exceptions in force"},
}

// NodeStatusTopics returns the topic names get_node_status accepts, in
// table order.
func NodeStatusTopics() []string {
	out := make([]string, 0, len(nodeStatusTopics))
	for _, t := range nodeStatusTopics {
		out = append(out, t.name)
	}
	return out
}

// nodeStatusTopicByName looks a topic up; ok=false for one outside the table.
func nodeStatusTopicByName(name string) (nodeStatusTopic, bool) {
	for _, t := range nodeStatusTopics {
		if t.name == name {
			return t, true
		}
	}
	return nodeStatusTopic{}, false
}

// NodeStatusBackend serves get_node_status. NodeStatus answers one topic
// from the table; it must not write, must not open a network connection and
// must not return a credential. A topic this build does not carry answers
// with an error that says so.
type NodeStatusBackend interface {
	NodeStatus(ctx context.Context, topic string) (any, error)
}

// NodeStatusResult is the envelope every answer comes in.
type NodeStatusResult struct {
	Topic string `json:"topic"`
	// CLI is the command that shows the same thing in a terminal.
	CLI  string `json:"cli"`
	Data any    `json:"data"`
}

type getNodeStatusTool struct{ b NodeStatusBackend }

func newGetNodeStatusTool(b NodeStatusBackend) *getNodeStatusTool {
	return &getNodeStatusTool{b: b}
}

func (*getNodeStatusTool) Name() string { return "get_node_status" }

func (*getNodeStatusTool) Description() string {
	return "Read this machine's superbased state by topic (read-only; no credentials): " +
		"proposals, approvals, guard, components, health, update, messages, requests. " +
		"Each answer names the CLI command that shows the same thing; a change it points at " +
		"is the person's to make in their own terminal."
}

func (*getNodeStatusTool) InputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"topic": map[string]any{"type": "string", "enum": NodeStatusTopics(), "description": "What to read."},
		},
		"required":             []string{"topic"},
		"additionalProperties": false,
	}
}

func (t *getNodeStatusTool) Invoke(ctx context.Context, args json.RawMessage) (any, error) {
	var in struct {
		Topic string `json:"topic"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("get_node_status: invalid arguments: %w", err)
		}
	}
	topic, ok := nodeStatusTopicByName(strings.TrimSpace(in.Topic))
	if !ok {
		return nil, fmt.Errorf("get_node_status: topic must be one of %s", strings.Join(NodeStatusTopics(), ", "))
	}
	if t.b == nil {
		return nil, errors.New("get_node_status: this MCP server has no node status backend wired; the person can run `" + topic.cli + "` in their own terminal")
	}
	data, err := t.b.NodeStatus(ctx, topic.name)
	if err != nil {
		return nil, fmt.Errorf("get_node_status %s: %w (the person can run `%s` in their own terminal)", topic.name, err, topic.cli)
	}
	return NodeStatusResult{Topic: topic.name, CLI: topic.cli, Data: data}, nil
}
