//go:build !sbo_omit_integration_mcp_server

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/agentconfigsvc"
	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// mcpNodeStatusBackend is the cmd-layer implementation of
// mcp.NodeStatusBackend (headless plan phase 1, item 1): get_node_status's
// topics answered from the same reads the matching CLI verb makes. Every
// reader is read-only and local: none writes, none opens a network
// connection (the requests topic shows what this machine holds and never
// asks the organization). The config file is re-read on every call, so a
// long-lived `observer serve` never answers from a stale copy, and every
// answer passes through hideCredentialShaped before it leaves.
type mcpNodeStatusBackend struct {
	configPath string
	db         *sql.DB
	now        func() time.Time
}

func newMCPNodeStatusBackend(configPath string, database *sql.DB) *mcpNodeStatusBackend {
	return &mcpNodeStatusBackend{configPath: configPath, db: database, now: time.Now}
}

// nodeStatusReader answers one topic.
type nodeStatusReader func(ctx context.Context, b *mcpNodeStatusBackend) (any, error)

// nodeStatusReaders is the topic table's cmd half, one row per
// mcp.NodeStatusTopics entry (TestNodeStatusReadersCoverEveryTopic).
var nodeStatusReaders = map[string]nodeStatusReader{
	"proposals":  nodeStatusProposals,
	"approvals":  nodeStatusApprovals,
	"guard":      nodeStatusGuard,
	"components": nodeStatusComponents,
	"health":     nodeStatusHealth,
	"update":     func(context.Context, *mcpNodeStatusBackend) (any, error) { return nodeStatusUpdateReport() },
	"messages":   nodeStatusMessages,
	"requests":   nodeStatusRequests,
}

// NodeStatus implements mcp.NodeStatusBackend.
func (b *mcpNodeStatusBackend) NodeStatus(ctx context.Context, topic string) (any, error) {
	read, ok := nodeStatusReaders[topic]
	if !ok {
		return nil, fmt.Errorf("unknown topic %q", topic)
	}
	v, err := read(ctx, b)
	if err != nil {
		return nil, err
	}
	return hideCredentialShaped(v)
}

// store returns the node store, or an error when the host opened none.
func (b *mcpNodeStatusBackend) store() (*store.Store, error) {
	if b.db == nil {
		return nil, errors.New("the Observer database is not open in this MCP server")
	}
	return store.New(b.db), nil
}

// nodeStatusProposal is one pending settings proposal with the lines the
// person types to decide it.
type nodeStatusProposal struct {
	store.SettingsProposal
	ApproveCommand string `json:"approve_command"`
	RejectCommand  string `json:"reject_command"`
}

// nodeStatusProposals is `observer config proposals`: the pending settings
// proposals, each with its approve and reject command. Run from an agent's
// process the approve and reject verbs are refused in every guard mode, so
// the agent relays them.
func nodeStatusProposals(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	st, err := b.store()
	if err != nil {
		return nil, err
	}
	rows, err := st.ListSettingsProposals(ctx, true, 50)
	if err != nil {
		return nil, err
	}
	out := make([]nodeStatusProposal, 0, len(rows))
	for _, p := range rows {
		out = append(out, nodeStatusProposal{
			SettingsProposal: p,
			ApproveCommand:   proposalApproveCommand(p.ID),
			RejectCommand:    fmt.Sprintf("observer config proposals reject %d", p.ID),
		})
	}
	return map[string]any{
		"pending": out,
		"count":   len(out),
		"note":    "only the person approves or rejects a proposal, by typing its command in their own terminal; the verbs are refused from an AI agent's process",
	}, nil
}

// nodeStatusApproval is one guard approval grant in force.
type nodeStatusApproval struct {
	ID        int64  `json:"id"`
	Rule      string `json:"rule"`
	Scope     string `json:"scope"`
	SessionID string `json:"session_id,omitempty"`
	Project   string `json:"project_hash,omitempty"`
	GrantedBy string `json:"granted_by"`
	Channel   string `json:"channel,omitempty"`
	Granted   string `json:"granted_at"`
	Expires   string `json:"expires"`
}

// nodeStatusApprovals is `observer guard approvals`: the exception register.
func nodeStatusApprovals(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	st, err := b.store()
	if err != nil {
		return nil, err
	}
	rows, err := st.ActiveGuardApprovals(ctx, "", b.now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]nodeStatusApproval, 0, len(rows))
	for _, a := range rows {
		expires := "never"
		if !a.ExpiresAt.IsZero() {
			expires = a.ExpiresAt.UTC().Format(time.RFC3339)
		}
		out = append(out, nodeStatusApproval{
			ID: a.ID, Rule: a.RuleID, Scope: a.Scope, SessionID: a.SessionID,
			Project: a.ProjectRootHash, GrantedBy: a.GrantedBy, Channel: a.Channel,
			Granted: a.TS.UTC().Format(time.RFC3339), Expires: expires,
		})
	}
	return map[string]any{"approvals": out, "count": len(out)}, nil
}

// nodeStatusGuard is the structured half of `observer guard status`: mode,
// strictness, rules, policy layers, load issues and the last day's verdicts.
func nodeStatusGuard(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	cfg, g, err := buildCLIGuard(b.configPath)
	if err != nil {
		return nil, err
	}
	layers := []map[string]string{}
	for _, ps := range g.PolicyStates() {
		layers = append(layers, map[string]string{"layer": ps.Layer, "path": ps.Path, "sha256": ps.ContentHash})
	}
	out := map[string]any{
		"enabled":        cfg.Guard.Enabled,
		"mode":           cfg.Guard.Mode,
		"strict":         cfg.Guard.Strict,
		"rules":          g.RuleIDCount(),
		"rule_rows":      g.RuleCount(),
		"taint":          cfg.Guard.Taint.Enabled,
		"policy_layers":  layers,
		"load_issues":    append([]string{}, g.LoadIssues()...),
		"org_mode_line":  g.OrgOverridePosture().ModeLine(cfg.Guard.Mode),
		"verdicts_since": b.now().UTC().Add(-24 * time.Hour).Format(time.RFC3339),
	}
	st, err := b.store()
	if err != nil {
		out["verdicts_error"] = err.Error()
		return out, nil
	}
	sum, err := st.SummarizeGuardEvents(ctx, b.now().UTC().Add(-24*time.Hour))
	if err != nil {
		out["verdicts_error"] = err.Error()
		return out, nil
	}
	out["verdicts_24h"] = map[string]any{
		"total": sum.Total, "enforced": sum.Enforced, "enforced_by_org": sum.EnforcedByOrg,
		"by_decision": sum.ByDecision, "by_severity": sum.BySeverity, "by_category": sum.ByCategory,
	}
	return out, nil
}

// nodeStatusComponents is `observer components status --json`.
func nodeStatusComponents(_ context.Context, b *mcpNodeStatusBackend) (any, error) {
	return componentStateView(componentSnapshotFor(b.configPath)), nil
}

// nodeStatusHealth is `observer status --json`.
func nodeStatusHealth(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	if b.db == nil {
		return nil, errors.New("the Observer database is not open in this MCP server")
	}
	cfg, err := loadConfigFile(b.configPath)
	if err != nil {
		return nil, err
	}
	snap, err := diag.Snapshot(ctx, b.db, cfg.Observer.DBPath)
	if err != nil {
		return nil, err
	}
	if version != "dev" {
		snap.Version = version
	}
	return snap, nil
}

// nodeStatusUpdateReport is `observer update status --json`; a build without
// the update component answers that it is not here
// (mcp_nodestatus_update.go replaces it where the component is compiled).
var nodeStatusUpdateReport = func() (any, error) {
	return nil, errors.New("the update component (org.update) is not in this build; " + components.DistrosHaving("org.update"))
}

// nodeStatusMessages is the message threads `observer messages list` and the
// Messages page show: summaries only, and nothing is marked read.
func nodeStatusMessages(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	st, err := b.store()
	if err != nil {
		return nil, err
	}
	threads, err := st.ListOrgMessageThreads(ctx, store.OrgMessageThreadFilter{Limit: 50})
	if err != nil {
		return nil, err
	}
	unread := 0
	for _, t := range threads {
		unread += t.Unread
	}
	return map[string]any{"threads": threads, "count": len(threads), "unread": unread}, nil
}

// nodeStatusQueued is one access request waiting in the outbox.
type nodeStatusQueued struct {
	ID        int64           `json:"id"`
	CreatedAt string          `json:"created_at"`
	Attempts  int64           `json:"attempts"`
	LastError string          `json:"last_error,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
}

// nodeStatusRequests is the local half of `observer requests`: the
// exceptions in force on this machine (verified here) and the requests
// queued to send. The organization's list of the member's requests needs a
// connection, so it is not fetched; the note says where to see it.
func nodeStatusRequests(ctx context.Context, b *mcpNodeStatusBackend) (any, error) {
	st, err := b.store()
	if err != nil {
		return nil, err
	}
	view, enrolled, err := orgclient.LocalAccessGrantsView(ctx, st, b.now())
	if err != nil {
		return nil, err
	}
	outbox, err := st.ListAccessRequestOutbox(ctx)
	if err != nil {
		return nil, err
	}
	queued := make([]nodeStatusQueued, 0, len(outbox))
	for _, r := range outbox {
		q := nodeStatusQueued{ID: r.ID, CreatedAt: r.CreatedAt, Attempts: r.Attempts, LastError: r.LastError}
		if json.Valid([]byte(r.RequestJSON)) {
			q.Request = json.RawMessage(r.RequestJSON)
		}
		queued = append(queued, q)
	}
	return map[string]any{
		"enrolled": enrolled,
		"grants":   view,
		"queued":   queued,
		"note":     "the organization's answers to the member's requests are not fetched here (no network); `observer requests` asks it",
	}, nil
}

// nodeStatusHiddenMarker stands in for a string value that looks like a
// credential.
const nodeStatusHiddenMarker = "[hidden: looks like a credential]"

// hideCredentialShaped returns v as plain JSON values with every string
// that looks like a credential replaced (the set_setting value check,
// agentconfigsvc.DefaultDetect). The readers return no credential field by
// construction; this is the backstop for one a free-text field carries (a
// proposal's value or note, a message preview, a queued request).
func hideCredentialShaped(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("get_node_status: encode: %w", err)
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return nil, fmt.Errorf("get_node_status: decode: %w", err)
	}
	return hideIn(plain), nil
}

func hideIn(v any) any {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) != "" && agentconfigsvc.DefaultDetect(x) {
			return nodeStatusHiddenMarker
		}
		return x
	case []any:
		for i := range x {
			x[i] = hideIn(x[i])
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = hideIn(x[k])
		}
		return x
	default:
		return v
	}
}
