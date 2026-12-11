package main

import "net/http"

// dashverbs_misc.go: T10b web/CLI parity, the "misc" family of the local
// dashboard (2026-12-06). Each row is a named verb for a page or action that
// was a TODO in webparity.go: the agent-config previews, the arena candidate
// diff and keep/discard, backfill jobs, the cloud cards (digests, events,
// egress ledger, one session's enrichment), the Codex support matrix,
// context-compaction events, the components previews, the config.toml backup,
// the shipped default prices, the cost display setting, the cowork
// reconcile view, the enrolment probe and grant decision, a file's freshness
// state, governance (hidden pages), the remote-instance verbs, org intel
// digests, background command jobs, the MCP value card, the You page cards,
// your own agents, the patterns / actions time series, the OTLP receiver
// card, global search, scoped status, writing suggestions to instruction
// files and the per-tool breakdown. Every row calls the very route its page
// calls (dashverbs.go), so the permission and guards are the route's own.
func init() {
	dashVerbs = append(dashVerbs,
		// Agent config (Settings > Agent config): the previews the page shows
		// before a save, and the new-instruction-file path picker.
		dashVerb{
			Path: "agent-config preview", Short: "Preview a settings save without writing it (Agent config page)", Method: http.MethodPost, Route: "/api/agent-config/preview",
			Fields: []dashField{
				{Flag: "tool", JSON: "tool", Usage: "AI client, e.g. claude-code"},
				{Flag: "file-id", JSON: "file_id", Usage: "settings file id (agent-config list shows them)"},
				{Flag: "project", JSON: "project", Usage: "project root for a project-scope file"},
				{Flag: "path", JSON: "path", Usage: "file path for a glob row (instruction, skill, agent)"},
				{Flag: "raw", JSON: "raw", Usage: "the whole new file text (edits go in --data as {\"edits\":[...]})"},
			},
		},
		dashVerb{
			Path: "agent-config common preview", Short: "Preview a shared-key save across clients without writing it (Agent config > Common)", Method: http.MethodPost, Route: "/api/agent-config/common/preview",
			Args: []string{"key"},
			Fields: []dashField{
				{Flag: "value", JSON: "value", Usage: "new value (JSON numbers and objects go in --data)"},
				{Flag: "project", JSON: "project", Usage: "project root for a project-scope save"},
				{Flag: "placement", JSON: "placement", Usage: "where the key is written, as the page offers"},
				{Flag: "clear", JSON: "clear", Kind: "bool", Usage: "preview clearing the key"},
			},
		},
		dashVerb{
			Path: "agent-config instructions new-path", Short: "Pick the path for a new instruction file (Agent config > Instructions)", Method: http.MethodGet, Route: "/api/agent-config/instructions/new-path",
			Fields: []dashField{
				{Flag: "tool", JSON: "tool", Usage: "AI client"},
				{Flag: "file-id", JSON: "file_id", Usage: "instruction file row id"},
				{Flag: "project", JSON: "project", Usage: "project root"},
				{Flag: "name", JSON: "name", Usage: "the new file's name"},
			},
		},
		// Arena (Terminals > Arena): one candidate's patch and keep/discard.
		dashVerb{Path: "arena diff", Short: "Show one arena candidate's patch", Method: http.MethodGet, Route: "/api/arena/runs/{id}/diff/{cid}", Args: []string{"id", "cid"}},
		dashVerb{
			Path: "arena candidate", Short: "Keep (apply) or discard one arena candidate (action: keep | discard)", Method: http.MethodPost, Route: "/api/arena/runs/{id}/action/{cid}",
			Args: []string{"id", "cid", "action"}, Destructive: true,
			Fields: []dashField{{Flag: "strategy", JSON: "strategy", Usage: "keep strategy, as the page offers (default squash)"}},
		},
		// Backfill (Settings > Backfill).
		dashVerb{Path: "backfill status", Short: "Backfill status card: what each backfill mode would fix (Settings > Backfill)", Method: http.MethodGet, Route: "/api/backfill/status"},
		dashVerb{Path: "backfill jobs", Short: "List backfill jobs started from the dashboard", Method: http.MethodGet, Route: "/api/backfill/jobs"},
		dashVerb{Path: "backfill job", Short: "Show one backfill job's progress", Method: http.MethodGet, Route: "/api/backfill/jobs/{id}", Args: []string{"id"}},
		// Cloud (Settings > Cloud, Sessions > cloud card).
		dashVerb{
			Path: "cloud digests", Short: "List the stored project digests (Settings > Account > AI summaries)", Method: http.MethodGet, Route: "/api/cloud/digests",
			Fields: []dashField{{Flag: "project", JSON: "project", Usage: "limit to one project root"}, {Flag: "limit", JSON: "limit", Kind: "int"}},
		},
		dashVerb{
			Path: "cloud events", Short: "List recent cloud activity events (Settings > Account > AI summaries)", Method: http.MethodGet, Route: "/api/cloud/events",
			Fields: []dashField{{Flag: "since", JSON: "since", Usage: "RFC 3339 start time (default: the page's window)"}},
		},
		dashVerb{
			Path: "cloud ledger", Short: "Show the cloud egress ledger: what left this machine (Settings > Account > AI summaries)", Method: http.MethodGet, Route: "/api/cloud/ledger",
			Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}},
		},
		dashVerb{Path: "cloud session", Short: "Show one session's cloud eligibility, receipts and enrichment", Method: http.MethodGet, Route: "/api/cloud/session/{id}", Args: []string{"id"}},
		// Codex support matrix card.
		dashVerb{
			Path: "codex-support", Short: "Codex support matrix: what Observer captures from Codex", Method: http.MethodGet, Route: "/api/codex/support",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}},
		},
		// Compression page: context-compaction events.
		dashVerb{
			Path: "compaction events", Short: "List context-compaction events (Compression page)", Method: http.MethodGet, Route: "/api/compaction/events",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days (default 7)"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}, {Flag: "tool", JSON: "tool", Usage: "limit to one AI client"}},
		},
		// Components: previews before a selection change and a purge.
		dashVerb{Path: "components preview", Short: "Preview a component selection change (the change goes in --data as {\"change\":{...}})", Method: http.MethodPost, Route: "/api/components/preview", NeedsBody: true},
		dashVerb{Path: "components purge-preview", Short: "Preview purging a component's data (the plan purge applies)", Method: http.MethodPost, Route: "/api/components/purge/preview", Args: []string{"component"}},
		// Settings: config.toml backup and the shipped default prices.
		dashVerb{Path: "config backup show", Short: "Show the config.toml backup the last dashboard save kept", Method: http.MethodGet, Route: "/api/config/backup"},
		dashVerb{Path: "config backup restore", Short: "Restore config.toml from its backup (swaps the two files)", Method: http.MethodPost, Route: "/api/config/backup", Destructive: true},
		dashVerb{Path: "config pricing-defaults", Short: "Show the shipped default prices (Settings > Pricing)", Method: http.MethodGet, Route: "/api/config/pricing/defaults"},
		// Cost display setting (dollars vs tokens).
		dashVerb{Path: "cost display", Short: "Show how cost is displayed (dollars or tokens) and why", Method: http.MethodGet, Route: "/api/cost-display"},
		// Cowork reconcile view.
		dashVerb{Path: "cowork reconcile", Short: "Reconcile Claude cowork sessions against their cost rows", Method: http.MethodGet, Route: "/api/cowork/reconcile"},
		// Enrolment (Settings > Organization).
		dashVerb{Path: "org probe", Short: "Probe an organization server address before enrolling", Method: http.MethodPost, Route: "/api/enrolment/probe", Args: []string{"org_url"}},
		dashVerb{
			Path: "org grant decide", Short: "Accept or decline a changed organization grant (org grant show reads it)", Method: http.MethodPost, Route: "/api/enrolment/grant-decision",
			Args: []string{"offer_id"}, Destructive: true,
			Fields: []dashField{{Flag: "accept", JSON: "accept", Kind: "bool", Usage: "accept the grant (omit to decline)"}},
		},
		// File freshness (Actions > file).
		dashVerb{Path: "file state", Short: "Show one file's freshness: last read, last write, tools that touched it", Method: http.MethodGet, Route: "/api/file/state", Args: []string{"path"}},
		// Governance: which pages the organization hid.
		dashVerb{Path: "governance show", Short: "Show the organization's governance of this dashboard (hidden pages, pricing, online)", Method: http.MethodGet, Route: "/api/governance"},
		// Remote instances (Terminals > instances).
		dashVerb{Path: "instances list", Short: "List the remote Observer instances (ssh profiles) and their state", Method: http.MethodGet, Route: "/api/instances"},
		dashVerb{Path: "instances connect", Short: "Connect to a remote instance (opens its forward)", Method: http.MethodPost, Route: "/api/instances/{name}/connect", Args: []string{"name"}, Destructive: true},
		dashVerb{Path: "instances disconnect", Short: "Disconnect a remote instance", Method: http.MethodPost, Route: "/api/instances/{name}/disconnect", Args: []string{"name"}},
		dashVerb{Path: "instances test", Short: "Test a remote instance's connection (changes nothing)", Method: http.MethodPost, Route: "/api/instances/{name}/test", Args: []string{"name"}},
		// Org intel digests (Settings > Team AI summaries).
		dashVerb{Path: "intel digests", Short: "List the organization's project digests for this member (Settings > Team AI summaries)", Method: http.MethodGet, Route: "/api/intel/digests"},
		// Background command jobs.
		dashVerb{
			Path: "jobs list", Short: "List background command jobs started from the dashboard", Method: http.MethodGet, Route: "/api/jobs",
			Fields: []dashField{{Flag: "mode", JSON: "mode", Usage: "limit to one job kind"}},
		},
		dashVerb{Path: "jobs show", Short: "Show one background command job", Method: http.MethodGet, Route: "/api/jobs/{id}", Args: []string{"id"}},
		dashVerb{Path: "jobs cancel doctor-integrity", Short: "Cancel a running integrity check job", Method: http.MethodPost, Route: "/api/jobs/doctor-integrity/cancel", Args: []string{"job_id"}, Destructive: true},
		dashVerb{Path: "jobs cancel reclaim-cleanup", Short: "Cancel a running reclaim cleanup job", Method: http.MethodPost, Route: "/api/jobs/reclaim-cleanup/cancel", Args: []string{"job_id"}, Destructive: true},
		// MCP value card (Settings > MCP).
		dashVerb{
			Path: "mcp value", Short: "MCP value card: calls and bytes served per tool", Method: http.MethodGet, Route: "/api/mcp/value",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days (default 30)"}},
		},
		// You page.
		dashVerb{
			Path: "me credentials", Short: "List the AI client credentials on this machine (You page)", Method: http.MethodGet, Route: "/api/me/credentials",
			Fields: []dashField{{Flag: "check", JSON: "check", Usage: "1 checks each credential live, as the page's Check button"}},
		},
		dashVerb{Path: "me machine", Short: "This machine's card (You page)", Method: http.MethodGet, Route: "/api/me/machine"},
		dashVerb{Path: "me tool-accounts", Short: "The accounts each AI client is signed in as (You page)", Method: http.MethodGet, Route: "/api/me/tool-accounts"},
		// Sessions > your own agents.
		dashVerb{Path: "own-agents list", Short: "List your own agents (Sessions page)", Method: http.MethodGet, Route: "/api/own-agents"},
		// Patterns page time series.
		dashVerb{
			Path: "patterns timeseries", Short: "Pattern detections per day (Patterns page)", Method: http.MethodGet, Route: "/api/patterns/timeseries",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}, {Flag: "tool", JSON: "tool", Usage: "limit to one AI client"}},
		},
		// SDK: the OTLP receiver card.
		dashVerb{Path: "sdk receiver", Short: "OTLP receiver card: where apps send traces and what arrived", Method: http.MethodGet, Route: "/api/sdk/receiver"},
		// Global search box.
		dashVerb{
			Path: "search", Short: "Search sessions, actions and files (the search box)", Method: http.MethodGet, Route: "/api/search",
			Args: []string{"q"}, Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int", Usage: "max results (1-50)"}},
		},
		// Scoped status (the header strip filtered by tool/project).
		dashVerb{
			Path: "status scoped", Short: "Status counts for one tool or project window", Method: http.MethodGet, Route: "/api/status/scoped",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}, {Flag: "tool", JSON: "tool", Usage: "limit to one AI client"}},
		},
		// Suggestions page: write them to instruction files.
		dashVerb{
			Path: "suggest write", Short: "Write the learned suggestions into a project's instruction file (Suggestions page)", Method: http.MethodPost, Route: "/api/suggest/write",
			Destructive: true,
			Fields: []dashField{
				{Flag: "project-root", JSON: "project_root", Usage: "project root to write into"},
				{Flag: "days", JSON: "days", Kind: "int", Usage: "learn from failures in the last N days"},
				{Flag: "target", JSON: "target", Usage: "claude, agents or cursor"},
			},
		},
		// Analysis: actions time series; Tools page breakdown.
		dashVerb{
			Path: "timeseries actions", Short: "Actions per bucket, failures and per-tool split (Analysis page)", Method: http.MethodGet, Route: "/api/timeseries/actions",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}, {Flag: "tool", JSON: "tool", Usage: "limit to one AI client"}, {Flag: "gran", JSON: "gran", Usage: "bucket granularity, as the page's picker"}},
		},
		dashVerb{
			Path: "tools breakdown", Short: "Per-tool action breakdown (Tools page)", Method: http.MethodGet, Route: "/api/tools/breakdown",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "project", JSON: "project", Usage: "limit to one project"}, {Flag: "tool", JSON: "tool", Usage: "limit to one AI client"}},
		},
	)
}
