package main

import "net/http"

// dashverbs_remoteproj.go (T10b web/CLI parity): the dashboard's Remote
// access settings (switches, pairing, the standing terminal credential,
// Tailscale), the Projects page and its tabs, the session detail drawer
// (every /api/session/<id>/... sub-route the modal and cockpit call) and the
// Sessions calendar, as named verbs over the very routes those pages call.
// Rows only (the generic dashVerb machinery), so they copy verbatim into the
// planner fork.

// dashSessionArg is the one positional argument of the session drawer verbs.
var dashSessionArg = []string{"id"}

func init() {
	dashVerbs = append(dashVerbs,
		// Settings > Remote: pairing and the remote switches.
		dashVerb{
			Path: "remote add-device", Short: "Mint a fresh pairing secret for one more device (keeps paired devices connected)",
			Method: http.MethodPost, Route: "/api/remote/add-device", Destructive: true,
		},
		dashVerb{
			Path: "remote allow-terminal", Short: "Allow or refuse remote terminal control (--allow=false also revokes live remote writers)",
			Method: http.MethodPost, Route: "/api/remote/allow-terminal", Destructive: true,
			Fields: []dashField{{Flag: "allow", JSON: "allow_terminal", Kind: "bool", Usage: "true to allow remote terminal control, false to refuse it (required)"}},
		},
		dashVerb{
			Path: "remote allow-terminal-view", Short: "Allow or refuse read-only remote terminal viewing",
			Method: http.MethodPost, Route: "/api/remote/allow-terminal-view", Destructive: true,
			Fields: []dashField{{Flag: "allow", JSON: "allow_terminal_view", Kind: "bool", Usage: "true to allow remote terminal viewing, false to refuse it (required)"}},
		},
		dashVerb{
			Path: "remote allow-takeover", Short: "Allow or refuse a remote device taking over a terminal (Terminal control tab)",
			Method: http.MethodPost, Route: "/api/remote/allow-remote-takeover", Destructive: true,
			Fields: []dashField{{Flag: "allow", JSON: "allow_remote_terminal_takeover", Kind: "bool", Usage: "true to allow remote takeover, false to refuse it (required)"}},
		},
		dashVerb{
			Path: "remote revoke-standing-on-takeover", Short: "Revoke the standing terminal credential whenever a takeover happens (Terminal control tab)",
			Method: http.MethodPost, Route: "/api/remote/standing-revoke-on-takeover", Destructive: true,
			Fields: []dashField{{Flag: "revoke", JSON: "revoke_standing_on_takeover", Kind: "bool", Usage: "true to revoke on takeover, false to keep it (required)"}},
		},
		// Settings > Remote > Terminal control: the standing terminal credential.
		dashVerb{Path: "remote standing-terminal status", Short: "Show the standing terminal credential's state", Method: http.MethodGet, Route: "/api/remote/standing-terminal"},
		dashVerb{
			Path: "remote standing-terminal mint", Short: "Mint (or rotate) the standing terminal credential; a rotate kills writers on the old one",
			Method: http.MethodPost, Route: "/api/remote/standing-terminal/mint", Destructive: true,
		},
		dashVerb{
			Path: "remote standing-terminal revoke", Short: "Revoke the standing terminal credential and kill every live remote writer",
			Method: http.MethodPost, Route: "/api/remote/standing-terminal/revoke", Destructive: true,
		},
		// Settings > Remote > Tailscale.
		dashVerb{Path: "remote tailscale status", Short: "Show Tailscale's install, login and serve state for remote access", Method: http.MethodGet, Route: "/api/remote/tailscale/status"},
		dashVerb{
			Path: "remote tailscale serve", Short: "Publish the remote-access backend port over tailscale serve",
			Method: http.MethodPost, Route: "/api/remote/tailscale/serve", Destructive: true,
		},
		dashVerb{
			Path: "remote tailscale operator-grant", Short: "Make this user a Tailscale operator (so serve needs no sudo)",
			Method: http.MethodPost, Route: "/api/remote/tailscale/operator-grant", Destructive: true,
		},
		dashVerb{
			Path: "remote tailscale login", Short: "Start the Tailscale login (prints the login URL)",
			Method: http.MethodPost, Route: "/api/remote/tailscale/login", Destructive: true,
		},
		dashVerb{
			Path: "remote tailscale install", Short: "Install Tailscale on this machine",
			Method: http.MethodPost, Route: "/api/remote/tailscale/install", Destructive: true,
		},

		// Projects page and a project's tabs.
		dashVerb{Path: "projects list", Short: "List projects with sessions, spend, commits and capture (Projects page)", Method: http.MethodGet, Route: "/api/projects"},
		dashVerb{
			Path: "projects commits", Short: "A project's commits tab", Method: http.MethodGet, Route: "/api/project/{id}/commits", Args: []string{"id"},
			Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int", Usage: "most rows to return"}},
		},
		dashVerb{
			Path: "projects prompts", Short: "A project's prompts tab", Method: http.MethodGet, Route: "/api/project/{id}/prompts", Args: []string{"id"},
			Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int", Usage: "most rows to return"}},
		},
		dashVerb{
			Path: "projects grade", Short: "Grade one of a project's prompts (as the prompts tab does)", Method: http.MethodPost,
			Route: "/api/project/{id}/prompts/{action_id}/grade", Args: []string{"id", "action_id"},
			Fields: []dashField{{Flag: "tier", JSON: "tier", Usage: "grading tier, as the page offers"}},
		},
		dashVerb{
			Path: "projects cost", Short: "A project's cost tab", Method: http.MethodGet, Route: "/api/project/{id}/cost", Args: []string{"id"},
			Fields: []dashField{{Flag: "by", JSON: "by", Usage: "bucket by tool, model, day or session"}},
		},
		dashVerb{Path: "projects cloud", Short: "A project's cloud lane card", Method: http.MethodGet, Route: "/api/project/{id}/cloud", Args: []string{"id"}},
		dashVerb{Path: "projects skills", Short: "A project's skills tab", Method: http.MethodGet, Route: "/api/project/{id}/skills", Args: []string{"id"}},
		dashVerb{Path: "projects quality", Short: "A project's quality tab", Method: http.MethodGet, Route: "/api/project/{id}/quality", Args: []string{"id"}},
		dashVerb{Path: "projects commit-scan", Short: "Scan a project's git history for commits now", Method: http.MethodPost, Route: "/api/project/{id}/commit-scan", Args: []string{"id"}},

		// Sessions > calendar.
		dashVerb{
			Path: "sessions calendar", Short: "Sessions and cost per day (Sessions calendar view)", Method: http.MethodGet, Route: "/api/sessions/calendar",
			Fields: []dashField{{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"}, {Flag: "tool", JSON: "tool"}, {Flag: "project", JSON: "project"}},
		},

		// Session detail drawer: /api/session/<id> and every sub-route it calls.
		dashVerb{Path: "session show", Short: "A session's detail (tokens, cost by model, lineage)", Method: http.MethodGet, Route: "/api/session/{id}", Args: dashSessionArg},
		dashVerb{
			Path: "session messages", Short: "A session's per-message timeline (Messages panel)", Method: http.MethodGet, Route: "/api/session/{id}/messages", Args: dashSessionArg,
			Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}, {Flag: "offset", JSON: "offset", Kind: "int"}, {Flag: "tail", JSON: "tail", Kind: "int", Usage: "the last N messages"}, {Flag: "detail", JSON: "detail", Usage: "detail level, as the panel asks"}, {Flag: "locate", JSON: "locate", Usage: "page to the message holding this action id"}},
		},
		dashVerb{Path: "session cache", Short: "A session's cache tab (tier, entries, events, efficiency)", Method: http.MethodGet, Route: "/api/session/{id}/cache", Args: dashSessionArg},
		dashVerb{
			Path: "session cache-forecast", Short: "Forecast the cost of switching a session's model", Method: http.MethodGet, Route: "/api/session/{id}/cache/forecast", Args: dashSessionArg,
			Fields: []dashField{{Flag: "model", JSON: "model", Usage: "the model to switch to"}},
		},
		dashVerb{Path: "session loc", Short: "A session's lines-of-code authorship", Method: http.MethodGet, Route: "/api/session/{id}/loc", Args: dashSessionArg},
		dashVerb{Path: "session commits", Short: "The commits a session's prompts reached", Method: http.MethodGet, Route: "/api/session/{id}/commits", Args: dashSessionArg},
		dashVerb{Path: "session delivery", Short: "Where a session's commits went (pushed, PR, landed)", Method: http.MethodGet, Route: "/api/session/{id}/delivery", Args: dashSessionArg},
		dashVerb{
			Path: "session processes", Short: "A session's process tree (Processes drawer)", Method: http.MethodGet, Route: "/api/session/{id}/processes", Args: dashSessionArg,
			Fields: []dashField{{Flag: "from", JSON: "from", Usage: "RFC3339 start"}, {Flag: "to", JSON: "to", Usage: "RFC3339 end"}, {Flag: "since", JSON: "since", Usage: "RFC3339: rows after this"}, {Flag: "limit", JSON: "limit", Kind: "int"}},
		},
		dashVerb{Path: "session process-summary", Short: "A session's process capture summary (System tab)", Method: http.MethodGet, Route: "/api/session/{id}/processes/summary", Args: dashSessionArg},
		dashVerb{
			Path: "session metrics", Short: "A session's CPU, RSS and disk series (Session cockpit)", Method: http.MethodGet, Route: "/api/session/{id}/metrics", Args: dashSessionArg,
			Fields: []dashField{{Flag: "bucket", JSON: "bucket", Usage: "bucket width as a Go duration, e.g. 10s"}},
		},
		dashVerb{
			Path: "session network", Short: "A session's network egress events", Method: http.MethodGet, Route: "/api/session/{id}/network", Args: dashSessionArg,
			Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}, {Flag: "summary", JSON: "summary", Usage: "summary mode, as the page asks (e.g. 1)"}},
		},
		dashVerb{Path: "session subagents", Short: "A session's sub-agent summaries", Method: http.MethodGet, Route: "/api/session/{id}/subagents", Args: dashSessionArg},
		dashVerb{
			Path: "session guard", Short: "A session's guard verdicts (deny/ask/flag)", Method: http.MethodGet, Route: "/api/session/{id}/guard", Args: dashSessionArg,
			Fields: []dashField{{Flag: "include-flags", JSON: "include_flags", Usage: "include flag-only verdicts (1)"}},
		},
		dashVerb{Path: "session mcp-calls", Short: "A session's MCP calls", Method: http.MethodGet, Route: "/api/session/{id}/mcp-calls", Args: dashSessionArg},
		dashVerb{Path: "session raw-events", Short: "A session's raw hook events", Method: http.MethodGet, Route: "/api/session/{id}/raw-events", Args: dashSessionArg},
		dashVerb{
			Path: "session handoff-estimate", Short: "Estimate a hand-off of a session to another tool or model", Method: http.MethodGet, Route: "/api/session/{id}/handoff/estimate", Args: dashSessionArg,
			Fields: []dashField{{Flag: "to", JSON: "to", Usage: "target tool"}, {Flag: "target-model", JSON: "target_model"}, {Flag: "fork", JSON: "fork", Usage: "fork after this 1-based message"}, {Flag: "carry", JSON: "carry", Usage: "what to carry over"}},
		},
		dashVerb{
			Path: "session handoff", Short: "Write a HANDOFF file for a session (the hand-off modal's Confirm)", Method: http.MethodPost, Route: "/api/session/{id}/handoff", Args: dashSessionArg,
			Fields: []dashField{{Flag: "to", JSON: "to", Usage: "target tool"}, {Flag: "target-model", JSON: "target_model"}, {Flag: "fork-message", JSON: "fork_message", Kind: "int", Usage: "fork after this 1-based message (0 = last)"}, {Flag: "carry", JSON: "carry"}, {Flag: "out-path", JSON: "out_path", Usage: "write here instead of the project root"}, {Flag: "dry-run", JSON: "dry_run", Kind: "bool", Usage: "write nothing, show what would be written"}},
		},
		dashVerb{
			Path: "session launch", Short: "Launch a new terminal that continues a session (prints the terminal token)", Method: http.MethodPost, Route: "/api/session/{id}/launch", Args: dashSessionArg,
			Fields: []dashField{{Flag: "to", JSON: "to", Usage: "target tool"}, {Flag: "carry", JSON: "carry"}, {Flag: "fork-message", JSON: "fork_message", Kind: "int"}},
		},
		dashVerb{Path: "session resume", Short: "Resume a session in a new dashboard terminal (prints the terminal token)", Method: http.MethodPost, Route: "/api/session/{id}/resume", Args: dashSessionArg},
		dashVerb{Path: "session predict", Short: "A session's cost and outcome prediction (as `observer predict`)", Method: http.MethodGet, Route: "/api/session/{id}/predict", Args: dashSessionArg},
		dashVerb{Path: "session tasks", Short: "A session's task report", Method: http.MethodGet, Route: "/api/session/{id}/tasks", Args: dashSessionArg},
		dashVerb{Path: "session org-intel", Short: "A session's organization intelligence card", Method: http.MethodGet, Route: "/api/session/{id}/org-intel", Args: dashSessionArg},
		dashVerb{Path: "session tags", Short: "A session's tags, favorite, note, rating and title", Method: http.MethodGet, Route: "/api/session/{id}/tags", Args: dashSessionArg},
		dashVerb{
			Path: "session tag", Short: "Change a session's tags, favorite, note, rating or title", Method: http.MethodPost, Route: "/api/session/{id}/tags", Args: dashSessionArg,
			Fields: []dashField{{Flag: "add", JSON: "add", Kind: "strings", Usage: "tags to add"}, {Flag: "remove", JSON: "remove", Kind: "strings", Usage: "tags to remove"}, {Flag: "favorite", JSON: "favorite", Kind: "bool"}, {Flag: "note", JSON: "note"}, {Flag: "rating", JSON: "rating", Kind: "int"}, {Flag: "title", JSON: "title"}},
		},
		dashVerb{Path: "session quality", Short: "A session's quality score", Method: http.MethodGet, Route: "/api/session/{id}/quality", Args: dashSessionArg},
		dashVerb{Path: "session score", Short: "Score a session's quality now (the quality tab's Score button)", Method: http.MethodPost, Route: "/api/session/{id}/quality", Args: dashSessionArg},
		dashVerb{Path: "session verbosity", Short: "A session's verbosity analysis", Method: http.MethodGet, Route: "/api/session/{id}/verbosity", Args: dashSessionArg},
	)
}
