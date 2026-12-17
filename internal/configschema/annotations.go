package configschema

import (
	"sort"
	"strings"
)

// Tier is the security tier of a leaf (plan §4.1).
type Tier string

// Security tiers. The zero value is deliberately NOT a tier: a leaf the
// table does not classify fails TestEveryLeafKeyClassified.
const (
	// TierPlain — class L route, no confirm token.
	TierPlain Tier = "plain"
	// TierSensitive — class L + confirm token + audit row; every allow-list
	// and every consent / egress / exposure switch (§4.2).
	TierSensitive Tier = "sensitive"
	// TierSecret — never rendered, never writable (§4.3).
	TierSecret Tier = "secret"
	// TierOwnerElsewhere — read-only; OwnedBy names the owning command
	// or editor (§4.1 T3).
	TierOwnerElsewhere Tier = "owner_elsewhere"
)

// Restart is the restart class of a leaf (plan §3.1).
type Restart string

// Restart classes. The UI chip text is derived from these, never authored
// per form.
const (
	// RestartLive — an existing hot-reload seam re-points the running daemon.
	RestartLive Restart = "live"
	// RestartLivePersist — live-applied AND persisted on save.
	RestartLivePersist Restart = "live_persist"
	// RestartNextSpawn — binds in a child process (an MCP subprocess, a
	// launched terminal), or is re-read by this daemon on the next launch it
	// authorizes (the [terminal.launch] policy, T-489), not at start-up.
	RestartNextSpawn Restart = "next_spawn"
	// RestartRequired — bind-at-start; the running daemon keeps the old value.
	RestartRequired Restart = "restart"
)

// Prominence decides how a leaf is surfaced (plan §1.5).
type Prominence string

// Prominence levels.
const (
	ProminencePrimary  Prominence = "primary"
	ProminenceAdvanced Prominence = "advanced"
	ProminenceExpert   Prominence = "expert"
)

// rule is one row of the annotation table. A rule matches a leaf when the
// leaf's path equals prefix (always) or starts with prefix+"." (unless
// exact). Each classification attribute is resolved INDEPENDENTLY: for a
// given attribute the most specific matching rule that sets it wins
// (longest prefix; an exact rule beats a prefix rule of the same length),
// so a block-level tier can coexist with a key-level section override
// without either having to restate the other.
type rule struct {
	prefix string
	exact  bool

	tier       Tier
	restart    Restart
	section    string
	prominence Prominence
	secret     bool
	deprecated string
	ownedBy    string
	enum       []string
	min, max   *float64
	// keysAreIDs: see Leaf.KeysAreIDs.
	keysAreIDs bool
}

func f(v float64) *float64 { return &v }

// Owning-command strings for T3 leaves. One constant per owner so the copy
// the UI renders is consistent.
const (
	ownerConfigMigrate = "`observer config migrate` (schema-version stamp; never hand-set)"
	ownerOrgEnroll     = "the Settings → Enrolment section (join with an invite, Unenroll) / `observer enroll` / `observer unenroll` (enrolment identity)"
	ownerPricingEditor = "the Settings → Pricing editor (PUT /api/config/pricing)"
	ownerRoutingEditor = "the Settings → Routing \"Custom rules\" card / config.toml"
	ownerExperiments   = "the Compression → Experiments card (start, stop) / `observer experiment` (the [[experiments]] list)"
	ownerProjectBudget = "the Cost page's Budget card (a monthly budget per project) / config.toml"
	ownerOCIScriptPins = "the Terminals → Settings → Sandbox container panel (install script pins) / config.toml"
	ownerGuardCloud    = "the Security → MCP tab, Network features card (PUT /api/guard/cloud: a consent you confirm, never an agent's) / config.toml"
	ownerFileOnly      = "config.toml directly (a compound table the generic editor does not render)"
	ownerBrowserSites  = "the Settings → Browser capture card, per-site list (POST /api/browser/sites); each captured turn reads it, so a change needs no restart"
	ownerSSHProfiles   = "the Terminals > Settings > Remote systems editor (PUT /api/terminal/ssh/profiles) / config.toml [[terminal.ssh.profiles]]"
	ownerLaunchTools   = "the Settings → Terminal \"Launch binary paths\" card (PUT /api/launch/tool-paths) / config.toml [launch.tools.<tool>]"
	ownerWorkspace     = "the Terminals → Settings \"Default workspace\" card (PUT /api/workspace/default: checks the folder and creates it) / config.toml"
	ownerShellWrap     = "`observer shell-wrap enable|disable` / the Settings → Terminal \"Command wrapping\" card (writes these keys AND the shell files together)"
	ownerOrgGovernance = "your organization's node governance policy (the admin dashboard pins it; the local value is not read)"
	ownerAutoApply     = "the Settings → Health → Updates \"Update automatically\" switch (PUT /api/update/auto-apply: default, on or off) / config.toml"
	ownerComponents    = "`observer components select|add|remove` / `observer init --components` / Settings > Components (writes these keys AND runs the teardown of a removed component)"
	ownerStraceSeize   = "the Terminals > Settings sandbox card's strace switch (POST /api/terminal/sandbox/ptrace-seize: a choice you confirm on this machine, never an agent's or your organization's)"
)

// routingCardOwner names the Settings → Routing card that edits one of the
// routing shapes (tier overrides, path classes, budget scopes, privacy rules,
// local upstreams, model fallbacks). Key pools are secrets and stay in
// config.toml (decision P-4).
func routingCardOwner(card string) string {
	return "the Settings → Routing \"" + card + "\" card / config.toml"
}

// rules is THE annotation table. Ordered for reading, not for precedence —
// precedence is by specificity (see resolve). Add a config key by adding a
// data row here, never new control flow.
//
// Every top-level block MUST have a tier + restart + section rule (the
// block rules at the top of each group); TestEveryLeafKeyClassified fails
// the build otherwise.
var rules = []rule{
	// ---------------------------------------------------------------- observer
	{prefix: "observer", tier: TierPlain, restart: RestartRequired, section: "observer"},
	{prefix: "observer.log_level", exact: true, enum: []string{"debug", "info", "warn", "error"}},
	{prefix: "observer.config_version", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerConfigMigrate, prominence: ProminenceExpert},
	{prefix: "observer.watch", section: "watcher"},
	{prefix: "observer.freshness", section: "freshness"},
	{prefix: "observer.retention", section: "retention"},
	{prefix: "observer.retention.wal_alert_mb", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.retention.wal_watch_minutes", exact: true, prominence: ProminenceAdvanced},
	// Per-table event horizons (internal/retention/events.go). Advanced, not
	// plain: they only matter to an operator who has looked at a per-table
	// storage breakdown and wants to trade history for disk.
	{prefix: "observer.retention.compaction_events_days", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.retention.compression_events_days", exact: true, prominence: ProminenceAdvanced},
	// The org push hold ceiling (T-839): only meaningful on an enrolled node,
	// and lowering it trades unsent data for disk.
	{prefix: "observer.retention.held_max_mb", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.hooks", section: "hooks"},
	{prefix: "observer.antigravity", section: "antigravity"},
	{prefix: "observer.antigravity.dump_shape_mismatches_dir", exact: true, prominence: ProminenceExpert},
	// Secrets scrubbing changes what the daemon may store — capture
	// granularity (§4.2).
	{prefix: "observer.secrets", tier: TierSensitive, section: "secrets"},
	{prefix: "observer.db", section: "storage", prominence: ProminenceAdvanced},
	{prefix: "observer.db.hard_heap_limit_mb", exact: true, prominence: ProminenceExpert},
	// Process capture.
	{prefix: "observer.process", section: "process"},
	{prefix: "observer.process.backend", exact: true, enum: []string{"auto", "bridge", "both", "linux_ebpf", "etw", "endpointsecurity", "poll", "off"}},
	{prefix: "observer.process.queue_size", exact: true, prominence: ProminenceExpert},
	{prefix: "observer.process.batch_size", exact: true, prominence: ProminenceExpert},
	{prefix: "observer.process.correlate_interval_ms", exact: true, prominence: ProminenceExpert},
	{prefix: "observer.process.windows_binary_path", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.process.argv", prominence: ProminenceAdvanced},
	{prefix: "observer.process.argv.mode", exact: true, enum: []string{"preview", "hash_only", "off"}},
	{prefix: "observer.process.executable", prominence: ProminenceAdvanced},
	{prefix: "observer.process.env", prominence: ProminenceAdvanced},
	{prefix: "observer.process.env.allowlist", exact: true, tier: TierSensitive},
	{prefix: "observer.process.network.capture_bodies", exact: true, tier: TierSensitive, enum: []string{"", "off", "proxied", "available"}},
	{prefix: "observer.process.network.max_request_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.process.network.max_response_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.process.network.process_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observer.process.filesystem.mode", exact: true, enum: []string{"sensitive", "writes", "all_attributed_writes"}},
	{prefix: "observer.process.metrics", prominence: ProminenceAdvanced},
	// Process capture budget (docs/plans/process-capture-budget-plan-2026-11-04.md
	// §9.1). Plain tier: every key only bounds what the node keeps of its own
	// capture. The master switch and the three budgets are primary; the
	// service, fold, ring, bucket and unattributed knobs are advanced.
	{prefix: "observer.process.capture.services", prominence: ProminenceAdvanced},
	{prefix: "observer.process.capture.fold", prominence: ProminenceAdvanced},
	{prefix: "observer.process.capture.metrics", prominence: ProminenceAdvanced},
	{prefix: "observer.process.capture.rollups", prominence: ProminenceAdvanced},
	{prefix: "observer.process.capture.unattributed", prominence: ProminenceAdvanced},
	{prefix: "observer.process.capture.budget.per_tool_call", exact: true, min: f(0)},
	{prefix: "observer.process.capture.budget.per_session", exact: true, min: f(0)},
	{prefix: "observer.process.capture.budget.per_minute", exact: true, min: f(0)},
	{prefix: "observer.process.capture.services.detach_after_minutes", exact: true, min: f(0)},
	{prefix: "observer.process.capture.services.exemplars_per_service", exact: true, min: f(0)},
	{prefix: "observer.process.capture.services.tail_minutes", exact: true, min: f(0)},
	{prefix: "observer.process.capture.metrics.ring_min_lifetime_seconds", exact: true, min: f(0)},
	{prefix: "observer.process.capture.rollups.bucket_seconds", exact: true, min: f(1), max: f(3600)},
	{prefix: "observer.process.capture.unattributed.pending_hours", exact: true, min: f(0)},
	{prefix: "observer.process.capture.unattributed.mode", exact: true, enum: []string{"rollup", "drop"}},
	// The ETW listener is a network exposure surface; its token is T2.
	{prefix: "observer.process.etw.listen_addr", exact: true, tier: TierSensitive},
	{prefix: "observer.process.etw.allow_non_loopback", exact: true, tier: TierSensitive},
	{prefix: "observer.process.etw.token", exact: true, tier: TierSecret, secret: true},
	{prefix: "observer.process.etw.token_path", exact: true, tier: TierSensitive},
	{prefix: "observer.process.etw.handshake_timeout_ms", exact: true, prominence: ProminenceAdvanced},

	// ------------------------------------------------------------------- proxy
	{prefix: "proxy", tier: TierPlain, restart: RestartRequired, section: "proxy"},
	// Upstreams redirect the node's API traffic (§4.2 "Upstreams").
	{prefix: "proxy.anthropic_upstream", exact: true, tier: TierSensitive},
	{prefix: "proxy.openai_upstream", exact: true, tier: TierSensitive},
	{prefix: "proxy.chatgpt_upstream", exact: true, tier: TierSensitive},
	{prefix: "proxy.gemini_upstream", exact: true, tier: TierSensitive},
	{prefix: "proxy.upstreams", tier: TierSensitive},
	{prefix: "proxy.auto_default_lane", exact: true, tier: TierSensitive, prominence: ProminenceAdvanced},
	// The local app lane's hardening (hosted AI gateway plan L7): the model
	// allow-list and the budget reservation police what an app on this
	// machine may spend.
	{prefix: "proxy.app_lanes", tier: TierSensitive, prominence: ProminenceAdvanced},
	{prefix: "proxy.app_lanes.budget", exact: true, enum: []string{"", "enforce", "observe", "off"}},
	{prefix: "proxy.org_route", tier: TierSensitive, prominence: ProminenceAdvanced},
	{prefix: "proxy.org_route.mode", exact: true, enum: []string{"", "gateway"}},
	{prefix: "proxy.force_chatgpt_http", exact: true, prominence: ProminenceAdvanced},
	{prefix: "proxy.prewarm_targets", exact: true, prominence: ProminenceAdvanced},
	// The keyless OpenCode Zen pass-through (fork review ZEN-3): an opaque
	// tunnel no prompt check sees. Plain while it only matches what shipped;
	// raising it to Sensitive needs its internal/policy row with it.
	{prefix: "proxy.zen_pass_through", exact: true, prominence: ProminenceAdvanced},
	// OSH-R-009: proxy client authentication. The token file path is T2 (it
	// names a credential); the switches change who may use the proxy.
	{prefix: "proxy.require_client_auth", exact: true, tier: TierSensitive, prominence: ProminenceAdvanced},
	{prefix: "proxy.client_auth_routes", exact: true, tier: TierSensitive, prominence: ProminenceAdvanced},
	{prefix: "proxy.client_token_file", exact: true, tier: TierSensitive, prominence: ProminenceExpert},
	// lane P1: the admin's managed route-maintenance switch. Org-pinned only
	// (govern.Effective.RoutePosture reads the pinned value live).
	{prefix: "proxy.maintain_routes", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgGovernance, restart: RestartLive, prominence: ProminenceExpert},
	// CLI-1b: the admin's managed command-wrapping switch (org-pinned only)
	// and the applier's provenance record.
	{prefix: "shell_wrap.org_maintain", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgGovernance, restart: RestartLive, prominence: ProminenceExpert},
	{prefix: "shell_wrap.org_applied", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerShellWrap, prominence: ProminenceExpert},

	// --------------------------------------------------------------- dashboard
	{prefix: "dashboard", tier: TierPlain, restart: RestartRequired, section: "dashboard"},
	// Network exposure (§4.2).
	{prefix: "dashboard.addr", exact: true, tier: TierSensitive},
	// PSA-1: the dashboard client token. The switch changes who may write
	// through the dashboard; the token file path is T2 (it names a
	// credential).
	{prefix: "dashboard.require_client_token", exact: true, tier: TierSensitive, prominence: ProminenceAdvanced},
	{prefix: "dashboard.client_token_file", exact: true, tier: TierSensitive, prominence: ProminenceExpert},
	// The live ribbon switch is read on every ribbon request (live, no
	// restart) and is a plain display preference.
	{prefix: "dashboard.live_ribbon", exact: true, restart: RestartLive},

	// ------------------------------------------------------------- compression
	{prefix: "compression", tier: TierPlain, restart: RestartRequired, section: "compression"},
	{prefix: "compression.conversation.mode", exact: true, enum: []string{"token", "cache", "cache_aware"}},
	{prefix: "compression.conversation.target_ratio", exact: true, min: f(0), max: f(1)},
	{prefix: "compression.conversation.logs", prominence: ProminenceAdvanced},
	{prefix: "compression.conversation.stash", prominence: ProminenceAdvanced},
	{prefix: "compression.conversation.rolling", prominence: ProminenceAdvanced},
	{prefix: "compression.conversation.compaction", prominence: ProminenceAdvanced},
	{prefix: "compression.indexing", prominence: ProminenceAdvanced},

	// ------------------------------------------------------------ intelligence
	{prefix: "intelligence", tier: TierPlain, restart: RestartRequired, section: "intelligence"},
	// Pricing hot-reloads through cost.Engine.Reload (plan §3.2) and has its
	// own editor; the compound tables stay owned by it.
	{prefix: "intelligence.api_key_env", exact: true, tier: TierSensitive},
	{prefix: "intelligence.pricing", restart: RestartLive, section: "pricing"},
	{prefix: "intelligence.pricing.models", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerPricingEditor},
	{prefix: "intelligence.pricing.dated", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerPricingEditor},
	{prefix: "intelligence.project_budgets_usd", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerProjectBudget},
	// Each AI session spawns a fresh `observer serve` that runs config.Load
	// itself — a restart chip would lie (plan §3.2).
	{prefix: "intelligence.mcp", restart: RestartNextSpawn, section: "mcp"},

	// --------------------------------------------------------------- aigateway
	// [aigateway]: the `observer aigateway` CLI's local choices (lane
	// AIGW-D). mcp_tools adds the aigateway_* MCP tools, read by each spawned
	// `observer serve`, so a change applies to the next AI session.
	{prefix: "aigateway", tier: TierPlain, restart: RestartNextSpawn, section: "mcp"},

	// ---------------------------------------------------------------- messages
	// [messages]: where messages from the org's admins surface on this
	// machine (T-854). Every key is read where it is used (the dashboard per
	// request, the org client per message), so a change is live. The surface
	// switches are plain local display choices; read_receipts decides whether
	// a fact about the developer (that they read a message) leaves for the
	// org, so it is an egress switch (SENSITIVE), like the share keys.
	{prefix: "messages", tier: TierPlain, restart: RestartLive, section: "org"},
	{prefix: "messages.read_receipts", exact: true, tier: TierSensitive},

	// -------------------------------------------------------------- org_client
	// Every share/scope switch is data egress consent (§4.2).
	{prefix: "org_client", tier: TierSensitive, restart: RestartRequired, section: "org"},
	{prefix: "org_client.enabled", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgEnroll},
	{prefix: "org_client.org_server_url", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgEnroll},
	{prefix: "org_client.keychain_id", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgEnroll},
	{prefix: "org_client.push_interval_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "org_client.snapshot_interval_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "org_client.policy_poll_interval_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "org_client.policy_state_heartbeat_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "org_client.max_push_bytes", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "org_client.policy", prominence: ProminenceAdvanced},

	// ------------------------------------------------------- exporter / ingest
	{prefix: "exporter", tier: TierSensitive, restart: RestartRequired, section: "otel"},
	{prefix: "ingest", tier: TierSensitive, restart: RestartRequired, section: "otel"},

	// ---------------------------------------------------- cachetrack / cachewarm
	{prefix: "cachetrack", tier: TierPlain, restart: RestartRequired, section: "cachetrack"},
	{prefix: "cachetrack.calibrate_log_path", exact: true, prominence: ProminenceAdvanced},
	{prefix: "cachewarm", tier: TierPlain, restart: RestartRequired, section: "cachetrack", prominence: ProminenceAdvanced},
	{prefix: "cachewarm.enabled", exact: true, prominence: ProminencePrimary},
	{prefix: "cachewarm.keepwarm.mode", exact: true, enum: []string{"", "off", "advise", "enforce"}},

	// ----------------------------------------------------------------- predict
	{prefix: "predict", tier: TierPlain, restart: RestartRequired, section: "intelligence", prominence: ProminenceAdvanced},
	{prefix: "predict.enabled", exact: true, prominence: ProminencePrimary},

	// ---------------------------------------------------------------- guidance
	// Agent-guidance-file inventory. Plain: the block holds only scan
	// bounds — no credential, no egress, no authority. Restart-required
	// because the scan loop is composed once at daemon start.
	{prefix: "guidance", tier: TierPlain, restart: RestartRequired, section: "intelligence", prominence: ProminenceAdvanced},
	{prefix: "guidance.enabled", exact: true, prominence: ProminencePrimary},

	// ------------------------------------------------------------ pricing feed
	// Standalone-node pricing feed client (docs/plans/pricing-sync-tokenomics-
	// to-platform-plan-2026-09-11.md §C.4). enabled/auto are egress consent —
	// the feed is the node's opt-in outbound call — so the block is sensitive.
	// The block-level rule every top-level block must carry (pinned by
	// TestEveryBlockHasABlockRule); [pricing] holds only the feed today, so it
	// inherits the feed's sensitivity.
	{prefix: "pricing", tier: TierSensitive, restart: RestartRequired, section: "pricing", prominence: ProminenceAdvanced},
	{prefix: "pricing.feed", tier: TierSensitive, restart: RestartRequired, section: "pricing", prominence: ProminenceAdvanced},
	{prefix: "pricing.feed.enabled", exact: true, prominence: ProminencePrimary},

	// ---------------------------------------------------------------- telemetry
	// Telemetry rail W2 client collector (telemetry-rail plan §D2, canonical
	// in observer_reporter). The block is SENSITIVE as a whole: the consent
	// tier IS egress consent, and tier/endpoint changes are the loosening
	// direction. Binds at daemon start (the loop reads config once), so a
	// change needs a restart. LOCAL-ONLY config: never distributed via the
	// org policy registry. Renders under the existing "observability"
	// Settings section (telemetry is observability data; the closed org-
	// facing section vocabulary has no separate id for it).
	{prefix: "telemetry", tier: TierSensitive, restart: RestartRequired, section: "observability"},
	{prefix: "telemetry.tier", exact: true, tier: TierSensitive, enum: []string{"", "off", "baseline", "enrichment", "deep", "usage", "error"}, prominence: ProminencePrimary},
	{prefix: "telemetry.enabled", exact: true, tier: TierSensitive, prominence: ProminencePrimary},
	{prefix: "telemetry.endpoint", exact: true, tier: TierSensitive},
	// install_token_file is a credential-holding file INDIRECTION: sensitive
	// (never plain), not a T2 secret leaf — the secret is the file's CONTENT,
	// managed by the telemetry verbs, not a config value.
	{prefix: "telemetry.install_token_file", exact: true, tier: TierSensitive},

	// --------------------------------------------------------------------- loc
	// Lines-of-code tracking. The block holds only the editor-endpoint
	// credential; it maps onto the intelligence Settings section because
	// that is where the LOC surfaces already live. editor_token_required
	// is SENSITIVE — it is an authentication switch, and clearing it is
	// the direction that loosens the endpoint.
	{prefix: "loc", tier: TierPlain, restart: RestartRequired, section: "intelligence", prominence: ProminenceAdvanced},
	{prefix: "loc.editor_token_required", exact: true, tier: TierSensitive},

	// ---------------------------------------------------------------- projects
	// Projects page (docs/projects-page.md): the daemon-lifetime read-only
	// commit scanner, its skills-history step, and the alignment-judge tier.
	// Restart-required: every key is copied once at daemon start - the
	// scanner (interval / active window / link window / skills step) in
	// cmd/observer/commitscan_wire.go, the dashboard's link window and
	// skew margin into dashboard.Options.Projects, and the judge closure
	// in projects_judge_wire.go. (skill_history is ALSO read by each hook
	// process, so the hook-snapshot half follows the next hook spawn; the
	// git step still needs the restart.) Plain: local, passive, network-
	// free capture bounds - EXCEPT alignment_judge, whose "obs_judge"
	// value sends prompt/commit evidence to the [observability] judge,
	// which may be remote, so it is an egress switch (SENSITIVE). The
	// section is "intelligence", where guidance/loc/predict already live.
	// Non-positive ints fall back to the built-in default (or, for
	// active_project_days, to every project), so the floor is 0.
	{prefix: "projects", tier: TierPlain, restart: RestartRequired, section: "intelligence", prominence: ProminenceAdvanced},
	{prefix: "projects.commit_scan", exact: true, prominence: ProminencePrimary},
	{prefix: "projects.skill_history", exact: true, prominence: ProminencePrimary},
	// quality_metrics: the Projects page Quality tab reads the live config,
	// the daily-point loop and code intelligence's complexity counting at
	// index time need the restart (section default).
	{prefix: "projects.quality_metrics", exact: true, prominence: ProminencePrimary},
	{prefix: "projects.alignment_judge", exact: true, tier: TierSensitive, prominence: ProminencePrimary, enum: []string{"off", "obs_judge"}},
	{prefix: "projects.commit_scan_interval_seconds", exact: true, min: f(0)},
	{prefix: "projects.commit_link_window_days", exact: true, min: f(0)},
	{prefix: "projects.active_project_days", exact: true, min: f(0)},
	{prefix: "projects.skill_history_skew_seconds", exact: true, min: f(0)},

	// [delivery] - commit to PR to merge tracking (D-689,
	// docs/plans/commit-pr-merge-tracking-plan-2026-10-15.md). Read once by
	// the commit scanner's landing step and the provider service at daemon
	// start, so a change needs a restart. Plain: local, read-only,
	// network-free bounds. Provider egress is NOT a config key here (a code
	// host connection is made explicitly per host). Same "intelligence"
	// section as [projects], whose Projects page it feeds.
	{prefix: "delivery", tier: TierPlain, restart: RestartRequired, section: "intelligence", prominence: ProminenceAdvanced},
	{prefix: "delivery.local", exact: true, prominence: ProminencePrimary},
	{prefix: "delivery.poll_minutes", exact: true, min: f(1)},
	{prefix: "delivery.mirror_cap_mb", exact: true, min: f(0)},
	{prefix: "delivery.abandon_after_days", exact: true, min: f(1)},
	{prefix: "delivery.count_likely", exact: true},
	{prefix: "delivery.content_overlap_min", exact: true, min: f(0), max: f(1)},

	// ----------------------------------------------------------------- browser
	// [tasks] — session-level task/todo/plan checklist tracking
	// (docs/task-tracking.md; merged from origin/main 2026-09-10). Binds once at
	// daemon startup (SetTasksEnabled/SetTasksOptions), so a change needs a
	// restart. Renders under the Tasks settings section (sectionSpecs.ts
	// "tasks"), which the closed org-facing vocabulary
	// (nodegov.SettingsSectionIDs) also carries since the same merge.
	{prefix: "tasks", tier: TierPlain, restart: RestartRequired, section: "tasks"},
	{prefix: "browser", tier: TierPlain, restart: RestartRequired, section: "browser"},
	{prefix: "browser.listener", tier: TierSensitive},
	{prefix: "browser.listener.token", exact: true, tier: TierSecret, secret: true},
	{prefix: "browser.sites", exact: true, tier: TierOwnerElsewhere, restart: RestartNextSpawn, ownedBy: ownerBrowserSites},
	{prefix: "browser.granularity_ceiling", exact: true, tier: TierSensitive, enum: []string{"", "usage_only", "redacted", "full"}},
	{prefix: "browser.ingest_timeout_ms", exact: true, prominence: ProminenceAdvanced},

	// ----------------------------------------------------------------- handoff
	{prefix: "handoff", tier: TierPlain, restart: RestartRequired, section: "terminal", prominence: ProminenceAdvanced},
	{prefix: "handoff.enabled", exact: true, prominence: ProminencePrimary},
	// Gates the dashboard terminal launcher — an execution capability.
	{prefix: "handoff.allow_dashboard_launch", exact: true, tier: TierSensitive, prominence: ProminencePrimary},

	// ---------------------------------------------------------------- terminal
	{prefix: "terminal", tier: TierPlain, restart: RestartRequired, section: "terminal"},
	// Live through terminalLimitsSetter (plan §3.2); the generic route
	// degrades to restart when the setter is not wired.
	{prefix: "terminal.max_concurrent", exact: true, restart: RestartLivePersist},
	{prefix: "terminal.idle_timeout", exact: true, restart: RestartLivePersist},
	{prefix: "terminal.ring_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "terminal.max_subscribers", exact: true, prominence: ProminenceAdvanced},
	{prefix: "terminal.ws_ping_interval_seconds", exact: true, prominence: ProminenceExpert},
	{prefix: "terminal.ws_ping_timeout_seconds", exact: true, prominence: ProminenceExpert},
	{prefix: "terminal.ws_ping_failures_allowed", exact: true, prominence: ProminenceExpert},
	{prefix: "terminal.status", prominence: ProminenceAdvanced},
	// Execution allow-lists (§4.2). Read per launch through the daemon's live
	// terminal config holder (T-489), so a save binds on the next launch.
	{prefix: "terminal.launch", tier: TierSensitive, restart: RestartNextSpawn},
	// Read per-launch by the CLI, not by this daemon (F6).
	{prefix: "terminal.attach.route_proxy", exact: true, restart: RestartNextSpawn},
	{prefix: "terminal.attach.default_on", exact: true, restart: RestartNextSpawn},
	{prefix: "terminal.attach.reclaim_on_input", exact: true, prominence: ProminenceAdvanced},
	{prefix: "terminal.attach.forward_auth_env", exact: true, tier: TierSensitive, prominence: ProminenceAdvanced},
	// Sandbox binds (§4.2). The daemon's sandbox holder rebuilds its whole
	// runtime from the saved block on the next launch or probe, and the
	// relay's gate re-reads it on every apply, so the block binds on the
	// next launch (D-R4-1). The one key it cannot rebuild live is
	// workspaces_dir: the managed workspaces root is resolved once at daemon
	// start and the terminal service keeps its own copy.
	{prefix: "terminal.sandbox", tier: TierSensitive, restart: RestartNextSpawn},
	{prefix: "terminal.sandbox.workspaces_dir", exact: true, restart: RestartRequired},
	{prefix: "terminal.sandbox.backend", exact: true, enum: []string{"", "bwrap"}},
	{prefix: "terminal.sandbox.home_mode", exact: true, enum: []string{"", "tmpfs", "readonly"}},
	{prefix: "terminal.sandbox.egress", exact: true, enum: []string{"", "host", "internet", "proxy_only", "none"}},
	{prefix: "terminal.sandbox.prep_timeout_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	// Lane SBX-UPD: how soon a deferred update asks (a closed choice).
	{prefix: "terminal.sandbox.live_run_update_policy", exact: true, tier: TierPlain, enum: []string{"", "defer", "ask_immediately"}},
	{prefix: "terminal.sandbox.seatbelt.driver", exact: true, enum: []string{"", "sandbox-exec", "mxc-exec-mac"}},
	{prefix: "terminal.sandbox.workspace_retention_days", exact: true, tier: TierPlain},
	// SBXD-2 (lane COPIES): the returned-copy age sweep, like its sibling.
	{prefix: "terminal.sandbox.returned_copy_retention_days", exact: true, tier: TierPlain},
	// egress_allow_hosts (lane LEFT-SBX): every gateway helper reads the
	// list from the daemon config its run record names when the run starts
	// (cmd/observer/terminal_sandbox_egresshosts.go), so a save applies to
	// the next run with no daemon restart (lane FU10, F-049: the restart
	// class used to say restart while the allow route said none).
	{prefix: "terminal.sandbox.egress_allow_hosts", exact: true, restart: RestartNextSpawn},
	// provider_direct (DEC-9, OBS-8a): org-pinned only; the local value is
	// not read (config.sandboxProviderDirectInForce).
	{prefix: "terminal.sandbox.provider_direct", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOrgGovernance, enum: []string{"", "refuse_all", "capture_rule", "allow"}, prominence: ProminenceExpert},
	// seccomp (lane N2): Observer's syscall filter on the bwrap and
	// process_lite rows, default off (D7). Sensitive like its neighbours
	// (it changes what a sandboxed launch runs under).
	{prefix: "terminal.sandbox.seccomp", exact: true, tier: TierSensitive},
	// seccomp_allow_seize (lane ptrace, PT-96): lifts PTRACE_SEIZE from that
	// filter. Written only by its own dashboard route, so the generic editor,
	// the keys route and `observer config set` read it and never write it.
	{prefix: "terminal.sandbox.seccomp_allow_seize", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerStraceSeize, prominence: ProminenceExpert},
	// vendor_forced_native (lane SBX-P3D): a closed choice.
	{prefix: "terminal.sandbox.vendor_forced_native", exact: true, enum: []string{"", "nest_or_refuse", "refuse"}},
	// The container driver (lane SBX-P3A): sensitive like the rest of the
	// sandbox block; the user namespace is a closed choice.
	{prefix: "terminal.sandbox.oci.podman_userns", exact: true, enum: []string{"", "keep-id", "default"}},
	{prefix: "terminal.sandbox.oci.stop_grace_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "terminal.sandbox.oci.install_script_pins", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerOCIScriptPins},
	// The Windows driver (lane SBX-P6).
	{prefix: "terminal.sandbox.mxc.stop_grace_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	{prefix: "terminal.sandbox.mxc.probe_timeout_seconds", exact: true, tier: TierPlain, prominence: ProminenceAdvanced},
	// The hosted rows (lane SBX-P7): two closed choices.
	{prefix: "terminal.sandbox.hosted.key_custody", exact: true, enum: []string{"auto", "home_relay", "in_box_api_key", "in_box_oauth_seed", "provider_injected"}},
	{prefix: "terminal.sandbox.hosted.memory_images", exact: true, enum: []string{"avoid", "refuse"}},
	// The diff against the box's baseline (lane COPIES); "" means baseline.
	{prefix: "terminal.sandbox.hosted.diff_against", exact: true, enum: []string{"", "baseline", "head"}},
	// Guard's hooks in a hosted box (lane HOOKS, SBXD-6): "" reads as auto.
	{prefix: "terminal.sandbox.hosted.guard_hooks", exact: true, enum: []string{"", "auto", "on", "off"}},
	// The hosted run's model route (SandHold phase 3): "" takes the custody's.
	{prefix: "terminal.sandbox.hosted.model_route", exact: true, enum: []string{"", "gateway"}},
	// The clone location (decision SBXD-5).
	{prefix: "terminal.sandbox.hosted.clone_where", exact: true, enum: []string{"auto", "box", "home"}},
	// The OpenShell row (lane O1A): sensitive like the rest of the sandbox
	// block (the endpoint names the gateway that builds the box); the
	// gateway mode is a closed choice: "managed" is Observer's private
	// gateway, the default since lane O2 (decision D2), and "" resolves to
	// it unless an endpoint is set, which resolves to "external"
	// (config EffectiveGatewayMode); "external" is your own gateway, the
	// opt-in.
	{prefix: "terminal.sandbox.openshell", tier: TierSensitive},
	{prefix: "terminal.sandbox.openshell.gateway_mode", exact: true, enum: []string{"", "managed", "external"}},
	{prefix: "terminal.sandbox.openshell.state_dir", exact: true, prominence: ProminenceAdvanced},
	// Read per launch through the live terminal config holder (T-488), like
	// terminal.launch: a profile or switch change binds on the next launch.
	{prefix: "terminal.ssh", tier: TierSensitive, restart: RestartNextSpawn},
	{prefix: "terminal.ssh.profiles", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerSSHProfiles},

	// ------------------------------------------------------------------ launch
	{prefix: "launch", tier: TierPlain, restart: RestartNextSpawn, section: "terminal", prominence: ProminenceAdvanced},
	{prefix: "launch.tools", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerLaunchTools},
	// [shell_wrap] (backlog item 7): the recorded command-wrapping choice.
	// Owner-elsewhere because a key write alone would not touch the shims or
	// the shell start-up files; the dedicated card/CLI writes both together.
	// next_spawn: a change reaches the next shell the operator opens.
	{prefix: "shell_wrap", tier: TierOwnerElsewhere, restart: RestartNextSpawn, section: "terminal", ownedBy: ownerShellWrap, prominence: ProminenceAdvanced},
	// [workspace] (internal/defaultworkspace): the default workspace folder.
	// Owner-elsewhere because a key write alone would skip the folder rules
	// (not the home folder, not in ~/.observer, not inside a git repository)
	// and would not create the folder; the dedicated card does both. live:
	// every reader resolves it from the file when it needs it.
	{prefix: "workspace", tier: TierOwnerElsewhere, restart: RestartLive, section: "terminal", ownedBy: ownerWorkspace},

	// [components] (modular packaging P1): the node's component selection.
	// Owner-elsewhere because a key write alone would skip the teardown of a
	// removed component (hooks, MCP entries, routes, the browser host); the
	// components service writes the keys and runs the teardown together.
	// Restart-required: the daemon resolves the effective set once at start.
	{prefix: "components", tier: TierOwnerElsewhere, restart: RestartRequired, section: "observer", ownedBy: ownerComponents, prominence: ProminenceAdvanced},

	// --------------------------------------------------------------- codeintel
	{prefix: "codeintel", tier: TierPlain, restart: RestartRequired, section: "intelligence"},
	{prefix: "codeintel.index", prominence: ProminenceAdvanced},
	{prefix: "codeintel.index.on_start", exact: true, prominence: ProminencePrimary},
	{prefix: "codeintel.compression", prominence: ProminenceAdvanced},
	{prefix: "codeintel.semantic", prominence: ProminenceAdvanced},
	{prefix: "codeintel.max_file_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "codeintel.auto_index_limit", exact: true, prominence: ProminenceAdvanced},

	// ---------------------------------------------------------------- security
	// The security pillar's [security] block (component `security`). Its
	// node home is the Code security card; on the closed org-facing section
	// vocabulary it maps onto Guard's section, the Security nav group it
	// sits in (security pillar plan sections 4.10 and 6.5).
	{prefix: "security", tier: TierPlain, restart: RestartRequired, section: "guard"},
	// [security.custom] is re-read by the custom scanner schedule on every
	// 15-minute tick (cmd/observer security_custom_schedule.go), so a
	// change takes effect within 15 minutes with no restart.
	{prefix: "security.custom", restart: RestartLive},
	// [security.assessments] is read from the config file by each request and each
	// run that uses it, never held from the daemon's start: the dashboard routes
	// load the file per request (securityAssessConfig), the box wiring reloads it
	// for every fact, row and run (security_assess_box_wire liveConfig), the LLM
	// red team sender reloads it before a send (security_assess_llmrt_wire
	// current), and the retention pass re-reads its day count each pass. The Due
	// reminder keys (due_after_release, due_after_days, due_without_run) are
	// worked out for each Assessments and Overview read, so a change shows on the
	// next read with no restart.
	{prefix: "security.assessments", restart: RestartLive},
	// The signed package index download's off switch (operator ruling
	// PT-19): the feed loop reloads the config before every refresh and,
	// while it waits, re-reads the file every 30 seconds, so a change
	// takes effect with no restart (cmd/observer security_deps_daemon.go).
	{prefix: "security.deps.index_download", exact: true, restart: RestartLive},
	// The dependency scanners' database source (static feed mirroring plan
	// section 7) is read at every refresh pass, so a change needs no
	// restart.
	{prefix: "security.deps.db_source", exact: true, restart: RestartLive},
	{prefix: "security.deps.db_fallback_upstream", exact: true, restart: RestartLive},
	// The package lookup posture (OS and CI vulnerability scanning plan
	// section 13.10, lane RM-2): what leaves the machine at every dependency
	// scan, so sensitive tier (a dashboard write carries the confirm token);
	// every scan re-reads it, so a change needs no restart. Its own card on
	// the Privacy page writes it through PUT /api/security/lookup together
	// with the consent records; R-165 denies an agent each key.
	{prefix: "security.deps.match", exact: true, tier: TierSensitive, restart: RestartLive, enum: []string{"", "local", "remote", "both"}},
	{prefix: "security.deps.remote_via", exact: true, tier: TierSensitive, restart: RestartLive, enum: []string{"shards"}, prominence: ProminenceAdvanced},
	{prefix: "security.deps.remote_kinds", exact: true, tier: TierSensitive, restart: RestartLive},
	{prefix: "security.deps.remote_private", exact: true, tier: TierSensitive, restart: RestartLive, enum: []string{"withhold", "send"}},
	// [security.scan.opengrep] intrafile taint pass (plan 14.3 item 1a, ruling 2026-11-05): read by every scan (the code loop re-loads the config each pass, the CLI per run), so live.
	{prefix: "security.scan.opengrep.taint_pass", exact: true, restart: RestartLive, enum: []string{"", "auto", "off"}},
	{prefix: "security.scan.opengrep.taint_pass_budget_seconds", exact: true, restart: RestartLive, min: f(0), max: f(3600), prominence: ProminenceAdvanced},
	{prefix: "security.scan.opengrep.taint_pass_jobs", exact: true, restart: RestartLive, min: f(0), max: f(8), prominence: ProminenceAdvanced},
	{prefix: "security.scan.opengrep.taint_pass_memory_mib", exact: true, restart: RestartLive, min: f(0), max: f(8192), prominence: ProminenceAdvanced},
	// [security.reach.go] (plan 14.5 item 3b, 3b-src): the Go source check's caps, read by every run (the check is manual only), so live. The memory cap is the developer's call (it bounds a run of the project's own toolchain), an agent's never (R-165, the [security] section).
	{prefix: "security.reach.go.source_memory_mib", exact: true, restart: RestartLive, min: f(0), max: f(65536), prominence: ProminenceAdvanced},
	{prefix: "security.reach.go.source_timeout_seconds", exact: true, restart: RestartLive, min: f(0), max: f(7200), prominence: ProminenceAdvanced},
	{prefix: "security.reach.go.source_max_modules", exact: true, restart: RestartLive, min: f(0), max: f(64), prominence: ProminenceAdvanced},
	// The image driver (OS and CI vulnerability scanning plan section 6.7,
	// lane OS-2 T) picks which engine runs on a scanned image (Trivy is a
	// separately installed third-party process), so a dashboard write
	// carries the confirm token like the Scanners card's accepts; `observer
	// security scan image` reads it on every run, so a change needs no
	// restart. "" is the build's default.
	{prefix: "security.scan.image.driver", exact: true, tier: TierSensitive, restart: RestartLive, enum: []string{"", "scalibr", "trivy"}},

	// ----------------------------------------------------------------- archive
	{prefix: "archive", tier: TierPlain, restart: RestartRequired, section: "storage"},
	{prefix: "archive.max_projects_per_pass", exact: true, prominence: ProminenceAdvanced},
	{prefix: "archive.batch_rows", exact: true, prominence: ProminenceAdvanced},

	// ----------------------------------------------------------------- advisor
	{prefix: "advisor", tier: TierPlain, restart: RestartRequired, section: "advisor"},
	{prefix: "advisor.min_confidence", exact: true, min: f(0), max: f(1)},
	{prefix: "advisor.digest_refresh_minutes", exact: true, prominence: ProminenceAdvanced},

	// ----------------------------------------------------------------- routing
	{prefix: "routing", tier: TierPlain, restart: RestartRequired, section: "routing"},
	{prefix: "routing.mode", exact: true, tier: TierSensitive, enum: []string{"off", "advise", "enforce"}},
	{prefix: "routing.enabled", exact: true, tier: TierSensitive},
	{prefix: "routing.key_pool", tier: TierSecret, secret: true},
	{prefix: "routing.tiers", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Tier overrides"), prominence: ProminenceAdvanced},
	{prefix: "routing.path_classes", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Path classes"), prominence: ProminenceAdvanced},
	{prefix: "routing.rules", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerRoutingEditor},
	{prefix: "routing.budget.scopes", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Budget scopes")},
	{prefix: "routing.privacy.rules", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Privacy rules")},
	{prefix: "routing.reliability", prominence: ProminenceAdvanced},
	{prefix: "routing.reliability.fallbacks", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Model fallbacks")},
	// A local upstream re-points model traffic (§4.2 "Upstreams").
	{prefix: "routing.local_upstreams", exact: true, tier: TierOwnerElsewhere, ownedBy: routingCardOwner("Local upstreams")},
	{prefix: "routing.stickiness", prominence: ProminenceAdvanced},
	{prefix: "routing.rate_limit_window", prominence: ProminenceAdvanced},
	{prefix: "routing.calibration", prominence: ProminenceAdvanced},
	{prefix: "routing.translation", prominence: ProminenceAdvanced},
	{prefix: "routing.benchmark_files", exact: true, prominence: ProminenceAdvanced},
	{prefix: "routing.decision_log_retention_days", exact: true, prominence: ProminenceAdvanced},

	// ------------------------------------------------------------------ update
	// [update] is the node side of enterprise update management
	// (docs/enterprise-updates.md): it only ever talks to the org server the
	// node is enrolled with, so it lives under the org Settings section. The
	// three keys that change WHICH BINARY RUNS are sensitive.
	{prefix: "update", tier: TierPlain, restart: RestartRequired, section: "org"},
	{prefix: "update.enabled", exact: true, tier: TierSensitive},
	// A *bool (unset: the managed-fleet default decides), which the generic
	// editor cannot express; its own switch writes it (dashboard CLI parity B-S7).
	{prefix: "update.auto_apply", exact: true, tier: TierSensitive, ownedBy: ownerAutoApply},
	{prefix: "update.allow_downgrade", exact: true, tier: TierSensitive},
	{prefix: "update.channel", exact: true, enum: []string{"", "stable", "lts", "edge"}},
	{prefix: "update.state_dir", exact: true, prominence: ProminenceExpert},
	{prefix: "update.keep_previous_days", exact: true, prominence: ProminenceAdvanced},
	{prefix: "update.max_download_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "update.drain_timeout", exact: true, prominence: ProminenceAdvanced},
	{prefix: "update.handshake_timeout", exact: true, prominence: ProminenceAdvanced},

	// --------------------------------------------------------------- mcp_relay
	// Agent Access P4 node relay (doc3 §8.2). Bind-at-start; enabling
	// rewrites every verified AI client's MCP entry (journaled), so the
	// switch is a consent/exposure flip (§4.2) — sensitive.
	{prefix: "mcp_relay", tier: TierPlain, restart: RestartRequired, section: "mcp"},
	{prefix: "mcp_relay.enabled", exact: true, tier: TierSensitive},
	{prefix: "mcp_relay.mode", exact: true, enum: []string{"", "stdio_wrapper", "ipc", "loopback"}},
	{prefix: "mcp_relay.audit_mode", exact: true, enum: []string{"", "async", "strict"}},
	{prefix: "mcp_relay.gateway_url", exact: true, prominence: ProminenceAdvanced},
	{prefix: "mcp_relay.listen", exact: true, prominence: ProminenceAdvanced},
	{prefix: "mcp_relay.ipc_path", exact: true, prominence: ProminenceAdvanced},
	{prefix: "mcp_relay.poll_interval_seconds", exact: true, prominence: ProminenceAdvanced, min: f(10), max: f(3600)},

	// ------------------------------------------------------------------- guard
	{prefix: "guard", tier: TierPlain, restart: RestartRequired, section: "guard"},
	// Guard policy (§4.2).
	{prefix: "guard.enabled", exact: true, tier: TierSensitive},
	{prefix: "guard.mode", exact: true, tier: TierSensitive, enum: []string{"off", "observe", "enforce"}},
	{prefix: "guard.strict", exact: true, tier: TierSensitive},
	{prefix: "guard.level", exact: true, tier: TierSensitive},
	{prefix: "guard.database", tier: TierSensitive},
	{prefix: "guard.network", tier: TierSensitive},
	{prefix: "guard.rules", tier: TierSensitive},
	{prefix: "guard.boundary", tier: TierSensitive},
	{prefix: "guard.proxy.egress_action", exact: true, tier: TierSensitive, enum: []string{"", "flag", "mask", "deny"}},
	{prefix: "guard.proxy.egress_allow", exact: true, tier: TierSensitive},
	{prefix: "guard.alerts.min_severity", exact: true, enum: []string{"", "info", "warn", "high", "critical"}},
	// Detector ids (slack_token, bearer_token, aws_secret_key ...) name what
	// a detector finds; the values are modes (off / warn / ask-once / block /
	// redact), so a save of one is not a credential.
	{prefix: "guard.prompt.detectors", exact: true, keysAreIDs: true},
	{prefix: "guard.taint", prominence: ProminenceAdvanced},
	{prefix: "guard.dialects", prominence: ProminenceAdvanced},
	{prefix: "guard.export", prominence: ProminenceAdvanced},
	{prefix: "guard.budget.window", prominence: ProminenceAdvanced},
	{prefix: "guard.cloud", tier: TierOwnerElsewhere, ownedBy: ownerGuardCloud, prominence: ProminenceAdvanced},

	// ---------------------------------------------------------------- profiles
	// The OnConfigSaved hook re-points the proxy's profile router for new
	// sessions (plan §3.2).
	{prefix: "profiles", tier: TierPlain, restart: RestartLive, section: "profiles"},

	// --------------------------------------------------------------- benchmark
	{prefix: "benchmark", tier: TierPlain, restart: RestartRequired, section: "storage", prominence: ProminenceAdvanced},
	// Read again before every Arena drive (cmd/observer/arena_permissions.go),
	// never bound at start (OSH-R-005, audit F6).
	{prefix: "benchmark.arena_allow_skip_permissions", exact: true, restart: RestartNextSpawn},

	// ---------------------------------------------------------- email / digest
	// Outbound SMTP is data egress (§4.2).
	{prefix: "email", tier: TierSensitive, restart: RestartRequired, section: "observer"},
	{prefix: "email.password", exact: true, tier: TierSecret, secret: true},
	{prefix: "email.tls_mode", exact: true, enum: []string{"", "starttls", "tls", "none"}},
	{prefix: "email.auth", exact: true, enum: []string{"", "plain", "login"}},
	{prefix: "email.timeout_seconds", exact: true, prominence: ProminenceAdvanced},
	{prefix: "digest", tier: TierSensitive, restart: RestartRequired, section: "observer"},
	{prefix: "digest.frequency", exact: true, enum: []string{"", "weekly", "monthly"}},
	{prefix: "digest.send_hour", exact: true, min: f(0), max: f(23)},

	// ----------------------------------------------------------- observability
	{prefix: "observability", tier: TierPlain, restart: RestartRequired, section: "observability"},
	{prefix: "observability.judge", prominence: ProminenceAdvanced},
	{prefix: "observability.judge.model", exact: true, prominence: ProminencePrimary},
	{prefix: "observability.judge.base_url", exact: true, prominence: ProminencePrimary},
	{prefix: "observability.judge.api_key_env", exact: true, tier: TierSensitive, prominence: ProminencePrimary},
	{prefix: "observability.eval.judge_api_key_env", exact: true, tier: TierSensitive},
	{prefix: "observability.eval.online_sample_rate", exact: true, min: f(0), max: f(1)},
	{prefix: "observability.admission.on_judge_error", exact: true, enum: []string{"fail_open", "fail_closed"}},
	{prefix: "observability.admission.criterion", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerFileOnly},
	{prefix: "observability.admission.judge", prominence: ProminenceAdvanced},
	{prefix: "observability.admission.judge.api_key_env", exact: true, tier: TierSensitive},
	{prefix: "observability.admission.judge_chunk_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observability.admission.judge_chunk_overlap_bytes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observability.admission.judge_max_windows", exact: true, prominence: ProminenceAdvanced, min: f(0), max: f(256)},
	{prefix: "observability.admission.judge_window_parallelism", exact: true, prominence: ProminenceAdvanced, min: f(0), max: f(16)},
	{prefix: "observability.admission.heuristics", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observability.admission.cache_ttl_s", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observability.admission.judge_retries", exact: true, prominence: ProminenceAdvanced},
	{prefix: "observability.admission.prefilter", prominence: ProminenceAdvanced},
	{prefix: "observability.alerts.rules", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerFileOnly},
	{prefix: "observability.alerts.webhook_url", exact: true, tier: TierSensitive},
	{prefix: "observability.alerts.slack_webhook_url", exact: true, tier: TierSecret, secret: true},
	{prefix: "observability.alerts.pagerduty_routing_key", exact: true, tier: TierSecret, secret: true},
	{prefix: "observability.alerts.email", exact: true, tier: TierSensitive},
	{prefix: "observability.alerts.email_to", exact: true, tier: TierSensitive},
	// Egress routing (§4.2).
	{prefix: "observability.egress", tier: TierSensitive},
	{prefix: "observability.egress.rules", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerFileOnly},
	{prefix: "observability.egress.targets", exact: true, tier: TierOwnerElsewhere, ownedBy: ownerFileOnly},
	{prefix: "observability.proxy_turn_traces", exact: true, prominence: ProminenceAdvanced},
	// Node-local Plane A content capture (F07, D8): a capture/content key,
	// so sensitive (D19: an agent's MCP write needs the user's approval).
	{prefix: "observability.store_content", exact: true, tier: TierSensitive, prominence: ProminencePrimary},
	// [observability.sdk] (D18): where the SDKs send an app's data. Both keys
	// decide whether spans leave this machine, so both are sensitive (confirm
	// on the dashboard, --yes on the CLI, an approval for an MCP agent). The
	// discovery route reads the file on every request, so a save is live.
	{prefix: "observability.sdk", tier: TierSensitive, restart: RestartLive, prominence: ProminencePrimary},
	{prefix: "observability.sdk.destination", exact: true, enum: []string{"", "local", "online", "both"}},

	// ----------------------------------------------------------------- selfobs
	{prefix: "selfobs", tier: TierSensitive, restart: RestartRequired, section: "observability", prominence: ProminenceAdvanced},
	{prefix: "selfobs.enabled", exact: true, prominence: ProminencePrimary},
	{prefix: "selfobs.endpoint", exact: true, prominence: ProminencePrimary},
	{prefix: "selfobs.secret", exact: true, tier: TierSecret, secret: true},
	{prefix: "selfobs.token", exact: true, tier: TierSecret, secret: true},

	// ------------------------------------------------------------------ remote
	// Network exposure — all of [remote] (§4.2).
	{prefix: "remote", tier: TierSensitive, restart: RestartRequired, section: "dashboard"},
	{prefix: "remote.mode", exact: true, enum: []string{"", "off", "tailscale", "lan"}},
	{prefix: "remote.notify.kind", exact: true, enum: []string{"", "webhook", "ntfy"}},
	{prefix: "remote.writer_lease_idle_minutes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.writer_lease_max_minutes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.rate_limit_per_min", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.capability_ttl_minutes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.session_ttl_minutes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.session_idle_minutes", exact: true, prominence: ProminenceAdvanced},
	{prefix: "remote.max_sessions", exact: true, prominence: ProminenceAdvanced},

	// ------------------------------------------------------------------- cloud
	// Read by each `observer cloud` invocation — except the background-sync
	// schedule, which the daemon binds at start.
	{prefix: "cloud", tier: TierPlain, restart: RestartNextSpawn, section: "cloud"},
	{prefix: "cloud.auto_sync", exact: true, restart: RestartRequired},
	{prefix: "cloud.auto_sync_interval_minutes", exact: true, restart: RestartRequired},
	// Deployment/infrastructure knobs, not user preferences: in a shipped
	// build these are compiled-in hosted-service defaults (or discovered),
	// exposed here only for staging/self-host. Expert prominence keeps them
	// reachable behind a disclosure rather than sitting in the user's face
	// next to the sign-in card (the Cloud Intelligence section renders them
	// under an "Advanced" fold; the account card owns the primary surface).
	{prefix: "cloud.workos_client_id", exact: true, prominence: ProminenceExpert},
	{prefix: "cloud.base_url", exact: true, prominence: ProminenceExpert},
	{prefix: "cloud.login_port", exact: true, prominence: ProminenceExpert},

	// ------------------------------------------------------------- experiments
	{prefix: "experiments", tier: TierOwnerElsewhere, restart: RestartLive, section: "profiles", ownedBy: ownerExperiments},
}

// sortedRules is rules ordered most-specific first, built once.
var sortedRules = func() []rule {
	out := append([]rule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := len(out[i].prefix), len(out[j].prefix)
		if li != lj {
			return li > lj
		}
		return out[i].exact && !out[j].exact
	})
	return out
}()

func (r rule) matches(path string) bool {
	if path == r.prefix {
		return true
	}
	return !r.exact && strings.HasPrefix(path, r.prefix+".")
}

// annotate resolves every classification attribute of leaf from the table,
// each attribute independently, most specific match first. Missing tier /
// restart / section stay zero — the classification gate catches them.
func annotate(leaf *Leaf) {
	leaf.Prominence = ProminencePrimary
	var gotProm bool
	for _, r := range sortedRules {
		if !r.matches(leaf.Path) {
			continue
		}
		if leaf.Tier == "" && r.tier != "" {
			leaf.Tier = r.tier
		}
		if leaf.Restart == "" && r.restart != "" {
			leaf.Restart = r.restart
		}
		if leaf.Section == "" && r.section != "" {
			leaf.Section = r.section
		}
		if !gotProm && r.prominence != "" {
			leaf.Prominence, gotProm = r.prominence, true
		}
		if r.secret {
			leaf.Secret = true
		}
		if leaf.Deprecated == "" && r.deprecated != "" {
			leaf.Deprecated = r.deprecated
		}
		if leaf.OwnedBy == "" && r.ownedBy != "" {
			leaf.OwnedBy = r.ownedBy
		}
		if leaf.Enum == nil && r.enum != nil {
			leaf.Enum = r.enum
		}
		if r.keysAreIDs {
			leaf.KeysAreIDs = true
		}
		if leaf.Min == nil && r.min != nil {
			leaf.Min = r.min
		}
		if leaf.Max == nil && r.max != nil {
			leaf.Max = r.max
		}
	}
	// A compound table the generic editor cannot express is owner-elsewhere
	// by construction, whatever the block rule says — never an editable
	// control that would fail on save.
	if leaf.Kind == KindTable && leaf.Tier != TierSecret && leaf.OwnedBy == "" {
		leaf.Tier = TierOwnerElsewhere
		leaf.OwnedBy = ownerFileOnly
	}
	if leaf.Kind == KindTable && leaf.Tier != TierSecret {
		leaf.Tier = TierOwnerElsewhere
	}
	// Secret implies the secret tier; the tier implies secret. Keep both
	// spellings consistent so a consumer may check either.
	if leaf.Secret {
		leaf.Tier = TierSecret
	}
	if leaf.Tier == TierSecret {
		leaf.Secret = true
	}
}

// SectionOf resolves the Settings section a dotted key belongs to. ok is
// false for an unknown key — callers gate on it (fail closed).
func SectionOf(dotted string) (section string, ok bool) {
	l, found := Lookup(dotted)
	if !found {
		return "", false
	}
	return l.Section, true
}
